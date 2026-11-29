use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use ed25519_dalek::SigningKey;
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

const SHA256_BLOCK_LEN: usize = 64;
const SHA256_HASH_LEN: usize = 32;
const DEFAULT_ECIES_INFO: &[u8] = b"mesh-ecies-v2";

#[derive(Debug)]
pub enum CryptoError {
    DecryptionFailed,
    InvalidData,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DecryptionFailed => write!(f, "Decryption failed"),
            Self::InvalidData => write!(f, "Invalid encrypted data"),
        }
    }
}

impl std::error::Error for CryptoError {}

#[derive(Clone)]
pub struct Keypair {
    signing_key: SigningKey,
}

impl Keypair {
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut rand::rngs::OsRng);
        Self { signing_key }
    }

    pub fn from_seed(mut seed: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Self { signing_key }
    }

    pub fn pub_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn sign(&self, data: &[u8]) -> [u8; 64] {
        use ed25519_dalek::Signer;
        self.signing_key.sign(data).to_bytes()
    }

    /// Derive X25519 secret from Ed25519 signing key.
    /// Standard construction: SHA-512 of seed, take first 32 bytes, clamp.
    pub fn x25519_secret(&self) -> StaticSecret {
        let raw_seed = Zeroizing::new(self.signing_key.to_bytes());
        let mut hash = Sha512::digest(&*raw_seed);
        let mut secret = Zeroizing::new([0u8; 32]);
        secret.copy_from_slice(&hash[..32]);
        hash.as_mut_slice().zeroize();
        secret[0] &= 248;
        secret[31] &= 127;
        secret[31] |= 64;
        StaticSecret::from(*secret)
    }
}

pub fn verify(pub_key: &[u8; 32], data: &[u8], sig: &[u8; 64]) -> bool {
    let Ok(verifying_key) = ed25519_dalek::VerifyingKey::from_bytes(pub_key) else {
        return false;
    };
    let signature = ed25519_dalek::Signature::from_bytes(sig);
    verifying_key.verify_strict(data, &signature).is_ok()
}

/// Convert Ed25519 public key to X25519 public key.
/// Rejects invalid points, non-canonical encodings (`y >= p`, e.g. `[0xFF; 32]`),
/// and small-order (weak) points without panicking.
pub fn pub_key_to_x25519(ed25519_pub: &[u8; 32]) -> Result<X25519PublicKey, CryptoError> {
    let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(ed25519_pub)
        .map_err(|_| CryptoError::InvalidData)?;
    if verifying_key.is_weak() {
        return Err(CryptoError::InvalidData);
    }
    // Reject non-canonical encodings (y >= 2^255 - 19, e.g. [0xFF; 32]).
    let canonical = curve25519_dalek::edwards::CompressedEdwardsY(*ed25519_pub)
        .decompress()
        .ok_or(CryptoError::InvalidData)?
        .compress()
        .to_bytes();
    if canonical != *ed25519_pub {
        return Err(CryptoError::InvalidData);
    }
    let montgomery = verifying_key.to_montgomery();
    Ok(X25519PublicKey::from(montgomery.to_bytes()))
}

/// Pure-Rust RFC 2104 HMAC-SHA256 over multiple input slices, zeroizing all
/// intermediate key blocks and hash buffers.
fn hmac_sha256_slices(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; SHA256_HASH_LEN]> {
    let mut key_block = Zeroizing::new([0u8; SHA256_BLOCK_LEN]);
    if key.len() > SHA256_BLOCK_LEN {
        let mut digest = Sha256::digest(key);
        key_block[..SHA256_HASH_LEN].copy_from_slice(&digest);
        digest.as_mut_slice().zeroize();
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; SHA256_BLOCK_LEN]);
    let mut opad = Zeroizing::new([0x5cu8; SHA256_BLOCK_LEN]);
    for i in 0..SHA256_BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&*ipad);
    for part in parts {
        inner.update(part);
    }
    let mut inner_digest = inner.finalize();
    let mut inner_hash = Zeroizing::new([0u8; SHA256_HASH_LEN]);
    inner_hash.copy_from_slice(&inner_digest);
    inner_digest.as_mut_slice().zeroize();

    let mut outer = Sha256::new();
    outer.update(&*opad);
    outer.update(&*inner_hash);
    let mut outer_digest = outer.finalize();
    let mut out = Zeroizing::new([0u8; SHA256_HASH_LEN]);
    out.copy_from_slice(&outer_digest);
    outer_digest.as_mut_slice().zeroize();
    out
}

/// Pure-Rust RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    hmac_sha256_slices(key, &[data])
}

/// RFC 5869 HKDF-Extract(salt, IKM) using HMAC-SHA256.
/// If `salt` is empty, uses a string of `HashLen` (32) zero bytes per RFC 5869 §2.2.
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    if salt.is_empty() {
        hmac_sha256(&[0u8; SHA256_HASH_LEN], ikm)
    } else {
        hmac_sha256(salt, ikm)
    }
}

/// RFC 5869 HKDF-Expand(PRK, info, L) using HMAC-SHA256.
/// Returns `Err(CryptoError::InvalidData)` if `okm.len() > 255 * 32`.
pub fn hkdf_expand(prk: &[u8], info: &[u8], okm: &mut [u8]) -> Result<(), CryptoError> {
    if okm.len() > 255 * SHA256_HASH_LEN {
        return Err(CryptoError::InvalidData);
    }
    if okm.is_empty() {
        return Ok(());
    }

    let n = okm.len().div_ceil(SHA256_HASH_LEN);
    let mut prev = Zeroizing::new([0u8; SHA256_HASH_LEN]);
    let mut offset = 0usize;

    for i in 1..=n {
        let counter = [i as u8];
        let block = if i == 1 {
            hmac_sha256_slices(prk, &[info, &counter])
        } else {
            hmac_sha256_slices(prk, &[&*prev, info, &counter])
        };
        let to_copy = (okm.len() - offset).min(SHA256_HASH_LEN);
        okm[offset..offset + to_copy].copy_from_slice(&block[..to_copy]);
        offset += to_copy;
        prev.copy_from_slice(&*block);
    }

    Ok(())
}

/// RFC 5869 HKDF-SHA256 deriving a 32-byte key from `(salt, ikm, info)`.
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let prk = hkdf_extract(salt, ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hkdf_expand(&*prk, info, &mut *okm).expect("32 <= 255 * 32");
    okm
}

/// Pure-Rust RFC 8018 PBKDF2-HMAC-SHA256 deriving a 32-byte key.
/// Zeroizes all intermediate key blocks, `U`, and `T` buffers.
pub fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> Zeroizing<[u8; 32]> {
    if iterations == 0 {
        return Zeroizing::new([0u8; SHA256_HASH_LEN]);
    }

    let mut key_block = Zeroizing::new([0u8; SHA256_BLOCK_LEN]);
    if password.len() > SHA256_BLOCK_LEN {
        let mut digest = Sha256::digest(password);
        key_block[..SHA256_HASH_LEN].copy_from_slice(&digest);
        digest.as_mut_slice().zeroize();
    } else {
        key_block[..password.len()].copy_from_slice(password);
    }

    let mut ipad = Zeroizing::new([0x36u8; SHA256_BLOCK_LEN]);
    let mut opad = Zeroizing::new([0x5cu8; SHA256_BLOCK_LEN]);
    for i in 0..SHA256_BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner_init = Sha256::new();
    inner_init.update(&*ipad);
    let mut outer_init = Sha256::new();
    outer_init.update(&*opad);

    // U_1 = HMAC-SHA256(password, salt || INT_32_BE(1))
    let mut inner = inner_init.clone();
    inner.update(salt);
    inner.update(1u32.to_be_bytes());
    let mut inner_digest = inner.finalize();
    let mut outer = outer_init.clone();
    outer.update(inner_digest);
    inner_digest.as_mut_slice().zeroize();
    let mut outer_digest = outer.finalize();

    let mut u = Zeroizing::new([0u8; SHA256_HASH_LEN]);
    u.copy_from_slice(&outer_digest);
    outer_digest.as_mut_slice().zeroize();

    let mut t = Zeroizing::new([0u8; SHA256_HASH_LEN]);
    t.copy_from_slice(&*u);

    for _ in 1..iterations {
        let mut inner = inner_init.clone();
        inner.update(&*u);
        let mut inner_digest = inner.finalize();
        let mut outer = outer_init.clone();
        outer.update(inner_digest);
        inner_digest.as_mut_slice().zeroize();
        let mut outer_digest = outer.finalize();
        u.copy_from_slice(&outer_digest);
        outer_digest.as_mut_slice().zeroize();
        for j in 0..SHA256_HASH_LEN {
            t[j] ^= u[j];
        }
    }

    t
}

/// Encrypt `plaintext` with ChaCha20-Poly1305 binding associated data `aad`.
pub fn aead_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::InvalidData)?;
    let nonce = chacha20poly1305::Nonce::from_slice(nonce);
    cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::InvalidData)
}

/// Decrypt `ciphertext` with ChaCha20-Poly1305 verifying associated data `aad`.
pub fn aead_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::InvalidData)?;
    let nonce = chacha20poly1305::Nonce::from_slice(nonce);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

/// Domain-separated ECIES: ephemeral X25519 DH + HKDF-SHA256 + ChaCha20-Poly1305 with AAD.
/// Salt binds `ephemeral_pub || recipient_x25519_pub`, info is `kdf_info`, and AEAD
/// authenticates `aad`.
/// Output: `[32-byte ephemeral pub][12-byte nonce][ciphertext + 16-byte tag]`
pub fn encrypt_for_aad(
    recipient_x25519_pub: &X25519PublicKey,
    kdf_info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let ephemeral_secret = x25519_dalek::EphemeralSecret::random_from_rng(rand::rngs::OsRng);
    let ephemeral_public = X25519PublicKey::from(&ephemeral_secret);

    let shared_secret = ephemeral_secret.diffie_hellman(recipient_x25519_pub);
    if !shared_secret.was_contributory() {
        return Err(CryptoError::InvalidData);
    }

    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(ephemeral_public.as_bytes());
    salt[32..].copy_from_slice(recipient_x25519_pub.as_bytes());
    let key = hkdf_sha256(&salt, shared_secret.as_bytes(), kdf_info);

    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let ciphertext = aead_encrypt(&key, &nonce_bytes, aad, plaintext)?;

    let mut output = Vec::with_capacity(32 + 12 + ciphertext.len());
    output.extend_from_slice(ephemeral_public.as_bytes());
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

/// Decrypt domain-separated ECIES ciphertext with HKDF-SHA256 and AAD verification.
pub fn decrypt_for_aad(
    our_x25519_secret: &StaticSecret,
    kdf_info: &[u8],
    aad: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    // Minimum: 32 ephemeral pub + 12 nonce + 16 tag
    if data.len() < 60 {
        return Err(CryptoError::InvalidData);
    }

    let ephemeral_pub_bytes: [u8; 32] = data[..32].try_into().unwrap();
    let nonce_bytes: [u8; 12] = data[32..44].try_into().unwrap();
    let ciphertext = &data[44..];

    let ephemeral_pub = X25519PublicKey::from(ephemeral_pub_bytes);
    let shared_secret = our_x25519_secret.diffie_hellman(&ephemeral_pub);
    if !shared_secret.was_contributory() {
        return Err(CryptoError::InvalidData);
    }

    let recipient_x25519_pub = X25519PublicKey::from(our_x25519_secret);
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(&ephemeral_pub_bytes);
    salt[32..].copy_from_slice(recipient_x25519_pub.as_bytes());
    let key = hkdf_sha256(&salt, shared_secret.as_bytes(), kdf_info);

    aead_decrypt(&key, &nonce_bytes, aad, ciphertext)
}

/// ECIES with default domain label `mesh-ecies-v2` and empty AAD.
/// Output: `[32-byte ephemeral pub][12-byte nonce][ciphertext + 16-byte tag]`
pub fn encrypt_for(
    recipient_x25519_pub: &X25519PublicKey,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    encrypt_for_aad(recipient_x25519_pub, DEFAULT_ECIES_INFO, b"", plaintext)
}

/// Decrypt default-domain ECIES ciphertext using our X25519 secret.
pub fn decrypt_for(
    our_x25519_secret: &StaticSecret,
    data: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    decrypt_for_aad(our_x25519_secret, DEFAULT_ECIES_INFO, b"", data)
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// 64 distinct emojis used for short-authentication-string (SAS) voice/call verification.
const SAS_EMOJIS: [&str; 64] = [
    "🐶", "🐱", "🦁", "🐴", "🦄", "🐷", "🐘", "🐰",
    "🐼", "🐓", "🐧", "🐢", "🐟", "🐙", "🦋", "🌷",
    "🌳", "🌵", "🍄", "🌍", "🌙", "☁️", "🔥", "🍌",
    "🍎", "🍓", "🌽", "🍕", "🎂", "❤️", "😀", "🤖",
    "🎩", "👓", "🔧", "🎅", "👍", "☂️", "⏳", "⏰",
    "🎁", "💡", "📕", "✏️", "📎", "✂️", "🔒", "🔑",
    "🔨", "☎️", "🚩", "🚂", "🚲", "✈️", "🚀", "🏆",
    "⚽", "🎸", "🎺", "🔔", "⚓", "🎧", "📁", "📌",
];

fn safety_digest(pub_a: &[u8; 32], pub_b: &[u8; 32]) -> [u8; 32] {
    let (first, second) = if pub_a <= pub_b {
        (pub_a, pub_b)
    } else {
        (pub_b, pub_a)
    };
    let mut hasher = Sha256::new();
    hasher.update(b"mesh-sas-v1:");
    hasher.update(first);
    hasher.update(second);
    hasher.finalize().into()
}

/// Deterministic, order-independent 30-digit safety number (6 space-separated
/// 5-digit groups) derived from `SHA-256(b"mesh-sas-v1:" || min(a, b) || max(a, b))`.
pub fn safety_number(pub_a: &[u8; 32], pub_b: &[u8; 32]) -> String {
    let digest = safety_digest(pub_a, pub_b);
    let mut groups = Vec::with_capacity(6);
    for i in 0..6 {
        let start = i * 4;
        let chunk: [u8; 4] = digest[start..start + 4].try_into().unwrap();
        let val = u32::from_be_bytes(chunk) % 100_000;
        groups.push(format!("{val:05}"));
    }
    groups.join(" ")
}

/// Deterministic, order-independent 4-emoji Short Authentication String (SAS)
/// derived from bytes 24..28 of the same `mesh-sas-v1:` SHA-256 digest.
pub fn safety_emojis(pub_a: &[u8; 32], pub_b: &[u8; 32]) -> [&'static str; 4] {
    let digest = safety_digest(pub_a, pub_b);
    [
        SAS_EMOJIS[(digest[24] as usize) % 64],
        SAS_EMOJIS[(digest[25] as usize) % 64],
        SAS_EMOJIS[(digest[26] as usize) % 64],
        SAS_EMOJIS[(digest[27] as usize) % 64],
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_roundtrip() {
        let kp = Keypair::generate();
        let data = b"hello world";
        let sig = kp.sign(data);
        assert!(verify(&kp.pub_key_bytes(), data, &sig));
    }

    #[test]
    fn sign_verify_tampered() {
        let kp = Keypair::generate();
        let sig = kp.sign(b"hello");
        assert!(!verify(&kp.pub_key_bytes(), b"tampered", &sig));
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let kp = Keypair::generate();
        let x25519_secret = kp.x25519_secret();
        let x25519_pub = pub_key_to_x25519(&kp.pub_key_bytes()).unwrap();

        let plaintext = b"secret message";
        let encrypted = encrypt_for(&x25519_pub, plaintext).unwrap();
        let decrypted = decrypt_for(&x25519_secret, &encrypted).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let kp = Keypair::generate();
        let x25519_secret = kp.x25519_secret();
        let x25519_pub = pub_key_to_x25519(&kp.pub_key_bytes()).unwrap();

        let mut encrypted = encrypt_for(&x25519_pub, b"secret").unwrap();
        // Tamper with ciphertext
        let last = encrypted.len() - 1;
        encrypted[last] ^= 0xFF;
        assert!(decrypt_for(&x25519_secret, &encrypted).is_err());
    }

    #[test]
    fn key_derivation_consistency() {
        let seed = [42u8; 32];
        let kp1 = Keypair::from_seed(seed);
        let kp2 = Keypair::from_seed(seed);
        assert_eq!(kp1.pub_key_bytes(), kp2.pub_key_bytes());

        // Cross-encrypt: encrypt with kp1's pub, decrypt with kp2's secret
        let x25519_pub = pub_key_to_x25519(&kp1.pub_key_bytes()).unwrap();
        let x25519_secret = kp2.x25519_secret();
        let encrypted = encrypt_for(&x25519_pub, b"cross check").unwrap();
        let decrypted = decrypt_for(&x25519_secret, &encrypted).unwrap();
        assert_eq!(decrypted, b"cross check");
    }

    #[test]
    fn wrong_key_fails() {
        let kp1 = Keypair::generate();
        let kp2 = Keypair::generate();
        let x25519_pub1 = pub_key_to_x25519(&kp1.pub_key_bytes()).unwrap();
        let x25519_secret2 = kp2.x25519_secret();

        let encrypted = encrypt_for(&x25519_pub1, b"for kp1 only").unwrap();
        assert!(decrypt_for(&x25519_secret2, &encrypted).is_err());
    }

    #[test]
    fn hex_roundtrip() {
        let data = [0xDE, 0xAD, 0xBE, 0xEF];
        let hex = to_hex(&data);
        assert_eq!(hex, "deadbeef");
        let decoded = from_hex(&hex).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn invalid_data_too_short() {
        let kp = Keypair::generate();
        let secret = kp.x25519_secret();
        assert!(decrypt_for(&secret, &[0u8; 10]).is_err());
    }

    #[test]
    fn pub_key_to_x25519_rejects_invalid_and_weak_keys() {
        // Non-canonical encoding (y = 2^255 - 1 >= p) must return Err, never panic.
        assert!(pub_key_to_x25519(&[0xFF; 32]).is_err());
        // Canonical off-curve y-coordinate must return Err, never panic.
        let mut off_curve = [0u8; 32];
        off_curve[0] = 2;
        assert!(pub_key_to_x25519(&off_curve).is_err());
        // Small-order Ed25519 identity point (0x01, 0, ..., 0) is weak and must be rejected.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(pub_key_to_x25519(&identity).is_err());
        // All-zero key (order 4 point on Edwards curve) is weak and must be rejected.
        assert!(pub_key_to_x25519(&[0u8; 32]).is_err());
    }

    #[test]
    fn non_contributory_x25519_rejected() {
        let kp = Keypair::generate();
        let secret = kp.x25519_secret();
        let zero_pub = X25519PublicKey::from([0u8; 32]);
        assert!(encrypt_for(&zero_pub, b"hello").is_err());

        // Ciphertext with all-zero ephemeral public key must fail contributory check.
        let fake_ct = vec![0u8; 64];
        assert!(decrypt_for(&secret, &fake_ct).is_err());
    }

    #[test]
    fn hkdf_sha256_rfc5869_test_case_1() {
        let ikm = [0x0bu8; 22];
        let salt = from_hex("000102030405060708090a0b0c").unwrap();
        let info = from_hex("f0f1f2f3f4f5f6f7f8f9").unwrap();

        let prk = hkdf_extract(&salt, &ikm);
        assert_eq!(
            to_hex(&*prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );

        let mut okm = [0u8; 42];
        hkdf_expand(&*prk, &info, &mut okm).unwrap();
        assert_eq!(
            to_hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );

        let key32 = hkdf_sha256(&salt, &ikm, &info);
        assert_eq!(&*key32, &okm[..32]);
    }

    #[test]
    fn hkdf_sha256_rfc5869_test_case_2() {
        let ikm: Vec<u8> = (0x00u8..=0x4f).collect();
        let salt: Vec<u8> = (0x60u8..=0xaf).collect();
        let info: Vec<u8> = (0xb0u8..=0xff).collect();

        let prk = hkdf_extract(&salt, &ikm);
        assert_eq!(
            to_hex(&*prk),
            "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"
        );

        let mut okm = [0u8; 82];
        hkdf_expand(&*prk, &info, &mut okm).unwrap();
        assert_eq!(
            to_hex(&okm),
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c\
             59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71\
             cc30c58179ec3e87c14c01d5c1f3434f1d87"
        );
    }

    #[test]
    fn hkdf_sha256_rfc5869_test_case_3() {
        let ikm = [0x0bu8; 22];
        let prk = hkdf_extract(b"", &ikm);
        assert_eq!(
            to_hex(&*prk),
            "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
        );

        let mut okm = [0u8; 42];
        hkdf_expand(&*prk, b"", &mut okm).unwrap();
        assert_eq!(
            to_hex(&okm),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        );

        // Output length > 255 * 32 must fail cleanly.
        let mut too_long = vec![0u8; 255 * 32 + 1];
        assert!(hkdf_expand(&*prk, b"", &mut too_long).is_err());
    }

    #[test]
    fn encrypt_decrypt_for_aad_enforces_aad_info_key_and_integrity() {
        let kp1 = Keypair::generate();
        let kp2 = Keypair::generate();
        let pub1 = pub_key_to_x25519(&kp1.pub_key_bytes()).unwrap();
        let sec1 = kp1.x25519_secret();
        let sec2 = kp2.x25519_secret();

        let info = b"mesh-chat-dek-wrap-v2";
        let aad = b"mesh-id|msg-id|sender|recipient";
        let pt = b"32-byte-symmetric-dek-material!!";

        let ct = encrypt_for_aad(&pub1, info, aad, pt).unwrap();
        assert_eq!(decrypt_for_aad(&sec1, info, aad, &ct).unwrap(), pt);

        // Wrong AAD fails.
        assert!(decrypt_for_aad(&sec1, info, b"wrong-aad", &ct).is_err());
        // Wrong kdf_info fails.
        assert!(decrypt_for_aad(&sec1, b"wrong-info", aad, &ct).is_err());
        // Wrong recipient secret fails.
        assert!(decrypt_for_aad(&sec2, info, aad, &ct).is_err());
        // Tampered ciphertext fails.
        let mut tampered = ct.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(decrypt_for_aad(&sec1, info, aad, &tampered).is_err());
        // Tampered ephemeral pubkey fails (changes DH + HKDF salt).
        let mut tampered_eph = ct.clone();
        tampered_eph[0] ^= 0x01;
        assert!(decrypt_for_aad(&sec1, info, aad, &tampered_eph).is_err());
    }

    #[test]
    fn aead_encrypt_decrypt_enforces_aad() {
        let key = [0x42u8; 32];
        let nonce = [0x24u8; 12];
        let ct = aead_encrypt(&key, &nonce, b"header-aad", b"secret body").unwrap();
        assert_eq!(aead_decrypt(&key, &nonce, b"header-aad", &ct).unwrap(), b"secret body");
        assert!(aead_decrypt(&key, &nonce, b"wrong-aad", &ct).is_err());
    }

    #[test]
    fn safety_number_and_emojis_are_symmetric_deterministic_and_distinct() {
        let a = Keypair::from_seed([0x11; 32]).pub_key_bytes();
        let b = Keypair::from_seed([0x22; 32]).pub_key_bytes();
        let c = Keypair::from_seed([0x33; 32]).pub_key_bytes();

        let num_ab = safety_number(&a, &b);
        let num_ba = safety_number(&b, &a);
        assert_eq!(num_ab, num_ba, "safety_number must be order-independent");
        assert_eq!(num_ab, safety_number(&a, &b), "safety_number must be deterministic");

        // 6 space-separated 5-digit groups = 35 ASCII chars total.
        let groups: Vec<&str> = num_ab.split(' ').collect();
        assert_eq!(groups.len(), 6);
        for g in &groups {
            assert_eq!(g.len(), 5);
            assert!(g.bytes().all(|ch| ch.is_ascii_digit()));
        }

        let num_ac = safety_number(&a, &c);
        assert_ne!(num_ab, num_ac, "distinct key pairs must produce distinct safety numbers");

        let emojis_ab = safety_emojis(&a, &b);
        let emojis_ba = safety_emojis(&b, &a);
        assert_eq!(emojis_ab, emojis_ba, "safety_emojis must be order-independent");
        assert_eq!(emojis_ab, safety_emojis(&a, &b));
        assert_ne!(emojis_ab, safety_emojis(&a, &c));

        // Verify all 64 table entries are unique.
        let unique: std::collections::HashSet<&str> = SAS_EMOJIS.iter().copied().collect();
        assert_eq!(unique.len(), 64);
    }

    #[test]
    fn pbkdf2_hmac_sha256_matches_official_test_vectors() {
        // Standard RFC 6070 / PBKDF2-HMAC-SHA256 test vectors (dkLen = 32):
        let dk1 = pbkdf2_hmac_sha256(b"password", b"salt", 1);
        assert_eq!(
            to_hex(&*dk1),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        // c = 1 must also match HMAC-SHA256(password, salt || INT(1)).
        let mut salt_one = b"salt".to_vec();
        salt_one.extend_from_slice(&1u32.to_be_bytes());
        assert_eq!(&*dk1, &*hmac_sha256(b"password", &salt_one));

        let dk2 = pbkdf2_hmac_sha256(b"password", b"salt", 2);
        assert_eq!(
            to_hex(&*dk2),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );

        let dk4096 = pbkdf2_hmac_sha256(b"password", b"salt", 4096);
        assert_eq!(
            to_hex(&*dk4096),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );

        // Long password (> 64-byte SHA-256 block size tests key hashing branch) & long salt:
        let dk_long = pbkdf2_hmac_sha256(
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
        );
        assert_eq!(
            to_hex(&*dk_long),
            "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1"
        );

        // Password longer than SHA-256 block (64 bytes): verify consistency against hmac_sha256.
        let long_pw = [0xABu8; 80];
        let dk_over_block = pbkdf2_hmac_sha256(&long_pw, b"salt", 1);
        assert_eq!(&*dk_over_block, &*hmac_sha256(&long_pw, &salt_one));
    }
}
