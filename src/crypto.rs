use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use ed25519_dalek::SigningKey;
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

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

    pub fn from_seed(seed: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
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
        let hash = Sha512::digest(self.signing_key.to_bytes());
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&hash[..32]);
        secret[0] &= 248;
        secret[31] &= 127;
        secret[31] |= 64;
        StaticSecret::from(secret)
    }
}

pub fn verify(pub_key: &[u8; 32], data: &[u8], sig: &[u8; 64]) -> bool {
    let Ok(verifying_key) = ed25519_dalek::VerifyingKey::from_bytes(pub_key) else {
        return false;
    };
    let signature = ed25519_dalek::Signature::from_bytes(sig);
    use ed25519_dalek::Verifier;
    verifying_key.verify(data, &signature).is_ok()
}

/// Convert Ed25519 public key to X25519 public key.
/// Decompresses Edwards point, converts to Montgomery form.
pub fn pub_key_to_x25519(ed25519_pub: &[u8; 32]) -> X25519PublicKey {
    use curve25519_dalek::edwards::CompressedEdwardsY;
    let compressed = CompressedEdwardsY(*ed25519_pub);
    let point = compressed
        .decompress()
        .expect("invalid Ed25519 public key");
    let montgomery = point.to_montgomery();
    X25519PublicKey::from(montgomery.to_bytes())
}

/// ECIES: ephemeral X25519 DH + SHA-256 KDF + ChaCha20-Poly1305.
/// Output: [32-byte ephemeral pub][12-byte nonce][ciphertext + 16-byte tag]
pub fn encrypt_for(recipient_x25519_pub: &X25519PublicKey, plaintext: &[u8]) -> Vec<u8> {
    let ephemeral_secret = x25519_dalek::EphemeralSecret::random_from_rng(rand::rngs::OsRng);
    let ephemeral_public = X25519PublicKey::from(&ephemeral_secret);

    let shared_secret = ephemeral_secret.diffie_hellman(recipient_x25519_pub);
    let key = Sha256::digest(shared_secret.as_bytes());

    let cipher = ChaCha20Poly1305::new_from_slice(&key).unwrap();
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = chacha20poly1305::Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher.encrypt(nonce, plaintext).expect("encryption failed");

    let mut output = Vec::with_capacity(32 + 12 + ciphertext.len());
    output.extend_from_slice(ephemeral_public.as_bytes());
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(&ciphertext);
    output
}

/// Decrypt ECIES ciphertext using our X25519 secret.
pub fn decrypt_for(
    our_x25519_secret: &StaticSecret,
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
    let key = Sha256::digest(shared_secret.as_bytes());

    let cipher = ChaCha20Poly1305::new_from_slice(&key).unwrap();
    let nonce = chacha20poly1305::Nonce::from_slice(&nonce_bytes);
    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| CryptoError::DecryptionFailed)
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
        let x25519_pub = pub_key_to_x25519(&kp.pub_key_bytes());

        let plaintext = b"secret message";
        let encrypted = encrypt_for(&x25519_pub, plaintext);
        let decrypted = decrypt_for(&x25519_secret, &encrypted).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let kp = Keypair::generate();
        let x25519_secret = kp.x25519_secret();
        let x25519_pub = pub_key_to_x25519(&kp.pub_key_bytes());

        let mut encrypted = encrypt_for(&x25519_pub, b"secret");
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
        let x25519_pub = pub_key_to_x25519(&kp1.pub_key_bytes());
        let x25519_secret = kp2.x25519_secret();
        let encrypted = encrypt_for(&x25519_pub, b"cross check");
        let decrypted = decrypt_for(&x25519_secret, &encrypted).unwrap();
        assert_eq!(decrypted, b"cross check");
    }

    #[test]
    fn wrong_key_fails() {
        let kp1 = Keypair::generate();
        let kp2 = Keypair::generate();
        let x25519_pub1 = pub_key_to_x25519(&kp1.pub_key_bytes());
        let x25519_secret2 = kp2.x25519_secret();

        let encrypted = encrypt_for(&x25519_pub1, b"for kp1 only");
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
}
