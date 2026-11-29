//! Versioned, authenticated `MKS1` encrypted keystore for identity seeds.
//!
//! Binary layout (85 bytes total):
//! - `[0..4]`   `MAGIC = b"MKS1"`
//! - `[4]`      `VERSION = 1u8`
//! - `[5..9]`   `iterations: u32` (big-endian; default `600_000`, reject `< 1_000`)
//! - `[9..25]`  `salt: [u8; 16]` (random CSPRNG bytes)
//! - `[25..37]` `nonce: [u8; 12]` (random CSPRNG bytes)
//! - `[37..85]` `ciphertext: [u8; 48]` (32-byte seed + 16-byte Poly1305 tag via
//!   ChaCha20-Poly1305 with `AAD = data[..25]`, i.e., `MAGIC || VERSION || iterations || salt`)

use std::io::{self, Error, ErrorKind, Write};
use std::path::Path;

use rand::RngCore;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto;
use crate::error::{MeshError, Result};

/// 4-byte magic prefix for versioned encrypted mesh identity keystores.
pub const KEYSTORE_MAGIC: &[u8; 4] = b"MKS1";
/// Current keystore format version.
pub const KEYSTORE_VERSION: u8 = 1;
/// OWASP-aligned default PBKDF2-HMAC-SHA256 iteration count.
pub const DEFAULT_PBKDF2_ITERS: u32 = 600_000;
/// Minimum iteration count accepted on encode/decode.
pub const MIN_PBKDF2_ITERS: u32 = 1_000;
/// Environment variable carrying the keystore unlock/backup passphrase (never CLI argv).
pub const KEY_PASSPHRASE_ENV: &str = "MESH_KEY_PASSPHRASE";

const HEADER_AAD_LEN: usize = 4 + 1 + 4 + 16; // 25 bytes
const NONCE_LEN: usize = 12;
const CIPHERTEXT_LEN: usize = 32 + 16; // 48 bytes
/// Exact encoded byte length of an `MKS1` encrypted identity keystore.
pub const KEYSTORE_LEN: usize = HEADER_AAD_LEN + NONCE_LEN + CIPHERTEXT_LEN; // 85 bytes

/// Returns `true` if `data` starts with the `MKS1` encrypted keystore magic header.
pub fn is_encrypted_keystore(data: &[u8]) -> bool {
    data.starts_with(KEYSTORE_MAGIC)
}

/// Read the optional non-empty keystore passphrase from [`KEY_PASSPHRASE_ENV`].
pub fn passphrase_from_env() -> Option<Zeroizing<String>> {
    std::env::var(KEY_PASSPHRASE_ENV)
        .ok()
        .filter(|s| !s.is_empty())
        .map(Zeroizing::new)
}

/// Encrypt a 32-byte identity seed into the authenticated `MKS1` binary format.
pub fn encrypt_identity_seed(
    seed: &[u8; 32],
    passphrase: &str,
    iterations: u32,
) -> Result<Vec<u8>> {
    if passphrase.is_empty() {
        return Err(MeshError::InvalidInput(
            "keystore passphrase must not be empty".into(),
        ));
    }
    if iterations < MIN_PBKDF2_ITERS {
        return Err(MeshError::InvalidInput(format!(
            "PBKDF2 iterations {iterations} below minimum {MIN_PBKDF2_ITERS}"
        )));
    }

    let mut salt = [0u8; 16];
    let mut nonce = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut nonce);

    let mut out = Vec::with_capacity(KEYSTORE_LEN);
    out.extend_from_slice(KEYSTORE_MAGIC);
    out.push(KEYSTORE_VERSION);
    out.extend_from_slice(&iterations.to_be_bytes());
    out.extend_from_slice(&salt);
    debug_assert_eq!(out.len(), HEADER_AAD_LEN);

    let key = crypto::pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, iterations);
    let ciphertext = crypto::aead_encrypt(&key, &nonce, &out[..HEADER_AAD_LEN], seed)
        .map_err(|_| MeshError::Transport("keystore encryption failed".into()))?;
    debug_assert_eq!(ciphertext.len(), CIPHERTEXT_LEN);

    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt an `MKS1` encrypted keystore payload into a zeroizing 32-byte seed.
pub fn decrypt_identity_seed(data: &[u8], passphrase: &str) -> Result<Zeroizing<[u8; 32]>> {
    if passphrase.is_empty() {
        return Err(MeshError::InvalidInput(
            "keystore passphrase must not be empty".into(),
        ));
    }
    if data.len() != KEYSTORE_LEN || !is_encrypted_keystore(data) {
        return Err(MeshError::InvalidInput(
            "invalid MKS1 keystore header or length".into(),
        ));
    }
    let version = data[4];
    if version != KEYSTORE_VERSION {
        return Err(MeshError::InvalidInput(format!(
            "unsupported MKS1 keystore version {version}"
        )));
    }
    let iterations = u32::from_be_bytes([data[5], data[6], data[7], data[8]]);
    if iterations < MIN_PBKDF2_ITERS {
        return Err(MeshError::InvalidInput(format!(
            "keystore PBKDF2 iterations {iterations} below minimum {MIN_PBKDF2_ITERS}"
        )));
    }
    let salt = &data[9..HEADER_AAD_LEN];
    let nonce: [u8; NONCE_LEN] = data[HEADER_AAD_LEN..HEADER_AAD_LEN + NONCE_LEN]
        .try_into()
        .map_err(|_| MeshError::InvalidInput("invalid keystore nonce".into()))?;
    let ciphertext = &data[HEADER_AAD_LEN + NONCE_LEN..];

    let key = crypto::pbkdf2_hmac_sha256(passphrase.as_bytes(), salt, iterations);
    let mut plaintext = crypto::aead_decrypt(&key, &nonce, &data[..HEADER_AAD_LEN], ciphertext)
        .map_err(|_| {
            MeshError::Unauthorized("keystore decryption failed (wrong passphrase or tampered file)".into())
        })?;
    if plaintext.len() != 32 {
        plaintext.zeroize();
        return Err(MeshError::InvalidInput(
            "decrypted keystore seed has invalid length".into(),
        ));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&plaintext);
    plaintext.zeroize();
    Ok(seed)
}

/// Atomically write bytes to `out_path` with `0o600` permissions (and `0o700` parent dir) on Unix.
pub fn write_private_atomic(out_path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(dir) = out_path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }

    let mut tmp_name = out_path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(format!(".{:016x}.tmp", rand::random::<u64>()));
    let tmp = out_path.with_file_name(tmp_name);

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = options.open(&tmp).and_then(|mut file| {
        file.write_all(data)?;
        file.sync_all()
    });
    let result = result.and_then(|()| std::fs::rename(&tmp, out_path));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Encrypt `seed` with [`DEFAULT_PBKDF2_ITERS`] and atomically write an `MKS1`
/// backup file to `out_path` with `0o600` permissions on Unix.
pub fn export_identity_backup(
    seed: &[u8; 32],
    out_path: &Path,
    passphrase: &str,
) -> io::Result<()> {
    export_identity_backup_with_iters(seed, out_path, passphrase, DEFAULT_PBKDF2_ITERS)
}

/// Encrypt `seed` with explicit `iterations` and atomically write an `MKS1`
/// backup file to `out_path` with `0o600` permissions on Unix.
pub fn export_identity_backup_with_iters(
    seed: &[u8; 32],
    out_path: &Path,
    passphrase: &str,
    iterations: u32,
) -> io::Result<()> {
    let encoded = encrypt_identity_seed(seed, passphrase, iterations)
        .map_err(|e| Error::new(ErrorKind::InvalidInput, e.to_string()))?;
    write_private_atomic(out_path, &encoded)
}

/// Read and decrypt an `MKS1` encrypted identity backup file from `in_path`.
pub fn import_identity_backup(in_path: &Path, passphrase: &str) -> io::Result<Zeroizing<[u8; 32]>> {
    let mut bytes = std::fs::read(in_path)?;
    let result = decrypt_identity_seed(&bytes, passphrase)
        .map_err(|e| Error::new(ErrorKind::InvalidData, format!("{}: {e}", in_path.display())));
    bytes.zeroize();
    result
}

/// Load either a raw 32-byte `identity.key` OR an `MKS1` encrypted keystore from `path`.
///
/// If the file is an `MKS1` encrypted keystore and `passphrase` is `None` (or empty),
/// returns `ErrorKind::InvalidData` clearly stating that `MESH_KEY_PASSPHRASE` is required.
pub fn load_identity_flexible(
    path: &Path,
    passphrase: Option<&str>,
) -> io::Result<Zeroizing<[u8; 32]>> {
    let mut bytes = std::fs::read(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                tracing::warn!(
                    "identity file {} has overly permissive permissions {:o}; expected 0600",
                    path.display(),
                    mode & 0o777
                );
            }
        }
    }

    if is_encrypted_keystore(&bytes) {
        let Some(pass) = passphrase.filter(|s| !s.is_empty()) else {
            bytes.zeroize();
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!(
                    "identity file {} is an MKS1 encrypted keystore; set {KEY_PASSPHRASE_ENV} to unlock it",
                    path.display()
                ),
            ));
        };
        let res = decrypt_identity_seed(&bytes, pass)
            .map_err(|e| Error::new(ErrorKind::InvalidData, format!("{}: {e}", path.display())));
        bytes.zeroize();
        return res;
    }

    let result = <[u8; 32]>::try_from(bytes.as_slice())
        .map(Zeroizing::new)
        .map_err(|_| {
            Error::new(
                ErrorKind::InvalidData,
                format!(
                    "identity file {} must be a 32-byte raw key or an MKS1 encrypted keystore, found {} bytes",
                    path.display(),
                    bytes.len()
                ),
            )
        });
    bytes.zeroize();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "mesh-node-keystore-{}-{}-{name}",
            std::process::id(),
            rand::random::<u64>()
        ))
    }

    #[test]
    fn mks1_encrypt_decrypt_roundtrip_and_tamper_detection() {
        let seed = [0x5Au8; 32];
        let encoded = encrypt_identity_seed(&seed, "correct-horse-battery-staple", 1_000).unwrap();
        assert_eq!(encoded.len(), KEYSTORE_LEN);
        assert!(is_encrypted_keystore(&encoded));
        assert!(!is_encrypted_keystore(&seed));

        let decrypted = decrypt_identity_seed(&encoded, "correct-horse-battery-staple").unwrap();
        assert_eq!(*decrypted, seed);

        // Wrong passphrase must fail.
        assert!(decrypt_identity_seed(&encoded, "wrong-passphrase").is_err());

        // Tampered header/AAD (iterations byte or salt byte) must fail AEAD check.
        let mut bad_iters = encoded.clone();
        bad_iters[8] ^= 0x01;
        assert!(decrypt_identity_seed(&bad_iters, "correct-horse-battery-staple").is_err());

        let mut bad_salt = encoded.clone();
        bad_salt[10] ^= 0x80;
        assert!(decrypt_identity_seed(&bad_salt, "correct-horse-battery-staple").is_err());

        // Tampered nonce or ciphertext must fail.
        let mut bad_nonce = encoded.clone();
        bad_nonce[26] ^= 0x01;
        assert!(decrypt_identity_seed(&bad_nonce, "correct-horse-battery-staple").is_err());

        let mut bad_ct = encoded.clone();
        bad_ct[KEYSTORE_LEN - 1] ^= 0x01;
        assert!(decrypt_identity_seed(&bad_ct, "correct-horse-battery-staple").is_err());

        // Low iterations rejected on encode and decode.
        assert!(encrypt_identity_seed(&seed, "pass", 0).is_err());
        assert!(encrypt_identity_seed(&seed, "pass", MIN_PBKDF2_ITERS - 1).is_err());
        let mut low_iters = encoded.clone();
        low_iters[5..9].copy_from_slice(&500u32.to_be_bytes());
        assert!(decrypt_identity_seed(&low_iters, "correct-horse-battery-staple").is_err());
    }

    #[test]
    fn export_import_and_flexible_load_raw_and_mks1() {
        let dir = temp_path("dir");
        let backup_path = dir.join("backup.mks1");
        let raw_path = dir.join("identity.key");
        let seed = [0xA5u8; 32];

        // Export with fast test iterations, then verify import & flexible load.
        export_identity_backup_with_iters(&seed, &backup_path, "s3cr3t!", 1_000).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&backup_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let imported = import_identity_backup(&backup_path, "s3cr3t!").unwrap();
        assert_eq!(*imported, seed);
        assert!(import_identity_backup(&backup_path, "wrong").is_err());

        // load_identity_flexible on MKS1 without passphrase gives clear MESH_KEY_PASSPHRASE error.
        let err = load_identity_flexible(&backup_path, None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert!(err.to_string().contains(KEY_PASSPHRASE_ENV));

        // load_identity_flexible on MKS1 with passphrase succeeds.
        let loaded_mks1 = load_identity_flexible(&backup_path, Some("s3cr3t!")).unwrap();
        assert_eq!(*loaded_mks1, seed);

        // load_identity_flexible on raw 32-byte identity.key succeeds without passphrase.
        write_private_atomic(&raw_path, &seed).unwrap();
        let loaded_raw = load_identity_flexible(&raw_path, None).unwrap();
        assert_eq!(*loaded_raw, seed);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
