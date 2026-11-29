use mesh_node::netcfg::{DiscoverySettings, RelaySettings};
use serde::{Deserialize, Serialize};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatConfig {
    pub nick: String,
    /// Seed peers to bootstrap from: node tickets (`endpoint…`) or bare NodeIds.
    #[serde(default)]
    pub seed_peers: Vec<String>,
    /// Optional pinned mesh founder public key (64-char hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub founder_pub_key: Option<String>,
    #[serde(default)]
    pub wan_mode: bool,
    /// Whether peers must be invited/approved to join (default `true`).
    #[serde(default = "default_true")]
    pub require_invitation: bool,
    /// Emit terminal BEL on `@mention` or incoming DM (default `true`).
    #[serde(default = "default_true")]
    pub notifications: bool,
    /// 64-char lowercase hex public keys verified via `/verify`.
    #[serde(default)]
    pub verified_peers: Vec<String>,
    /// `[relay]` table: which relays to use (+ optional access token).
    #[serde(default)]
    pub relay: RelaySettings,
    /// `[discovery]` table: address lookup + mDNS.
    #[serde(default)]
    pub discovery: DiscoverySettings,
}

impl Default for ChatConfig {
    fn default() -> Self {
        Self {
            nick: String::new(),
            seed_peers: Vec::new(),
            founder_pub_key: None,
            wan_mode: false,
            require_invitation: true,
            notifications: true,
            verified_peers: Vec::new(),
            relay: RelaySettings::default(),
            discovery: DiscoverySettings::default(),
        }
    }
}

/// Validate a `--profile` name: 1..=64 ASCII alphanumeric, `-`, or `_` characters;
/// rejects path separators, `..`, and control characters.
pub fn validate_profile_name(profile: &str) -> Result<(), String> {
    if profile.is_empty() || profile.len() > 64 {
        return Err("profile name must be 1..=64 characters".into());
    }
    if profile.contains("..") || profile.contains('/') || profile.contains('\\') {
        return Err(format!("invalid profile name '{profile}': path traversal not allowed"));
    }
    if !profile
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!(
            "invalid profile name '{profile}': only ASCII letters, digits, '-' and '_' are allowed"
        ));
    }
    Ok(())
}

/// Resolve the data directory for `profile`, respecting `--config-dir` and
/// preserving legacy `~/.config/mesh-chat` when it already exists.
pub fn resolve_profile_dir(
    config_dir_override: Option<&Path>,
    profile: &str,
) -> Result<PathBuf, String> {
    validate_profile_name(profile)?;
    let base_dir = match config_dir_override {
        Some(dir) => dir.to_path_buf(),
        None => {
            let legacy = dirs::home_dir().map(|h| h.join(".config").join("mesh-chat"));
            if let Some(legacy_dir) = legacy.filter(|p| p.exists()) {
                legacy_dir
            } else {
                dirs::config_dir()
                    .or_else(|| dirs::home_dir().map(|h| h.join(".config")))
                    .expect("no home or config directory")
                    .join("mesh-chat")
            }
        }
    };
    if profile == "default" {
        Ok(base_dir)
    } else {
        Ok(base_dir.join("profiles").join(profile))
    }
}

pub fn config_dir() -> PathBuf {
    resolve_profile_dir(None, "default").expect("default profile name is always valid")
}

/// Create `dir` (and parents) and harden its permissions to `0700` on Unix.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Load `identity.key` in `dir`, creating a random one (`0600` on Unix) only if the
/// file does not exist. Any other read error, or a file that is not exactly 32
/// bytes, is an error and the file is left untouched: replacing it would
/// silently lose the user's identity.
pub fn load_or_create_identity_in(dir: &Path) -> Result<[u8; 32], String> {
    let _ = ensure_private_dir(dir);
    load_or_create_identity_at(&dir.join("identity.key"))
}

fn load_or_create_identity_at(path: &Path) -> Result<[u8; 32], String> {
    mesh_node::netcfg::load_or_create_identity(path).map_err(|e| match e.kind() {
        // Already names the file.
        io::ErrorKind::InvalidData => e.to_string(),
        _ => format!("{}: {e}", path.display()),
    })
}

/// Parse config.toml. The error is "line N: message" and never echoes the
/// source text (which could be the `auth_token` line or a multiline token).
pub fn parse_config(data: &str) -> Result<ChatConfig, String> {
    toml::from_str(data).map_err(|e: toml::de::Error| {
        let Some(span) = e.span() else {
            if data.contains("auth_token") {
                return "invalid configuration (details redacted)".to_string();
            }
            return e.message().to_string();
        };
        let start = span.start.min(data.len());
        let line_no = data[..start].matches('\n').count() + 1;

        // Track whether the error falls inside `[relay]` or on/after an
        // `auth_token` line before the next `[table]` header. Never risk
        // echoing any part of a single-line or multiline auth_token.
        let mut in_relay = false;
        let mut after_auth_token = false;
        for (idx, line) in data.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with('[') && !trimmed.starts_with("[[") {
                in_relay = trimmed == "[relay]";
                after_auth_token = false;
            }
            if trimmed.contains("auth_token") {
                after_auth_token = true;
            }
            if idx + 1 >= line_no {
                break;
            }
        }

        if after_auth_token {
            format!("line {line_no}: invalid auth_token value")
        } else if in_relay {
            format!("line {line_no}: invalid [relay] configuration")
        } else {
            format!("line {line_no}: {}", e.message().trim())
        }
    })
}

/// `Ok(None)`: no config yet (run setup). `Err`: the file exists but is
/// unreadable or invalid; the caller must show it and must not overwrite it.
pub fn load_config_in(dir: &Path) -> Result<Option<ChatConfig>, String> {
    let path = dir.join("config.toml");
    let data = match std::fs::read_to_string(&path) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    parse_config(&data)
        .map(Some)
        .map_err(|e| format!("{}: {e}", path.display()))
}

pub fn save_config_in(dir: &Path, config: &ChatConfig) -> std::io::Result<()> {
    save_config_to(&dir.join("config.toml"), config)
}

fn save_config_to(path: &Path, config: &ChatConfig) -> io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        ensure_private_dir(dir)?;
    }
    let data = toml::to_string_pretty(config).map_err(io::Error::other)?;
    write_private_replace(path, data.as_bytes())
}

/// Replace `path` with `data` without a window where it is world-readable or
/// truncated: write a sibling temp file with a random suffix created `0600` on
/// Unix (it may hold the relay token), then rename it over `path`. On error
/// `path` is untouched.
fn write_private_replace(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(format!(".{:016x}.tmp", rand::random::<u64>()));
    let tmp = path.with_file_name(tmp_name);
    write_private_replace_with_tmp(path, &tmp, data)
}

fn write_private_replace_with_tmp(path: &Path, tmp: &Path, data: &[u8]) -> io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = options.open(tmp).and_then(|mut file| {
        file.write_all(data)?;
        file.sync_all()
    });
    let result = result.and_then(|()| std::fs::rename(tmp, path));
    if result.is_err() {
        let _ = std::fs::remove_file(tmp);
    }
    result
}

// ── Fallback bootstrap cache (`known_peers.toml`, max 8 peers, 0600) ──

pub const MAX_KNOWN_PEERS: usize = 8;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownPeersFile {
    #[serde(default)]
    pub peers: Vec<String>,
}

/// Load recently seen alive peer NodeIds/tickets from `known_peers.toml` in `dir`.
/// Missing or unreadable files return an empty list without blocking startup.
pub fn load_known_peers_in(dir: &Path) -> Vec<String> {
    load_known_peers_from(&dir.join("known_peers.toml"))
}

fn load_known_peers_from(path: &Path) -> Vec<String> {
    let Ok(data) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    toml::from_str::<KnownPeersFile>(&data)
        .map(|f| f.peers.into_iter().take(MAX_KNOWN_PEERS).collect())
        .unwrap_or_default()
}

/// Atomically persist up to [`MAX_KNOWN_PEERS`] recently seen peer IDs/tickets
/// to `known_peers.toml` (`0o600` on Unix) in `dir`.
pub fn save_known_peers_in(dir: &Path, peers: &[String]) -> io::Result<()> {
    save_known_peers_to(&dir.join("known_peers.toml"), peers)
}

fn save_known_peers_to(path: &Path, peers: &[String]) -> io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        ensure_private_dir(dir)?;
    }
    let mut deduped = Vec::with_capacity(peers.len().min(MAX_KNOWN_PEERS));
    for p in peers {
        let trimmed = p.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !deduped.iter().any(|existing| existing == trimmed) {
            deduped.push(trimmed.to_string());
            if deduped.len() >= MAX_KNOWN_PEERS {
                break;
            }
        }
    }
    let file = KnownPeersFile { peers: deduped };
    let data = toml::to_string_pretty(&file).map_err(io::Error::other)?;
    write_private_replace(path, data.as_bytes())
}

// ── Chat history persistence (MCH2 encrypted at rest) ──────────────

const HISTORY_MAGIC: &[u8; 4] = b"MCH2";
const HISTORY_SALT: &[u8] = b"mesh-chat-history-salt-v2";
const HISTORY_INFO: &[u8] = b"mesh-chat-history-v2";
const MAX_HISTORY_FILE_BYTES: u64 = 8 * 1024 * 1024;
const COMPACT_KEEP_MESSAGES: usize = 5_000;
const MAX_HISTORY_FRAME_LEN: usize = 256 * 1024;

mod serde_opt_sig64 {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(val: &Option<[u8; 64]>, s: S) -> Result<S::Ok, S::Error> {
        val.map(|b| b.to_vec()).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 64]>, D::Error> {
        let opt = Option::<Vec<u8>>::deserialize(d)?;
        match opt {
            None => Ok(None),
            Some(v) => {
                let arr: [u8; 64] = v
                    .try_into()
                    .map_err(|_| serde::de::Error::custom("author_sig must be 64 bytes"))?;
                Ok(Some(arr))
            }
        }
    }
}

/// Legacy plaintext on-disk format (original v1, before `dm_target_nick`).
#[derive(Deserialize)]
struct LegacyStoredMsgV1 {
    sender_nick: String,
    sender_pub_key: [u8; 32],
    is_self: bool,
    is_dm: bool,
    is_system: bool,
    text: String,
    timestamp_ms: u64,
}

/// Legacy plaintext on-disk format (Wave 1, with `dm_target_nick`).
#[derive(Deserialize)]
struct LegacyStoredMsgV1WithTarget {
    sender_nick: String,
    sender_pub_key: [u8; 32],
    is_self: bool,
    is_dm: bool,
    is_system: bool,
    text: String,
    timestamp_ms: u64,
    #[serde(default)]
    dm_target_nick: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StoredChannel {
    Broadcast,
    Room(String),
    Direct {
        peer_id: Option<[u8; 32]>,
        peer_nick: Option<String>,
    },
}

/// Encrypted on-disk message format (v2, inside `MCH2` ChaCha20-Poly1305 frames).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMsgV2 {
    pub msg_id: [u8; 16],
    pub sender_nick: String,
    pub sender_pub_key: [u8; 32],
    pub is_self: bool,
    pub is_system: bool,
    pub channel: StoredChannel,
    pub text: String,
    pub timestamp_ms: u64,
    #[serde(with = "serde_opt_sig64")]
    pub author_sig: Option<[u8; 64]>,
}

fn derive_history_key(keypair_seed: &[u8; 32]) -> zeroize::Zeroizing<[u8; 32]> {
    mesh_node::crypto::hkdf_sha256(HISTORY_SALT, keypair_seed, HISTORY_INFO)
}

fn synthetic_legacy_msg_id(
    sender_pub_key: &[u8; 32],
    timestamp_ms: u64,
    is_dm: bool,
    is_system: bool,
    is_self: bool,
    text: &str,
) -> [u8; 16] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"mesh-chat-legacy-v1:");
    h.update(sender_pub_key);
    h.update(timestamp_ms.to_be_bytes());
    h.update([is_dm as u8, is_system as u8, is_self as u8]);
    h.update(text.as_bytes());
    let digest = h.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id
}

fn encode_mch2_frame(key: &[u8; 32], msg: &StoredMsgV2) -> io::Result<Vec<u8>> {
    use rand::RngCore;
    let plaintext = bincode::serialize(msg).map_err(io::Error::other)?;
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ciphertext = mesh_node::crypto::aead_encrypt(key, &nonce, HISTORY_MAGIC, &plaintext)
        .map_err(|_| io::Error::other("history encryption failed"))?;
    let frame_len = 12usize
        .checked_add(ciphertext.len())
        .ok_or_else(|| io::Error::other("history frame overflow"))?;
    if frame_len > MAX_HISTORY_FRAME_LEN {
        return Err(io::Error::other("history frame exceeds maximum size"));
    }
    let mut out = Vec::with_capacity(4 + frame_len);
    out.extend_from_slice(&(frame_len as u32).to_be_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn write_encrypted_history(
    path: &Path,
    keypair_seed: &[u8; 32],
    msgs: &[StoredMsgV2],
) -> io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        ensure_private_dir(dir)?;
    }
    let key = derive_history_key(keypair_seed);
    let mut buf = Vec::with_capacity(4 + msgs.len() * 128);
    buf.extend_from_slice(HISTORY_MAGIC);
    for msg in msgs {
        let frame = encode_mch2_frame(&key, msg)?;
        buf.extend_from_slice(&frame);
    }
    write_private_replace(path, &buf)
}

fn parse_legacy_plaintext_history(data: &[u8]) -> Vec<StoredMsgV2> {
    use bincode::Options;
    let mut msgs = Vec::new();
    let mut cursor = data;
    while cursor.len() >= 4 {
        let len = u32::from_be_bytes([cursor[0], cursor[1], cursor[2], cursor[3]]) as usize;
        cursor = &cursor[4..];
        if len > MAX_HISTORY_FRAME_LEN || cursor.len() < len {
            break;
        }
        let record = &cursor[..len];
        let opts = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .reject_trailing_bytes()
            .with_limit(MAX_HISTORY_FRAME_LEN as u64);
        if let Ok(v1) = opts.deserialize::<LegacyStoredMsgV1WithTarget>(record) {
            let msg_id = synthetic_legacy_msg_id(
                &v1.sender_pub_key,
                v1.timestamp_ms,
                v1.is_dm,
                v1.is_system,
                v1.is_self,
                &v1.text,
            );
            let channel = if v1.is_dm {
                StoredChannel::Direct {
                    peer_id: None,
                    peer_nick: v1.dm_target_nick,
                }
            } else {
                StoredChannel::Broadcast
            };
            msgs.push(StoredMsgV2 {
                msg_id,
                sender_nick: v1.sender_nick,
                sender_pub_key: v1.sender_pub_key,
                is_self: v1.is_self,
                is_system: v1.is_system,
                channel,
                text: v1.text,
                timestamp_ms: v1.timestamp_ms,
                author_sig: None,
            });
        } else if let Ok(v1) = opts.deserialize::<LegacyStoredMsgV1>(record) {
            let msg_id = synthetic_legacy_msg_id(
                &v1.sender_pub_key,
                v1.timestamp_ms,
                v1.is_dm,
                v1.is_system,
                v1.is_self,
                &v1.text,
            );
            let channel = if v1.is_dm {
                StoredChannel::Direct {
                    peer_id: None,
                    peer_nick: None,
                }
            } else {
                StoredChannel::Broadcast
            };
            msgs.push(StoredMsgV2 {
                msg_id,
                sender_nick: v1.sender_nick,
                sender_pub_key: v1.sender_pub_key,
                is_self: v1.is_self,
                is_system: v1.is_system,
                channel,
                text: v1.text,
                timestamp_ms: v1.timestamp_ms,
                author_sig: None,
            });
        }
        cursor = &cursor[len..];
    }
    msgs
}

/// Load encrypted `MCH2` history from `dir/history.bin` (or migrate legacy plaintext v1 history atomically).
/// Returns an `Err` if the file is `MCH2` encrypted with a different key or tampered.
pub fn try_load_history_in(dir: &Path, keypair_seed: &[u8; 32]) -> Result<Vec<StoredMsgV2>, String> {
    try_load_history_from(&dir.join("history.bin"), keypair_seed)
}

fn try_load_history_from(
    path: &Path,
    keypair_seed: &[u8; 32],
) -> Result<Vec<StoredMsgV2>, String> {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    if data.is_empty() {
        return Ok(Vec::new());
    }

    if data.starts_with(HISTORY_MAGIC) {
        use bincode::Options;
        let key = derive_history_key(keypair_seed);
        let mut msgs = Vec::new();
        let mut cursor = &data[HISTORY_MAGIC.len()..];
        while cursor.len() >= 4 {
            let frame_len =
                u32::from_be_bytes([cursor[0], cursor[1], cursor[2], cursor[3]]) as usize;
            cursor = &cursor[4..];
            if !(28..=MAX_HISTORY_FRAME_LEN).contains(&frame_len) {
                return Err("corrupted history frame header".into());
            }
            if cursor.len() < frame_len {
                // Truncated tail from an interrupted append: skip safely.
                break;
            }
            let frame = &cursor[..frame_len];
            let nonce: [u8; 12] = frame[..12].try_into().unwrap();
            let ciphertext = &frame[12..];
            let plaintext =
                mesh_node::crypto::aead_decrypt(&key, &nonce, HISTORY_MAGIC, ciphertext).map_err(
                    |_| "history decryption failed (wrong identity key or tampered file)".to_string(),
                )?;
            let msg: StoredMsgV2 = bincode::DefaultOptions::new()
                .with_fixint_encoding()
                .reject_trailing_bytes()
                .with_limit(MAX_HISTORY_FRAME_LEN as u64)
                .deserialize(&plaintext)
                .map_err(|e| format!("corrupted history record: {e}"))?;
            msgs.push(msg);
            cursor = &cursor[frame_len..];
        }
        Ok(msgs)
    } else {
        // Legacy plaintext v1 history.bin: parse, upgrade to StoredMsgV2, and
        // atomically rewrite on disk in encrypted MCH2 format.
        let migrated = parse_legacy_plaintext_history(&data);
        write_encrypted_history(path, keypair_seed, &migrated)
            .map_err(|e| format!("failed to migrate legacy history: {e}"))?;
        Ok(migrated)
    }
}

pub fn append_history_in(dir: &Path, keypair_seed: &[u8; 32], msg: &StoredMsgV2) {
    if let Err(e) = append_history_to_with_cap(
        &dir.join("history.bin"),
        keypair_seed,
        msg,
        MAX_HISTORY_FILE_BYTES,
        COMPACT_KEEP_MESSAGES,
    ) {
        tracing::warn!("Failed to append encrypted chat history: {e}");
    }
}

fn append_history_to_with_cap(
    path: &Path,
    keypair_seed: &[u8; 32],
    msg: &StoredMsgV2,
    max_file_bytes: u64,
    keep_messages: usize,
) -> io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        ensure_private_dir(dir)?;
    }

    let existing_len = match std::fs::metadata(path) {
        Ok(meta) => Some(meta.len()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };

    // If file already exceeds cap, compact to the last `keep_messages` atomically.
    if let Some(len) = existing_len {
        if len >= max_file_bytes {
            let mut msgs = try_load_history_from(path, keypair_seed)
                .map_err(io::Error::other)?;
            msgs.push(msg.clone());
            if msgs.len() > keep_messages {
                let drop_count = msgs.len() - keep_messages;
                msgs.drain(..drop_count);
            }
            return write_encrypted_history(path, keypair_seed, &msgs);
        }
        if len > 0 {
            // If an unmigrated legacy plaintext file is present, migrate it before appending.
            let mut magic = [0u8; 4];
            if let Ok(mut f) = std::fs::File::open(path) {
                use std::io::Read;
                if f.read_exact(&mut magic).is_ok() && &magic != HISTORY_MAGIC {
                    let mut msgs = try_load_history_from(path, keypair_seed)
                        .map_err(io::Error::other)?;
                    msgs.push(msg.clone());
                    return write_encrypted_history(path, keypair_seed, &msgs);
                }
            }
        }
    }

    let key = derive_history_key(keypair_seed);
    let frame = encode_mch2_frame(&key, msg)?;

    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    if existing_len.unwrap_or(0) == 0 {
        f.write_all(HISTORY_MAGIC)?;
    }
    f.write_all(&frame)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_node::netcfg::{DiscoveryChoice, RelayChoice};

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mesh-chat-test-{}-{name}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn token_config(nick: &str) -> ChatConfig {
        ChatConfig {
            nick: nick.into(),
            relay: RelaySettings {
                mode: RelayChoice::Custom,
                urls: vec!["https://relay.example.com".into()],
                auth_token: Some("tok".into()),
                quic_port: None,
            },
            ..Default::default()
        }
    }

    #[test]
    fn missing_identity_is_created_then_reloaded() {
        let dir = temp_dir("id-new");
        let path = dir.join("identity.key");
        let seed = load_or_create_identity_at(&path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), seed.to_vec());
        assert_eq!(load_or_create_identity_at(&path).unwrap(), seed);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{mode:o}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_length_identity_is_error_and_unchanged() {
        let dir = temp_dir("id-short");
        let path = dir.join("identity.key");
        std::fs::write(&path, b"short").unwrap();
        let err = load_or_create_identity_at(&path).unwrap_err();
        assert!(err.contains("32"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), b"short");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unreadable_identity_is_error_and_not_replaced() {
        let dir = temp_dir("id-unreadable");
        let path = dir.join("identity.key");
        // A directory: reading fails with something other than NotFound.
        std::fs::create_dir_all(&path).unwrap();
        assert!(load_or_create_identity_at(&path).is_err());
        assert!(path.is_dir());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_config_writes_file_that_loads_back() {
        let dir = temp_dir("save");
        let path = dir.join("config.toml");
        save_config_to(&path, &token_config("bob")).unwrap();
        // Overwriting an existing config works too.
        save_config_to(&path, &token_config("carol")).unwrap();
        let back = parse_config(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(back, token_config("carol"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn saved_config_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("mode");
        let path = dir.join("config.toml");
        // Even replacing a pre-existing world-readable file.
        std::fs::write(&path, "nick = \"old\"\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        save_config_to(&path, &token_config("bob")).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{mode:o}");
        let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "{dir_mode:o}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_save_leaves_existing_config_intact() {
        let dir = temp_dir("fail");
        let path = dir.join("config.toml");
        save_config_to(&path, &token_config("bob")).unwrap();
        let before = std::fs::read(&path).unwrap();
        // Block the temp file: the save must fail without touching config.toml.
        let blocked_tmp = dir.join("blocked.tmp");
        std::fs::create_dir_all(&blocked_tmp).unwrap();
        assert!(write_private_replace_with_tmp(&path, &blocked_tmp, b"nick = \"carol\"\n").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn old_format_config_loads_with_defaults() {
        let cfg = parse_config(
            "nick = \"alice\"\nwan_mode = true\nseed_peers = [\"endpointabc\"]\n",
        )
        .unwrap();
        assert_eq!(cfg.nick, "alice");
        assert!(cfg.wan_mode);
        assert_eq!(cfg.seed_peers, vec!["endpointabc".to_string()]);
        assert_eq!(cfg.relay, RelaySettings::default());
        assert_eq!(cfg.discovery, DiscoverySettings::default());
        assert!(cfg.discovery.mdns);
    }

    #[test]
    fn relay_and_discovery_tables_parse() {
        let cfg = parse_config(
            r#"
nick = "alice"

[relay]
mode = "custom"
urls = ["https://relay.example.com"]
auth_token = "tok"
quic_port = 7842

[discovery]
mode = "custom"
pkarr_relay = "https://dns.example.com/pkarr"
dns_origin = "dns.example.com"
mdns = false
"#,
        )
        .unwrap();
        assert_eq!(cfg.relay.mode, RelayChoice::Custom);
        assert_eq!(cfg.relay.urls, vec!["https://relay.example.com".to_string()]);
        assert_eq!(cfg.relay.auth_token.as_deref(), Some("tok"));
        assert_eq!(cfg.relay.quic_port, Some(7842));
        assert_eq!(cfg.discovery.mode, DiscoveryChoice::Custom);
        assert_eq!(cfg.discovery.dns_origin.as_deref(), Some("dns.example.com"));
        assert!(!cfg.discovery.mdns);
    }

    #[test]
    fn saved_config_round_trips() {
        let cfg = ChatConfig {
            nick: "bob".into(),
            relay: RelaySettings {
                mode: RelayChoice::Custom,
                urls: vec!["https://relay.example.com".into()],
                auth_token: Some("tok".into()),
                quic_port: None,
            },
            ..Default::default()
        };
        let text = toml::to_string_pretty(&cfg).unwrap();
        assert_eq!(parse_config(&text).unwrap(), cfg);
    }

    #[test]
    fn parse_error_reports_line_without_echoing_secrets() {
        let err = parse_config("nick = \"a\"\n[relay]\nauth_token = \"s3cret-token\n").unwrap_err();
        assert!(err.contains("line 3"), "{err}");
        assert!(!err.contains("s3cret"), "{err}");

        let err = parse_config("nick = \"a\"\n[relay]\nauth_token = 12345\n").unwrap_err();
        assert!(!err.contains("12345"), "{err}");

        let err = parse_config("nick = \"a\"\n[relay]\nmode = \"bogus\"\n").unwrap_err();
        assert!(err.contains("line 3"), "{err}");
    }

    #[test]
    fn multiline_auth_token_error_is_redacted() {
        let bad_toml = "nick = \"a\"\n[relay]\nauth_token = \"\"\"\nline-one-s3cret\nline-two-s3cret\n\"\"\"\nmode = 999\n";
        let err = parse_config(bad_toml).unwrap_err();
        assert!(!err.contains("s3cret"), "{err}");
        assert!(!err.contains("999"), "{err}");

        // Multiline unterminated string after auth_token
        let bad_multiline = "nick = \"a\"\n[relay]\nauth_token = \"\"\"\nmy-super-secret-value\nunterminated";
        let err = parse_config(bad_multiline).unwrap_err();
        assert!(!err.contains("super-secret"), "{err}");
    }

    #[test]
    fn encrypted_history_uses_mch2_hides_plaintext_and_rejects_wrong_key_or_tamper() {
        let dir = temp_dir("hist-mch2");
        let path = dir.join("history.bin");
        let seed = [0x11u8; 32];
        let wrong_seed = [0x22u8; 32];

        let msg1 = StoredMsgV2 {
            msg_id: [0xA1; 16],
            sender_nick: "alice".into(),
            sender_pub_key: [1u8; 32],
            is_self: false,
            is_system: false,
            channel: StoredChannel::Broadcast,
            text: "SUPER_SECRET_BROADCAST_PAYLOAD".into(),
            timestamp_ms: 1000,
            author_sig: Some([0x55; 64]),
        };
        let msg2 = StoredMsgV2 {
            msg_id: [0xB2; 16],
            sender_nick: "bob".into(),
            sender_pub_key: [2u8; 32],
            is_self: true,
            is_system: false,
            channel: StoredChannel::Direct {
                peer_id: Some([3u8; 32]),
                peer_nick: Some("carol".into()),
            },
            text: "PRIVATE_DM_BODY".into(),
            timestamp_ms: 2000,
            author_sig: Some([0x66; 64]),
        };
        let msg3 = StoredMsgV2 {
            msg_id: [0xC3; 16],
            sender_nick: "alice".into(),
            sender_pub_key: [1u8; 32],
            is_self: false,
            is_system: false,
            channel: StoredChannel::Room("ops".into()),
            text: "OPS_ROOM_ALERT".into(),
            timestamp_ms: 3000,
            author_sig: Some([0x77; 64]),
        };

        append_history_to_with_cap(&path, &seed, &msg1, MAX_HISTORY_FILE_BYTES, COMPACT_KEEP_MESSAGES).unwrap();
        append_history_to_with_cap(&path, &seed, &msg2, MAX_HISTORY_FILE_BYTES, COMPACT_KEEP_MESSAGES).unwrap();
        append_history_to_with_cap(&path, &seed, &msg3, MAX_HISTORY_FILE_BYTES, COMPACT_KEEP_MESSAGES).unwrap();

        let raw = std::fs::read(&path).unwrap();
        assert!(raw.starts_with(b"MCH2"), "history.bin must start with MCH2 magic");
        assert!(
            !raw.windows(b"SUPER_SECRET_BROADCAST_PAYLOAD".len())
                .any(|w| w == b"SUPER_SECRET_BROADCAST_PAYLOAD"),
            "plaintext broadcast must not appear on disk"
        );
        assert!(
            !raw.windows(b"PRIVATE_DM_BODY".len())
                .any(|w| w == b"PRIVATE_DM_BODY"),
            "plaintext DM must not appear on disk"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{mode:o}");
        }

        // Round-trip with correct seed.
        let loaded = try_load_history_from(&path, &seed).unwrap();
        assert_eq!(loaded, vec![msg1.clone(), msg2.clone(), msg3.clone()]);

        // Wrong keypair seed must fail decryption.
        assert!(
            try_load_history_from(&path, &wrong_seed).is_err(),
            "wrong keypair seed must fail to decrypt history"
        );

        // Tampered ciphertext frame must fail AEAD verification.
        let mut tampered = raw.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        let tampered_path = dir.join("tampered.bin");
        std::fs::write(&tampered_path, &tampered).unwrap();
        assert!(
            try_load_history_from(&tampered_path, &seed).is_err(),
            "tampered ciphertext frame must fail AEAD"
        );

        // Truncated tail frame is skipped safely while earlier frames survive.
        let mut truncated = raw.clone();
        truncated.truncate(truncated.len() - 5);
        let trunc_path = dir.join("trunc.bin");
        std::fs::write(&trunc_path, &truncated).unwrap();
        let recovered = try_load_history_from(&trunc_path, &seed).unwrap();
        assert_eq!(recovered, vec![msg1, msg2]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_plaintext_history_migrates_to_encrypted_mch2() {
        #[derive(Serialize)]
        struct LegacyMsgV1 {
            sender_nick: String,
            sender_pub_key: [u8; 32],
            is_self: bool,
            is_dm: bool,
            is_system: bool,
            text: String,
            timestamp_ms: u64,
        }
        #[derive(Serialize)]
        struct LegacyMsgV1Target {
            sender_nick: String,
            sender_pub_key: [u8; 32],
            is_self: bool,
            is_dm: bool,
            is_system: bool,
            text: String,
            timestamp_ms: u64,
            dm_target_nick: Option<String>,
        }

        let dir = temp_dir("hist-migrate");
        let path = dir.join("history.bin");
        let seed = [0x33u8; 32];

        let rec1 = bincode::serialize(&LegacyMsgV1 {
            sender_nick: "alice".into(),
            sender_pub_key: [1u8; 32],
            is_self: false,
            is_dm: false,
            is_system: false,
            text: "LEGACY_PLAINTEXT_BROADCAST".into(),
            timestamp_ms: 100,
        })
        .unwrap();
        let rec2 = bincode::serialize(&LegacyMsgV1Target {
            sender_nick: "alice".into(),
            sender_pub_key: [1u8; 32],
            is_self: true,
            is_dm: true,
            is_system: false,
            text: "LEGACY_PLAINTEXT_DM".into(),
            timestamp_ms: 200,
            dm_target_nick: Some("bob".into()),
        })
        .unwrap();

        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(&(rec1.len() as u32).to_be_bytes()).unwrap();
        f.write_all(&rec1).unwrap();
        f.write_all(&(rec2.len() as u32).to_be_bytes()).unwrap();
        f.write_all(&rec2).unwrap();
        drop(f);

        // Loading migrates in place to encrypted MCH2 format.
        let loaded = try_load_history_from(&path, &seed).unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].text, "LEGACY_PLAINTEXT_BROADCAST");
        assert_eq!(loaded[0].channel, StoredChannel::Broadcast);
        assert_eq!(loaded[0].author_sig, None);
        assert_eq!(loaded[1].text, "LEGACY_PLAINTEXT_DM");
        assert_eq!(
            loaded[1].channel,
            StoredChannel::Direct {
                peer_id: None,
                peer_nick: Some("bob".into()),
            }
        );
        assert_eq!(loaded[1].author_sig, None);

        // On-disk file is now encrypted MCH2 with zero plaintext substrings.
        let raw_after = std::fs::read(&path).unwrap();
        assert!(raw_after.starts_with(b"MCH2"));
        assert!(
            !raw_after
                .windows(b"LEGACY_PLAINTEXT_BROADCAST".len())
                .any(|w| w == b"LEGACY_PLAINTEXT_BROADCAST")
        );
        assert!(
            !raw_after
                .windows(b"LEGACY_PLAINTEXT_DM".len())
                .any(|w| w == b"LEGACY_PLAINTEXT_DM")
        );

        // Re-loading from encrypted MCH2 produces identical records (including synthetic msg_id).
        let reloaded = try_load_history_from(&path, &seed).unwrap();
        assert_eq!(reloaded, loaded);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn append_history_compacts_when_file_exceeds_cap() {
        let dir = temp_dir("hist-compact");
        let path = dir.join("history.bin");
        let seed = [0x44u8; 32];

        for i in 0u8..10 {
            let msg = StoredMsgV2 {
                msg_id: [i; 16],
                sender_nick: "alice".into(),
                sender_pub_key: [1u8; 32],
                is_self: false,
                is_system: false,
                channel: StoredChannel::Broadcast,
                text: format!("message {i}: {}", "x".repeat(64)),
                timestamp_ms: i as u64 * 100,
                author_sig: Some([0x99; 64]),
            };
            // Cap at 500 bytes, keep last 3 messages on compaction.
            append_history_to_with_cap(&path, &seed, &msg, 500, 3).unwrap();
        }

        let loaded = try_load_history_from(&path, &seed).unwrap();
        assert!(loaded.len() <= 5, "compaction should keep history bounded: {}", loaded.len());
        assert_eq!(loaded.last().unwrap().msg_id, [9u8; 16]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn founder_pub_key_and_known_peers_round_trip_and_bound() {
        let dir = temp_dir("founder-known");
        let cfg_path = dir.join("config.toml");
        let founder_hex = "ab".repeat(32);
        let cfg = ChatConfig {
            nick: "alice".into(),
            founder_pub_key: Some(founder_hex.clone()),
            ..Default::default()
        };
        save_config_to(&cfg_path, &cfg).unwrap();
        let reloaded = parse_config(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(reloaded.founder_pub_key.as_deref(), Some(founder_hex.as_str()));

        let peers_path = dir.join("known_peers.toml");
        let input: Vec<String> = (0..12)
            .map(|i| format!("peer-{i}"))
            .chain(std::iter::once("peer-0".to_string()))
            .collect();
        save_known_peers_to(&peers_path, &input).unwrap();
        let loaded = load_known_peers_from(&peers_path);
        assert_eq!(loaded.len(), MAX_KNOWN_PEERS);
        assert_eq!(loaded[0], "peer-0");
        assert_eq!(loaded[7], "peer-7");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&peers_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{mode:o}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn profile_name_validation_and_dir_isolation() {
        assert!(validate_profile_name("default").is_ok());
        assert!(validate_profile_name("work_01-prod").is_ok());
        assert!(validate_profile_name("").is_err());
        assert!(validate_profile_name("../escape").is_err());
        assert!(validate_profile_name("foo/bar").is_err());
        assert!(validate_profile_name("foo\\bar").is_err());
        assert!(validate_profile_name("has space").is_err());
        assert!(validate_profile_name(&"a".repeat(65)).is_err());

        let base = temp_dir("profiles");
        let default_dir = resolve_profile_dir(Some(&base), "default").unwrap();
        let work_dir = resolve_profile_dir(Some(&base), "work").unwrap();
        assert_eq!(default_dir, base);
        assert_eq!(work_dir, base.join("profiles").join("work"));
        assert_ne!(default_dir, work_dir);
        assert!(resolve_profile_dir(Some(&base), "../bad").is_err());

        // Verify isolated config saves in separate profiles
        let mut cfg_a = ChatConfig::default();
        cfg_a.nick = "alice".into();
        cfg_a.verified_peers = vec!["aa".repeat(32)];
        let mut cfg_b = ChatConfig::default();
        cfg_b.nick = "bob".into();
        cfg_b.require_invitation = false;
        cfg_b.notifications = false;

        save_config_in(&default_dir, &cfg_a).unwrap();
        save_config_in(&work_dir, &cfg_b).unwrap();

        let loaded_a = load_config_in(&default_dir).unwrap().unwrap();
        let loaded_b = load_config_in(&work_dir).unwrap().unwrap();
        assert_eq!(loaded_a.nick, "alice");
        assert!(loaded_a.require_invitation);
        assert!(loaded_a.notifications);
        assert_eq!(loaded_a.verified_peers, vec!["aa".repeat(32)]);
        assert_eq!(loaded_b.nick, "bob");
        assert!(!loaded_b.require_invitation);
        assert!(!loaded_b.notifications);

        let _ = std::fs::remove_dir_all(&base);
    }
}
