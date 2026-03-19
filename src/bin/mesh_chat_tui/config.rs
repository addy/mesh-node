use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatConfig {
    pub nick: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_discovery_port")]
    pub discovery_port: u16,
    #[serde(default = "default_bind")]
    pub bind_addr: String,
    #[serde(default)]
    pub seed_peers: Vec<String>,
    #[serde(default)]
    pub wan_mode: bool,
}

fn default_port() -> u16 {
    0
}
fn default_discovery_port() -> u16 {
    9999
}
fn default_bind() -> String {
    "0.0.0.0".to_string()
}

impl Default for ChatConfig {
    fn default() -> Self {
        Self {
            nick: String::new(),
            port: default_port(),
            discovery_port: default_discovery_port(),
            bind_addr: default_bind(),
            seed_peers: Vec::new(),
            wan_mode: false,
        }
    }
}

pub fn config_dir() -> PathBuf {
    dirs::home_dir()
        .expect("no home directory")
        .join(".config")
        .join("mesh-chat")
}

pub fn load_identity() -> Option<[u8; 32]> {
    let bytes = std::fs::read(config_dir().join("identity.key")).ok()?;
    let seed: [u8; 32] = bytes.as_slice().try_into().ok()?;
    Some(seed)
}

pub fn save_identity(seed: &[u8; 32]) -> std::io::Result<()> {
    let dir = config_dir();
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join("identity.key"), seed)
}

pub fn generate_identity() -> [u8; 32] {
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    save_identity(&seed).expect("failed to write identity.key");
    seed
}

pub fn load_config() -> Option<ChatConfig> {
    let data = std::fs::read_to_string(config_dir().join("config.toml")).ok()?;
    toml::from_str(&data).ok()
}

pub fn save_config(config: &ChatConfig) -> std::io::Result<()> {
    let dir = config_dir();
    std::fs::create_dir_all(&dir)?;
    let data = toml::to_string_pretty(config).unwrap();
    std::fs::write(dir.join("config.toml"), data)
}

// ── Chat history persistence ───────────────────────────────────────

/// On-disk message format (append-only, length-prefixed bincode records).
#[derive(Serialize, Deserialize)]
pub struct StoredMsg {
    pub sender_nick: String,
    pub sender_pub_key: [u8; 32],
    pub is_self: bool,
    pub is_dm: bool,
    pub is_system: bool,
    pub text: String,
    pub timestamp_ms: u64,
}

fn history_path() -> PathBuf {
    config_dir().join("history.bin")
}

pub fn load_history() -> Vec<StoredMsg> {
    let Ok(data) = std::fs::read(history_path()) else {
        return Vec::new();
    };
    let mut msgs = Vec::new();
    let mut cursor = &data[..];
    while cursor.len() >= 4 {
        let len = u32::from_be_bytes([cursor[0], cursor[1], cursor[2], cursor[3]]) as usize;
        cursor = &cursor[4..];
        if cursor.len() < len {
            break;
        }
        if let Ok(msg) = bincode::deserialize::<StoredMsg>(&cursor[..len]) {
            msgs.push(msg);
        }
        cursor = &cursor[len..];
    }
    msgs
}

pub fn append_history(msg: &StoredMsg) {
    let Ok(data) = bincode::serialize(msg) else {
        return;
    };
    let len = (data.len() as u32).to_be_bytes();
    let path = history_path();
    let dir = config_dir();
    let _ = std::fs::create_dir_all(&dir);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = f.write_all(&len);
        let _ = f.write_all(&data);
    }
}
