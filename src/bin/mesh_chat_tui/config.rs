use mesh_node::netcfg::{DiscoverySettings, RelaySettings};
use serde::{Deserialize, Serialize};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ChatConfig {
    pub nick: String,
    /// Seed peers to bootstrap from: node tickets (`endpoint…`) or bare NodeIds.
    #[serde(default)]
    pub seed_peers: Vec<String>,
    #[serde(default)]
    pub wan_mode: bool,
    /// `[relay]` table: which relays to use (+ optional access token).
    #[serde(default)]
    pub relay: RelaySettings,
    /// `[discovery]` table: address lookup + mDNS.
    #[serde(default)]
    pub discovery: DiscoverySettings,
}

pub fn config_dir() -> PathBuf {
    dirs::home_dir()
        .expect("no home directory")
        .join(".config")
        .join("mesh-chat")
}

/// Load `identity.key`, creating a random one (`0600` on Unix) only if the
/// file does not exist. Any other read error, or a file that is not exactly 32
/// bytes, is an error and the file is left untouched: replacing it would
/// silently lose the user's identity.
pub fn load_or_create_identity() -> Result<[u8; 32], String> {
    load_or_create_identity_at(&config_dir().join("identity.key"))
}

fn load_or_create_identity_at(path: &Path) -> Result<[u8; 32], String> {
    mesh_node::netcfg::load_or_create_identity(path).map_err(|e| match e.kind() {
        // Already names the file.
        io::ErrorKind::InvalidData => e.to_string(),
        _ => format!("{}: {e}", path.display()),
    })
}

/// Parse config.toml. The error is "line N: message" and never echoes the
/// source text (which could be the `auth_token` line).
pub fn parse_config(data: &str) -> Result<ChatConfig, String> {
    toml::from_str(data).map_err(|e: toml::de::Error| {
        let Some(span) = e.span() else {
            return e.message().to_string();
        };
        let start = span.start.min(data.len());
        let line_no = data[..start].matches('\n').count() + 1;
        let line_start = data[..start].rfind('\n').map_or(0, |i| i + 1);
        let line_end = data[start..].find('\n').map_or(data.len(), |i| start + i);
        // toml's messages can quote the offending value; never risk the token.
        if data[line_start..line_end].contains("auth_token") {
            format!("line {line_no}: invalid auth_token value")
        } else {
            format!("line {line_no}: {}", e.message().trim())
        }
    })
}

/// `Ok(None)`: no config yet (run setup). `Err`: the file exists but is
/// unreadable or invalid; the caller must show it and must not overwrite it.
pub fn load_config() -> Result<Option<ChatConfig>, String> {
    let path = config_dir().join("config.toml");
    let data = match std::fs::read_to_string(&path) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    parse_config(&data)
        .map(Some)
        .map_err(|e| format!("{}: {e}", path.display()))
}

pub fn save_config(config: &ChatConfig) -> std::io::Result<()> {
    save_config_to(&config_dir().join("config.toml"), config)
}

fn save_config_to(path: &Path, config: &ChatConfig) -> io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let data = toml::to_string_pretty(config).map_err(io::Error::other)?;
    write_private_replace(path, data.as_bytes())
}

/// Replace `path` with `data` without a window where it is world-readable or
/// truncated: write a sibling temp file created `0600` on Unix (it may hold the
/// relay token), then rename it over `path`. On error `path` is untouched.
fn write_private_replace(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(".tmp");
    let tmp = path.with_file_name(tmp_name);
    // A leftover from an interrupted save (create_new below needs it gone).
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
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
    let result = result.and_then(|()| std::fs::rename(&tmp, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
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
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_save_leaves_existing_config_intact() {
        let dir = temp_dir("fail");
        let path = dir.join("config.toml");
        save_config_to(&path, &token_config("bob")).unwrap();
        let before = std::fs::read(&path).unwrap();
        // Block the temp file the save writes first: the save must fail
        // without touching config.toml.
        std::fs::create_dir_all(dir.join("config.toml.tmp")).unwrap();
        assert!(save_config_to(&path, &token_config("carol")).is_err());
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
}
