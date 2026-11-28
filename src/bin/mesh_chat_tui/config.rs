use mesh_node::netcfg::{DiscoverySettings, RelaySettings};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::PathBuf;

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
    let dir = config_dir();
    std::fs::create_dir_all(&dir)?;
    let data = toml::to_string_pretty(config).unwrap();
    let path = dir.join("config.toml");
    std::fs::write(&path, data)?;
    // May hold the relay auth token: keep it private to the user.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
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
