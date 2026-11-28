//! String-facing network settings shared by all binaries: seed parsing, relay
//! selection and address-lookup (discovery) selection.

use std::str::FromStr;

use iroh::{EndpointAddr, RelayConfig, RelayMap, RelayMode, RelayUrl};
use iroh_tickets::endpoint::EndpointTicket;
use serde::{Deserialize, Serialize};

use crate::config::{AddressLookupMode, MeshConfig};
use crate::error::{MeshError, Result};
use crate::identity::NodeId;

/// Environment variable holding the relay access token. When set and not empty
/// or whitespace (surrounding whitespace is trimmed, as for `auth_token`) it overrides `RelaySettings::auth_token`. The CLIs read the token only from
/// here (never from argv, which is visible in `ps`).
pub const RELAY_TOKEN_ENV: &str = "MESH_RELAY_TOKEN";

/// Default UDP port of a relay's QUIC address discovery (QAD) endpoint.
pub const DEFAULT_RELAY_QUIC_PORT: u16 = 7842;

/// Parse a seed string as either a full node ticket or a bare NodeId.
pub fn parse_seed(s: &str) -> Option<EndpointTicket> {
    if let Ok(ticket) = EndpointTicket::from_str(s) {
        return Some(ticket);
    }
    NodeId::from_str(s)
        .ok()
        .map(|id| EndpointTicket::new(EndpointAddr::new(id.0)))
}

/// Which relays to use.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RelayChoice {
    /// n0's public relays.
    #[default]
    Default,
    /// No relays: direct paths only. Address lookup is separate (see
    /// [`DiscoveryChoice`]): with the default `n0` lookup this node's direct IPs
    /// are still published to n0's DNS/pkarr.
    Disabled,
    /// The relays listed in `RelaySettings::urls`.
    Custom,
}

/// Relay settings as written in config.toml / given on the command line.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RelaySettings {
    pub mode: RelayChoice,
    pub urls: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quic_port: Option<u16>,
}

impl RelaySettings {
    /// Zeroize any secret `auth_token` held in memory.
    ///
    /// Note: `Drop` is deferred to Wave 2 (`Option<Zeroizing<String>>`) so
    /// existing struct-update call sites (`..Default::default()`) stay compiling.
    pub fn zeroize_secrets(&mut self) {
        if let Some(ref mut token) = self.auth_token {
            use zeroize::Zeroize;
            token.zeroize();
        }
        self.auth_token = None;
    }

    /// Build the iroh [`RelayMode`]. The token comes from `MESH_RELAY_TOKEN` when
    /// that is set and not blank, else from `auth_token`; both are trimmed.
    pub fn to_relay_mode(&self) -> Result<RelayMode> {
        let env = std::env::var(RELAY_TOKEN_ENV).ok();
        self.to_relay_mode_with_env_token(env.as_deref())
    }

    /// Like [`Self::to_relay_mode`], with the env token passed in (testable).
    pub fn to_relay_mode_with_env_token(&self, env_token: Option<&str>) -> Result<RelayMode> {
        match self.mode {
            RelayChoice::Default if !self.urls.is_empty() => Err(MeshError::Config(
                "relay URLs are set but relay mode is \"default\"; set mode = \"custom\" to use them"
                    .into(),
            )),
            RelayChoice::Default => Ok(RelayMode::Default),
            RelayChoice::Disabled => Ok(RelayMode::Disabled),
            RelayChoice::Custom => {
                if self.urls.is_empty() {
                    return Err(MeshError::Config(
                        "relay mode is \"custom\" but no relay URLs are configured".into(),
                    ));
                }
                let port = self.quic_port.unwrap_or(DEFAULT_RELAY_QUIC_PORT);
                let mut configs = Vec::with_capacity(self.urls.len());
                for raw in &self.urls {
                    let url = RelayUrl::from_str(raw.trim()).map_err(|e| {
                        MeshError::Config(format!("invalid relay URL '{raw}': {e}"))
                    })?;
                    let mut config = RelayConfig::from(url);
                    // `From<RelayUrl>` enables QAD on the default port; set ours.
                    if let Some(quic) = config.quic.as_mut() {
                        quic.port = port;
                    }
                    configs.push(config);
                }
                let map: RelayMap = configs.into_iter().collect();
                // Trim: a token read from a file often keeps its trailing newline
                // (e.g. PowerShell `Get-Content -Raw`), which the relay rejects.
                // Whitespace-only counts as unset.
                let token = env_token
                    .and_then(non_blank)
                    .or(self.auth_token.as_deref().and_then(non_blank));
                Ok(RelayMode::Custom(match token {
                    Some(token) => map.with_auth_token(token),
                    None => map,
                }))
            }
        }
    }
}

/// `t` trimmed, or `None` if that leaves nothing.
fn non_blank(t: &str) -> Option<&str> {
    Some(t.trim()).filter(|t| !t.is_empty())
}

impl std::fmt::Debug for RelaySettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelaySettings")
            .field("mode", &self.mode)
            .field("urls", &self.urls)
            .field("auth_token", &self.auth_token.as_ref().map(|_| "<redacted>"))
            .field("quic_port", &self.quic_port)
            .finish()
    }
}

/// How nodes find each other's current addresses from a NodeId.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum DiscoveryChoice {
    /// n0's public DNS / pkarr servers.
    #[default]
    N0,
    /// A self-hosted iroh-dns-server (`pkarr_relay`, optional `dns_origin`).
    Custom,
    /// No global address lookup (tickets / mDNS only).
    None,
}

/// Address-lookup settings as written in config.toml / given on the command line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiscoverySettings {
    pub mode: DiscoveryChoice,
    /// Pkarr relay URL (e.g. `https://dns.example.com/pkarr`): used to publish
    /// and to resolve over HTTP. Required for `custom`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pkarr_relay: Option<String>,
    /// DNS origin domain for DNS-based lookup (needs NS delegation). Optional.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_origin: Option<String>,
    /// LAN auto-discovery via mDNS.
    pub mdns: bool,
}

impl Default for DiscoverySettings {
    fn default() -> Self {
        Self {
            mode: DiscoveryChoice::N0,
            pkarr_relay: None,
            dns_origin: None,
            mdns: true,
        }
    }
}

impl DiscoverySettings {
    /// Validate into the [`AddressLookupMode`] carried by [`MeshConfig`].
    pub fn to_address_lookup(&self) -> Result<AddressLookupMode> {
        let set = |v: &Option<String>| v.as_deref().is_some_and(|s| !s.trim().is_empty());
        match self.mode {
            DiscoveryChoice::N0 if set(&self.pkarr_relay) || set(&self.dns_origin) => {
                Err(MeshError::Config(
                    "pkarr_relay / dns_origin are set but discovery mode is \"n0\"; \
                     use discovery mode \"custom\" (--discovery custom) to use them"
                        .into(),
                ))
            }
            DiscoveryChoice::N0 => Ok(AddressLookupMode::N0),
            DiscoveryChoice::None => Ok(AddressLookupMode::None),
            DiscoveryChoice::Custom => {
                let raw = self
                    .pkarr_relay
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        MeshError::Config(
                            "discovery mode is \"custom\" but pkarr_relay is not set".into(),
                        )
                    })?;
                let pkarr_relay = url::Url::parse(raw).map_err(|e| {
                    MeshError::Config(format!("invalid pkarr_relay URL '{raw}': {e}"))
                })?;
                let dns_origin = self
                    .dns_origin
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                Ok(AddressLookupMode::Custom {
                    pkarr_relay,
                    dns_origin,
                })
            }
        }
    }
}

/// Apply relay + discovery settings to a [`MeshConfig`].
pub fn apply_settings(
    config: &mut MeshConfig,
    relay: &RelaySettings,
    discovery: &DiscoverySettings,
) -> Result<()> {
    config.relay_mode = relay.to_relay_mode()?;
    config.address_lookup = discovery.to_address_lookup()?;
    config.enable_mdns = discovery.mdns;
    Ok(())
}

/// Relay / discovery command-line flags, shared by `mesh-node` and `mesh-chat`
/// (`#[command(flatten)]`). The relay token is deliberately not a flag: it is
/// read only from `MESH_RELAY_TOKEN`, since argv is visible to other users.
#[derive(clap::Args, Debug, Clone, Default)]
pub struct NetArgs {
    /// Relay server URL, e.g. https://relay.example.com (repeatable; implies a
    /// custom relay set). Token: env MESH_RELAY_TOKEN.
    #[arg(long = "relay", value_name = "URL", conflicts_with = "no_relay")]
    pub relay: Vec<String>,
    /// Disable relays: peers connect only over direct paths. This node's direct
    /// IPs are still published to n0's DNS/pkarr unless you also pass
    /// --discovery none.
    #[arg(long)]
    pub no_relay: bool,
    /// UDP port of the custom relays' QUIC address discovery (default 7842).
    #[arg(long, value_name = "PORT", requires = "relay")]
    pub relay_quic_port: Option<u16>,
    /// Address lookup: n0 public DNS, a custom iroh-dns-server, or none.
    #[arg(long, value_enum, value_name = "MODE", default_value_t = DiscoveryChoice::N0)]
    pub discovery: DiscoveryChoice,
    /// Pkarr relay URL for --discovery custom, e.g. https://dns.example.com/pkarr
    #[arg(long, value_name = "URL")]
    pub pkarr_relay: Option<String>,
    /// DNS origin domain for --discovery custom (optional; needs NS delegation).
    #[arg(long, value_name = "DOMAIN")]
    pub dns_origin: Option<String>,
    /// Disable mDNS LAN discovery.
    #[arg(long)]
    pub no_mdns: bool,
}

impl NetArgs {
    /// The relay settings these flags describe (token left to `MESH_RELAY_TOKEN`).
    pub fn relay_settings(&self) -> RelaySettings {
        let mode = if self.no_relay {
            RelayChoice::Disabled
        } else if !self.relay.is_empty() {
            RelayChoice::Custom
        } else {
            RelayChoice::Default
        };
        RelaySettings {
            mode,
            urls: self.relay.clone(),
            auth_token: None,
            quic_port: self.relay_quic_port,
        }
    }

    /// The discovery settings these flags describe.
    pub fn discovery_settings(&self) -> DiscoverySettings {
        DiscoverySettings {
            mode: self.discovery,
            pkarr_relay: self.pkarr_relay.clone(),
            dns_origin: self.dns_origin.clone(),
            mdns: !self.no_mdns,
        }
    }

    /// Validate the flags and apply them to `config`.
    pub fn apply(&self, config: &mut MeshConfig) -> Result<()> {
        apply_settings(config, &self.relay_settings(), &self.discovery_settings())
    }
}

/// Read a 32-byte identity seed from `path`, or create one (random) if the file
/// does not exist. A file of the wrong length is an error and is left untouched.
pub fn load_or_create_identity(path: &std::path::Path) -> std::io::Result<[u8; 32]> {
    use std::io::{Error, ErrorKind, Write};
    use zeroize::Zeroize;

    match std::fs::read(path) {
        Ok(mut bytes) => {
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
            let result = <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
                Error::new(
                    ErrorKind::InvalidData,
                    format!(
                        "identity file {} must be exactly 32 bytes, found {}",
                        path.display(),
                        bytes.len()
                    ),
                )
            });
            bytes.zeroize();
            result
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                std::fs::create_dir_all(dir)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
                }
            }
            let mut seed = zeroize::Zeroizing::new([0u8; 32]);
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut *seed);
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(path)?;
            file.write_all(&*seed)?;
            file.sync_all()?;
            Ok(*seed)
        }
        Err(e) => Err(e),
    }
}

/// What to show as "home relay": the connected relay's URL, else a description
/// of the configured mode ("n0 default", "disabled", "custom: … (not connected)").
pub fn describe_home_relay(home: Option<&RelayUrl>, mode: &RelayMode) -> String {
    match (home, mode) {
        (Some(url), _) => url.to_string(),
        (None, RelayMode::Custom(_)) => format!("{} (not connected)", describe_relay_mode(mode)),
        (None, _) => describe_relay_mode(mode),
    }
}

/// A short human-readable description of a relay mode (never includes tokens).
pub fn describe_relay_mode(mode: &RelayMode) -> String {
    match mode {
        RelayMode::Default => "n0 default".into(),
        RelayMode::Disabled => "disabled".into(),
        RelayMode::Staging => "n0 staging".into(),
        RelayMode::Custom(map) => {
            let relays: Vec<std::sync::Arc<RelayConfig>> = map.relays();
            let urls: Vec<String> = relays.iter().map(|r| r.url.to_string()).collect();
            let token = if relays.iter().any(|r| r.auth_token.is_some()) {
                " (token set)"
            } else {
                ""
            };
            format!("custom: {}{token}", urls.join(", "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn custom(urls: &[&str]) -> RelaySettings {
        RelaySettings {
            mode: RelayChoice::Custom,
            urls: urls.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    fn relays_of(mode: RelayMode) -> Vec<Arc<RelayConfig>> {
        match mode {
            RelayMode::Custom(map) => map.relays(),
            other => panic!("expected custom relay mode, got {other:?}"),
        }
    }

    #[test]
    fn relay_default_settings_give_n0_relays() {
        let mode = RelaySettings::default().to_relay_mode_with_env_token(None).unwrap();
        assert!(matches!(mode, RelayMode::Default), "{mode:?}");
    }

    #[test]
    fn relay_disabled_settings_give_disabled() {
        let s = RelaySettings { mode: RelayChoice::Disabled, ..Default::default() };
        let mode = s.to_relay_mode_with_env_token(None).unwrap();
        assert!(matches!(mode, RelayMode::Disabled), "{mode:?}");
    }

    #[test]
    fn relay_custom_uses_urls_token_and_quic_port() {
        let s = RelaySettings {
            auth_token: Some("cfg-token".into()),
            quic_port: Some(9000),
            ..custom(&["https://relay-a.example.com", "https://relay-b.example.com"])
        };
        let relays = relays_of(s.to_relay_mode_with_env_token(None).unwrap());
        assert_eq!(relays.len(), 2);
        for r in &relays {
            assert_eq!(r.auth_token.as_deref(), Some("cfg-token"));
            assert_eq!(r.quic.as_ref().map(|q| q.port), Some(9000));
        }
        let mut hosts: Vec<String> = relays.iter().map(|r| r.url.to_string()).collect();
        hosts.sort();
        assert!(hosts[0].starts_with("https://relay-a.example.com"), "{hosts:?}");
        assert!(hosts[1].starts_with("https://relay-b.example.com"), "{hosts:?}");
    }

    #[test]
    fn relay_custom_defaults_quic_port_and_no_token() {
        let relays = relays_of(
            custom(&["https://relay.example.com"])
                .to_relay_mode_with_env_token(None)
                .unwrap(),
        );
        assert_eq!(relays.len(), 1);
        assert_eq!(relays[0].quic.as_ref().map(|q| q.port), Some(DEFAULT_RELAY_QUIC_PORT));
        assert_eq!(relays[0].auth_token, None);
    }

    #[test]
    fn relay_custom_without_urls_is_error() {
        let err = custom(&[]).to_relay_mode_with_env_token(None).unwrap_err();
        assert!(err.to_string().contains("no relay URLs"), "{err}");
    }

    #[test]
    fn relay_custom_with_bad_url_is_error() {
        let err = custom(&["https://ok.example.com", "not a url"])
            .to_relay_mode_with_env_token(None)
            .unwrap_err();
        assert!(err.to_string().contains("not a url"), "{err}");
    }

    #[test]
    fn relay_env_token_overrides_config_token() {
        let s = RelaySettings {
            auth_token: Some("cfg-token".into()),
            ..custom(&["https://relay.example.com"])
        };
        let relays = relays_of(s.to_relay_mode_with_env_token(Some("env-token")).unwrap());
        assert_eq!(relays[0].auth_token.as_deref(), Some("env-token"));
        // An empty env var does not count as set.
        let relays = relays_of(s.to_relay_mode_with_env_token(Some("")).unwrap());
        assert_eq!(relays[0].auth_token.as_deref(), Some("cfg-token"));
    }

    #[test]
    fn relay_tokens_are_trimmed() {
        // e.g. `$env:MESH_RELAY_TOKEN = Get-Content -Raw token` keeps the newline.
        let s = RelaySettings { auth_token: Some(" cfg-token\n".into()), ..custom(&["https://relay.example.com"]) };
        let relays = relays_of(s.to_relay_mode_with_env_token(Some("env-token\r\n")).unwrap());
        assert_eq!(relays[0].auth_token.as_deref(), Some("env-token"));
        let relays = relays_of(s.to_relay_mode_with_env_token(None).unwrap());
        assert_eq!(relays[0].auth_token.as_deref(), Some("cfg-token"));
    }

    #[test]
    fn relay_whitespace_only_tokens_are_unset() {
        let s = RelaySettings { auth_token: Some("cfg-token".into()), ..custom(&["https://relay.example.com"]) };
        let relays = relays_of(s.to_relay_mode_with_env_token(Some(" \n")).unwrap());
        assert_eq!(relays[0].auth_token.as_deref(), Some("cfg-token"));

        let s = RelaySettings { auth_token: Some("\t\n".into()), ..custom(&["https://relay.example.com"]) };
        let relays = relays_of(s.to_relay_mode_with_env_token(Some("\r\n")).unwrap());
        assert_eq!(relays[0].auth_token, None);
    }

    #[test]
    fn relay_env_token_applies_without_config_token() {
        let relays = relays_of(
            custom(&["https://relay.example.com"])
                .to_relay_mode_with_env_token(Some("env-token"))
                .unwrap(),
        );
        assert_eq!(relays[0].auth_token.as_deref(), Some("env-token"));
    }

    #[test]
    fn relay_urls_without_custom_mode_is_error() {
        // `[relay] urls = [...]` with mode omitted must not silently use n0.
        let s = RelaySettings {
            urls: vec!["https://relay.example.com".into()],
            ..Default::default()
        };
        let err = s.to_relay_mode_with_env_token(None).unwrap_err();
        assert!(err.to_string().contains("custom"), "{err}");
        // An explicit "disabled" may keep its urls around.
        let s = RelaySettings { mode: RelayChoice::Disabled, ..s };
        assert!(matches!(s.to_relay_mode_with_env_token(None).unwrap(), RelayMode::Disabled));
    }

    #[test]
    fn discovery_custom_keys_with_n0_mode_is_error() {
        for d in [
            DiscoverySettings { pkarr_relay: Some("https://dns.example.com/pkarr".into()), ..Default::default() },
            DiscoverySettings { dns_origin: Some("dns.example.com".into()), ..Default::default() },
        ] {
            let err = d.to_address_lookup().unwrap_err();
            assert!(err.to_string().contains("custom"), "{err}");
        }
        // An explicit "none" may keep them around.
        let d = DiscoverySettings {
            mode: DiscoveryChoice::None,
            pkarr_relay: Some("https://dns.example.com/pkarr".into()),
            ..Default::default()
        };
        assert_eq!(d.to_address_lookup().unwrap(), AddressLookupMode::None);
    }

    #[test]
    fn relay_settings_debug_redacts_token() {
        let s = RelaySettings {
            auth_token: Some("super-secret-token".into()),
            ..custom(&["https://relay.example.com"])
        };
        let dbg = format!("{s:?} {s:#?}");
        assert!(!dbg.contains("super-secret-token"), "{dbg}");
        assert!(dbg.contains("relay.example.com"), "{dbg}");
    }

    #[test]
    fn discovery_defaults_are_n0_with_mdns() {
        let d = DiscoverySettings::default();
        assert_eq!(d.mode, DiscoveryChoice::N0);
        assert!(d.mdns);
        let parsed: DiscoverySettings = toml::from_str("").unwrap();
        assert_eq!(parsed, d);
        assert_eq!(d.to_address_lookup().unwrap(), AddressLookupMode::N0);
    }

    #[test]
    fn discovery_none_gives_no_lookup() {
        let d = DiscoverySettings { mode: DiscoveryChoice::None, ..Default::default() };
        assert_eq!(d.to_address_lookup().unwrap(), AddressLookupMode::None);
    }

    #[test]
    fn discovery_custom_requires_pkarr_relay() {
        let d = DiscoverySettings { mode: DiscoveryChoice::Custom, ..Default::default() };
        let err = d.to_address_lookup().unwrap_err();
        assert!(err.to_string().contains("pkarr_relay"), "{err}");
    }

    #[test]
    fn discovery_custom_rejects_bad_pkarr_url() {
        let d = DiscoverySettings {
            mode: DiscoveryChoice::Custom,
            pkarr_relay: Some("::nope".into()),
            ..Default::default()
        };
        let err = d.to_address_lookup().unwrap_err();
        assert!(err.to_string().contains("::nope"), "{err}");
    }

    #[test]
    fn discovery_custom_with_pkarr_and_dns_origin() {
        let d = DiscoverySettings {
            mode: DiscoveryChoice::Custom,
            pkarr_relay: Some("https://dns.example.com/pkarr".into()),
            dns_origin: Some("dns.example.com".into()),
            mdns: false,
        };
        assert_eq!(
            d.to_address_lookup().unwrap(),
            AddressLookupMode::Custom {
                pkarr_relay: "https://dns.example.com/pkarr".parse().unwrap(),
                dns_origin: Some("dns.example.com".into()),
            }
        );
        // An empty dns_origin counts as unset.
        let d = DiscoverySettings { dns_origin: Some(String::new()), ..d };
        assert!(matches!(
            d.to_address_lookup().unwrap(),
            AddressLookupMode::Custom { dns_origin: None, .. }
        ));
    }

    #[test]
    fn discovery_settings_toml_round_trip() {
        let d = DiscoverySettings {
            mode: DiscoveryChoice::Custom,
            pkarr_relay: Some("https://dns.example.com/pkarr".into()),
            dns_origin: Some("dns.example.com".into()),
            mdns: false,
        };
        let back: DiscoverySettings = toml::from_str(&toml::to_string(&d).unwrap()).unwrap();
        assert_eq!(back, d);
        let parsed: DiscoverySettings = toml::from_str("mode = \"none\"").unwrap();
        assert_eq!(parsed.mode, DiscoveryChoice::None);
        assert!(parsed.mdns, "mdns defaults to true when omitted");
    }

    #[test]
    fn apply_settings_sets_relay_lookup_and_mdns() {
        let mut config = MeshConfig::default();
        let relay = RelaySettings { mode: RelayChoice::Disabled, ..Default::default() };
        let discovery = DiscoverySettings {
            mode: DiscoveryChoice::None,
            mdns: false,
            ..Default::default()
        };
        apply_settings(&mut config, &relay, &discovery).unwrap();
        assert!(matches!(config.relay_mode, RelayMode::Disabled));
        assert_eq!(config.address_lookup, AddressLookupMode::None);
        assert!(!config.enable_mdns);
        // Invalid settings are an error.
        assert!(apply_settings(&mut config, &custom(&[]), &discovery).is_err());
    }

    #[test]
    fn describe_relay_mode_never_shows_token() {
        assert_eq!(describe_relay_mode(&RelayMode::Default), "n0 default");
        assert_eq!(describe_relay_mode(&RelayMode::Disabled), "disabled");
        let mode = RelaySettings {
            auth_token: Some("super-secret-token".into()),
            ..custom(&["https://relay.example.com"])
        }
        .to_relay_mode_with_env_token(None)
        .unwrap();
        let text = describe_relay_mode(&mode);
        assert!(text.contains("relay.example.com"), "{text}");
        assert!(text.contains("token"), "{text}");
        assert!(!text.contains("super-secret-token"), "{text}");
    }

    #[test]
    fn describe_home_relay_prefers_connected_url() {
        let url: RelayUrl = "https://relay.example.com".parse().unwrap();
        let custom_mode = custom(&["https://relay.example.com"])
            .to_relay_mode_with_env_token(Some("tok"))
            .unwrap();
        assert!(describe_home_relay(Some(&url), &custom_mode).starts_with("https://relay.example.com"));
        assert_eq!(describe_home_relay(None, &RelayMode::Default), "n0 default");
        assert_eq!(describe_home_relay(None, &RelayMode::Disabled), "disabled");
        let text = describe_home_relay(None, &custom_mode);
        assert!(text.contains("relay.example.com") && text.contains("not connected"), "{text}");
    }

    #[test]
    fn mesh_config_debug_redacts_relay_token() {
        let config = MeshConfig {
            relay_mode: RelaySettings {
                auth_token: Some("super-secret-token".into()),
                ..custom(&["https://relay.example.com"])
            }
            .to_relay_mode_with_env_token(None)
            .unwrap(),
            ..MeshConfig::default()
        };
        let dbg = format!("{config:?} {config:#?}");
        assert!(!dbg.contains("super-secret-token"), "{dbg}");
        assert!(dbg.contains("relay.example.com"), "{dbg}");
    }

    mod cli {
        use super::super::*;
        use clap::Parser;

        #[derive(Parser, Debug)]
        struct Cli {
            #[command(flatten)]
            net: NetArgs,
        }

        fn parse(args: &[&str]) -> std::result::Result<NetArgs, clap::Error> {
            let mut argv = vec!["test"];
            argv.extend_from_slice(args);
            Cli::try_parse_from(argv).map(|c| c.net)
        }

        #[test]
        fn no_relay_help_says_addresses_are_still_published() {
            use clap::CommandFactory;
            let cmd = Cli::command();
            let arg = cmd.get_arguments().find(|a| a.get_id() == "no_relay").unwrap();
            let help = arg.get_help().unwrap().to_string();
            assert!(!help.contains("LAN / direct connections only"), "{help}");
            assert!(help.contains("--discovery none"), "{help}");
        }

        #[test]
        fn no_flags_mean_n0_defaults() {
            let net = parse(&[]).unwrap();
            assert_eq!(net.relay_settings(), RelaySettings::default());
            assert_eq!(net.discovery_settings(), DiscoverySettings::default());
        }

        #[test]
        fn relay_flags_imply_custom() {
            let net = parse(&[
                "--relay",
                "https://a.example.com",
                "--relay",
                "https://b.example.com",
                "--relay-quic-port",
                "9000",
            ])
            .unwrap();
            assert_eq!(
                net.relay_settings(),
                RelaySettings {
                    mode: RelayChoice::Custom,
                    urls: vec!["https://a.example.com".into(), "https://b.example.com".into()],
                    auth_token: None,
                    quic_port: Some(9000),
                }
            );
        }

        #[test]
        fn no_relay_disables_and_conflicts_with_relay() {
            let net = parse(&["--no-relay"]).unwrap();
            assert_eq!(net.relay_settings().mode, RelayChoice::Disabled);
            assert!(parse(&["--no-relay", "--relay", "https://a.example.com"]).is_err());
        }

        #[test]
        fn quic_port_requires_relay() {
            assert!(parse(&["--relay-quic-port", "9000"]).is_err());
        }

        #[test]
        fn token_is_not_a_flag() {
            assert!(parse(&["--relay-token", "x"]).is_err());
            assert!(parse(&["--auth-token", "x"]).is_err());
        }

        #[test]
        fn discovery_flags() {
            let net = parse(&[
                "--discovery",
                "custom",
                "--pkarr-relay",
                "https://dns.example.com/pkarr",
                "--dns-origin",
                "dns.example.com",
                "--no-mdns",
            ])
            .unwrap();
            assert_eq!(
                net.discovery_settings(),
                DiscoverySettings {
                    mode: DiscoveryChoice::Custom,
                    pkarr_relay: Some("https://dns.example.com/pkarr".into()),
                    dns_origin: Some("dns.example.com".into()),
                    mdns: false,
                }
            );
            assert_eq!(parse(&["--discovery", "none"]).unwrap().discovery_settings().mode, DiscoveryChoice::None);
            assert!(parse(&["--discovery", "bogus"]).is_err());
            // --pkarr-relay / --dns-origin without --discovery custom: error, not ignored.
            let net = parse(&["--pkarr-relay", "https://dns.example.com/pkarr"]).unwrap();
            assert!(net.apply(&mut MeshConfig::default()).is_err());
            // Validation happens on apply.
            let net = parse(&["--discovery", "custom"]).unwrap();
            assert!(net.apply(&mut MeshConfig::default()).is_err());
        }
    }

    mod identity_file {
        use super::super::*;

        fn temp_path(name: &str) -> std::path::PathBuf {
            let dir = std::env::temp_dir().join(format!(
                "mesh-node-test-{}-{name}-{}",
                std::process::id(),
                rand::random::<u64>()
            ));
            dir.join("sub").join("identity.key")
        }

        #[test]
        fn creates_missing_file_then_reloads_same_seed() {
            let path = temp_path("create");
            let seed = load_or_create_identity(&path).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), seed.to_vec());
            assert_eq!(load_or_create_identity(&path).unwrap(), seed);
            let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
        }

        #[test]
        fn wrong_length_is_error_and_untouched() {
            let path = temp_path("bad");
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, b"short").unwrap();
            let err = load_or_create_identity(&path).unwrap_err();
            assert!(err.to_string().contains("32"), "{err}");
            assert_eq!(std::fs::read(&path).unwrap(), b"short");
            let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
        }
    }

    #[test]
    fn relay_settings_toml_round_trip() {
        let s = RelaySettings {
            auth_token: Some("tok".into()),
            quic_port: Some(7843),
            ..custom(&["https://relay.example.com"])
        };
        let text = toml::to_string(&s).unwrap();
        let back: RelaySettings = toml::from_str(&text).unwrap();
        assert_eq!(back, s);
        // Every key is optional.
        let empty: RelaySettings = toml::from_str("").unwrap();
        assert_eq!(empty, RelaySettings::default());
        let parsed: RelaySettings =
            toml::from_str("mode = \"custom\"\nurls = [\"https://r.example.com\"]").unwrap();
        assert_eq!(parsed, custom(&["https://r.example.com"]));
    }

    fn some_id() -> NodeId {
        NodeId(iroh::SecretKey::from_bytes(&[7u8; 32]).public())
    }

    #[test]
    fn parse_seed_accepts_ticket() {
        let id = some_id();
        let ticket = EndpointTicket::new(EndpointAddr::new(id.0));
        let parsed = parse_seed(&ticket.to_string()).expect("ticket should parse");
        assert_eq!(parsed.endpoint_addr().id, id.0);
    }

    #[test]
    fn parse_seed_accepts_bare_node_id() {
        let id = some_id();
        let parsed = parse_seed(&id.0.to_string()).expect("bare id should parse");
        assert_eq!(parsed.endpoint_addr().id, id.0);
    }

    #[test]
    fn parse_seed_rejects_garbage() {
        assert!(parse_seed("not a ticket").is_none());
        assert!(parse_seed("").is_none());
    }
}
