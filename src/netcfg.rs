//! String-facing network settings shared by all binaries: seed parsing, relay
//! selection and address-lookup (discovery) selection.

use std::str::FromStr;

use iroh::{EndpointAddr, RelayConfig, RelayMap, RelayMode, RelayUrl};
use iroh_tickets::endpoint::EndpointTicket;
use serde::{Deserialize, Serialize};

use crate::config::{AddressLookupMode, MeshConfig};
use crate::error::{MeshError, Result};
use crate::identity::NodeId;

/// Environment variable holding the relay access token. When set and non-empty
/// it overrides `RelaySettings::auth_token`. The CLIs read the token only from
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
    /// No relays: LAN / direct connections only.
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
    /// Build the iroh [`RelayMode`]. The token comes from `MESH_RELAY_TOKEN` when
    /// that is set and non-empty, else from `auth_token`.
    pub fn to_relay_mode(&self) -> Result<RelayMode> {
        let env = std::env::var(RELAY_TOKEN_ENV).ok();
        self.to_relay_mode_with_env_token(env.as_deref())
    }

    /// Like [`Self::to_relay_mode`], with the env token passed in (testable).
    pub fn to_relay_mode_with_env_token(&self, env_token: Option<&str>) -> Result<RelayMode> {
        match self.mode {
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
                let token = env_token
                    .filter(|t| !t.is_empty())
                    .or(self.auth_token.as_deref().filter(|t| !t.is_empty()));
                Ok(RelayMode::Custom(match token {
                    Some(token) => map.with_auth_token(token),
                    None => map,
                }))
            }
        }
    }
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
        match self.mode {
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
    fn relay_env_token_applies_without_config_token() {
        let relays = relays_of(
            custom(&["https://relay.example.com"])
                .to_relay_mode_with_env_token(Some("env-token"))
                .unwrap(),
        );
        assert_eq!(relays[0].auth_token.as_deref(), Some("env-token"));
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
