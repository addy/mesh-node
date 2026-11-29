//! Structured node diagnostics and 5-stage preflight self-check (`doctor`).

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use iroh::RelayUrl;
use iroh_tickets::endpoint::EndpointTicket;

use crate::config::MeshConfig;
use crate::crypto;
use crate::discovery::actor::SeedDiag;
use crate::event::MeshEvent;
use crate::identity::NodeId;
use crate::netcfg::{check_ticket_relay_mismatch, RelaySettings};
use crate::node::MeshNode;
use crate::protocol::messages::RejectReason;

/// Diagnostic snapshot for a single configured home relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayDiag {
    pub url: RelayUrl,
    pub connected: bool,
    pub last_error: Option<String>,
    pub auth_denied: bool,
}

/// Active transport path type for a peer connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkPathKind {
    Direct(SocketAddr),
    Relayed(RelayUrl),
    Unknown,
}

impl LinkPathKind {
    /// Compact badge label such as `[D 12ms]`, `[R 72ms]`, or `[?]`.
    pub fn short_badge(&self, rtt: Option<Duration>) -> String {
        let tag = match self {
            Self::Direct(_) => "D",
            Self::Relayed(_) => "R",
            Self::Unknown => "?",
        };
        match rtt {
            Some(d) => format!("[{tag} {}ms]", d.as_millis()),
            None => format!("[{tag}]"),
        }
    }

    /// Human-readable description of the path kind and remote address.
    pub fn describe(&self) -> String {
        match self {
            Self::Direct(addr) => format!("direct ({addr})"),
            Self::Relayed(url) => format!("relayed ({url})"),
            Self::Unknown => "unknown".to_string(),
        }
    }
}

impl fmt::Display for LinkPathKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.describe())
    }
}

/// Per-peer QUIC path and RTT telemetry snapshot.
#[derive(Debug, Clone)]
pub struct PeerLinkDiag {
    pub peer: NodeId,
    pub selected_path: LinkPathKind,
    pub rtt: Option<Duration>,
    pub direct_paths: usize,
    pub relayed_paths: usize,
}

/// Comprehensive live diagnostic snapshot of a running [`MeshNode`].
#[derive(Debug, Clone)]
pub struct NodeDiagnostics {
    pub node_id: NodeId,
    pub bound_sockets: Vec<SocketAddr>,
    pub relay_mode: String,
    pub relays_disabled: bool,
    pub relay_status: Vec<RelayDiag>,
    pub address_lookup: String,
    pub mdns_enabled: bool,
    pub mdns_active: bool,
    pub seeds: Vec<SeedDiag>,
    pub peer_links: Vec<PeerLinkDiag>,
    pub min_degree: usize,
}

/// Outcome of a single `doctor` preflight check stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Skip,
}

impl CheckStatus {
    pub fn marker(self) -> &'static str {
        match self {
            Self::Pass => "[PASS]",
            Self::Warn => "[WARN]",
            Self::Fail => "[FAIL]",
            Self::Skip => "[SKIP]",
        }
    }
}

/// One stage of a [`DoctorReport`].
#[derive(Debug, Clone)]
pub struct DoctorStage {
    pub name: &'static str,
    pub status: CheckStatus,
    pub summary: String,
    pub remediation: Option<String>,
}

/// Structured output of [`run_doctor`].
#[derive(Debug, Clone)]
pub struct DoctorReport {
    pub stages: Vec<DoctorStage>,
}

impl DoctorReport {
    /// Returns `true` iff no stage has [`CheckStatus::Fail`].
    pub fn is_healthy(&self) -> bool {
        self.stages.iter().all(|s| s.status != CheckStatus::Fail)
    }
}

impl fmt::Display for DoctorReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for stage in &self.stages {
            writeln!(f, "{} {}: {}", stage.status.marker(), stage.name, stage.summary)?;
            if let Some(ref fix) = stage.remediation {
                writeln!(f, "       Fix: {fix}")?;
            }
        }
        let fails = self
            .stages
            .iter()
            .filter(|s| s.status == CheckStatus::Fail)
            .count();
        let warns = self
            .stages
            .iter()
            .filter(|s| s.status == CheckStatus::Warn)
            .count();
        if fails == 0 {
            if warns == 0 {
                write!(f, "Result: HEALTHY")
            } else {
                write!(f, "Result: HEALTHY ({warns} warning(s))")
            }
        } else {
            write!(f, "Result: UNHEALTHY ({fails} failed, {warns} warning(s))")
        }
    }
}

/// Returns `true` if a relay error string indicates HTTP 401/403 or authentication refusal.
pub fn is_auth_denied_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("not authorized")
        || lower.contains("unauthorized")
        || lower.contains("forbidden")
        || lower.contains("401")
        || lower.contains("403")
        || lower.contains("auth denied")
        || lower.contains("authentication refused")
        || lower.contains("authentication failed")
}

/// Returns `true` if `ip` is globally routable (non-loopback, non-RFC1918,
/// non-link-local, non-ULA, non-CGNAT, non-multicast, non-unspecified).
pub fn is_globally_routable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            let is_cgnat = a == 100 && (64..=127).contains(&b);
            let is_doc = (a == 192 && b == 0 && c == 2)
                || (a == 198 && b == 51 && c == 100)
                || (a == 203 && b == 0 && c == 113);
            !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_unspecified()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && !is_cgnat
                && !is_doc
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_doc = segs[0] == 0x2001 && segs[1] == 0x0db8;
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !is_ula
                && !is_link_local
                && !is_doc
        }
    }
}

/// Run the deterministic 5-stage network and connectivity preflight self-check.
///
/// Stages:
/// 1. UDP Bind
/// 2. Relay Reachability & Auth
/// 3. QAD / NAT Public Address
/// 4. Address Lookup & mDNS
/// 5. Seed Probe (when `seed_probe` is `Some`)
///
/// Always shuts down the temporary probe node cleanly before returning.
pub async fn run_doctor(
    mut config: MeshConfig,
    local_relay: &RelaySettings,
    seed_probe: Option<EndpointTicket>,
    probe_timeout: Duration,
) -> DoctorReport {
    let mut stages = Vec::with_capacity(5);

    // Stage 1: bind a clean probe node without auto-dialing seeds during start().
    config.seed_peers.clear();
    config.startup_readiness_timeout = Duration::from_millis(100);
    if config.connect_timeout > probe_timeout {
        config.connect_timeout = probe_timeout;
    }

    let node = match MeshNode::start(config).await {
        Ok(node) => {
            let sockets = node.bound_sockets();
            if sockets.is_empty() {
                stages.push(DoctorStage {
                    name: "UDP Bind",
                    status: CheckStatus::Fail,
                    summary: "Endpoint bound zero UDP sockets".into(),
                    remediation: Some(
                        "Check local network interfaces and UDP firewall permissions".into(),
                    ),
                });
            } else {
                let addrs: Vec<String> = sockets.iter().map(ToString::to_string).collect();
                stages.push(DoctorStage {
                    name: "UDP Bind",
                    status: CheckStatus::Pass,
                    summary: format!(
                        "Bound {} socket(s): {}",
                        sockets.len(),
                        addrs.join(", ")
                    ),
                    remediation: None,
                });
            }
            node
        }
        Err(e) => {
            stages.push(DoctorStage {
                name: "UDP Bind",
                status: CheckStatus::Fail,
                summary: format!("Failed to bind UDP endpoint: {e}"),
                remediation: Some(
                    "Check if the UDP port is already in use or blocked by local firewall".into(),
                ),
            });
            return DoctorReport { stages };
        }
    };

    // Stage 2: Relay Reachability & Auth
    if node.relays_disabled() {
        stages.push(DoctorStage {
            name: "Relay",
            status: CheckStatus::Skip,
            summary: "Relays disabled (direct paths only)".into(),
            remediation: None,
        });
    } else {
        let relay_diags = node.wait_relay_or_auth_error(probe_timeout).await;
        if let Some(connected) = relay_diags.iter().find(|r| r.connected) {
            stages.push(DoctorStage {
                name: "Relay",
                status: CheckStatus::Pass,
                summary: format!("Connected to {}", connected.url),
                remediation: None,
            });
        } else if let Some(denied) = relay_diags.iter().find(|r| r.auth_denied) {
            let detail = denied
                .last_error
                .as_deref()
                .unwrap_or("authentication refused");
            stages.push(DoctorStage {
                name: "Relay",
                status: CheckStatus::Fail,
                summary: format!("Relay {} refused authentication: {detail}", denied.url),
                remediation: Some(
                    "Relay refused authentication — check MESH_RELAY_TOKEN or [relay].auth_token"
                        .into(),
                ),
            });
        } else {
            let detail = relay_diags
                .iter()
                .find_map(|r| {
                    r.last_error
                        .as_deref()
                        .map(|e| format!("{} ({e})", r.url))
                })
                .unwrap_or_else(|| "timed out waiting for home relay".into());
            stages.push(DoctorStage {
                name: "Relay",
                status: CheckStatus::Fail,
                summary: format!("Could not reach home relay: {detail}"),
                remediation: Some("Check relay URL, DNS/TLS, and firewall (TCP 443)".into()),
            });
        }
    }

    // Stage 3: QAD / NAT Public Address
    let public_ips: Vec<String> = node
        .endpoint_addr()
        .ip_addrs()
        .filter(|addr| is_globally_routable(addr.ip()))
        .map(ToString::to_string)
        .collect();
    if !public_ips.is_empty() {
        stages.push(DoctorStage {
            name: "QAD / NAT",
            status: CheckStatus::Pass,
            summary: format!("Discovered public address(es): {}", public_ips.join(", ")),
            remediation: None,
        });
    } else {
        stages.push(DoctorStage {
            name: "QAD / NAT",
            status: CheckStatus::Warn,
            summary: "Only local/private IPs discovered — symmetric NAT or UDP 7842 blocked (will use relay fallback)".into(),
            remediation: Some(
                "Allow outbound UDP 7842 (QAD) for direct NAT traversal, or rely on relay fallback"
                    .into(),
            ),
        });
    }

    // Stage 4: Address Lookup & mDNS
    let diag = node.diagnostics().await;
    let (mdns_status, mdns_desc, mdns_fix) = match (diag.mdns_enabled, diag.mdns_active) {
        (true, true) => (CheckStatus::Pass, "enabled & active", None),
        (true, false) => (
            CheckStatus::Warn,
            "enabled but unavailable",
            Some(
                "mDNS could not start (check LAN multicast/interfaces); seed tickets still work"
                    .into(),
            ),
        ),
        (false, _) => (CheckStatus::Pass, "disabled", None),
    };
    stages.push(DoctorStage {
        name: "Lookup & mDNS",
        status: mdns_status,
        summary: format!("Lookup: {}; mDNS: {mdns_desc}", diag.address_lookup),
        remediation: mdns_fix,
    });

    // Stage 5: Seed Probe
    match seed_probe {
        None => {
            stages.push(DoctorStage {
                name: "Seed Probe",
                status: CheckStatus::Skip,
                summary: "No seed provided (pass --seed <ticket> to probe a peer)".into(),
                remediation: None,
            });
        }
        Some(ticket) => {
            let target = NodeId(ticket.endpoint_addr().id);
            let target_short = crypto::to_hex(&target.as_bytes()[..4]);
            let mismatch = check_ticket_relay_mismatch(&ticket, local_relay);

            if target == node.id() {
                stages.push(DoctorStage {
                    name: "Seed Probe",
                    status: CheckStatus::Fail,
                    summary: format!("Seed [{target_short}] matches this node's own identity"),
                    remediation: Some("Provide a different peer's ticket or NodeId".into()),
                });
            } else {
                let mut events = node.subscribe();
                let add_res = node.add_seed(ticket).await;
                if let Err(e) = add_res {
                    stages.push(DoctorStage {
                        name: "Seed Probe",
                        status: CheckStatus::Fail,
                        summary: format!("Could not start seed probe for [{target_short}]: {e}"),
                        remediation: None,
                    });
                } else {
                    enum ProbeOutcome {
                        Connected,
                        Rejected(RejectReason),
                        DialFailed(String),
                        Timeout,
                    }

                    let outcome = tokio::time::timeout(probe_timeout, async {
                        loop {
                            match events.recv().await {
                                Ok(MeshEvent::ConnectionEstablished(peer)) if peer == target => {
                                    return ProbeOutcome::Connected;
                                }
                                Ok(MeshEvent::ConnectionRejected { peer, reason })
                                    if peer == target =>
                                {
                                    return ProbeOutcome::Rejected(reason);
                                }
                                Ok(MeshEvent::SeedDialFailed { peer, reason })
                                    if peer == target =>
                                {
                                    return ProbeOutcome::DialFailed(reason);
                                }
                                Ok(_) => continue,
                                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                                    continue
                                }
                                Err(_) => return ProbeOutcome::Timeout,
                            }
                        }
                    })
                    .await
                    .unwrap_or(ProbeOutcome::Timeout);

                    match outcome {
                        ProbeOutcome::Connected => {
                            let post_diag = node.diagnostics().await;
                            let path_info = post_diag
                                .peer_links
                                .iter()
                                .find(|p| p.peer == target)
                                .map(|p| {
                                    let rtt = p
                                        .rtt
                                        .map(|d| format!(", RTT {}ms", d.as_millis()))
                                        .unwrap_or_default();
                                    format!("{}{}", p.selected_path.describe(), rtt)
                                })
                                .unwrap_or_else(|| "connected".into());
                            let mismatch_note = mismatch
                                .as_ref()
                                .map(|u| format!(" (note: ticket relay {u} not in local --relay)"))
                                .unwrap_or_default();
                            stages.push(DoctorStage {
                                name: "Seed Probe",
                                status: CheckStatus::Pass,
                                summary: format!(
                                    "Connected to [{target_short}] via {path_info}{mismatch_note}"
                                ),
                                remediation: None,
                            });
                        }
                        ProbeOutcome::Rejected(reason) => {
                            let (status, summary, fix) = match reason {
                                RejectReason::NoInvitation | RejectReason::AwaitingApproval => (
                                    CheckStatus::Warn,
                                    format!("Seed [{target_short}] reachable, awaiting invitation/approval ({reason})"),
                                    "Ask the host to approve your join request or send a mesh-invite:// link".into(),
                                ),
                                RejectReason::AtMaxDegree => (
                                    CheckStatus::Warn,
                                    format!("Seed [{target_short}] reachable, but at max connection capacity"),
                                    "Retry later or use another seed peer".into(),
                                ),
                                RejectReason::KeyRevoked => (
                                    CheckStatus::Fail,
                                    format!("Seed [{target_short}] rejected connection: key revoked"),
                                    "This identity key has been revoked on the mesh".into(),
                                ),
                                RejectReason::InvalidJoinToken => (
                                    CheckStatus::Fail,
                                    format!("Seed [{target_short}] rejected connection: invalid/expired join token"),
                                    "Ask the host for a fresh invite link".into(),
                                ),
                                RejectReason::Other(msg) => (
                                    CheckStatus::Warn,
                                    format!("Seed [{target_short}] rejected connection: {msg}"),
                                    "Check peer policy and retry".into(),
                                ),
                            };
                            stages.push(DoctorStage {
                                name: "Seed Probe",
                                status,
                                summary,
                                remediation: Some(fix),
                            });
                        }
                        ProbeOutcome::DialFailed(reason) => {
                            let (summary, fix) = if let Some(relay_url) = mismatch {
                                (
                                    format!(
                                        "Failed to reach [{target_short}] ({reason}); ticket uses custom relay {relay_url} not in local relay config"
                                    ),
                                    format!(
                                        "Pass --relay {relay_url} (and MESH_RELAY_TOKEN if gated) or use a mesh-invite:// bundle"
                                    ),
                                )
                            } else {
                                (
                                    format!("Failed to reach [{target_short}]: {reason}"),
                                    "Verify the seed is online, the ticket is current, and relay/firewall settings match".into(),
                                )
                            };
                            stages.push(DoctorStage {
                                name: "Seed Probe",
                                status: CheckStatus::Fail,
                                summary,
                                remediation: Some(fix),
                            });
                        }
                        ProbeOutcome::Timeout => {
                            let (summary, fix) = if let Some(relay_url) = mismatch {
                                (
                                    format!(
                                        "Timed out probing [{target_short}]; ticket uses custom relay {relay_url} not in local relay config"
                                    ),
                                    format!(
                                        "Pass --relay {relay_url} (and MESH_RELAY_TOKEN if gated) or use a mesh-invite:// bundle"
                                    ),
                                )
                            } else {
                                (
                                    format!(
                                        "Timed out after {}s probing [{target_short}]",
                                        probe_timeout.as_secs()
                                    ),
                                    "Verify the seed is online, the ticket is current, and relay/firewall settings match".into(),
                                )
                            };
                            stages.push(DoctorStage {
                                name: "Seed Probe",
                                status: CheckStatus::Fail,
                                summary,
                                remediation: Some(fix),
                            });
                        }
                    }
                }
            }
        }
    }

    let _ = node.shutdown().await;
    DoctorReport { stages }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn doctor_report_is_healthy_and_formats_cleanly() {
        let healthy = DoctorReport {
            stages: vec![
                DoctorStage {
                    name: "UDP Bind",
                    status: CheckStatus::Pass,
                    summary: "Bound 1 socket(s): 127.0.0.1:4242".into(),
                    remediation: None,
                },
                DoctorStage {
                    name: "QAD / NAT",
                    status: CheckStatus::Warn,
                    summary: "Only private IPs".into(),
                    remediation: Some("Allow UDP 7842".into()),
                },
                DoctorStage {
                    name: "Seed Probe",
                    status: CheckStatus::Skip,
                    summary: "No seed provided".into(),
                    remediation: None,
                },
            ],
        };
        assert!(healthy.is_healthy());
        let rendered = healthy.to_string();
        assert!(rendered.contains("[PASS] UDP Bind: Bound 1 socket(s): 127.0.0.1:4242"));
        assert!(rendered.contains("[WARN] QAD / NAT: Only private IPs"));
        assert!(rendered.contains("       Fix: Allow UDP 7842"));
        assert!(rendered.contains("[SKIP] Seed Probe: No seed provided"));
        assert!(rendered.contains("Result: HEALTHY (1 warning(s))"));

        let unhealthy = DoctorReport {
            stages: vec![DoctorStage {
                name: "Relay",
                status: CheckStatus::Fail,
                summary: "Relay refused authentication".into(),
                remediation: Some("Check MESH_RELAY_TOKEN".into()),
            }],
        };
        assert!(!unhealthy.is_healthy());
        let bad_rendered = unhealthy.to_string();
        assert!(bad_rendered.contains("[FAIL] Relay: Relay refused authentication"));
        assert!(bad_rendered.contains("       Fix: Check MESH_RELAY_TOKEN"));
        assert!(bad_rendered.contains("Result: UNHEALTHY (1 failed, 0 warning(s))"));
    }

    #[test]
    fn link_path_kind_badges_and_descriptions() {
        let direct = LinkPathKind::Direct("203.0.113.5:7777".parse().unwrap());
        assert_eq!(direct.short_badge(Some(Duration::from_millis(14))), "[D 14ms]");
        assert_eq!(direct.short_badge(None), "[D]");
        assert_eq!(direct.to_string(), "direct (203.0.113.5:7777)");

        let url = RelayUrl::from_str("https://relay.example.com/").unwrap();
        let relayed = LinkPathKind::Relayed(url);
        assert_eq!(relayed.short_badge(Some(Duration::from_millis(72))), "[R 72ms]");
        assert_eq!(relayed.short_badge(None), "[R]");
        assert!(relayed.to_string().contains("relayed (https://relay.example.com/)"));

        let unknown = LinkPathKind::Unknown;
        assert_eq!(unknown.short_badge(Some(Duration::from_millis(5))), "[? 5ms]");
        assert_eq!(unknown.short_badge(None), "[?]");
        assert_eq!(unknown.to_string(), "unknown");
    }

    #[test]
    fn auth_denied_error_detection() {
        assert!(is_auth_denied_error("HTTP 401 Unauthorized"));
        assert!(is_auth_denied_error("relay rejected: not authorized"));
        assert!(is_auth_denied_error("403 Forbidden"));
        assert!(is_auth_denied_error("Authentication failed"));
        assert!(!is_auth_denied_error("connection timed out"));
        assert!(!is_auth_denied_error("dns lookup failed"));
    }

    #[test]
    fn globally_routable_ip_classification() {
        assert!(is_globally_routable("8.8.8.8".parse().unwrap()));
        assert!(is_globally_routable("1.1.1.1".parse().unwrap()));
        assert!(is_globally_routable("2606:4700:4700::1111".parse().unwrap()));

        assert!(!is_globally_routable("127.0.0.1".parse().unwrap()));
        assert!(!is_globally_routable("10.0.0.1".parse().unwrap()));
        assert!(!is_globally_routable("172.16.5.1".parse().unwrap()));
        assert!(!is_globally_routable("192.168.1.10".parse().unwrap()));
        assert!(!is_globally_routable("169.254.1.1".parse().unwrap()));
        assert!(!is_globally_routable("100.64.0.1".parse().unwrap()));
        assert!(!is_globally_routable("0.0.0.0".parse().unwrap()));
        assert!(!is_globally_routable("::1".parse().unwrap()));
        assert!(!is_globally_routable("fe80::1".parse().unwrap()));
        assert!(!is_globally_routable("fc00::1".parse().unwrap()));
        assert!(!is_globally_routable("fd12:3456::1".parse().unwrap()));
    }

    #[test]
    fn relay_diag_and_peer_link_diag_equality_and_fields() {
        let url = RelayUrl::from_str("https://relay.example.com/").unwrap();
        let r = RelayDiag {
            url: url.clone(),
            connected: false,
            last_error: Some("not authorized".into()),
            auth_denied: true,
        };
        assert_eq!(r.url, url);
        assert!(r.auth_denied);
        assert!(!r.connected);

        let peer = NodeId(iroh::SecretKey::generate().public());
        let link = PeerLinkDiag {
            peer,
            selected_path: LinkPathKind::Direct("127.0.0.1:1234".parse().unwrap()),
            rtt: Some(Duration::from_millis(3)),
            direct_paths: 1,
            relayed_paths: 1,
        };
        assert_eq!(link.direct_paths, 1);
        assert_eq!(link.relayed_paths, 1);
        assert_eq!(link.rtt, Some(Duration::from_millis(3)));
    }
}
