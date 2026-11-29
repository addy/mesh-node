//! Custom relay + address-lookup tests against in-process servers (no internet):
//! a token-gated iroh-relay and a local pkarr relay.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::tls::CaTlsConfig;
use iroh::{EndpointAddr, EndpointId, RelayMap, RelayMode, RelayUrl, TransportAddr};
use iroh_relay::server::{Access, AccessControl, ClientRequest, Server};
use iroh_tickets::endpoint::EndpointTicket;
use mesh_node::config::AddressLookupMode;
use mesh_node::netcfg::{RelayChoice, RelaySettings};
use mesh_node::{MeshConfig, MeshEvent, MeshNode};
use tokio::time::sleep;

const TOKEN: &str = "test-shared-token";

/// Every (endpoint, presented token) a relay's access control saw.
type Attempts = Arc<Mutex<Vec<(EndpointId, Option<String>)>>>;

/// Admits a client only if it presents the expected bearer token (what
/// iroh-relay's `access.shared_token` does), recording every attempt.
#[derive(Debug)]
struct TokenAccess(&'static str, Attempts);

impl AccessControl for TokenAccess {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        let token = request.auth_token().map(|t| t.to_string());
        self.1.lock().unwrap().push((request.endpoint_id(), token));
        if request.auth_token().as_deref() == Some(self.0) {
            Access::Allow
        } else {
            Access::Deny { reason: None }
        }
    }
}

struct TestRelay {
    url: RelayUrl,
    quic_port: Option<u16>,
    /// Connect attempts seen by the gated relay (empty for open relays).
    attempts: Attempts,
    _server: Server,
}

async fn gated_relay() -> TestRelay {
    let attempts = Attempts::default();
    let access = Arc::new(TokenAccess(TOKEN, attempts.clone()));
    let (map, url, server) = iroh::test_utils::run_relay_server_with_access(true, access)
        .await
        .expect("relay server");
    TestRelay { quic_port: quic_port_of(&map), url, attempts, _server: server }
}

async fn open_relay() -> TestRelay {
    let (map, url, server) = iroh::test_utils::run_relay_server_with(true)
        .await
        .expect("relay server");
    TestRelay { quic_port: quic_port_of(&map), url, attempts: Attempts::default(), _server: server }
}

fn quic_port_of(map: &RelayMap) -> Option<u16> {
    let relays: Vec<Arc<iroh::RelayConfig>> = map.relays();
    relays.first().and_then(|r| r.quic.as_ref().map(|q| q.port))
}

/// RelayMode for `relay` built through the same RelaySettings path the CLIs and
/// config.toml use.
fn relay_mode(relay: &TestRelay, token: Option<&str>) -> RelayMode {
    RelaySettings {
        mode: RelayChoice::Custom,
        urls: vec![relay.url.to_string()],
        auth_token: token.map(str::to_string),
        quic_port: relay.quic_port,
    }
    .to_relay_mode_with_env_token(None)
    .expect("valid relay settings")
}

/// Hermetic config (loopback, no mDNS, no global lookup) using the given relay.
fn relay_config(relay_mode: RelayMode) -> MeshConfig {
    MeshConfig {
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        relay_mode,
        address_lookup: AddressLookupMode::None,
        relay_ca_tls: Some(CaTlsConfig::insecure_skip_verify()),
        enable_mdns: false,
        min_degree: 1,
        max_degree: 3,
        rebalance_interval: Duration::from_secs(2),
        max_discovery_retries: 3,
        recovery_base_delay: Duration::from_millis(100),
        connect_timeout: Duration::from_secs(5),
        startup_readiness_timeout: Duration::from_millis(1500),
        gossip_interval: Duration::from_millis(300),
        heartbeat_interval: Duration::from_millis(200),
        phi_check_interval: Duration::from_millis(500),
        ihave_timeout: Duration::from_millis(300),
        ihave_check_interval: Duration::from_millis(50),
        max_cached_messages: 100,
        ..MeshConfig::default()
    }
}

/// A ticket carrying only the node id + its home relay (direct addresses
/// stripped), so a dialer can reach it only through the relay.
fn relay_only_ticket(node: &MeshNode, relay: &RelayUrl) -> EndpointTicket {
    let id = node.endpoint_addr().id;
    EndpointTicket::new(EndpointAddr::from_parts(id, [TransportAddr::Relay(relay.clone())]))
}

#[tokio::test]
async fn right_token_connects_via_relay_and_chats() {
    let relay = gated_relay().await;

    let node_a = MeshNode::start(relay_config(relay_mode(&relay, Some(TOKEN)))).await.unwrap();
    let home = node_a.wait_home_relay(Duration::from_secs(10)).await;
    assert_eq!(home.as_ref(), Some(&relay.url), "A should be admitted to the gated relay");

    let ticket = relay_only_ticket(&node_a, &relay.url);
    let node_b = MeshNode::start(MeshConfig {
        seed_peers: vec![ticket],
        ..relay_config(relay_mode(&relay, Some(TOKEN)))
    })
    .await
    .unwrap();
    let mut events_b = node_b.subscribe();
    assert!(
        node_b.wait_home_relay(Duration::from_secs(10)).await.is_some(),
        "B should be admitted to the gated relay"
    );

    // Wait for the link (dialed via the relay-only ticket).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while node_b.connections().await.is_empty() {
        assert!(tokio::time::Instant::now() < deadline, "B never connected to A via the relay");
        sleep(Duration::from_millis(100)).await;
    }
    sleep(Duration::from_millis(800)).await;

    node_a.send_chat(b"hello through the relay").await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(MeshEvent::ChatMessageReceived { plaintext, .. }) = events_b.recv().await {
                if plaintext == b"hello through the relay" {
                    return;
                }
            }
        }
    })
    .await;
    assert!(got.is_ok(), "B should receive A's chat message");

    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

#[tokio::test]
async fn wrong_token_is_refused_by_relay() {
    let relay = gated_relay().await;

    let node_a = MeshNode::start(relay_config(relay_mode(&relay, Some(TOKEN)))).await.unwrap();
    assert!(node_a.wait_home_relay(Duration::from_secs(10)).await.is_some());
    let ticket = relay_only_ticket(&node_a, &relay.url);

    let node_c = MeshNode::start(MeshConfig {
        seed_peers: vec![ticket],
        connect_timeout: Duration::from_secs(3),
        ..relay_config(relay_mode(&relay, Some("wrong-token")))
    })
    .await
    .unwrap();
    assert_eq!(
        node_c.wait_home_relay(Duration::from_secs(3)).await,
        None,
        "the gated relay must refuse a wrong token"
    );
    assert!(
        !connects_within(&node_c, LINK_WINDOW).await,
        "C must not reach A without relay access"
    );

    node_c.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

/// How long the item-6 pair (refused / control) waits for D to reach A. The
/// open control connects in well under a second; same window for both.
const LINK_WINDOW: Duration = Duration::from_secs(10);

/// Poll until `node` has a connection or `window` passes; returns whether it did.
async fn connects_within(node: &MeshNode, window: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + window;
    while tokio::time::Instant::now() < deadline {
        if !node.connections().await.is_empty() {
            return true;
        }
        sleep(Duration::from_millis(100)).await;
    }
    false
}

/// Brief item 6: tickets don't carry tokens. A node whose own relay map does
/// not contain the gated relay dials the ticket's relay URL *without a token*
/// and is refused, so every node in a gated mesh must configure relay + token.
#[tokio::test]
async fn ticket_relay_outside_own_map_gets_no_token() {
    let gated = gated_relay().await;
    let other = open_relay().await;

    let node_a = MeshNode::start(relay_config(relay_mode(&gated, Some(TOKEN)))).await.unwrap();
    assert!(node_a.wait_home_relay(Duration::from_secs(10)).await.is_some());
    let ticket = relay_only_ticket(&node_a, &gated.url);

    // D has its own (open) relay and knows nothing about the gated one.
    let node_d = MeshNode::start(MeshConfig {
        seed_peers: vec![ticket],
        ..relay_config(relay_mode(&other, None))
    })
    .await
    .unwrap();
    assert!(
        !connects_within(&node_d, LINK_WINDOW).await,
        "D must not reach A through the gated relay without the token"
    );

    // The gated relay saw D dial it (from the ticket's relay URL), every time
    // with no token at all.
    let d_id = node_d.endpoint_addr().id;
    let tokens: Vec<Option<String>> = gated
        .attempts
        .lock()
        .unwrap()
        .iter()
        .filter(|(id, _)| *id == d_id)
        .map(|(_, token)| token.clone())
        .collect();
    assert!(!tokens.is_empty(), "D should have tried the ticket's relay");
    assert!(tokens.iter().all(Option::is_none), "D sent a token: {tokens:?}");

    node_d.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

/// Control for the test above, with identical timing: with an *open* relay in
/// the ticket the same cross-relay dial succeeds, so the refusal above is the
/// missing token.
#[tokio::test]
async fn ticket_relay_outside_own_map_works_when_relay_is_open() {
    let a_relay = open_relay().await;
    let d_relay = open_relay().await;

    let node_a = MeshNode::start(relay_config(relay_mode(&a_relay, None))).await.unwrap();
    assert!(node_a.wait_home_relay(Duration::from_secs(10)).await.is_some());
    let ticket = relay_only_ticket(&node_a, &a_relay.url);

    let node_d = MeshNode::start(MeshConfig {
        seed_peers: vec![ticket],
        ..relay_config(relay_mode(&d_relay, None))
    })
    .await
    .unwrap();
    assert!(
        connects_within(&node_d, LINK_WINDOW).await,
        "D should reach A via A's open relay"
    );

    node_d.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

#[tokio::test]
async fn custom_address_lookup_publishes_to_own_pkarr_server() {
    let relay = gated_relay().await;
    let dns = iroh::test_utils::DnsPkarrServer::run().await.expect("pkarr server");

    let node = MeshNode::start(MeshConfig {
        address_lookup: AddressLookupMode::Custom {
            pkarr_relay: dns.pkarr_url().clone(),
            dns_origin: None,
        },
        ..relay_config(relay_mode(&relay, Some(TOKEN)))
    })
    .await
    .unwrap();
    assert!(node.wait_home_relay(Duration::from_secs(10)).await.is_some());

    dns.on_endpoint(&node.endpoint_addr().id, Duration::from_secs(10))
        .await
        .expect("node should publish its record to the custom pkarr relay");

    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn doctor_passes_with_right_token_and_fails_stage2_with_wrong_token() {
    use mesh_node::{run_doctor, CheckStatus};

    let relay = gated_relay().await;
    let node_a = MeshNode::start(relay_config(relay_mode(&relay, Some(TOKEN))))
        .await
        .unwrap();
    assert!(
        node_a.wait_home_relay(Duration::from_secs(10)).await.is_some(),
        "A should connect to gated relay"
    );
    let ticket = relay_only_ticket(&node_a, &relay.url);

    // 1. Right token -> Stage 2 (Relay) passes & Stage 5 (Seed Probe) passes via relayed path!
    let good_settings = RelaySettings {
        mode: RelayChoice::Custom,
        urls: vec![relay.url.to_string()],
        auth_token: Some(TOKEN.into()),
        quic_port: relay.quic_port,
    };
    let good_report = run_doctor(
        relay_config(relay_mode(&relay, Some(TOKEN))),
        &good_settings,
        Some(ticket.clone()),
        Duration::from_secs(8),
    )
    .await;
    assert!(
        good_report.is_healthy(),
        "doctor with right token must be healthy:\n{good_report}"
    );
    let relay_stage = good_report
        .stages
        .iter()
        .find(|s| s.name == "Relay")
        .expect("Relay stage");
    assert_eq!(relay_stage.status, CheckStatus::Pass, "{good_report}");
    let seed_stage = good_report
        .stages
        .iter()
        .find(|s| s.name == "Seed Probe")
        .expect("Seed Probe stage");
    assert_eq!(seed_stage.status, CheckStatus::Pass, "{good_report}");
    assert!(
        seed_stage.summary.contains("relayed"),
        "expected relayed path in Stage 5 summary, got: {}",
        seed_stage.summary
    );

    // 2. Wrong token -> Stage 2 (Relay) fails with clear auth remediation!
    let bad_settings = RelaySettings {
        mode: RelayChoice::Custom,
        urls: vec![relay.url.to_string()],
        auth_token: Some("wrong-token".into()),
        quic_port: relay.quic_port,
    };
    let bad_report = run_doctor(
        relay_config(relay_mode(&relay, Some("wrong-token"))),
        &bad_settings,
        None,
        Duration::from_secs(5),
    )
    .await;
    assert!(
        !bad_report.is_healthy(),
        "doctor with wrong token must be unhealthy:\n{bad_report}"
    );
    let bad_relay_stage = bad_report
        .stages
        .iter()
        .find(|s| s.name == "Relay")
        .expect("Relay stage");
    assert_eq!(bad_relay_stage.status, CheckStatus::Fail, "{bad_report}");
    assert!(
        bad_relay_stage
            .remediation
            .as_deref()
            .is_some_and(|r| r.contains("MESH_RELAY_TOKEN")),
        "expected MESH_RELAY_TOKEN remediation, got: {:?}",
        bad_relay_stage.remediation
    );

    node_a.shutdown().await.unwrap();
}
