//! Custom relay + address-lookup tests against in-process servers (no internet):
//! a token-gated iroh-relay and a local pkarr relay.

use std::sync::Arc;
use std::time::Duration;

use iroh::tls::CaTlsConfig;
use iroh::{EndpointAddr, RelayMap, RelayMode, RelayUrl, TransportAddr};
use iroh_relay::server::{Access, AccessControl, ClientRequest, Server};
use iroh_tickets::endpoint::EndpointTicket;
use mesh_node::config::AddressLookupMode;
use mesh_node::netcfg::{RelayChoice, RelaySettings};
use mesh_node::{MeshConfig, MeshEvent, MeshNode};
use tokio::time::sleep;

const TOKEN: &str = "test-shared-token";

/// Admits a client only if it presents the expected bearer token (what
/// iroh-relay's `access.shared_token` does).
#[derive(Debug)]
struct TokenAccess(&'static str);

impl AccessControl for TokenAccess {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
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
    _server: Server,
}

async fn gated_relay() -> TestRelay {
    let (map, url, server) =
        iroh::test_utils::run_relay_server_with_access(true, Arc::new(TokenAccess(TOKEN)))
            .await
            .expect("relay server");
    TestRelay { quic_port: quic_port_of(&map), url, _server: server }
}

async fn open_relay() -> TestRelay {
    let (map, url, server) = iroh::test_utils::run_relay_server_with(true)
        .await
        .expect("relay server");
    TestRelay { quic_port: quic_port_of(&map), url, _server: server }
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
    assert!(node_c.connections().await.is_empty(), "C must not reach A without relay access");

    node_c.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

/// Brief item 6: tickets don't carry tokens. A node whose own relay map does
/// not contain the gated relay dials the ticket's relay URL without a token and
/// is refused, so every node in a gated mesh must configure relay + token.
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
        connect_timeout: Duration::from_secs(3),
        ..relay_config(relay_mode(&other, None))
    })
    .await
    .unwrap();
    assert_eq!(node_d.wait_home_relay(Duration::from_secs(10)).await.as_ref(), Some(&other.url));
    assert!(
        node_d.connections().await.is_empty(),
        "D must not reach A through the gated relay without the token"
    );

    node_d.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

/// Control for the test above: with an *open* relay in the ticket, the same
/// cross-relay dial succeeds, so the failure above is the missing token.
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
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while node_d.connections().await.is_empty() {
        assert!(tokio::time::Instant::now() < deadline, "D should reach A via A's open relay");
        sleep(Duration::from_millis(100)).await;
    }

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
