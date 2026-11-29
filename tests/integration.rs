use std::time::{Duration, Instant};

use iroh::{EndpointAddr, RelayMode, TransportAddr};
use iroh_tickets::endpoint::EndpointTicket;
use mesh_node::crypto::Keypair;
use mesh_node::config::AddressLookupMode;
use mesh_node::{MeshConfig, MeshEvent, MeshNode, NodeId};
use tokio::time::sleep;

/// Hermetic test config: binds loopback, disables relays (so there is no
/// dependency on n0's relay / DNS infrastructure — connections are direct), and
/// uses fast timings. Peers are addressed by NodeId; bootstrapping is via seed
/// tickets (see [`seed_to`]) rather than auto-discovery.
fn test_config() -> MeshConfig {
    MeshConfig {
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        relay_mode: RelayMode::Disabled,
        address_lookup: AddressLookupMode::None,
        relay_ca_tls: None,
        // Bootstrap purely via seeds; disable mDNS so parallel tests on one
        // machine don't cross-discover each other's nodes.
        enable_mdns: false,
        min_degree: 1,
        max_degree: 3,
        rebalance_interval: Duration::from_secs(2),
        seed_peers: Vec::new(),
        max_discovery_retries: 3,
        recovery_base_delay: Duration::from_millis(100),
        connect_timeout: Duration::from_secs(5),
        startup_readiness_timeout: Duration::from_millis(1500),
        gossip_interval: Duration::from_millis(300),
        heartbeat_interval: Duration::from_millis(200),
        phi_check_interval: Duration::from_millis(500),
        phi_threshold: 8.0,
        phi_max_samples: 200,
        ghost_timeout: None,
        ihave_timeout: Duration::from_millis(300),
        ihave_check_interval: Duration::from_millis(50),
        max_cached_messages: 100,
        keypair_seed: None,
        require_invitation: false,
        founder_pub_key: None,
        trust_store_path: None,
        initial_nick: None,
        join_token: None,
        ephemeral_mode: false,
        max_file_size_bytes: mesh_node::DEFAULT_MAX_FILE_SIZE,
    }
}

/// A seed ticket pointing at a running node (carries its direct loopback address).
fn seed_to(node: &MeshNode) -> EndpointTicket {
    node.ticket()
}

#[tokio::test]
async fn single_node_starts_and_stops() {
    let node = MeshNode::start(test_config()).await.unwrap();
    sleep(Duration::from_millis(200)).await;
    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn two_nodes_connect_via_seed() {
    let node_a = MeshNode::start(test_config()).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    let config_b = MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    };
    let node_b = MeshNode::start(config_b).await.unwrap();
    sleep(Duration::from_millis(800)).await;

    let a_conns = node_a.connections().await;
    let b_conns = node_b.connections().await;

    assert!(
        !a_conns.is_empty() || !b_conns.is_empty(),
        "Nodes should be connected. A conns: {a_conns:?}, B conns: {b_conns:?}"
    );

    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

#[tokio::test]
async fn plumtree_broadcast_delivery() {
    let node_a = MeshNode::start(test_config()).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    let config_b = MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    };
    let node_b = MeshNode::start(config_b).await.unwrap();
    let mut events_b = node_b.subscribe();
    sleep(Duration::from_millis(800)).await;

    // Broadcast from A
    node_a.broadcast(b"hello from plumtree").await.unwrap();

    let deadline = sleep(Duration::from_secs(3));
    tokio::pin!(deadline);

    let mut received = false;
    loop {
        tokio::select! {
            _ = &mut deadline => break,
            event = events_b.recv() => {
                if let Ok(MeshEvent::BroadcastReceived { payload, .. }) = event {
                    if payload == b"hello from plumtree" {
                        received = true;
                        break;
                    }
                }
            }
        }
    }

    assert!(received, "Node B should have received the broadcast");

    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

#[tokio::test]
async fn three_node_cluster_formation() {
    let node_a = MeshNode::start(test_config()).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    let node_b = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    sleep(Duration::from_millis(300)).await;

    let node_c = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    sleep(Duration::from_millis(800)).await;

    let a_conns = node_a.connections().await;
    let b_conns = node_b.connections().await;
    let c_conns = node_c.connections().await;

    assert!(!a_conns.is_empty(), "Node A should have connections: {a_conns:?}");
    assert!(!b_conns.is_empty(), "Node B should have connections: {b_conns:?}");
    assert!(!c_conns.is_empty(), "Node C should have connections: {c_conns:?}");

    node_c.shutdown().await.unwrap();
    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

#[tokio::test]
async fn graceful_leave_propagation() {
    let node_a = MeshNode::start(test_config()).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    let node_b = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    let mut events_a = node_a.subscribe();
    sleep(Duration::from_millis(800)).await;

    let b_id = node_b.id();

    // B leaves gracefully
    node_b.shutdown().await.unwrap();

    let deadline = sleep(Duration::from_secs(3));
    tokio::pin!(deadline);

    let mut got_leave = false;
    loop {
        tokio::select! {
            _ = &mut deadline => break,
            event = events_a.recv() => {
                match event {
                    Ok(MeshEvent::NodeLeft(id)) if id == b_id => {
                        got_leave = true;
                        break;
                    }
                    Ok(MeshEvent::ConnectionLost(id)) if id == b_id => {
                        got_leave = true;
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    assert!(got_leave, "Node A should detect B's departure");

    node_a.shutdown().await.unwrap();
}

#[tokio::test]
async fn three_node_broadcast_reaches_all() {
    let node_a = MeshNode::start(test_config()).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    let node_b = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    sleep(Duration::from_millis(300)).await;

    let node_c = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    let mut events_b = node_b.subscribe();
    let mut events_c = node_c.subscribe();
    sleep(Duration::from_millis(800)).await;

    // Broadcast from A
    node_a.broadcast(b"broadcast to all").await.unwrap();

    let deadline = sleep(Duration::from_secs(4));
    tokio::pin!(deadline);

    let mut b_received = false;
    let mut c_received = false;

    loop {
        if b_received && c_received {
            break;
        }
        tokio::select! {
            _ = &mut deadline => break,
            event = events_b.recv(), if !b_received => {
                if let Ok(MeshEvent::BroadcastReceived { payload, .. }) = event {
                    if payload == b"broadcast to all" {
                        b_received = true;
                    }
                }
            }
            event = events_c.recv(), if !c_received => {
                if let Ok(MeshEvent::BroadcastReceived { payload, .. }) = event {
                    if payload == b"broadcast to all" {
                        c_received = true;
                    }
                }
            }
        }
    }

    assert!(b_received, "Node B should have received the broadcast");
    assert!(c_received, "Node C should have received the broadcast");

    node_c.shutdown().await.unwrap();
    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

#[tokio::test]
async fn connect_timeout_fires() {
    // A seed ticket pointing at TEST-NET-1 (RFC 5737) — guaranteed unreachable —
    // with relays disabled, so the dial can only time out.
    let bad_id = NodeId::random();
    let bad_addr =
        EndpointAddr::from_parts(bad_id.0, [TransportAddr::Ip("192.0.2.1:9999".parse().unwrap())]);
    let bad_ticket = EndpointTicket::new(bad_addr);

    let connect_timeout = Duration::from_secs(2);
    let startup_readiness_timeout = Duration::from_millis(500);

    let config = MeshConfig {
        seed_peers: vec![bad_ticket],
        connect_timeout,
        startup_readiness_timeout,
        ..test_config()
    };

    let start = Instant::now();
    let node = MeshNode::start(config).await.unwrap();
    let elapsed = start.elapsed();

    // Should finish within connect_timeout + startup_readiness_timeout + margin,
    // not hang indefinitely.
    let max_expected = connect_timeout + startup_readiness_timeout + Duration::from_secs(3);
    assert!(
        elapsed < max_expected,
        "Startup took {elapsed:?}, expected < {max_expected:?}"
    );

    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn three_nodes_seed_gossip_propagation() {
    // A and B form the initial pair (B seeds to A).
    let node_a = MeshNode::start(test_config()).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    let node_b = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    sleep(Duration::from_millis(800)).await;

    // C seeds to A only — it should learn about B through Scuttlebutt gossip and
    // (re)balance toward it.
    let node_c = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();

    // Wait for gossip propagation + possible rebalance.
    sleep(Duration::from_secs(4)).await;

    let a_conns = node_a.connections().await;
    let b_conns = node_b.connections().await;
    let c_conns = node_c.connections().await;

    assert!(!a_conns.is_empty(), "Node A should have connections: {a_conns:?}");
    assert!(!b_conns.is_empty(), "Node B should have connections: {b_conns:?}");
    assert!(!c_conns.is_empty(), "Node C should have connections: {c_conns:?}");

    node_c.shutdown().await.unwrap();
    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

// ── Chat integration tests ─────────────────────────────────────────

#[tokio::test]
async fn two_nodes_encrypted_broadcast() {
    let node_a = MeshNode::start(test_config()).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    let node_b = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    let mut events_b = node_b.subscribe();
    // Wait for gossip to propagate member ids.
    sleep(Duration::from_secs(2)).await;

    node_a.send_chat(b"hello encrypted world").await.unwrap();

    let deadline = sleep(Duration::from_secs(5));
    tokio::pin!(deadline);

    let mut received = false;
    loop {
        tokio::select! {
            _ = &mut deadline => break,
            event = events_b.recv() => {
                if let Ok(MeshEvent::ChatMessageReceived { plaintext, .. }) = event {
                    if plaintext == b"hello encrypted world" {
                        received = true;
                        break;
                    }
                }
            }
        }
    }

    assert!(received, "Node B should have received the encrypted broadcast");

    let a_history = node_a.chat_history(0).await;
    assert!(!a_history.is_empty(), "Node A should have the message in history");
    assert_eq!(a_history[0].plaintext, b"hello encrypted world");

    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

#[tokio::test]
async fn direct_message_delivery() {
    let node_a = MeshNode::start(test_config()).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    let node_b = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    let mut events_b = node_b.subscribe();
    sleep(Duration::from_secs(2)).await;

    let b_id = node_b.id();

    node_a.send_direct_chat(b_id, b"secret for B").await.unwrap();

    let deadline = sleep(Duration::from_secs(5));
    tokio::pin!(deadline);

    let mut received = false;
    loop {
        tokio::select! {
            _ = &mut deadline => break,
            event = events_b.recv() => {
                if let Ok(MeshEvent::ChatMessageReceived { plaintext, .. }) = event {
                    if plaintext == b"secret for B" {
                        received = true;
                        break;
                    }
                }
            }
        }
    }

    assert!(received, "Node B should have received the direct message");

    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

// ── Invitation integration tests ───────────────────────────────────

#[tokio::test]
async fn invitation_required_rejects_uninvited() {
    let config_a = MeshConfig {
        require_invitation: true,
        ..test_config()
    };
    let node_a = MeshNode::start(config_a).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    let node_b = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    sleep(Duration::from_secs(1)).await;

    // B should NOT be in A's topology graph (rejected due to no invitation).
    let a_conns = node_a.connections().await;
    assert!(
        a_conns.is_empty(),
        "Node A should have rejected B (no invitation). A conns: {a_conns:?}"
    );

    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

#[tokio::test]
async fn invitation_allows_connection() {
    // B uses a deterministic seed so we can predict its public key / NodeId.
    let b_seed = [2u8; 32];
    let b_keypair = Keypair::from_seed(b_seed);
    let b_pub_key = b_keypair.pub_key_bytes();

    let config_a = MeshConfig {
        require_invitation: true,
        ..test_config()
    };
    let node_a = MeshNode::start(config_a).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    // A invites B's public key (== B's NodeId).
    node_a.invite(b_pub_key).await.unwrap();
    sleep(Duration::from_millis(100)).await;

    let config_b = MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        keypair_seed: Some(b_seed),
        ..test_config()
    };
    let node_b = MeshNode::start(config_b).await.unwrap();
    sleep(Duration::from_secs(1)).await;

    let a_conns = node_a.connections().await;
    let b_conns = node_b.connections().await;
    assert!(
        !a_conns.is_empty() || !b_conns.is_empty(),
        "Nodes should be connected after invitation. A: {a_conns:?}, B: {b_conns:?}"
    );

    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

#[tokio::test]
async fn history_sync_on_join() {
    let node_a = MeshNode::start(test_config()).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    let node_b = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    sleep(Duration::from_secs(2)).await;

    // A sends a broadcast message before C joins.
    node_a.send_chat(b"message before C joined").await.unwrap();
    sleep(Duration::from_millis(500)).await;

    // C joins and syncs from A.
    let node_c = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    sleep(Duration::from_secs(2)).await;

    let a_id = node_a.id();
    node_c.sync_chat_from(a_id, 0).await.unwrap();

    sleep(Duration::from_secs(3)).await;

    let c_history = node_c.chat_history(0).await;
    assert!(!c_history.is_empty(), "Node C should have synced history from A");
    assert_eq!(c_history[0].plaintext, b"message before C joined");

    node_c.shutdown().await.unwrap();
    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

// ── Transport race tests ───────────────────────────────────────────

/// Pick a currently-free loopback UDP port (racy in theory, fine for tests).
fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Wait up to `timeout` for a ChatMessageReceived with `expected` plaintext.
async fn wait_for_chat(
    events: &mut tokio::sync::broadcast::Receiver<MeshEvent>,
    expected: &[u8],
    timeout: Duration,
) -> bool {
    let deadline = sleep(timeout);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => return false,
            event = events.recv() => {
                if let Ok(MeshEvent::ChatMessageReceived { plaintext, .. }) = event {
                    if plaintext == expected {
                        return true;
                    }
                }
            }
        }
    }
}

/// Both nodes seed each other and start at the same time, so each dials the other
/// while also accepting the other's inbound dial (two QUIC connections per pair).
/// The link must survive: neither side may evict the live connection when the
/// redundant one's loop exits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simultaneous_dial_keeps_link() {
    let (seed_a, seed_b) = ([11u8; 32], [12u8; 32]);
    let id_a = NodeId(iroh::SecretKey::from_bytes(&seed_a).public());
    let id_b = NodeId(iroh::SecretKey::from_bytes(&seed_b).public());
    let (port_a, port_b) = (free_udp_port(), free_udp_port());
    let addr_a: std::net::SocketAddr = format!("127.0.0.1:{port_a}").parse().unwrap();
    let addr_b: std::net::SocketAddr = format!("127.0.0.1:{port_b}").parse().unwrap();
    let ticket_a = EndpointTicket::new(EndpointAddr::from_parts(id_a.0, [TransportAddr::Ip(addr_a)]));
    let ticket_b = EndpointTicket::new(EndpointAddr::from_parts(id_b.0, [TransportAddr::Ip(addr_b)]));

    let config_a = MeshConfig {
        bind_addr: Some(addr_a),
        keypair_seed: Some(seed_a),
        seed_peers: vec![ticket_b],
        ..test_config()
    };
    let config_b = MeshConfig {
        bind_addr: Some(addr_b),
        keypair_seed: Some(seed_b),
        seed_peers: vec![ticket_a],
        ..test_config()
    };

    let (node_a, node_b) = tokio::join!(MeshNode::start(config_a), MeshNode::start(config_b));
    let (node_a, node_b) = (node_a.unwrap(), node_b.unwrap());
    assert_eq!(node_a.id(), id_a);
    assert_eq!(node_b.id(), id_b);
    let mut events_a = node_a.subscribe();
    let mut events_b = node_b.subscribe();

    // Let both dials settle, gossip converge, and any stale loop exit.
    sleep(Duration::from_secs(5)).await;

    // No link-loss event for the peer may have fired after startup.
    let lost = |events: &mut tokio::sync::broadcast::Receiver<MeshEvent>, peer: NodeId| {
        let mut bad = Vec::new();
        while let Ok(ev) = events.try_recv() {
            match ev {
                MeshEvent::ConnectionLost(id) | MeshEvent::NodeDied(id) | MeshEvent::NodeLeft(id)
                    if id == peer =>
                {
                    bad.push(format!("{ev:?}"))
                }
                MeshEvent::Disconnected => bad.push("Disconnected".into()),
                _ => {}
            }
        }
        bad
    };
    let lost_a = lost(&mut events_a, id_b);
    let lost_b = lost(&mut events_b, id_a);
    assert!(lost_a.is_empty(), "A saw link loss for B: {lost_a:?}");
    assert!(lost_b.is_empty(), "B saw link loss for A: {lost_b:?}");

    let a_conns = node_a.connections().await;
    let b_conns = node_b.connections().await;
    assert!(a_conns.contains(&id_b), "A should be connected to B: {a_conns:?}");
    assert!(b_conns.contains(&id_a), "B should be connected to A: {b_conns:?}");

    node_a.send_chat(b"a to b").await.unwrap();
    assert!(
        wait_for_chat(&mut events_b, b"a to b", Duration::from_secs(5)).await,
        "B should receive A's chat"
    );
    node_b.send_chat(b"b to a").await.unwrap();
    assert!(
        wait_for_chat(&mut events_a, b"b to a", Duration::from_secs(5)).await,
        "A should receive B's chat"
    );

    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

// ── Real-network smoke test (n0 relays) ────────────────────────────

/// Wait up to `timeout` for `node` to be *connected* to a home relay. (Not
/// `endpoint_addr().relay_urls()`: that keeps listing a relay that refused us.)
async fn wait_for_relay(node: &MeshNode, timeout: Duration) -> Option<String> {
    node.wait_home_relay(timeout).await.map(|url| url.to_string())
}

/// Exercises the `presets::N0` branch: n0 relays + DNS/pkarr, real network.
/// Run with: `cargo test -- --ignored n0_relay_smoke`
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs internet access to n0 relays"]
async fn n0_relay_smoke() {
    let relay_config = || MeshConfig {
        bind_addr: None,
        relay_mode: RelayMode::Default,
        address_lookup: AddressLookupMode::N0,
        enable_mdns: false,
        connect_timeout: Duration::from_secs(15),
        startup_readiness_timeout: Duration::from_secs(5),
        ..test_config()
    };

    let node_a = MeshNode::start(relay_config()).await.unwrap();
    let relay_a = wait_for_relay(&node_a, Duration::from_secs(15))
        .await
        .expect("A should get a home relay within 15 s");
    let ticket_a = seed_to(&node_a);
    assert!(
        ticket_a.endpoint_addr().relay_urls().next().is_some(),
        "A's ticket should carry its relay URL"
    );

    let node_b = MeshNode::start(MeshConfig {
        seed_peers: vec![ticket_a],
        ..relay_config()
    })
    .await
    .unwrap();
    let relay_b = wait_for_relay(&node_b, Duration::from_secs(15))
        .await
        .expect("B should get a home relay within 15 s");
    println!("A relay: {relay_a}, B relay: {relay_b}");

    let mut events_a = node_a.subscribe();
    let mut events_b = node_b.subscribe();

    // Connected (both sides see the edge) within 15 s.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let a = node_a.connections().await;
        let b = node_b.connections().await;
        if a.contains(&node_b.id()) && b.contains(&node_a.id()) {
            break;
        }
        assert!(Instant::now() < deadline, "nodes should connect: A {a:?}, B {b:?}");
        sleep(Duration::from_millis(200)).await;
    }
    // Let membership learn each other's ids (chat needs the recipient's key).
    sleep(Duration::from_secs(2)).await;

    node_a.send_chat(b"relay a to b").await.unwrap();
    assert!(
        wait_for_chat(&mut events_b, b"relay a to b", Duration::from_secs(10)).await,
        "B should receive A's chat"
    );
    node_b.send_chat(b"relay b to a").await.unwrap();
    assert!(
        wait_for_chat(&mut events_a, b"relay b to a", Duration::from_secs(10)).await,
        "A should receive B's chat"
    );

    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

/// A port-only bind (`--port P`, i.e. an unspecified-IP `bind_addr`) must bind
/// both 0.0.0.0:P and [::]:P, so a bootstrap node is reachable directly over v6
/// too (iroh otherwise leaves the v6 socket on an ephemeral port).
#[tokio::test]
async fn port_only_bind_uses_port_on_both_families() {
    let port = {
        let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let v6_available = std::net::UdpSocket::bind(("::", port)).is_ok();

    let node = MeshNode::start(MeshConfig {
        bind_addr: Some(std::net::SocketAddr::from(([0, 0, 0, 0], port))),
        ..test_config()
    })
    .await
    .unwrap();
    let sockets = node.bound_sockets();
    assert!(
        sockets.iter().any(|s| s.is_ipv4() && s.port() == port),
        "v4 should be bound on {port}: {sockets:?}"
    );
    if v6_available {
        assert!(
            sockets.iter().any(|s| s.is_ipv6() && s.port() == port),
            "v6 should be bound on {port} too: {sockets:?}"
        );
        // No leftover default socket on an ephemeral port.
        assert_eq!(sockets.len(), 2, "{sockets:?}");
    } else {
        eprintln!("IPv6 unavailable on this host; only checked v4");
    }
    node.shutdown().await.unwrap();
}


/// A free UDP port on both 0.0.0.0 and [::] (None if this host has no IPv6).
fn free_dual_port() -> Option<u16> {
    for _ in 0..20 {
        // Release the v4 probe before trying v6: a std v6 socket is dual-stack
        // on Linux and would collide with it.
        let port = {
            let v4 = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
            v4.local_addr().unwrap().port()
        };
        let v4_free = std::net::UdpSocket::bind(("0.0.0.0", port)).is_ok();
        if v4_free && std::net::UdpSocket::bind(("::", port)).is_ok() {
            return Some(port);
        }
    }
    None
}

/// `--port P` with [::]:P already taken (by a v6-only socket) must keep IPv6 on
/// an ephemeral port instead of losing it: iroh drops its own [::]:0 default
/// once we add a user-defined v6 bind, so a failed [::]:P would leave no v6.
#[tokio::test]
async fn port_only_bind_keeps_ipv6_ephemeral_when_v6_port_taken() {
    let Some(port) = free_dual_port() else {
        eprintln!("IPv6 unavailable on this host; skipping");
        return;
    };
    let holder = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None).unwrap();
    holder.set_only_v6(true).unwrap();
    holder
        .bind(&std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)).into())
        .unwrap();

    let node = MeshNode::start(MeshConfig {
        bind_addr: Some(std::net::SocketAddr::from(([0, 0, 0, 0], port))),
        ..test_config()
    })
    .await
    .unwrap();
    let sockets = node.bound_sockets();
    assert!(
        sockets.iter().any(|s| s.is_ipv4() && s.port() == port),
        "v4 should be bound on {port}: {sockets:?}"
    );
    assert!(
        sockets.iter().any(|s| s.is_ipv6() && s.port() != 0 && s.port() != port),
        "v6 should fall back to an ephemeral port: {sockets:?}"
    );
    node.shutdown().await.unwrap();
    drop(holder);
}

/// Library mirror: `bind_addr = [::]:P` with 0.0.0.0:P taken keeps IPv4 on an
/// ephemeral port.
#[tokio::test]
async fn port_only_v6_bind_keeps_ipv4_ephemeral_when_v4_port_taken() {
    let Some(port) = free_dual_port() else {
        eprintln!("IPv6 unavailable on this host; skipping");
        return;
    };
    let holder = std::net::UdpSocket::bind(("0.0.0.0", port)).unwrap();

    let node = MeshNode::start(MeshConfig {
        bind_addr: Some(std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port))),
        ..test_config()
    })
    .await
    .unwrap();
    let sockets = node.bound_sockets();
    assert!(
        sockets.iter().any(|s| s.is_ipv6() && s.port() == port),
        "v6 should be bound on {port}: {sockets:?}"
    );
    assert!(
        sockets.iter().any(|s| s.is_ipv4() && s.port() != 0 && s.port() != port),
        "v4 should fall back to an ephemeral port: {sockets:?}"
    );
    node.shutdown().await.unwrap();
    drop(holder);
}

/// Peers that join while `start()` is still blocked on its readiness wait emit
/// their NodeJoined before any caller can subscribe. `subscribe_with_members`
/// subscribes first and then snapshots the members, so nothing falls in the gap,
/// and the first member can drive the usual join-time history sync.
#[tokio::test]
async fn late_subscriber_learns_peers_joined_during_start() {
    let node_a = MeshNode::start(test_config()).await.unwrap();
    node_a.send_chat(b"sent before B started").await.unwrap();

    // min_degree 2 with 2 seeds (one reachable, one unreachable): start() blocks
    // for the whole readiness timeout, and B's join of A happens inside it.
    let unreachable_id = NodeId::random();
    let unreachable_ticket = EndpointTicket::new(EndpointAddr::from_parts(
        unreachable_id.0,
        [TransportAddr::Ip("192.0.2.1:9999".parse().unwrap())],
    ));
    let node_b = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a), unreachable_ticket],
        min_degree: 2,
        connect_timeout: Duration::from_millis(500),
        ..test_config()
    })
    .await
    .unwrap();
    let a_id = node_a.id();

    let (_events, members) = node_b.subscribe_with_members().await;
    let ids: Vec<NodeId> = members.iter().map(|m| m.node_id).collect();
    assert_eq!(ids, vec![a_id], "snapshot must list the peer that joined during start");

    // First join -> history sync, as the bins do.
    node_b.sync_chat_from(ids[0], 0).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut history = Vec::new();
    while Instant::now() < deadline {
        history = node_b.chat_history(0).await;
        if !history.is_empty() {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(history.len(), 1, "B should have synced A's history");
    assert_eq!(history[0].plaintext, b"sent before B started");

    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

/// Runs B, lets A collect a full phi window for it, restarts B with the same
/// identity, and watches A for 30 s: B must never be declared dead and must
/// show as joined again. With `reseed_b_to_a` the restarted B seeds to A;
/// without it B has no seeds (like the always-on bootstrap) and A must redial.
async fn restart_scenario(b_config: impl Fn() -> MeshConfig, reseed_b_to_a: bool) {
    let node_b = MeshNode::start(b_config()).await.unwrap();
    let b_id = node_b.id();
    let node_a = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_b)],
        ..test_config()
    })
    .await
    .unwrap();
    let mut events_a = node_a.subscribe();

    // Let A's phi detector collect a full window of B heartbeats (MIN_SAMPLES),
    // otherwise phi gives no verdict and the test passes vacuously.
    sleep(Duration::from_secs(6)).await;
    assert!(node_a.connections().await.contains(&b_id));

    node_b.shutdown().await.unwrap();
    let mut config = b_config();
    if reseed_b_to_a {
        config.seed_peers = vec![seed_to(&node_a)];
    }
    let node_b2 = MeshNode::start(config).await.unwrap();
    assert_eq!(node_b2.id(), b_id);

    let deadline = Instant::now() + Duration::from_secs(30);
    let mut died = false;
    let mut rejoined = false;
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match tokio::time::timeout(left, events_a.recv()).await {
            Err(_) => break,
            Ok(Ok(MeshEvent::NodeDied(id))) if id == b_id => died = true,
            Ok(Ok(MeshEvent::NodeJoined(id) | MeshEvent::ConnectionEstablished(id))) if id == b_id => {
                rejoined = true
            }
            Ok(_) => {}
        }
    }
    let a_members: Vec<NodeId> = node_a.members().await.iter().map(|m| m.node_id).collect();
    let a_conns = node_a.connections().await;
    assert!(!died, "A declared the restarted B dead");
    assert!(rejoined, "A never saw B join again");
    assert!(a_members.contains(&b_id), "B missing from A's members: {a_members:?}");
    assert!(a_conns.contains(&b_id), "A not connected to B: {a_conns:?}");

    node_b2.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

/// A peer restarted with the same identity (graceful Leave, then a fresh
/// incarnation) must not be declared dead by phi: the new incarnation's
/// heartbeats have to supersede the old incarnation's state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restarted_peer_is_not_declared_dead() {
    let seed: [u8; 32] = rand::random();
    restart_scenario(
        || MeshConfig {
            keypair_seed: Some(seed),
            ..test_config()
        },
        true,
    )
    .await;
}

/// Collect A's events about `id` for `window`.
async fn events_about(
    events: &mut tokio::sync::broadcast::Receiver<MeshEvent>,
    id: NodeId,
    window: Duration,
) -> Vec<String> {
    let deadline = Instant::now() + window;
    let mut seen = Vec::new();
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match tokio::time::timeout(left, events.recv()).await {
            Err(_) => break,
            Ok(Ok(ev)) => {
                let about = match &ev {
                    MeshEvent::NodeJoined(n)
                    | MeshEvent::NodeLeft(n)
                    | MeshEvent::NodeDied(n)
                    | MeshEvent::ConnectionEstablished(n) => *n == id,
                    _ => false,
                };
                if about {
                    seen.push(format!("{ev:?}").split('(').next().unwrap().to_string());
                }
            }
            Ok(Err(_)) => {}
        }
    }
    seen
}

/// A graceful leave must not churn: the leaver's neighbour reports it left
/// once and never re-joins / redials it, and a non-neighbour that only knows
/// the leaver through gossip doesn't re-learn it either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn graceful_leave_has_no_rejoin_churn() {
    let node_a = MeshNode::start(test_config()).await.unwrap();
    // B and C both seed to A; with min_degree 1 they stay A's leaves, so C
    // is not B's neighbour and only knows B via A's gossip.
    let node_b = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    let node_c = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    let b_id = node_b.id();
    sleep(Duration::from_secs(3)).await;
    assert!(node_c.members().await.iter().any(|m| m.node_id == b_id), "C should know B");
    assert!(!node_c.connections().await.contains(&b_id), "C must not be B's neighbour");

    let mut events_a = node_a.subscribe();
    let mut events_c = node_c.subscribe();
    node_b.shutdown().await.unwrap();

    let (seen_a, seen_c) = tokio::join!(
        events_about(&mut events_a, b_id, Duration::from_secs(10)),
        events_about(&mut events_c, b_id, Duration::from_secs(10)),
    );
    assert_eq!(seen_a, vec!["NodeLeft".to_string()], "A's events about B");
    assert!(
        !seen_c.iter().any(|e| e == "NodeJoined" || e == "ConnectionEstablished"),
        "C's events about B: {seen_c:?}"
    );
    assert!(!node_a.members().await.iter().any(|m| m.node_id == b_id), "A still lists B");
    assert!(!node_a.connections().await.contains(&b_id));

    node_c.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

/// Like the live bootstrap: the restarted node has no seeds and comes back on
/// the same address, so the observer must redial it after its Leave.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restarted_seedless_peer_is_redialled() {
    let seed: [u8; 32] = rand::random();
    let port = free_udp_port();
    restart_scenario(
        || MeshConfig {
            bind_addr: Some(format!("127.0.0.1:{port}").parse().unwrap()),
            keypair_seed: Some(seed),
            ..test_config()
        },
        false,
    )
    .await;
}

/// A leaver that a non-neighbour knew only briefly (too few heartbeats for
/// phi to ever declare it dead there) must not come back to the leaver's
/// neighbour through that non-neighbour's gossip once a short tombstone
/// would have run out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn young_leaver_does_not_return_via_stale_gossip() {
    let node_a = MeshNode::start(test_config()).await.unwrap();
    let node_b = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    let node_c = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    let b_id = node_b.id();
    // Short warm-up: C learns B but has far fewer than MIN_SAMPLES for it.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !node_c.members().await.iter().any(|m| m.node_id == b_id) {
        assert!(Instant::now() < deadline, "C never learned B");
        sleep(Duration::from_millis(50)).await;
    }

    let mut events_a = node_a.subscribe();
    node_b.shutdown().await.unwrap();
    let seen_a = events_about(&mut events_a, b_id, Duration::from_secs(16)).await;
    assert!(!seen_a.iter().any(|e| e == "NodeJoined"), "A's events about B: {seen_a:?}");
    assert!(!node_a.members().await.iter().any(|m| m.node_id == b_id), "A lists B again");

    node_c.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

// ── Security & Admission Gate integration tests ─────────────────────

/// Dial a MeshNode directly with a raw iroh QUIC endpoint and return
/// `(endpoint, conn, framed_write, framed_read)` for adversarial wire tests.
async fn raw_dial(
    target: &MeshNode,
) -> (
    iroh::Endpoint,
    iroh::endpoint::Connection,
    tokio_util::codec::FramedWrite<iroh::endpoint::SendStream, mesh_node::protocol::codec::MessageCodec>,
    tokio_util::codec::FramedRead<iroh::endpoint::RecvStream, mesh_node::protocol::codec::MessageCodec>,
) {
    use iroh::endpoint::presets;
    use mesh_node::protocol::codec::MessageCodec;
    use mesh_node::transport::iroh::MESH_ALPN;
    use tokio_util::codec::{FramedRead, FramedWrite};

    let ep = iroh::Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap();
    let conn = ep.connect(target.endpoint_addr(), MESH_ALPN).await.unwrap();
    let (send, recv) = conn.open_bi().await.unwrap();
    (
        ep,
        conn,
        FramedWrite::new(send, MessageCodec),
        FramedRead::new(recv, MessageCodec),
    )
}

#[tokio::test]
async fn unadmitted_peer_cannot_inject_gossip_or_scuttlebutt_and_unsolicited_accept_disconnects() {
    use futures::sink::SinkExt;
    use mesh_node::identity::NodeInfo;
    use mesh_node::protocol::messages::{Message, MessageId, RejectReason, SignedScuttlebuttEntry};

    let node_a = MeshNode::start(MeshConfig {
        require_invitation: true,
        ..test_config()
    })
    .await
    .unwrap();
    let mut events_a = node_a.subscribe();

    // 1. Unadmitted peer tries sending ScuttlebuttDelta and Gossip directly.
    let (ep1, conn1, mut write1, _read1) = raw_dial(&node_a).await;
    let attacker1 = NodeId(ep1.id());
    write1
        .send(Message::ScuttlebuttDelta {
            from: attacker1,
            deltas: vec![SignedScuttlebuttEntry {
                node: attacker1,
                key: "nick".into(),
                value: b"evil".to_vec(),
                version: 1,
                signature: vec![0u8; 64],
            }],
            trust_records: vec![],
        })
        .await
        .unwrap();
    write1
        .send(Message::Gossip {
            message_id: MessageId::new(),
            from: attacker1,
            origin: attacker1,
            payload: b"injected broadcast".to_vec(),
        })
        .await
        .unwrap();
    sleep(Duration::from_millis(400)).await;

    assert!(
        node_a.members().await.is_empty(),
        "unadmitted peer must not inject Scuttlebutt state"
    );
    while let Ok(ev) = events_a.try_recv() {
        assert!(
            !matches!(ev, MeshEvent::BroadcastReceived { .. }),
            "unadmitted peer must not inject Plumtree gossip"
        );
    }

    // 2. Unadmitted peer sends unsolicited ConnectAccept -> must be rejected & QUIC link closed.
    write1
        .send(Message::ConnectAccept {
            from: NodeInfo { id: attacker1 },
        })
        .await
        .unwrap();
    let closed = tokio::time::timeout(Duration::from_secs(3), conn1.closed()).await;
    assert!(
        closed.is_ok(),
        "unsolicited ConnectAccept must disconnect the peer's QUIC link"
    );
    assert!(
        node_a.connections().await.is_empty(),
        "attacker must not be added to A's connections"
    );
    ep1.close().await;

    // 3. Uninvited peer sends ConnectRequest -> must receive ConnectReject(AwaitingApproval) AND have QUIC link closed.
    let (ep2, conn2, mut write2, mut read2) = raw_dial(&node_a).await;
    let attacker2 = NodeId(ep2.id());
    write2
        .send(Message::ConnectRequest {
            from: NodeInfo { id: attacker2 },
            nick: Some("attacker".into()),
            join_token: None,
        })
        .await
        .unwrap();

    use futures::stream::StreamExt;
    let reply = tokio::time::timeout(Duration::from_secs(3), read2.next())
        .await
        .expect("timed out waiting for ConnectReject");
    assert!(
        matches!(
            reply,
            Some(Ok(Message::ConnectReject {
                reason: RejectReason::AwaitingApproval,
                ..
            }))
        ),
        "expected ConnectReject(AwaitingApproval), got {reply:?}"
    );
    // Even if attacker ignores ConnectReject and keeps its socket open, A must close the QUIC link.
    let closed2 = tokio::time::timeout(Duration::from_secs(3), conn2.closed()).await;
    assert!(
        closed2.is_ok(),
        "ConnectReject must close the QUIC connection on the host side"
    );
    ep2.close().await;

    node_a.shutdown().await.unwrap();
}

#[tokio::test]
async fn history_sync_never_exfiltrates_direct_messages() {
    let node_a = MeshNode::start(test_config()).await.unwrap();
    let node_b = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    sleep(Duration::from_secs(2)).await;

    // A sends one public broadcast and one private DM to B.
    node_a.send_chat(b"public hello").await.unwrap();
    node_a
        .send_direct_chat(node_b.id(), b"private secret for B only")
        .await
        .unwrap();
    sleep(Duration::from_millis(500)).await;

    // C joins and requests full history sync from A.
    let node_c = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    sleep(Duration::from_secs(2)).await;

    node_c.sync_chat_from(node_a.id(), 0).await.unwrap();
    sleep(Duration::from_secs(2)).await;

    let c_history = node_c.chat_history(0).await;
    assert!(
        c_history.iter().any(|m| m.plaintext == b"public hello"),
        "C should sync public broadcast messages"
    );
    assert!(
        !c_history
            .iter()
            .any(|m| m.plaintext == b"private secret for B only"),
        "C must NEVER receive private DMs between A and B via SyncRequest!"
    );

    node_c.shutdown().await.unwrap();
    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

#[tokio::test]
async fn single_seed_with_min_degree_two_does_not_stall_startup() {
    let node_a = MeshNode::start(test_config()).await.unwrap();

    let start = Instant::now();
    let node_b = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        min_degree: 2,
        startup_readiness_timeout: Duration::from_secs(8),
        ..test_config()
    })
    .await
    .unwrap();
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_secs(4),
        "1-seed startup with min_degree=2 should return promptly once connected, took {elapsed:?}"
    );
    assert!(node_b.connections().await.contains(&node_a.id()));

    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

// ── Wave 2A: Protocol v2, Durable Trust, Active Revocation & Message::Direct ──

/// Active revocation must immediately disconnect an already-connected peer,
/// emit `PeerRevoked`, exclude the revoked peer from `members()`, and reject
/// future reconnects with `RejectReason::KeyRevoked`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn active_revocation_disconnects_connected_peer_and_rejects_reconnect() {
    use mesh_node::protocol::messages::RejectReason;

    let founder_seed = [21u8; 32];
    let founder_pub = Keypair::from_seed(founder_seed).pub_key_bytes();
    let bob_seed = [22u8; 32];
    let bob_pub = Keypair::from_seed(bob_seed).pub_key_bytes();

    let node_a = MeshNode::start(MeshConfig {
        keypair_seed: Some(founder_seed),
        founder_pub_key: Some(founder_pub),
        require_invitation: true,
        ..test_config()
    })
    .await
    .unwrap();
    node_a.invite(bob_pub).await.unwrap();

    let node_b = MeshNode::start(MeshConfig {
        keypair_seed: Some(bob_seed),
        founder_pub_key: Some(founder_pub),
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    let b_id = node_b.id();
    let mut events_a = node_a.subscribe();
    let mut events_b = node_b.subscribe();

    // Wait for A and B to be connected and converged in membership.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if node_a.connections().await.contains(&b_id)
            && node_a.members().await.iter().any(|m| m.node_id == b_id)
        {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert!(node_a.connections().await.contains(&b_id));
    assert!(node_a.members().await.iter().any(|m| m.node_id == b_id));

    // Founder revokes Bob while Bob is connected.
    node_a.revoke(bob_pub).await.unwrap();

    // A must emit PeerRevoked(b_id), disconnect B, and remove B from members().
    let mut saw_peer_revoked = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        while let Ok(ev) = events_a.try_recv() {
            if matches!(ev, MeshEvent::PeerRevoked(id) if id == b_id) {
                saw_peer_revoked = true;
            }
        }
        if saw_peer_revoked
            && !node_a.connections().await.contains(&b_id)
            && !node_a.members().await.iter().any(|m| m.node_id == b_id)
        {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert!(saw_peer_revoked, "A should emit PeerRevoked(B)");
    assert!(
        !node_a.connections().await.contains(&b_id),
        "A must disconnect revoked peer B immediately"
    );
    assert!(
        !node_a.members().await.iter().any(|m| m.node_id == b_id),
        "A must exclude revoked peer B from members()"
    );

    // When B retries seeding to A, B must observe ConnectionRejected(KeyRevoked).
    let mut saw_key_revoked = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(200), events_b.recv()).await {
            Ok(Ok(MeshEvent::ConnectionRejected {
                reason: RejectReason::KeyRevoked,
                ..
            })) => {
                saw_key_revoked = true;
                break;
            }
            _ => {}
        }
    }
    assert!(saw_key_revoked, "B should receive ConnectionRejected(KeyRevoked)");
    assert!(!node_a.connections().await.contains(&b_id));

    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

/// Durable trust store + Founder reconnect (`SEC-11`, `SEC-15`):
/// Invitations and revocations authored by Founder A MUST survive after A
/// gracefully shuts down (`MeshNode::shutdown`), AND Founder A must be able to
/// reconnect to Member B (running with `require_invitation: true`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trust_records_survive_creator_leave_and_founder_reconnects() {
    use mesh_node::invitation::Role;
    use mesh_node::protocol::messages::RejectReason;

    let founder_seed = [31u8; 32];
    let founder_pub = Keypair::from_seed(founder_seed).pub_key_bytes();
    let bob_seed = [32u8; 32];
    let bob_pub = Keypair::from_seed(bob_seed).pub_key_bytes();
    let carol_seed = [33u8; 32];
    let carol_pub = Keypair::from_seed(carol_seed).pub_key_bytes();
    let dave_seed = [34u8; 32];
    let dave_pub = Keypair::from_seed(dave_seed).pub_key_bytes();

    let dir = std::env::temp_dir().join(format!(
        "mesh-node-int-trust-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let bob_trust_path = dir.join("bob-trust.bin");

    // 1. Founder A starts, invites B (Admin), C (Member), and revokes D.
    let node_a = MeshNode::start(MeshConfig {
        keypair_seed: Some(founder_seed),
        founder_pub_key: Some(founder_pub),
        require_invitation: true,
        ..test_config()
    })
    .await
    .unwrap();
    node_a.invite_with_role(bob_pub, Role::Admin, None).await.unwrap();
    node_a.invite(carol_pub).await.unwrap();
    node_a.revoke(dave_pub).await.unwrap();

    // 2. Bob connects to A with `require_invitation: true` and persistent trust store.
    let node_b = MeshNode::start(MeshConfig {
        keypair_seed: Some(bob_seed),
        founder_pub_key: Some(founder_pub),
        trust_store_path: Some(bob_trust_path.clone()),
        require_invitation: true,
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();

    // Wait for Scuttlebutt + TrustStore sync from A to B.
    sleep(Duration::from_secs(2)).await;
    assert!(node_b.connections().await.contains(&node_a.id()));

    // 3. Founder A gracefully leaves (`shutdown`) — its ephemeral Scuttlebutt state is forgotten by B!
    let a_id = node_a.id();
    node_a.shutdown().await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline && node_b.members().await.iter().any(|m| m.node_id == a_id) {
        sleep(Duration::from_millis(50)).await;
    }
    assert!(
        !node_b.members().await.iter().any(|m| m.node_id == a_id),
        "B should have forgotten A's ephemeral Scuttlebutt namespace"
    );

    // 4. Carol (invited by A!) connects to B AFTER A is gone -> MUST SUCCEED!
    let node_c = MeshNode::start(MeshConfig {
        keypair_seed: Some(carol_seed),
        founder_pub_key: Some(founder_pub),
        seed_peers: vec![seed_to(&node_b)],
        ..test_config()
    })
    .await
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !node_b.connections().await.contains(&node_c.id()) {
        sleep(Duration::from_millis(50)).await;
    }
    assert!(
        node_b.connections().await.contains(&node_c.id()),
        "Carol's invitation authored by A must survive A's graceful leave!"
    );

    // 5. Dave (revoked by A!) tries connecting to B AFTER A is gone -> MUST BE REJECTED with KeyRevoked!
    let node_d = MeshNode::start(MeshConfig {
        keypair_seed: Some(dave_seed),
        founder_pub_key: Some(founder_pub),
        seed_peers: vec![seed_to(&node_b)],
        ..test_config()
    })
    .await
    .unwrap();
    let mut events_d = node_d.subscribe();
    let mut dave_rejected = false;
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(200), events_d.recv()).await {
            Ok(Ok(MeshEvent::ConnectionRejected {
                reason: RejectReason::KeyRevoked,
                ..
            })) => {
                dave_rejected = true;
                break;
            }
            _ => {}
        }
    }
    assert!(
        dave_rejected || !node_b.connections().await.contains(&node_d.id()),
        "Dave's revocation authored by A must survive A's graceful leave!"
    );
    assert!(!node_b.connections().await.contains(&node_d.id()));
    node_d.shutdown().await.unwrap();

    // 6. Founder A restarts and reconnects to B (require_invitation: true) -> MUST SUCCEED (SEC-15)!
    let node_a2 = MeshNode::start(MeshConfig {
        keypair_seed: Some(founder_seed),
        founder_pub_key: Some(founder_pub),
        require_invitation: true,
        seed_peers: vec![seed_to(&node_b)],
        ..test_config()
    })
    .await
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !node_b.connections().await.contains(&node_a2.id()) {
        sleep(Duration::from_millis(50)).await;
    }
    assert!(
        node_b.connections().await.contains(&node_a2.id()),
        "Founder A must be able to reconnect to invite-only member B (SEC-15)"
    );

    // 7. Verify trust store file was persisted to disk.
    assert!(bob_trust_path.exists(), "Bob's trust store should be persisted on disk");

    node_a2.shutdown().await.unwrap();
    node_c.shutdown().await.unwrap();
    node_b.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// `Message::Direct` isolation (`SEC-02`):
/// In a 3-node mesh (A — B — C), a `send_direct_chat` from A to B and a raw
/// `node.send` from A to B are delivered ONLY to B and NEVER forwarded/delivered
/// to C (nor emitted as `BroadcastReceived`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_messages_never_flood_third_party_in_three_node_mesh() {
    // Topology: A -- B -- C (B seeds to A; C seeds to B; min_degree = 1 so A and C don't link directly).
    let node_a = MeshNode::start(test_config()).await.unwrap();
    let node_b = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    let node_c = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_b)],
        ..test_config()
    })
    .await
    .unwrap();

    // Wait for A--B and B--C links + membership convergence.
    sleep(Duration::from_secs(2)).await;
    assert!(node_b.connections().await.contains(&node_a.id()));
    assert!(node_b.connections().await.contains(&node_c.id()));

    let mut events_b = node_b.subscribe();
    let mut events_c = node_c.subscribe();

    // 1. Encrypted direct chat from A to B.
    node_a
        .send_direct_chat(node_b.id(), b"eyes only for B")
        .await
        .unwrap();

    // 2. Raw point-to-point payload from A to B.
    node_a.send(node_b.id(), b"raw-direct-ping").await.unwrap();

    // Wait for B to receive both.
    let mut b_got_dm = false;
    let mut b_got_raw = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !(b_got_dm && b_got_raw) {
        match tokio::time::timeout(Duration::from_millis(200), events_b.recv()).await {
            Ok(Ok(MeshEvent::ChatMessageReceived { plaintext, .. }))
                if plaintext == b"eyes only for B" =>
            {
                b_got_dm = true;
            }
            Ok(Ok(MeshEvent::DirectMessageReceived { from, payload }))
                if from == node_a.id() && payload == b"raw-direct-ping" =>
            {
                b_got_raw = true;
            }
            Ok(Ok(MeshEvent::BroadcastReceived { payload, .. })) => {
                panic!("Direct message must NEVER be emitted as BroadcastReceived on B: {payload:?}");
            }
            _ => {}
        }
    }
    assert!(b_got_dm, "B should receive encrypted direct chat from A");
    assert!(b_got_raw, "B should receive raw DirectMessageReceived from A");

    // Observe C for 1.5s: C must NEVER receive any BroadcastReceived, ChatMessageReceived,
    // or DirectMessageReceived triggered by A->B direct sends!
    let c_deadline = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < c_deadline {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(100), events_c.recv()).await
        {
            match ev {
                MeshEvent::BroadcastReceived { payload, .. } => {
                    panic!("C must NEVER receive forwarded BroadcastReceived from A->B direct send: {payload:?}");
                }
                MeshEvent::ChatMessageReceived { plaintext, .. } => {
                    panic!("C must NEVER receive A->B DM: {plaintext:?}");
                }
                MeshEvent::DirectMessageReceived { payload, .. } => {
                    panic!("C must NEVER receive A->B raw direct payload: {payload:?}");
                }
                _ => {}
            }
        }
    }

    node_c.shutdown().await.unwrap();
    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}


// ── Wave 2B: Chat v2 E2EE, Rooms, Deduplicated Authentic Sync ──────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn room_chat_roundtrip_validation_and_authentic_sync() {
    use mesh_node::chat::message::{Channel, MAX_PLAINTEXT_LEN};
    use mesh_node::MeshError;

    let node_a = MeshNode::start(test_config()).await.unwrap();
    let node_b = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    let mut events_b = node_b.subscribe();
    sleep(Duration::from_secs(2)).await;

    // Input validation: empty/oversized room name and oversized plaintext fail cleanly.
    assert!(matches!(
        node_a.send_room_chat("", b"nope").await,
        Err(MeshError::InvalidInput(_))
    ));
    assert!(matches!(
        node_a.send_room_chat(&"r".repeat(65), b"nope").await,
        Err(MeshError::InvalidInput(_))
    ));
    assert!(matches!(
        node_a.send_chat(&vec![b'x'; MAX_PLAINTEXT_LEN + 1]).await,
        Err(MeshError::InvalidInput(_))
    ));

    // Live send_room_chat roundtrip A -> B.
    let sent = node_a
        .send_room_chat_with_record("ops", b"deploy v2 now")
        .await
        .unwrap();
    assert_eq!(sent.channel, Channel::Room("ops".into()));
    assert!(sent.author_sig.is_some());

    let mut b_received = None;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(Ok(MeshEvent::ChatMessageReceived {
            msg_id,
            channel,
            plaintext,
            sender_pub_key,
            ..
        })) = tokio::time::timeout(Duration::from_millis(200), events_b.recv()).await
        {
            if plaintext == b"deploy v2 now" {
                b_received = Some((msg_id, channel, sender_pub_key));
                break;
            }
        }
    }
    let (rx_id, rx_chan, rx_sender) =
        b_received.expect("B should receive encrypted Channel::Room(\"ops\") message");
    assert_eq!(rx_id, sent.msg_id);
    assert_eq!(rx_chan, Channel::Room("ops".into()));
    assert_eq!(rx_sender, node_a.pub_key());

    // C joins later and syncs from A -> receives the room message with verified author_sig.
    let node_c = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    sleep(Duration::from_secs(2)).await;

    node_c.sync_chat_from(node_a.id(), 0).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut c_hist = Vec::new();
    while Instant::now() < deadline {
        c_hist = node_c.chat_history(0).await;
        if !c_hist.is_empty() {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(c_hist.len(), 1);
    assert_eq!(c_hist[0].msg_id, sent.msg_id);
    assert_eq!(c_hist[0].channel, Channel::Room("ops".into()));
    assert_eq!(c_hist[0].plaintext, b"deploy v2 now");
    assert_eq!(c_hist[0].author_sig, sent.author_sig);

    // Repeating sync after cooldown must NOT create duplicate history entries.
    sleep(Duration::from_millis(1200)).await;
    node_c.sync_chat_from(node_a.id(), 0).await.unwrap();
    sleep(Duration::from_millis(600)).await;
    assert_eq!(
        node_c.chat_history(0).await.len(),
        1,
        "repeated sync must deduplicate by (sender_pub_key, msg_id)"
    );

    node_c.shutdown().await.unwrap();
    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chat_v2_rejects_wire_impersonation_and_forged_sync_response() {
    use futures::sink::SinkExt;
    use futures::stream::StreamExt;
    use mesh_node::chat::message::{
        author_signing_bytes, content_aad, encode_wire_payload, envelope_signing_bytes, wrap_aad,
        wrap_info, Channel, ChatMessage, ChatWireMessage, SyncedChatMessage, WrappedKey,
    };
    use mesh_node::crypto;
    use mesh_node::identity::NodeInfo;
    use mesh_node::protocol::messages::{Message, MessageId};

    let node_a = MeshNode::start(test_config()).await.unwrap();
    let node_b = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    sleep(Duration::from_secs(2)).await;

    let mut events_a = node_a.subscribe();
    let mesh_id = test_config().mesh_id();
    let a_pub = node_a.pub_key();
    let a_x25519 = crypto::pub_key_to_x25519(&a_pub).unwrap();
    let b_pub = node_b.pub_key();

    // Connect an adversarial admitted peer M to A.
    let (ep_m, _conn_m, mut write_m, mut read_m) = raw_dial(&node_a).await;
    let m_id = NodeId(ep_m.id());
    let m_kp = Keypair::generate();
    write_m
        .send(Message::ConnectRequest {
            from: NodeInfo { id: m_id },
            nick: Some("mallory".into()),
            join_token: None,
        })
        .await
        .unwrap();
    let accept = tokio::time::timeout(Duration::from_secs(3), read_m.next())
        .await
        .expect("expected ConnectAccept");
    assert!(
        matches!(accept, Some(Ok(Message::ConnectAccept { .. }))),
        "expected ConnectAccept for open mesh, got {accept:?}"
    );

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;

    // 1. Forged live ChatMessage claiming sender_pub_key = B, signed by Mallory.
    let msg_id1 = [0xE1; 16];
    let dek1 = [0x11; 32];
    let nonce1 = [0x22; 12];
    let aad1 = content_aad(&mesh_id, &msg_id1, &b_pub, &Channel::Broadcast, now_ms);
    let ct1 = crypto::aead_encrypt(&dek1, &nonce1, &aad1, b"impersonated B").unwrap();
    let w_aad1 = wrap_aad(&mesh_id, &msg_id1, &b_pub, &a_pub);
    let wrapped1 = crypto::encrypt_for_aad(&a_x25519, wrap_info(), &w_aad1, &dek1).unwrap();
    let bad_author_sig = m_kp
        .sign(&author_signing_bytes(
            &mesh_id,
            &msg_id1,
            &b_pub,
            &Channel::Broadcast,
            now_ms,
            b"impersonated B",
        ))
        .to_vec();
    let bad_env_sig = m_kp
        .sign(&envelope_signing_bytes(
            &mesh_id,
            &msg_id1,
            &b_pub,
            &Channel::Broadcast,
            now_ms,
            &nonce1,
            &ct1,
            &bad_author_sig,
        ))
        .to_vec();
    let forged_live = ChatMessage {
        msg_id: msg_id1,
        sender_pub_key: b_pub,
        channel: Channel::Broadcast,
        timestamp_ms: now_ms,
        nonce: nonce1,
        ciphertext: ct1,
        wrapped_keys: vec![WrappedKey {
            recipient_pub_key: a_pub,
            wrapped_dek: wrapped1,
        }],
        author_sig: bad_author_sig.clone(),
        envelope_sig: bad_env_sig,
    };
    write_m
        .send(Message::Gossip {
            message_id: MessageId::new(),
            from: m_id,
            origin: m_id,
            payload: forged_live.to_plumtree_payload().unwrap(),
        })
        .await
        .unwrap();

    // 2. Forged SyncResponse over Message::Direct claiming sender_pub_key = B.
    let msg_id2 = [0xE2; 16];
    let dek2 = [0x33; 32];
    let nonce2 = [0x44; 12];
    let aad2 = content_aad(&mesh_id, &msg_id2, &b_pub, &Channel::Broadcast, now_ms);
    let ct2 = crypto::aead_encrypt(&dek2, &nonce2, &aad2, b"forged history").unwrap();
    let w_aad2 = wrap_aad(&mesh_id, &msg_id2, &b_pub, &a_pub);
    let wrapped2 = crypto::encrypt_for_aad(&a_x25519, wrap_info(), &w_aad2, &dek2).unwrap();
    let forged_sync = encode_wire_payload(&ChatWireMessage::SyncResponse {
        messages: vec![SyncedChatMessage {
            msg_id: msg_id2,
            sender_pub_key: b_pub,
            channel: Channel::Broadcast,
            timestamp_ms: now_ms,
            nonce: nonce2,
            ciphertext: ct2,
            wrapped_dek: wrapped2,
            author_sig: bad_author_sig,
        }],
        has_more: false,
        next_after_ms: now_ms,
    })
    .unwrap();
    write_m
        .send(Message::Direct {
            from: m_id,
            payload: forged_sync,
        })
        .await
        .unwrap();

    sleep(Duration::from_millis(600)).await;
    while let Ok(ev) = events_a.try_recv() {
        assert!(
            !matches!(ev, MeshEvent::ChatMessageReceived { .. }),
            "A must reject forged live and synced chat messages: {ev:?}"
        );
    }
    assert!(
        node_a.chat_history(0).await.is_empty(),
        "forged messages must not enter A's history"
    );

    // 3. Genuine message from B still arrives normally!
    node_b.send_chat(b"genuine from B").await.unwrap();
    assert!(
        wait_for_chat(&mut events_a, b"genuine from B", Duration::from_secs(5)).await,
        "A should still receive genuine signed messages from B"
    );

    ep_m.close().await;
    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

// ── Wave 3A: One-Step Invite Bundles, Knock-to-Join & Seed Management ──

/// End-to-end 1-step invite bundle (`mesh-invite://v1/...`):
/// Alice (`require_invitation: true`) mints a 1-use bundle -> Bob parses and joins
/// directly with `founder_pub_key` + `seed_peers` + `join_token`, exchanges encrypted
/// chat in <2s -> Carol reusing the SAME single-use token is rejected with
/// `RejectReason::InvalidJoinToken` -> revoked Dave with a fresh valid token is still
/// rejected with `RejectReason::KeyRevoked`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_step_invite_bundle_admits_bob_and_rejects_second_use_and_revoked_peer() {
    use mesh_node::netcfg::parse_invite_bundle;
    use mesh_node::protocol::messages::RejectReason;

    let alice_seed = [41u8; 32];
    let alice_pub = Keypair::from_seed(alice_seed).pub_key_bytes();
    let dave_seed = [44u8; 32];
    let dave_pub = Keypair::from_seed(dave_seed).pub_key_bytes();

    let alice = MeshNode::start(MeshConfig {
        keypair_seed: Some(alice_seed),
        founder_pub_key: Some(alice_pub),
        require_invitation: true,
        ..test_config()
    })
    .await
    .unwrap();
    alice.set_nick("alice").await.unwrap();

    // Mint a 1-use 15-minute invite bundle.
    let link = alice
        .create_invite_bundle(1, Duration::from_secs(15 * 60), None, None, Some("alice".into()))
        .await
        .unwrap();
    assert!(link.starts_with("mesh-invite://v1/"));

    // Bob parses the bundle and starts in one step.
    let bundle_for_bob = parse_invite_bundle(&link).unwrap();
    assert_eq!(bundle_for_bob.founder_pub_key, Some(alice_pub));
    assert_eq!(bundle_for_bob.sponsor_nick.as_deref(), Some("alice"));
    assert!(bundle_for_bob.join_token.is_some());

    let mut events_a = alice.subscribe();
    let join_start = Instant::now();
    let bob = MeshNode::start(MeshConfig {
        founder_pub_key: bundle_for_bob.founder_pub_key,
        require_invitation: true,
        seed_peers: vec![EndpointTicket::new(bundle_for_bob.seed.clone())],
        join_token: bundle_for_bob.join_token,
        initial_nick: Some("bob".into()),
        ..test_config()
    })
    .await
    .unwrap();
    let mut events_b = bob.subscribe();

    // Wait for admission and membership convergence, then exchange encrypted chat in <2s.
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if alice.connections().await.contains(&bob.id())
            && bob.connections().await.contains(&alice.id())
            && !alice.members().await.is_empty()
            && !bob.members().await.is_empty()
        {
            break;
        }
        sleep(Duration::from_millis(40)).await;
    }
    assert!(
        alice.connections().await.contains(&bob.id()),
        "Bob must be admitted by Alice via single-use join token"
    );

    bob.send_chat(b"hello via one-step invite").await.unwrap();
    assert!(
        wait_for_chat(&mut events_a, b"hello via one-step invite", Duration::from_secs(2)).await,
        "Alice must receive Bob's encrypted chat promptly"
    );
    alice.send_chat(b"welcome bob").await.unwrap();
    assert!(
        wait_for_chat(&mut events_b, b"welcome bob", Duration::from_secs(2)).await,
        "Bob must receive Alice's encrypted chat promptly"
    );
    assert!(
        join_start.elapsed() < Duration::from_secs(5),
        "One-step invite join + chat roundtrip took {:?}",
        join_start.elapsed()
    );

    // Carol tries reusing the SAME exhausted single-use link -> InvalidJoinToken!
    let bundle_for_carol = parse_invite_bundle(&link).unwrap();
    let carol = MeshNode::start(MeshConfig {
        founder_pub_key: bundle_for_carol.founder_pub_key,
        require_invitation: true,
        seed_peers: Vec::new(),
        join_token: bundle_for_carol.join_token,
        initial_nick: Some("carol".into()),
        ..test_config()
    })
    .await
    .unwrap();
    let mut events_c = carol.subscribe();
    carol
        .add_seed(EndpointTicket::new(bundle_for_carol.seed))
        .await
        .unwrap();

    let mut carol_saw_invalid = false;
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        if let Ok(Ok(MeshEvent::ConnectionRejected {
            reason: RejectReason::InvalidJoinToken,
            ..
        })) = tokio::time::timeout(Duration::from_millis(200), events_c.recv()).await
        {
            carol_saw_invalid = true;
            break;
        }
    }
    assert!(
        carol_saw_invalid,
        "Carol reusing a spent single-use join token must receive ConnectionRejected(InvalidJoinToken)"
    );
    assert!(!alice.connections().await.contains(&carol.id()));

    // Revoked Dave tries a BRAND-NEW valid join token -> KeyRevoked wins!
    alice.invite(dave_pub).await.unwrap();
    alice.revoke(dave_pub).await.unwrap();
    let fresh_link = alice
        .create_invite_bundle(1, Duration::from_secs(60), None, None, None)
        .await
        .unwrap();
    let bundle_for_dave = parse_invite_bundle(&fresh_link).unwrap();
    let dave = MeshNode::start(MeshConfig {
        keypair_seed: Some(dave_seed),
        founder_pub_key: bundle_for_dave.founder_pub_key,
        require_invitation: true,
        seed_peers: Vec::new(),
        join_token: bundle_for_dave.join_token,
        ..test_config()
    })
    .await
    .unwrap();
    let mut events_d = dave.subscribe();
    dave.add_seed(EndpointTicket::new(bundle_for_dave.seed))
        .await
        .unwrap();

    let mut dave_saw_revoked = false;
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        if let Ok(Ok(MeshEvent::ConnectionRejected {
            reason: RejectReason::KeyRevoked,
            ..
        })) = tokio::time::timeout(Duration::from_millis(200), events_d.recv()).await
        {
            dave_saw_revoked = true;
            break;
        }
    }
    assert!(
        dave_saw_revoked,
        "Revoked peer with a valid fresh join token must still be rejected with KeyRevoked"
    );
    assert!(!alice.connections().await.contains(&dave.id()));

    dave.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    alice.shutdown().await.unwrap();
}

/// End-to-end Knock-to-Join + active host callback + `/deny` mute:
/// Bob (uninvited, no token) knocks on Alice -> Alice sees `JoinRequested`, Bob sees
/// `ConnectionRejected(AwaitingApproval)` -> Alice calls `approve_join(bob)` -> Alice
/// actively dials Bob back -> Bob connects and chats!
/// Carol knocks -> Alice calls `deny_join(carol)` -> Carol's subsequent knock is
/// silently rejected with `RejectReason::NoInvitation` and does NOT re-enter `pending_knocks`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn knock_to_join_approve_callbacks_and_deny_mutes_subsequent_knocks() {
    use mesh_node::protocol::messages::RejectReason;

    let alice_seed = [51u8; 32];
    let alice_pub = Keypair::from_seed(alice_seed).pub_key_bytes();

    let alice = MeshNode::start(MeshConfig {
        keypair_seed: Some(alice_seed),
        founder_pub_key: Some(alice_pub),
        require_invitation: true,
        ..test_config()
    })
    .await
    .unwrap();
    let mut events_a = alice.subscribe();

    // Start Bob without seeds first so we can subscribe before the knock fires.
    let bob = MeshNode::start(MeshConfig {
        founder_pub_key: Some(alice_pub),
        require_invitation: false,
        seed_peers: Vec::new(),
        initial_nick: Some("bob".into()),
        ..test_config()
    })
    .await
    .unwrap();
    let mut events_b = bob.subscribe();

    // Bob adds Alice as a runtime seed and knocks!
    bob.add_seed(seed_to(&alice)).await.unwrap();

    let mut alice_saw_knock = false;
    let mut bob_saw_awaiting = false;
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline && !(alice_saw_knock && bob_saw_awaiting) {
        while let Ok(ev) = events_a.try_recv() {
            if let MeshEvent::JoinRequested { peer, nick } = ev {
                if peer == bob.id() && nick.as_deref() == Some("bob") {
                    alice_saw_knock = true;
                }
            }
        }
        while let Ok(ev) = events_b.try_recv() {
            if matches!(
                ev,
                MeshEvent::ConnectionRejected {
                    peer,
                    reason: RejectReason::AwaitingApproval
                } if peer == alice.id()
            ) {
                bob_saw_awaiting = true;
            }
        }
        sleep(Duration::from_millis(40)).await;
    }
    assert!(alice_saw_knock, "Alice must receive JoinRequested for Bob");
    assert!(
        bob_saw_awaiting,
        "Bob must receive ConnectionRejected(AwaitingApproval)"
    );
    let knocks = alice.pending_knocks().await;
    assert_eq!(knocks.len(), 1);
    assert_eq!(knocks[0].peer, bob.id());
    assert_eq!(knocks[0].nick.as_deref(), Some("bob"));

    // Alice approves Bob -> knock is cleared, invitation minted, Alice dials Bob back!
    alice.approve_join(bob.id()).await.unwrap();
    assert!(alice.pending_knocks().await.is_empty());

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if alice.connections().await.contains(&bob.id())
            && !alice.members().await.is_empty()
            && !bob.members().await.is_empty()
        {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert!(
        alice.connections().await.contains(&bob.id()),
        "Bob must connect promptly after Alice approves knock"
    );

    bob.send_chat(b"knock approved hello").await.unwrap();
    assert!(
        wait_for_chat(&mut events_a, b"knock approved hello", Duration::from_secs(3)).await,
        "Alice must receive chat from approved Bob"
    );

    // Carol knocks -> Alice denies Carol -> subsequent knock from Carol is muted (NoInvitation).
    let carol = MeshNode::start(MeshConfig {
        founder_pub_key: Some(alice_pub),
        seed_peers: Vec::new(),
        initial_nick: Some("carol".into()),
        ..test_config()
    })
    .await
    .unwrap();
    let mut events_c = carol.subscribe();
    carol.add_seed(seed_to(&alice)).await.unwrap();

    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        if alice.pending_knocks().await.iter().any(|k| k.peer == carol.id()) {
            break;
        }
        sleep(Duration::from_millis(40)).await;
    }
    assert!(
        alice.pending_knocks().await.iter().any(|k| k.peer == carol.id()),
        "Alice should queue Carol's knock"
    );

    alice.deny_join(carol.id()).await.unwrap();
    assert!(alice.pending_knocks().await.is_empty());
    // Drain any previous events on Alice & Carol.
    while events_a.try_recv().is_ok() {}
    while events_c.try_recv().is_ok() {}

    // Carol forces a reconnect -> must get silent NoInvitation and NOT re-trigger JoinRequested!
    carol.reconnect().await.unwrap();
    let mut carol_saw_no_invite = false;
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        while let Ok(ev) = events_a.try_recv() {
            if matches!(ev, MeshEvent::JoinRequested { peer, .. } if peer == carol.id()) {
                panic!("Denied peer Carol must not emit JoinRequested while muted!");
            }
        }
        while let Ok(ev) = events_c.try_recv() {
            if matches!(
                ev,
                MeshEvent::ConnectionRejected {
                    reason: RejectReason::NoInvitation,
                    ..
                }
            ) {
                carol_saw_no_invite = true;
            }
        }
        if carol_saw_no_invite {
            break;
        }
        sleep(Duration::from_millis(40)).await;
    }
    assert!(
        carol_saw_no_invite,
        "Muted peer Carol must receive silent RejectReason::NoInvitation"
    );
    assert!(
        alice.pending_knocks().await.is_empty(),
        "Muted peer Carol must not be re-queued in pending_knocks"
    );

    carol.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    alice.shutdown().await.unwrap();
}

#[tokio::test]
async fn diagnostics_reports_sockets_direct_path_rtt_and_connected_seed() {
    use mesh_node::{LinkPathKind, SeedState};

    let node_a = MeshNode::start(test_config()).await.unwrap();
    let node_b = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();

    // Wait until B has an admitted connection to A.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !node_b.connections().await.contains(&node_a.id()) {
        assert!(Instant::now() < deadline, "B never connected to A");
        sleep(Duration::from_millis(50)).await;
    }

    let diag = node_b.diagnostics().await;
    assert_eq!(diag.node_id, node_b.id());
    assert!(
        !diag.bound_sockets.is_empty(),
        "diagnostics must report bound UDP sockets"
    );
    assert!(diag.relays_disabled, "test_config disables relays");

    let peer_link = diag
        .peer_links
        .iter()
        .find(|p| p.peer == node_a.id())
        .expect("node_a should appear in peer_links");
    assert!(
        matches!(peer_link.selected_path, LinkPathKind::Direct(_)),
        "expected Direct path on loopback, got: {:?}",
        peer_link.selected_path
    );
    assert!(peer_link.rtt.is_some(), "expected RTT on direct path");
    assert!(
        peer_link.direct_paths >= 1,
        "expected at least 1 direct path, got {}",
        peer_link.direct_paths
    );

    let seed = diag
        .seeds
        .iter()
        .find(|s| s.peer == node_a.id())
        .expect("node_a should appear in seeds");
    assert_eq!(seed.state, SeedState::Connected);

    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

#[tokio::test]
async fn dm_delivery_ack_emits_message_delivered_on_sender() {
    let alice = MeshNode::start(test_config()).await.unwrap();
    let bob = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&alice)],
        ..test_config()
    })
    .await
    .unwrap();

    // Wait for mutual membership so Alice can wrap DEK for Bob.
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let a_sees_b = alice.members().await.iter().any(|m| m.node_id == bob.id());
        let b_sees_a = bob.members().await.iter().any(|m| m.node_id == alice.id());
        if a_sees_b && b_sees_a {
            break;
        }
        assert!(Instant::now() < deadline, "Alice and Bob never discovered each other");
        sleep(Duration::from_millis(50)).await;
    }

    let mut events_a = alice.subscribe();
    let mut events_b = bob.subscribe();

    let rec = alice
        .send_direct_chat_with_record(bob.id(), b"ping with ack")
        .await
        .expect("send_direct_chat_with_record should succeed");

    // Bob must receive the DM and Alice must receive MessageDelivered for rec.msg_id.
    let mut bob_got_dm = false;
    let mut alice_got_ack = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !(bob_got_dm && alice_got_ack) {
        while let Ok(ev) = events_b.try_recv() {
            if let MeshEvent::ChatMessageReceived {
                msg_id, plaintext, ..
            } = ev
            {
                if msg_id == rec.msg_id && plaintext == b"ping with ack" {
                    bob_got_dm = true;
                }
            }
        }
        while let Ok(ev) = events_a.try_recv() {
            if let MeshEvent::MessageDelivered { peer, msg_id } = ev {
                if peer == bob.id() && msg_id == rec.msg_id {
                    alice_got_ack = true;
                }
            }
        }
        sleep(Duration::from_millis(30)).await;
    }

    assert!(bob_got_dm, "Bob did not receive Alice's DM");
    assert!(
        alice_got_ack,
        "Alice did not receive MeshEvent::MessageDelivered for DM"
    );

    bob.shutdown().await.unwrap();
    alice.shutdown().await.unwrap();
}

#[tokio::test]
async fn presence_status_propagates_via_scuttlebutt_and_rejects_oversized() {
    let alice = MeshNode::start(test_config()).await.unwrap();
    let bob = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&alice)],
        ..test_config()
    })
    .await
    .unwrap();

    // Oversized status (>128 bytes) must be rejected cleanly with InvalidInput.
    let too_long = "x".repeat(129);
    assert!(matches!(
        alice.set_status(&too_long).await,
        Err(mesh_node::MeshError::InvalidInput(_))
    ));

    alice
        .set_status("  away: lunch  ")
        .await
        .expect("set_status should succeed");

    let deadline = Instant::now() + Duration::from_secs(6);
    let mut observed = None;
    while Instant::now() < deadline {
        if let Some(m) = bob
            .members()
            .await
            .into_iter()
            .find(|m| m.node_id == alice.id())
        {
            if m.status.as_deref() == Some("away: lunch") {
                observed = m.status;
                break;
            }
        }
        sleep(Duration::from_millis(50)).await;
    }

    assert_eq!(
        observed.as_deref(),
        Some("away: lunch"),
        "Bob must observe Alice's trimmed status via Scuttlebutt"
    );

    bob.shutdown().await.unwrap();
    alice.shutdown().await.unwrap();
}

#[tokio::test]
async fn typing_indicator_broadcasts_and_rate_limits_immediate_repeat() {
    use mesh_node::chat::message::Channel;

    let alice = MeshNode::start(test_config()).await.unwrap();
    let bob = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&alice)],
        ..test_config()
    })
    .await
    .unwrap();

    // Wait for direct connection so Plumtree broadcast tree is active.
    let deadline = Instant::now() + Duration::from_secs(6);
    while !alice.connections().await.contains(&bob.id())
        || !bob.connections().await.contains(&alice.id())
    {
        assert!(Instant::now() < deadline, "Alice and Bob never connected");
        sleep(Duration::from_millis(50)).await;
    }

    let mut events_b = bob.subscribe();

    // Send two immediate typing indicators on Broadcast; the 2nd must be rate-limited.
    alice.send_typing(Channel::Broadcast).await.unwrap();
    alice.send_typing(Channel::Broadcast).await.unwrap();

    let mut typing_count = 0usize;
    let first_deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < first_deadline {
        while let Ok(ev) = events_b.try_recv() {
            if let MeshEvent::PeerTyping { peer, channel } = ev {
                if peer == alice.id() && channel == Channel::Broadcast {
                    typing_count += 1;
                }
            }
        }
        if typing_count >= 1 {
            break;
        }
        sleep(Duration::from_millis(30)).await;
    }
    assert_eq!(typing_count, 1, "Bob must receive Alice's typing indicator");

    // Wait briefly to ensure no duplicate second typing event arrives from the immediate repeat.
    sleep(Duration::from_millis(400)).await;
    while let Ok(ev) = events_b.try_recv() {
        if let MeshEvent::PeerTyping { peer, channel } = ev {
            if peer == alice.id() && channel == Channel::Broadcast {
                typing_count += 1;
            }
        }
    }
    assert_eq!(
        typing_count, 1,
        "Immediate second send_typing call must be rate-limited"
    );

    // Typing indicators must never enter chat history.
    assert!(bob.chat_history(0).await.is_empty());

    bob.shutdown().await.unwrap();
    alice.shutdown().await.unwrap();
}

// ── Wave 5A: Forward Secrecy (X3DH + Double Ratchet, Sender Keys, Ephemeral Mode, KeyRotation) ──

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn double_ratchet_dm_multi_turn_over_scuttlebutt_prekeys() {
    let alice = MeshNode::start(test_config()).await.unwrap();
    let bob = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&alice)],
        ..test_config()
    })
    .await
    .unwrap();

    // Wait for Scuttlebutt convergence (so signed X25519 prekey bundles propagate).
    let deadline = Instant::now() + Duration::from_secs(6);
    while !alice.members().await.iter().any(|m| m.node_id == bob.id())
        || !bob.members().await.iter().any(|m| m.node_id == alice.id())
    {
        assert!(Instant::now() < deadline, "Alice and Bob membership never converged");
        sleep(Duration::from_millis(50)).await;
    }
    // Rotate Bob's prekey explicitly via MeshNode::rotate_prekey and allow one gossip cycle.
    let new_pk_id = bob.rotate_prekey().await.unwrap();
    assert!(new_pk_id >= 2, "prekey_id must advance after initial startup prekey");
    sleep(Duration::from_millis(600)).await;

    let mut events_a = alice.subscribe();
    let mut events_b = bob.subscribe();

    let turns: &[(&str, &[u8])] = &[
        ("a->b", b"dr turn 1: hello bob"),
        ("b->a", b"dr turn 2: hello alice"),
        ("a->b", b"dr turn 3: pcs ratchet step"),
        ("b->a", b"dr turn 4: confirmed pcs"),
    ];

    for &(dir, body) in turns {
        if dir == "a->b" {
            let sent = alice.send_direct_chat_with_record(bob.id(), body).await.unwrap();
            let mut got_msg = false;
            let mut got_ack = false;
            let turn_deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < turn_deadline && !(got_msg && got_ack) {
                while let Ok(ev) = events_b.try_recv() {
                    if let MeshEvent::ChatMessageReceived { msg_id, plaintext, .. } = ev {
                        if msg_id == sent.msg_id && plaintext == body {
                            got_msg = true;
                        }
                    }
                }
                while let Ok(ev) = events_a.try_recv() {
                    if let MeshEvent::MessageDelivered { peer, msg_id } = ev {
                        if peer == bob.id() && msg_id == sent.msg_id {
                            got_ack = true;
                        }
                    }
                }
                sleep(Duration::from_millis(30)).await;
            }
            assert!(got_msg, "Bob must decrypt DM: {:?}", String::from_utf8_lossy(body));
            assert!(got_ack, "Alice must receive DeliveryAck for DR DM");
        } else {
            let sent = bob.send_direct_chat_with_record(alice.id(), body).await.unwrap();
            let mut got_msg = false;
            let mut got_ack = false;
            let turn_deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < turn_deadline && !(got_msg && got_ack) {
                while let Ok(ev) = events_a.try_recv() {
                    if let MeshEvent::ChatMessageReceived { msg_id, plaintext, .. } = ev {
                        if msg_id == sent.msg_id && plaintext == body {
                            got_msg = true;
                        }
                    }
                }
                while let Ok(ev) = events_b.try_recv() {
                    if let MeshEvent::MessageDelivered { peer, msg_id } = ev {
                        if peer == alice.id() && msg_id == sent.msg_id {
                            got_ack = true;
                        }
                    }
                }
                sleep(Duration::from_millis(30)).await;
            }
            assert!(got_msg, "Alice must decrypt DM: {:?}", String::from_utf8_lossy(body));
            assert!(got_ack, "Bob must receive DeliveryAck for DR DM");
        }
    }

    bob.shutdown().await.unwrap();
    alice.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn epoch_sender_keys_post_revocation_exclusion() {
    let founder_seed = [81u8; 32];
    let founder_pub = Keypair::from_seed(founder_seed).pub_key_bytes();
    let bob_seed = [82u8; 32];
    let bob_pub = Keypair::from_seed(bob_seed).pub_key_bytes();
    let carol_seed = [83u8; 32];
    let carol_pub = Keypair::from_seed(carol_seed).pub_key_bytes();

    let node_a = MeshNode::start(MeshConfig {
        keypair_seed: Some(founder_seed),
        founder_pub_key: Some(founder_pub),
        require_invitation: true,
        ..test_config()
    })
    .await
    .unwrap();
    node_a.invite(bob_pub).await.unwrap();
    node_a.invite(carol_pub).await.unwrap();

    let node_b = MeshNode::start(MeshConfig {
        keypair_seed: Some(bob_seed),
        founder_pub_key: Some(founder_pub),
        require_invitation: true,
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    let node_c = MeshNode::start(MeshConfig {
        keypair_seed: Some(carol_seed),
        founder_pub_key: Some(founder_pub),
        require_invitation: true,
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();

    // Wait for A, B, C membership convergence.
    let deadline = Instant::now() + Duration::from_secs(6);
    while !node_a.connections().await.contains(&node_b.id())
        || !node_a.connections().await.contains(&node_c.id())
        || !node_a.members().await.iter().any(|m| m.node_id == node_b.id())
        || !node_a.members().await.iter().any(|m| m.node_id == node_c.id())
    {
        assert!(Instant::now() < deadline, "3-node mesh never converged");
        sleep(Duration::from_millis(50)).await;
    }

    let mut events_b = node_b.subscribe();
    let mut events_c = node_c.subscribe();

    // 1. Pre-revocation broadcast via Sender Keys -> both B and C receive & decrypt it.
    node_a.send_chat(b"pre-revocation broadcast").await.unwrap();
    let mut b_got_pre = false;
    let mut c_got_pre = false;
    let pre_deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < pre_deadline && !(b_got_pre && c_got_pre) {
        while let Ok(ev) = events_b.try_recv() {
            if let MeshEvent::ChatMessageReceived { plaintext, .. } = ev {
                if plaintext == b"pre-revocation broadcast" {
                    b_got_pre = true;
                }
            }
        }
        while let Ok(ev) = events_c.try_recv() {
            if let MeshEvent::ChatMessageReceived { plaintext, .. } = ev {
                if plaintext == b"pre-revocation broadcast" {
                    c_got_pre = true;
                }
            }
        }
        sleep(Duration::from_millis(30)).await;
    }
    assert!(b_got_pre, "B must receive pre-revocation Sender Key broadcast");
    assert!(c_got_pre, "C must receive pre-revocation Sender Key broadcast");

    // 2. Founder A revokes C -> active eviction + automatic Sender Key epoch rotation!
    node_a.revoke(carol_pub).await.unwrap();
    let evict_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < evict_deadline
        && (node_a.connections().await.contains(&node_c.id())
            || node_b.connections().await.contains(&node_c.id()))
    {
        sleep(Duration::from_millis(50)).await;
    }
    assert!(!node_a.connections().await.contains(&node_c.id()));

    // Explicit epoch rotation check as well.
    let epoch_after = node_a.rotate_sender_key().await.unwrap();
    assert!(
        epoch_after >= 3,
        "epoch must advance on revocation (1->2) and explicit rotate_sender_key (2->3), got {epoch_after}"
    );
    sleep(Duration::from_millis(200)).await;

    // 3. A sends secret post-revocation broadcast -> B receives & decrypts, C NEVER receives it!
    node_a
        .send_chat(b"post-revocation secret for B only")
        .await
        .unwrap();

    let mut b_got_post = false;
    let post_deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < post_deadline && !b_got_post {
        while let Ok(ev) = events_b.try_recv() {
            if let MeshEvent::ChatMessageReceived { plaintext, .. } = ev {
                if plaintext == b"post-revocation secret for B only" {
                    b_got_post = true;
                }
            }
        }
        sleep(Duration::from_millis(30)).await;
    }
    assert!(
        b_got_post,
        "B must receive & decrypt post-revocation Sender Key broadcast under new epoch"
    );

    // Observe C for 1s: C must NOT receive the post-revocation secret.
    let c_deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < c_deadline {
        if let Ok(Ok(MeshEvent::ChatMessageReceived { plaintext, .. })) =
            tokio::time::timeout(Duration::from_millis(100), events_c.recv()).await
        {
            assert_ne!(
                plaintext, b"post-revocation secret for B only",
                "Revoked peer C must NEVER receive or decrypt post-revocation broadcast"
            );
        }
    }

    node_c.shutdown().await.unwrap();
    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ephemeral_mode_retains_no_history_and_refuses_sync() {
    // Node A runs in strict zero-retention ephemeral mode.
    let node_a = MeshNode::start(MeshConfig {
        ephemeral_mode: true,
        ..test_config()
    })
    .await
    .unwrap();
    let node_b = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();

    let deadline = Instant::now() + Duration::from_secs(6);
    while !node_a.members().await.iter().any(|m| m.node_id == node_b.id())
        || !node_b.members().await.iter().any(|m| m.node_id == node_a.id())
    {
        assert!(Instant::now() < deadline, "A and B never converged");
        sleep(Duration::from_millis(50)).await;
    }

    let mut events_a = node_a.subscribe();
    node_b.send_chat(b"ephemeral live broadcast").await.unwrap();
    node_b
        .send_direct_chat(node_a.id(), b"ephemeral live dm")
        .await
        .unwrap();

    let mut a_saw_bcast = false;
    let mut a_saw_dm = false;
    let rx_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < rx_deadline && !(a_saw_bcast && a_saw_dm) {
        while let Ok(ev) = events_a.try_recv() {
            if let MeshEvent::ChatMessageReceived { plaintext, .. } = ev {
                if plaintext == b"ephemeral live broadcast" {
                    a_saw_bcast = true;
                } else if plaintext == b"ephemeral live dm" {
                    a_saw_dm = true;
                }
            }
        }
        sleep(Duration::from_millis(30)).await;
    }
    assert!(a_saw_bcast, "Ephemeral node A must still receive live broadcast");
    assert!(a_saw_dm, "Ephemeral node A must still receive live DM");

    // Ephemeral node A also sends a broadcast, yet retains ZERO history!
    node_a.send_chat(b"ephemeral outbound").await.unwrap();
    assert!(
        node_a.chat_history(0).await.is_empty(),
        "ephemeral_mode node must retain empty ChatHistory"
    );

    // Late joiner C connects to A and sends SyncRequest -> A refuses to serve any history!
    let node_c = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    let c_deadline = Instant::now() + Duration::from_secs(5);
    while !node_c.connections().await.contains(&node_a.id()) {
        assert!(Instant::now() < c_deadline, "C never connected to A");
        sleep(Duration::from_millis(50)).await;
    }
    node_c.sync_chat_from(node_a.id(), 0).await.unwrap();
    sleep(Duration::from_millis(800)).await;
    assert!(
        node_c.chat_history(0).await.is_empty(),
        "ephemeral_mode node must refuse SyncRequest and serve zero history"
    );

    node_c.shutdown().await.unwrap();
    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn planned_dual_signed_key_rotation_admits_new_key_and_evicts_old_key() {
    use mesh_node::protocol::messages::RejectReason;

    let founder_seed = [91u8; 32];
    let founder_pub = Keypair::from_seed(founder_seed).pub_key_bytes();
    let bob_old_seed = [92u8; 32];
    let bob_old_pub = Keypair::from_seed(bob_old_seed).pub_key_bytes();
    let bob_new_seed = [93u8; 32];
    let bob_new_pub = Keypair::from_seed(bob_new_seed).pub_key_bytes();

    // 1. Founder A starts in invite-only mode and invites bob_old.
    let node_a = MeshNode::start(MeshConfig {
        keypair_seed: Some(founder_seed),
        founder_pub_key: Some(founder_pub),
        require_invitation: true,
        ..test_config()
    })
    .await
    .unwrap();
    node_a.invite(bob_old_pub).await.unwrap();

    let mut events_a = node_a.subscribe();

    // 2. bob_old connects to A.
    let bob_old = MeshNode::start(MeshConfig {
        keypair_seed: Some(bob_old_seed),
        founder_pub_key: Some(founder_pub),
        require_invitation: true,
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    let bob_old_id = bob_old.id();

    let deadline = Instant::now() + Duration::from_secs(6);
    while !node_a.connections().await.contains(&bob_old_id)
        || !bob_old.connections().await.contains(&node_a.id())
    {
        assert!(Instant::now() < deadline, "bob_old never connected to Founder A");
        sleep(Duration::from_millis(50)).await;
    }
    // Wait for bob_old's TrustStore to receive its own invitation from A before rotating.
    sleep(Duration::from_secs(1)).await;

    // 3. bob_old executes planned dual-signed KeyRotation -> bob_new!
    let rot = bob_old.rotate_identity_key(bob_new_seed).await.unwrap();
    assert_eq!(rot.old_pub_key, bob_old_pub);
    assert_eq!(rot.new_pub_key, bob_new_pub);

    // 4. Founder A must emit KeyRotated { old_peer: bob_old, new_peer: bob_new } and evict bob_old!
    let mut saw_key_rotated = false;
    let rot_deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < rot_deadline {
        while let Ok(ev) = events_a.try_recv() {
            if let MeshEvent::KeyRotated { old_peer, new_peer } = ev {
                if old_peer == bob_old_id && new_peer.as_bytes() == &bob_new_pub {
                    saw_key_rotated = true;
                }
            }
        }
        if saw_key_rotated && !node_a.connections().await.contains(&bob_old_id) {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert!(saw_key_rotated, "Founder A must emit MeshEvent::KeyRotated");
    assert!(
        !node_a.connections().await.contains(&bob_old_id),
        "Founder A must disconnect retired old key bob_old"
    );
    bob_old.shutdown().await.unwrap();

    // 5. bob_new starts WITHOUT a separate invitation -> Founder A admits bob_new via KeyRotation!
    let bob_new = MeshNode::start(MeshConfig {
        keypair_seed: Some(bob_new_seed),
        founder_pub_key: Some(founder_pub),
        require_invitation: true,
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    let new_deadline = Instant::now() + Duration::from_secs(6);
    while !node_a.connections().await.contains(&bob_new.id()) {
        assert!(
            Instant::now() < new_deadline,
            "Founder A must admit rotated identity key bob_new!"
        );
        sleep(Duration::from_millis(50)).await;
    }

    // 6. If retired bob_old tries to reconnect to A, it is rejected with KeyRevoked!
    let bob_old_retry = MeshNode::start(MeshConfig {
        keypair_seed: Some(bob_old_seed),
        founder_pub_key: Some(founder_pub),
        require_invitation: true,
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    let mut events_old = bob_old_retry.subscribe();
    let mut saw_rejected = false;
    let rej_deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < rej_deadline {
        if let Ok(Ok(MeshEvent::ConnectionRejected {
            reason: RejectReason::KeyRevoked,
            ..
        })) = tokio::time::timeout(Duration::from_millis(200), events_old.recv()).await
        {
            saw_rejected = true;
            break;
        }
    }
    assert!(
        saw_rejected || !node_a.connections().await.contains(&bob_old_retry.id()),
        "Retired old key must be rejected on reconnect"
    );
    assert!(!node_a.connections().await.contains(&bob_old_retry.id()));

    bob_old_retry.shutdown().await.unwrap();
    bob_new.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

/// End-to-end E2EE multi-chunk DM file transfer over `mesh-node/file/1`:
/// Alice offers a ~200 KiB file via `Channel::Direct(bob)` -> Bob receives
/// `FileOfferReceived` -> Bob calls `accept_file` -> receives `FileTransferProgress`
/// and `FileTransferCompleted` -> saved file matches source bytes & SHA-256
/// identically, and zero `.part` files remain!
#[tokio::test]
async fn e2ee_dm_file_transfer_multi_chunk_roundtrip() {
    use mesh_node::chat::message::Channel;
    use sha2::{Digest, Sha256};

    let tmp = std::env::temp_dir().join(format!(
        "mesh_node_file_e2e_{}",
        uuid::Uuid::new_v4()
    ));
    let src_dir = tmp.join("src");
    let dest_dir = tmp.join("dest");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::create_dir_all(&dest_dir).unwrap();

    // ~200 KiB deterministic payload spanning 4 x 64 KiB chunks.
    let src_bytes: Vec<u8> = (0..(200 * 1024 + 317))
        .map(|i| ((i * 31 + 17) % 251) as u8)
        .collect();
    let expected_sha: [u8; 32] = Sha256::digest(&src_bytes).into();
    let src_path = src_dir.join("archive.bin");
    std::fs::write(&src_path, &src_bytes).unwrap();

    let node_a = MeshNode::start(test_config()).await.unwrap();
    sleep(Duration::from_millis(200)).await;

    let node_b = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    let mut events_b = node_b.subscribe();

    // Wait for mutual membership discovery so Alice can resolve Bob's key & prekey.
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        let a_has_b = node_a.members().await.iter().any(|m| m.node_id == node_b.id());
        let b_has_a = node_b.members().await.iter().any(|m| m.node_id == node_a.id());
        if a_has_b && b_has_a {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }

    let offer_info = node_a
        .offer_file(Channel::Direct(node_b.id()), &src_path)
        .await
        .expect("Alice must offer file cleanly");
    assert_eq!(offer_info.filename, "archive.bin");
    assert_eq!(offer_info.size, src_bytes.len() as u64);
    assert_eq!(offer_info.sha256, expected_sha);

    // Bob waits for FileOfferReceived.
    let mut got_offer = None;
    let wait_offer = tokio::time::timeout(Duration::from_secs(5), async {
        while let Ok(ev) = events_b.recv().await {
            if let MeshEvent::FileOfferReceived {
                transfer_id,
                filename,
                size,
                sha256,
                sender_node_id,
                ..
            } = ev
            {
                if transfer_id == offer_info.transfer_id {
                    got_offer = Some((filename, size, sha256, sender_node_id));
                    break;
                }
            }
        }
    })
    .await;
    assert!(wait_offer.is_ok(), "timed out waiting for FileOfferReceived");
    let (rec_name, rec_size, rec_sha, rec_sender) = got_offer.expect("must receive offer");
    assert_eq!(rec_name, "archive.bin");
    assert_eq!(rec_size, src_bytes.len() as u64);
    assert_eq!(rec_sha, expected_sha);
    assert_eq!(rec_sender, Some(node_a.id()));
    assert_eq!(node_b.pending_file_offers().await.len(), 1);

    // Bob accepts the file over secondary mesh-node/file/1 QUIC stream.
    let saved_path = node_b
        .accept_file(offer_info.transfer_id, &dest_dir)
        .await
        .expect("Bob must accept and decrypt multi-chunk file");

    // Verify FileTransferProgress and FileTransferCompleted events fired.
    let mut saw_progress = false;
    let mut saw_completed = false;
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while let Ok(ev) = events_b.recv().await {
            match ev {
                MeshEvent::FileTransferProgress {
                    transfer_id,
                    bytes_done,
                    total_bytes,
                    ..
                } if transfer_id == offer_info.transfer_id => {
                    saw_progress = true;
                    assert!(bytes_done <= total_bytes);
                }
                MeshEvent::FileTransferCompleted {
                    transfer_id,
                    path,
                    bytes,
                    ..
                } if transfer_id == offer_info.transfer_id => {
                    saw_completed = true;
                    assert_eq!(path, saved_path);
                    assert_eq!(bytes, src_bytes.len() as u64);
                    break;
                }
                _ => {}
            }
        }
    })
    .await;
    assert!(saw_progress, "must emit FileTransferProgress");
    assert!(saw_completed, "must emit FileTransferCompleted");

    // Verify saved file bytes & SHA-256 match identically and no .part file lingers.
    let downloaded = std::fs::read(&saved_path).unwrap();
    assert_eq!(downloaded.len(), src_bytes.len());
    assert_eq!(downloaded, src_bytes);
    let dl_sha: [u8; 32] = Sha256::digest(&downloaded).into();
    assert_eq!(dl_sha, expected_sha);
    assert!(node_b.pending_file_offers().await.is_empty());

    let entries: Vec<String> = std::fs::read_dir(&dest_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["archive.bin".to_string()]);

    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Authorization & size-cap security invariants:
/// - In a 3-node mesh (A, B, C), A offers a DM file to B -> admitted third party C
///   attempting to fetch A's `transfer_id` over `mesh-node/file/1` MUST be rejected!
/// - Offering a file larger than `max_file_size_bytes` returns `Err(MeshError::InvalidInput(_))`.
#[tokio::test]
async fn file_transfer_authorization_and_size_cap_security() {
    use mesh_node::chat::message::Channel;
    use mesh_node::file_transfer::{
        encode_stream_request, FileStreamRequest, STREAM_STATUS_REJECTED,
    };
    use mesh_node::MeshError;

    let tmp = std::env::temp_dir().join(format!(
        "mesh_node_file_sec_{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tmp).unwrap();

    let ok_file = tmp.join("secret.txt");
    std::fs::write(&ok_file, b"for bob only").unwrap();
    let oversized_file = tmp.join("too_big.bin");
    std::fs::write(&oversized_file, vec![0xAAu8; 4096]).unwrap();

    let node_a = MeshNode::start(MeshConfig {
        max_file_size_bytes: 1024,
        ..test_config()
    })
    .await
    .unwrap();
    sleep(Duration::from_millis(200)).await;

    // Seed both B and C directly to A so both are admitted peers on A.
    let node_b = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();
    let node_c = MeshNode::start(MeshConfig {
        seed_peers: vec![seed_to(&node_a)],
        ..test_config()
    })
    .await
    .unwrap();

    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        let members_a = node_a.members().await;
        let has_b = members_a.iter().any(|m| m.node_id == node_b.id());
        let has_c = members_a.iter().any(|m| m.node_id == node_c.id());
        let conns_a = node_a.connections().await;
        if has_b && has_c && conns_a.contains(&node_b.id()) && conns_a.contains(&node_c.id()) {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }

    // 1. Oversized file is rejected immediately with InvalidInput.
    let oversize_err = node_a
        .offer_file(Channel::Direct(node_b.id()), &oversized_file)
        .await;
    assert!(
        matches!(oversize_err, Err(MeshError::InvalidInput(_))),
        "expected InvalidInput for oversized file, got: {oversize_err:?}"
    );

    // 2. A offers DM file exclusively to B.
    let offer = node_a
        .offer_file(Channel::Direct(node_b.id()), &ok_file)
        .await
        .expect("offer within cap must succeed");

    // 3. Admitted third party C tries to pull A's DM transfer_id over mesh-node/file/1 -> REJECTED!
    let (conn, mut send, mut recv) = node_c
        .open_file_stream(node_a.id())
        .await
        .expect("C is admitted on A so QUIC file stream opens");
    let frame = encode_stream_request(&FileStreamRequest {
        transfer_id: offer.transfer_id,
    })
    .unwrap();
    send.write_all(&frame).await.unwrap();
    let _ = send.finish();

    let mut status = [0xFFu8; 1];
    tokio::time::timeout(Duration::from_secs(3), recv.read_exact(&mut status))
        .await
        .expect("must receive rejection status promptly")
        .expect("status read must succeed");
    assert_eq!(
        status[0], STREAM_STATUS_REJECTED,
        "unauthorized third party C must be rejected for B's DM offer"
    );
    conn.close(iroh::endpoint::VarInt::from_u32(0), b"done");

    // 4. B can still decline cleanly (removing from pending offers).
    let wait_b = Instant::now() + Duration::from_secs(4);
    while Instant::now() < wait_b {
        if node_b
            .pending_file_offers()
            .await
            .iter()
            .any(|o| o.transfer_id == offer.transfer_id)
        {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert!(node_b.decline_file(offer.transfer_id).await);
    assert!(node_b.pending_file_offers().await.is_empty());

    node_c.shutdown().await.unwrap();
    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&tmp);
}
