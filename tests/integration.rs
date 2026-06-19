use std::time::{Duration, Instant};

use iroh::{EndpointAddr, RelayMode, TransportAddr};
use iroh_tickets::endpoint::EndpointTicket;
use mesh_node::crypto::Keypair;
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
        ihave_timeout: Duration::from_millis(300),
        ihave_check_interval: Duration::from_millis(50),
        max_cached_messages: 100,
        keypair_seed: None,
        require_invitation: false,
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
