use std::time::{Duration, Instant};

use mesh_node::crypto::Keypair;
use mesh_node::{MeshConfig, MeshEvent, MeshNode};
use tokio::time::sleep;

fn test_config(tcp_port: u16, discovery_port: u16) -> MeshConfig {
    MeshConfig {
        bind_addr: format!("127.0.0.1:{tcp_port}").parse().unwrap(),
        discovery_port,
        min_degree: 1,
        max_degree: 3,
        rebalance_interval: Duration::from_secs(2),
        seed_peers: Vec::new(),
        max_discovery_retries: 3,
        recovery_base_delay: Duration::from_millis(100),
        connect_timeout: Duration::from_secs(5),
        startup_readiness_timeout: Duration::from_millis(500),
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

#[tokio::test]
async fn single_node_starts_and_stops() {
    let config = MeshConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        discovery_port: 29990,
        max_discovery_retries: 1,
        recovery_base_delay: Duration::from_millis(50),
        ..test_config(0, 0)
    };

    let node = MeshNode::start(config).await.unwrap();
    sleep(Duration::from_millis(200)).await;
    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn two_nodes_connect_via_discovery() {
    let port_a = 29001;
    let port_b = 29002;
    let disc_port = 29991;

    let config_a = MeshConfig {
        bind_addr: format!("127.0.0.1:{port_a}").parse().unwrap(),
        discovery_port: disc_port,
        max_discovery_retries: 2,
        recovery_base_delay: Duration::from_millis(50),
        ..test_config(port_a, disc_port)
    };

    let config_b = MeshConfig {
        bind_addr: format!("127.0.0.1:{port_b}").parse().unwrap(),
        discovery_port: disc_port,
        max_discovery_retries: 2,
        recovery_base_delay: Duration::from_millis(50),
        ..test_config(port_b, disc_port)
    };

    let node_a = MeshNode::start(config_a).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    let node_b = MeshNode::start(config_b).await.unwrap();
    sleep(Duration::from_millis(500)).await;

    let a_conns = node_a.connections().await;
    let b_conns = node_b.connections().await;

    let connected = !a_conns.is_empty() || !b_conns.is_empty();
    assert!(
        connected,
        "Nodes should be connected. A conns: {:?}, B conns: {:?}",
        a_conns, b_conns
    );

    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

#[tokio::test]
async fn plumtree_broadcast_delivery() {
    let port_a = 29011;
    let port_b = 29012;
    let disc_port = 29992;

    let config_a = MeshConfig {
        bind_addr: format!("127.0.0.1:{port_a}").parse().unwrap(),
        discovery_port: disc_port,
        max_discovery_retries: 2,
        ..test_config(port_a, disc_port)
    };

    let config_b = MeshConfig {
        bind_addr: format!("127.0.0.1:{port_b}").parse().unwrap(),
        discovery_port: disc_port,
        max_discovery_retries: 2,
        ..test_config(port_b, disc_port)
    };

    let node_a = MeshNode::start(config_a).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    let node_b = MeshNode::start(config_b).await.unwrap();
    let mut events_b = node_b.subscribe();
    sleep(Duration::from_millis(500)).await;

    // Broadcast from A
    node_a.broadcast(b"hello from plumtree").await.unwrap();

    // Wait for B to receive the broadcast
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
    let port_a = 29021;
    let port_b = 29022;
    let port_c = 29023;
    let disc_port = 29993;

    let make_config = |port: u16| MeshConfig {
        bind_addr: format!("127.0.0.1:{port}").parse().unwrap(),
        discovery_port: disc_port,
        max_discovery_retries: 3,
        ..test_config(port, disc_port)
    };

    let node_a = MeshNode::start(make_config(port_a)).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    let node_b = MeshNode::start(make_config(port_b)).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    let node_c = MeshNode::start(make_config(port_c)).await.unwrap();
    sleep(Duration::from_millis(500)).await;

    // All nodes should have at least one connection
    let a_conns = node_a.connections().await;
    let b_conns = node_b.connections().await;
    let c_conns = node_c.connections().await;

    assert!(
        !a_conns.is_empty(),
        "Node A should have connections: {:?}",
        a_conns
    );
    assert!(
        !b_conns.is_empty(),
        "Node B should have connections: {:?}",
        b_conns
    );
    assert!(
        !c_conns.is_empty(),
        "Node C should have connections: {:?}",
        c_conns
    );

    node_c.shutdown().await.unwrap();
    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

#[tokio::test]
async fn graceful_leave_propagation() {
    let port_a = 29031;
    let port_b = 29032;
    let disc_port = 29994;

    let config_a = MeshConfig {
        bind_addr: format!("127.0.0.1:{port_a}").parse().unwrap(),
        discovery_port: disc_port,
        max_discovery_retries: 2,
        ..test_config(port_a, disc_port)
    };

    let config_b = MeshConfig {
        bind_addr: format!("127.0.0.1:{port_b}").parse().unwrap(),
        discovery_port: disc_port,
        max_discovery_retries: 2,
        ..test_config(port_b, disc_port)
    };

    let node_a = MeshNode::start(config_a).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    let node_b = MeshNode::start(config_b).await.unwrap();
    let mut events_a = node_a.subscribe();
    sleep(Duration::from_millis(500)).await;

    let b_id = node_b.id();

    // B leaves gracefully
    node_b.shutdown().await.unwrap();

    // A should receive a NodeLeft or ConnectionLost event
    let deadline = sleep(Duration::from_secs(2));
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
    let port_a = 29041;
    let port_b = 29042;
    let port_c = 29043;
    let disc_port = 29995;

    let make_config = |port: u16| MeshConfig {
        bind_addr: format!("127.0.0.1:{port}").parse().unwrap(),
        discovery_port: disc_port,
        max_discovery_retries: 3,
        ..test_config(port, disc_port)
    };

    let node_a = MeshNode::start(make_config(port_a)).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    let node_b = MeshNode::start(make_config(port_b)).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    let node_c = MeshNode::start(make_config(port_c)).await.unwrap();
    let mut events_b = node_b.subscribe();
    let mut events_c = node_c.subscribe();
    sleep(Duration::from_millis(500)).await;

    // Broadcast from A
    node_a.broadcast(b"broadcast to all").await.unwrap();

    let deadline = sleep(Duration::from_secs(3));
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
async fn two_nodes_connect_via_seeds() {
    let port_a = 29051;
    let disc_port = 29996;

    let config_a = MeshConfig {
        bind_addr: format!("127.0.0.1:{port_a}").parse().unwrap(),
        discovery_port: disc_port,
        max_discovery_retries: 1,
        recovery_base_delay: Duration::from_millis(50),
        ..test_config(port_a, disc_port)
    };

    let node_a = MeshNode::start(config_a).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    // Node B seeds to Node A (no UDP discovery)
    let config_b = MeshConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        discovery_port: disc_port + 100, // different port so UDP won't find A
        seed_peers: vec![format!("127.0.0.1:{port_a}").parse().unwrap()],
        max_discovery_retries: 1,
        recovery_base_delay: Duration::from_millis(50),
        ..test_config(0, 0)
    };

    let node_b = MeshNode::start(config_b).await.unwrap();
    sleep(Duration::from_millis(500)).await;

    let a_conns = node_a.connections().await;
    let b_conns = node_b.connections().await;

    assert!(
        !a_conns.is_empty() || !b_conns.is_empty(),
        "Nodes should be connected via seed. A conns: {:?}, B conns: {:?}",
        a_conns,
        b_conns
    );

    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

#[tokio::test]
async fn connect_timeout_fires() {
    // TEST-NET-1 (RFC 5737) — guaranteed unreachable
    let unreachable_addr = "192.0.2.1:9999".parse().unwrap();
    let connect_timeout = Duration::from_secs(2);
    let startup_readiness_timeout = Duration::from_millis(500);

    let config = MeshConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        discovery_port: 29997,
        seed_peers: vec![unreachable_addr],
        max_discovery_retries: 1,
        recovery_base_delay: Duration::from_millis(50),
        connect_timeout,
        startup_readiness_timeout,
        ..test_config(0, 0)
    };

    let start = Instant::now();
    let node = MeshNode::start(config).await.unwrap();
    let elapsed = start.elapsed();

    // Should finish within connect_timeout + startup_readiness_timeout + margin,
    // not the OS default (~30s).
    let max_expected = connect_timeout + startup_readiness_timeout + Duration::from_secs(2);
    assert!(
        elapsed < max_expected,
        "Startup took {elapsed:?}, expected < {max_expected:?}"
    );

    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn three_nodes_seed_gossip_propagation() {
    let port_a = 29061;
    let port_b = 29062;
    let disc_port = 29998;

    // A and B discover each other via UDP broadcast
    let config_a = MeshConfig {
        bind_addr: format!("127.0.0.1:{port_a}").parse().unwrap(),
        discovery_port: disc_port,
        max_discovery_retries: 2,
        ..test_config(port_a, disc_port)
    };
    let config_b = MeshConfig {
        bind_addr: format!("127.0.0.1:{port_b}").parse().unwrap(),
        discovery_port: disc_port,
        max_discovery_retries: 2,
        ..test_config(port_b, disc_port)
    };

    let node_a = MeshNode::start(config_a).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    let node_b = MeshNode::start(config_b).await.unwrap();
    sleep(Duration::from_millis(500)).await;

    // C seeds to A only — should learn about B through Scuttlebutt gossip
    let config_c = MeshConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        discovery_port: disc_port + 200, // different so no UDP discovery
        seed_peers: vec![format!("127.0.0.1:{port_a}").parse().unwrap()],
        max_discovery_retries: 1,
        ..test_config(0, 0)
    };

    let node_c = MeshNode::start(config_c).await.unwrap();

    // Wait for gossip propagation + possible rebalance
    sleep(Duration::from_secs(4)).await;

    let a_conns = node_a.connections().await;
    let b_conns = node_b.connections().await;
    let c_conns = node_c.connections().await;

    // All three should have at least one connection
    assert!(
        !a_conns.is_empty(),
        "Node A should have connections: {:?}",
        a_conns
    );
    assert!(
        !b_conns.is_empty(),
        "Node B should have connections: {:?}",
        b_conns
    );
    assert!(
        !c_conns.is_empty(),
        "Node C should have connections: {:?}",
        c_conns
    );

    node_c.shutdown().await.unwrap();
    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

// ── Chat integration tests ─────────────────────────────────────────

#[tokio::test]
async fn two_nodes_encrypted_broadcast() {
    let port_a = 29071;
    let port_b = 29072;
    let disc_port = 29970;

    let config_a = MeshConfig {
        bind_addr: format!("127.0.0.1:{port_a}").parse().unwrap(),
        discovery_port: disc_port,
        max_discovery_retries: 2,
        ..test_config(port_a, disc_port)
    };

    let config_b = MeshConfig {
        bind_addr: format!("127.0.0.1:{port_b}").parse().unwrap(),
        discovery_port: disc_port,
        max_discovery_retries: 2,
        ..test_config(port_b, disc_port)
    };

    let node_a = MeshNode::start(config_a).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    let node_b = MeshNode::start(config_b).await.unwrap();
    let mut events_b = node_b.subscribe();
    // Wait for gossip to propagate pub_keys
    sleep(Duration::from_secs(2)).await;

    // A sends encrypted broadcast
    node_a.send_chat(b"hello encrypted world").await.unwrap();

    // Wait for B to receive the ChatMessageReceived event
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

    // Verify A has the message in history too
    let a_history = node_a.chat_history(0).await;
    assert!(!a_history.is_empty(), "Node A should have the message in history");
    assert_eq!(a_history[0].plaintext, b"hello encrypted world");

    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

#[tokio::test]
async fn direct_message_delivery() {
    let port_a = 29081;
    let port_b = 29082;
    let disc_port = 29971;

    let config_a = MeshConfig {
        bind_addr: format!("127.0.0.1:{port_a}").parse().unwrap(),
        discovery_port: disc_port,
        max_discovery_retries: 2,
        ..test_config(port_a, disc_port)
    };

    let config_b = MeshConfig {
        bind_addr: format!("127.0.0.1:{port_b}").parse().unwrap(),
        discovery_port: disc_port,
        max_discovery_retries: 2,
        ..test_config(port_b, disc_port)
    };

    let node_a = MeshNode::start(config_a).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    let node_b = MeshNode::start(config_b).await.unwrap();
    let mut events_b = node_b.subscribe();
    // Wait for gossip to propagate pub_keys
    sleep(Duration::from_secs(2)).await;

    let b_id = node_b.id();

    // A sends direct message to B
    node_a
        .send_direct_chat(b_id, b"secret for B")
        .await
        .unwrap();

    // Wait for B to receive it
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
    let port_a = 29091;
    let port_b = 29092;
    let disc_port = 29972;

    let config_a = MeshConfig {
        bind_addr: format!("127.0.0.1:{port_a}").parse().unwrap(),
        discovery_port: disc_port,
        max_discovery_retries: 1,
        recovery_base_delay: Duration::from_millis(50),
        require_invitation: true,
        ..test_config(port_a, disc_port)
    };

    let config_b = MeshConfig {
        bind_addr: format!("127.0.0.1:{port_b}").parse().unwrap(),
        discovery_port: disc_port,
        max_discovery_retries: 2,
        recovery_base_delay: Duration::from_millis(50),
        ..test_config(port_b, disc_port)
    };

    let node_a = MeshNode::start(config_a).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    let node_b = MeshNode::start(config_b).await.unwrap();
    sleep(Duration::from_secs(1)).await;

    // B should NOT be connected to A (rejected due to no invitation)
    let a_conns = node_a.connections().await;
    assert!(
        a_conns.is_empty(),
        "Node A should have rejected B (no invitation). A conns: {:?}",
        a_conns
    );

    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

#[tokio::test]
async fn invitation_allows_connection() {
    let port_a = 29101;
    let port_b = 29102;
    let disc_port = 29973;

    // B uses a deterministic seed so we can predict its pub_key
    let b_seed = [2u8; 32];
    let b_keypair = Keypair::from_seed(b_seed);
    let b_pub_key = b_keypair.pub_key_bytes();

    let config_a = MeshConfig {
        bind_addr: format!("127.0.0.1:{port_a}").parse().unwrap(),
        discovery_port: disc_port,
        max_discovery_retries: 1,
        recovery_base_delay: Duration::from_millis(50),
        require_invitation: true,
        ..test_config(port_a, disc_port)
    };

    let node_a = MeshNode::start(config_a).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    // A invites B's pub_key
    node_a.invite(b_pub_key).await.unwrap();
    sleep(Duration::from_millis(100)).await;

    // B starts with the deterministic seed
    let config_b = MeshConfig {
        bind_addr: format!("127.0.0.1:{port_b}").parse().unwrap(),
        discovery_port: disc_port,
        max_discovery_retries: 2,
        recovery_base_delay: Duration::from_millis(50),
        keypair_seed: Some(b_seed),
        ..test_config(port_b, disc_port)
    };

    let node_b = MeshNode::start(config_b).await.unwrap();
    sleep(Duration::from_secs(1)).await;

    // B should now be connected (invitation was present)
    let a_conns = node_a.connections().await;
    let b_conns = node_b.connections().await;
    assert!(
        !a_conns.is_empty() || !b_conns.is_empty(),
        "Nodes should be connected after invitation. A: {:?}, B: {:?}",
        a_conns,
        b_conns
    );

    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}

#[tokio::test]
async fn history_sync_on_join() {
    let port_a = 29111;
    let port_b = 29112;
    let port_c = 29113;
    let disc_port = 29974;

    let make_config = |port: u16| MeshConfig {
        bind_addr: format!("127.0.0.1:{port}").parse().unwrap(),
        discovery_port: disc_port,
        max_discovery_retries: 3,
        ..test_config(port, disc_port)
    };

    let node_a = MeshNode::start(make_config(port_a)).await.unwrap();
    sleep(Duration::from_millis(300)).await;

    let node_b = MeshNode::start(make_config(port_b)).await.unwrap();
    // Wait for gossip to propagate pub_keys
    sleep(Duration::from_secs(2)).await;

    // A sends a broadcast message
    node_a
        .send_chat(b"message before C joined")
        .await
        .unwrap();
    sleep(Duration::from_millis(500)).await;

    // C joins and syncs from A
    let node_c = MeshNode::start(make_config(port_c)).await.unwrap();
    sleep(Duration::from_secs(2)).await;

    let a_id = node_a.id();
    node_c.sync_chat_from(a_id, 0).await.unwrap();

    // Give time for sync response
    sleep(Duration::from_secs(3)).await;

    let c_history = node_c.chat_history(0).await;
    assert!(
        !c_history.is_empty(),
        "Node C should have synced history from A"
    );
    assert_eq!(c_history[0].plaintext, b"message before C joined");

    node_c.shutdown().await.unwrap();
    node_b.shutdown().await.unwrap();
    node_a.shutdown().await.unwrap();
}
