use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use mesh_node::crypto;
use mesh_node::netcfg::{describe_home_relay, load_or_create_identity, parse_seed, NetArgs};
use mesh_node::{MeshConfig, MeshEvent, MeshNode, NodeId};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(name = "mesh-node", about = "Self-healing P2P mesh network node (over iroh QUIC)")]
struct Args {
    /// Optional fixed UDP port for the iroh endpoint (default: ephemeral).
    #[arg(short, long)]
    port: Option<u16>,

    /// Seed peer to bootstrap from: a node ticket (`endpoint…`) or a bare NodeId
    /// (hex/base32). Repeatable.
    #[arg(short, long)]
    seed: Vec<String>,

    /// Use WAN-optimized timing defaults
    #[arg(long)]
    wan: bool,

    /// Require invitation for incoming connections
    #[arg(long)]
    require_invitation: bool,

    /// File holding the 32-byte identity seed; created (random) if missing.
    /// Gives a stable NodeId / ticket across restarts (e.g. a bootstrap node).
    #[arg(long, value_name = "PATH")]
    identity_file: Option<PathBuf>,

    #[command(flatten)]
    net: NetArgs,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let bind_addr: Option<SocketAddr> = args.port.map(|p| SocketAddr::from(([0, 0, 0, 0], p)));

    let keypair_seed = match &args.identity_file {
        Some(path) => Some(load_or_create_identity(path).map_err(|e| {
            anyhow::anyhow!("identity file {}: {e}", path.display())
        })?),
        None => None,
    };

    let mut seed_peers = Vec::new();
    for s in &args.seed {
        match parse_seed(s) {
            Some(ticket) => seed_peers.push(ticket),
            None => eprintln!("Warning: could not parse seed '{s}', skipping"),
        }
    }

    let base = if args.wan {
        MeshConfig::wan_default()
    } else {
        MeshConfig::default()
    };
    let mut config = MeshConfig {
        bind_addr,
        seed_peers,
        keypair_seed,
        require_invitation: args.require_invitation,
        ..base
    };
    args.net.apply(&mut config)?;
    let relay_mode = config.relay_mode.clone();

    let node = MeshNode::start(config).await?;
    // Subscribe before anything else awaits: peers that joined while start()
    // was blocked on its readiness wait emitted NodeJoined with no listener,
    // so the snapshot covers them and the receiver covers everything after.
    let (mut events, initial_members) = node.subscribe_with_members().await;
    let home_relay = node.wait_home_relay(Duration::from_secs(5)).await;
    info!(
        "Node {} running (pub_key: {})",
        node.id(),
        crypto::to_hex(&node.pub_key()[..8])
    );
    info!("Home relay: {}", describe_home_relay(home_relay.as_ref(), &relay_mode));
    info!("Share this ticket so peers can connect: {}", node.ticket());

    // Print events until Ctrl+C
    let node_id = node.id();
    // NodeJoined fires from both topology (link up) and membership (first
    // state seen), so log each peer's join once until it leaves or dies.
    let mut seen_nodes: HashSet<NodeId> = HashSet::new();
    for m in &initial_members {
        if seen_nodes.insert(m.node_id) {
            info!("[{node_id}] Node joined: {}", m.node_id);
        }
    }
    tokio::select! {
        _ = async {
            loop {
                match events.recv().await {
                    Ok(event) => match event {
                        MeshEvent::NodeJoined(id) => {
                            if seen_nodes.insert(id) {
                                info!("[{node_id}] Node joined: {id}");
                            }
                        }
                        MeshEvent::NodeLeft(id) => {
                            seen_nodes.remove(&id);
                            info!("[{node_id}] Node left: {id}");
                        }
                        MeshEvent::NodeDied(id) => {
                            seen_nodes.remove(&id);
                            warn!("[{node_id}] Node died: {id}");
                        }
                        MeshEvent::ConnectionEstablished(id) => info!("[{node_id}] Connected to: {id}"),
                        MeshEvent::ConnectionLost(id) => warn!("[{node_id}] Connection lost: {id}"),
                        MeshEvent::BroadcastReceived { from, origin, payload } => {
                            info!("[{node_id}] Broadcast from {origin} via {from}: {} bytes", payload.len());
                        }
                        MeshEvent::DirectMessageReceived { from, payload } => {
                            info!("[{node_id}] Direct message from {from}: {} bytes", payload.len());
                        }
                        MeshEvent::PeerRevoked(id) => {
                            seen_nodes.remove(&id);
                            warn!("[{node_id}] Peer revoked: {id}");
                        }
                        MeshEvent::ConnectionRejected { peer, reason } => {
                            warn!("[{node_id}] Connection rejected by {peer}: {reason}");
                        }
                        MeshEvent::JoinRequested { peer, nick } => {
                            let label = nick.as_deref().unwrap_or("unknown");
                            info!("[{node_id}] Join requested by {peer} ({label})");
                        }
                        MeshEvent::SeedDialFailed { peer, reason } => {
                            warn!("[{node_id}] Seed dial failed for {peer}: {reason}");
                        }
                        MeshEvent::ChatMessageReceived { msg_id: _, sender_node_id, plaintext, .. } => {
                            let sender = sender_node_id
                                .map_or_else(|| "unknown".to_string(), |id| format!("{id}"));
                            info!("[{node_id}] Chat from {sender}: {} bytes", plaintext.len());
                        }
                        MeshEvent::MembershipChanged => info!("[{node_id}] Membership changed"),
                        MeshEvent::GraphRebalancing => info!("[{node_id}] Rebalancing..."),
                        MeshEvent::GraphBalanced => info!("[{node_id}] Graph balanced"),
                        MeshEvent::Disconnected => warn!("[{node_id}] Disconnected!"),
                        MeshEvent::Recovering => warn!("[{node_id}] Recovering..."),
                    },
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        warn!("Missed {n} events");
                    }
                    Err(_) => break,
                }
            }
        } => {}
        _ = tokio::signal::ctrl_c() => {
            info!("Shutting down...");
        }
    }

    node.shutdown().await?;
    Ok(())
}
