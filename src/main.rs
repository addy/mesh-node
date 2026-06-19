use std::net::SocketAddr;
use std::str::FromStr;

use clap::Parser;
use iroh::EndpointAddr;
use iroh_tickets::endpoint::EndpointTicket;
use mesh_node::crypto;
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

    /// Hex-encoded 32-byte seed for deterministic identity (64 hex chars)
    #[arg(long)]
    keypair_seed: Option<String>,
}

/// Parse a seed string as either a full node ticket or a bare NodeId.
fn parse_seed(s: &str) -> Option<EndpointTicket> {
    if let Ok(ticket) = EndpointTicket::from_str(s) {
        return Some(ticket);
    }
    NodeId::from_str(s)
        .ok()
        .map(|id| EndpointTicket::new(EndpointAddr::new(id.0)))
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

    let keypair_seed = args.keypair_seed.map(|s| {
        let bytes = crypto::from_hex(&s).expect("invalid hex keypair seed");
        assert!(
            bytes.len() == 32,
            "keypair seed must be 32 bytes (64 hex chars)"
        );
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes);
        seed
    });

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
    let config = MeshConfig {
        bind_addr,
        seed_peers,
        keypair_seed,
        require_invitation: args.require_invitation,
        ..base
    };

    let node = MeshNode::start(config).await?;
    info!(
        "Node {} running (pub_key: {})",
        node.id(),
        crypto::to_hex(&node.pub_key()[..8])
    );
    info!("Share this ticket so peers can connect: {}", node.ticket());

    let mut events = node.subscribe();

    // Print events until Ctrl+C
    let node_id = node.id();
    tokio::select! {
        _ = async {
            loop {
                match events.recv().await {
                    Ok(event) => match event {
                        MeshEvent::NodeJoined(id) => info!("[{node_id}] Node joined: {id}"),
                        MeshEvent::NodeLeft(id) => info!("[{node_id}] Node left: {id}"),
                        MeshEvent::NodeDied(id) => warn!("[{node_id}] Node died: {id}"),
                        MeshEvent::ConnectionEstablished(id) => info!("[{node_id}] Connected to: {id}"),
                        MeshEvent::ConnectionLost(id) => warn!("[{node_id}] Connection lost: {id}"),
                        MeshEvent::BroadcastReceived { from, origin, payload } => {
                            info!("[{node_id}] Broadcast from {origin} via {from}: {} bytes", payload.len());
                        }
                        MeshEvent::ChatMessageReceived { sender_node_id, plaintext, .. } => {
                            let sender = sender_node_id
                                .map_or_else(|| "unknown".to_string(), |id| format!("{id}"));
                            let text = String::from_utf8_lossy(&plaintext);
                            info!("[{node_id}] Chat from {sender}: {text}");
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
