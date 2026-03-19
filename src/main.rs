use clap::Parser;
use mesh_node::crypto;
use mesh_node::{MeshConfig, MeshEvent, MeshNode};
use std::net::SocketAddr;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(name = "mesh-node", about = "Self-healing IPC mesh network node")]
struct Args {
    /// TCP port to bind for peer connections
    #[arg(short, long, default_value = "9000")]
    port: u16,

    /// UDP port for discovery broadcasts
    #[arg(short, long, default_value = "9999")]
    discovery_port: u16,

    /// Bind address
    #[arg(short, long, default_value = "0.0.0.0")]
    bind: String,

    /// Seed peer address (repeatable, e.g. --seed 1.2.3.4:9000 --seed 5.6.7.8:9000)
    #[arg(short, long)]
    seed: Vec<SocketAddr>,

    /// Use WAN-optimized timing defaults
    #[arg(long)]
    wan: bool,

    /// Require invitation for incoming connections
    #[arg(long)]
    require_invitation: bool,

    /// Hex-encoded 32-byte seed for deterministic key generation (64 hex chars)
    #[arg(long)]
    keypair_seed: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let bind_addr: SocketAddr = format!("{}:{}", args.bind, args.port).parse()?;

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

    let base = if args.wan {
        MeshConfig::wan_default()
    } else {
        MeshConfig::default()
    };
    let config = MeshConfig {
        bind_addr,
        discovery_port: args.discovery_port,
        seed_peers: args.seed,
        keypair_seed,
        require_invitation: args.require_invitation,
        ..base
    };

    let node = MeshNode::start(config).await?;
    info!(
        "Node {} running on {} (pub_key: {})",
        node.id(),
        node.info().tcp_addr,
        crypto::to_hex(&node.pub_key()[..8])
    );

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
