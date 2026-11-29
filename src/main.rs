use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};
use mesh_node::crypto;
use mesh_node::diag::run_doctor;
use mesh_node::netcfg::{describe_home_relay, load_or_create_identity, parse_seed, NetArgs};
use mesh_node::{MeshConfig, MeshEvent, MeshNode, NodeId};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Subcommand, Debug)]
enum Command {
    /// Run 5-stage network & connectivity preflight self-check and exit
    Doctor {
        /// Probe timeout in seconds (default: 5)
        #[arg(long, default_value_t = 5)]
        timeout: u64,
    },
}

#[derive(Parser, Debug)]
#[command(name = "mesh-node", about = "Self-healing P2P mesh network node (over iroh QUIC)")]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,

    /// Run 5-stage network & connectivity preflight self-check and exit
    #[arg(long)]
    diagnose: bool,

    /// Optional fixed UDP port for the iroh endpoint (default: ephemeral).
    #[arg(short, long, global = true)]
    port: Option<u16>,

    /// Seed peer to bootstrap from: a node ticket (`endpoint…`) or a bare NodeId
    /// (hex/base32). Repeatable.
    #[arg(short, long, global = true)]
    seed: Vec<String>,

    /// Use WAN-optimized timing defaults
    #[arg(long, global = true)]
    wan: bool,

    /// Require invitation for incoming connections
    #[arg(long, global = true)]
    require_invitation: bool,

    /// File holding the 32-byte identity seed (or MKS1 encrypted keystore unlocked via
    /// `MESH_KEY_PASSPHRASE`); created (random) if missing.
    /// Gives a stable NodeId / ticket across restarts (e.g. a bootstrap node).
    #[arg(long, value_name = "PATH", global = true)]
    identity_file: Option<PathBuf>,

    /// Export `--identity-file` as an MKS1 encrypted backup (reads `MESH_KEY_PASSPHRASE`) and exit.
    #[arg(long, value_name = "OUT_PATH")]
    export_identity: Option<PathBuf>,

    /// Import an MKS1 encrypted backup (reads `MESH_KEY_PASSPHRASE`) into `--identity-file` and exit.
    #[arg(long, value_name = "IN_PATH")]
    import_identity: Option<PathBuf>,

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

    if let Some(ref out_path) = args.export_identity {
        let id_path = args.identity_file.as_ref().ok_or_else(|| {
            anyhow::anyhow!("--export-identity requires --identity-file <PATH>")
        })?;
        let pass = mesh_node::keystore::passphrase_from_env().ok_or_else(|| {
            anyhow::anyhow!(
                "{} environment variable must be set for --export-identity",
                mesh_node::keystore::KEY_PASSPHRASE_ENV
            )
        })?;
        let seed = mesh_node::keystore::load_identity_flexible(id_path, Some(&pass))?;
        mesh_node::keystore::export_identity_backup(&seed, out_path, &pass)?;
        println!("Exported encrypted MKS1 identity backup to {}", out_path.display());
        return Ok(());
    }

    if let Some(ref in_path) = args.import_identity {
        let id_path = args.identity_file.as_ref().ok_or_else(|| {
            anyhow::anyhow!("--import-identity requires --identity-file <PATH>")
        })?;
        let pass = mesh_node::keystore::passphrase_from_env().ok_or_else(|| {
            anyhow::anyhow!(
                "{} environment variable must be set for --import-identity",
                mesh_node::keystore::KEY_PASSPHRASE_ENV
            )
        })?;
        let seed = mesh_node::keystore::import_identity_backup(in_path, &pass)?;
        mesh_node::keystore::write_private_atomic(id_path, &*seed)?;
        println!("Imported identity backup from {} to {}", in_path.display(), id_path.display());
        return Ok(());
    }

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

    let doctor_timeout = match &args.command {
        Some(Command::Doctor { timeout }) => Some(Duration::from_secs((*timeout).max(1))),
        None if args.diagnose => Some(Duration::from_secs(5)),
        None => None,
    };
    if let Some(timeout) = doctor_timeout {
        let local_relay = args.net.relay_settings();
        let seed_probe = config.seed_peers.first().cloned();
        let report = run_doctor(config, &local_relay, seed_probe, timeout).await;
        println!("{report}");
        if !report.is_healthy() {
            anyhow::bail!("diagnostics failed");
        }
        return Ok(());
    }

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
                        MeshEvent::KeyRotated { old_peer, new_peer } => {
                            seen_nodes.remove(&old_peer);
                            info!("[{node_id}] Peer rotated identity key: {old_peer} -> {new_peer}");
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
                        MeshEvent::MessageDelivered { peer, msg_id } => {
                            info!(
                                "[{node_id}] Direct message {} delivered to {peer}",
                                &crypto::to_hex(&msg_id)[..8]
                            );
                        }
                        MeshEvent::PeerTyping { peer, channel } => {
                            info!("[{node_id}] Peer {peer} typing in {channel:?}");
                        }
                        MeshEvent::FileOfferReceived {
                            transfer_id,
                            sender_node_id,
                            filename,
                            size,
                            ..
                        } => {
                            let sender = sender_node_id
                                .map_or_else(|| "unknown".to_string(), |id| format!("{id}"));
                            info!(
                                "[{node_id}] File offer {} from {sender}: {filename} ({size} bytes)",
                                &crypto::to_hex(&transfer_id)[..8]
                            );
                        }
                        MeshEvent::FileTransferProgress {
                            transfer_id,
                            peer,
                            bytes_done,
                            total_bytes,
                            ..
                        } => {
                            info!(
                                "[{node_id}] File transfer {} from {peer}: {bytes_done}/{total_bytes} bytes",
                                &crypto::to_hex(&transfer_id)[..8]
                            );
                        }
                        MeshEvent::FileTransferCompleted {
                            transfer_id,
                            peer,
                            filename,
                            bytes,
                            ..
                        } => {
                            info!(
                                "[{node_id}] File transfer {} from {peer} completed: {filename} ({bytes} bytes)",
                                &crypto::to_hex(&transfer_id)[..8]
                            );
                        }
                        MeshEvent::FileTransferFailed {
                            transfer_id,
                            peer,
                            filename,
                            reason,
                        } => {
                            warn!(
                                "[{node_id}] File transfer {} from {peer} failed ({filename}): {reason}",
                                &crypto::to_hex(&transfer_id)[..8]
                            );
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_accepts_doctor_subcommand_diagnose_flag_and_existing_flags() {
        let a = Args::try_parse_from(["mesh-node", "--port", "4242", "--wan", "--no-relay"])
            .expect("existing flags must still parse");
        assert_eq!(a.port, Some(4242));
        assert!(a.wan);
        assert!(a.net.no_relay);
        assert!(!a.diagnose);
        assert!(a.command.is_none());

        let b = Args::try_parse_from(["mesh-node", "--diagnose", "--no-relay"])
            .expect("--diagnose must parse");
        assert!(b.diagnose);
        assert!(b.net.no_relay);

        let c = Args::try_parse_from([
            "mesh-node",
            "doctor",
            "--no-relay",
            "--seed",
            "endpoint_dummy",
            "--timeout",
            "3",
        ])
        .expect("doctor subcommand with global flags must parse");
        assert!(matches!(c.command, Some(Command::Doctor { timeout: 3 })));
        assert!(c.net.no_relay);
        assert_eq!(c.seed, vec!["endpoint_dummy"]);
    }
}
