use std::net::SocketAddr;
use std::time::Duration;

use clap::Parser;
use mesh_node::crypto;
use mesh_node::netcfg::{describe_home_relay, parse_seed, NetArgs};
use mesh_node::{MeshConfig, MeshEvent, MeshNode};
use tokio::io::{AsyncBufReadExt, BufReader};

#[derive(Parser, Debug)]
#[command(name = "mesh-chat", about = "Encrypted P2P chat over mesh-node")]
struct Args {
    /// Your display name
    #[arg(short, long)]
    nick: String,

    /// Optional fixed UDP port for the iroh endpoint (default: ephemeral)
    #[arg(short, long)]
    port: Option<u16>,

    /// Seed peer to bootstrap from: a node ticket (`endpoint…`) or a bare NodeId.
    /// Repeatable.
    #[arg(short, long)]
    seed: Vec<String>,

    /// Hex-encoded 32-byte seed for persistent identity (64 hex chars)
    #[arg(long)]
    keypair_seed: Option<String>,

    /// Use WAN-optimized timing defaults
    #[arg(long)]
    wan: bool,

    /// Require invitation for incoming connections (invite-only mode)
    #[arg(long)]
    invite_only: bool,

    #[command(flatten)]
    net: NetArgs,
}

fn short_id(pub_key: &[u8; 32]) -> String {
    crypto::to_hex(&pub_key[..4])
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Only show warnings from mesh internals, keep chat output clean
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .with_target(false)
        .with_level(false)
        .without_time()
        .init();

    let args = Args::parse();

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

    let bind_addr: Option<SocketAddr> = args.port.map(|p| SocketAddr::from(([0, 0, 0, 0], p)));

    // Parse seeds as node tickets or bare NodeIds (no DNS resolution — iroh
    // addresses peers by NodeId).
    let mut seed_peers = Vec::new();
    for seed in &args.seed {
        match parse_seed(seed) {
            Some(ticket) => seed_peers.push(ticket),
            None => eprintln!("Warning: could not parse seed '{seed}', skipping"),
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
        require_invitation: args.invite_only,
        ..base
    };
    args.net.apply(&mut config)?;
    let relay_mode = config.relay_mode.clone();

    let resolved_seeds = config.seed_peers.clone();

    eprintln!("Starting mesh-chat...");
    let node = MeshNode::start(config).await?;
    // Subscribe right away, then snapshot: peers that joined while start() was
    // blocked on its readiness wait emitted NodeJoined before anyone listened.
    let (mut events, initial_members) = node.subscribe_with_members().await;
    node.set_nick(&args.nick).await?;
    let home_relay = node.wait_home_relay(Duration::from_secs(5)).await;

    let pk = node.pub_key();
    eprintln!("You are: {} [{}]", args.nick, short_id(&pk));
    eprintln!("Home relay: {}", describe_home_relay(home_relay.as_ref(), &relay_mode));
    eprintln!("Your node ticket (share to let peers connect):");
    eprintln!("  {}", node.ticket());
    if !args.seed.is_empty() {
        eprintln!("Seeding to {} peer(s)", resolved_seeds.len());
    }
    eprintln!();
    if args.invite_only {
        eprintln!("Mode: invite-only (new peers need an invitation)");
    }
    eprintln!();
    eprintln!("Commands:");
    eprintln!("  /dm <nick> <message>   - Direct message");
    eprintln!("  /invite <pub_key_hex>  - Invite a peer by public key");
    eprintln!("  /members               - List online members");
    eprintln!("  /me                    - Show your identity");
    eprintln!("  /quit                  - Exit");
    eprintln!("  <anything else>        - Broadcast to all");
    eprintln!();

    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    let mut stdin_open = true;

    let our_pub_key = node.pub_key();
    let our_nick = args.nick.clone();

    // Track seen nodes to avoid join spam
    let mut seen_nodes = std::collections::HashSet::new();
    // Nick at join time: membership forgets a node once it leaves, so the
    // "left" line can't look it up then.
    let mut nicks: std::collections::HashMap<mesh_node::NodeId, String> =
        std::collections::HashMap::new();
    let mut has_synced_history = false;

    // Members already present count as joined (same path as NodeJoined, minus
    // the nick-propagation delay: the snapshot already carries what we know).
    for m in &initial_members {
        if seen_nodes.insert(m.node_id) {
            let nick = m.nick.clone().unwrap_or_else(|| format!("{}", m.node_id));
            eprintln!("* {nick} joined");
            nicks.insert(m.node_id, nick);
            if !has_synced_history {
                has_synced_history = true;
                if let Err(e) = node.sync_chat_from(m.node_id, 0).await {
                    eprintln!("(history sync failed: {e})");
                }
            }
        }
    }

    loop {
        tokio::select! {
            line = lines.next_line(), if stdin_open => {
                let Some(line) = line? else {
                    // stdin closed (e.g. /dev/null or pipe ended) — keep running
                    stdin_open = false;
                    continue;
                };
                let line = line.trim().to_string();
                if line.is_empty() {
                    continue;
                }

                if line == "/quit" {
                    break;
                } else if line == "/members" {
                    let members = node.members().await;
                    eprintln!("--- Online members ({}) ---", members.len() + 1);
                    eprintln!("  {} [{}] (you)", our_nick, short_id(&our_pub_key));
                    for m in &members {
                        let nick = m.nick.as_deref().unwrap_or("?");
                        eprintln!("  {} [{}]", nick, short_id(&m.pub_key));
                    }
                    eprintln!("---");
                } else if line == "/me" {
                    eprintln!("Nick:    {}", our_nick);
                    eprintln!("Pub key: {}", crypto::to_hex(&our_pub_key));
                    eprintln!("Node ID: {}", node.id());
                    eprintln!("Ticket:  {}", node.ticket());
                } else if let Some(hex) = line.strip_prefix("/invite ") {
                    let hex = hex.trim();
                    let Some(bytes) = crypto::from_hex(hex) else {
                        eprintln!("Invalid hex. Usage: /invite <64-char hex pub key>");
                        continue;
                    };
                    if bytes.len() != 32 {
                        eprintln!("Public key must be 32 bytes (64 hex chars), got {}", bytes.len());
                        continue;
                    }
                    let mut pub_key = [0u8; 32];
                    pub_key.copy_from_slice(&bytes);
                    match node.invite(pub_key).await {
                        Ok(()) => eprintln!("Invitation sent for [{}]", short_id(&pub_key)),
                        Err(e) => eprintln!("Failed to invite: {e}"),
                    }
                } else if let Some(rest) = line.strip_prefix("/dm ") {
                    // Parse: /dm <nick> <message>
                    let parts: Vec<&str> = rest.splitn(2, ' ').collect();
                    if parts.len() < 2 {
                        eprintln!("Usage: /dm <nick> <message>");
                        continue;
                    }
                    let target_nick = parts[0];
                    let msg = parts[1];

                    let members = node.members().await;
                    let target = members.iter().find(|m| {
                        m.nick.as_deref() == Some(target_nick)
                    });

                    if let Some(target) = target {
                        let target_id = target.node_id;
                        if let Err(e) = node.send_direct_chat(target_id, msg.as_bytes()).await {
                            eprintln!("Failed to send DM: {e}");
                        } else {
                            println!("[DM -> {}] {}", target_nick, msg);
                        }
                    } else {
                        eprintln!("Unknown member: {target_nick}. Try /members to see who's online.");
                    }
                } else {
                    // Broadcast
                    if let Err(e) = node.send_chat(line.as_bytes()).await {
                        eprintln!("Failed to send: {e}");
                    }
                }
            }

            event = events.recv() => {
                match event {
                    Ok(MeshEvent::ChatMessageReceived { sender_pub_key, sender_node_id, plaintext, .. }) => {
                        // Don't echo our own messages
                        if sender_pub_key == our_pub_key {
                            continue;
                        }
                        // Resolve sender nick
                        let sender_display = if let Some(node_id) = sender_node_id {
                            let members = node.members().await;
                            members.iter()
                                .find(|m| m.node_id == node_id)
                                .and_then(|m| m.nick.clone())
                                .unwrap_or_else(|| short_id(&sender_pub_key))
                        } else {
                            short_id(&sender_pub_key)
                        };
                        let text = String::from_utf8_lossy(&plaintext);
                        println!("[{}] {}", sender_display, text);
                    }
                    Ok(MeshEvent::NodeJoined(id)) => {
                        if seen_nodes.insert(id) {
                            // Brief delay for Scuttlebutt to propagate nick
                            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                            let members = node.members().await;
                            let nick = members.iter()
                                .find(|m| m.node_id == id)
                                .and_then(|m| m.nick.clone())
                                .unwrap_or_else(|| format!("{id}"));
                            eprintln!("* {nick} joined");
                            nicks.insert(id, nick);

                            // Auto-sync chat history from the first peer
                            if !has_synced_history {
                                has_synced_history = true;
                                if let Err(e) = node.sync_chat_from(id, 0).await {
                                    eprintln!("(history sync failed: {e})");
                                }
                            }
                        }
                    }
                    Ok(MeshEvent::NodeLeft(id) | MeshEvent::NodeDied(id)) => {
                        if seen_nodes.remove(&id) {
                            let nick = nicks.remove(&id).unwrap_or_else(|| format!("{id}"));
                            eprintln!("* {nick} left");
                        }
                    }
                    Ok(MeshEvent::ConnectionEstablished(_)) => {}
                    Ok(MeshEvent::ConnectionLost(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        eprintln!("(missed {n} events)");
                    }
                    Err(_) => break,
                    _ => {}
                }
            }

            _ = tokio::signal::ctrl_c() => {
                break;
            }
        }
    }

    eprintln!("Shutting down...");
    node.shutdown().await?;
    Ok(())
}
