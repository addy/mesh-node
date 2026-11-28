use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use mesh_node::chat::message::Channel;
use mesh_node::crypto;
use mesh_node::membership::actor::MemberInfo;
use mesh_node::netcfg::{describe_home_relay, load_or_create_identity, parse_seed, NetArgs};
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

    /// File holding the 32-byte identity seed; created (random) if missing.
    /// Gives a stable NodeId / ticket across restarts without leaking secrets in argv.
    #[arg(long, value_name = "PATH")]
    identity_file: Option<PathBuf>,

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

/// Strip ANSI escape sequences (CSI/OSC/ESC) and C0/C1 control characters from
/// untrusted remote strings before printing to the terminal.
fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                // CSI sequence: ESC [ ... final byte 0x40..=0x7E
                Some('[') => {
                    chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                // OSC sequence: ESC ] ... BEL (\x07) or ST (ESC \)
                Some(']') => {
                    chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                // Other 2-byte ESC sequence
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if c == '\t' || c == '\n' || c == '\r' {
            out.push(' ');
        } else if !c.is_control() {
            out.push(c);
        }
    }
    out
}

/// Resolve a member by exact nickname or hex public-key prefix (min 4 hex chars).
fn find_matching_members<'a>(members: &'a [MemberInfo], query: &str) -> Vec<&'a MemberInfo> {
    let exact_nick: Vec<&MemberInfo> = members
        .iter()
        .filter(|m| m.nick.as_deref() == Some(query))
        .collect();
    if !exact_nick.is_empty() {
        return exact_nick;
    }
    let lower = query.to_ascii_lowercase();
    if lower.len() >= 4 && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        return members
            .iter()
            .filter(|m| crypto::to_hex(&m.pub_key).starts_with(&lower))
            .collect();
    }
    Vec::new()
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

    let keypair_seed = match &args.identity_file {
        Some(path) => Some(load_or_create_identity(path).map_err(|e| {
            anyhow::anyhow!("identity file {}: {e}", path.display())
        })?),
        None => None,
    };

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
    eprintln!(
        "You are: {} [{}]",
        sanitize_terminal_text(&args.nick),
        short_id(&pk)
    );
    eprintln!(
        "Home relay: {}",
        describe_home_relay(home_relay.as_ref(), &relay_mode)
    );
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
    eprintln!("  /dm <nick|hex> <msg>   - Direct message");
    eprintln!("  /invite <pub_key_hex>  - Invite a peer by public key");
    eprintln!("  /revoke <hex|nick>     - Revoke a peer's key");
    eprintln!("  /members               - List online members");
    eprintln!("  /me                    - Show your identity");
    eprintln!("  /quit                  - Exit");
    eprintln!("  //<text>               - Broadcast a literal message starting with /");
    eprintln!("  <anything else>        - Broadcast to all");
    eprintln!();

    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    let mut stdin_open = true;

    let our_pub_key = node.pub_key();
    let our_nick = sanitize_terminal_text(&args.nick);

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
            let nick = m
                .nick
                .as_deref()
                .map(sanitize_terminal_text)
                .unwrap_or_else(|| format!("{}", m.node_id));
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
                        let nick = m
                            .nick
                            .as_deref()
                            .map(sanitize_terminal_text)
                            .unwrap_or_else(|| "?".to_string());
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
                } else if let Some(target_arg) = line.strip_prefix("/revoke ") {
                    let target_arg = target_arg.trim();
                    if target_arg.is_empty() {
                        eprintln!("Usage: /revoke <64-char hex pub key or nick>");
                        continue;
                    }
                    let pub_key = if target_arg.len() == 64 {
                        match crypto::from_hex(target_arg) {
                            Some(bytes) if bytes.len() == 32 => {
                                let mut pk = [0u8; 32];
                                pk.copy_from_slice(&bytes);
                                Some(pk)
                            }
                            _ => {
                                eprintln!("Invalid 64-char hex public key.");
                                None
                            }
                        }
                    } else {
                        let members = node.members().await;
                        let matches = find_matching_members(&members, target_arg);
                        match matches.as_slice() {
                            [] => {
                                eprintln!("Unknown member '{target_arg}'. Pass a 64-char hex key or check /members.");
                                None
                            }
                            [single] => Some(single.pub_key),
                            many => {
                                eprintln!("Ambiguous target '{target_arg}'. Specify a longer hex prefix:");
                                for m in many {
                                    let nick = m
                                        .nick
                                        .as_deref()
                                        .map(sanitize_terminal_text)
                                        .unwrap_or_else(|| "?".to_string());
                                    eprintln!("  {} [{}]", nick, short_id(&m.pub_key));
                                }
                                None
                            }
                        }
                    };
                    if let Some(pub_key) = pub_key {
                        match node.revoke(pub_key).await {
                            Ok(()) => eprintln!("Revoked key [{}]", short_id(&pub_key)),
                            Err(e) => eprintln!("Failed to revoke: {e}"),
                        }
                    }
                } else if let Some(rest) = line.strip_prefix("/dm ") {
                    // Parse: /dm <nick|hex_prefix> <message>
                    let parts: Vec<&str> = rest.splitn(2, ' ').collect();
                    if parts.len() < 2 || parts[1].is_empty() {
                        eprintln!("Usage: /dm <nick|hex_prefix> <message>");
                        continue;
                    }
                    let target_query = parts[0];
                    let msg = parts[1];

                    let members = node.members().await;
                    let matches = find_matching_members(&members, target_query);
                    match matches.as_slice() {
                        [] => {
                            eprintln!("Unknown member: {target_query}. Try /members to see who's online.");
                        }
                        [target] => {
                            let target_id = target.node_id;
                            let target_label = target
                                .nick
                                .as_deref()
                                .map(sanitize_terminal_text)
                                .unwrap_or_else(|| short_id(&target.pub_key));
                            if let Err(e) = node.send_direct_chat(target_id, msg.as_bytes()).await {
                                eprintln!("Failed to send DM: {e}");
                            } else {
                                println!(
                                    "[DM -> {} [{}]] {}",
                                    target_label,
                                    short_id(&target.pub_key),
                                    sanitize_terminal_text(msg)
                                );
                            }
                        }
                        many => {
                            eprintln!("Ambiguous recipient '{target_query}'. Specify a hex key prefix:");
                            for m in many {
                                let nick = m
                                    .nick
                                    .as_deref()
                                    .map(sanitize_terminal_text)
                                    .unwrap_or_else(|| "?".to_string());
                                eprintln!("  {} [{}]", nick, short_id(&m.pub_key));
                            }
                        }
                    }
                } else if let Some(escaped) = line.strip_prefix("//") {
                    // Explicit escape to broadcast a literal message starting with '/'.
                    let literal = format!("/{escaped}");
                    if let Err(e) = node.send_chat(literal.as_bytes()).await {
                        eprintln!("Failed to send: {e}");
                    }
                } else if line.starts_with('/') {
                    let cmd = line.split_whitespace().next().unwrap_or(&line);
                    eprintln!(
                        "Unknown command: {cmd}. Use /members, /me, /dm, /invite, /revoke, /quit (or prefix with // to send literally)."
                    );
                } else {
                    // Broadcast
                    if let Err(e) = node.send_chat(line.as_bytes()).await {
                        eprintln!("Failed to send: {e}");
                    }
                }
            }

            event = events.recv() => {
                match event {
                    Ok(MeshEvent::ChatMessageReceived {
                        msg_id: _,
                        sender_pub_key,
                        sender_node_id,
                        channel,
                        plaintext,
                        ..
                    }) => {
                        // Don't echo our own messages
                        if sender_pub_key == our_pub_key {
                            continue;
                        }
                        // Resolve sender nick
                        let sender_display = if let Some(node_id) = sender_node_id {
                            let members = node.members().await;
                            members.iter()
                                .find(|m| m.node_id == node_id)
                                .and_then(|m| m.nick.as_deref())
                                .map(sanitize_terminal_text)
                                .unwrap_or_else(|| short_id(&sender_pub_key))
                        } else {
                            short_id(&sender_pub_key)
                        };
                        let text = sanitize_terminal_text(&String::from_utf8_lossy(&plaintext));
                        match channel {
                            Channel::Direct(_) => println!("[DM from {}] {}", sender_display, text),
                            Channel::Room(ref room) => println!(
                                "[#{}] [{}] {}",
                                sanitize_terminal_text(room),
                                sender_display,
                                text
                            ),
                            Channel::Broadcast => println!("[{}] {}", sender_display, text),
                        }
                    }
                    Ok(MeshEvent::NodeJoined(id)) => {
                        if seen_nodes.insert(id) {
                            let members = node.members().await;
                            let nick = members.iter()
                                .find(|m| m.node_id == id)
                                .and_then(|m| m.nick.as_deref())
                                .map(sanitize_terminal_text)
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
                    Ok(MeshEvent::PeerRevoked(id)) => {
                        seen_nodes.remove(&id);
                        let nick = nicks.remove(&id).unwrap_or_else(|| format!("{id}"));
                        eprintln!("* {nick} was revoked");
                    }
                    Ok(MeshEvent::ConnectionRejected { peer, reason }) => {
                        eprintln!("* Connection rejected by {peer}: {reason}");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_ansi_and_controls() {
        assert_eq!(sanitize_terminal_text("\x1b[31mred\x1b[0m"), "red");
        assert_eq!(
            sanitize_terminal_text("\x1b]0;evil-title\x07alice"),
            "alice"
        );
        assert_eq!(sanitize_terminal_text("hi\x00\x07\x7fthere"), "hithere");
        assert_eq!(sanitize_terminal_text("line1\nline2"), "line1 line2");
    }

    #[test]
    fn find_matching_members_disambiguates_nicks_and_hex_prefixes() {
        let m1 = MemberInfo {
            node_id: mesh_node::NodeId::random(),
            pub_key: [0xAA; 32],
            nick: Some("alice".into()),
        };
        let m2 = MemberInfo {
            node_id: mesh_node::NodeId::random(),
            pub_key: [0xBB; 32],
            nick: Some("alice".into()),
        };
        let members = vec![m1, m2];
        assert_eq!(find_matching_members(&members, "alice").len(), 2);
        let by_hex = find_matching_members(&members, "bbbb");
        assert_eq!(by_hex.len(), 1);
        assert_eq!(by_hex[0].pub_key, [0xBB; 32]);
    }
}
