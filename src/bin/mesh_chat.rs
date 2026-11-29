use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use iroh_tickets::endpoint::EndpointTicket;
use mesh_node::chat::message::Channel;
use mesh_node::crypto;
use mesh_node::diag::run_doctor;
use mesh_node::membership::actor::MemberInfo;
use mesh_node::netcfg::{
    apply_settings, check_ticket_relay_mismatch, describe_home_relay, load_or_create_identity,
    parse_invite_bundle, parse_seed, DiscoveryChoice, DiscoverySettings, NetArgs, RelayBundle,
};
use mesh_node::protocol::messages::RejectReason;
use mesh_node::{MeshConfig, MeshEvent, MeshNode, NodeId, SeedState};
use tokio::io::{AsyncBufReadExt, BufReader};

#[derive(Parser, Debug)]
#[command(name = "mesh-chat", about = "Encrypted P2P chat over mesh-node")]
struct Args {
    /// Your display name
    #[arg(short, long, required_unless_present = "diagnose")]
    nick: Option<String>,

    /// Run 5-stage network & connectivity preflight self-check and exit
    #[arg(long)]
    diagnose: bool,

    /// Optional fixed UDP port for the iroh endpoint (default: ephemeral)
    #[arg(short, long)]
    port: Option<u16>,

    /// Seed peer to bootstrap from: a node ticket (`endpoint…`) or a bare NodeId.
    /// Repeatable.
    #[arg(short, long)]
    seed: Vec<String>,

    /// One-step invite bundle (`mesh-invite://v1/...`) that configures seed,
    /// founder key, relay, discovery, and single-use join token automatically.
    #[arg(long, value_name = "INVITE_BUNDLE")]
    join: Option<String>,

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

/// Resolve a pending knock by full 64-char hex pubkey, exact nick, or >=4-char hex prefix.
fn resolve_knock_cli(knocks: &[mesh_node::KnockInfo], query: &str) -> Result<NodeId, String> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err("Specify a nick or hex key prefix (see /knocks)".into());
    }
    if trimmed.len() == 64 {
        if let Some(bytes) = crypto::from_hex(trimmed) {
            if let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) {
                if let Ok(ep) = iroh::EndpointId::from_bytes(&arr) {
                    return Ok(NodeId(ep));
                }
            }
        }
    }
    let lower = trimmed.to_ascii_lowercase();
    let is_hex = trimmed.len() >= 4 && trimmed.chars().all(|c| c.is_ascii_hexdigit());
    let matches: Vec<NodeId> = knocks
        .iter()
        .filter(|k| {
            k.nick
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(trimmed))
                || (is_hex && crypto::to_hex(k.peer.as_bytes()).starts_with(&lower))
        })
        .map(|k| k.peer)
        .collect();
    match matches.as_slice() {
        [single] => Ok(*single),
        [] => Err(format!("No pending join request matching '{trimmed}'. Check /knocks.")),
        _ => Err(format!("Ambiguous request '{trimmed}'. Specify a longer hex prefix.")),
    }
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

    let mut effective_relay = args.net.relay_settings();
    let mut effective_discovery = args.net.discovery_settings();
    let mut founder_pub_key: Option<[u8; 32]> = None;
    let mut join_token: Option<[u8; 32]> = None;
    let mut require_invitation = args.invite_only;
    let mut seed_peers = Vec::new();

    if let Some(ref bundle_str) = args.join {
        let has_conflict = !args.seed.is_empty()
            || !args.net.relay.is_empty()
            || args.net.no_relay
            || args.net.discovery != DiscoveryChoice::N0
            || args.net.pkarr_relay.is_some()
            || args.net.dns_origin.is_some()
            || args.net.no_mdns;
        if has_conflict {
            eprintln!(
                "Warning: --join overrides --seed / --relay / --discovery flags from the invite bundle"
            );
        }
        let mut bundle = parse_invite_bundle(bundle_str)
            .map_err(|e| anyhow::anyhow!("invalid --join invite bundle: {e}"))?;
        if let Some(ref sponsor) = bundle.sponsor_nick {
            eprintln!("Joining via {}'s invite...", sanitize_terminal_text(sponsor));
        }
        seed_peers.push(EndpointTicket::new(bundle.seed.clone()));
        founder_pub_key = bundle.founder_pub_key;
        join_token = bundle.join_token.take();
        if founder_pub_key.is_some() {
            require_invitation = true;
        }
        effective_relay = bundle
            .relay
            .as_ref()
            .map(RelayBundle::to_settings)
            .unwrap_or_default();
        effective_discovery = bundle.discovery.clone().unwrap_or_default();
        bundle.zeroize_secrets();
    } else {
        // Parse seeds as node tickets or bare NodeIds (no DNS resolution — iroh
        // addresses peers by NodeId).
        for seed in &args.seed {
            match parse_seed(seed) {
                Some(ticket) => {
                    if let Some(relay_url) =
                        check_ticket_relay_mismatch(&ticket, &effective_relay)
                    {
                        eprintln!(
                            "Warning: seed ticket uses custom relay {relay_url} which is not in your --relay list; \
                             if that relay requires a token, pass --relay {relay_url} with MESH_RELAY_TOKEN"
                        );
                    }
                    seed_peers.push(ticket);
                }
                None => eprintln!("Warning: could not parse seed '{seed}', skipping"),
            }
        }
    }

    let base = if args.wan {
        MeshConfig::wan_default()
    } else {
        MeshConfig::default()
    };
    let nick = args.nick.clone().unwrap_or_else(|| "doctor".to_string());
    let mut config = MeshConfig {
        bind_addr,
        seed_peers,
        keypair_seed,
        require_invitation,
        founder_pub_key,
        initial_nick: Some(nick.clone()),
        join_token,
        ..base
    };
    apply_settings(&mut config, &effective_relay, &effective_discovery)?;

    if args.diagnose {
        let seed_probe = config.seed_peers.first().cloned();
        let report = run_doctor(config, &effective_relay, seed_probe, Duration::from_secs(5)).await;
        println!("{report}");
        if !report.is_healthy() {
            anyhow::bail!("diagnostics failed");
        }
        return Ok(());
    }

    let relay_mode = config.relay_mode.clone();

    let resolved_seeds = config.seed_peers.clone();

    eprintln!("Starting mesh-chat...");
    let node = MeshNode::start(config).await?;
    // Subscribe right away, then snapshot: peers that joined while start() was
    // blocked on its readiness wait emitted NodeJoined before anyone listened.
    let (mut events, initial_members) = node.subscribe_with_members().await;
    node.set_nick(&nick).await?;
    let home_relay = node.wait_home_relay(Duration::from_secs(5)).await;

    let pk = node.pub_key();
    eprintln!(
        "You are: {} [{}]",
        sanitize_terminal_text(&nick),
        short_id(&pk)
    );
    eprintln!(
        "Home relay: {}",
        describe_home_relay(home_relay.as_ref(), &relay_mode)
    );
    eprintln!("Your node ticket (share to let peers connect):");
    eprintln!("  {}", node.ticket());
    if !resolved_seeds.is_empty() {
        eprintln!("Seeding to {} peer(s)", resolved_seeds.len());
    }
    eprintln!();
    if require_invitation {
        eprintln!("Mode: invite-only (new peers need an invitation)");
    }
    eprintln!();
    eprintln!("Commands:");
    eprintln!("  /dm <nick|hex> <msg>                  - Direct message");
    eprintln!("  /invite-link [uses] [ttl] [--no-relay-token] - Mint one-step invite link");
    eprintln!("  /invite <pub_key_hex>                 - Invite a peer by public key");
    eprintln!("  /approve <hex|nick>                   - Approve pending join request");
    eprintln!("  /deny <hex|nick>                      - Deny & mute join request");
    eprintln!("  /knocks                               - List pending join requests");
    eprintln!("  /revoke <hex|nick>                    - Revoke a peer's key");
    eprintln!("  /seed add <ticket> | list | remove <n> - Manage seeds at runtime");
    eprintln!("  /reconnect                            - Reset backoffs & redial seeds");
    eprintln!("  /members                              - List online members");
    eprintln!("  /diag (or /status)                    - Show network & path diagnostics");
    eprintln!("  /me                                   - Show your identity");
    eprintln!("  /quit                                 - Exit");
    eprintln!("  //<text>                              - Broadcast a literal message starting with /");
    eprintln!("  <anything else>                       - Broadcast to all");
    eprintln!();

    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    let mut stdin_open = true;

    let our_pub_key = node.pub_key();
    let our_nick = sanitize_terminal_text(&nick);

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
                } else if line == "/diag" || line == "/status" {
                    let diag = node.diagnostics().await;
                    let members = node.members().await;
                    let nick_map: std::collections::HashMap<NodeId, String> = members
                        .iter()
                        .filter_map(|m| {
                            m.nick
                                .as_deref()
                                .map(|n| (m.node_id, sanitize_terminal_text(n)))
                        })
                        .collect();
                    eprintln!("--- Node Diagnostics ---");
                    let sockets: Vec<String> =
                        diag.bound_sockets.iter().map(ToString::to_string).collect();
                    eprintln!(
                        "  Sockets: {}",
                        if sockets.is_empty() {
                            "(none)".to_string()
                        } else {
                            sockets.join(", ")
                        }
                    );
                    eprintln!("  Relay mode: {}", diag.relay_mode);
                    if diag.relays_disabled {
                        eprintln!("  Relays: disabled");
                    } else if diag.relay_status.is_empty() {
                        eprintln!("  Relays: connecting...");
                    } else {
                        for r in &diag.relay_status {
                            if r.connected {
                                eprintln!("  Relay:  [connected] {}", r.url);
                            } else if r.auth_denied {
                                eprintln!(
                                    "  Relay:  [AUTH DENIED] {} ({})",
                                    r.url,
                                    r.last_error.as_deref().unwrap_or("unauthorized")
                                );
                            } else if let Some(ref err) = r.last_error {
                                eprintln!("  Relay:  [error] {} ({err})", r.url);
                            } else {
                                eprintln!("  Relay:  [connecting] {}", r.url);
                            }
                        }
                    }
                    let mdns_label = match (diag.mdns_enabled, diag.mdns_active) {
                        (true, true) => "enabled & active",
                        (true, false) => "enabled (unavailable)",
                        (false, _) => "disabled",
                    };
                    eprintln!("  Lookup: {} | mDNS: {mdns_label}", diag.address_lookup);
                    if diag.seeds.is_empty() {
                        eprintln!("  Seeds:  (none)");
                    } else {
                        eprintln!("  Seeds ({}):", diag.seeds.len());
                        for s in &diag.seeds {
                            let short = short_id(s.peer.as_bytes());
                            let hint = s
                                .relay_hint
                                .as_ref()
                                .map(|u| format!(" relay={u}"))
                                .unwrap_or_default();
                            let state = match &s.state {
                                SeedState::Connected => "connected".to_string(),
                                SeedState::Dialing => "dialing".to_string(),
                                SeedState::Backoff {
                                    retry_in_secs,
                                    last_error,
                                } => match last_error {
                                    Some(e) => format!("retry in {retry_in_secs}s ({e})"),
                                    None => format!("retry in {retry_in_secs}s"),
                                },
                                SeedState::Rejected(r) => format!("rejected ({r})"),
                            };
                            eprintln!("    [{short}]{hint} — {state}");
                        }
                    }
                    eprintln!(
                        "  Connected peers ({}/{} min):",
                        diag.peer_links.len(),
                        diag.min_degree
                    );
                    for p in &diag.peer_links {
                        let peer_nick = nick_map
                            .get(&p.peer)
                            .cloned()
                            .unwrap_or_else(|| short_id(p.peer.as_bytes()));
                        let badge = p.selected_path.short_badge(p.rtt);
                        eprintln!("    {peer_nick} {badge} {}", p.selected_path.describe());
                    }
                    eprintln!("---");
                } else if line == "/invite-link" || line.starts_with("/invite-link ") {
                    let rest = line.strip_prefix("/invite-link").unwrap_or("").trim();
                    let mut uses: u32 = 1;
                    let mut ttl_mins: u64 = 15;
                    let mut include_relay_token = true;
                    let mut pos = Vec::new();
                    for tok in rest.split_whitespace() {
                        if tok == "--no-relay-token" {
                            include_relay_token = false;
                        } else {
                            pos.push(tok);
                        }
                    }
                    let mut ok = true;
                    if let Some(u) = pos.first() {
                        match u.parse::<u32>() {
                            Ok(v) if (1..=1000).contains(&v) => uses = v,
                            _ => {
                                eprintln!("Usage: /invite-link [uses 1..1000] [ttl_min 1..10080] [--no-relay-token]");
                                ok = false;
                            }
                        }
                    }
                    if ok {
                        if let Some(t) = pos.get(1) {
                            match t.parse::<u64>() {
                                Ok(v) if (1..=10080).contains(&v) => ttl_mins = v,
                                _ => {
                                    eprintln!("Usage: /invite-link [uses 1..1000] [ttl_min 1..10080] [--no-relay-token]");
                                    ok = false;
                                }
                            }
                        }
                    }
                    if ok {
                        let relay_bundle =
                            RelayBundle::from_settings(&effective_relay, include_relay_token);
                        let has_relay_token = relay_bundle
                            .as_ref()
                            .is_some_and(|r| r.auth_token.is_some());
                        let disc_bundle = if effective_discovery == DiscoverySettings::default() {
                            None
                        } else {
                            Some(effective_discovery.clone())
                        };
                        match node
                            .create_invite_bundle(
                                uses,
                                Duration::from_secs(ttl_mins * 60),
                                relay_bundle,
                                disc_bundle,
                                Some(nick.clone()),
                            )
                            .await
                        {
                            Ok(link) => {
                                eprintln!(
                                    "Invite link ({uses} use(s), {ttl_mins} min){}:",
                                    if has_relay_token {
                                        " [Includes relay token — share privately]"
                                    } else {
                                        ""
                                    }
                                );
                                eprintln!("  {link}");
                            }
                            Err(e) => eprintln!("Failed to create invite link: {e}"),
                        }
                    }
                } else if line == "/knocks" {
                    let knocks = node.pending_knocks().await;
                    if knocks.is_empty() {
                        eprintln!("No pending join requests.");
                    } else {
                        eprintln!("--- Pending join requests ({}) ---", knocks.len());
                        for k in &knocks {
                            let nick = k
                                .nick
                                .as_deref()
                                .map(sanitize_terminal_text)
                                .unwrap_or_else(|| "unknown".into());
                            eprintln!(
                                "  {} [{}] ({}s ago)",
                                nick,
                                short_id(k.peer.as_bytes()),
                                k.age_secs
                            );
                        }
                        eprintln!("---");
                    }
                } else if let Some(target_arg) = line.strip_prefix("/approve ") {
                    let target_arg = target_arg.trim();
                    let knocks = node.pending_knocks().await;
                    match resolve_knock_cli(&knocks, target_arg) {
                        Ok(peer) => match node.approve_join(peer).await {
                            Ok(()) => eprintln!("Approved [{}] — dialing back", short_id(peer.as_bytes())),
                            Err(e) => eprintln!("Failed to approve: {e}"),
                        },
                        Err(e) => eprintln!("{e}"),
                    }
                } else if let Some(target_arg) = line.strip_prefix("/deny ") {
                    let target_arg = target_arg.trim();
                    let knocks = node.pending_knocks().await;
                    match resolve_knock_cli(&knocks, target_arg) {
                        Ok(peer) => match node.deny_join(peer).await {
                            Ok(()) => eprintln!("Denied [{}] (muted 10m)", short_id(peer.as_bytes())),
                            Err(e) => eprintln!("Failed to deny: {e}"),
                        },
                        Err(e) => eprintln!("{e}"),
                    }
                } else if line == "/seed" || line.starts_with("/seed ") {
                    let rest = line.strip_prefix("/seed").unwrap_or("").trim();
                    let (sub, arg) = match rest.split_once(char::is_whitespace) {
                        Some((s, a)) => (s, a.trim()),
                        None => (rest, ""),
                    };
                    match sub {
                        "add" if !arg.is_empty() => match parse_seed(arg) {
                            Some(ticket) => {
                                if let Some(relay_url) =
                                    check_ticket_relay_mismatch(&ticket, &effective_relay)
                                {
                                    eprintln!(
                                        "Warning: seed ticket uses custom relay {relay_url} which is not in your relay config"
                                    );
                                }
                                let peer = NodeId(ticket.endpoint_addr().id);
                                match node.add_seed(ticket).await {
                                    Ok(()) => eprintln!("Added seed {peer} — dialing..."),
                                    Err(e) => eprintln!("Failed to add seed: {e}"),
                                }
                            }
                            None => eprintln!("Invalid seed: pass a node ticket or NodeId"),
                        },
                        "list" | "" => {
                            let diags = node.seed_status().await;
                            if diags.is_empty() {
                                eprintln!("No seeds configured.");
                            } else {
                                eprintln!("--- Seeds ({}) ---", diags.len());
                                for (i, d) in diags.iter().enumerate() {
                                    let state = match &d.state {
                                        SeedState::Connected => "connected".into(),
                                        SeedState::Dialing => "dialing".into(),
                                        SeedState::Backoff { retry_in_secs, last_error } => match last_error {
                                            Some(err) => format!("retry in {retry_in_secs}s: {}", sanitize_terminal_text(err)),
                                            None => format!("retry in {retry_in_secs}s"),
                                        },
                                        SeedState::Rejected(r) => format!("rejected: {r}"),
                                    };
                                    eprintln!("  {}. {}  [{state}]", i + 1, d.peer);
                                }
                                eprintln!("---");
                            }
                        }
                        "remove" | "rm" if !arg.is_empty() => {
                            let diags = node.seed_status().await;
                            let target = arg
                                .parse::<usize>()
                                .ok()
                                .and_then(|n| n.checked_sub(1))
                                .and_then(|i| diags.get(i).map(|d| d.peer))
                                .or_else(|| {
                                    let lower = arg.to_ascii_lowercase();
                                    let matches: Vec<NodeId> = diags
                                        .iter()
                                        .filter(|d| {
                                            d.peer.to_string().to_ascii_lowercase().starts_with(&lower)
                                                || crypto::to_hex(d.peer.as_bytes()).starts_with(&lower)
                                        })
                                        .map(|d| d.peer)
                                        .collect();
                                    if matches.len() == 1 {
                                        Some(matches[0])
                                    } else {
                                        None
                                    }
                                });
                            match target {
                                Some(peer) => match node.remove_seed(peer).await {
                                    Ok(()) => eprintln!("Removed seed {peer}"),
                                    Err(e) => eprintln!("Failed to remove seed: {e}"),
                                },
                                None => eprintln!("No unique seed matching '{arg}'. Check /seed list."),
                            }
                        }
                        _ => eprintln!("Usage: /seed add <ticket> | /seed list | /seed remove <idx|prefix>"),
                    }
                } else if line == "/reconnect" {
                    match node.reconnect().await {
                        Ok(()) => eprintln!("Reconnecting to seeds..."),
                        Err(e) => eprintln!("Reconnect failed: {e}"),
                    }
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
                        "Unknown command: {cmd}. Use /members, /me, /dm, /invite-link, /invite, /approve, /deny, /knocks, /revoke, /seed, /reconnect, /quit (or prefix with // to send literally)."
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
                        match reason {
                            RejectReason::AwaitingApproval | RejectReason::NoInvitation => {
                                eprintln!("* Waiting for invite/approval from {peer} ({reason})");
                            }
                            RejectReason::KeyRevoked => {
                                eprintln!("* Access denied: your key was revoked by {peer}");
                            }
                            RejectReason::InvalidJoinToken => {
                                eprintln!("* Invite link expired or already used — ask host for a new link");
                            }
                            RejectReason::AtMaxDegree => {
                                eprintln!("* Peer {peer} is at capacity — retrying...");
                            }
                            RejectReason::Other(msg) => {
                                eprintln!("* Connection rejected by {peer}: {}", sanitize_terminal_text(&msg));
                            }
                        }
                    }
                    Ok(MeshEvent::JoinRequested { peer, nick }) => {
                        let short = short_id(peer.as_bytes());
                        let label = match nick.as_deref().map(sanitize_terminal_text) {
                            Some(n) if !n.is_empty() => format!("{n} [{short}]"),
                            _ => format!("[{short}]"),
                        };
                        eprintln!("* Join request from {label} — run /approve {short} or /deny {short}");
                    }
                    Ok(MeshEvent::SeedDialFailed { peer, reason }) => {
                        eprintln!("* Seed {peer} dial failed: {}", sanitize_terminal_text(&reason));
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

    #[test]
    fn cli_join_flag_parses_and_resolve_knock_matches_nick_or_hex() {
        let parsed = Args::try_parse_from([
            "mesh-chat",
            "--nick",
            "bob",
            "--join",
            "mesh-invite://v1/abc",
        ])
        .unwrap();
        assert_eq!(parsed.join.as_deref(), Some("mesh-invite://v1/abc"));

        let peer = NodeId::random();
        let short = short_id(peer.as_bytes());
        let knocks = vec![mesh_node::KnockInfo {
            peer,
            nick: Some("bob".into()),
            age_secs: 3,
        }];
        assert_eq!(resolve_knock_cli(&knocks, "bob").unwrap(), peer);
        assert_eq!(resolve_knock_cli(&knocks, &short).unwrap(), peer);
        assert!(resolve_knock_cli(&knocks, "nobody").is_err());

        let diag_args = Args::try_parse_from(["mesh-chat", "--diagnose", "--no-relay"])
            .expect("--diagnose without --nick must parse");
        assert!(diag_args.diagnose);
        assert!(diag_args.nick.is_none());
        assert!(diag_args.net.no_relay);
    }
}
