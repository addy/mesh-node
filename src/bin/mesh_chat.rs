use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use iroh_tickets::endpoint::EndpointTicket;
use mesh_node::chat::content::{ChatContent, CONTENT_MAGIC_V1};
use mesh_node::chat::message::{validate_room_name, Channel, DecryptedChatMessage};
use mesh_node::crypto;
use mesh_node::diag::{run_doctor, LinkPathKind, NodeDiagnostics};
use mesh_node::file_transfer::{format_human_size, sanitize_filename};
use mesh_node::membership::actor::MemberInfo;
use mesh_node::netcfg::{
    apply_settings, check_ticket_relay_mismatch, describe_home_relay, load_or_create_identity,
    parse_invite_bundle, parse_seed, DiscoveryChoice, DiscoverySettings, NetArgs, RelayBundle,
};
use mesh_node::protocol::messages::RejectReason;
use mesh_node::{MeshConfig, MeshEvent, MeshNode, NodeId, SeedState};
use serde::Deserialize;
use serde_json::{json, Value};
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

    /// Headless bot / JSON-Lines mode: emit NDJSON events on stdout and read
    /// NDJSON commands from stdin (no interactive banners on stdout).
    #[arg(long)]
    json: bool,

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

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum JsonCommand {
    Broadcast {
        text: String,
    },
    Room {
        room: String,
        text: String,
    },
    Dm {
        to: String,
        text: String,
    },
    Reply {
        channel: String,
        #[serde(default)]
        room: Option<String>,
        #[serde(default)]
        to: Option<String>,
        reply_to: String,
        text: String,
    },
    React {
        channel: String,
        #[serde(default)]
        room: Option<String>,
        #[serde(default)]
        to: Option<String>,
        target: String,
        emoji: String,
        #[serde(default)]
        remove: bool,
    },
    Edit {
        channel: String,
        #[serde(default)]
        room: Option<String>,
        #[serde(default)]
        to: Option<String>,
        target: String,
        text: String,
    },
    Delete {
        channel: String,
        #[serde(default)]
        room: Option<String>,
        #[serde(default)]
        to: Option<String>,
        target: String,
    },
    Typing {
        channel: String,
        #[serde(default)]
        room: Option<String>,
        #[serde(default)]
        to: Option<String>,
    },
    Invite {
        pub_key: String,
    },
    InviteLink {
        #[serde(default)]
        uses: Option<u32>,
        #[serde(default)]
        ttl_mins: Option<u64>,
        #[serde(default)]
        include_relay_token: Option<bool>,
    },
    Revoke {
        pub_key: String,
    },
    Approve {
        peer: String,
    },
    Deny {
        peer: String,
    },
    Nick {
        nick: String,
    },
    Status {
        status: String,
    },
    Members,
    Diag,
    Verify {
        peer: String,
    },
    SendFile {
        #[serde(default)]
        to: Option<String>,
        #[serde(default)]
        room: Option<String>,
        path: String,
    },
    AcceptFile {
        transfer_id: String,
        #[serde(default)]
        dest_dir: Option<String>,
    },
    DeclineFile {
        transfer_id: String,
    },
    Quit,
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

/// Resolve a peer identifier (64-char hex pubkey/NodeId, exact nick, or >=4-char hex prefix).
fn resolve_peer_pub_key(
    members: &[MemberInfo],
    query: &str,
) -> Result<(NodeId, [u8; 32], Option<String>), String> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err("peer identifier cannot be empty".into());
    }
    if trimmed.len() == 64 {
        if let Some(bytes) = crypto::from_hex(trimmed) {
            if let Ok(pk) = <[u8; 32]>::try_from(bytes.as_slice()) {
                if let Ok(ep) = iroh::EndpointId::from_bytes(&pk) {
                    let node_id = NodeId(ep);
                    let nick = members
                        .iter()
                        .find(|m| m.pub_key == pk)
                        .and_then(|m| m.nick.clone());
                    return Ok((node_id, pk, nick));
                }
            }
        }
    }
    let matches = find_matching_members(members, trimmed);
    match matches.as_slice() {
        [single] => Ok((single.node_id, single.pub_key, single.nick.clone())),
        [] => Err(format!("unknown member '{trimmed}'")),
        many => {
            let list: Vec<String> = many
                .iter()
                .map(|m| {
                    let n = m.nick.as_deref().unwrap_or("?");
                    format!("{n} [{}]", short_id(&m.pub_key))
                })
                .collect();
            Err(format!(
                "ambiguous peer '{trimmed}' (matches: {})",
                list.join(", ")
            ))
        }
    }
}

fn parse_msg_id_hex(hex: &str) -> Result<[u8; 16], String> {
    let trimmed = hex.trim();
    if trimmed.len() != 32 {
        return Err(format!(
            "message ID must be 32 hex chars (16 bytes), got {}",
            trimmed.len()
        ));
    }
    let bytes = crypto::from_hex(trimmed).ok_or_else(|| "invalid hex message ID".to_string())?;
    <[u8; 16]>::try_from(bytes.as_slice()).map_err(|_| "invalid message ID length".to_string())
}

fn parse_pub_key_hex(hex: &str) -> Result<[u8; 32], String> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(format!(
            "public key must be 64 hex chars (32 bytes), got {}",
            trimmed.len()
        ));
    }
    let bytes = crypto::from_hex(trimmed).ok_or_else(|| "invalid hex public key".to_string())?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| "invalid public key length".to_string())
}

fn resolve_json_channel(
    channel: &str,
    room: Option<&str>,
    to: Option<&str>,
    members: &[MemberInfo],
) -> Result<Channel, String> {
    match channel.trim().to_ascii_lowercase().as_str() {
        "broadcast" | "general" => Ok(Channel::Broadcast),
        "room" => {
            let r = room
                .map(|s| s.trim().trim_start_matches('#'))
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "channel 'room' requires 'room' field".to_string())?;
            if !validate_room_name(r) {
                return Err(format!("invalid room name '{r}'"));
            }
            Ok(Channel::Room(r.to_string()))
        }
        "direct" | "dm" => {
            let target = to
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "channel 'direct' requires 'to' field".to_string())?;
            let (node_id, _, _) = resolve_peer_pub_key(members, target)?;
            Ok(Channel::Direct(node_id))
        }
        other => Err(format!(
            "unknown channel '{other}' (expected 'broadcast', 'room', or 'direct')"
        )),
    }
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
        [] => Err(format!(
            "No pending join request matching '{trimmed}'. Check /knocks."
        )),
        _ => Err(format!(
            "Ambiguous request '{trimmed}'. Specify a longer hex prefix."
        )),
    }
}

fn resolve_transfer_id_cli(
    offers: &[mesh_node::PendingFileOffer],
    query: &str,
) -> Result<[u8; 16], String> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err("Specify a transfer ID prefix (e.g. first 8 hex chars)".into());
    }
    if trimmed.len() == 32 {
        if let Some(bytes) = crypto::from_hex(trimmed) {
            if let Ok(arr) = <[u8; 16]>::try_from(bytes.as_slice()) {
                return Ok(arr);
            }
        }
    }
    if trimmed.len() < 4 || !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Transfer ID prefix must be at least 4 hex characters".into());
    }
    let lower = trimmed.to_ascii_lowercase();
    let matches: Vec<[u8; 16]> = offers
        .iter()
        .filter(|o| crypto::to_hex(&o.transfer_id).starts_with(&lower))
        .map(|o| o.transfer_id)
        .collect();
    match matches.as_slice() {
        [single] => Ok(*single),
        [] => Err(format!("No pending file offer matching '{trimmed}'")),
        _ => Err(format!(
            "Ambiguous transfer ID prefix '{trimmed}' — specify more hex characters"
        )),
    }
}

fn default_download_dir() -> PathBuf {
    dirs::download_dir().unwrap_or_else(|| PathBuf::from("."))
}

// ── JSON-Lines serialization helpers ────────────────────────────────────────

fn emit_json(value: &Value) {
    if let Ok(line) = serde_json::to_string(value) {
        println!("{line}");
    }
}

fn channel_to_json(channel: &Channel) -> Value {
    match channel {
        Channel::Broadcast => json!({ "type": "broadcast" }),
        Channel::Room(room) => json!({ "type": "room", "room": room }),
        Channel::Direct(peer) => json!({ "type": "direct", "peer": peer.to_string() }),
    }
}

fn content_to_json(content: &ChatContent) -> Value {
    match content {
        ChatContent::Text { body, reply_to } => json!({
            "type": "text",
            "body": body,
            "reply_to": reply_to.as_ref().map(|id| crypto::to_hex(id)),
        }),
        ChatContent::Reaction {
            target,
            emoji,
            remove,
        } => json!({
            "type": "reaction",
            "target": crypto::to_hex(target),
            "emoji": emoji,
            "remove": remove,
        }),
        ChatContent::Edit { target, new_body } => json!({
            "type": "edit",
            "target": crypto::to_hex(target),
            "new_body": new_body,
        }),
        ChatContent::Delete { target } => json!({
            "type": "delete",
            "target": crypto::to_hex(target),
        }),
        ChatContent::FileOffer {
            transfer_id,
            filename,
            size,
            sha256,
            ..
        } => json!({
            "type": "file_offer",
            "transfer_id": crypto::to_hex(transfer_id),
            "filename": sanitize_filename(filename),
            "size": size,
            "sha256": crypto::to_hex(sha256),
        }),
    }
}

fn json_ready_event(
    node_id: NodeId,
    pub_key: &[u8; 32],
    ticket: &str,
    home_relay: Option<&str>,
) -> Value {
    json!({
        "event": "ready",
        "node_id": node_id.to_string(),
        "pub_key": crypto::to_hex(pub_key),
        "ticket": ticket,
        "home_relay": home_relay,
    })
}

fn json_chat_event(
    msg_id: &[u8; 16],
    sender_pub_key: &[u8; 32],
    sender_node_id: Option<NodeId>,
    sender_nick: Option<&str>,
    channel: &Channel,
    content: &ChatContent,
    timestamp_ms: u64,
) -> Value {
    json!({
        "event": "chat",
        "msg_id": crypto::to_hex(msg_id),
        "sender_pub_key": crypto::to_hex(sender_pub_key),
        "sender_node_id": sender_node_id.map(|id| id.to_string()),
        "sender_nick": sender_nick,
        "channel": channel_to_json(channel),
        "content": content_to_json(content),
        "text": content.display_text(),
        "timestamp_ms": timestamp_ms,
    })
}

fn json_delivered_event(peer: NodeId, msg_id: &[u8; 16]) -> Value {
    json!({
        "event": "delivered",
        "peer": peer.to_string(),
        "msg_id": crypto::to_hex(msg_id),
    })
}

fn json_typing_event(peer: NodeId, channel: &Channel) -> Value {
    json!({
        "event": "typing",
        "peer": peer.to_string(),
        "channel": channel_to_json(channel),
    })
}

fn json_file_offer_event(
    transfer_id: &[u8; 16],
    sender_pub_key: &[u8; 32],
    sender_node_id: Option<NodeId>,
    channel: &Channel,
    filename: &str,
    size: u64,
    sha256: &[u8; 32],
) -> Value {
    json!({
        "event": "file_offer",
        "transfer_id": crypto::to_hex(transfer_id),
        "sender_pub_key": crypto::to_hex(sender_pub_key),
        "sender_node_id": sender_node_id.map(|id| id.to_string()),
        "channel": channel_to_json(channel),
        "filename": filename,
        "size": size,
        "sha256": crypto::to_hex(sha256),
    })
}

fn json_file_progress_event(
    transfer_id: &[u8; 16],
    peer: NodeId,
    filename: &str,
    bytes_done: u64,
    total_bytes: u64,
) -> Value {
    json!({
        "event": "file_progress",
        "transfer_id": crypto::to_hex(transfer_id),
        "peer": peer.to_string(),
        "filename": filename,
        "bytes_done": bytes_done,
        "total_bytes": total_bytes,
    })
}

fn json_file_complete_event(
    transfer_id: &[u8; 16],
    peer: NodeId,
    filename: &str,
    path: &std::path::Path,
    bytes: u64,
) -> Value {
    json!({
        "event": "file_complete",
        "transfer_id": crypto::to_hex(transfer_id),
        "peer": peer.to_string(),
        "filename": filename,
        "path": path.display().to_string(),
        "bytes": bytes,
    })
}

fn json_file_failed_event(
    transfer_id: &[u8; 16],
    peer: NodeId,
    filename: &str,
    reason: &str,
) -> Value {
    json!({
        "event": "file_failed",
        "transfer_id": crypto::to_hex(transfer_id),
        "peer": peer.to_string(),
        "filename": filename,
        "reason": reason,
    })
}

fn json_join_event(peer: NodeId, nick: Option<&str>) -> Value {
    json!({
        "event": "join",
        "peer": peer.to_string(),
        "nick": nick,
    })
}

fn json_leave_event(peer: NodeId) -> Value {
    json!({
        "event": "leave",
        "peer": peer.to_string(),
    })
}

fn json_died_event(peer: NodeId) -> Value {
    json!({
        "event": "died",
        "peer": peer.to_string(),
    })
}

fn json_revoked_event(peer: NodeId) -> Value {
    json!({
        "event": "revoked",
        "peer": peer.to_string(),
    })
}

fn json_rejected_event(peer: NodeId, reason: &RejectReason) -> Value {
    json!({
        "event": "rejected",
        "peer": peer.to_string(),
        "reason": reason.to_string(),
    })
}

fn json_knock_event(peer: NodeId, nick: Option<&str>) -> Value {
    json!({
        "event": "knock",
        "peer": peer.to_string(),
        "nick": nick,
    })
}

fn json_members_event(members: &[MemberInfo]) -> Value {
    let mut sorted: Vec<&MemberInfo> = members.iter().collect();
    sorted.sort_by(|a, b| {
        let an = a.nick.as_deref().unwrap_or("").to_ascii_lowercase();
        let bn = b.nick.as_deref().unwrap_or("").to_ascii_lowercase();
        an.cmp(&bn).then_with(|| a.pub_key.cmp(&b.pub_key))
    });
    let list: Vec<Value> = sorted
        .into_iter()
        .map(|m| {
            json!({
                "node_id": m.node_id.to_string(),
                "pub_key": crypto::to_hex(&m.pub_key),
                "nick": m.nick,
                "status": m.status,
            })
        })
        .collect();
    json!({
        "event": "members",
        "members": list,
    })
}

fn json_diag_event(diag: &NodeDiagnostics) -> Value {
    let relays: Vec<Value> = diag
        .relay_status
        .iter()
        .map(|r| {
            json!({
                "url": r.url.to_string(),
                "connected": r.connected,
                "last_error": r.last_error,
                "auth_denied": r.auth_denied,
            })
        })
        .collect();
    let seeds: Vec<Value> = diag
        .seeds
        .iter()
        .map(|s| {
            let state = match &s.state {
                SeedState::Connected => json!({ "state": "connected" }),
                SeedState::Dialing => json!({ "state": "dialing" }),
                SeedState::Backoff {
                    retry_in_secs,
                    last_error,
                } => json!({
                    "state": "backoff",
                    "retry_in_secs": retry_in_secs,
                    "last_error": last_error,
                }),
                SeedState::Rejected(r) => json!({
                    "state": "rejected",
                    "reason": r.to_string(),
                }),
            };
            json!({
                "peer": s.peer.to_string(),
                "relay_hint": s.relay_hint.as_ref().map(ToString::to_string),
                "status": state,
            })
        })
        .collect();
    let peer_links: Vec<Value> = diag
        .peer_links
        .iter()
        .map(|p| {
            let path = match &p.selected_path {
                LinkPathKind::Direct(addr) => json!({ "kind": "direct", "addr": addr.to_string() }),
                LinkPathKind::Relayed(url) => json!({ "kind": "relayed", "url": url.to_string() }),
                LinkPathKind::Unknown => json!({ "kind": "unknown" }),
            };
            json!({
                "peer": p.peer.to_string(),
                "selected_path": path,
                "rtt_ms": p.rtt.map(|d| d.as_millis() as u64),
                "direct_paths": p.direct_paths,
                "relayed_paths": p.relayed_paths,
            })
        })
        .collect();
    let sockets: Vec<String> = diag.bound_sockets.iter().map(ToString::to_string).collect();
    json!({
        "event": "diag",
        "diagnostics": {
            "node_id": diag.node_id.to_string(),
            "bound_sockets": sockets,
            "relay_mode": diag.relay_mode,
            "relays_disabled": diag.relays_disabled,
            "relay_status": relays,
            "address_lookup": diag.address_lookup,
            "mdns_enabled": diag.mdns_enabled,
            "mdns_active": diag.mdns_active,
            "seeds": seeds,
            "peer_links": peer_links,
            "min_degree": diag.min_degree,
        },
    })
}

fn json_verify_event(peer_pub_key: &[u8; 32], our_pub_key: &[u8; 32]) -> Value {
    let number = crypto::safety_number(our_pub_key, peer_pub_key);
    let emojis = crypto::safety_emojis(our_pub_key, peer_pub_key);
    json!({
        "event": "verify",
        "peer": crypto::to_hex(peer_pub_key),
        "safety_number": number,
        "emojis": emojis,
    })
}

fn json_invite_link_event(bundle: &str) -> Value {
    json!({
        "event": "invite_link",
        "bundle": bundle,
    })
}

fn json_ok_event(cmd: &str, msg_id: Option<&[u8; 16]>) -> Value {
    match msg_id {
        Some(id) => json!({
            "event": "ok",
            "cmd": cmd,
            "msg_id": crypto::to_hex(id),
        }),
        None => json!({
            "event": "ok",
            "cmd": cmd,
        }),
    }
}

fn json_error_event(cmd: &str, error: &str) -> Value {
    json!({
        "event": "error",
        "cmd": cmd,
        "error": error,
    })
}

fn encode_plain_text_for_wire(text: &str) -> Result<Vec<u8>, String> {
    if text.as_bytes().first() == Some(&CONTENT_MAGIC_V1) {
        ChatContent::Text {
            body: text.to_string(),
            reply_to: None,
        }
        .encode()
        .map_err(|e| e.to_string())
    } else {
        Ok(text.as_bytes().to_vec())
    }
}

async fn send_to_channel(
    node: &MeshNode,
    channel: &Channel,
    plaintext: &[u8],
) -> mesh_node::Result<DecryptedChatMessage> {
    match channel {
        Channel::Broadcast => node.send_chat_with_record(plaintext).await,
        Channel::Room(room) => node.send_room_chat_with_record(room, plaintext).await,
        Channel::Direct(peer) => node.send_direct_chat_with_record(*peer, plaintext).await,
    }
}

fn format_interactive_content(content: &ChatContent) -> String {
    match content {
        ChatContent::Text { body, reply_to } => {
            let safe_body = sanitize_terminal_text(body);
            match reply_to {
                Some(id) => format!("(reply to {}) {safe_body}", &crypto::to_hex(id)[..8]),
                None => safe_body,
            }
        }
        ChatContent::Reaction {
            target,
            emoji,
            remove,
        } => {
            let safe_emoji = sanitize_terminal_text(emoji);
            let short = &crypto::to_hex(target)[..8];
            if *remove {
                format!("(removed reaction {safe_emoji} from {short})")
            } else {
                format!("(reacted {safe_emoji} to {short})")
            }
        }
        ChatContent::Edit { target, new_body } => {
            let safe_body = sanitize_terminal_text(new_body);
            format!("(edited {}) {safe_body}", &crypto::to_hex(target)[..8])
        }
        ChatContent::Delete { target } => {
            format!("(deleted {})", &crypto::to_hex(target)[..8])
        }
        ChatContent::FileOffer {
            transfer_id,
            filename,
            size,
            ..
        } => {
            let safe = sanitize_terminal_text(&sanitize_filename(filename));
            let short = &crypto::to_hex(transfer_id)[..8];
            format!(
                "[file offer: {safe} ({}) — /accept {short}]",
                format_human_size(*size)
            )
        }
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
    let json_mode = args.json;

    let keypair_seed = match &args.identity_file {
        Some(path) => Some(
            load_or_create_identity(path)
                .map_err(|e| anyhow::anyhow!("identity file {}: {e}", path.display()))?,
        ),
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
        if !json_mode {
            if let Some(ref sponsor) = bundle.sponsor_nick {
                eprintln!(
                    "Joining via {}'s invite...",
                    sanitize_terminal_text(sponsor)
                );
            }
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
    let mut nick = args.nick.clone().unwrap_or_else(|| "doctor".to_string());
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

    if !json_mode {
        eprintln!("Starting mesh-chat...");
    }
    let node = MeshNode::start(config).await?;
    // Subscribe right away, then snapshot: peers that joined while start() was
    // blocked on its readiness wait emitted NodeJoined before anyone listened.
    let (mut events, initial_members) = node.subscribe_with_members().await;
    node.set_nick(&nick).await?;
    let home_relay = node.wait_home_relay(Duration::from_secs(5)).await;

    let our_pub_key = node.pub_key();
    let mut our_nick = sanitize_terminal_text(&nick);

    if json_mode {
        let ticket_str = node.ticket().to_string();
        let relay_str = home_relay.as_ref().map(ToString::to_string);
        emit_json(&json_ready_event(
            node.id(),
            &our_pub_key,
            &ticket_str,
            relay_str.as_deref(),
        ));
    } else {
        eprintln!("You are: {} [{}]", our_nick, short_id(&our_pub_key));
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
        eprintln!("  /room <name> <msg>                    - Send message to #room");
        eprintln!("  /send <nick|hex|#room> <path>         - Offer E2EE file transfer");
        eprintln!("  /accept <id_prefix> [dest_dir]        - Accept & download pending file");
        eprintln!("  /decline <id_prefix>                  - Decline pending file offer");
        eprintln!("  /transfers                            - List pending file offers");
        eprintln!("  /status [text]                        - Set or clear presence status");
        eprintln!("  /verify <nick|hex>                    - Show safety number & SAS emojis");
        eprintln!("  /invite-link [uses] [ttl] [--no-relay-token] - Mint one-step invite link");
        eprintln!("  /invite <pub_key_hex>                 - Invite a peer by public key");
        eprintln!("  /approve <hex|nick>                   - Approve pending join request");
        eprintln!("  /deny <hex|nick>                      - Deny & mute join request");
        eprintln!("  /knocks                               - List pending join requests");
        eprintln!("  /revoke <hex|nick>                    - Revoke a peer's key");
        eprintln!("  /seed add <ticket> | list | remove <n> - Manage seeds at runtime");
        eprintln!("  /reconnect                            - Reset backoffs & redial seeds");
        eprintln!("  /members                              - List online members");
        eprintln!("  /diag                                 - Show network & path diagnostics");
        eprintln!("  /me                                   - Show your identity");
        eprintln!("  /quit                                 - Exit");
        eprintln!("  //<text>                              - Broadcast a literal message starting with /");
        eprintln!("  <anything else>                       - Broadcast to all");
        eprintln!();
    }

    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    let mut stdin_open = true;

    // Track seen nodes to avoid join spam
    let mut seen_nodes = std::collections::HashSet::new();
    // Nick at join time: membership forgets a node once it leaves, so the
    // "left" line can't look it up then.
    let mut nicks: std::collections::HashMap<NodeId, String> = std::collections::HashMap::new();
    let mut has_synced_history = false;

    // Members already present count as joined (same path as NodeJoined, minus
    // the nick-propagation delay: the snapshot already carries what we know).
    for m in &initial_members {
        if seen_nodes.insert(m.node_id) {
            if json_mode {
                emit_json(&json_join_event(m.node_id, m.nick.as_deref()));
            } else {
                let display = m
                    .nick
                    .as_deref()
                    .map(sanitize_terminal_text)
                    .unwrap_or_else(|| format!("{}", m.node_id));
                eprintln!("* {display} joined");
                nicks.insert(m.node_id, display);
            }
            if !has_synced_history {
                has_synced_history = true;
                if let Err(e) = node.sync_chat_from(m.node_id, 0).await {
                    if !json_mode {
                        eprintln!("(history sync failed: {e})");
                    } else {
                        eprintln!("Warning: history sync failed: {e}");
                    }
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

                if json_mode {
                    let cmd: JsonCommand = match serde_json::from_str(&line) {
                        Ok(c) => c,
                        Err(e) => {
                            emit_json(&json_error_event("parse", &e.to_string()));
                            continue;
                        }
                    };
                    let should_quit = handle_json_command(
                        cmd,
                        &node,
                        &our_pub_key,
                        &mut nick,
                        &mut our_nick,
                        &effective_relay,
                        &effective_discovery,
                    )
                    .await;
                    if should_quit {
                        break;
                    }
                    continue;
                }

                if line == "/quit" {
                    break;
                } else if line == "/members" {
                    let members = node.members().await;
                    eprintln!("--- Online members ({}) ---", members.len() + 1);
                    eprintln!("  {} [{}] (you)", our_nick, short_id(&our_pub_key));
                    for m in &members {
                        let m_nick = m
                            .nick
                            .as_deref()
                            .map(sanitize_terminal_text)
                            .unwrap_or_else(|| "?".to_string());
                        if let Some(ref st) = m.status {
                            eprintln!(
                                "  {} [{}] — {}",
                                m_nick,
                                short_id(&m.pub_key),
                                sanitize_terminal_text(st)
                            );
                        } else {
                            eprintln!("  {} [{}]", m_nick, short_id(&m.pub_key));
                        }
                    }
                    eprintln!("---");
                } else if line == "/me" {
                    eprintln!("Nick:    {}", our_nick);
                    eprintln!("Pub key: {}", crypto::to_hex(&our_pub_key));
                    eprintln!("Node ID: {}", node.id());
                    eprintln!("Ticket:  {}", node.ticket());
                } else if line == "/status" || line.starts_with("/status ") {
                    let rest = line.strip_prefix("/status").unwrap_or("").trim();
                    match node.set_status(rest).await {
                        Ok(()) => {
                            if rest.is_empty() {
                                eprintln!("Status cleared.");
                            } else {
                                eprintln!("Status updated: {}", sanitize_terminal_text(rest));
                            }
                        }
                        Err(e) => eprintln!("Failed to set status: {e}"),
                    }
                } else if let Some(target_arg) = line.strip_prefix("/verify ") {
                    let target_arg = target_arg.trim();
                    let members = node.members().await;
                    match resolve_peer_pub_key(&members, target_arg) {
                        Ok((_, peer_pk, peer_nick)) => {
                            let label = peer_nick
                                .as_deref()
                                .map(sanitize_terminal_text)
                                .unwrap_or_else(|| short_id(&peer_pk));
                            let number = crypto::safety_number(&our_pub_key, &peer_pk);
                            let emojis = crypto::safety_emojis(&our_pub_key, &peer_pk);
                            eprintln!("--- Safety Number for {} [{}] ---", label, short_id(&peer_pk));
                            eprintln!("  Number: {number}");
                            eprintln!("  Emojis: {}", emojis.join(" "));
                            eprintln!("  Compare out-of-band with your peer to verify end-to-end keys.");
                            eprintln!("---");
                        }
                        Err(e) => eprintln!("Cannot verify '{target_arg}': {e}"),
                    }
                } else if line == "/verify" {
                    eprintln!("Usage: /verify <nick|hex_prefix|64-char hex>");
                } else if let Some(rest) = line.strip_prefix("/room ") {
                    let mut parts = rest.trim().splitn(2, char::is_whitespace);
                    let raw_room = parts.next().unwrap_or("").trim_start_matches('#');
                    let msg = parts.next().map(str::trim_start).unwrap_or("");
                    if raw_room.is_empty() || msg.is_empty() {
                        eprintln!("Usage: /room <name> <message>");
                        continue;
                    }
                    if !validate_room_name(raw_room) {
                        eprintln!("Invalid room name '{raw_room}' (must be 1..=64 non-whitespace chars).");
                        continue;
                    }
                    match node.send_room_chat(raw_room, msg.as_bytes()).await {
                        Ok(()) => println!(
                            "[#{}] [you] {}",
                            sanitize_terminal_text(raw_room),
                            sanitize_terminal_text(msg)
                        ),
                        Err(e) => eprintln!("Failed to send to #{raw_room}: {e}"),
                    }
                } else if line == "/room" {
                    eprintln!("Usage: /room <name> <message>");
                } else if line == "/diag" {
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
                            let k_nick = k
                                .nick
                                .as_deref()
                                .map(sanitize_terminal_text)
                                .unwrap_or_else(|| "unknown".into());
                            eprintln!(
                                "  {} [{}] ({}s ago)",
                                k_nick,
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
                            Ok(()) => eprintln!(
                                "Approved [{}] — dialing back",
                                short_id(peer.as_bytes())
                            ),
                            Err(e) => eprintln!("Failed to approve: {e}"),
                        },
                        Err(e) => eprintln!("{e}"),
                    }
                } else if let Some(target_arg) = line.strip_prefix("/deny ") {
                    let target_arg = target_arg.trim();
                    let knocks = node.pending_knocks().await;
                    match resolve_knock_cli(&knocks, target_arg) {
                        Ok(peer) => match node.deny_join(peer).await {
                            Ok(()) => eprintln!(
                                "Denied [{}] (muted 10m)",
                                short_id(peer.as_bytes())
                            ),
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
                                        SeedState::Backoff {
                                            retry_in_secs,
                                            last_error,
                                        } => match last_error {
                                            Some(err) => format!(
                                                "retry in {retry_in_secs}s: {}",
                                                sanitize_terminal_text(err)
                                            ),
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
                                            d.peer
                                                .to_string()
                                                .to_ascii_lowercase()
                                                .starts_with(&lower)
                                                || crypto::to_hex(d.peer.as_bytes())
                                                    .starts_with(&lower)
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
                                None => {
                                    eprintln!("No unique seed matching '{arg}'. Check /seed list.")
                                }
                            }
                        }
                        _ => eprintln!(
                            "Usage: /seed add <ticket> | /seed list | /seed remove <idx|prefix>"
                        ),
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
                        eprintln!(
                            "Public key must be 32 bytes (64 hex chars), got {}",
                            bytes.len()
                        );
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
                                eprintln!(
                                    "Ambiguous target '{target_arg}'. Specify a longer hex prefix:"
                                );
                                for m in many {
                                    let m_nick = m
                                        .nick
                                        .as_deref()
                                        .map(sanitize_terminal_text)
                                        .unwrap_or_else(|| "?".to_string());
                                    eprintln!("  {} [{}]", m_nick, short_id(&m.pub_key));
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
                            eprintln!(
                                "Ambiguous recipient '{target_query}'. Specify a hex key prefix:"
                            );
                            for m in many {
                                let m_nick = m
                                    .nick
                                    .as_deref()
                                    .map(sanitize_terminal_text)
                                    .unwrap_or_else(|| "?".to_string());
                                eprintln!("  {} [{}]", m_nick, short_id(&m.pub_key));
                            }
                        }
                    }
                } else if let Some(rest) = line.strip_prefix("/send ") {
                    let rest = rest.trim();
                    let Some((target_arg, path_arg)) = rest.split_once(char::is_whitespace) else {
                        eprintln!("Usage: /send <nick|hex|#room> <path>");
                        continue;
                    };
                    let path_str = path_arg.trim().trim_matches('"');
                    if path_str.is_empty() {
                        eprintln!("Usage: /send <nick|hex|#room> <path>");
                        continue;
                    }
                    let channel = if let Some(room) = target_arg.strip_prefix('#') {
                        if !validate_room_name(room) {
                            eprintln!("Invalid room name '{room}'.");
                            continue;
                        }
                        Channel::Room(room.to_string())
                    } else if target_arg.eq_ignore_ascii_case("broadcast")
                        || target_arg.eq_ignore_ascii_case("all")
                    {
                        Channel::Broadcast
                    } else {
                        let members = node.members().await;
                        match resolve_peer_pub_key(&members, target_arg) {
                            Ok((peer_id, _, _)) => Channel::Direct(peer_id),
                            Err(e) => {
                                eprintln!("Cannot send file to '{target_arg}': {e}");
                                continue;
                            }
                        }
                    };
                    match node.offer_file(channel, std::path::Path::new(path_str)).await {
                        Ok(info) => eprintln!(
                            "Offered file {} ({}) [id: {}]",
                            sanitize_terminal_text(&info.filename),
                            format_human_size(info.size),
                            &crypto::to_hex(&info.transfer_id)[..8]
                        ),
                        Err(e) => eprintln!("Failed to offer file: {e}"),
                    }
                } else if line == "/send" {
                    eprintln!("Usage: /send <nick|hex|#room> <path>");
                } else if line == "/accept" || line.starts_with("/accept ") {
                    let rest = line.strip_prefix("/accept").unwrap_or("").trim();
                    let (id_arg, dest_arg) = match rest.split_once(char::is_whitespace) {
                        Some((i, d)) => (i.trim(), Some(d.trim().trim_matches('"'))),
                        None => (rest, None),
                    };
                    let offers = node.pending_file_offers().await;
                    let resolved = if id_arg.is_empty() && offers.len() == 1 {
                        Ok(offers[0].transfer_id)
                    } else {
                        resolve_transfer_id_cli(&offers, id_arg)
                    };
                    match resolved {
                        Ok(transfer_id) => {
                            let dest_dir = dest_arg
                                .filter(|s| !s.is_empty())
                                .map(PathBuf::from)
                                .unwrap_or_else(default_download_dir);
                            let short = &crypto::to_hex(&transfer_id)[..8];
                            eprintln!(
                                "Downloading [{short}] into {}...",
                                sanitize_terminal_text(&dest_dir.display().to_string())
                            );
                            let _ = node.spawn_accept_file(transfer_id, dest_dir);
                        }
                        Err(e) => eprintln!("{e}"),
                    }
                } else if let Some(id_arg) = line.strip_prefix("/decline ") {
                    let offers = node.pending_file_offers().await;
                    match resolve_transfer_id_cli(&offers, id_arg) {
                        Ok(transfer_id) => {
                            if node.decline_file(transfer_id).await {
                                eprintln!(
                                    "Declined file offer [{}]",
                                    &crypto::to_hex(&transfer_id)[..8]
                                );
                            } else {
                                eprintln!("Offer not found.");
                            }
                        }
                        Err(e) => eprintln!("{e}"),
                    }
                } else if line == "/decline" {
                    eprintln!("Usage: /decline <id_prefix>");
                } else if line == "/transfers" {
                    let offers = node.pending_file_offers().await;
                    if offers.is_empty() {
                        eprintln!("No pending file offers.");
                    } else {
                        eprintln!("--- Pending file offers ({}) ---", offers.len());
                        for o in &offers {
                            let sender = nicks
                                .get(&o.sender_node_id)
                                .cloned()
                                .unwrap_or_else(|| short_id(&o.sender_pub_key));
                            eprintln!(
                                "  [{}] {} ({}) from {} — /accept {}",
                                &crypto::to_hex(&o.transfer_id)[..8],
                                sanitize_terminal_text(&o.filename),
                                format_human_size(o.size),
                                sender,
                                &crypto::to_hex(&o.transfer_id)[..8]
                            );
                        }
                        eprintln!("---");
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
                        "Unknown command: {cmd}. Use /members, /me, /dm, /room, /send, /accept, /decline, /transfers, /status, /verify, /diag, /invite-link, /invite, /approve, /deny, /knocks, /revoke, /seed, /reconnect, /quit (or prefix with // to send literally)."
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
                        msg_id,
                        sender_pub_key,
                        sender_node_id,
                        channel,
                        plaintext,
                        timestamp_ms,
                        ..
                    }) => {
                        // Don't echo our own messages
                        if sender_pub_key == our_pub_key {
                            continue;
                        }
                        let content = ChatContent::decode(&plaintext);
                        let resolved_nick = if let Some(node_id) = sender_node_id {
                            let members = node.members().await;
                            members
                                .iter()
                                .find(|m| m.node_id == node_id)
                                .and_then(|m| m.nick.clone())
                        } else {
                            None
                        };

                        if json_mode {
                            emit_json(&json_chat_event(
                                &msg_id,
                                &sender_pub_key,
                                sender_node_id,
                                resolved_nick.as_deref(),
                                &channel,
                                &content,
                                timestamp_ms,
                            ));
                        } else {
                            let sender_display = resolved_nick
                                .as_deref()
                                .map(sanitize_terminal_text)
                                .unwrap_or_else(|| short_id(&sender_pub_key));
                            let text = format_interactive_content(&content);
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
                    }
                    Ok(MeshEvent::MessageDelivered { peer, msg_id }) => {
                        if json_mode {
                            emit_json(&json_delivered_event(peer, &msg_id));
                        } else {
                            let peer_label = nicks
                                .get(&peer)
                                .cloned()
                                .unwrap_or_else(|| short_id(peer.as_bytes()));
                            eprintln!(
                                "* [delivered] {} ({})",
                                peer_label,
                                &crypto::to_hex(&msg_id)[..8]
                            );
                        }
                    }
                    Ok(MeshEvent::PeerTyping { peer, channel }) => {
                        if json_mode {
                            emit_json(&json_typing_event(peer, &channel));
                        } else {
                            let peer_label = nicks
                                .get(&peer)
                                .cloned()
                                .unwrap_or_else(|| short_id(peer.as_bytes()));
                            let suffix = match &channel {
                                Channel::Broadcast => String::new(),
                                Channel::Room(r) => format!(" in #{}", sanitize_terminal_text(r)),
                                Channel::Direct(_) => " (DM)".to_string(),
                            };
                            eprintln!("* {peer_label} is typing{suffix}...");
                        }
                    }
                    Ok(MeshEvent::NodeJoined(id)) => {
                        if seen_nodes.insert(id) {
                            let members = node.members().await;
                            let raw_nick = members
                                .iter()
                                .find(|m| m.node_id == id)
                                .and_then(|m| m.nick.clone());
                            if json_mode {
                                emit_json(&json_join_event(id, raw_nick.as_deref()));
                            } else {
                                let display = raw_nick
                                    .as_deref()
                                    .map(sanitize_terminal_text)
                                    .unwrap_or_else(|| format!("{id}"));
                                eprintln!("* {display} joined");
                                nicks.insert(id, display);
                            }

                            // Auto-sync chat history from the first peer
                            if !has_synced_history {
                                has_synced_history = true;
                                if let Err(e) = node.sync_chat_from(id, 0).await {
                                    if !json_mode {
                                        eprintln!("(history sync failed: {e})");
                                    } else {
                                        eprintln!("Warning: history sync failed: {e}");
                                    }
                                }
                            }
                        }
                    }
                    Ok(MeshEvent::NodeLeft(id)) => {
                        if seen_nodes.remove(&id) {
                            let old_nick = nicks.remove(&id).unwrap_or_else(|| format!("{id}"));
                            if json_mode {
                                emit_json(&json_leave_event(id));
                            } else {
                                eprintln!("* {old_nick} left");
                            }
                        }
                    }
                    Ok(MeshEvent::NodeDied(id)) => {
                        if seen_nodes.remove(&id) {
                            let old_nick = nicks.remove(&id).unwrap_or_else(|| format!("{id}"));
                            if json_mode {
                                emit_json(&json_died_event(id));
                            } else {
                                eprintln!("* {old_nick} left");
                            }
                        }
                    }
                    Ok(MeshEvent::PeerRevoked(id)) => {
                        seen_nodes.remove(&id);
                        let old_nick = nicks.remove(&id).unwrap_or_else(|| format!("{id}"));
                        if json_mode {
                            emit_json(&json_revoked_event(id));
                        } else {
                            eprintln!("* {old_nick} was revoked");
                        }
                    }
                    Ok(MeshEvent::KeyRotated { old_peer, new_peer }) => {
                        seen_nodes.remove(&old_peer);
                        let old_nick = nicks.remove(&old_peer).unwrap_or_else(|| format!("{old_peer}"));
                        if json_mode {
                            emit_json(&json!({
                                "event": "key_rotated",
                                "old_peer": old_peer.to_string(),
                                "new_peer": new_peer.to_string(),
                            }));
                        } else {
                            eprintln!("* {old_nick} rotated identity key -> {new_peer}");
                        }
                    }
                    Ok(MeshEvent::ConnectionRejected { peer, reason }) => {
                        if json_mode {
                            emit_json(&json_rejected_event(peer, &reason));
                        } else {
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
                                    eprintln!(
                                        "* Connection rejected by {peer}: {}",
                                        sanitize_terminal_text(&msg)
                                    );
                                }
                            }
                        }
                    }
                    Ok(MeshEvent::JoinRequested { peer, nick: knock_nick }) => {
                        if json_mode {
                            emit_json(&json_knock_event(peer, knock_nick.as_deref()));
                        } else {
                            let short = short_id(peer.as_bytes());
                            let label = match knock_nick.as_deref().map(sanitize_terminal_text) {
                                Some(n) if !n.is_empty() => format!("{n} [{short}]"),
                                _ => format!("[{short}]"),
                            };
                            eprintln!(
                                "* Join request from {label} — run /approve {short} or /deny {short}"
                            );
                        }
                    }
                    Ok(MeshEvent::SeedDialFailed { peer, reason }) => {
                        if !json_mode {
                            eprintln!(
                                "* Seed {peer} dial failed: {}",
                                sanitize_terminal_text(&reason)
                            );
                        } else {
                            eprintln!(
                                "Warning: seed {peer} dial failed: {}",
                                sanitize_terminal_text(&reason)
                            );
                        }
                    }
                    Ok(MeshEvent::FileOfferReceived {
                        transfer_id,
                        sender_pub_key,
                        sender_node_id,
                        channel,
                        filename,
                        size,
                        sha256,
                    }) => {
                        if json_mode {
                            emit_json(&json_file_offer_event(
                                &transfer_id,
                                &sender_pub_key,
                                sender_node_id,
                                &channel,
                                &filename,
                                size,
                                &sha256,
                            ));
                        } else {
                            let sender = sender_node_id
                                .and_then(|id| nicks.get(&id).cloned())
                                .unwrap_or_else(|| short_id(&sender_pub_key));
                            let short = &crypto::to_hex(&transfer_id)[..8];
                            eprintln!(
                                "* File offer from {sender}: {} ({}) — /accept {short} or /decline {short}",
                                sanitize_terminal_text(&filename),
                                format_human_size(size)
                            );
                        }
                    }
                    Ok(MeshEvent::FileTransferProgress {
                        transfer_id,
                        peer,
                        filename,
                        bytes_done,
                        total_bytes,
                    }) => {
                        if json_mode {
                            emit_json(&json_file_progress_event(
                                &transfer_id,
                                peer,
                                &filename,
                                bytes_done,
                                total_bytes,
                            ));
                        } else {
                            let pct = if total_bytes == 0 {
                                100
                            } else {
                                (bytes_done.min(total_bytes) * 100) / total_bytes
                            };
                            eprintln!(
                                "* Downloading {}: {pct}% ({}/{})",
                                sanitize_terminal_text(&filename),
                                format_human_size(bytes_done),
                                format_human_size(total_bytes)
                            );
                        }
                    }
                    Ok(MeshEvent::FileTransferCompleted {
                        transfer_id,
                        peer,
                        filename,
                        path,
                        bytes,
                    }) => {
                        if json_mode {
                            emit_json(&json_file_complete_event(
                                &transfer_id,
                                peer,
                                &filename,
                                &path,
                                bytes,
                            ));
                        } else {
                            eprintln!(
                                "* Saved {} ({}) -> {}",
                                sanitize_terminal_text(&filename),
                                format_human_size(bytes),
                                sanitize_terminal_text(&path.display().to_string())
                            );
                        }
                    }
                    Ok(MeshEvent::FileTransferFailed {
                        transfer_id,
                        peer,
                        filename,
                        reason,
                    }) => {
                        if json_mode {
                            emit_json(&json_file_failed_event(
                                &transfer_id,
                                peer,
                                &filename,
                                &reason,
                            ));
                        } else {
                            eprintln!(
                                "* File transfer failed ({}): {}",
                                sanitize_terminal_text(&filename),
                                sanitize_terminal_text(&reason)
                            );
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

    if !json_mode {
        eprintln!("Shutting down...");
    }
    node.shutdown().await?;
    Ok(())
}

/// Execute a single NDJSON stdin command in `--json` mode. Returns `true` to quit.
async fn handle_json_command(
    cmd: JsonCommand,
    node: &MeshNode,
    our_pub_key: &[u8; 32],
    nick: &mut String,
    our_nick: &mut String,
    effective_relay: &mesh_node::netcfg::RelaySettings,
    effective_discovery: &DiscoverySettings,
) -> bool {
    match cmd {
        JsonCommand::Broadcast { text } => match encode_plain_text_for_wire(&text) {
            Ok(bytes) => match node.send_chat_with_record(&bytes).await {
                Ok(rec) => emit_json(&json_ok_event("broadcast", Some(&rec.msg_id))),
                Err(e) => emit_json(&json_error_event("broadcast", &e.to_string())),
            },
            Err(e) => emit_json(&json_error_event("broadcast", &e)),
        },
        JsonCommand::Room { room, text } => {
            let room_clean = room.trim().trim_start_matches('#');
            match encode_plain_text_for_wire(&text) {
                Ok(bytes) => match node.send_room_chat_with_record(room_clean, &bytes).await {
                    Ok(rec) => emit_json(&json_ok_event("room", Some(&rec.msg_id))),
                    Err(e) => emit_json(&json_error_event("room", &e.to_string())),
                },
                Err(e) => emit_json(&json_error_event("room", &e)),
            }
        }
        JsonCommand::Dm { to, text } => {
            let members = node.members().await;
            match resolve_peer_pub_key(&members, &to) {
                Ok((peer_id, _, _)) => match encode_plain_text_for_wire(&text) {
                    Ok(bytes) => match node.send_direct_chat_with_record(peer_id, &bytes).await {
                        Ok(rec) => emit_json(&json_ok_event("dm", Some(&rec.msg_id))),
                        Err(e) => emit_json(&json_error_event("dm", &e.to_string())),
                    },
                    Err(e) => emit_json(&json_error_event("dm", &e)),
                },
                Err(e) => emit_json(&json_error_event("dm", &e)),
            }
        }
        JsonCommand::Reply {
            channel,
            room,
            to,
            reply_to,
            text,
        } => {
            let members = node.members().await;
            let res = (|| -> Result<(Channel, Vec<u8>), String> {
                let ch = resolve_json_channel(&channel, room.as_deref(), to.as_deref(), &members)?;
                let target_id = parse_msg_id_hex(&reply_to)?;
                let payload = ChatContent::Text {
                    body: text,
                    reply_to: Some(target_id),
                }
                .encode()
                .map_err(|e| e.to_string())?;
                Ok((ch, payload))
            })();
            match res {
                Ok((ch, payload)) => match send_to_channel(node, &ch, &payload).await {
                    Ok(rec) => emit_json(&json_ok_event("reply", Some(&rec.msg_id))),
                    Err(e) => emit_json(&json_error_event("reply", &e.to_string())),
                },
                Err(e) => emit_json(&json_error_event("reply", &e)),
            }
        }
        JsonCommand::React {
            channel,
            room,
            to,
            target,
            emoji,
            remove,
        } => {
            let members = node.members().await;
            let res = (|| -> Result<(Channel, Vec<u8>), String> {
                let ch = resolve_json_channel(&channel, room.as_deref(), to.as_deref(), &members)?;
                let target_id = parse_msg_id_hex(&target)?;
                let payload = ChatContent::Reaction {
                    target: target_id,
                    emoji,
                    remove,
                }
                .encode()
                .map_err(|e| e.to_string())?;
                Ok((ch, payload))
            })();
            match res {
                Ok((ch, payload)) => match send_to_channel(node, &ch, &payload).await {
                    Ok(rec) => emit_json(&json_ok_event("react", Some(&rec.msg_id))),
                    Err(e) => emit_json(&json_error_event("react", &e.to_string())),
                },
                Err(e) => emit_json(&json_error_event("react", &e)),
            }
        }
        JsonCommand::Edit {
            channel,
            room,
            to,
            target,
            text,
        } => {
            let members = node.members().await;
            let res = (|| -> Result<(Channel, Vec<u8>), String> {
                let ch = resolve_json_channel(&channel, room.as_deref(), to.as_deref(), &members)?;
                let target_id = parse_msg_id_hex(&target)?;
                let payload = ChatContent::Edit {
                    target: target_id,
                    new_body: text,
                }
                .encode()
                .map_err(|e| e.to_string())?;
                Ok((ch, payload))
            })();
            match res {
                Ok((ch, payload)) => match send_to_channel(node, &ch, &payload).await {
                    Ok(rec) => emit_json(&json_ok_event("edit", Some(&rec.msg_id))),
                    Err(e) => emit_json(&json_error_event("edit", &e.to_string())),
                },
                Err(e) => emit_json(&json_error_event("edit", &e)),
            }
        }
        JsonCommand::Delete {
            channel,
            room,
            to,
            target,
        } => {
            let members = node.members().await;
            let res = (|| -> Result<(Channel, Vec<u8>), String> {
                let ch = resolve_json_channel(&channel, room.as_deref(), to.as_deref(), &members)?;
                let target_id = parse_msg_id_hex(&target)?;
                let payload = ChatContent::Delete { target: target_id }
                    .encode()
                    .map_err(|e| e.to_string())?;
                Ok((ch, payload))
            })();
            match res {
                Ok((ch, payload)) => match send_to_channel(node, &ch, &payload).await {
                    Ok(rec) => emit_json(&json_ok_event("delete", Some(&rec.msg_id))),
                    Err(e) => emit_json(&json_error_event("delete", &e.to_string())),
                },
                Err(e) => emit_json(&json_error_event("delete", &e)),
            }
        }
        JsonCommand::Typing { channel, room, to } => {
            let members = node.members().await;
            match resolve_json_channel(&channel, room.as_deref(), to.as_deref(), &members) {
                Ok(ch) => match node.send_typing(ch).await {
                    Ok(()) => emit_json(&json_ok_event("typing", None)),
                    Err(e) => emit_json(&json_error_event("typing", &e.to_string())),
                },
                Err(e) => emit_json(&json_error_event("typing", &e)),
            }
        }
        JsonCommand::Invite { pub_key } => match parse_pub_key_hex(&pub_key) {
            Ok(pk) => match node.invite(pk).await {
                Ok(()) => emit_json(&json_ok_event("invite", None)),
                Err(e) => emit_json(&json_error_event("invite", &e.to_string())),
            },
            Err(e) => emit_json(&json_error_event("invite", &e)),
        },
        JsonCommand::InviteLink {
            uses,
            ttl_mins,
            include_relay_token,
        } => {
            let uses = uses.unwrap_or(1);
            let ttl_mins = ttl_mins.unwrap_or(15);
            let include_relay_token = include_relay_token.unwrap_or(true);
            if !(1..=1000).contains(&uses) {
                emit_json(&json_error_event(
                    "invite_link",
                    "uses must be in range 1..=1000",
                ));
                return false;
            }
            if !(1..=10080).contains(&ttl_mins) {
                emit_json(&json_error_event(
                    "invite_link",
                    "ttl_mins must be in range 1..=10080",
                ));
                return false;
            }
            let relay_bundle = RelayBundle::from_settings(effective_relay, include_relay_token);
            let disc_bundle = if *effective_discovery == DiscoverySettings::default() {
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
                Ok(bundle) => emit_json(&json_invite_link_event(&bundle)),
                Err(e) => emit_json(&json_error_event("invite_link", &e.to_string())),
            }
        }
        JsonCommand::Revoke { pub_key } => {
            let members = node.members().await;
            let resolved = parse_pub_key_hex(&pub_key)
                .or_else(|_| resolve_peer_pub_key(&members, &pub_key).map(|(_, pk, _)| pk));
            match resolved {
                Ok(pk) => match node.revoke(pk).await {
                    Ok(()) => emit_json(&json_ok_event("revoke", None)),
                    Err(e) => emit_json(&json_error_event("revoke", &e.to_string())),
                },
                Err(e) => emit_json(&json_error_event("revoke", &e)),
            }
        }
        JsonCommand::Approve { peer } => {
            let knocks = node.pending_knocks().await;
            match resolve_knock_cli(&knocks, &peer) {
                Ok(peer_id) => match node.approve_join(peer_id).await {
                    Ok(()) => emit_json(&json_ok_event("approve", None)),
                    Err(e) => emit_json(&json_error_event("approve", &e.to_string())),
                },
                Err(e) => emit_json(&json_error_event("approve", &e)),
            }
        }
        JsonCommand::Deny { peer } => {
            let knocks = node.pending_knocks().await;
            match resolve_knock_cli(&knocks, &peer) {
                Ok(peer_id) => match node.deny_join(peer_id).await {
                    Ok(()) => emit_json(&json_ok_event("deny", None)),
                    Err(e) => emit_json(&json_error_event("deny", &e.to_string())),
                },
                Err(e) => emit_json(&json_error_event("deny", &e)),
            }
        }
        JsonCommand::Nick { nick: new_nick } => match node.set_nick(&new_nick).await {
            Ok(()) => {
                *nick = new_nick.clone();
                *our_nick = sanitize_terminal_text(&new_nick);
                emit_json(&json_ok_event("nick", None));
            }
            Err(e) => emit_json(&json_error_event("nick", &e.to_string())),
        },
        JsonCommand::Status { status } => match node.set_status(&status).await {
            Ok(()) => emit_json(&json_ok_event("status", None)),
            Err(e) => emit_json(&json_error_event("status", &e.to_string())),
        },
        JsonCommand::Members => {
            let members = node.members().await;
            emit_json(&json_members_event(&members));
        }
        JsonCommand::Diag => {
            let diag = node.diagnostics().await;
            emit_json(&json_diag_event(&diag));
        }
        JsonCommand::Verify { peer } => {
            let members = node.members().await;
            match resolve_peer_pub_key(&members, &peer) {
                Ok((_, peer_pk, _)) => emit_json(&json_verify_event(&peer_pk, our_pub_key)),
                Err(e) => emit_json(&json_error_event("verify", &e)),
            }
        }
        JsonCommand::SendFile { to, room, path } => {
            let channel_res = if let Some(target) = to.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let members = node.members().await;
                resolve_peer_pub_key(&members, target).map(|(id, _, _)| Channel::Direct(id))
            } else if let Some(r) = room
                .as_deref()
                .map(|s| s.trim().trim_start_matches('#'))
                .filter(|s| !s.is_empty())
            {
                if validate_room_name(r) {
                    Ok(Channel::Room(r.to_string()))
                } else {
                    Err(format!("invalid room name '{r}'"))
                }
            } else {
                Ok(Channel::Broadcast)
            };
            match channel_res {
                Ok(channel) => match node.offer_file(channel, std::path::Path::new(&path)).await {
                    Ok(info) => emit_json(&json!({
                        "event": "ok",
                        "cmd": "send_file",
                        "transfer_id": crypto::to_hex(&info.transfer_id),
                        "msg_id": crypto::to_hex(&info.msg_id),
                        "filename": info.filename,
                        "size": info.size,
                        "sha256": crypto::to_hex(&info.sha256),
                    })),
                    Err(e) => emit_json(&json_error_event("send_file", &e.to_string())),
                },
                Err(e) => emit_json(&json_error_event("send_file", &e)),
            }
        }
        JsonCommand::AcceptFile {
            transfer_id,
            dest_dir,
        } => {
            let offers = node.pending_file_offers().await;
            match resolve_transfer_id_cli(&offers, &transfer_id) {
                Ok(id) => {
                    let dest = dest_dir
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(PathBuf::from)
                        .unwrap_or_else(default_download_dir);
                    let _ = node.spawn_accept_file(id, dest);
                    emit_json(&json!({
                        "event": "ok",
                        "cmd": "accept_file",
                        "transfer_id": crypto::to_hex(&id),
                    }));
                }
                Err(e) => emit_json(&json_error_event("accept_file", &e)),
            }
        }
        JsonCommand::DeclineFile { transfer_id } => {
            let offers = node.pending_file_offers().await;
            match resolve_transfer_id_cli(&offers, &transfer_id) {
                Ok(id) => {
                    if node.decline_file(id).await {
                        emit_json(&json!({
                            "event": "ok",
                            "cmd": "decline_file",
                            "transfer_id": crypto::to_hex(&id),
                        }));
                    } else {
                        emit_json(&json_error_event("decline_file", "offer not found"));
                    }
                }
                Err(e) => emit_json(&json_error_event("decline_file", &e)),
            }
        }
        JsonCommand::Quit => {
            emit_json(&json_ok_event("quit", None));
            return true;
        }
    }
    false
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
            status: None,
        };
        let m2 = MemberInfo {
            node_id: mesh_node::NodeId::random(),
            pub_key: [0xBB; 32],
            nick: Some("alice".into()),
            status: Some("away".into()),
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
            "--json",
        ])
        .unwrap();
        assert_eq!(parsed.join.as_deref(), Some("mesh-invite://v1/abc"));
        assert!(parsed.json);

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

    #[test]
    fn json_command_deserializes_all_variants() {
        let msg_hex = "0123456789abcdef0123456789abcdef";
        let pk_hex = "a".repeat(64);

        let cases: Vec<(String, JsonCommand)> = vec![
            (
                r#"{"cmd":"broadcast","text":"hello all"}"#.into(),
                JsonCommand::Broadcast {
                    text: "hello all".into(),
                },
            ),
            (
                r#"{"cmd":"room","room":"ops","text":"deploying"}"#.into(),
                JsonCommand::Room {
                    room: "ops".into(),
                    text: "deploying".into(),
                },
            ),
            (
                r#"{"cmd":"dm","to":"bob","text":"secret"}"#.into(),
                JsonCommand::Dm {
                    to: "bob".into(),
                    text: "secret".into(),
                },
            ),
            (
                format!(
                    r#"{{"cmd":"reply","channel":"room","room":"ops","reply_to":"{msg_hex}","text":"ack"}}"#
                ),
                JsonCommand::Reply {
                    channel: "room".into(),
                    room: Some("ops".into()),
                    to: None,
                    reply_to: msg_hex.into(),
                    text: "ack".into(),
                },
            ),
            (
                format!(
                    r#"{{"cmd":"react","channel":"broadcast","target":"{msg_hex}","emoji":"👍"}}"#
                ),
                JsonCommand::React {
                    channel: "broadcast".into(),
                    room: None,
                    to: None,
                    target: msg_hex.into(),
                    emoji: "👍".into(),
                    remove: false,
                },
            ),
            (
                format!(
                    r#"{{"cmd":"react","channel":"direct","to":"bob","target":"{msg_hex}","emoji":"🔥","remove":true}}"#
                ),
                JsonCommand::React {
                    channel: "direct".into(),
                    room: None,
                    to: Some("bob".into()),
                    target: msg_hex.into(),
                    emoji: "🔥".into(),
                    remove: true,
                },
            ),
            (
                format!(
                    r#"{{"cmd":"edit","channel":"broadcast","target":"{msg_hex}","text":"fixed"}}"#
                ),
                JsonCommand::Edit {
                    channel: "broadcast".into(),
                    room: None,
                    to: None,
                    target: msg_hex.into(),
                    text: "fixed".into(),
                },
            ),
            (
                format!(r#"{{"cmd":"delete","channel":"broadcast","target":"{msg_hex}"}}"#),
                JsonCommand::Delete {
                    channel: "broadcast".into(),
                    room: None,
                    to: None,
                    target: msg_hex.into(),
                },
            ),
            (
                r#"{"cmd":"typing","channel":"room","room":"ops"}"#.into(),
                JsonCommand::Typing {
                    channel: "room".into(),
                    room: Some("ops".into()),
                    to: None,
                },
            ),
            (
                format!(r#"{{"cmd":"invite","pub_key":"{pk_hex}"}}"#),
                JsonCommand::Invite {
                    pub_key: pk_hex.clone(),
                },
            ),
            (
                r#"{"cmd":"invite_link","uses":3,"ttl_mins":60,"include_relay_token":false}"#
                    .into(),
                JsonCommand::InviteLink {
                    uses: Some(3),
                    ttl_mins: Some(60),
                    include_relay_token: Some(false),
                },
            ),
            (
                r#"{"cmd":"invite_link"}"#.into(),
                JsonCommand::InviteLink {
                    uses: None,
                    ttl_mins: None,
                    include_relay_token: None,
                },
            ),
            (
                format!(r#"{{"cmd":"revoke","pub_key":"{pk_hex}"}}"#),
                JsonCommand::Revoke { pub_key: pk_hex },
            ),
            (
                r#"{"cmd":"approve","peer":"bob"}"#.into(),
                JsonCommand::Approve { peer: "bob".into() },
            ),
            (
                r#"{"cmd":"deny","peer":"bob"}"#.into(),
                JsonCommand::Deny { peer: "bob".into() },
            ),
            (
                r#"{"cmd":"nick","nick":"alice2"}"#.into(),
                JsonCommand::Nick {
                    nick: "alice2".into(),
                },
            ),
            (
                r#"{"cmd":"status","status":"away: lunch"}"#.into(),
                JsonCommand::Status {
                    status: "away: lunch".into(),
                },
            ),
            (r#"{"cmd":"members"}"#.into(), JsonCommand::Members),
            (r#"{"cmd":"diag"}"#.into(), JsonCommand::Diag),
            (
                r#"{"cmd":"verify","peer":"bob"}"#.into(),
                JsonCommand::Verify { peer: "bob".into() },
            ),
            (
                r#"{"cmd":"send_file","to":"bob","path":"/tmp/a.txt"}"#.into(),
                JsonCommand::SendFile {
                    to: Some("bob".into()),
                    room: None,
                    path: "/tmp/a.txt".into(),
                },
            ),
            (
                r#"{"cmd":"send_file","room":"ops","path":"/tmp/b.log"}"#.into(),
                JsonCommand::SendFile {
                    to: None,
                    room: Some("ops".into()),
                    path: "/tmp/b.log".into(),
                },
            ),
            (
                format!(r#"{{"cmd":"accept_file","transfer_id":"{msg_hex}","dest_dir":"/tmp"}}"#),
                JsonCommand::AcceptFile {
                    transfer_id: msg_hex.into(),
                    dest_dir: Some("/tmp".into()),
                },
            ),
            (
                format!(r#"{{"cmd":"decline_file","transfer_id":"{msg_hex}"}}"#),
                JsonCommand::DeclineFile {
                    transfer_id: msg_hex.into(),
                },
            ),
            (r#"{"cmd":"quit"}"#.into(), JsonCommand::Quit),
        ];

        for (raw, expected) in cases {
            let parsed: JsonCommand = serde_json::from_str(&raw)
                .unwrap_or_else(|e| panic!("failed to parse {raw}: {e}"));
            assert_eq!(parsed, expected);
        }
    }

    #[test]
    fn json_events_serialize_to_valid_single_line_objects() {
        let peer = NodeId::random();
        let our_pk = [0x11u8; 32];
        let peer_pk = *peer.as_bytes();
        let msg_id = [0x22u8; 16];

        let diag = NodeDiagnostics {
            node_id: peer,
            bound_sockets: vec!["127.0.0.1:4242".parse().unwrap()],
            relay_mode: "disabled".into(),
            relays_disabled: true,
            relay_status: Vec::new(),
            address_lookup: "none".into(),
            mdns_enabled: false,
            mdns_active: false,
            seeds: Vec::new(),
            peer_links: Vec::new(),
            min_degree: 3,
        };
        let member = MemberInfo {
            node_id: peer,
            pub_key: peer_pk,
            nick: Some("bob".into()),
            status: Some("coding".into()),
        };

        let events = vec![
            json_ready_event(peer, &our_pk, "endpoint_ticket", Some("https://r.example/")),
            json_chat_event(
                &msg_id,
                &peer_pk,
                Some(peer),
                Some("bob"),
                &Channel::Room("ops".into()),
                &ChatContent::Text {
                    body: "hello\nworld".into(),
                    reply_to: Some([0x33u8; 16]),
                },
                1_700_000_000_000,
            ),
            json_chat_event(
                &msg_id,
                &peer_pk,
                Some(peer),
                Some("bob"),
                &Channel::Broadcast,
                &ChatContent::Reaction {
                    target: [0x44u8; 16],
                    emoji: "🚀".into(),
                    remove: false,
                },
                1_700_000_000_001,
            ),
            json_delivered_event(peer, &msg_id),
            json_typing_event(peer, &Channel::Direct(peer)),
            json_join_event(peer, Some("bob")),
            json_leave_event(peer),
            json_died_event(peer),
            json_revoked_event(peer),
            json_rejected_event(peer, &RejectReason::AwaitingApproval),
            json_knock_event(peer, Some("carol")),
            json_members_event(&[member]),
            json_diag_event(&diag),
            json_verify_event(&peer_pk, &our_pk),
            json_invite_link_event("mesh-invite://v1/test"),
            json_file_offer_event(
                &msg_id,
                &peer_pk,
                Some(peer),
                &Channel::Direct(peer),
                "photo.png",
                12345,
                &our_pk,
            ),
            json_file_progress_event(&msg_id, peer, "photo.png", 4096, 12345),
            json_file_complete_event(
                &msg_id,
                peer,
                "photo.png",
                std::path::Path::new("/tmp/photo.png"),
                12345,
            ),
            json_file_failed_event(&msg_id, peer, "photo.png", "hash mismatch"),
            json_ok_event("broadcast", Some(&msg_id)),
            json_error_event("dm", "unknown member"),
        ];

        for ev in events {
            let line = serde_json::to_string(&ev).expect("event must serialize");
            assert!(!line.contains('\n'), "NDJSON line must not contain raw newlines: {line}");
            let reparsed: Value = serde_json::from_str(&line).expect("must reparse cleanly");
            assert!(reparsed.get("event").and_then(Value::as_str).is_some());
        }

        // Verify key fields on specific events.
        let v = json_verify_event(&peer_pk, &our_pk);
        assert_eq!(v["event"], "verify");
        assert_eq!(v["safety_number"], crypto::safety_number(&our_pk, &peer_pk));
        assert_eq!(v["emojis"].as_array().unwrap().len(), 4);

        let d = json_delivered_event(peer, &msg_id);
        assert_eq!(d["event"], "delivered");
        assert_eq!(d["msg_id"], crypto::to_hex(&msg_id));
    }
}
