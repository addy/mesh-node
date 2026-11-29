use crate::identity::NodeId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const CHAT_MAGIC: u8 = 0xC4;
/// Maximum allowed plaintext length for a single chat message (64 KiB).
pub const MAX_PLAINTEXT_LEN: usize = 64 * 1024;
/// Maximum number of wrapped DEKs allowed in a single `ChatMessage`.
pub const MAX_WRAPPED_KEYS: usize = 512;
/// Maximum UTF-8 byte length of a room name.
pub const MAX_ROOM_NAME_LEN: usize = 64;
/// Maximum messages returned in a single `SyncResponse` page.
pub const MAX_SYNC_MESSAGES: usize = 100;
/// Maximum estimated payload bytes per `SyncResponse` page (512 KiB).
pub const MAX_SYNC_RESPONSE_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Channel {
    Broadcast,
    Room(String),
    Direct(NodeId),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedKey {
    pub recipient_pub_key: [u8; 32],
    pub wrapped_dek: Vec<u8>,
}

/// Signed, hybrid-DEK encrypted chat message (v2).
///
/// The plaintext is encrypted ONCE with a fresh random 32-byte DEK using
/// ChaCha20-Poly1305 with canonical header AAD (`content_aad`), and the DEK is
/// wrapped per recipient using HKDF-SHA256 ECIES with `wrap_info`/`wrap_aad`.
///
/// Two Ed25519 signatures by `sender_pub_key` bind authenticity:
/// - `author_sig`: binds `(mesh_id, msg_id, sender_pub_key, channel, timestamp_ms, SHA-256(plaintext))`
///   and travels intact across history sync re-encryption so syncing peers cannot forge history.
/// - `envelope_sig`: binds `(mesh_id, msg_id, sender_pub_key, channel, timestamp_ms, nonce,
///   SHA-256(ciphertext), author_sig)` and is verified BEFORE any DH or decryption on live traffic.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub msg_id: [u8; 16],
    pub sender_pub_key: [u8; 32],
    pub channel: Channel,
    pub timestamp_ms: u64,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub wrapped_keys: Vec<WrappedKey>,
    pub author_sig: Vec<u8>,
    pub envelope_sig: Vec<u8>,
}

/// A historical broadcast/room message re-encrypted for a syncing requester
/// with a fresh DEK + header AAD while preserving the original author's `author_sig`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncedChatMessage {
    pub msg_id: [u8; 16],
    pub sender_pub_key: [u8; 32],
    pub channel: Channel,
    pub timestamp_ms: u64,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub wrapped_dek: Vec<u8>,
    pub author_sig: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct DecryptedChatMessage {
    pub msg_id: [u8; 16],
    pub sender_pub_key: [u8; 32],
    pub sender_node_id: Option<NodeId>,
    pub channel: Channel,
    pub timestamp_ms: u64,
    pub plaintext: Vec<u8>,
    pub author_sig: Option<[u8; 64]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ChatWireMessage {
    Chat(ChatMessage),
    SyncRequest {
        after_ms: u64,
        limit: u16,
        requester_pub_key: [u8; 32],
        target_node_id: NodeId,
    },
    SyncResponse {
        messages: Vec<SyncedChatMessage>,
        has_more: bool,
        next_after_ms: u64,
    },
    /// Best-effort point-to-point acknowledgment that a direct message was decrypted.
    DeliveryAck {
        msg_id: [u8; 16],
    },
    /// Ephemeral typing indicator (never persisted or gossiped via Scuttlebutt).
    Typing {
        channel: Channel,
    },
}

/// Validate a `Channel::Room` name: non-empty, <= 64 UTF-8 bytes, no control chars or whitespace.
pub fn validate_room_name(room: &str) -> bool {
    !room.is_empty()
        && room.len() <= MAX_ROOM_NAME_LEN
        && !room.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// Unambiguous, deterministic, length-prefixed big-endian encoding of [`Channel`].
pub fn canonical_channel_bytes(channel: &Channel) -> Vec<u8> {
    match channel {
        Channel::Broadcast => vec![0u8],
        Channel::Room(name) => {
            let mut out = Vec::with_capacity(1 + 4 + name.len());
            out.push(1u8);
            out.extend_from_slice(&(name.len() as u32).to_be_bytes());
            out.extend_from_slice(name.as_bytes());
            out
        }
        Channel::Direct(node_id) => {
            let mut out = Vec::with_capacity(1 + 32);
            out.push(2u8);
            out.extend_from_slice(node_id.as_bytes());
            out
        }
    }
}

/// Domain-separated HKDF info label for wrapping chat DEKs.
pub fn wrap_info() -> &'static [u8] {
    b"mesh-chat-dek-wrap-v2"
}

/// Canonical AAD for wrapping/unwrapping a message DEK for `recipient_pub_key`.
pub fn wrap_aad(
    mesh_id: &[u8; 32],
    msg_id: &[u8; 16],
    sender_pub_key: &[u8; 32],
    recipient_pub_key: &[u8; 32],
) -> Vec<u8> {
    const PREFIX: &[u8] = b"mesh-chat-wrap-v2:";
    let mut out = Vec::with_capacity(PREFIX.len() + 32 + 16 + 32 + 32);
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(mesh_id);
    out.extend_from_slice(msg_id);
    out.extend_from_slice(sender_pub_key);
    out.extend_from_slice(recipient_pub_key);
    out
}

/// Canonical AAD for AEAD encryption/decryption of the chat message content.
pub fn content_aad(
    mesh_id: &[u8; 32],
    msg_id: &[u8; 16],
    sender_pub_key: &[u8; 32],
    channel: &Channel,
    timestamp_ms: u64,
) -> Vec<u8> {
    const PREFIX: &[u8] = b"mesh-chat-content-v2:";
    let chan = canonical_channel_bytes(channel);
    let mut out = Vec::with_capacity(PREFIX.len() + 32 + 16 + 32 + chan.len() + 8);
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(mesh_id);
    out.extend_from_slice(msg_id);
    out.extend_from_slice(sender_pub_key);
    out.extend_from_slice(&chan);
    out.extend_from_slice(&timestamp_ms.to_be_bytes());
    out
}

/// Canonical signing payload for `author_sig`:
/// `b"mesh-chat-author-v2:" || mesh_id || msg_id || sender_pub_key || canonical(channel) || timestamp_ms || SHA-256(plaintext)`.
pub fn author_signing_bytes(
    mesh_id: &[u8; 32],
    msg_id: &[u8; 16],
    sender_pub_key: &[u8; 32],
    channel: &Channel,
    timestamp_ms: u64,
    plaintext: &[u8],
) -> Vec<u8> {
    const PREFIX: &[u8] = b"mesh-chat-author-v2:";
    let chan = canonical_channel_bytes(channel);
    let pt_hash = Sha256::digest(plaintext);
    let mut out = Vec::with_capacity(PREFIX.len() + 32 + 16 + 32 + chan.len() + 8 + 32);
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(mesh_id);
    out.extend_from_slice(msg_id);
    out.extend_from_slice(sender_pub_key);
    out.extend_from_slice(&chan);
    out.extend_from_slice(&timestamp_ms.to_be_bytes());
    out.extend_from_slice(&pt_hash);
    out
}

/// Canonical signing payload for `envelope_sig`:
/// `b"mesh-chat-env-v2:" || mesh_id || msg_id || sender_pub_key || canonical(channel) || timestamp_ms || nonce || SHA-256(ciphertext) || len(author_sig) || author_sig`.
#[allow(clippy::too_many_arguments)]
pub fn envelope_signing_bytes(
    mesh_id: &[u8; 32],
    msg_id: &[u8; 16],
    sender_pub_key: &[u8; 32],
    channel: &Channel,
    timestamp_ms: u64,
    nonce: &[u8; 12],
    ciphertext: &[u8],
    author_sig: &[u8],
) -> Vec<u8> {
    const PREFIX: &[u8] = b"mesh-chat-env-v2:";
    let chan = canonical_channel_bytes(channel);
    let ct_hash = Sha256::digest(ciphertext);
    let mut out = Vec::with_capacity(
        PREFIX.len() + 32 + 16 + 32 + chan.len() + 8 + 12 + 32 + 4 + author_sig.len(),
    );
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(mesh_id);
    out.extend_from_slice(msg_id);
    out.extend_from_slice(sender_pub_key);
    out.extend_from_slice(&chan);
    out.extend_from_slice(&timestamp_ms.to_be_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct_hash);
    out.extend_from_slice(&(author_sig.len() as u32).to_be_bytes());
    out.extend_from_slice(author_sig);
    out
}

impl ChatMessage {
    pub fn to_plumtree_payload(&self) -> Result<Vec<u8>, bincode::Error> {
        encode_wire_payload(&ChatWireMessage::Chat(self.clone()))
    }

    pub fn from_plumtree_payload(data: &[u8]) -> Option<Self> {
        match parse_wire_payload(data)? {
            ChatWireMessage::Chat(msg) => Some(msg),
            _ => None,
        }
    }
}

pub fn encode_wire_payload(msg: &ChatWireMessage) -> Result<Vec<u8>, bincode::Error> {
    let encoded = bincode::serialize(msg)?;
    let mut data = Vec::with_capacity(1 + encoded.len());
    data.push(CHAT_MAGIC);
    data.extend_from_slice(&encoded);
    Ok(data)
}

pub fn parse_wire_payload(data: &[u8]) -> Option<ChatWireMessage> {
    if data.first() != Some(&CHAT_MAGIC) {
        return None;
    }
    use bincode::Options;
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .with_limit(crate::protocol::codec::MAX_FRAME_LEN as u64)
        .deserialize(&data[1..])
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_channel_encoding_is_distinct_and_deterministic() {
        let id = NodeId::random();
        let b = canonical_channel_bytes(&Channel::Broadcast);
        let r1 = canonical_channel_bytes(&Channel::Room("ops".into()));
        let r2 = canonical_channel_bytes(&Channel::Room("ops2".into()));
        let d = canonical_channel_bytes(&Channel::Direct(id));

        assert_eq!(b, canonical_channel_bytes(&Channel::Broadcast));
        assert_ne!(b, r1);
        assert_ne!(r1, r2);
        assert_ne!(b, d);
        assert_ne!(r1, d);
    }

    #[test]
    fn validate_room_name_enforces_bounds_and_chars() {
        assert!(validate_room_name("ops"));
        assert!(validate_room_name("team-alpha_1"));
        assert!(validate_room_name(&"a".repeat(MAX_ROOM_NAME_LEN)));
        assert!(!validate_room_name(""));
        assert!(!validate_room_name(&"a".repeat(MAX_ROOM_NAME_LEN + 1)));
        assert!(!validate_room_name("has space"));
        assert!(!validate_room_name("has\nnewline"));
        assert!(!validate_room_name("ctrl\x07bell"));
    }

    #[test]
    fn canonical_aad_and_signing_bytes_distinguish_fields() {
        let mesh = [1u8; 32];
        let msg_id = [2u8; 16];
        let sender = [3u8; 32];
        let recipient = [4u8; 32];
        let nonce = [5u8; 12];
        let sig = [6u8; 64];

        let aad_b = content_aad(&mesh, &msg_id, &sender, &Channel::Broadcast, 100);
        let aad_r = content_aad(&mesh, &msg_id, &sender, &Channel::Room("ops".into()), 100);
        let aad_t = content_aad(&mesh, &msg_id, &sender, &Channel::Broadcast, 101);
        assert_ne!(aad_b, aad_r);
        assert_ne!(aad_b, aad_t);

        let w1 = wrap_aad(&mesh, &msg_id, &sender, &recipient);
        let w2 = wrap_aad(&mesh, &msg_id, &recipient, &sender);
        assert_ne!(w1, w2);

        let a1 = author_signing_bytes(&mesh, &msg_id, &sender, &Channel::Broadcast, 100, b"hi");
        let a2 = author_signing_bytes(&mesh, &msg_id, &sender, &Channel::Broadcast, 100, b"bye");
        assert_ne!(a1, a2);

        let e1 = envelope_signing_bytes(
            &mesh,
            &msg_id,
            &sender,
            &Channel::Broadcast,
            100,
            &nonce,
            b"ct1",
            &sig,
        );
        let e2 = envelope_signing_bytes(
            &mesh,
            &msg_id,
            &sender,
            &Channel::Broadcast,
            100,
            &nonce,
            b"ct2",
            &sig,
        );
        assert_ne!(e1, e2);
    }
}
