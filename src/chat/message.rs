use crate::identity::NodeId;
use serde::{Deserialize, Serialize};

pub const CHAT_MAGIC: u8 = 0xC4;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Channel {
    Broadcast,
    Direct(NodeId),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub sender_pub_key: [u8; 32],
    pub channel: Channel,
    pub timestamp_ms: u64,
    pub envelopes: Vec<EncryptedEnvelope>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub recipient_pub_key: [u8; 32],
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct DecryptedChatMessage {
    pub sender_pub_key: [u8; 32],
    pub sender_node_id: Option<NodeId>,
    pub channel: Channel,
    pub timestamp_ms: u64,
    pub plaintext: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ChatWireMessage {
    Chat(ChatMessage),
    SyncRequest {
        after_ms: u64,
        requester_pub_key: [u8; 32],
        target_node_id: NodeId,
    },
    SyncResponse {
        messages: Vec<ChatMessage>,
    },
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
