use crate::identity::{NodeId, NodeInfo};
use serde::{Deserialize, Serialize};

/// Unique identifier for a broadcast message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MessageId([u8; 16]);

impl MessageId {
    pub fn new() -> Self {
        Self(rand::random())
    }
}

impl Default for MessageId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for MessageId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for b in &self.0[..4] {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// Wire protocol message enum.
///
/// All variants travel over the per-peer iroh QUIC bi-stream (bincode, length
/// prefixed). Peer discovery and addressing are handled by iroh itself, so there
/// are no discovery messages on the wire.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Message {
    // ── Scuttlebutt anti-entropy ─────────────────────────────────────
    /// Digest: for each known node, the max version per key.
    ScuttlebuttDigest {
        from: NodeId,
        /// Vec of (node_id, vec of (key, version))
        digests: Vec<(NodeId, Vec<(String, u64)>)>,
    },
    /// Delta: entries the receiver is missing or behind on.
    ScuttlebuttDelta {
        from: NodeId,
        /// Vec of (node_id, key, value, version)
        deltas: Vec<(NodeId, String, Vec<u8>, u64)>,
    },

    // ── Plumtree epidemic broadcast ──────────────────────────────────
    /// Full broadcast message (eager push).
    Gossip {
        message_id: MessageId,
        from: NodeId,
        origin: NodeId,
        payload: Vec<u8>,
    },
    /// Lazy notification that a message exists.
    IHave {
        message_id: MessageId,
        from: NodeId,
    },
    /// Request to receive a missing message and be promoted to eager.
    Graft {
        message_id: MessageId,
        from: NodeId,
    },
    /// Demote sender to lazy peer.
    Prune {
        from: NodeId,
    },

    // ── Topology management ──────────────────────────────────────────
    ConnectRequest {
        from: NodeInfo,
    },
    ConnectAccept {
        from: NodeInfo,
    },
    ConnectReject {
        from: NodeId,
        reason: String,
    },

    // ── Lifecycle ────────────────────────────────────────────────────
    Leave {
        id: NodeId,
    },
}

impl Message {
    pub fn encode(&self) -> Result<Vec<u8>, Box<bincode::ErrorKind>> {
        bincode::serialize(self)
    }

    pub fn decode(data: &[u8]) -> Result<Self, Box<bincode::ErrorKind>> {
        use bincode::Options;
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .reject_trailing_bytes()
            .with_limit(crate::protocol::codec::MAX_FRAME_LEN as u64)
            .deserialize(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_scuttlebutt_digest() {
        let msg = Message::ScuttlebuttDigest {
            from: NodeId::random(),
            digests: vec![(
                NodeId::random(),
                vec![("heartbeat".to_string(), 42)],
            )],
        };
        let encoded = msg.encode().unwrap();
        let decoded = Message::decode(&encoded).unwrap();
        match decoded {
            Message::ScuttlebuttDigest { digests, .. } => {
                assert_eq!(digests.len(), 1);
                assert_eq!(digests[0].1[0].1, 42);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn roundtrip_scuttlebutt_delta() {
        let msg = Message::ScuttlebuttDelta {
            from: NodeId::random(),
            deltas: vec![(
                NodeId::random(),
                "nick".to_string(),
                b"alice".to_vec(),
                1,
            )],
        };
        let encoded = msg.encode().unwrap();
        let decoded = Message::decode(&encoded).unwrap();
        match decoded {
            Message::ScuttlebuttDelta { deltas, .. } => {
                assert_eq!(deltas.len(), 1);
                assert_eq!(deltas[0].1, "nick");
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn roundtrip_gossip() {
        let msg = Message::Gossip {
            message_id: MessageId::new(),
            from: NodeId::random(),
            origin: NodeId::random(),
            payload: b"hello mesh".to_vec(),
        };
        let encoded = msg.encode().unwrap();
        let decoded = Message::decode(&encoded).unwrap();
        match decoded {
            Message::Gossip { payload, .. } => assert_eq!(payload, b"hello mesh"),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn roundtrip_ihave() {
        let mid = MessageId::new();
        let msg = Message::IHave {
            message_id: mid,
            from: NodeId::random(),
        };
        let encoded = msg.encode().unwrap();
        let decoded = Message::decode(&encoded).unwrap();
        match decoded {
            Message::IHave { message_id, .. } => assert_eq!(message_id, mid),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn roundtrip_graft() {
        let mid = MessageId::new();
        let msg = Message::Graft {
            message_id: mid,
            from: NodeId::random(),
        };
        let encoded = msg.encode().unwrap();
        let decoded = Message::decode(&encoded).unwrap();
        match decoded {
            Message::Graft { message_id, .. } => assert_eq!(message_id, mid),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn roundtrip_prune() {
        let nid = NodeId::random();
        let msg = Message::Prune { from: nid };
        let encoded = msg.encode().unwrap();
        let decoded = Message::decode(&encoded).unwrap();
        match decoded {
            Message::Prune { from } => assert_eq!(from, nid),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn roundtrip_connect_request() {
        let info = NodeInfo {
            id: NodeId::random(),
        };
        let msg = Message::ConnectRequest { from: info.clone() };
        let encoded = msg.encode().unwrap();
        let decoded = Message::decode(&encoded).unwrap();
        match decoded {
            Message::ConnectRequest { from } => assert_eq!(from, info),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn roundtrip_leave() {
        let nid = NodeId::random();
        let msg = Message::Leave { id: nid };
        let encoded = msg.encode().unwrap();
        let decoded = Message::decode(&encoded).unwrap();
        match decoded {
            Message::Leave { id } => assert_eq!(id, nid),
            _ => panic!("wrong variant"),
        }
    }
}
