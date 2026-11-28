use std::fmt;

use serde::{Deserialize, Serialize};

use crate::identity::{NodeId, NodeInfo};
use crate::invitation::TrustRecord;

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

impl fmt::Display for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0[..4] {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// Structured reason why a peer rejected a `ConnectRequest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RejectReason {
    NoInvitation,
    AwaitingApproval,
    KeyRevoked,
    AtMaxDegree,
    InvalidJoinToken,
    Other(String),
}

impl fmt::Display for RejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RejectReason::NoInvitation => f.write_str("no invitation"),
            RejectReason::AwaitingApproval => f.write_str("awaiting host approval"),
            RejectReason::KeyRevoked => f.write_str("key revoked"),
            RejectReason::AtMaxDegree => f.write_str("peer at max degree"),
            RejectReason::InvalidJoinToken => f.write_str("invalid or expired join token"),
            RejectReason::Other(msg) => f.write_str(msg),
        }
    }
}

/// An Ed25519-signed Scuttlebutt KV entry authored by `node`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedScuttlebuttEntry {
    pub node: NodeId,
    pub key: String,
    pub value: Vec<u8>,
    pub version: u64,
    pub signature: Vec<u8>,
}

/// Wire protocol message enum (`mesh-node/2`).
///
/// All variants travel over the per-peer iroh QUIC bi-stream (bincode, length
/// prefixed). Peer discovery and addressing are handled by iroh itself, so there
/// are no discovery messages on the wire.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Message {
    // ── Scuttlebutt anti-entropy & durable trust sync ────────────────
    /// Digest: for each known node, the max version per key, plus known trust record IDs.
    ScuttlebuttDigest {
        from: NodeId,
        /// Vec of (node_id, vec of (key, version))
        digests: Vec<(NodeId, Vec<(String, u64)>)>,
        /// Content-addressed IDs of verified trust records held by `from`.
        trust_ids: Vec<[u8; 32]>,
    },
    /// Delta: signed KV entries and trust records the receiver is missing or behind on.
    ScuttlebuttDelta {
        from: NodeId,
        deltas: Vec<SignedScuttlebuttEntry>,
        trust_records: Vec<TrustRecord>,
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

    // ── Point-to-point direct payload ────────────────────────────────
    /// Point-to-point payload routed directly without Plumtree caching or forwarding.
    Direct {
        from: NodeId,
        payload: Vec<u8>,
    },

    // ── Topology management ──────────────────────────────────────────
    ConnectRequest {
        from: NodeInfo,
        nick: Option<String>,
        join_token: Option<[u8; 32]>,
    },
    ConnectAccept {
        from: NodeInfo,
    },
    ConnectReject {
        from: NodeId,
        reason: RejectReason,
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
    use crate::crypto::Keypair;
    use crate::invitation::{create_invitation, Role};

    #[test]
    fn roundtrip_scuttlebutt_digest() {
        let msg = Message::ScuttlebuttDigest {
            from: NodeId::random(),
            digests: vec![(NodeId::random(), vec![("heartbeat".to_string(), 42)])],
            trust_ids: vec![[0xAA; 32]],
        };
        let encoded = msg.encode().unwrap();
        let decoded = Message::decode(&encoded).unwrap();
        match decoded {
            Message::ScuttlebuttDigest {
                digests, trust_ids, ..
            } => {
                assert_eq!(digests.len(), 1);
                assert_eq!(digests[0].1[0].1, 42);
                assert_eq!(trust_ids, vec![[0xAA; 32]]);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn roundtrip_scuttlebutt_delta() {
        let sponsor = Keypair::generate();
        let invitee = Keypair::generate();
        let inv = create_invitation(
            &sponsor,
            sponsor.pub_key_bytes(),
            invitee.pub_key_bytes(),
            Role::Member,
            1_000,
            None,
        );
        let msg = Message::ScuttlebuttDelta {
            from: NodeId::random(),
            deltas: vec![SignedScuttlebuttEntry {
                node: NodeId::random(),
                key: "nick".to_string(),
                value: b"alice".to_vec(),
                version: 1,
                signature: vec![0u8; 64],
            }],
            trust_records: vec![TrustRecord::Invitation(inv.clone())],
        };
        let encoded = msg.encode().unwrap();
        let decoded = Message::decode(&encoded).unwrap();
        match decoded {
            Message::ScuttlebuttDelta {
                deltas,
                trust_records,
                ..
            } => {
                assert_eq!(deltas.len(), 1);
                assert_eq!(deltas[0].key, "nick");
                assert_eq!(trust_records, vec![TrustRecord::Invitation(inv)]);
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
    fn roundtrip_direct() {
        let from = NodeId::random();
        let msg = Message::Direct {
            from,
            payload: b"point-to-point".to_vec(),
        };
        let encoded = msg.encode().unwrap();
        let decoded = Message::decode(&encoded).unwrap();
        match decoded {
            Message::Direct {
                from: d_from,
                payload,
            } => {
                assert_eq!(d_from, from);
                assert_eq!(payload, b"point-to-point");
            }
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
    fn roundtrip_connect_request_and_reject() {
        let info = NodeInfo {
            id: NodeId::random(),
        };
        let msg = Message::ConnectRequest {
            from: info.clone(),
            nick: Some("bob".into()),
            join_token: Some([0x42; 32]),
        };
        let encoded = msg.encode().unwrap();
        let decoded = Message::decode(&encoded).unwrap();
        match decoded {
            Message::ConnectRequest {
                from,
                nick,
                join_token,
            } => {
                assert_eq!(from, info);
                assert_eq!(nick.as_deref(), Some("bob"));
                assert_eq!(join_token, Some([0x42; 32]));
            }
            _ => panic!("wrong variant"),
        }

        let rej = Message::ConnectReject {
            from: info.id,
            reason: RejectReason::KeyRevoked,
        };
        let encoded = rej.encode().unwrap();
        let decoded = Message::decode(&encoded).unwrap();
        match decoded {
            Message::ConnectReject { from, reason } => {
                assert_eq!(from, info.id);
                assert_eq!(reason, RejectReason::KeyRevoked);
                assert_eq!(reason.to_string(), "key revoked");
            }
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
