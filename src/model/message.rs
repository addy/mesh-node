use super::types::{Delta, ModelMessageId, ModelNodeId, NodeDigest, Payload};

/// Model-safe wire protocol message enum.
///
/// Mirrors production `Message` with model-safe types.
/// Discovery messages are omitted (hardcoded initial topology).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ModelMsg {
    // ── Scuttlebutt anti-entropy ────────────────────────────────────
    ScuttlebuttDigest {
        from: ModelNodeId,
        digests: Vec<NodeDigest>,
    },
    ScuttlebuttDelta {
        from: ModelNodeId,
        deltas: Vec<Delta>,
    },

    // ── Plumtree epidemic broadcast ─────────────────────────────────
    Gossip {
        message_id: ModelMessageId,
        from: ModelNodeId,
        origin: ModelNodeId,
        payload: Payload,
    },
    IHave {
        message_id: ModelMessageId,
        from: ModelNodeId,
    },
    Graft {
        message_id: ModelMessageId,
        from: ModelNodeId,
    },
    Prune {
        from: ModelNodeId,
    },

    // ── Topology management ─────────────────────────────────────────
    ConnectRequest {
        from: ModelNodeId,
    },
    ConnectAccept {
        from: ModelNodeId,
    },
    ConnectReject {
        from: ModelNodeId,
    },

    // ── Lifecycle ───────────────────────────────────────────────────
    Leave {
        id: ModelNodeId,
    },
}
