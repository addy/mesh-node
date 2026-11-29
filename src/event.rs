use std::path::PathBuf;

use crate::chat::message::Channel;
use crate::identity::NodeId;
use crate::protocol::messages::RejectReason;

/// Events emitted by the mesh for consumers.
#[derive(Debug, Clone)]
pub enum MeshEvent {
    /// A new node appeared in the Scuttlebutt state.
    NodeJoined(NodeId),
    /// A node gracefully left the mesh.
    NodeLeft(NodeId),
    /// Phi accrual detector declared a node dead.
    NodeDied(NodeId),
    /// A direct QUIC connection was established with a peer.
    ConnectionEstablished(NodeId),
    /// A direct QUIC connection was lost.
    ConnectionLost(NodeId),
    /// A Plumtree broadcast message was received.
    BroadcastReceived {
        from: NodeId,
        origin: NodeId,
        payload: Vec<u8>,
    },
    /// A point-to-point non-chat direct message was received.
    DirectMessageReceived {
        from: NodeId,
        payload: Vec<u8>,
    },
    /// Membership state changed (join/leave/death/revocation).
    MembershipChanged,
    /// Topology rebalancing started.
    GraphRebalancing,
    /// Topology is balanced.
    GraphBalanced,
    /// All connections lost.
    Disconnected,
    /// Recovery mode entered.
    Recovering,
    /// A peer's key was revoked and actively evicted from the mesh.
    PeerRevoked(NodeId),
    /// A peer executed a dual-signed planned identity key rotation (`old_peer` -> `new_peer`).
    KeyRotated {
        old_peer: NodeId,
        new_peer: NodeId,
    },
    /// An outbound connection attempt was explicitly rejected by the peer.
    ConnectionRejected {
        peer: NodeId,
        reason: RejectReason,
    },
    /// An uninvited peer knocked with a `ConnectRequest` while in invite-only mode.
    JoinRequested {
        peer: NodeId,
        nick: Option<String>,
    },
    /// Dialing a seed peer failed (emitted on first failure or when the error changes).
    SeedDialFailed {
        peer: NodeId,
        reason: String,
    },
    /// An encrypted chat message was received, authenticated, and decrypted.
    ChatMessageReceived {
        msg_id: [u8; 16],
        sender_pub_key: [u8; 32],
        sender_node_id: Option<NodeId>,
        channel: Channel,
        plaintext: Vec<u8>,
        timestamp_ms: u64,
        author_sig: [u8; 64],
    },
    /// A direct chat message was decrypted and acknowledged by the recipient.
    MessageDelivered {
        peer: NodeId,
        msg_id: [u8; 16],
    },
    /// A peer indicated they are actively typing in a channel (ephemeral).
    PeerTyping {
        peer: NodeId,
        channel: Channel,
    },
    /// A peer offered a file for E2EE transfer over `mesh-node/file/1`.
    FileOfferReceived {
        transfer_id: [u8; 16],
        sender_pub_key: [u8; 32],
        sender_node_id: Option<NodeId>,
        channel: Channel,
        filename: String,
        size: u64,
        sha256: [u8; 32],
    },
    /// Throttled progress update for an active inbound file transfer.
    FileTransferProgress {
        transfer_id: [u8; 16],
        peer: NodeId,
        filename: String,
        bytes_done: u64,
        total_bytes: u64,
    },
    /// An inbound file transfer completed and passed SHA-256 verification.
    FileTransferCompleted {
        transfer_id: [u8; 16],
        peer: NodeId,
        filename: String,
        path: PathBuf,
        bytes: u64,
    },
    /// An inbound file transfer failed (rejected, disconnected, tampered, or I/O error).
    FileTransferFailed {
        transfer_id: [u8; 16],
        peer: NodeId,
        filename: String,
        reason: String,
    },
}
