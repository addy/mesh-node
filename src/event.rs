use crate::chat::message::Channel;
use crate::identity::NodeId;

/// Events emitted by the mesh for consumers.
#[derive(Debug, Clone)]
pub enum MeshEvent {
    /// A new node appeared in the Scuttlebutt state.
    NodeJoined(NodeId),
    /// A node gracefully left the mesh.
    NodeLeft(NodeId),
    /// Phi accrual detector declared a node dead.
    NodeDied(NodeId),
    /// A direct TCP connection was established with a peer.
    ConnectionEstablished(NodeId),
    /// A direct TCP connection was lost.
    ConnectionLost(NodeId),
    /// A Plumtree broadcast message was received.
    BroadcastReceived {
        from: NodeId,
        origin: NodeId,
        payload: Vec<u8>,
    },
    /// Membership state changed (join/leave/death).
    MembershipChanged,
    /// Topology rebalancing started.
    GraphRebalancing,
    /// Topology is balanced.
    GraphBalanced,
    /// All connections lost.
    Disconnected,
    /// Recovery mode entered.
    Recovering,
    /// An encrypted chat message was received and decrypted.
    ChatMessageReceived {
        sender_pub_key: [u8; 32],
        sender_node_id: Option<NodeId>,
        channel: Channel,
        plaintext: Vec<u8>,
        timestamp_ms: u64,
    },
}
