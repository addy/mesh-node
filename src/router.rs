use tokio::sync::mpsc;
use tracing::warn;

use crate::identity::NodeId;
use crate::protocol::messages::Message;

/// Inbound message from a TCP connection: (sender_node_id, message).
pub type InboundMessage = (NodeId, Message);

/// Stateless message router that demuxes TCP messages to actor channels.
///
/// Uses `try_send` (non-blocking) so a slow actor doesn't block TCP reads.
/// All protocols are designed to tolerate message loss.
pub struct MessageRouter {
    membership_tx: mpsc::Sender<InboundMessage>,
    plumtree_tx: mpsc::Sender<InboundMessage>,
    topology_tx: mpsc::Sender<InboundMessage>,
}

impl MessageRouter {
    pub fn new(
        membership_tx: mpsc::Sender<InboundMessage>,
        plumtree_tx: mpsc::Sender<InboundMessage>,
        topology_tx: mpsc::Sender<InboundMessage>,
    ) -> Self {
        Self {
            membership_tx,
            plumtree_tx,
            topology_tx,
        }
    }

    /// Route a single message to the correct actor.
    pub fn route(&self, from: NodeId, msg: Message) {
        match &msg {
            Message::ScuttlebuttDigest { .. } | Message::ScuttlebuttDelta { .. } => {
                if self.membership_tx.try_send((from, msg)).is_err() {
                    warn!("Membership actor channel full, dropping message from {from}");
                }
            }

            Message::Gossip { .. }
            | Message::IHave { .. }
            | Message::Graft { .. }
            | Message::Prune { .. } => {
                if self.plumtree_tx.try_send((from, msg)).is_err() {
                    warn!("Plumtree actor channel full, dropping message from {from}");
                }
            }

            // Leave goes to membership too: it resets the leaver's phi history.
            Message::Leave { .. } => {
                if self.membership_tx.try_send((from, msg.clone())).is_err() {
                    warn!("Membership actor channel full, dropping message from {from}");
                }
                if self.topology_tx.try_send((from, msg)).is_err() {
                    warn!("Topology actor channel full, dropping message from {from}");
                }
            }

            Message::ConnectRequest { .. }
            | Message::ConnectAccept { .. }
            | Message::ConnectReject { .. } => {
                if self.topology_tx.try_send((from, msg)).is_err() {
                    warn!("Topology actor channel full, dropping message from {from}");
                }
            }
        }
    }

    /// Spawn a task that reads from the incoming TCP channel and routes messages.
    pub fn spawn(self, mut incoming_rx: mpsc::Receiver<InboundMessage>) {
        tokio::spawn(async move {
            while let Some((from, msg)) = incoming_rx.recv().await {
                self.route(from, msg);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::messages::MessageId;

    fn nid() -> NodeId {
        NodeId::random()
    }

    #[test]
    fn routes_scuttlebutt_to_membership() {
        let (membership_tx, mut membership_rx) = mpsc::channel(16);
        let (plumtree_tx, _plumtree_rx) = mpsc::channel(16);
        let (topology_tx, _topology_rx) = mpsc::channel(16);

        let router = MessageRouter::new(membership_tx, plumtree_tx, topology_tx);
        let from = nid();

        router.route(
            from,
            Message::ScuttlebuttDigest {
                from,
                digests: vec![],
            },
        );

        let msg = membership_rx.try_recv().unwrap();
        assert_eq!(msg.0, from);
        assert!(matches!(msg.1, Message::ScuttlebuttDigest { .. }));
    }

    #[test]
    fn routes_gossip_to_plumtree() {
        let (membership_tx, _) = mpsc::channel(16);
        let (plumtree_tx, mut plumtree_rx) = mpsc::channel(16);
        let (topology_tx, _) = mpsc::channel(16);

        let router = MessageRouter::new(membership_tx, plumtree_tx, topology_tx);
        let from = nid();

        router.route(
            from,
            Message::Gossip {
                message_id: MessageId::new(),
                from,
                origin: from,
                payload: b"test".to_vec(),
            },
        );

        let msg = plumtree_rx.try_recv().unwrap();
        assert!(matches!(msg.1, Message::Gossip { .. }));
    }

    #[test]
    fn routes_ihave_to_plumtree() {
        let (membership_tx, _) = mpsc::channel(16);
        let (plumtree_tx, mut plumtree_rx) = mpsc::channel(16);
        let (topology_tx, _) = mpsc::channel(16);

        let router = MessageRouter::new(membership_tx, plumtree_tx, topology_tx);
        let from = nid();

        router.route(
            from,
            Message::IHave {
                message_id: MessageId::new(),
                from,
            },
        );

        let msg = plumtree_rx.try_recv().unwrap();
        assert!(matches!(msg.1, Message::IHave { .. }));
    }

    #[test]
    fn routes_graft_to_plumtree() {
        let (membership_tx, _) = mpsc::channel(16);
        let (plumtree_tx, mut plumtree_rx) = mpsc::channel(16);
        let (topology_tx, _) = mpsc::channel(16);

        let router = MessageRouter::new(membership_tx, plumtree_tx, topology_tx);
        let from = nid();

        router.route(
            from,
            Message::Graft {
                message_id: MessageId::new(),
                from,
            },
        );

        let msg = plumtree_rx.try_recv().unwrap();
        assert!(matches!(msg.1, Message::Graft { .. }));
    }

    #[test]
    fn routes_prune_to_plumtree() {
        let (membership_tx, _) = mpsc::channel(16);
        let (plumtree_tx, mut plumtree_rx) = mpsc::channel(16);
        let (topology_tx, _) = mpsc::channel(16);

        let router = MessageRouter::new(membership_tx, plumtree_tx, topology_tx);
        let from = nid();

        router.route(from, Message::Prune { from });

        let msg = plumtree_rx.try_recv().unwrap();
        assert!(matches!(msg.1, Message::Prune { .. }));
    }

    #[test]
    fn routes_connect_to_topology() {
        let (membership_tx, _) = mpsc::channel(16);
        let (plumtree_tx, _) = mpsc::channel(16);
        let (topology_tx, mut topology_rx) = mpsc::channel(16);

        let router = MessageRouter::new(membership_tx, plumtree_tx, topology_tx);
        let from = nid();
        let info = crate::identity::NodeInfo { id: from };

        router.route(from, Message::ConnectRequest { from: info });

        let msg = topology_rx.try_recv().unwrap();
        assert!(matches!(msg.1, Message::ConnectRequest { .. }));
    }

    #[test]
    fn routes_leave_to_topology_and_membership() {
        let (membership_tx, mut membership_rx) = mpsc::channel(16);
        let (plumtree_tx, _) = mpsc::channel(16);
        let (topology_tx, mut topology_rx) = mpsc::channel(16);

        let router = MessageRouter::new(membership_tx, plumtree_tx, topology_tx);
        let from = nid();

        router.route(from, Message::Leave { id: from });

        let msg = topology_rx.try_recv().unwrap();
        assert!(matches!(msg.1, Message::Leave { .. }));
        let msg = membership_rx.try_recv().unwrap();
        assert!(matches!(msg.1, Message::Leave { .. }));
    }

    #[test]
    fn full_channel_does_not_panic() {
        // Channel capacity 1
        let (membership_tx, _membership_rx) = mpsc::channel(1);
        let (plumtree_tx, _plumtree_rx) = mpsc::channel(1);
        let (topology_tx, _topology_rx) = mpsc::channel(1);

        let router = MessageRouter::new(membership_tx, plumtree_tx, topology_tx);
        let from = nid();

        // Fill the channel
        router.route(
            from,
            Message::ScuttlebuttDigest {
                from,
                digests: vec![],
            },
        );
        // This should drop gracefully, not panic
        router.route(
            from,
            Message::ScuttlebuttDigest {
                from,
                digests: vec![],
            },
        );
    }
}
