use std::sync::Arc;

use tokio::sync::mpsc;
use tracing::warn;

use crate::identity::NodeId;
use crate::protocol::messages::Message;
use crate::transport::iroh::{IrohTransport, TransportFrame};

/// Inbound message from a QUIC connection: (authenticated_sender_node_id, message).
pub type InboundMessage = (NodeId, Message);

/// Extracts the single-hop sender identity claimed in the wire message payload.
fn wire_sender(msg: &Message) -> NodeId {
    match msg {
        Message::ScuttlebuttDigest { from, .. }
        | Message::ScuttlebuttDelta { from, .. }
        | Message::Gossip { from, .. }
        | Message::IHave { from, .. }
        | Message::Graft { from, .. }
        | Message::Prune { from }
        | Message::Direct { from, .. }
        | Message::ConnectReject { from, .. } => *from,
        Message::ConnectRequest { from, .. } | Message::ConnectAccept { from } => from.id,
        Message::Leave { id } => *id,
    }
}

/// Message router that enforces sender authentication and transport admission
/// before demuxing inbound messages to actor channels.
///
/// Uses `try_send` (non-blocking) so a slow actor doesn't block transport reads.
pub struct MessageRouter {
    membership_tx: mpsc::Sender<InboundMessage>,
    plumtree_tx: mpsc::Sender<InboundMessage>,
    topology_tx: mpsc::Sender<InboundMessage>,
    direct_tx: mpsc::Sender<(NodeId, Vec<u8>)>,
    transport: Arc<IrohTransport>,
}

impl MessageRouter {
    pub fn new(
        membership_tx: mpsc::Sender<InboundMessage>,
        plumtree_tx: mpsc::Sender<InboundMessage>,
        topology_tx: mpsc::Sender<InboundMessage>,
        direct_tx: mpsc::Sender<(NodeId, Vec<u8>)>,
        transport: Arc<IrohTransport>,
    ) -> Self {
        Self {
            membership_tx,
            plumtree_tx,
            topology_tx,
            direct_tx,
            transport,
        }
    }

    /// Route a single message to the correct actor after checking sender
    /// authentication (`wire_from == sender`) and admission status.
    pub async fn route(&self, sender: NodeId, msg: Message) {
        let admitted = self.transport.is_admitted(&sender).await;
        self.route_with_admission(sender, msg, admitted);
    }

    /// Route a transport frame using the admission snapshot taken at read time
    /// (preventing a race where a peer's final `Leave` is dropped when EOF
    /// removes the connection entry before the router wakes up).
    pub async fn route_frame(&self, sender: NodeId, msg: Message, admitted_at_read: bool) {
        let admitted = admitted_at_read || self.transport.is_admitted(&sender).await;
        self.route_with_admission(sender, msg, admitted);
    }

    fn route_with_admission(&self, sender: NodeId, msg: Message, admitted: bool) {
        let claimed = wire_sender(&msg);
        if claimed != sender {
            warn!(
                "Dropping spoofed message from authenticated peer {sender} claiming sender {claimed}"
            );
            return;
        }

        let is_handshake = matches!(
            msg,
            Message::ConnectRequest { .. }
                | Message::ConnectAccept { .. }
                | Message::ConnectReject { .. }
        );
        if !is_handshake && !admitted {
            warn!("Dropping non-handshake message from unadmitted peer {sender}");
            return;
        }

        match msg {
            Message::ScuttlebuttDigest { .. } | Message::ScuttlebuttDelta { .. } => {
                if self.membership_tx.try_send((sender, msg)).is_err() {
                    warn!("Membership actor channel full, dropping message from {sender}");
                }
            }

            Message::Gossip { .. }
            | Message::IHave { .. }
            | Message::Graft { .. }
            | Message::Prune { .. } => {
                if self.plumtree_tx.try_send((sender, msg)).is_err() {
                    warn!("Plumtree actor channel full, dropping message from {sender}");
                }
            }

            Message::Direct { payload, .. } => {
                if self.direct_tx.try_send((sender, payload)).is_err() {
                    warn!("Direct message channel full, dropping message from {sender}");
                }
            }

            // Leave goes to membership too: it resets the leaver's phi history.
            Message::Leave { .. } => {
                if self.membership_tx.try_send((sender, msg.clone())).is_err() {
                    warn!("Membership actor channel full, dropping message from {sender}");
                }
                if self.topology_tx.try_send((sender, msg)).is_err() {
                    warn!("Topology actor channel full, dropping message from {sender}");
                }
            }

            Message::ConnectRequest { .. }
            | Message::ConnectAccept { .. }
            | Message::ConnectReject { .. } => {
                if self.topology_tx.try_send((sender, msg)).is_err() {
                    warn!("Topology actor channel full, dropping message from {sender}");
                }
            }
        }
    }

    /// Spawn a task that reads from the incoming transport channel and routes messages.
    /// Exits promptly on `shutdown` so `Arc<IrohTransport>` is dropped cleanly.
    pub fn spawn(
        self,
        mut incoming_rx: mpsc::Receiver<TransportFrame>,
        shutdown: tokio_util::sync::CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    maybe = incoming_rx.recv() => match maybe {
                        Some((sender, msg, admitted_at_read)) => {
                            self.route_frame(sender, msg, admitted_at_read).await
                        }
                        None => break,
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AddressLookupMode, MeshConfig};
    use crate::protocol::messages::{MessageId, RejectReason};
    use iroh::{RelayMode, SecretKey};

    fn nid() -> NodeId {
        NodeId::random()
    }

    async fn test_transport() -> Arc<IrohTransport> {
        let cfg = MeshConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            relay_mode: RelayMode::Disabled,
            address_lookup: AddressLookupMode::None,
            enable_mdns: false,
            ..MeshConfig::default()
        };
        let (in_tx, _in_rx) = mpsc::channel(16);
        let (disc_tx, _disc_rx) = mpsc::channel(16);
        Arc::new(
            IrohTransport::new(SecretKey::generate(), &cfg, in_tx, disc_tx)
                .await
                .unwrap(),
        )
    }

    #[tokio::test]
    async fn routes_scuttlebutt_to_membership_when_admitted() {
        let transport = test_transport().await;
        let (membership_tx, mut membership_rx) = mpsc::channel(16);
        let (plumtree_tx, _plumtree_rx) = mpsc::channel(16);
        let (topology_tx, _topology_rx) = mpsc::channel(16);
        let (direct_tx, _direct_rx) = mpsc::channel(16);

        let router = MessageRouter::new(
            membership_tx,
            plumtree_tx,
            topology_tx,
            direct_tx,
            transport.clone(),
        );
        let from = nid();

        // Unadmitted peer must be blocked from routing Scuttlebutt.
        router.route_with_admission(
            from,
            Message::ScuttlebuttDigest {
                from,
                digests: vec![],
                trust_ids: vec![],
            },
            false,
        );
        assert!(membership_rx.try_recv().is_err());

        // Admitted peer routes normally.
        router.route_with_admission(
            from,
            Message::ScuttlebuttDigest {
                from,
                digests: vec![],
                trust_ids: vec![],
            },
            true,
        );
        let msg = membership_rx.try_recv().unwrap();
        assert_eq!(msg.0, from);
        assert!(matches!(msg.1, Message::ScuttlebuttDigest { .. }));

        transport.shutdown().await;
    }

    #[tokio::test]
    async fn routes_gossip_to_plumtree_when_admitted_and_blocks_unadmitted() {
        let transport = test_transport().await;
        let (membership_tx, _) = mpsc::channel(16);
        let (plumtree_tx, mut plumtree_rx) = mpsc::channel(16);
        let (topology_tx, _) = mpsc::channel(16);
        let (direct_tx, _) = mpsc::channel(16);

        let router = MessageRouter::new(
            membership_tx,
            plumtree_tx,
            topology_tx,
            direct_tx,
            transport.clone(),
        );
        let from = nid();

        // Unadmitted peer blocked.
        router
            .route(
                from,
                Message::Gossip {
                    message_id: MessageId::new(),
                    from,
                    origin: from,
                    payload: b"blocked".to_vec(),
                },
            )
            .await;
        assert!(plumtree_rx.try_recv().is_err());

        // Admitted peer allowed.
        router.route_with_admission(
            from,
            Message::Gossip {
                message_id: MessageId::new(),
                from,
                origin: from,
                payload: b"test".to_vec(),
            },
            true,
        );
        let msg = plumtree_rx.try_recv().unwrap();
        assert!(matches!(msg.1, Message::Gossip { .. }));

        transport.shutdown().await;
    }

    #[tokio::test]
    async fn routes_direct_to_direct_channel_only_when_admitted() {
        let transport = test_transport().await;
        let (membership_tx, _) = mpsc::channel(16);
        let (plumtree_tx, mut plumtree_rx) = mpsc::channel(16);
        let (topology_tx, _) = mpsc::channel(16);
        let (direct_tx, mut direct_rx) = mpsc::channel(16);

        let router = MessageRouter::new(
            membership_tx,
            plumtree_tx,
            topology_tx,
            direct_tx,
            transport.clone(),
        );
        let from = nid();

        // Unadmitted peer blocked.
        router.route_with_admission(
            from,
            Message::Direct {
                from,
                payload: b"nope".to_vec(),
            },
            false,
        );
        assert!(direct_rx.try_recv().is_err());

        // Admitted peer goes to direct_rx and NEVER to plumtree_rx.
        router.route_with_admission(
            from,
            Message::Direct {
                from,
                payload: b"secret".to_vec(),
            },
            true,
        );
        let (sender, payload) = direct_rx.try_recv().unwrap();
        assert_eq!(sender, from);
        assert_eq!(payload, b"secret");
        assert!(plumtree_rx.try_recv().is_err());

        transport.shutdown().await;
    }

    #[tokio::test]
    async fn drops_spoofed_sender_across_all_variants() {
        let transport = test_transport().await;
        let (membership_tx, mut membership_rx) = mpsc::channel(16);
        let (plumtree_tx, mut plumtree_rx) = mpsc::channel(16);
        let (topology_tx, mut topology_rx) = mpsc::channel(16);
        let (direct_tx, mut direct_rx) = mpsc::channel(16);

        let router = MessageRouter::new(
            membership_tx,
            plumtree_tx,
            topology_tx,
            direct_tx,
            transport.clone(),
        );
        let real_sender = nid();
        let spoofed = nid();

        let spoofed_msgs = vec![
            Message::ScuttlebuttDigest {
                from: spoofed,
                digests: vec![],
                trust_ids: vec![],
            },
            Message::ScuttlebuttDelta {
                from: spoofed,
                deltas: vec![],
                trust_records: vec![],
            },
            Message::Gossip {
                message_id: MessageId::new(),
                from: spoofed,
                origin: spoofed,
                payload: b"x".to_vec(),
            },
            Message::IHave {
                message_id: MessageId::new(),
                from: spoofed,
            },
            Message::Graft {
                message_id: MessageId::new(),
                from: spoofed,
            },
            Message::Prune { from: spoofed },
            Message::Direct {
                from: spoofed,
                payload: b"x".to_vec(),
            },
            Message::ConnectRequest {
                from: crate::identity::NodeInfo { id: spoofed },
                nick: None,
                join_token: None,
            },
            Message::ConnectAccept {
                from: crate::identity::NodeInfo { id: spoofed },
            },
            Message::ConnectReject {
                from: spoofed,
                reason: RejectReason::Other("spoof".into()),
            },
            Message::Leave { id: spoofed },
        ];

        for msg in spoofed_msgs {
            router.route_with_admission(real_sender, msg, true);
        }

        assert!(membership_rx.try_recv().is_err());
        assert!(plumtree_rx.try_recv().is_err());
        assert!(topology_rx.try_recv().is_err());
        assert!(direct_rx.try_recv().is_err());

        transport.shutdown().await;
    }

    #[tokio::test]
    async fn routes_ihave_graft_prune_to_plumtree() {
        let transport = test_transport().await;
        let (membership_tx, _) = mpsc::channel(16);
        let (plumtree_tx, mut plumtree_rx) = mpsc::channel(16);
        let (topology_tx, _) = mpsc::channel(16);
        let (direct_tx, _) = mpsc::channel(16);

        let router = MessageRouter::new(
            membership_tx,
            plumtree_tx,
            topology_tx,
            direct_tx,
            transport.clone(),
        );
        let from = nid();

        router.route_with_admission(
            from,
            Message::IHave {
                message_id: MessageId::new(),
                from,
            },
            true,
        );
        assert!(matches!(
            plumtree_rx.try_recv().unwrap().1,
            Message::IHave { .. }
        ));

        router.route_with_admission(
            from,
            Message::Graft {
                message_id: MessageId::new(),
                from,
            },
            true,
        );
        assert!(matches!(
            plumtree_rx.try_recv().unwrap().1,
            Message::Graft { .. }
        ));

        router.route_with_admission(from, Message::Prune { from }, true);
        assert!(matches!(
            plumtree_rx.try_recv().unwrap().1,
            Message::Prune { .. }
        ));

        transport.shutdown().await;
    }

    #[tokio::test]
    async fn routes_handshake_to_topology_even_when_unadmitted() {
        let transport = test_transport().await;
        let (membership_tx, _) = mpsc::channel(16);
        let (plumtree_tx, _) = mpsc::channel(16);
        let (topology_tx, mut topology_rx) = mpsc::channel(16);
        let (direct_tx, _) = mpsc::channel(16);

        let router = MessageRouter::new(
            membership_tx,
            plumtree_tx,
            topology_tx,
            direct_tx,
            transport.clone(),
        );
        let from = nid();
        let info = crate::identity::NodeInfo { id: from };

        router
            .route(
                from,
                Message::ConnectRequest {
                    from: info,
                    nick: None,
                    join_token: None,
                },
            )
            .await;
        let msg = topology_rx.try_recv().unwrap();
        assert!(matches!(msg.1, Message::ConnectRequest { .. }));

        transport.shutdown().await;
    }

    #[tokio::test]
    async fn routes_leave_to_topology_and_membership() {
        let transport = test_transport().await;
        let (membership_tx, mut membership_rx) = mpsc::channel(16);
        let (plumtree_tx, _) = mpsc::channel(16);
        let (topology_tx, mut topology_rx) = mpsc::channel(16);
        let (direct_tx, _) = mpsc::channel(16);

        let router = MessageRouter::new(
            membership_tx,
            plumtree_tx,
            topology_tx,
            direct_tx,
            transport.clone(),
        );
        let from = nid();

        router.route_with_admission(from, Message::Leave { id: from }, true);

        let msg = topology_rx.try_recv().unwrap();
        assert!(matches!(msg.1, Message::Leave { .. }));
        let msg = membership_rx.try_recv().unwrap();
        assert!(matches!(msg.1, Message::Leave { .. }));

        transport.shutdown().await;
    }

    #[tokio::test]
    async fn full_channel_does_not_panic() {
        let transport = test_transport().await;
        let (membership_tx, _membership_rx) = mpsc::channel(1);
        let (plumtree_tx, _plumtree_rx) = mpsc::channel(1);
        let (topology_tx, _topology_rx) = mpsc::channel(1);
        let (direct_tx, _direct_rx) = mpsc::channel(1);

        let router = MessageRouter::new(
            membership_tx,
            plumtree_tx,
            topology_tx,
            direct_tx,
            transport.clone(),
        );
        let from = nid();

        router.route_with_admission(
            from,
            Message::ScuttlebuttDigest {
                from,
                digests: vec![],
                trust_ids: vec![],
            },
            true,
        );
        router.route_with_admission(
            from,
            Message::ScuttlebuttDigest {
                from,
                digests: vec![],
                trust_ids: vec![],
            },
            true,
        );

        transport.shutdown().await;
    }
}
