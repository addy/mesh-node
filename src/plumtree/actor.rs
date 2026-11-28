use std::sync::Arc;

use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::config::MeshConfig;
use crate::event::MeshEvent;
use crate::identity::NodeId;
use crate::plumtree::state::PlumtreeState;
use crate::protocol::messages::{Message, MessageId};
use crate::router::InboundMessage;
use crate::transport::iroh::IrohTransport;

/// Commands sent to the PlumtreeActor from the application API.
pub enum PlumtreeCommand {
    /// Broadcast a message to all nodes via the epidemic tree.
    Broadcast {
        payload: Vec<u8>,
        reply: oneshot::Sender<MessageId>,
    },
    /// Send data directly to a specific peer (point-to-point, not broadcast).
    Send {
        target: NodeId,
        payload: Vec<u8>,
        reply: oneshot::Sender<crate::error::Result<()>>,
    },
}

pub struct PlumtreeActor {
    our_id: NodeId,
    config: MeshConfig,
    state: PlumtreeState,
    tcp: Arc<IrohTransport>,
    event_tx: broadcast::Sender<MeshEvent>,
    msg_rx: mpsc::Receiver<InboundMessage>,
    cmd_rx: mpsc::Receiver<PlumtreeCommand>,
    mut_event_rx: broadcast::Receiver<MeshEvent>,
    epoch: Instant,
    shutdown: CancellationToken,
}

impl PlumtreeActor {
    pub fn new(
        our_id: NodeId,
        config: MeshConfig,
        tcp: Arc<IrohTransport>,
        event_tx: broadcast::Sender<MeshEvent>,
        msg_rx: mpsc::Receiver<InboundMessage>,
        cmd_rx: mpsc::Receiver<PlumtreeCommand>,
        shutdown: CancellationToken,
    ) -> Self {
        let mut_event_rx = event_tx.subscribe();
        let state = PlumtreeState::new(config.max_cached_messages);

        Self {
            our_id,
            config,
            state,
            tcp,
            event_tx,
            msg_rx,
            cmd_rx,
            mut_event_rx,
            epoch: Instant::now(),
            shutdown,
        }
    }

    fn now_ms(&self) -> f64 {
        self.epoch.elapsed().as_secs_f64() * 1000.0
    }

    pub async fn run(mut self) {
        let mut ihave_check =
            tokio::time::interval(self.config.ihave_check_interval);
        ihave_check.tick().await;

        loop {
            tokio::select! {
                _ = self.shutdown.cancelled() => break,

                Some((sender, msg)) = self.msg_rx.recv() => {
                    self.handle_message(sender, msg).await;
                }

                Some(cmd) = self.cmd_rx.recv() => {
                    self.handle_command(cmd).await;
                }

                event = self.mut_event_rx.recv() => {
                    match event {
                        Ok(MeshEvent::ConnectionEstablished(peer)) => {
                            self.state.add_peer(peer);
                        }
                        Ok(MeshEvent::ConnectionLost(peer)) | Ok(MeshEvent::NodeDied(peer)) => {
                            self.state.remove_peer(&peer);
                        }
                        _ => {}
                    }
                }

                _ = ihave_check.tick() => {
                    self.check_ihave_timeouts().await;
                }
            }
        }
    }

    async fn handle_message(&mut self, sender: NodeId, msg: Message) {
        match msg {
            Message::Gossip {
                message_id,
                origin,
                payload,
                ..
            } => {
                if self.state.record_message(message_id, origin, payload.clone()) {
                    // New message — deliver to app
                    debug!("New broadcast {message_id} from {origin} via {sender}");
                    let _ = self.event_tx.send(MeshEvent::BroadcastReceived {
                        from: sender,
                        origin,
                        payload: payload.clone(),
                    });

                    // Forward to eager peers (except sender)
                    let eager = self.state.eager_peers_except(&sender);
                    for peer in &eager {
                        let fwd = Message::Gossip {
                            message_id,
                            from: self.our_id,
                            origin,
                            payload: payload.clone(),
                        };
                        let _ = self.tcp.send_to(*peer, fwd).await;
                    }

                    // Send IHave to lazy peers
                    let lazy = self.state.lazy_peers_list();
                    for peer in &lazy {
                        let ihave = Message::IHave {
                            message_id,
                            from: self.our_id,
                        };
                        let _ = self.tcp.send_to(*peer, ihave).await;
                    }
                } else {
                    // Duplicate — send Prune to sender (move them to lazy)
                    debug!("Duplicate broadcast {message_id} from {sender}, pruning");
                    self.state.move_to_lazy(&sender);
                    let prune = Message::Prune { from: self.our_id };
                    let _ = self.tcp.send_to(sender, prune).await;
                }
            }

            Message::IHave { message_id, .. } => {
                self.state.record_ihave(message_id, sender, self.now_ms());
            }

            Message::Graft { message_id, .. } => {
                debug!("Graft from {sender} for {message_id}");
                // Move to eager
                self.state.move_to_eager(&sender);

                // Re-send the cached message
                if let Some(cached) = self.state.get_cached(&message_id) {
                    let msg = Message::Gossip {
                        message_id: cached.message_id,
                        from: self.our_id,
                        origin: cached.origin,
                        payload: cached.payload.clone(),
                    };
                    let _ = self.tcp.send_to(sender, msg).await;
                } else {
                    warn!("Graft for {message_id} but message not in cache");
                }
            }

            Message::Prune { .. } => {
                debug!("Prune from {sender}");
                self.state.move_to_lazy(&sender);
            }

            _ => {}
        }
    }

    async fn handle_command(&mut self, cmd: PlumtreeCommand) {
        match cmd {
            PlumtreeCommand::Broadcast { payload, reply } => {
                let message_id = MessageId::new();
                self.state
                    .record_message(message_id, self.our_id, payload.clone());

                // Send to all eager peers
                let eager: Vec<NodeId> = self.state.eager_peers.iter().copied().collect();
                for peer in &eager {
                    let msg = Message::Gossip {
                        message_id,
                        from: self.our_id,
                        origin: self.our_id,
                        payload: payload.clone(),
                    };
                    let _ = self.tcp.send_to(*peer, msg).await;
                }

                // Send IHave to lazy peers
                let lazy = self.state.lazy_peers_list();
                for peer in &lazy {
                    let ihave = Message::IHave {
                        message_id,
                        from: self.our_id,
                    };
                    let _ = self.tcp.send_to(*peer, ihave).await;
                }

                let _ = reply.send(message_id);
            }

            PlumtreeCommand::Send {
                target,
                payload,
                reply,
            } => {
                let message_id = MessageId::new();
                let msg = Message::Gossip {
                    message_id,
                    from: self.our_id,
                    origin: self.our_id,
                    payload,
                };
                let result = self.tcp.send_to(target, msg).await;
                let _ = reply.send(result);
            }
        }
    }

    async fn check_ihave_timeouts(&mut self) {
        let timeout_ms = self.config.ihave_timeout.as_secs_f64() * 1000.0;
        let expired = self.state.expired_ihaves(self.now_ms(), timeout_ms);

        for (message_id, peer) in expired {
            debug!("IHave timeout for {message_id}, grafting from {peer}");
            // Move peer to eager
            self.state.move_to_eager(&peer);
            // Send Graft
            let graft = Message::Graft {
                message_id,
                from: self.our_id,
            };
            let _ = self.tcp.send_to(peer, graft).await;
        }
    }
}
