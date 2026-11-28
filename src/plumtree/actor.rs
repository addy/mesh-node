use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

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

/// Per-peer 1-second sliding-window rate limits for inbound Plumtree frames.
const RATE_WINDOW: Duration = Duration::from_secs(1);
const MAX_GOSSIP_PER_SEC: usize = 128;
const MAX_IHAVE_PER_SEC: usize = 256;
const MAX_GRAFT_PER_SEC: usize = 64;

/// Dedicated non-lossy control events delivered to [`PlumtreeActor`] from
/// [`TopologyActor`] and [`MembershipActor`].
#[derive(Debug, Clone, Copy)]
pub enum PlumtreeControl {
    ConnectionEstablished(NodeId),
    ConnectionLost(NodeId),
    PeerRevoked(NodeId),
}

/// Commands sent to the PlumtreeActor from the application API.
pub enum PlumtreeCommand {
    /// Broadcast a message to all nodes via the epidemic tree.
    Broadcast {
        payload: Vec<u8>,
        reply: oneshot::Sender<MessageId>,
    },
    /// Send data directly to a specific peer (`Message::Direct`, never broadcast).
    Send {
        target: NodeId,
        payload: Vec<u8>,
        reply: oneshot::Sender<crate::error::Result<()>>,
    },
}

#[derive(Default)]
struct PeerRateLimiter {
    gossip: VecDeque<Instant>,
    ihave: VecDeque<Instant>,
    graft: VecDeque<Instant>,
}

impl PeerRateLimiter {
    fn allow(queue: &mut VecDeque<Instant>, now: Instant, limit: usize) -> bool {
        while let Some(&front) = queue.front() {
            if now.duration_since(front) >= RATE_WINDOW {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= limit {
            return false;
        }
        queue.push_back(now);
        true
    }

    fn allow_gossip(&mut self, now: Instant) -> bool {
        Self::allow(&mut self.gossip, now, MAX_GOSSIP_PER_SEC)
    }

    fn allow_ihave(&mut self, now: Instant) -> bool {
        Self::allow(&mut self.ihave, now, MAX_IHAVE_PER_SEC)
    }

    fn allow_graft(&mut self, now: Instant) -> bool {
        Self::allow(&mut self.graft, now, MAX_GRAFT_PER_SEC)
    }
}

pub struct PlumtreeActor {
    our_id: NodeId,
    config: MeshConfig,
    state: PlumtreeState,
    rate_limiters: HashMap<NodeId, PeerRateLimiter>,
    tcp: Arc<IrohTransport>,
    event_tx: broadcast::Sender<MeshEvent>,
    msg_rx: mpsc::Receiver<InboundMessage>,
    cmd_rx: mpsc::Receiver<PlumtreeCommand>,
    ctrl_rx: mpsc::Receiver<PlumtreeControl>,
    epoch: Instant,
    shutdown: CancellationToken,
}

impl PlumtreeActor {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        our_id: NodeId,
        config: MeshConfig,
        tcp: Arc<IrohTransport>,
        event_tx: broadcast::Sender<MeshEvent>,
        msg_rx: mpsc::Receiver<InboundMessage>,
        cmd_rx: mpsc::Receiver<PlumtreeCommand>,
        ctrl_rx: mpsc::Receiver<PlumtreeControl>,
        shutdown: CancellationToken,
    ) -> Self {
        let state = PlumtreeState::new(config.max_cached_messages);

        Self {
            our_id,
            config,
            state,
            rate_limiters: HashMap::new(),
            tcp,
            event_tx,
            msg_rx,
            cmd_rx,
            ctrl_rx,
            epoch: Instant::now(),
            shutdown,
        }
    }

    fn now_ms(&self) -> f64 {
        self.epoch.elapsed().as_secs_f64() * 1000.0
    }

    pub async fn run(mut self) {
        let mut ihave_check = tokio::time::interval(self.config.ihave_check_interval);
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

                Some(ctrl) = self.ctrl_rx.recv() => {
                    match ctrl {
                        PlumtreeControl::ConnectionEstablished(peer) => {
                            self.state.add_peer(peer);
                        }
                        PlumtreeControl::ConnectionLost(peer)
                        | PlumtreeControl::PeerRevoked(peer) => {
                            self.state.remove_peer(&peer);
                            self.rate_limiters.remove(&peer);
                        }
                    }
                }

                _ = ihave_check.tick() => {
                    self.check_ihave_timeouts().await;
                }
            }
        }
    }

    async fn handle_message(&mut self, sender: NodeId, msg: Message) {
        let now = Instant::now();
        match msg {
            Message::Gossip {
                message_id,
                origin,
                payload,
                ..
            } => {
                if !self
                    .rate_limiters
                    .entry(sender)
                    .or_default()
                    .allow_gossip(now)
                {
                    warn!("Rate-limiting Gossip from {sender} (> {MAX_GOSSIP_PER_SEC}/s)");
                    return;
                }

                if self.state.record_message(message_id, origin, payload.clone()) {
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
                if !self
                    .rate_limiters
                    .entry(sender)
                    .or_default()
                    .allow_ihave(now)
                {
                    warn!("Rate-limiting IHave from {sender} (> {MAX_IHAVE_PER_SEC}/s)");
                    return;
                }
                self.state.record_ihave(message_id, sender, self.now_ms());
            }

            Message::Graft { message_id, .. } => {
                if !self
                    .rate_limiters
                    .entry(sender)
                    .or_default()
                    .allow_graft(now)
                {
                    warn!("Rate-limiting Graft from {sender} (> {MAX_GRAFT_PER_SEC}/s)");
                    return;
                }
                debug!("Graft from {sender} for {message_id}");
                self.state.move_to_eager(&sender);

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
                // SEC-02: Send point-to-point via Message::Direct — NEVER wrap in
                // Message::Gossip, NEVER cache, NEVER forward to eager/lazy peers!
                let msg = Message::Direct {
                    from: self.our_id,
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
            self.state.move_to_eager(&peer);
            let graft = Message::Graft {
                message_id,
                from: self.our_id,
            };
            let _ = self.tcp.send_to(peer, graft).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_rate_limiter_enforces_sliding_window() {
        let mut limiter = PeerRateLimiter::default();
        let start = Instant::now();
        for _ in 0..MAX_GRAFT_PER_SEC {
            assert!(limiter.allow_graft(start));
        }
        assert!(!limiter.allow_graft(start));
        // After 1s window elapses, allowed again.
        assert!(limiter.allow_graft(start + RATE_WINDOW));
    }
}
