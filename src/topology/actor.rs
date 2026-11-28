use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{broadcast, mpsc, oneshot, Semaphore};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::config::MeshConfig;
use crate::event::MeshEvent;
use crate::identity::{NodeId, NodeInfo};
use crate::membership::actor::MembershipQuery;
use crate::plumtree::actor::PlumtreeControl;
use crate::protocol::messages::{Message, RejectReason};
use crate::router::InboundMessage;
use crate::topology::departed::{leave_tombstone_ttl, DepartedPeers};
use crate::topology::graph::TopologyGraph;
use crate::transport::iroh::IrohTransport;

/// Maximum concurrent outbound dials spawned by `TopologyActor::rebalance`.
const REBALANCE_DIAL_PERMITS: usize = 2;

/// Dedicated non-lossy control events delivered to [`TopologyActor`] from
/// [`MembershipActor`].
#[derive(Debug, Clone, Copy)]
pub enum TopologyControl {
    NodeDied(NodeId),
    PeerRevoked(NodeId),
}

/// Commands sent to the TopologyActor from the application API.
pub enum TopologyCommand {
    /// Get the list of directly connected peer IDs.
    GetConnections(oneshot::Sender<Vec<NodeId>>),
    /// Get the list of all nodes in the graph.
    GetAllNodes(oneshot::Sender<Vec<NodeId>>),
}

/// Query sent to MembershipActor to get alive members for rebalancing.
pub struct AliveQuery(pub oneshot::Sender<Vec<NodeInfo>>);

fn send_plumtree_ctrl(tx: &mpsc::Sender<PlumtreeControl>, msg: PlumtreeControl) {
    match tx.try_send(msg) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(msg)) => {
            let tx = tx.clone();
            tokio::spawn(async move {
                let _ = tx.send(msg).await;
            });
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {}
    }
}

pub struct TopologyActor {
    our_id: NodeId,
    our_info: NodeInfo,
    config: MeshConfig,
    graph: TopologyGraph,
    tcp: Arc<IrohTransport>,
    event_tx: broadcast::Sender<MeshEvent>,
    plumtree_ctrl_tx: mpsc::Sender<PlumtreeControl>,
    msg_rx: mpsc::Receiver<InboundMessage>,
    cmd_rx: mpsc::Receiver<TopologyCommand>,
    ctrl_rx: mpsc::Receiver<TopologyControl>,
    disconnect_rx: mpsc::Receiver<NodeId>,
    disconnect_tx: mpsc::Sender<NodeId>,
    alive_query_tx: mpsc::Sender<AliveQuery>,
    membership_query_tx: Option<mpsc::Sender<MembershipQuery>>,
    require_invitation: bool,
    /// Peers that announced Leave: not redialled while their tombstone lasts.
    departed: DepartedPeers,
    leave_ttl: Duration,
    /// Caps concurrent background rebalance dials so `run()` never blocks on `connect()`.
    rebalance_dial_sem: Arc<Semaphore>,
    shutdown: CancellationToken,
}

impl TopologyActor {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        our_id: NodeId,
        our_info: NodeInfo,
        config: MeshConfig,
        tcp: Arc<IrohTransport>,
        event_tx: broadcast::Sender<MeshEvent>,
        plumtree_ctrl_tx: mpsc::Sender<PlumtreeControl>,
        msg_rx: mpsc::Receiver<InboundMessage>,
        cmd_rx: mpsc::Receiver<TopologyCommand>,
        ctrl_rx: mpsc::Receiver<TopologyControl>,
        disconnect_rx: mpsc::Receiver<NodeId>,
        disconnect_tx: mpsc::Sender<NodeId>,
        alive_query_tx: mpsc::Sender<AliveQuery>,
        membership_query_tx: Option<mpsc::Sender<MembershipQuery>>,
        require_invitation: bool,
        departed: DepartedPeers,
        shutdown: CancellationToken,
    ) -> Self {
        let mut graph = TopologyGraph::new(config.min_degree, config.max_degree);
        graph.add_node(our_id);
        let leave_ttl = leave_tombstone_ttl(&config);

        Self {
            our_id,
            our_info,
            config,
            graph,
            tcp,
            event_tx,
            plumtree_ctrl_tx,
            msg_rx,
            cmd_rx,
            ctrl_rx,
            disconnect_rx,
            disconnect_tx,
            alive_query_tx,
            membership_query_tx,
            require_invitation,
            departed,
            leave_ttl,
            rebalance_dial_sem: Arc::new(Semaphore::new(REBALANCE_DIAL_PERMITS)),
            shutdown,
        }
    }

    pub async fn run(mut self) {
        let mut rebalance_interval = tokio::time::interval(self.config.rebalance_interval);
        // Skip the immediate first tick
        rebalance_interval.tick().await;

        loop {
            tokio::select! {
                _ = self.shutdown.cancelled() => break,

                Some((from, msg)) = self.msg_rx.recv() => {
                    self.handle_message(from, msg).await;
                }

                Some(cmd) = self.cmd_rx.recv() => {
                    self.handle_command(cmd);
                }

                Some(ctrl) = self.ctrl_rx.recv() => {
                    match ctrl {
                        TopologyControl::NodeDied(dead_id) => {
                            self.handle_node_death(dead_id).await;
                        }
                        TopologyControl::PeerRevoked(revoked_id) => {
                            self.handle_peer_revoked(revoked_id).await;
                        }
                    }
                }

                Some(peer_id) = self.disconnect_rx.recv() => {
                    self.handle_disconnect(peer_id).await;
                }

                _ = rebalance_interval.tick() => {
                    self.rebalance().await;
                }
            }
        }
    }

    async fn handle_message(&mut self, sender: NodeId, msg: Message) {
        match msg {
            Message::ConnectRequest { nick, .. } => {
                debug!("ConnectRequest from {sender}");

                if self.check_revocation(*sender.as_bytes()).await {
                    let reject = Message::ConnectReject {
                        from: self.our_id,
                        reason: RejectReason::KeyRevoked,
                    };
                    self.tcp.send_and_disconnect(sender, reject).await;
                    debug!("Rejected connection from {sender} (key revoked)");
                    return;
                }

                if self.require_invitation && !self.check_invitation(*sender.as_bytes()).await {
                    let safe_nick = nick.map(|n| n.chars().take(64).collect());
                    let _ = self.event_tx.send(MeshEvent::JoinRequested {
                        peer: sender,
                        nick: safe_nick,
                    });
                    let reject = Message::ConnectReject {
                        from: self.our_id,
                        reason: RejectReason::NoInvitation,
                    };
                    self.tcp.send_and_disconnect(sender, reject).await;
                    debug!("Rejected connection from {sender} (no invitation)");
                    return;
                }

                let can_accept = self.graph.has_edge(&self.our_id, &sender)
                    || self.graph.degree(&self.our_id) < self.config.max_degree;

                if can_accept {
                    // Admit before sending ConnectAccept so frames sent by the
                    // peer upon receiving ConnectAccept are never dropped.
                    self.tcp.admit_peer(&sender).await;
                    let accept = Message::ConnectAccept {
                        from: self.our_info.clone(),
                    };
                    let _ = self.tcp.send_to(sender, accept).await;

                    self.graph.add_node(sender);
                    self.graph.add_edge(self.our_id, sender);
                    // It dialled us, so it's back (e.g. restarted).
                    self.departed.clear(&sender);

                    info!("Accepted connection from {sender}");
                    send_plumtree_ctrl(
                        &self.plumtree_ctrl_tx,
                        PlumtreeControl::ConnectionEstablished(sender),
                    );
                    let _ = self.event_tx.send(MeshEvent::NodeJoined(sender));
                    let _ = self.event_tx.send(MeshEvent::ConnectionEstablished(sender));
                } else {
                    let reject = Message::ConnectReject {
                        from: self.our_id,
                        reason: RejectReason::AtMaxDegree,
                    };
                    self.tcp.send_and_disconnect(sender, reject).await;
                    debug!("Rejected connection from {sender} (at max degree)");
                }
            }

            Message::ConnectAccept { .. } => {
                debug!("ConnectAccept from {sender}");
                let expected = self.tcp.has_outbound_dial(&sender).await
                    || self.tcp.is_admitted(&sender).await;
                if !expected {
                    warn!("Rejecting unsolicited ConnectAccept from {sender}");
                    self.tcp.disconnect(&sender).await;
                    return;
                }
                if self.check_revocation(*sender.as_bytes()).await {
                    warn!("Rejecting ConnectAccept from revoked peer {sender}");
                    self.tcp.disconnect(&sender).await;
                    return;
                }
                self.tcp.clear_outbound_dial(&sender).await;
                self.tcp.admit_peer(&sender).await;
                self.departed.clear(&sender);
                self.graph.add_node(sender);
                self.graph.add_edge(self.our_id, sender);
                send_plumtree_ctrl(
                    &self.plumtree_ctrl_tx,
                    PlumtreeControl::ConnectionEstablished(sender),
                );
                let _ = self.event_tx.send(MeshEvent::NodeJoined(sender));
                let _ = self.event_tx.send(MeshEvent::ConnectionEstablished(sender));
            }

            Message::ConnectReject { reason, .. } => {
                warn!("Connection rejected by {sender}: {reason}");
                let _ = self.event_tx.send(MeshEvent::ConnectionRejected {
                    peer: sender,
                    reason,
                });
                self.tcp.disconnect(&sender).await;
            }

            // Only the node itself can announce its leave.
            Message::Leave { id } if id == sender => {
                info!("Node {sender} is leaving");
                // Mark it first: the rebalance below must not redial it.
                self.departed.mark(sender);
                self.graph.remove_node(&sender);
                self.tcp.disconnect(&sender).await;
                send_plumtree_ctrl(
                    &self.plumtree_ctrl_tx,
                    PlumtreeControl::ConnectionLost(sender),
                );
                let _ = self.event_tx.send(MeshEvent::NodeLeft(sender));
                let _ = self.event_tx.send(MeshEvent::ConnectionLost(sender));
                self.try_rebalance_if_needed().await;
            }

            _ => {}
        }
    }

    fn handle_command(&self, cmd: TopologyCommand) {
        match cmd {
            TopologyCommand::GetConnections(reply) => {
                let _ = reply.send(self.graph.neighbors(&self.our_id));
            }
            TopologyCommand::GetAllNodes(reply) => {
                let _ = reply.send(self.graph.all_nodes());
            }
        }
    }

    async fn check_revocation(&self, pub_key: [u8; 32]) -> bool {
        let Some(ref query_tx) = self.membership_query_tx else {
            return false;
        };
        let (tx, rx) = oneshot::channel();
        if query_tx
            .send(MembershipQuery::CheckRevocation {
                pub_key,
                reply: tx,
            })
            .await
            .is_err()
        {
            return false;
        }
        rx.await.unwrap_or(false)
    }

    async fn check_invitation(&self, pub_key: [u8; 32]) -> bool {
        let Some(ref query_tx) = self.membership_query_tx else {
            return false;
        };
        let (tx, rx) = oneshot::channel();
        if query_tx
            .send(MembershipQuery::CheckInvitation {
                pub_key,
                reply: tx,
            })
            .await
            .is_err()
        {
            return false;
        }
        rx.await.unwrap_or(false)
    }

    async fn handle_disconnect(&mut self, peer_id: NodeId) {
        if !self.graph.has_edge(&self.our_id, &peer_id) {
            debug!("Ignoring disconnect for non-established peer {peer_id}");
            return;
        }
        info!("Peer {peer_id} disconnected");
        self.graph.remove_edge(&self.our_id, &peer_id);
        send_plumtree_ctrl(
            &self.plumtree_ctrl_tx,
            PlumtreeControl::ConnectionLost(peer_id),
        );
        let _ = self.event_tx.send(MeshEvent::ConnectionLost(peer_id));

        if self.tcp.peer_count().await == 0 {
            let _ = self.event_tx.send(MeshEvent::Disconnected);
            warn!("All connections lost — entering recovery mode");
            let _ = self.event_tx.send(MeshEvent::Recovering);
        }

        self.try_rebalance_if_needed().await;
    }

    async fn handle_node_death(&mut self, dead_id: NodeId) {
        self.graph.remove_node(&dead_id);
        self.tcp.disconnect(&dead_id).await;
        send_plumtree_ctrl(
            &self.plumtree_ctrl_tx,
            PlumtreeControl::ConnectionLost(dead_id),
        );
        let _ = self.event_tx.send(MeshEvent::ConnectionLost(dead_id));
        self.try_rebalance_if_needed().await;
    }

    async fn handle_peer_revoked(&mut self, revoked_id: NodeId) {
        let had_edge = self.graph.has_edge(&self.our_id, &revoked_id);
        self.graph.remove_node(&revoked_id);
        self.tcp.disconnect(&revoked_id).await;
        send_plumtree_ctrl(
            &self.plumtree_ctrl_tx,
            PlumtreeControl::PeerRevoked(revoked_id),
        );
        if had_edge {
            info!("Disconnected revoked peer {revoked_id}");
            let _ = self.event_tx.send(MeshEvent::ConnectionLost(revoked_id));
            self.try_rebalance_if_needed().await;
        }
    }

    async fn try_rebalance_if_needed(&mut self) {
        if self.graph.is_under_connected(&self.our_id) {
            self.rebalance().await;
        }
    }

    async fn rebalance(&mut self) {
        let degree = self.graph.degree(&self.our_id);
        if degree >= self.graph.min_degree() && degree <= self.graph.max_degree() {
            return;
        }

        let _ = self.event_tx.send(MeshEvent::GraphRebalancing);

        if degree < self.graph.min_degree() {
            let needed = self.graph.min_degree() - degree;

            // Query membership actor for alive members
            let (reply_tx, reply_rx) = oneshot::channel();
            if self.alive_query_tx.send(AliveQuery(reply_tx)).await.is_err() {
                return;
            }
            let alive_members = match reply_rx.await {
                Ok(m) => m,
                Err(_) => return,
            };

            let mut candidates: Vec<NodeInfo> = alive_members
                .into_iter()
                .filter(|m| m.id != self.our_id && !self.graph.has_edge(&self.our_id, &m.id))
                .filter(|m| !self.departed.left_within(&m.id, self.leave_ttl))
                .collect();

            // Prioritize under-connected peers
            candidates.sort_by_key(|m| {
                if self.graph.is_under_connected(&m.id) {
                    0
                } else if self.graph.degree(&m.id) < self.graph.max_degree() {
                    1
                } else {
                    2
                }
            });

            for candidate in candidates.into_iter().take(needed) {
                if self.check_revocation(*candidate.id.as_bytes()).await {
                    debug!("Skipping revoked candidate {} during rebalance", candidate.id);
                    continue;
                }
                // Spawn outbound dial in a semaphore-bounded background task so
                // TopologyActor::run never blocks its select! loop on connect().await.
                let Ok(permit) = self.rebalance_dial_sem.clone().try_acquire_owned() else {
                    debug!("Rebalance dial concurrency cap reached; deferring {}", candidate.id);
                    break;
                };
                let tcp = self.tcp.clone();
                let disconnect_tx = self.disconnect_tx.clone();
                let our_info = self.our_info.clone();
                let shutdown = self.shutdown.clone();
                let target_id = candidate.id;

                tokio::spawn(shutdown.run_until_cancelled_owned(async move {
                    let _permit = permit;
                    let connect_msg = Message::ConnectRequest {
                        from: our_info,
                        nick: None,
                        join_token: None,
                    };
                    match tcp.connect(target_id, disconnect_tx).await {
                        Ok(sender) => {
                            if sender.send(connect_msg).await.is_ok() {
                                debug!("Sent ConnectRequest to {target_id} during rebalance");
                            }
                        }
                        Err(e) => {
                            warn!("Failed to connect to {target_id} during rebalance: {e}");
                        }
                    }
                }));
            }
        } else if degree > self.graph.max_degree() {
            let excess = degree - self.graph.max_degree();
            let mut neighbors = self.graph.neighbors(&self.our_id);
            neighbors.sort_by_key(|id| std::cmp::Reverse(self.graph.degree(id)));

            for peer in neighbors.into_iter().take(excess) {
                if self.graph.degree(&peer) > self.graph.min_degree() {
                    self.graph.remove_edge(&self.our_id, &peer);
                    self.tcp.disconnect(&peer).await;
                    send_plumtree_ctrl(
                        &self.plumtree_ctrl_tx,
                        PlumtreeControl::ConnectionLost(peer),
                    );
                    info!("Shed connection to {peer} during rebalance");
                    let _ = self.event_tx.send(MeshEvent::ConnectionLost(peer));
                }
            }
        }

        if self.graph.is_balanced(&self.our_id) {
            let _ = self.event_tx.send(MeshEvent::GraphBalanced);
        }
    }
}
