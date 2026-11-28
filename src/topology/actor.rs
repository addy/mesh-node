use std::sync::Arc;

use std::time::Duration;

use tokio::sync::{broadcast, mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::config::MeshConfig;
use crate::event::MeshEvent;
use crate::identity::{NodeId, NodeInfo};
use crate::membership::actor::MembershipQuery;
use crate::protocol::messages::Message;
use crate::router::InboundMessage;
use crate::topology::departed::{leave_tombstone_ttl, DepartedPeers};
use crate::topology::graph::TopologyGraph;
use crate::transport::iroh::IrohTransport;

/// Commands sent to the TopologyActor from the application API.
pub enum TopologyCommand {
    /// Get the list of directly connected peer IDs.
    GetConnections(oneshot::Sender<Vec<NodeId>>),
    /// Get the list of all nodes in the graph.
    GetAllNodes(oneshot::Sender<Vec<NodeId>>),
}

/// Query sent to MembershipActor to get alive members for rebalancing.
pub struct AliveQuery(pub oneshot::Sender<Vec<NodeInfo>>);

pub struct TopologyActor {
    our_id: NodeId,
    our_info: NodeInfo,
    config: MeshConfig,
    graph: TopologyGraph,
    tcp: Arc<IrohTransport>,
    event_tx: broadcast::Sender<MeshEvent>,
    msg_rx: mpsc::Receiver<InboundMessage>,
    cmd_rx: mpsc::Receiver<TopologyCommand>,
    disconnect_rx: mpsc::Receiver<NodeId>,
    disconnect_tx: mpsc::Sender<NodeId>,
    alive_query_tx: mpsc::Sender<AliveQuery>,
    mut_event_rx: broadcast::Receiver<MeshEvent>,
    membership_query_tx: Option<mpsc::Sender<MembershipQuery>>,
    require_invitation: bool,
    /// Peers that announced Leave: not redialled while their tombstone lasts.
    departed: DepartedPeers,
    leave_ttl: Duration,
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
        msg_rx: mpsc::Receiver<InboundMessage>,
        cmd_rx: mpsc::Receiver<TopologyCommand>,
        disconnect_rx: mpsc::Receiver<NodeId>,
        disconnect_tx: mpsc::Sender<NodeId>,
        alive_query_tx: mpsc::Sender<AliveQuery>,
        membership_query_tx: Option<mpsc::Sender<MembershipQuery>>,
        require_invitation: bool,
        departed: DepartedPeers,
        shutdown: CancellationToken,
    ) -> Self {
        let mut_event_rx = event_tx.subscribe();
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
            msg_rx,
            cmd_rx,
            disconnect_rx,
            disconnect_tx,
            alive_query_tx,
            mut_event_rx,
            membership_query_tx,
            require_invitation,
            departed,
            leave_ttl,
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

                Some(peer_id) = self.disconnect_rx.recv() => {
                    self.handle_disconnect(peer_id).await;
                }

                event = self.mut_event_rx.recv() => {
                    if let Ok(MeshEvent::NodeDied(dead_id)) = event {
                        self.handle_node_death(dead_id).await;
                    }
                }

                _ = rebalance_interval.tick() => {
                    self.rebalance().await;
                }
            }
        }
    }

    async fn handle_message(&mut self, sender: NodeId, msg: Message) {
        match msg {
            Message::ConnectRequest { from } => {
                debug!("ConnectRequest from {}", from.id);

                if self.check_revocation(*from.id.as_bytes()).await {
                    let reject = Message::ConnectReject {
                        from: self.our_id,
                        reason: "key revoked".to_string(),
                    };
                    let _ = self.tcp.send_to(from.id, reject).await;
                    debug!("Rejected connection from {} (key revoked)", from.id);
                    return;
                }

                if self.require_invitation && !self.check_invitation(*from.id.as_bytes()).await {
                    let reject = Message::ConnectReject {
                        from: self.our_id,
                        reason: "no invitation".to_string(),
                    };
                    let _ = self.tcp.send_to(from.id, reject).await;
                    debug!("Rejected connection from {} (no invitation)", from.id);
                    return;
                }

                let can_accept = self.graph.degree(&self.our_id) < self.config.max_degree;

                if can_accept {
                    let accept = Message::ConnectAccept {
                        from: self.our_info.clone(),
                    };
                    let _ = self.tcp.send_to(from.id, accept).await;

                    self.graph.add_node(from.id);
                    self.graph.add_edge(self.our_id, from.id);
                    // It dialled us, so it's back (e.g. restarted).
                    self.departed.clear(&from.id);

                    info!("Accepted connection from {}", from.id);
                    let _ = self.event_tx.send(MeshEvent::NodeJoined(from.id));
                    let _ = self.event_tx.send(MeshEvent::ConnectionEstablished(from.id));
                } else {
                    let reject = Message::ConnectReject {
                        from: self.our_id,
                        reason: "at max degree".to_string(),
                    };
                    let _ = self.tcp.send_to(from.id, reject).await;
                    debug!("Rejected connection from {} (at max degree)", from.id);
                }
            }

            Message::ConnectAccept { from } => {
                debug!("ConnectAccept from {}", from.id);
                self.departed.clear(&from.id);
                self.graph.add_node(from.id);
                self.graph.add_edge(self.our_id, from.id);
                let _ = self.event_tx.send(MeshEvent::NodeJoined(from.id));
                let _ = self.event_tx.send(MeshEvent::ConnectionEstablished(from.id));
            }

            Message::ConnectReject { from, reason } => {
                warn!("Connection rejected by {from}: {reason}");
                self.tcp.disconnect(&from).await;
            }

            // Only the node itself can announce its leave.
            Message::Leave { id } if id == sender => {
                info!("Node {id} is leaving");
                // Mark it first: the rebalance below must not redial it.
                self.departed.mark(id);
                self.graph.remove_node(&id);
                self.tcp.disconnect(&id).await;
                let _ = self.event_tx.send(MeshEvent::NodeLeft(id));
                let _ = self.event_tx.send(MeshEvent::ConnectionLost(id));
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
        info!("Peer {peer_id} disconnected");
        self.graph.remove_edge(&self.our_id, &peer_id);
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
        let _ = self.event_tx.send(MeshEvent::ConnectionLost(dead_id));
        self.try_rebalance_if_needed().await;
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
                let connect_msg = Message::ConnectRequest {
                    from: self.our_info.clone(),
                };
                match self
                    .tcp
                    .connect(candidate.id, self.disconnect_tx.clone())
                    .await
                {
                    Ok(sender) => {
                        if sender.send(connect_msg).await.is_ok() {
                            self.graph.add_node(candidate.id);
                            self.graph.add_edge(self.our_id, candidate.id);
                            info!("Connected to {} during rebalance", candidate.id);
                            let _ = self
                                .event_tx
                                .send(MeshEvent::ConnectionEstablished(candidate.id));
                        }
                    }
                    Err(e) => {
                        warn!("Failed to connect to {} during rebalance: {e}", candidate.id);
                    }
                }
            }
        } else if degree > self.graph.max_degree() {
            let excess = degree - self.graph.max_degree();
            let mut neighbors = self.graph.neighbors(&self.our_id);
            neighbors.sort_by_key(|id| std::cmp::Reverse(self.graph.degree(id)));

            for peer in neighbors.into_iter().take(excess) {
                if self.graph.degree(&peer) > self.graph.min_degree() {
                    self.graph.remove_edge(&self.our_id, &peer);
                    self.tcp.disconnect(&peer).await;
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
