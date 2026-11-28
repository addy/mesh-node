use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use futures::stream::StreamExt;
use iroh_mdns_address_lookup::DiscoveryEvent;
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::config::MeshConfig;
use crate::event::MeshEvent;
use crate::identity::{NodeId, NodeInfo};
use crate::membership::actor::MembershipQuery;
use crate::protocol::messages::Message;
use crate::topology::departed::{DepartedPeers, SEED_COOLOFF};
use crate::transport::iroh::IrohTransport;

/// Maximum number of LAN mDNS peers tracked for retry.
const MAX_LAN_PEERS: usize = 256;

/// Commands sent to the DiscoveryActor.
pub enum DiscoveryCommand {
    /// Trigger a re-discovery cycle (e.g., after all connections lost).
    Rediscover,
    /// Actively dial a specific peer (e.g., right after inviting them).
    DialPeer(NodeId),
}

/// Per-peer redial backoff.
struct SeedBackoff {
    next_attempt: Instant,
    delay: Duration,
}

pub struct DiscoveryActor {
    our_info: NodeInfo,
    config: MeshConfig,
    tcp: Arc<IrohTransport>,
    #[allow(dead_code)]
    event_tx: broadcast::Sender<MeshEvent>,
    disconnect_tx: mpsc::Sender<NodeId>,
    cmd_rx: mpsc::Receiver<DiscoveryCommand>,
    mut_event_rx: broadcast::Receiver<MeshEvent>,
    membership_query_tx: Option<mpsc::Sender<MembershipQuery>>,
    /// Signalled after the initial discovery cycle completes.
    ready_tx: Option<oneshot::Sender<()>>,
    /// Peers that just left: not redialled until [`SEED_COOLOFF`] has passed.
    departed: DepartedPeers,
    /// LAN peers discovered via mDNS, retried alongside seeds under backoff.
    lan_peers: HashSet<NodeId>,
    backoff: HashMap<NodeId, SeedBackoff>,
    shutdown: CancellationToken,
}

impl DiscoveryActor {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        our_info: NodeInfo,
        config: MeshConfig,
        tcp: Arc<IrohTransport>,
        event_tx: broadcast::Sender<MeshEvent>,
        disconnect_tx: mpsc::Sender<NodeId>,
        cmd_rx: mpsc::Receiver<DiscoveryCommand>,
        membership_query_tx: Option<mpsc::Sender<MembershipQuery>>,
        ready_tx: oneshot::Sender<()>,
        departed: DepartedPeers,
        shutdown: CancellationToken,
    ) -> Self {
        let mut_event_rx = event_tx.subscribe();
        Self {
            our_info,
            config,
            tcp,
            event_tx,
            disconnect_tx,
            cmd_rx,
            mut_event_rx,
            membership_query_tx,
            ready_tx: Some(ready_tx),
            departed,
            lan_peers: HashSet::new(),
            backoff: HashMap::new(),
            shutdown,
        }
    }

    pub async fn run(mut self) {
        // LAN auto-discovery runs continuously in the background and forwards
        // discovered peer IDs into `lan_rx` so they share the same backoff and
        // periodic retry loop as configured seed peers.
        let (lan_tx, mut lan_rx) = mpsc::channel::<NodeId>(64);
        self.spawn_lan_discovery(lan_tx);

        // Bootstrap via configured seed tickets (WAN / cross-network entry point).
        self.connect_to_seeds().await;

        // Signal that the initial discovery pass is complete.
        if let Some(tx) = self.ready_tx.take() {
            let _ = tx.send(());
        }

        // While under-connected, keep retrying seeds and LAN peers we aren't
        // linked to (with per-peer backoff). Membership-driven rebalancing
        // can't bring back a seed it has forgotten, e.g. one that left and
        // restarted, or a LAN peer that rejected us prior to invitation.
        let mut seed_retry = tokio::time::interval(self.config.recovery_base_delay);
        seed_retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        seed_retry.tick().await;

        loop {
            tokio::select! {
                _ = self.shutdown.cancelled() => break,

                Some(peer) = lan_rx.recv() => {
                    if self.lan_peers.len() < MAX_LAN_PEERS {
                        self.lan_peers.insert(peer);
                    }
                    if self.tcp.peer_count().await < self.config.max_degree {
                        self.try_dial_lan_peer(peer).await;
                    }
                }

                Some(cmd) = self.cmd_rx.recv() => {
                    match cmd {
                        DiscoveryCommand::Rediscover => {
                            info!("Re-discovery triggered");
                            self.connect_to_seeds().await;
                            self.connect_to_lan_peers().await;
                        }
                        DiscoveryCommand::DialPeer(peer) => {
                            self.handle_dial_peer(peer).await;
                        }
                    }
                }

                event = self.mut_event_rx.recv() => {
                    if let Ok(MeshEvent::Disconnected) = event {
                        info!("Disconnected event received, re-bootstrapping via seeds");
                        self.connect_to_seeds().await;
                        self.connect_to_lan_peers().await;
                    }
                }

                _ = seed_retry.tick() => {
                    if self.tcp.peer_count().await < self.config.min_degree {
                        self.connect_to_seeds().await;
                        self.connect_to_lan_peers().await;
                    }
                }
            }
        }
    }

    /// Spawn a long-lived task that forwards mDNS-discovered LAN peers into
    /// `lan_tx`. No-op if mDNS is unavailable.
    fn spawn_lan_discovery(&self, lan_tx: mpsc::Sender<NodeId>) {
        let Some(mdns) = self.tcp.mdns() else {
            return;
        };
        let our_id = self.our_info.id;
        let shutdown = self.shutdown.clone();

        tokio::spawn(shutdown.clone().run_until_cancelled_owned(async move {
            let mut events = mdns.subscribe().await;
            while let Some(ev) = events.next().await {
                if let DiscoveryEvent::Discovered { endpoint_info, .. } = ev {
                    let peer = NodeId(endpoint_info.endpoint_id);
                    if peer == our_id {
                        continue;
                    }
                    let _ = lan_tx.try_send(peer);
                }
            }
        }));
    }

    async fn is_revoked(&self, peer: NodeId) -> bool {
        let Some(ref query_tx) = self.membership_query_tx else {
            return false;
        };
        let (tx, rx) = oneshot::channel();
        if query_tx
            .send(MembershipQuery::CheckRevocation {
                pub_key: *peer.as_bytes(),
                reply: tx,
            })
            .await
            .is_err()
        {
            return false;
        }
        rx.await.unwrap_or(false)
    }

    async fn handle_dial_peer(&mut self, peer: NodeId) {
        if peer == self.our_info.id {
            return;
        }
        if self.is_revoked(peer).await {
            debug!("Skipping DialPeer for revoked peer {peer}");
            return;
        }
        if self.tcp.connected_peers().await.contains(&peer) {
            return;
        }
        if self.tcp.peer_count().await >= self.config.max_degree {
            return;
        }
        self.backoff.remove(&peer);
        self.departed.clear(&peer);

        // Dial in a background task so DiscoveryActor isn't stalled if the
        // invited peer is not yet online.
        let tcp = self.tcp.clone();
        let disconnect_tx = self.disconnect_tx.clone();
        let our_info = self.our_info.clone();
        let shutdown = self.shutdown.clone();
        tokio::spawn(shutdown.run_until_cancelled_owned(async move {
            connect_to_peer(&tcp, &disconnect_tx, &our_info, peer).await;
        }));
    }

    async fn try_dial_lan_peer(&mut self, peer: NodeId) {
        if peer == self.our_info.id {
            return;
        }
        if self.tcp.connected_peers().await.contains(&peer) {
            self.backoff.remove(&peer);
            return;
        }
        if self.departed.left_within(&peer, SEED_COOLOFF) {
            return;
        }
        if self.is_revoked(peer).await {
            debug!("Skipping revoked LAN peer {peer}");
            return;
        }
        if self
            .backoff
            .get(&peer)
            .is_some_and(|b| Instant::now() < b.next_attempt)
        {
            return;
        }

        let max_delay = self
            .config
            .rebalance_interval
            .max(self.config.recovery_base_delay);
        let delay = self
            .backoff
            .get(&peer)
            .map_or(self.config.recovery_base_delay, |b| {
                (b.delay * 2).min(max_delay)
            });
        self.backoff.insert(
            peer,
            SeedBackoff {
                next_attempt: Instant::now() + delay,
                delay,
            },
        );

        connect_to_peer(&self.tcp, &self.disconnect_tx, &self.our_info, peer).await;
    }

    async fn connect_to_lan_peers(&mut self) {
        let peers: Vec<NodeId> = self.lan_peers.iter().copied().collect();
        for peer in peers {
            if self.tcp.peer_count().await >= self.config.max_degree {
                break;
            }
            self.try_dial_lan_peer(peer).await;
        }
    }

    /// Dial the seeds we aren't connected to, skipping ones that just left or
    /// whose backoff hasn't elapsed.
    async fn connect_to_seeds(&mut self) {
        let mut connected = 0usize;
        let mut attempted = false;
        let max_delay = self.config.rebalance_interval.max(self.config.recovery_base_delay);
        let seeds = self.config.seed_peers.clone();
        for ticket in &seeds {
            if connected >= self.config.max_degree {
                break;
            }
            let addr = ticket.endpoint_addr().clone();
            // Skip ourselves.
            if addr.id == self.our_info.id.0 {
                continue;
            }
            let peer = NodeId(addr.id);
            if self.tcp.connected_peers().await.contains(&peer) {
                // Still linked since the last attempt: it took us.
                self.backoff.remove(&peer);
                connected += 1;
                continue;
            }
            if self.departed.left_within(&peer, SEED_COOLOFF) {
                debug!("Seed {peer} just left; not redialling yet");
                continue;
            }
            if self.is_revoked(peer).await {
                debug!("Skipping revoked seed {peer}");
                continue;
            }
            if self
                .backoff
                .get(&peer)
                .is_some_and(|b| Instant::now() < b.next_attempt)
            {
                continue;
            }
            attempted = true;
            let connect_msg = Message::ConnectRequest {
                from: self.our_info.clone(),
                nick: None,
                join_token: None,
            };
            // Back off on every attempt, successful or not: a seed can take
            // the dial and then reject us (no invitation, revoked, at max
            // degree). The backoff is cleared once a later pass finds the
            // seed still connected.
            let retrying = self.backoff.contains_key(&peer);
            let delay = self
                .backoff
                .get(&peer)
                .map_or(self.config.recovery_base_delay, |b| (b.delay * 2).min(max_delay));
            self.backoff.insert(
                peer,
                SeedBackoff {
                    next_attempt: Instant::now() + delay,
                    delay,
                },
            );
            match self
                .tcp
                .connect_addr(addr, self.disconnect_tx.clone())
                .await
            {
                Ok(sender) if sender.send(connect_msg).await.is_ok() => {
                    info!("Connected to seed peer {peer}");
                    connected += 1;
                }
                Ok(_) => debug!("Seed {peer} link closed before ConnectRequest"),
                Err(e) if !retrying => warn!("Failed to connect to seed {peer}: {e}"),
                Err(e) => debug!("Seed {peer} still unreachable: {e}"),
            }
        }

        if attempted && connected == 0 {
            info!("No seed peers reachable — we may be the first node");
        }
    }
}

/// Dial a peer by id and send the initial `ConnectRequest`.
/// `ConnectionEstablished` is emitted by `TopologyActor` once `ConnectAccept` arrives.
async fn connect_to_peer(
    tcp: &Arc<IrohTransport>,
    disconnect_tx: &mpsc::Sender<NodeId>,
    our_info: &NodeInfo,
    peer: NodeId,
) {
    let connect_msg = Message::ConnectRequest {
        from: our_info.clone(),
        nick: None,
        join_token: None,
    };
    match tcp.connect(peer, disconnect_tx.clone()).await {
        Ok(sender) => {
            if sender.send(connect_msg).await.is_ok() {
                debug!("Sent ConnectRequest to peer {peer} via discovery");
            }
        }
        Err(e) => {
            warn!("Failed to connect to peer {peer}: {e}");
        }
    }
}
