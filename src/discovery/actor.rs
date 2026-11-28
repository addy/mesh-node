use std::collections::HashMap;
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
use crate::protocol::messages::Message;
use crate::topology::departed::{DepartedPeers, SEED_COOLOFF};
use crate::transport::iroh::IrohTransport;

/// Commands sent to the DiscoveryActor.
pub enum DiscoveryCommand {
    /// Trigger a re-discovery cycle (e.g., after all connections lost).
    Rediscover,
}

/// Per-seed redial backoff.
struct SeedBackoff {
    next_attempt: Instant,
    delay: Duration,
}

pub struct DiscoveryActor {
    our_info: NodeInfo,
    config: MeshConfig,
    tcp: Arc<IrohTransport>,
    event_tx: broadcast::Sender<MeshEvent>,
    disconnect_tx: mpsc::Sender<NodeId>,
    cmd_rx: mpsc::Receiver<DiscoveryCommand>,
    mut_event_rx: broadcast::Receiver<MeshEvent>,
    /// Signalled after the initial discovery cycle completes.
    ready_tx: Option<oneshot::Sender<()>>,
    /// Peers that just left: not redialled until [`SEED_COOLOFF`] has passed.
    departed: DepartedPeers,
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
            ready_tx: Some(ready_tx),
            departed,
            backoff: HashMap::new(),
            shutdown,
        }
    }

    pub async fn run(mut self) {
        // LAN auto-discovery runs continuously in the background: as mDNS surfaces
        // local peers, we dial them (up to max_degree). This replaces the old UDP
        // broadcast request/response cycle.
        self.spawn_lan_discovery();

        // Bootstrap via configured seed tickets (WAN / cross-network entry point).
        self.connect_to_seeds().await;

        // Signal that the initial discovery pass is complete.
        if let Some(tx) = self.ready_tx.take() {
            let _ = tx.send(());
        }

        // While under-connected, keep retrying seeds we aren't linked to (with
        // per-seed backoff). Membership-driven rebalancing can't bring back a
        // seed it has forgotten, e.g. one that left and restarted.
        let mut seed_retry = tokio::time::interval(self.config.recovery_base_delay);
        seed_retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        seed_retry.tick().await;

        loop {
            tokio::select! {
                _ = self.shutdown.cancelled() => break,

                Some(cmd) = self.cmd_rx.recv() => {
                    match cmd {
                        DiscoveryCommand::Rediscover => {
                            info!("Re-discovery triggered");
                            self.connect_to_seeds().await;
                        }
                    }
                }

                event = self.mut_event_rx.recv() => {
                    if let Ok(MeshEvent::Disconnected) = event {
                        info!("Disconnected event received, re-bootstrapping via seeds");
                        self.connect_to_seeds().await;
                    }
                }

                _ = seed_retry.tick() => {
                    if self.tcp.peer_count().await < self.config.min_degree {
                        self.connect_to_seeds().await;
                    }
                }
            }
        }
    }

    /// Spawn a long-lived task that dials peers as mDNS discovers them on the LAN.
    /// No-op if mDNS is unavailable (bootstrap then relies on seeds).
    fn spawn_lan_discovery(&self) {
        let Some(mdns) = self.tcp.mdns() else {
            return;
        };
        let tcp = self.tcp.clone();
        let disconnect_tx = self.disconnect_tx.clone();
        let event_tx = self.event_tx.clone();
        let our_info = self.our_info.clone();
        let max_degree = self.config.max_degree;
        let departed = self.departed.clone();
        let shutdown = self.shutdown.clone();

        tokio::spawn(shutdown.clone().run_until_cancelled_owned(async move {
            let mut events = mdns.subscribe().await;
            while let Some(ev) = events.next().await {
                if let DiscoveryEvent::Discovered { endpoint_info, .. } = ev {
                    let peer = NodeId(endpoint_info.endpoint_id);
                    if peer == our_info.id || departed.left_within(&peer, SEED_COOLOFF) {
                        continue;
                    }
                    if tcp.peer_count().await >= max_degree {
                        continue;
                    }
                    if tcp.connected_peers().await.contains(&peer) {
                        continue;
                    }
                    connect_to_peer(&tcp, &disconnect_tx, &event_tx, &our_info, peer).await;
                }
            }
        }));
    }

    /// Dial the seeds we aren't connected to, skipping ones that just left or
    /// whose backoff hasn't elapsed.
    async fn connect_to_seeds(&mut self) {
        let mut connected = 0usize;
        let mut attempted = false;
        let max_delay = self.config.rebalance_interval.max(self.config.recovery_base_delay);
        for ticket in &self.config.seed_peers {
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
async fn connect_to_peer(
    tcp: &Arc<IrohTransport>,
    disconnect_tx: &mpsc::Sender<NodeId>,
    event_tx: &broadcast::Sender<MeshEvent>,
    our_info: &NodeInfo,
    peer: NodeId,
) {
    let connect_msg = Message::ConnectRequest {
        from: our_info.clone(),
    };
    match tcp.connect(peer, disconnect_tx.clone()).await {
        Ok(sender) => {
            if sender.send(connect_msg).await.is_ok() {
                info!("Connected to peer {peer} via discovery");
                let _ = event_tx.send(MeshEvent::ConnectionEstablished(peer));
            }
        }
        Err(e) => {
            warn!("Failed to connect to peer {peer}: {e}");
        }
    }
}
