use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use futures::stream::StreamExt;
use iroh_mdns_address_lookup::DiscoveryEvent;
use iroh_tickets::endpoint::EndpointTicket;
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::config::MeshConfig;
use crate::event::MeshEvent;
use crate::identity::{NodeId, NodeInfo};
use crate::membership::actor::MembershipQuery;
use crate::protocol::messages::{Message, RejectReason};
use crate::topology::departed::{DepartedPeers, SEED_COOLOFF};
use crate::transport::iroh::IrohTransport;

/// Maximum number of LAN mDNS peers tracked for retry.
const MAX_LAN_PEERS: usize = 256;

/// Maximum exponential backoff cap for network / dial failures (`ONB-10`).
const NETWORK_BACKOFF_CAP: Duration = Duration::from_secs(15);

/// Gentle fixed retry interval when awaiting approval on LAN (`ONB-10`).
const APPROVAL_POLL_LAN: Duration = Duration::from_secs(3);

/// Gentle fixed retry interval when awaiting approval on WAN (`ONB-10`).
const APPROVAL_POLL_WAN: Duration = Duration::from_secs(5);

/// Live connection/retry state of a configured seed peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeedState {
    Connected,
    Dialing,
    Backoff {
        retry_in_secs: u64,
        last_error: Option<String>,
    },
    Rejected(RejectReason),
}

/// Diagnostic snapshot of a configured seed peer.
#[derive(Debug, Clone)]
pub struct SeedDiag {
    pub peer: NodeId,
    pub relay_hint: Option<iroh::RelayUrl>,
    pub state: SeedState,
}

/// Commands sent to the DiscoveryActor.
pub enum DiscoveryCommand {
    /// Trigger a re-discovery cycle (e.g., after all connections lost).
    Rediscover,
    /// Actively dial a specific peer (e.g., right after inviting them).
    DialPeer(NodeId),
    /// Dynamically add (or update) a seed ticket at runtime and dial immediately.
    AddSeed(EndpointTicket),
    /// Remove a configured seed peer at runtime.
    RemoveSeed(NodeId),
    /// Clear all peer backoffs (including rejection-pause flags) and dial immediately.
    ResetBackoff,
    /// Query diagnostic status of all configured seed peers.
    GetSeedStatus(oneshot::Sender<Vec<SeedDiag>>),
    /// Update the display nickname sent in outbound `ConnectRequest` hints.
    UpdateNick(String),
}

/// Per-peer redial backoff.
struct SeedBackoff {
    next_attempt: Instant,
    delay: Duration,
}

/// Per-peer diagnostic and rejection tracking.
#[derive(Default)]
struct PeerTracking {
    dialing: bool,
    attempts: u32,
    last_error: Option<String>,
    last_rejection: Option<RejectReason>,
    /// Set on `KeyRevoked` / `InvalidJoinToken` to stop automatic retries until `ResetBackoff`.
    paused: bool,
}

pub struct DiscoveryActor {
    our_info: NodeInfo,
    our_nick: Option<String>,
    /// Single-use join token consumed on initial connect and zeroized on admission/rejection.
    join_token: Option<Zeroizing<[u8; 32]>>,
    config: MeshConfig,
    /// Mutable seed list (initialized from `config.seed_peers`, updated via `AddSeed`/`RemoveSeed`).
    seeds: Vec<EndpointTicket>,
    tcp: Arc<IrohTransport>,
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
    tracking: HashMap<NodeId, PeerTracking>,
    shutdown: CancellationToken,
}

impl DiscoveryActor {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        our_info: NodeInfo,
        join_token: Option<Zeroizing<[u8; 32]>>,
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
        let seeds = config.seed_peers.clone();
        let our_nick = config.initial_nick.clone();
        Self {
            our_info,
            our_nick,
            join_token,
            config,
            seeds,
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
            tracking: HashMap::new(),
            shutdown,
        }
    }

    fn approval_poll_delay(&self) -> Duration {
        let base = if self.config.rebalance_interval >= Duration::from_secs(15) {
            APPROVAL_POLL_WAN
        } else {
            APPROVAL_POLL_LAN
        };
        // Respect fast test configs where rebalance_interval < 3s.
        base.min(self.config.rebalance_interval)
            .max(self.config.recovery_base_delay)
    }

    fn network_backoff_cap(&self) -> Duration {
        NETWORK_BACKOFF_CAP.max(self.config.recovery_base_delay)
    }

    fn clear_join_token(&mut self) {
        // Dropping Zeroizing<[u8; 32]> zeroizes the secret bytes immediately.
        let _ = self.join_token.take();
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
                    self.handle_command(cmd).await;
                }

                event = self.mut_event_rx.recv() => {
                    self.handle_event(event).await;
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

    async fn handle_command(&mut self, cmd: DiscoveryCommand) {
        match cmd {
            DiscoveryCommand::Rediscover => {
                info!("Re-discovery triggered");
                self.connect_to_seeds().await;
                self.connect_to_lan_peers().await;
            }
            DiscoveryCommand::DialPeer(peer) => {
                self.handle_dial_peer(peer).await;
            }
            DiscoveryCommand::AddSeed(ticket) => {
                let peer = NodeId(ticket.endpoint_addr().id);
                if peer == self.our_info.id {
                    return;
                }
                if let Some(existing) = self
                    .seeds
                    .iter_mut()
                    .find(|t| NodeId(t.endpoint_addr().id) == peer)
                {
                    *existing = ticket;
                } else {
                    self.seeds.push(ticket);
                }
                self.backoff.remove(&peer);
                self.departed.clear(&peer);
                if let Some(track) = self.tracking.get_mut(&peer) {
                    track.paused = false;
                    track.last_rejection = None;
                    track.last_error = None;
                    track.attempts = 0;
                }
                info!("Added runtime seed {peer}; dialing immediately");
                self.connect_to_seeds().await;
            }
            DiscoveryCommand::RemoveSeed(peer) => {
                self.seeds
                    .retain(|t| NodeId(t.endpoint_addr().id) != peer);
                self.backoff.remove(&peer);
                self.tracking.remove(&peer);
                info!("Removed runtime seed {peer}");
            }
            DiscoveryCommand::ResetBackoff => {
                info!("Resetting all seed/LAN backoffs and reconnecting");
                self.backoff.clear();
                for track in self.tracking.values_mut() {
                    track.paused = false;
                    track.last_rejection = None;
                    track.last_error = None;
                    track.attempts = 0;
                }
                for ticket in &self.seeds {
                    let peer = NodeId(ticket.endpoint_addr().id);
                    self.departed.clear(&peer);
                }
                for &peer in &self.lan_peers {
                    self.departed.clear(&peer);
                }
                self.connect_to_seeds().await;
                self.connect_to_lan_peers().await;
            }
            DiscoveryCommand::GetSeedStatus(reply) => {
                let connected: HashSet<NodeId> =
                    self.tcp.connected_peers().await.into_iter().collect();
                let now = Instant::now();
                let diags: Vec<SeedDiag> = self
                    .seeds
                    .iter()
                    .map(|ticket| {
                        let addr = ticket.endpoint_addr();
                        let peer = NodeId(addr.id);
                        let relay_hint = addr.relay_urls().next().cloned();
                        let state = if connected.contains(&peer) {
                            SeedState::Connected
                        } else if let Some(track) = self.tracking.get(&peer) {
                            if track.dialing {
                                SeedState::Dialing
                            } else if let Some(ref reason) = track.last_rejection {
                                SeedState::Rejected(reason.clone())
                            } else {
                                let retry_in_secs = self
                                    .backoff
                                    .get(&peer)
                                    .map_or(0, |b| b.next_attempt.saturating_duration_since(now).as_secs());
                                SeedState::Backoff {
                                    retry_in_secs,
                                    last_error: track.last_error.clone(),
                                }
                            }
                        } else {
                            let retry_in_secs = self
                                .backoff
                                .get(&peer)
                                .map_or(0, |b| b.next_attempt.saturating_duration_since(now).as_secs());
                            SeedState::Backoff {
                                retry_in_secs,
                                last_error: None,
                            }
                        };
                        SeedDiag {
                            peer,
                            relay_hint,
                            state,
                        }
                    })
                    .collect();
                let _ = reply.send(diags);
            }
            DiscoveryCommand::UpdateNick(nick) => {
                self.our_nick = Some(nick);
            }
        }
    }

    async fn handle_event(&mut self, event: Result<MeshEvent, broadcast::error::RecvError>) {
        match event {
            Ok(MeshEvent::ConnectionEstablished(peer)) => {
                self.backoff.remove(&peer);
                if let Some(track) = self.tracking.get_mut(&peer) {
                    track.dialing = false;
                    track.last_error = None;
                    track.last_rejection = None;
                    track.paused = false;
                    track.attempts = 0;
                }
                // Single-use join token is consumed once admitted; zeroize it immediately.
                self.clear_join_token();
            }
            Ok(MeshEvent::ConnectionRejected { peer, reason }) => {
                let approval_delay = self.approval_poll_delay();
                let track = self.tracking.entry(peer).or_default();
                track.dialing = false;
                track.last_rejection = Some(reason.clone());
                match reason {
                    RejectReason::KeyRevoked => {
                        track.paused = true;
                        self.backoff.remove(&peer);
                        info!("Paused automatic retries to {peer} (key revoked)");
                    }
                    RejectReason::InvalidJoinToken => {
                        track.paused = true;
                        self.backoff.remove(&peer);
                        self.clear_join_token();
                        info!("Paused automatic retries to {peer} (invalid join token)");
                    }
                    RejectReason::AwaitingApproval | RejectReason::NoInvitation => {
                        track.paused = false;
                        self.backoff.insert(
                            peer,
                            SeedBackoff {
                                next_attempt: Instant::now() + approval_delay,
                                delay: approval_delay,
                            },
                        );
                    }
                    RejectReason::AtMaxDegree | RejectReason::Other(_) => {
                        track.paused = false;
                    }
                }
            }
            Ok(MeshEvent::Disconnected) => {
                info!("Disconnected event received, re-bootstrapping via seeds");
                self.connect_to_seeds().await;
                self.connect_to_lan_peers().await;
            }
            _ => {}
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
        if let Some(track) = self.tracking.get_mut(&peer) {
            track.paused = false;
            track.last_rejection = None;
        }

        // Dial in a background task so DiscoveryActor isn't stalled if the
        // invited peer is not yet online.
        let tcp = self.tcp.clone();
        let disconnect_tx = self.disconnect_tx.clone();
        let our_info = self.our_info.clone();
        let our_nick = self.our_nick.clone();
        let join_token = self.join_token.as_deref().copied();
        let shutdown = self.shutdown.clone();
        tokio::spawn(shutdown.run_until_cancelled_owned(async move {
            connect_to_peer(&tcp, &disconnect_tx, &our_info, our_nick, join_token, peer).await;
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
        if self.tracking.get(&peer).is_some_and(|t| t.paused) {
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

        let max_delay = self.network_backoff_cap();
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

        connect_to_peer(
            &self.tcp,
            &self.disconnect_tx,
            &self.our_info,
            self.our_nick.clone(),
            self.join_token.as_deref().copied(),
            peer,
        )
        .await;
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

    /// Dial the seeds we aren't connected to, skipping ones that just left,
    /// are paused due to revocation/invalid token, or whose backoff hasn't elapsed.
    async fn connect_to_seeds(&mut self) {
        let mut connected = 0usize;
        let mut attempted = false;
        let max_delay = self.network_backoff_cap();
        let seeds = self.seeds.clone();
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
                if let Some(track) = self.tracking.get_mut(&peer) {
                    track.dialing = false;
                    track.last_error = None;
                    track.last_rejection = None;
                    track.attempts = 0;
                }
                connected += 1;
                continue;
            }
            if self.tracking.get(&peer).is_some_and(|t| t.paused) {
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
                nick: self.our_nick.clone(),
                join_token: self.join_token.as_deref().copied(),
            };
            // Back off on every attempt, successful or not: a seed can take
            // the dial and then reject us (no invitation, revoked, at max
            // degree). Rejection handlers refine this delay per RejectReason.
            let retrying = self.backoff.contains_key(&peer);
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

            self.tracking.entry(peer).or_default().dialing = true;
            let dial_res = self
                .tcp
                .connect_addr(addr, self.disconnect_tx.clone())
                .await;
            let track = self.tracking.entry(peer).or_default();
            track.dialing = false;

            match dial_res {
                Ok(sender) if sender.send(connect_msg).await.is_ok() => {
                    info!("Connected to seed peer {peer}");
                    track.last_error = None;
                    track.attempts = 0;
                    connected += 1;
                }
                Ok(_) => {
                    debug!("Seed {peer} link closed before ConnectRequest");
                }
                Err(e) => {
                    let err_str = e.to_string();
                    track.attempts = track.attempts.saturating_add(1);
                    let changed = track.last_error.as_deref() != Some(err_str.as_str());
                    let hit_retry_notice = self.config.max_discovery_retries > 0
                        && track.attempts == self.config.max_discovery_retries;
                    if !retrying || changed {
                        warn!("Failed to connect to seed {peer}: {err_str}");
                        let _ = self.event_tx.send(MeshEvent::SeedDialFailed {
                            peer,
                            reason: err_str.clone(),
                        });
                    } else if hit_retry_notice {
                        warn!(
                            "Seed {peer} still unreachable after {} attempts ({err_str}); continuing background retries",
                            track.attempts
                        );
                        let _ = self.event_tx.send(MeshEvent::SeedDialFailed {
                            peer,
                            reason: format!(
                                "unreachable after {} attempts: {err_str}",
                                track.attempts
                            ),
                        });
                    } else {
                        debug!("Seed {peer} still unreachable: {err_str}");
                    }
                    track.last_error = Some(err_str);
                }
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
    nick: Option<String>,
    join_token: Option<[u8; 32]>,
    peer: NodeId,
) {
    let connect_msg = Message::ConnectRequest {
        from: our_info.clone(),
        nick,
        join_token,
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
