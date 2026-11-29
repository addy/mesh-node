use std::sync::Arc;
use std::time::Duration;

use rand::seq::SliceRandom;
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::chat::actor::ChatControl;
use crate::config::MeshConfig;
use crate::crypto::Keypair;
use crate::error::{MeshError, Result};
use crate::event::MeshEvent;
use crate::identity::{EndpointId, NodeId, NodeInfo};
use crate::invitation::{self, Invitation, KeyRotation, Revocation, Role, TrustRecord};
use crate::membership::phi::PhiAccrualDetector;
use crate::membership::state::{generation_of, wall_clock_generation, Forget, ScuttlebuttState};
use crate::membership::trust::{JoinTokenStore, TrustStore, MAX_TRUST_RECORDS_PER_DELTA};
use crate::plumtree::actor::PlumtreeControl;
use crate::protocol::messages::{Message, SignedScuttlebuttEntry};
use crate::router::InboundMessage;
use crate::topology::actor::{AliveQuery, TopologyControl};
use crate::transport::iroh::IrohTransport;

/// Info about a mesh member, resolved from Scuttlebutt state.
#[derive(Debug, Clone)]
pub struct MemberInfo {
    pub node_id: NodeId,
    pub pub_key: [u8; 32],
    pub nick: Option<String>,
    pub status: Option<String>,
}

pub enum MembershipQuery {
    SetLocal {
        key: String,
        value: Vec<u8>,
        reply: oneshot::Sender<Result<()>>,
    },
    Invite {
        invitation: Invitation,
        reply: oneshot::Sender<Result<()>>,
    },
    Revoke {
        revocation: Revocation,
        reply: oneshot::Sender<Result<()>>,
    },
    RotateKey {
        rotation: KeyRotation,
        reply: oneshot::Sender<Result<()>>,
    },
    CheckInvitation {
        pub_key: [u8; 32],
        reply: oneshot::Sender<bool>,
    },
    GetPubKey {
        node_id: NodeId,
        reply: oneshot::Sender<Option<[u8; 32]>>,
    },
    GetPrekey {
        node_id: NodeId,
        reply: oneshot::Sender<Option<Vec<u8>>>,
    },
    GetAllPubKeys {
        reply: oneshot::Sender<Vec<(NodeId, [u8; 32])>>,
    },
    GetMembers {
        reply: oneshot::Sender<Vec<MemberInfo>>,
    },
    CheckRevocation {
        pub_key: [u8; 32],
        reply: oneshot::Sender<bool>,
    },
    CreateJoinToken {
        uses: u32,
        ttl: Duration,
        role: Role,
        reply: oneshot::Sender<[u8; 32]>,
    },
    RedeemJoinToken {
        peer: NodeId,
        token: [u8; 32],
        reply: oneshot::Sender<bool>,
    },
}

/// How long membership rejects stale state about a node it forgot (left or
/// died). Generation / version floors still let a restarted or falsely
/// suspected node straight back in.
const FORGET_TOMBSTONE_TTL: std::time::Duration = std::time::Duration::from_secs(600);

/// Deliver an internal control message non-lossily without risking actor-query
/// deadlocks: fast-path `try_send`, falling back to a spawned async `send` only
/// if the bounded control channel is momentarily full.
fn send_control<T: Send + 'static>(tx: &mpsc::Sender<T>, msg: T) {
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

pub struct MembershipActor {
    our_id: NodeId,
    #[allow(dead_code)]
    our_info: NodeInfo,
    keypair: Keypair,
    config: MeshConfig,
    state: ScuttlebuttState,
    trust_store: TrustStore,
    join_tokens: JoinTokenStore,
    phi: PhiAccrualDetector,
    tcp: Arc<IrohTransport>,
    event_tx: broadcast::Sender<MeshEvent>,
    topology_ctrl_tx: mpsc::Sender<TopologyControl>,
    plumtree_ctrl_tx: mpsc::Sender<PlumtreeControl>,
    chat_ctrl_tx: mpsc::Sender<ChatControl>,
    msg_rx: mpsc::Receiver<InboundMessage>,
    alive_query_rx: mpsc::Receiver<AliveQuery>,
    membership_query_rx: mpsc::Receiver<MembershipQuery>,
    /// Monotonic start instant, used to compute elapsed ms.
    epoch: Instant,
    shutdown: CancellationToken,
}

impl MembershipActor {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        our_id: NodeId,
        our_info: NodeInfo,
        keypair: Keypair,
        config: MeshConfig,
        tcp: Arc<IrohTransport>,
        event_tx: broadcast::Sender<MeshEvent>,
        topology_ctrl_tx: mpsc::Sender<TopologyControl>,
        plumtree_ctrl_tx: mpsc::Sender<PlumtreeControl>,
        chat_ctrl_tx: mpsc::Sender<ChatControl>,
        msg_rx: mpsc::Receiver<InboundMessage>,
        alive_query_rx: mpsc::Receiver<AliveQuery>,
        membership_query_rx: mpsc::Receiver<MembershipQuery>,
        shutdown: CancellationToken,
    ) -> Self {
        let mesh_id = config.mesh_id();
        let mut state = ScuttlebuttState::with_generation_and_keypair(
            our_id,
            wall_clock_generation(),
            keypair.clone(),
            mesh_id,
        );
        // Seed an initial signed heartbeat so peers learn about us on the first gossip round.
        state.bump_heartbeat();

        let trust_store = TrustStore::new(
            *our_id.as_bytes(),
            config.founder_pub_key,
            config.trust_store_path.clone(),
        );

        let phi = PhiAccrualDetector::with_ghost_timeout(
            config.phi_threshold,
            config.phi_max_samples,
            config.effective_ghost_timeout(),
        );

        Self {
            our_id,
            our_info,
            keypair,
            config,
            state,
            trust_store,
            join_tokens: JoinTokenStore::new(),
            phi,
            tcp,
            event_tx,
            topology_ctrl_tx,
            plumtree_ctrl_tx,
            chat_ctrl_tx,
            msg_rx,
            alive_query_rx,
            membership_query_rx,
            epoch: Instant::now(),
            shutdown,
        }
    }

    fn now_ms(&self) -> f64 {
        self.epoch.elapsed().as_secs_f64() * 1000.0
    }

    pub async fn run(mut self) {
        let mut gossip_interval = tokio::time::interval(self.config.gossip_interval);
        let mut heartbeat_interval = tokio::time::interval(self.config.heartbeat_interval);
        let mut phi_check_interval = tokio::time::interval(self.config.phi_check_interval);

        // Skip immediate first ticks
        gossip_interval.tick().await;
        heartbeat_interval.tick().await;
        phi_check_interval.tick().await;

        loop {
            tokio::select! {
                _ = self.shutdown.cancelled() => break,

                Some((from, msg)) = self.msg_rx.recv() => {
                    self.handle_message(from, msg).await;
                }

                Some(query) = self.alive_query_rx.recv() => {
                    let members = self.alive_members();
                    let _ = query.0.send(members);
                }

                Some(query) = self.membership_query_rx.recv() => {
                    self.handle_membership_query(query).await;
                }

                _ = heartbeat_interval.tick() => {
                    self.state.bump_heartbeat();
                }

                _ = gossip_interval.tick() => {
                    self.gossip_round().await;
                }

                _ = phi_check_interval.tick() => {
                    self.check_failures();
                }
            }
        }
    }

    async fn handle_message(&mut self, sender: NodeId, msg: Message) {
        let wall_ms = invitation::now_ms();
        match msg {
            Message::ScuttlebuttDigest {
                digests, trust_ids, ..
            } => {
                debug!("ScuttlebuttDigest from {sender}");

                if self.trust_store.is_revoked(sender.as_bytes(), wall_ms) {
                    debug!("Ignoring ScuttlebuttDigest from revoked peer {sender}");
                    return;
                }

                let was_known = self.state.contains_node(&sender);

                // Compute deltas for them (excluding revoked nodes).
                let deltas_for_them: Vec<SignedScuttlebuttEntry> = self
                    .state
                    .apply_digest(&digests)
                    .into_iter()
                    .filter(|e| !self.trust_store.is_revoked(e.node.as_bytes(), wall_ms))
                    .collect();
                let trust_records_for_them = self
                    .trust_store
                    .missing_for(&trust_ids, MAX_TRUST_RECORDS_PER_DELTA);

                if !deltas_for_them.is_empty() || !trust_records_for_them.is_empty() {
                    let delta_msg = Message::ScuttlebuttDelta {
                        from: self.our_id,
                        deltas: deltas_for_them,
                        trust_records: trust_records_for_them,
                    };
                    let _ = self.tcp.send_to(sender, delta_msg).await;
                }

                // Filter revoked nodes from their digest so we don't request revoked state.
                let filtered_digests: Vec<(NodeId, Vec<(String, u64)>)> = digests
                    .into_iter()
                    .filter(|(node, _)| !self.trust_store.is_revoked(node.as_bytes(), wall_ms))
                    .collect();

                if self.state.is_behind(&filtered_digests)
                    || self.trust_store.is_behind(&trust_ids)
                {
                    let digest_reply = Message::ScuttlebuttDigest {
                        from: self.our_id,
                        digests: self.state.build_digest(),
                        trust_ids: self.trust_store.record_ids(),
                    };
                    let _ = self.tcp.send_to(sender, digest_reply).await;
                }

                if !was_known {
                    self.phi.record_seen(sender, self.now_ms());
                    let _ = self.event_tx.send(MeshEvent::NodeJoined(sender));
                    let _ = self.event_tx.send(MeshEvent::MembershipChanged);
                    send_control(&self.chat_ctrl_tx, ChatControl::PeerJoined(sender));
                }
            }

            Message::ScuttlebuttDelta {
                deltas,
                trust_records,
                ..
            } => {
                debug!(
                    "ScuttlebuttDelta from {sender} with {} KV entries, {} trust records",
                    deltas.len(),
                    trust_records.len()
                );

                if self.trust_store.is_revoked(sender.as_bytes(), wall_ms) {
                    debug!("Ignoring ScuttlebuttDelta from revoked peer {sender}");
                    return;
                }

                // 1. Apply durable trust records first (invitations, key rotations, revocations).
                let (newly_revoked, newly_rotated) =
                    self.trust_store.apply_records_detailed(trust_records, wall_ms);
                for (old_pk, new_pk) in newly_rotated {
                    if let (Ok(old_ep), Ok(new_ep)) =
                        (EndpointId::from_bytes(&old_pk), EndpointId::from_bytes(&new_pk))
                    {
                        let _ = self.event_tx.send(MeshEvent::KeyRotated {
                            old_peer: NodeId(old_ep),
                            new_peer: NodeId(new_ep),
                        });
                    }
                }
                for revoked_pk in newly_revoked {
                    self.enforce_revocation(revoked_pk);
                }

                // If sender itself was just revoked in this batch, stop immediately.
                if self.trust_store.is_revoked(sender.as_bytes(), wall_ms) {
                    return;
                }

                // 2. Filter out deltas belonging to revoked nodes.
                let filtered_deltas: Vec<SignedScuttlebuttEntry> = deltas
                    .into_iter()
                    .filter(|e| !self.trust_store.is_revoked(e.node.as_bytes(), wall_ms))
                    .collect();

                let heartbeat_version = |state: &ScuttlebuttState, node: &NodeId| {
                    state.get(node, "heartbeat").map_or(0, |(_, v)| v)
                };
                let hb_before: Vec<(NodeId, u64)> = filtered_deltas
                    .iter()
                    .filter(|e| e.key == "heartbeat")
                    .map(|e| (e.node, heartbeat_version(&self.state, &e.node)))
                    .collect();

                let previously_known: Vec<NodeId> = self.state.known_nodes();
                let changed = self.state.apply_deltas(&filtered_deltas);

                let now_ms = self.now_ms();
                for (node, before) in hb_before {
                    let after = heartbeat_version(&self.state, &node);
                    if after > before {
                        if is_new_incarnation(before, after) {
                            debug!("Node {node} restarted (new generation)");
                            self.phi.remove(&node);
                        }
                        self.phi.record_heartbeat(node, now_ms);
                    }
                }

                for node_id in &changed {
                    if !previously_known.contains(node_id) {
                        self.phi.record_seen(*node_id, now_ms);
                        let _ = self.event_tx.send(MeshEvent::NodeJoined(*node_id));
                        send_control(&self.chat_ctrl_tx, ChatControl::PeerJoined(*node_id));
                    }
                }

                if !changed.is_empty() {
                    let _ = self.event_tx.send(MeshEvent::MembershipChanged);
                }
            }

            // Only the node itself can announce its leave.
            // Note: TrustStore is completely separate from ScuttlebuttState, so
            // any invitations/revocations authored by `id` SURVIVE permanently!
            Message::Leave { id } if id == sender => {
                let was_known = self.state.contains_node(&id);
                let until = std::time::Instant::now() + FORGET_TOMBSTONE_TTL;
                self.state.forget(&id, Forget::Left, until);
                self.phi.remove(&id);
                if was_known {
                    info!("Node {id} left; forgetting ephemeral KV state");
                    let _ = self.event_tx.send(MeshEvent::MembershipChanged);
                }
            }

            _ => {}
        }
    }

    /// Actively enforce a newly-effective revocation across Membership,
    /// Topology, and Plumtree actors.
    fn enforce_revocation(&mut self, revoked_pub_key: [u8; 32]) {
        let Ok(ep_id) = EndpointId::from_bytes(&revoked_pub_key) else {
            return;
        };
        let revoked_id = NodeId(ep_id);
        if revoked_id == self.our_id {
            return;
        }
        info!("Actively enforcing revocation of peer {revoked_id}");
        let until = std::time::Instant::now() + FORGET_TOMBSTONE_TTL;
        self.state.forget(&revoked_id, Forget::Left, until);
        self.state.remove_node(&revoked_id);
        self.phi.remove(&revoked_id);

        let _ = self.event_tx.send(MeshEvent::PeerRevoked(revoked_id));
        let _ = self.event_tx.send(MeshEvent::MembershipChanged);
        send_control(
            &self.topology_ctrl_tx,
            TopologyControl::PeerRevoked(revoked_id),
        );
        send_control(
            &self.plumtree_ctrl_tx,
            PlumtreeControl::PeerRevoked(revoked_id),
        );
        send_control(&self.chat_ctrl_tx, ChatControl::PeerRevoked(revoked_id));
    }

    async fn gossip_round(&mut self) {
        let peers = self.tcp.connected_peers().await;
        if peers.is_empty() {
            return;
        }

        let target = {
            let mut rng = rand::thread_rng();
            *peers.choose(&mut rng).unwrap()
        };

        let msg = Message::ScuttlebuttDigest {
            from: self.our_id,
            digests: self.state.build_digest(),
            trust_ids: self.trust_store.record_ids(),
        };

        if let Err(e) = self.tcp.send_to(target, msg).await {
            warn!("Failed to send gossip digest to {target}: {e}");
        }
    }

    fn check_failures(&mut self) {
        self.state.expire_tombstones(std::time::Instant::now());
        let now_ms = self.now_ms();
        let known: Vec<NodeId> = self
            .state
            .known_nodes()
            .into_iter()
            .filter(|id| *id != self.our_id)
            .collect();

        for node_id in known {
            if self.phi.is_dead(&node_id, now_ms) {
                match self.phi.phi(&node_id, now_ms) {
                    Some(phi_val) => info!("Node {node_id} declared dead (phi={phi_val:.1})"),
                    None => info!("Node {node_id} expired as inactive ghost"),
                }
                let until = std::time::Instant::now() + FORGET_TOMBSTONE_TTL;
                self.state.forget(&node_id, Forget::Died, until);
                self.state.remove_node(&node_id);
                self.phi.remove(&node_id);
                let _ = self.event_tx.send(MeshEvent::NodeDied(node_id));
                let _ = self.event_tx.send(MeshEvent::MembershipChanged);
                send_control(&self.topology_ctrl_tx, TopologyControl::NodeDied(node_id));
                send_control(
                    &self.plumtree_ctrl_tx,
                    PlumtreeControl::ConnectionLost(node_id),
                );
            }
        }
    }

    async fn handle_membership_query(&mut self, query: MembershipQuery) {
        let wall_ms = invitation::now_ms();
        match query {
            MembershipQuery::SetLocal { key, value, reply } => {
                let res = if self.state.set_local(&key, value) {
                    Ok(())
                } else {
                    Err(MeshError::Config(format!(
                        "disallowed or oversized Scuttlebutt key '{key}'"
                    )))
                };
                let _ = reply.send(res);
            }
            MembershipQuery::Invite { invitation, reply } => {
                let rec = TrustRecord::Invitation(invitation.clone());
                let res = self.trust_store.insert_local_invitation(invitation, wall_ms);
                match res {
                    Ok(was_new) => {
                        if was_new {
                            // Proactively gossip the new invitation to admitted peers.
                            let delta = Message::ScuttlebuttDelta {
                                from: self.our_id,
                                deltas: Vec::new(),
                                trust_records: vec![rec],
                            };
                            self.tcp.broadcast_msg(delta).await;
                        }
                        let _ = reply.send(Ok(()));
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                }
            }
            MembershipQuery::Revoke { revocation, reply } => {
                let revoked_pk = revocation.revoked_pub_key;
                let rec = TrustRecord::Revocation(revocation.clone());
                let res = self.trust_store.insert_local_revocation(revocation, wall_ms);
                match res {
                    Ok(newly_revoked) => {
                        if newly_revoked {
                            // Broadcast the revocation to admitted peers BEFORE disconnecting
                            // so other nodes immediately learn and enforce it too.
                            let delta = Message::ScuttlebuttDelta {
                                from: self.our_id,
                                deltas: Vec::new(),
                                trust_records: vec![rec],
                            };
                            self.tcp.broadcast_msg(delta).await;
                            self.enforce_revocation(revoked_pk);
                        }
                        let _ = reply.send(Ok(()));
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                }
            }
            MembershipQuery::RotateKey { rotation, reply } => {
                let old_pk = rotation.old_pub_key;
                let new_pk = rotation.new_pub_key;
                let rec = TrustRecord::KeyRotation(rotation.clone());
                let res = self.trust_store.insert_local_key_rotation(rotation, wall_ms);
                match res {
                    Ok(was_new) => {
                        if was_new {
                            let delta = Message::ScuttlebuttDelta {
                                from: self.our_id,
                                deltas: Vec::new(),
                                trust_records: vec![rec],
                            };
                            self.tcp.broadcast_msg(delta).await;
                            if let (Ok(old_ep), Ok(new_ep)) =
                                (EndpointId::from_bytes(&old_pk), EndpointId::from_bytes(&new_pk))
                            {
                                let _ = self.event_tx.send(MeshEvent::KeyRotated {
                                    old_peer: NodeId(old_ep),
                                    new_peer: NodeId(new_ep),
                                });
                            }
                            self.enforce_revocation(old_pk);
                        }
                        let _ = reply.send(Ok(()));
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                }
            }
            MembershipQuery::CheckInvitation { pub_key, reply } => {
                let invited = self.trust_store.is_invited(&pub_key, wall_ms);
                let _ = reply.send(invited);
            }
            MembershipQuery::GetPubKey { node_id, reply } => {
                let pub_key = (self.state.contains_node(&node_id)
                    && !self.trust_store.is_revoked(node_id.as_bytes(), wall_ms))
                .then(|| *node_id.as_bytes());
                let _ = reply.send(pub_key);
            }
            MembershipQuery::GetPrekey { node_id, reply } => {
                let prekey = if self.trust_store.is_revoked(node_id.as_bytes(), wall_ms) {
                    None
                } else {
                    self.state
                        .get(&node_id, "prekey")
                        .map(|(val, _)| val.to_vec())
                };
                let _ = reply.send(prekey);
            }
            MembershipQuery::GetAllPubKeys { reply } => {
                let pub_keys: Vec<(NodeId, [u8; 32])> = self
                    .state
                    .known_nodes()
                    .into_iter()
                    .filter(|id| {
                        *id != self.our_id && !self.trust_store.is_revoked(id.as_bytes(), wall_ms)
                    })
                    .map(|id| (id, *id.as_bytes()))
                    .collect();
                let _ = reply.send(pub_keys);
            }
            MembershipQuery::CheckRevocation { pub_key, reply } => {
                let revoked = self.trust_store.is_revoked(&pub_key, wall_ms);
                let _ = reply.send(revoked);
            }
            MembershipQuery::CreateJoinToken {
                uses,
                ttl,
                role,
                reply,
            } => {
                let secret = self
                    .join_tokens
                    .create(uses, ttl, role, std::time::Instant::now());
                let _ = reply.send(secret);
            }
            MembershipQuery::RedeemJoinToken { peer, token, reply } => {
                // Revocation ALWAYS wins — never redeem a join token for a revoked peer.
                if self.trust_store.is_revoked(peer.as_bytes(), wall_ms) {
                    let _ = reply.send(false);
                    return;
                }
                let Some(role) =
                    self.join_tokens
                        .redeem(peer, &token, std::time::Instant::now())
                else {
                    let _ = reply.send(false);
                    return;
                };
                let inv = invitation::create_invitation(
                    &self.keypair,
                    self.trust_store.mesh_id(),
                    *peer.as_bytes(),
                    role,
                    wall_ms,
                    None,
                );
                let rec = TrustRecord::Invitation(inv.clone());
                match self.trust_store.insert_local_invitation(inv, wall_ms) {
                    Ok(was_new) => {
                        if was_new {
                            let delta = Message::ScuttlebuttDelta {
                                from: self.our_id,
                                deltas: Vec::new(),
                                trust_records: vec![rec],
                            };
                            self.tcp.broadcast_msg(delta).await;
                        }
                        info!("Redeemed join token for peer {peer} (role={role})");
                        let _ = reply.send(true);
                    }
                    Err(e) => {
                        warn!("Failed to mint invitation after join token redemption for {peer}: {e}");
                        let _ = reply.send(false);
                    }
                }
            }
            MembershipQuery::GetMembers { reply } => {
                let members: Vec<MemberInfo> = self
                    .state
                    .known_nodes()
                    .into_iter()
                    .filter(|id| {
                        *id != self.our_id && !self.trust_store.is_revoked(id.as_bytes(), wall_ms)
                    })
                    .map(|id| {
                        let nick = self
                            .state
                            .get(&id, "nick")
                            .and_then(|(bytes, _)| String::from_utf8(bytes.to_vec()).ok());
                        let status = self
                            .state
                            .get(&id, "status")
                            .and_then(|(bytes, _)| String::from_utf8(bytes.to_vec()).ok())
                            .filter(|s| !s.is_empty());
                        MemberInfo {
                            node_id: id,
                            pub_key: *id.as_bytes(),
                            nick,
                            status,
                        }
                    })
                    .collect();
                let _ = reply.send(members);
            }
        }
    }

    fn alive_members(&self) -> Vec<NodeInfo> {
        let wall_ms = invitation::now_ms();
        self.state
            .known_nodes()
            .into_iter()
            .filter(|id| *id != self.our_id && !self.trust_store.is_revoked(id.as_bytes(), wall_ms))
            .map(|id| NodeInfo { id })
            .collect()
    }
}

/// Whether a heartbeat moving from version `before` to `after` crossed into a
/// new generation, i.e. the node restarted. `before == 0` means we had no
/// heartbeat for it yet (first sighting, not a restart).
fn is_new_incarnation(before: u64, after: u64) -> bool {
    before != 0 && generation_of(after) != generation_of(before)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::state::GENERATION_SHIFT;

    #[test]
    fn new_incarnation_detected_only_on_generation_change() {
        let v = |g: u64, c: u64| (g << GENERATION_SHIFT) + c;
        assert!(!is_new_incarnation(0, v(7, 1)), "first sighting");
        assert!(!is_new_incarnation(v(7, 1), v(7, 9)), "same run");
        assert!(is_new_incarnation(v(7, 900), v(8, 1)), "restart");
    }
}
