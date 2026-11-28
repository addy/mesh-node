use std::sync::Arc;

use rand::seq::SliceRandom;
use tokio::sync::{broadcast, mpsc};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use tokio::sync::oneshot;

use crate::config::MeshConfig;
use crate::event::MeshEvent;
use crate::identity::{NodeId, NodeInfo};
use crate::invitation;
use crate::membership::phi::PhiAccrualDetector;
use crate::membership::state::ScuttlebuttState;
use crate::protocol::messages::Message;
use crate::router::InboundMessage;
use crate::topology::actor::AliveQuery;
use crate::transport::iroh::IrohTransport;

/// Info about a mesh member, resolved from Scuttlebutt state.
#[derive(Debug, Clone)]
pub struct MemberInfo {
    pub node_id: NodeId,
    pub pub_key: [u8; 32],
    pub nick: Option<String>,
}

pub enum MembershipQuery {
    SetLocal {
        key: String,
        value: Vec<u8>,
        reply: oneshot::Sender<()>,
    },
    CheckInvitation {
        pub_key: [u8; 32],
        reply: oneshot::Sender<bool>,
    },
    GetPubKey {
        node_id: NodeId,
        reply: oneshot::Sender<Option<[u8; 32]>>,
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
}

pub struct MembershipActor {
    our_id: NodeId,
    #[allow(dead_code)]
    our_info: NodeInfo,
    config: MeshConfig,
    state: ScuttlebuttState,
    phi: PhiAccrualDetector,
    tcp: Arc<IrohTransport>,
    event_tx: broadcast::Sender<MeshEvent>,
    msg_rx: mpsc::Receiver<InboundMessage>,
    alive_query_rx: mpsc::Receiver<AliveQuery>,
    membership_query_rx: mpsc::Receiver<MembershipQuery>,
    /// Monotonic start instant, used to compute elapsed ms.
    epoch: Instant,
}

impl MembershipActor {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        our_id: NodeId,
        our_info: NodeInfo,
        config: MeshConfig,
        tcp: Arc<IrohTransport>,
        event_tx: broadcast::Sender<MeshEvent>,
        msg_rx: mpsc::Receiver<InboundMessage>,
        alive_query_rx: mpsc::Receiver<AliveQuery>,
        membership_query_rx: mpsc::Receiver<MembershipQuery>,
    ) -> Self {
        let mut state = ScuttlebuttState::new(our_id);
        // Seed an initial heartbeat so peers learn about us on the first gossip
        // round. The NodeId *is* our identity, so neither pub_key nor address
        // need to be gossiped — pub_key == id.as_bytes(), and iroh resolves the
        // id to network paths via discovery.
        state.bump_heartbeat();

        let phi = PhiAccrualDetector::new(config.phi_threshold, config.phi_max_samples);

        Self {
            our_id,
            our_info,
            config,
            state,
            phi,
            tcp,
            event_tx,
            msg_rx,
            alive_query_rx,
            membership_query_rx,
            epoch: Instant::now(),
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
                Some((_, msg)) = self.msg_rx.recv() => {
                    self.handle_message(msg).await;
                }

                Some(query) = self.alive_query_rx.recv() => {
                    let members = self.alive_members();
                    let _ = query.0.send(members);
                }

                Some(query) = self.membership_query_rx.recv() => {
                    self.handle_membership_query(query);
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

    async fn handle_message(&mut self, msg: Message) {
        match msg {
            Message::ScuttlebuttDigest { from, digests } => {
                debug!("ScuttlebuttDigest from {from}");

                // Track if this is a new node
                let was_known = self.state.contains_node(&from);

                // Compute deltas for them (what we have that they don't)
                let deltas_for_them = self.state.apply_digest(&digests);

                // Send our deltas to them
                if !deltas_for_them.is_empty() {
                    let delta_msg = Message::ScuttlebuttDelta {
                        from: self.our_id,
                        deltas: deltas_for_them,
                    };
                    let _ = self.tcp.send_to(from, delta_msg).await;
                }

                // Send our digest back so they can send us what we're missing,
                // but only if they actually have something we lack. Replying
                // unconditionally turned every gossip round into an endless
                // digest ping-pong between each pair of peers.
                if self.state.is_behind(&digests) {
                    let digest_reply = Message::ScuttlebuttDigest {
                        from: self.our_id,
                        digests: self.state.build_digest(),
                    };
                    let _ = self.tcp.send_to(from, digest_reply).await;
                }

                if !was_known {
                    let _ = self.event_tx.send(MeshEvent::NodeJoined(from));
                    let _ = self.event_tx.send(MeshEvent::MembershipChanged);
                }
            }

            Message::ScuttlebuttDelta { from, deltas } => {
                debug!("ScuttlebuttDelta from {from} with {} entries", deltas.len());

                // Phi samples a node only when its heartbeat version advances,
                // whoever relayed it. Message arrival times say nothing about
                // the node's liveness (a single exchange delivers several).
                let heartbeat_version = |state: &ScuttlebuttState, node: &NodeId| {
                    state.get(node, "heartbeat").map_or(0, |(_, v)| *v)
                };
                let hb_before: Vec<(NodeId, u64)> = deltas
                    .iter()
                    .filter(|(_, key, _, _)| key == "heartbeat")
                    .map(|(node, ..)| (*node, heartbeat_version(&self.state, node)))
                    .collect();

                let previously_known: Vec<NodeId> = self.state.known_nodes();
                let changed = self.state.apply_deltas(&deltas);

                let now_ms = self.now_ms();
                for (node, before) in hb_before {
                    if heartbeat_version(&self.state, &node) > before {
                        self.phi.record_heartbeat(node, now_ms);
                    }
                }

                for node_id in &changed {
                    if !previously_known.contains(node_id) {
                        let _ = self.event_tx.send(MeshEvent::NodeJoined(*node_id));
                    }
                }

                if !changed.is_empty() {
                    let _ = self.event_tx.send(MeshEvent::MembershipChanged);
                }
            }

            _ => {}
        }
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

        let digest = self.state.build_digest();
        let msg = Message::ScuttlebuttDigest {
            from: self.our_id,
            digests: digest,
        };

        if let Err(e) = self.tcp.send_to(target, msg).await {
            warn!("Failed to send gossip digest to {target}: {e}");
        }
    }

    fn check_failures(&mut self) {
        let now_ms = self.now_ms();
        let known: Vec<NodeId> = self
            .state
            .known_nodes()
            .into_iter()
            .filter(|id| *id != self.our_id)
            .collect();

        for node_id in known {
            if self.phi.is_dead(&node_id, now_ms) {
                let phi_val = self.phi.phi(&node_id, now_ms).unwrap_or(0.0);
                info!("Node {node_id} declared dead (phi={phi_val:.1})");
                self.state.remove_node(&node_id);
                self.phi.remove(&node_id);
                let _ = self.event_tx.send(MeshEvent::NodeDied(node_id));
                let _ = self.event_tx.send(MeshEvent::MembershipChanged);
            }
        }
    }

    fn handle_membership_query(&mut self, query: MembershipQuery) {
        match query {
            MembershipQuery::SetLocal { key, value, reply } => {
                self.state.set_local(&key, value);
                let _ = reply.send(());
            }
            MembershipQuery::CheckInvitation { pub_key, reply } => {
                let key = invitation::scuttlebutt_key(&pub_key);
                let mut found = false;
                for node_id in self.state.known_nodes() {
                    if let Some((value, _)) = self.state.get(&node_id, &key) {
                        if let Ok(inv) =
                            bincode::deserialize::<invitation::Invitation>(value)
                        {
                            if invitation::verify_invitation(&inv)
                                && inv.invitee_pub_key == pub_key
                            {
                                found = true;
                                break;
                            }
                        }
                    }
                }
                let _ = reply.send(found);
            }
            MembershipQuery::GetPubKey { node_id, reply } => {
                // The pub_key is the node id itself; only resolve it for nodes we
                // actually know about (preserves the old "unknown -> None" semantic).
                let pub_key = self
                    .state
                    .contains_node(&node_id)
                    .then(|| *node_id.as_bytes());
                let _ = reply.send(pub_key);
            }
            MembershipQuery::GetAllPubKeys { reply } => {
                let pub_keys: Vec<(NodeId, [u8; 32])> = self
                    .state
                    .known_nodes()
                    .into_iter()
                    .filter(|id| *id != self.our_id)
                    .map(|id| (id, *id.as_bytes()))
                    .collect();
                let _ = reply.send(pub_keys);
            }
            MembershipQuery::CheckRevocation { pub_key, reply } => {
                let key = invitation::scuttlebutt_revoke_key(&pub_key);
                let mut found = false;
                for node_id in self.state.known_nodes() {
                    if let Some((value, _)) = self.state.get(&node_id, &key) {
                        if let Ok(rev) =
                            bincode::deserialize::<invitation::Revocation>(value)
                        {
                            if invitation::verify_revocation(&rev)
                                && rev.revoked_pub_key == pub_key
                            {
                                found = true;
                                break;
                            }
                        }
                    }
                }
                let _ = reply.send(found);
            }
            MembershipQuery::GetMembers { reply } => {
                let members: Vec<MemberInfo> = self
                    .state
                    .known_nodes()
                    .into_iter()
                    .filter(|id| *id != self.our_id)
                    .map(|id| {
                        let nick = self
                            .state
                            .get(&id, "nick")
                            .and_then(|(bytes, _)| String::from_utf8(bytes.clone()).ok());
                        MemberInfo {
                            node_id: id,
                            pub_key: *id.as_bytes(),
                            nick,
                        }
                    })
                    .collect();
                let _ = reply.send(members);
            }
        }
    }

    fn alive_members(&self) -> Vec<NodeInfo> {
        self.state
            .known_nodes()
            .into_iter()
            .filter(|id| *id != self.our_id)
            .map(|id| NodeInfo { id })
            .collect()
    }
}
