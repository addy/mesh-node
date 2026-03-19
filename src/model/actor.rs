use stateright::actor::{model_timeout, Actor, Id, Out};

use super::message::ModelMsg;
use super::state::ModelState;
use super::timer::ModelTimer;
use super::types::{ModelConfig, ModelMessageId, ModelNodeId};

/// Configuration for a single mesh node actor in the model.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MeshNodeActor {
    /// Model-wide configuration.
    pub config: ModelConfig,
    /// Which periodic timers to arm on start. Only arm timers the scenario needs
    /// to keep the branching factor tractable.
    pub periodic_timers: Vec<ModelTimer>,
    /// Stimulus timers to arm on start (one-shot).
    pub stimulus: Vec<ModelTimer>,
}

impl MeshNodeActor {
    fn node_id(id: Id) -> ModelNodeId {
        ModelNodeId(usize::from(id) as u8)
    }

    fn peer_id(node: ModelNodeId) -> Id {
        Id::from(node.0 as usize)
    }

    /// All other node IDs in the model.
    fn other_nodes(&self, me: ModelNodeId) -> Vec<ModelNodeId> {
        (0..self.config.node_count)
            .map(ModelNodeId)
            .filter(|n| *n != me)
            .collect()
    }
}

/// No non-volatile storage needed for mesh nodes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NoStorage;

/// No random choices needed (3-node model sends to all peers).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NoRandom;

impl Actor for MeshNodeActor {
    type Msg = ModelMsg;
    type Timer = ModelTimer;
    type State = ModelState;
    type Storage = NoStorage;
    type Random = NoRandom;

    fn on_start(&self, id: Id, _storage: &Option<Self::Storage>, o: &mut Out<Self>) -> Self::State {
        let me = Self::node_id(id);
        let mut state = ModelState::new(me, &self.config);

        // Fully-connected initial topology: all other nodes as neighbors + eager peers.
        for other in self.other_nodes(me) {
            state.add_neighbor(other);
            state.add_peer(other);
            state.last_heard.insert(other, 0);
        }

        // Arm only the periodic timers this scenario needs.
        // model_timeout() uses zero-range durations so the checker
        // explores all orderings without inflating the timer space.
        let mt = model_timeout;
        for t in &self.periodic_timers {
            o.set_timer(t.clone(), mt());
        }

        // Arm one-shot stimulus timers.
        for t in &self.stimulus {
            o.set_timer(t.clone(), mt());
        }

        state
    }

    fn on_msg(
        &self,
        id: Id,
        state: &mut std::borrow::Cow<Self::State>,
        _src: Id,
        msg: Self::Msg,
        o: &mut Out<Self>,
    ) {
        let me = Self::node_id(id);
        let state = state.to_mut();

        if state.has_left {
            return;
        }

        match msg {
            // ── Scuttlebutt ─────────────────────────────────────────
            ModelMsg::ScuttlebuttDigest { from, digests } => {
                state.record_heard_from(from);

                // Compute deltas they are missing and send back.
                // NOTE: No reciprocal digest — the periodic GossipRound timer
                // initiates exchanges from both sides, avoiding infinite loops.
                let deltas = state.compute_deltas(&digests);
                if !deltas.is_empty() {
                    o.send(
                        Self::peer_id(from),
                        ModelMsg::ScuttlebuttDelta {
                            from: me,
                            deltas,
                        },
                    );
                }
            }

            ModelMsg::ScuttlebuttDelta { from, deltas } => {
                state.record_heard_from(from);
                state.apply_deltas(&deltas);
            }

            // ── Plumtree ────────────────────────────────────────────
            ModelMsg::Gossip {
                message_id,
                from,
                origin,
                payload,
            } => {
                let is_new = state.record_message(
                    message_id,
                    origin,
                    payload,
                    self.config.max_cached_messages,
                );

                if is_new {
                    // Forward to eager peers (except sender).
                    let eager: Vec<_> = state
                        .eager_peers
                        .iter()
                        .filter(|p| **p != from)
                        .copied()
                        .collect();
                    for peer in eager {
                        o.send(
                            Self::peer_id(peer),
                            ModelMsg::Gossip {
                                message_id,
                                from: me,
                                origin,
                                payload,
                            },
                        );
                    }

                    // IHave to lazy peers.
                    let lazy: Vec<_> = state.lazy_peers.iter().copied().collect();
                    for peer in lazy {
                        o.send(
                            Self::peer_id(peer),
                            ModelMsg::IHave {
                                message_id,
                                from: me,
                            },
                        );
                    }
                } else {
                    // Duplicate: move sender to lazy, send Prune.
                    state.move_to_lazy(&from);
                    o.send(Self::peer_id(from), ModelMsg::Prune { from: me });
                }
            }

            ModelMsg::IHave { message_id, from } => {
                state.record_ihave(message_id, from);
            }

            ModelMsg::Graft { message_id, from } => {
                // Move sender to eager.
                state.move_to_eager(&from);
                if !state.eager_peers.contains(&from) {
                    state.eager_peers.insert(from);
                }

                // Re-send cached message if we have it.
                if let Some((origin, payload)) = state.get_cached(&message_id) {
                    o.send(
                        Self::peer_id(from),
                        ModelMsg::Gossip {
                            message_id,
                            from: me,
                            origin,
                            payload,
                        },
                    );
                }
            }

            ModelMsg::Prune { from } => {
                state.move_to_lazy(&from);
            }

            // ── Topology ────────────────────────────────────────────
            ModelMsg::ConnectRequest { from } => {
                if state.degree() < self.config.max_degree {
                    state.add_neighbor(from);
                    state.add_peer(from);
                    state.last_heard.insert(from, state.logical_clock);
                    o.send(Self::peer_id(from), ModelMsg::ConnectAccept { from: me });
                } else {
                    o.send(Self::peer_id(from), ModelMsg::ConnectReject { from: me });
                }
            }

            ModelMsg::ConnectAccept { from } => {
                state.add_neighbor(from);
                state.add_peer(from);
                state.last_heard.insert(from, state.logical_clock);
            }

            ModelMsg::ConnectReject { .. } => {
                // No-op.
            }

            // ── Lifecycle ───────────────────────────────────────────
            ModelMsg::Leave { id } => {
                state.remove_node(&id);
            }
        }
    }

    fn on_timeout(
        &self,
        id: Id,
        state: &mut std::borrow::Cow<Self::State>,
        timer: &Self::Timer,
        o: &mut Out<Self>,
    ) {
        let me = Self::node_id(id);
        let state = state.to_mut();

        if state.has_left && !matches!(timer, ModelTimer::DoLeave) {
            return;
        }

        let mt = model_timeout;

        // Helper: decrement ticks and re-arm if budget remains.
        macro_rules! rearm_if_budget {
            ($timer:expr) => {
                if state.ticks_remaining > 0 {
                    state.ticks_remaining -= 1;
                    o.set_timer($timer, mt());
                }
            };
        }

        match timer {
            ModelTimer::GossipRound => {
                let digest = state.build_digest();
                let neighbors = state.alive_neighbors();
                for peer in neighbors {
                    o.send(
                        Self::peer_id(peer),
                        ModelMsg::ScuttlebuttDigest {
                            from: me,
                            digests: digest.clone(),
                        },
                    );
                }
                rearm_if_budget!(ModelTimer::GossipRound);
            }

            ModelTimer::HeartbeatBump => {
                state.bump_heartbeat(self.config.max_version);
                rearm_if_budget!(ModelTimer::HeartbeatBump);
            }

            ModelTimer::FailureCheck => {
                state.logical_clock += 1;

                let threshold = self.config.failure_threshold;
                let clock = state.logical_clock;
                let suspects: Vec<_> = state
                    .last_heard
                    .iter()
                    .filter(|(nid, last)| {
                        !state.dead_nodes.contains(nid) && clock.saturating_sub(**last) > threshold
                    })
                    .map(|(&nid, _)| nid)
                    .collect();

                for nid in suspects {
                    state.declare_dead(nid);
                }

                rearm_if_budget!(ModelTimer::FailureCheck);
            }

            ModelTimer::IHaveCheck => {
                let expired = state.expired_ihaves(self.config.ihave_timeout_ticks);
                for (mid, peer) in expired {
                    state.move_to_eager(&peer);
                    if !state.eager_peers.contains(&peer) {
                        state.eager_peers.insert(peer);
                    }
                    o.send(
                        Self::peer_id(peer),
                        ModelMsg::Graft {
                            message_id: mid,
                            from: me,
                        },
                    );
                }
                rearm_if_budget!(ModelTimer::IHaveCheck);
            }

            ModelTimer::Rebalance => {
                let degree = state.degree();
                let min = self.config.min_degree;
                let max = self.config.max_degree;

                if degree < min {
                    let all_nodes = self.other_nodes(me);
                    for peer in all_nodes {
                        if !state.neighbors.contains(&peer)
                            && !state.dead_nodes.contains(&peer)
                            && state.degree() < min
                        {
                            o.send(
                                Self::peer_id(peer),
                                ModelMsg::ConnectRequest { from: me },
                            );
                        }
                    }
                }

                if degree > max {
                    let excess = degree - max;
                    let to_drop: Vec<_> = state
                        .neighbors
                        .iter()
                        .rev()
                        .take(excess)
                        .copied()
                        .collect();
                    for peer in to_drop {
                        state.remove_neighbor(&peer);
                        state.remove_peer(&peer);
                    }
                }

                rearm_if_budget!(ModelTimer::Rebalance);
            }

            ModelTimer::DoBroadcast { payload } => {
                let payload = *payload;
                let seq = state.next_broadcast_seq;
                state.next_broadcast_seq += 1;

                let message_id = ModelMessageId {
                    origin: me.0,
                    seq,
                };

                state.record_message(
                    message_id,
                    me,
                    payload,
                    self.config.max_cached_messages,
                );

                let eager: Vec<_> = state.eager_peers.iter().copied().collect();
                for peer in eager {
                    o.send(
                        Self::peer_id(peer),
                        ModelMsg::Gossip {
                            message_id,
                            from: me,
                            origin: me,
                            payload,
                        },
                    );
                }

                let lazy: Vec<_> = state.lazy_peers.iter().copied().collect();
                for peer in lazy {
                    o.send(
                        Self::peer_id(peer),
                        ModelMsg::IHave {
                            message_id,
                            from: me,
                        },
                    );
                }
                // One-shot: do NOT re-arm.
            }

            ModelTimer::DoLeave => {
                let neighbors: Vec<_> = state.neighbors.iter().copied().collect();
                for peer in neighbors {
                    o.send(Self::peer_id(peer), ModelMsg::Leave { id: me });
                }
                state.has_left = true;
                // One-shot: do NOT re-arm.
            }
        }
    }
}
