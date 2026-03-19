use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::types::{
    Delta, DigestEntry, ModelConfig, ModelMessageId, ModelNodeId, NodeDigest, Payload,
    ScuttlebuttEntry, ScuttlebuttKey, ScuttlebuttMap,
};

/// Composite per-node state for model checking.
///
/// Combines scuttlebutt membership, plumtree broadcast, and topology state
/// into a single hashable struct. All collections use `BTree*` for deterministic
/// `Hash` + `Eq`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ModelState {
    pub node_id: ModelNodeId,

    // ── Scuttlebutt ─────────────────────────────────────────────────
    pub scuttlebutt: ScuttlebuttMap,

    // ── Failure detection (simplified phi) ───────────────────────────
    /// Last logical clock tick at which we heard from each peer.
    pub last_heard: BTreeMap<ModelNodeId, u64>,
    /// Monotonically increasing logical clock (incremented by FailureCheck).
    pub logical_clock: u64,

    // ── Plumtree ────────────────────────────────────────────────────
    pub eager_peers: BTreeSet<ModelNodeId>,
    pub lazy_peers: BTreeSet<ModelNodeId>,
    pub received_ids: BTreeSet<ModelMessageId>,
    /// Bounded message cache: (message_id, origin, payload).
    pub message_cache: VecDeque<(ModelMessageId, ModelNodeId, Payload)>,
    /// Pending IHave entries: message_id -> (peer_to_graft_from, tick_received).
    pub pending_ihaves: BTreeMap<ModelMessageId, (ModelNodeId, u64)>,
    /// Next sequence number for broadcasts originated by this node.
    pub next_broadcast_seq: u16,

    // ── Ghost fields for property checking ──────────────────────────
    /// Set of all message IDs this node has delivered (never pruned).
    pub delivered: BTreeSet<ModelMessageId>,
    /// Delivery count per message ID (for no-dup property).
    pub delivery_count: BTreeMap<ModelMessageId, u32>,

    // ── Topology ────────────────────────────────────────────────────
    pub neighbors: BTreeSet<ModelNodeId>,
    pub has_left: bool,
    pub dead_nodes: BTreeSet<ModelNodeId>,

    // ── Bounding ──────────────────────────────────────────────────
    /// Remaining periodic timer firings before this node stops re-arming.
    /// Decremented on each periodic timer fire; timers re-arm only while > 0.
    pub ticks_remaining: u64,
}

impl ModelState {
    /// Create initial state for a node with the given ID and config.
    pub fn new(node_id: ModelNodeId, config: &ModelConfig) -> Self {
        let mut scuttlebutt = BTreeMap::new();
        // Seed own namespace with TcpAddr entry (version 1).
        let mut own_ns = BTreeMap::new();
        own_ns.insert(
            ScuttlebuttKey::TcpAddr,
            ScuttlebuttEntry {
                value: Payload::Data(node_id.0),
                version: 1,
            },
        );
        scuttlebutt.insert(node_id, own_ns);

        Self {
            node_id,
            scuttlebutt,
            last_heard: BTreeMap::new(),
            logical_clock: 0,
            eager_peers: BTreeSet::new(),
            lazy_peers: BTreeSet::new(),
            received_ids: BTreeSet::new(),
            message_cache: VecDeque::new(),
            pending_ihaves: BTreeMap::new(),
            next_broadcast_seq: 0,
            delivered: BTreeSet::new(),
            delivery_count: BTreeMap::new(),
            neighbors: BTreeSet::new(),
            has_left: false,
            dead_nodes: BTreeSet::new(),
            ticks_remaining: config.max_ticks,
        }
    }

    // ════════════════════════════════════════════════════════════════
    // Scuttlebutt helpers
    // ════════════════════════════════════════════════════════════════

    /// Write a key-value pair to our own namespace, auto-incrementing version.
    /// Version is capped at `max_version` to bound the state space.
    pub fn set_local(&mut self, key: ScuttlebuttKey, value: Payload, max_version: u64) {
        let ns = self.scuttlebutt.entry(self.node_id).or_default();
        let next_ver = ns.get(&key).map_or(1, |e| e.version + 1);
        if next_ver > max_version {
            return; // Cap reached, don't increment further.
        }
        ns.insert(key, ScuttlebuttEntry { value, version: next_ver });
    }

    /// Bump heartbeat counter (empty value, incremented version).
    pub fn bump_heartbeat(&mut self, max_version: u64) {
        self.set_local(ScuttlebuttKey::Heartbeat, Payload::Empty, max_version);
    }

    /// Build digest: for each known node, the max version per key.
    pub fn build_digest(&self) -> Vec<NodeDigest> {
        self.scuttlebutt
            .iter()
            .map(|(&node, kvs)| {
                let versions: Vec<DigestEntry> =
                    kvs.iter().map(|(&k, e)| (k, e.version)).collect();
                (node, versions)
            })
            .collect()
    }

    /// Given their digest, return deltas of entries we have that are newer.
    pub fn compute_deltas(&self, their_digest: &[NodeDigest]) -> Vec<Delta> {
        let mut deltas = Vec::new();

        let their_versions: BTreeMap<ModelNodeId, BTreeMap<ScuttlebuttKey, u64>> = their_digest
            .iter()
            .map(|(node, kvs)| {
                let map: BTreeMap<ScuttlebuttKey, u64> = kvs.iter().copied().collect();
                (*node, map)
            })
            .collect();

        for (&node, kvs) in &self.scuttlebutt {
            let their_kvs = their_versions.get(&node);
            for (&key, entry) in kvs {
                let their_ver = their_kvs
                    .and_then(|m| m.get(&key))
                    .copied()
                    .unwrap_or(0);
                if entry.version > their_ver {
                    deltas.push((node, key, entry.value, entry.version));
                }
            }
        }

        // Also send entries for nodes they don't know about at all.
        for (&node, kvs) in &self.scuttlebutt {
            if !their_versions.contains_key(&node) {
                for (&key, entry) in kvs {
                    let already = deltas.iter().any(|d| d.0 == node && d.1 == key);
                    if !already {
                        deltas.push((node, key, entry.value, entry.version));
                    }
                }
            }
        }

        deltas
    }

    /// Merge incoming deltas. Newer version wins. Never overwrite own namespace.
    pub fn apply_deltas(&mut self, deltas: &[Delta]) {
        for &(node, key, value, version) in deltas {
            if node == self.node_id {
                continue;
            }
            let ns = self.scuttlebutt.entry(node).or_default();
            let dominated = ns.get(&key).map_or(true, |e| version > e.version);
            if dominated {
                ns.insert(key, ScuttlebuttEntry { value, version });
            }
        }
    }

    /// Update last_heard for a peer (they communicated with us).
    pub fn record_heard_from(&mut self, peer: ModelNodeId) {
        self.last_heard.insert(peer, self.logical_clock);
    }

    // ════════════════════════════════════════════════════════════════
    // Plumtree helpers
    // ════════════════════════════════════════════════════════════════

    /// Record a new broadcast message. Returns `true` if it was new.
    pub fn record_message(
        &mut self,
        message_id: ModelMessageId,
        origin: ModelNodeId,
        payload: Payload,
        max_cached: usize,
    ) -> bool {
        if self.received_ids.contains(&message_id) {
            return false;
        }

        self.received_ids.insert(message_id);
        self.message_cache
            .push_back((message_id, origin, payload));

        // Evict oldest if over capacity.
        while self.message_cache.len() > max_cached {
            self.message_cache.pop_front();
        }

        // Clear from pending IHaves if we were waiting for it.
        self.pending_ihaves.remove(&message_id);

        // Track delivery (ghost fields).
        self.delivered.insert(message_id);
        *self.delivery_count.entry(message_id).or_insert(0) += 1;

        true
    }

    /// Get a cached message by ID (for Graft responses).
    pub fn get_cached(&self, id: &ModelMessageId) -> Option<(ModelNodeId, Payload)> {
        self.message_cache
            .iter()
            .find(|(mid, _, _)| mid == id)
            .map(|(_, origin, payload)| (*origin, *payload))
    }

    /// Record an IHave for a message we haven't seen.
    /// Returns `true` if we need this message.
    pub fn record_ihave(&mut self, message_id: ModelMessageId, from: ModelNodeId) -> bool {
        if self.received_ids.contains(&message_id) {
            return false;
        }
        if self.pending_ihaves.contains_key(&message_id) {
            return false;
        }
        self.pending_ihaves
            .insert(message_id, (from, self.logical_clock));
        true
    }

    /// Find expired IHave entries. Returns (message_id, peer_to_graft_from) pairs.
    /// Removes them from pending_ihaves.
    pub fn expired_ihaves(&mut self, timeout_ticks: u64) -> Vec<(ModelMessageId, ModelNodeId)> {
        let clock = self.logical_clock;
        let mut expired = Vec::new();
        self.pending_ihaves.retain(|&mid, &mut (from, tick)| {
            if clock.saturating_sub(tick) >= timeout_ticks {
                expired.push((mid, from));
                false
            } else {
                true
            }
        });
        expired
    }

    /// Move a peer from eager to lazy.
    pub fn move_to_lazy(&mut self, peer: &ModelNodeId) {
        if self.eager_peers.remove(peer) {
            self.lazy_peers.insert(*peer);
        }
    }

    /// Move a peer from lazy to eager.
    pub fn move_to_eager(&mut self, peer: &ModelNodeId) {
        if self.lazy_peers.remove(peer) {
            self.eager_peers.insert(*peer);
        }
    }

    /// Add a peer (starts in eager set, unless already in lazy).
    pub fn add_peer(&mut self, peer: ModelNodeId) {
        if !self.lazy_peers.contains(&peer) {
            self.eager_peers.insert(peer);
        }
    }

    /// Remove a peer from both sets.
    pub fn remove_peer(&mut self, peer: &ModelNodeId) {
        self.eager_peers.remove(peer);
        self.lazy_peers.remove(peer);
    }

    // ════════════════════════════════════════════════════════════════
    // Topology helpers
    // ════════════════════════════════════════════════════════════════

    /// Add a bidirectional neighbor.
    pub fn add_neighbor(&mut self, peer: ModelNodeId) {
        self.neighbors.insert(peer);
    }

    /// Remove a neighbor.
    pub fn remove_neighbor(&mut self, peer: &ModelNodeId) {
        self.neighbors.remove(peer);
    }

    /// Current degree (number of neighbors).
    pub fn degree(&self) -> usize {
        self.neighbors.len()
    }

    /// Remove a node entirely: from neighbors, peer sets, scuttlebutt, last_heard.
    pub fn remove_node(&mut self, id: &ModelNodeId) {
        self.remove_neighbor(id);
        self.remove_peer(id);
        if *id != self.node_id {
            self.scuttlebutt.remove(id);
        }
        self.last_heard.remove(id);
    }

    /// Declare a node dead and clean it up.
    pub fn declare_dead(&mut self, id: ModelNodeId) {
        self.dead_nodes.insert(id);
        self.remove_node(&id);
    }

    /// Get alive neighbors (neighbors that are not dead and have not left).
    pub fn alive_neighbors(&self) -> Vec<ModelNodeId> {
        self.neighbors
            .iter()
            .filter(|n| !self.dead_nodes.contains(n))
            .copied()
            .collect()
    }
}
