use std::collections::HashMap;
use std::time::Instant;

use crate::identity::NodeId;

/// Scuttlebutt anti-entropy state.
///
/// Each node owns a key-value namespace. Only that node writes to its own
/// namespace; convergence happens via pairwise digest/delta exchange.
///
/// Special keys:
/// - `"heartbeat"` — bumped periodically for failure detection
/// - `"nick"` — the node's display nickname
/// - `"invite:*"` / `"revoke:*"` — membership invitations and revocations
///
/// Versions carry the writer's *generation* (incarnation) in their high bits:
/// `version = (generation << GENERATION_SHIFT) + counter`. A node takes its
/// startup wall-clock time in ms as its generation (see
/// [`wall_clock_generation`]), so after a restart with the same id every key it
/// writes outranks everything its previous incarnation wrote, and peers accept
/// the new state instead of ignoring it as stale. Nodes with generation 0 (the
/// old scheme) still interoperate: their versions just never supersede a
/// previous incarnation's.
pub struct ScuttlebuttState {
    /// `node -> (key -> (value, version))`
    entries: HashMap<NodeId, HashMap<String, (Vec<u8>, u64)>>,
    /// Our own node id — only we write to `entries[local_id]`.
    local_id: NodeId,
    /// Version our own keys count up from: `generation << GENERATION_SHIFT`.
    version_base: u64,
    /// Nodes we dropped (left / died): state about them is only accepted at
    /// versions above the floor, until the tombstone expires.
    tombstones: HashMap<NodeId, Tombstone>,
}

struct Tombstone {
    /// Highest version still rejected.
    floor: u64,
    until: Instant,
}

/// Why a node is being forgotten; decides what state brings it back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Forget {
    /// It announced a graceful Leave: that incarnation is gone, so only a
    /// later generation (a restart) brings it back. Older state relayed by
    /// peers that haven't heard of the Leave is ignored.
    Left,
    /// Phi declared it dead: anything newer than what we held brings it back
    /// (a falsely suspected node's next heartbeat does).
    Died,
}

/// Bits of a version below the generation: 2^20 writes per key per
/// incarnation before the counter carries into the generation (harmless:
/// versions stay monotonic, the carry just reads as a slightly later start).
pub const GENERATION_SHIFT: u32 = 20;

/// The generation (incarnation) a version was written in.
pub fn generation_of(version: u64) -> u64 {
    version >> GENERATION_SHIFT
}

/// A generation for a node starting now: milliseconds since the Unix epoch.
/// Successive incarnations get increasing generations as long as the clock
/// does not step back between them (if it does, the restarted node behaves
/// as before this scheme: peers adopt it only once they forget the old one).
pub fn wall_clock_generation() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

impl ScuttlebuttState {
    /// State with generation 0 (versions 1, 2, 3, ...). Tests and tools only;
    /// a running node uses [`with_generation`](Self::with_generation).
    pub fn new(local_id: NodeId) -> Self {
        Self::with_generation(local_id, 0)
    }

    /// State whose own keys are versioned in `generation`.
    pub fn with_generation(local_id: NodeId, generation: u64) -> Self {
        let mut entries = HashMap::new();
        entries.insert(local_id, HashMap::new());
        Self {
            entries,
            local_id,
            version_base: generation << GENERATION_SHIFT,
            tombstones: HashMap::new(),
        }
    }

    /// Write a key-value pair to our own namespace, auto-incrementing version.
    pub fn set_local(&mut self, key: &str, value: Vec<u8>) {
        let ns = self.entries.entry(self.local_id).or_default();
        let next_ver = ns.get(key).map_or(self.version_base + 1, |(_, v)| v + 1);
        ns.insert(key.to_string(), (value, next_ver));
    }

    /// Convenience: bump heartbeat counter (empty value, incremented version).
    pub fn bump_heartbeat(&mut self) {
        self.set_local("heartbeat", Vec::new());
    }

    /// Read a key from any node's namespace.
    pub fn get(&self, node: &NodeId, key: &str) -> Option<&(Vec<u8>, u64)> {
        self.entries.get(node)?.get(key)
    }

    /// Build a digest: for each known node, the max version per key.
    pub fn build_digest(&self) -> Vec<(NodeId, Vec<(String, u64)>)> {
        self.entries
            .iter()
            .map(|(&node, kvs)| {
                let versions: Vec<(String, u64)> =
                    kvs.iter().map(|(k, (_, v))| (k.clone(), *v)).collect();
                (node, versions)
            })
            .collect()
    }

    /// Given their digest, return deltas of entries we have that are newer.
    /// Also returns our digest as a second element so the caller can reply.
    pub fn apply_digest(
        &self,
        their_digest: &[(NodeId, Vec<(String, u64)>)],
    ) -> Vec<(NodeId, String, Vec<u8>, u64)> {
        let mut deltas = Vec::new();

        // Build a lookup of their versions
        let their_versions: HashMap<NodeId, HashMap<&str, u64>> = their_digest
            .iter()
            .map(|(node, kvs)| {
                let map: HashMap<&str, u64> = kvs.iter().map(|(k, v)| (k.as_str(), *v)).collect();
                (*node, map)
            })
            .collect();

        for (&node, kvs) in &self.entries {
            let their_kvs = their_versions.get(&node);
            for (key, (value, version)) in kvs {
                let their_ver = their_kvs.and_then(|m| m.get(key.as_str())).copied().unwrap_or(0);
                if *version > their_ver {
                    deltas.push((node, key.clone(), value.clone(), *version));
                }
            }
        }

        deltas
    }

    /// Whether their digest shows they hold something we lack: a higher version
    /// of a key we know, or a node / key we don't know at all. Our own namespace
    /// is ignored, since [`apply_deltas`](Self::apply_deltas) never accepts it,
    /// and so is an unknown node listed with no keys (nothing to pull).
    /// Used to decide whether a digest deserves a digest reply.
    pub fn is_behind(&self, their_digest: &[(NodeId, Vec<(String, u64)>)]) -> bool {
        their_digest
            .iter()
            .filter(|(node, _)| *node != self.local_id)
            .any(|(node, kvs)| match self.entries.get(node) {
                // An unknown node only matters if it has entries we could pull
                // (and would accept: not tombstoned stale state).
                None => kvs.iter().any(|(_, ver)| self.accepts(node, *ver)),
                Some(ours) => kvs.iter().any(|(key, ver)| {
                    self.accepts(node, *ver) && ours.get(key).is_none_or(|(_, v)| *ver > *v)
                }),
            })
    }

    /// Merge incoming deltas. Newer version wins.
    /// Returns the set of node IDs whose state changed.
    pub fn apply_deltas(
        &mut self,
        deltas: &[(NodeId, String, Vec<u8>, u64)],
    ) -> Vec<NodeId> {
        let mut changed = Vec::new();
        let mut revived = Vec::new();

        for (node, key, value, version) in deltas {
            // Never overwrite our own namespace from external deltas
            if *node == self.local_id {
                continue;
            }
            // Stale state about a node we forgot (e.g. gossip from a peer that
            // missed its Leave) must not resurrect it.
            if !self.accepts(node, *version) {
                continue;
            }
            if self.tombstones.contains_key(node) && !revived.contains(node) {
                revived.push(*node);
            }

            let ns = self.entries.entry(*node).or_default();
            let dominated = ns.get(key).is_none_or(|(_, v)| *version > *v);
            if dominated {
                ns.insert(key.clone(), (value.clone(), *version));
                if !changed.contains(node) {
                    changed.push(*node);
                }
            }
        }
        // Checked against the tombstone for the whole batch, then lifted.
        for node in revived {
            self.tombstones.remove(&node);
        }

        changed
    }

    /// Whether a delta / digest entry about `node` at `version` may be taken.
    fn accepts(&self, node: &NodeId, version: u64) -> bool {
        self.tombstones.get(node).is_none_or(|t| version > t.floor)
    }

    /// Drop everything held for `node` and, until `until`, reject state about
    /// it that doesn't supersede what was dropped (see [`Forget`]).
    pub fn forget(&mut self, node: &NodeId, reason: Forget, until: Instant) {
        if *node == self.local_id {
            return;
        }
        let Some(kvs) = self.entries.remove(node) else {
            return;
        };
        let Some(max) = kvs.values().map(|(_, v)| *v).max() else {
            return;
        };
        let floor = match reason {
            Forget::Left => ((generation_of(max) + 1) << GENERATION_SHIFT) - 1,
            Forget::Died => max,
        };
        self.tombstones.insert(*node, Tombstone { floor, until });
    }

    /// Lift tombstones whose time is up.
    pub fn expire_tombstones(&mut self, now: Instant) {
        self.tombstones.retain(|_, t| t.until > now);
    }

    /// Get all known node IDs (including self).
    pub fn known_nodes(&self) -> Vec<NodeId> {
        self.entries.keys().copied().collect()
    }

    /// Check if a node is known in our state.
    pub fn contains_node(&self, node: &NodeId) -> bool {
        self.entries.contains_key(node)
    }

    /// Remove a node from the state (after declaring it dead).
    pub fn remove_node(&mut self, node: &NodeId) {
        if *node != self.local_id {
            self.entries.remove(node);
        }
    }

    /// Get the number of known nodes (including self).
    pub fn node_count(&self) -> usize {
        self.entries.len()
    }

    pub fn local_id(&self) -> NodeId {
        self.local_id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nid() -> NodeId {
        NodeId::random()
    }

    #[test]
    fn set_local_increments_version() {
        let id = nid();
        let mut state = ScuttlebuttState::new(id);
        state.set_local("foo", b"bar".to_vec());
        assert_eq!(state.get(&id, "foo").unwrap().1, 1);

        state.set_local("foo", b"baz".to_vec());
        assert_eq!(state.get(&id, "foo").unwrap().1, 2);
        assert_eq!(state.get(&id, "foo").unwrap().0, b"baz");
    }

    #[test]
    fn bump_heartbeat() {
        let id = nid();
        let mut state = ScuttlebuttState::new(id);
        state.bump_heartbeat();
        state.bump_heartbeat();
        state.bump_heartbeat();
        assert_eq!(state.get(&id, "heartbeat").unwrap().1, 3);
    }

    #[test]
    fn digest_reflects_state() {
        let id = nid();
        let mut state = ScuttlebuttState::new(id);
        state.set_local("a", b"1".to_vec());
        state.set_local("b", b"2".to_vec());

        let digest = state.build_digest();
        assert_eq!(digest.len(), 1);
        let (node, kvs) = &digest[0];
        assert_eq!(*node, id);
        assert_eq!(kvs.len(), 2);
    }

    #[test]
    fn apply_digest_returns_missing_deltas() {
        let id_a = nid();
        let id_b = nid();

        // Node A has entries for itself and knows about B
        let mut state_a = ScuttlebuttState::new(id_a);
        state_a.set_local("heartbeat", Vec::new());
        state_a.set_local("heartbeat", Vec::new()); // version 2

        // Node B is new and has nothing
        let state_b = ScuttlebuttState::new(id_b);
        let b_digest = state_b.build_digest();

        // A computes deltas that B is missing
        let deltas = state_a.apply_digest(&b_digest);
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].0, id_a);
        assert_eq!(deltas[0].1, "heartbeat");
        assert_eq!(deltas[0].3, 2); // version
    }

    #[test]
    fn apply_deltas_merges_newer() {
        let id_a = nid();
        let id_b = nid();

        let mut state_b = ScuttlebuttState::new(id_b);

        // Receive deltas from A
        let deltas = vec![
            (id_a, "heartbeat".to_string(), Vec::new(), 5),
            (id_a, "tcp_addr".to_string(), b"127.0.0.1:9000".to_vec(), 1),
        ];

        let changed = state_b.apply_deltas(&deltas);
        assert_eq!(changed, vec![id_a]);
        assert_eq!(state_b.get(&id_a, "heartbeat").unwrap().1, 5);
        assert_eq!(state_b.get(&id_a, "tcp_addr").unwrap().0, b"127.0.0.1:9000");

        // Older version should not overwrite
        let old_deltas = vec![(id_a, "heartbeat".to_string(), Vec::new(), 3)];
        let changed = state_b.apply_deltas(&old_deltas);
        // Still changed vec contains id_a since we visited it, but value didn't change
        assert_eq!(state_b.get(&id_a, "heartbeat").unwrap().1, 5);
        let _ = changed;
    }

    #[test]
    fn apply_deltas_ignores_self() {
        let id = nid();
        let mut state = ScuttlebuttState::new(id);
        state.set_local("heartbeat", Vec::new()); // version 1

        // External delta claims our heartbeat is at version 99
        let deltas = vec![(id, "heartbeat".to_string(), Vec::new(), 99)];
        state.apply_deltas(&deltas);

        // Should remain at version 1 — we never accept writes to our own namespace
        assert_eq!(state.get(&id, "heartbeat").unwrap().1, 1);
    }

    #[test]
    fn full_anti_entropy_cycle() {
        let id_a = nid();
        let id_b = nid();

        let mut state_a = ScuttlebuttState::new(id_a);
        let mut state_b = ScuttlebuttState::new(id_b);

        // A writes some state
        state_a.set_local("heartbeat", Vec::new());
        state_a.set_local("tcp_addr", b"10.0.0.1:9000".to_vec());

        // B writes some state
        state_b.set_local("heartbeat", Vec::new());
        state_b.set_local("tcp_addr", b"10.0.0.2:9000".to_vec());

        // Step 1: A sends digest to B
        let a_digest = state_a.build_digest();
        // Step 2: B computes deltas A is missing, applies A's missing info
        let deltas_for_a = state_b.apply_digest(&a_digest);
        let deltas_for_b = state_a.apply_digest(&state_b.build_digest());

        // Step 3: Apply deltas
        state_a.apply_deltas(&deltas_for_a);
        state_b.apply_deltas(&deltas_for_b);

        // Both should now know about each other
        assert!(state_a.contains_node(&id_b));
        assert!(state_b.contains_node(&id_a));
        assert_eq!(state_a.get(&id_b, "tcp_addr").unwrap().0, b"10.0.0.2:9000");
        assert_eq!(state_b.get(&id_a, "tcp_addr").unwrap().0, b"10.0.0.1:9000");
    }

    #[test]
    fn is_behind_false_when_in_sync() {
        let (id_a, id_b) = (nid(), nid());
        let mut a = ScuttlebuttState::new(id_a);
        let mut b = ScuttlebuttState::new(id_b);
        a.bump_heartbeat();
        b.bump_heartbeat();
        b.apply_deltas(&a.apply_digest(&b.build_digest()));
        a.apply_deltas(&b.apply_digest(&a.build_digest()));
        assert!(!a.is_behind(&b.build_digest()));
        assert!(!b.is_behind(&a.build_digest()));
    }

    #[test]
    fn is_behind_true_on_higher_version() {
        let (id_a, id_b) = (nid(), nid());
        let mut a = ScuttlebuttState::new(id_a);
        let mut b = ScuttlebuttState::new(id_b);
        a.bump_heartbeat();
        b.apply_deltas(&a.apply_digest(&b.build_digest()));
        a.bump_heartbeat();
        assert!(b.is_behind(&a.build_digest()));
        assert!(!a.is_behind(&b.build_digest()));
    }

    #[test]
    fn is_behind_true_on_unknown_node_or_key() {
        let (id_a, id_b, id_c) = (nid(), nid(), nid());
        let a = ScuttlebuttState::new(id_a);
        // Unknown node with entries (one with no entries has nothing to pull).
        assert!(a.is_behind(&[(id_b, vec![("heartbeat".to_string(), 1)])]));
        assert!(!a.is_behind(&[(id_b, Vec::new())]));
        // Known node, unknown key.
        let mut a = a;
        a.apply_deltas(&[(id_c, "heartbeat".to_string(), Vec::new(), 1)]);
        assert!(a.is_behind(&[(id_c, vec![("nick".to_string(), 1)])]));
    }

    #[test]
    fn is_behind_ignores_own_namespace() {
        // A peer remembering a higher version of OUR keys (e.g. we restarted with
        // the same id) must not make us ask for them: we'd never accept them.
        let id_a = nid();
        let a = ScuttlebuttState::new(id_a);
        assert!(!a.is_behind(&[(id_a, vec![("heartbeat".to_string(), 99)])]));
    }

    /// Simulates the membership actor's digest handling between two nodes:
    /// a Digest is answered with deltas (if they're missing anything) and, only
    /// if we're behind, our own digest. Returns how many digests one gossip round
    /// started by `a` produces before the exchange goes quiet.
    fn digests_in_one_round(a: &mut ScuttlebuttState, b: &mut ScuttlebuttState) -> usize {
        enum Msg {
            Digest(Vec<(NodeId, Vec<(String, u64)>)>),
            Delta(Vec<(NodeId, String, Vec<u8>, u64)>),
        }
        // (to_a, msg): to_a == true means the message is delivered to `a`.
        let mut queue = std::collections::VecDeque::from([(false, Msg::Digest(a.build_digest()))]);
        let mut digests = 1;
        while let Some((to_a, msg)) = queue.pop_front() {
            assert!(digests < 1000, "digest exchange never terminates");
            let (me, back) = if to_a { (&mut *a, true) } else { (&mut *b, false) };
            match msg {
                Msg::Digest(theirs) => {
                    let deltas = me.apply_digest(&theirs);
                    if !deltas.is_empty() {
                        queue.push_back((!back, Msg::Delta(deltas)));
                    }
                    if me.is_behind(&theirs) {
                        queue.push_back((!back, Msg::Digest(me.build_digest())));
                        digests += 1;
                    }
                }
                Msg::Delta(deltas) => {
                    me.apply_deltas(&deltas);
                }
            }
        }
        digests
    }

    #[test]
    fn digest_exchange_is_bounded() {
        let (id_a, id_b) = (nid(), nid());
        let mut a = ScuttlebuttState::new(id_a);
        let mut b = ScuttlebuttState::new(id_b);
        a.bump_heartbeat();
        b.bump_heartbeat();

        // Fresh pair: A digest -> B (behind) digest -> A delta; B delta.
        assert!(digests_in_one_round(&mut a, &mut b) <= 2);
        assert_eq!(a.build_digest().len(), 2);
        assert_eq!(b.build_digest().len(), 2);

        // In sync: a single digest, no reply.
        assert_eq!(digests_in_one_round(&mut a, &mut b), 1);

        // Both bumped heartbeats since the last round: still bounded.
        for _ in 0..10 {
            a.bump_heartbeat();
            b.bump_heartbeat();
            assert!(digests_in_one_round(&mut a, &mut b) <= 2);
            assert!(!a.is_behind(&b.build_digest()) && !b.is_behind(&a.build_digest()));
        }
    }

    #[test]
    fn restarted_incarnation_supersedes_old_state() {
        let (id_a, id_b) = (nid(), nid());
        let mut a = ScuttlebuttState::new(id_a);

        // B's first incarnation runs a while; A learns its state.
        let mut b_old = ScuttlebuttState::with_generation(id_b, 1_000);
        for _ in 0..50 {
            b_old.bump_heartbeat();
        }
        b_old.set_local("nick", b"bob".to_vec());
        a.apply_deltas(&b_old.apply_digest(&a.build_digest()));
        assert_eq!(a.get(&id_b, "heartbeat").unwrap().1, (1_000 << GENERATION_SHIFT) + 50);

        // B restarts with the same id: later generation, fresh counters. A's
        // digest still claims B's keys at the old high counters; B must send
        // its own keys anyway and A must take them.
        let mut b_new = ScuttlebuttState::with_generation(id_b, 1_001);
        b_new.bump_heartbeat();
        b_new.set_local("nick", b"bob2".to_vec());
        assert!(a.is_behind(&b_new.build_digest()));
        let deltas = b_new.apply_digest(&a.build_digest());
        assert_eq!(deltas.len(), 2);
        assert_eq!(a.apply_deltas(&deltas), vec![id_b]);
        assert_eq!(a.get(&id_b, "nick").unwrap().0, b"bob2");
        assert_eq!(generation_of(a.get(&id_b, "heartbeat").unwrap().1), 1_001);
        assert!(!a.is_behind(&b_new.build_digest()));
    }

    fn later() -> Instant {
        Instant::now() + std::time::Duration::from_secs(60)
    }

    #[test]
    fn forget_left_ignores_stale_gossip_until_new_generation() {
        let (id_a, id_b, id_c) = (nid(), nid(), nid());
        let mut a = ScuttlebuttState::new(id_a);
        let mut c = ScuttlebuttState::new(id_c);
        let mut b = ScuttlebuttState::with_generation(id_b, 5);
        b.bump_heartbeat();
        a.apply_deltas(&b.apply_digest(&a.build_digest()));
        // C missed B's last heartbeats... and then B's Leave.
        b.bump_heartbeat();
        c.apply_deltas(&b.apply_digest(&c.build_digest()));

        a.forget(&id_b, Forget::Left, later());
        assert!(!a.contains_node(&id_b));
        // C's (newer, same-generation) state about B is not taken, and C's
        // digest doesn't make A ask for it.
        assert!(!a.is_behind(&c.build_digest()));
        assert!(a.apply_deltas(&c.apply_digest(&a.build_digest())).is_empty());
        assert!(!a.contains_node(&id_b));

        // B restarts: a later generation is accepted and lifts the tombstone.
        let mut b2 = ScuttlebuttState::with_generation(id_b, 6);
        b2.bump_heartbeat();
        assert!(a.is_behind(&b2.build_digest()));
        assert_eq!(a.apply_deltas(&b2.apply_digest(&a.build_digest())), vec![id_b]);
        assert!(a.contains_node(&id_b));
    }

    #[test]
    fn forget_died_takes_back_a_newer_heartbeat() {
        let (id_a, id_b) = (nid(), nid());
        let mut a = ScuttlebuttState::new(id_a);
        let mut b = ScuttlebuttState::with_generation(id_b, 5);
        b.bump_heartbeat();
        a.apply_deltas(&b.apply_digest(&a.build_digest()));
        let held = a.get(&id_b, "heartbeat").unwrap().1;

        a.forget(&id_b, Forget::Died, later());
        assert!(a.apply_deltas(&[(id_b, "heartbeat".into(), Vec::new(), held)]).is_empty());
        assert_eq!(
            a.apply_deltas(&[(id_b, "heartbeat".into(), Vec::new(), held + 1)]),
            vec![id_b]
        );
    }

    #[test]
    fn tombstones_expire() {
        let (id_a, id_b) = (nid(), nid());
        let mut a = ScuttlebuttState::new(id_a);
        a.apply_deltas(&[(id_b, "heartbeat".into(), Vec::new(), 3)]);
        let now = Instant::now();
        a.forget(&id_b, Forget::Left, now + std::time::Duration::from_secs(1));
        a.expire_tombstones(now);
        assert!(a.apply_deltas(&[(id_b, "heartbeat".into(), Vec::new(), 3)]).is_empty());
        a.expire_tombstones(now + std::time::Duration::from_secs(2));
        assert_eq!(a.apply_deltas(&[(id_b, "heartbeat".into(), Vec::new(), 3)]), vec![id_b]);
    }

    #[test]
    fn digest_exchange_stays_bounded_with_tombstones() {
        // A forgot B; C still gossips B. Rounds either way stay at one digest.
        let (id_a, id_b, id_c) = (nid(), nid(), nid());
        let mut a = ScuttlebuttState::new(id_a);
        let mut c = ScuttlebuttState::new(id_c);
        a.bump_heartbeat();
        c.bump_heartbeat();
        let b_delta = [(id_b, "heartbeat".to_string(), Vec::new(), 7)];
        a.apply_deltas(&b_delta);
        c.apply_deltas(&b_delta);
        assert!(digests_in_one_round(&mut a, &mut c) <= 2);

        a.forget(&id_b, Forget::Left, later());
        for _ in 0..5 {
            a.bump_heartbeat();
            c.bump_heartbeat();
            assert!(digests_in_one_round(&mut a, &mut c) <= 2);
            assert!(digests_in_one_round(&mut c, &mut a) <= 2);
            assert!(!a.contains_node(&id_b));
        }
        // In sync apart from the tombstoned node: a single digest, no reply.
        assert_eq!(digests_in_one_round(&mut a, &mut c), 1);
        assert_eq!(digests_in_one_round(&mut c, &mut a), 1);
    }

    #[test]
    fn generation_zero_keeps_plain_counters() {
        let id = nid();
        let mut s = ScuttlebuttState::new(id);
        s.bump_heartbeat();
        assert_eq!(s.get(&id, "heartbeat").unwrap().1, 1);
        assert_eq!(generation_of(1), 0);
        // A realistic wall-clock generation fits with room for the counter.
        let g = wall_clock_generation();
        assert!(g > 0);
        assert_eq!(generation_of((g << GENERATION_SHIFT) + 5), g);
    }

    #[test]
    fn remove_node() {
        let id_a = nid();
        let id_b = nid();

        let mut state = ScuttlebuttState::new(id_a);
        let deltas = vec![(id_b, "heartbeat".to_string(), Vec::new(), 1)];
        state.apply_deltas(&deltas);
        assert!(state.contains_node(&id_b));

        state.remove_node(&id_b);
        assert!(!state.contains_node(&id_b));

        // Can't remove self
        state.remove_node(&id_a);
        assert!(state.contains_node(&id_a));
    }
}
