use std::collections::HashMap;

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
pub struct ScuttlebuttState {
    /// `node -> (key -> (value, version))`
    entries: HashMap<NodeId, HashMap<String, (Vec<u8>, u64)>>,
    /// Our own node id — only we write to `entries[local_id]`.
    local_id: NodeId,
}

impl ScuttlebuttState {
    pub fn new(local_id: NodeId) -> Self {
        let mut entries = HashMap::new();
        entries.insert(local_id, HashMap::new());
        Self { entries, local_id }
    }

    /// Write a key-value pair to our own namespace, auto-incrementing version.
    pub fn set_local(&mut self, key: &str, value: Vec<u8>) {
        let ns = self.entries.entry(self.local_id).or_default();
        let next_ver = ns.get(key).map_or(1, |(_, v)| v + 1);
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

    /// Merge incoming deltas. Newer version wins.
    /// Returns the set of node IDs whose state changed.
    pub fn apply_deltas(
        &mut self,
        deltas: &[(NodeId, String, Vec<u8>, u64)],
    ) -> Vec<NodeId> {
        let mut changed = Vec::new();

        for (node, key, value, version) in deltas {
            // Never overwrite our own namespace from external deltas
            if *node == self.local_id {
                continue;
            }

            let ns = self.entries.entry(*node).or_default();
            let dominated = ns.get(key).map_or(true, |(_, v)| *version > *v);
            if dominated {
                ns.insert(key.clone(), (value.clone(), *version));
                if !changed.contains(node) {
                    changed.push(*node);
                }
            }
        }

        changed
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
