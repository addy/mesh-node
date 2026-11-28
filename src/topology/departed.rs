use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::config::MeshConfig;
use crate::identity::NodeId;

/// Entries older than this are pruned (no window asks for more).
const MAX_AGE: Duration = Duration::from_secs(3600);

/// Maximum number of tracked departed peers to bound memory usage.
const MAX_ENTRIES: usize = 4_096;

/// How long after a peer's graceful Leave topology keeps it out of its
/// rebalance candidates. A few rebalance intervals, at least 10 s.
pub fn leave_tombstone_ttl(config: &MeshConfig) -> Duration {
    (config.rebalance_interval * 3).max(Duration::from_secs(10))
}

/// How long after a peer's Leave discovery waits before dialling it again as
/// a seed or mDNS peer. Kept short: a seed that restarts (same id, same
/// address) has no other way back into the mesh.
pub const SEED_COOLOFF: Duration = Duration::from_secs(2);

/// Peers that announced a graceful Leave, shared by the topology actor (no
/// rebalance redial) and the discovery actor (seed / mDNS cool-off). Cleared
/// when the peer connects to us again.
#[derive(Clone, Default)]
pub struct DepartedPeers(Arc<Mutex<HashMap<NodeId, Instant>>>);

impl DepartedPeers {
    pub fn mark(&self, id: NodeId) {
        let mut map = self.0.lock().expect("departed peers lock");
        map.retain(|_, at| at.elapsed() < MAX_AGE);
        if map.len() >= MAX_ENTRIES && !map.contains_key(&id) {
            if let Some(oldest_id) = map
                .iter()
                .min_by_key(|(_, at)| *at)
                .map(|(node_id, _)| *node_id)
            {
                map.remove(&oldest_id);
            }
        }
        map.insert(id, Instant::now());
    }

    pub fn clear(&self, id: &NodeId) {
        self.0.lock().expect("departed peers lock").remove(id);
    }

    /// Whether `id` announced its Leave less than `within` ago.
    pub fn left_within(&self, id: &NodeId, within: Duration) -> bool {
        let mut map = self.0.lock().expect("departed peers lock");
        map.retain(|_, at| at.elapsed() < MAX_AGE);
        map.get(id).is_some_and(|at| at.elapsed() < within)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mark_clear_and_window() {
        let d = DepartedPeers::default();
        let (a, b) = (NodeId::random(), NodeId::random());
        d.mark(a);
        assert!(d.left_within(&a, Duration::from_secs(5)));
        assert!(!d.left_within(&a, Duration::ZERO));
        assert!(!d.left_within(&b, Duration::from_secs(5)));
        d.clear(&a);
        assert!(!d.left_within(&a, Duration::from_secs(5)));
    }

    #[test]
    fn caps_at_max_entries() {
        let d = DepartedPeers::default();
        for _ in 0..(MAX_ENTRIES + 64) {
            d.mark(NodeId::random());
        }
        assert!(d.0.lock().unwrap().len() <= MAX_ENTRIES);
    }
}
