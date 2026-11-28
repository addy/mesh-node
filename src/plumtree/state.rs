use std::collections::{HashMap, HashSet, VecDeque};

use tracing::debug;

use crate::identity::NodeId;
use crate::protocol::messages::MessageId;

/// Hard cap on total pending `IHave` entries awaiting `Graft`.
pub const MAX_MISSING_TOTAL: usize = 1_024;

/// Hard cap on pending `IHave` entries attributed to any single peer.
pub const MAX_MISSING_PER_PEER: usize = 64;

/// Default byte cap on the Plumtree received-message cache (16 MiB).
pub const DEFAULT_MAX_CACHED_BYTES: usize = 16 * 1024 * 1024;

/// A cached broadcast message for potential retransmission.
#[derive(Debug, Clone)]
pub struct CachedMessage {
    pub message_id: MessageId,
    pub origin: NodeId,
    pub payload: Vec<u8>,
}

/// Pending IHave entry: we received an IHave but haven't seen the full message.
#[derive(Debug)]
pub struct MissingMessage {
    /// The peer that sent us the IHave (we'll Graft from them on timeout).
    pub from: NodeId,
    /// Monotonic timestamp (ms) when the IHave was received.
    pub received_at_ms: f64,
}

/// Plumtree epidemic broadcast tree state.
///
/// Maintains eager and lazy peer sets. The broadcast tree emerges organically:
/// - New peers start in the eager set
/// - Duplicate messages trigger Prune (move sender to lazy)
/// - Missing messages trigger Graft (promote sender back to eager)
pub struct PlumtreeState {
    /// Peers that receive full Gossip messages.
    pub eager_peers: HashSet<NodeId>,
    /// Peers that receive only IHave digests.
    pub lazy_peers: HashSet<NodeId>,
    /// O(1) lookup table of cached broadcast messages (dedup + Graft retransmission).
    cached: HashMap<MessageId, CachedMessage>,
    /// FIFO eviction order corresponding to `cached`.
    cache_order: VecDeque<MessageId>,
    /// Current total payload bytes held in `cached`.
    cached_bytes: usize,
    /// IHave messages we've seen but haven't received the full message for.
    missing: HashMap<MessageId, MissingMessage>,
    /// Count of entries in `missing` per advertising peer.
    missing_per_peer: HashMap<NodeId, usize>,
    /// Max number of cached messages.
    max_cached: usize,
    /// Max total payload bytes cached.
    max_cached_bytes: usize,
}

impl PlumtreeState {
    pub fn new(max_cached: usize) -> Self {
        Self::with_limits(max_cached, DEFAULT_MAX_CACHED_BYTES)
    }

    pub fn with_limits(max_cached: usize, max_cached_bytes: usize) -> Self {
        Self {
            eager_peers: HashSet::new(),
            lazy_peers: HashSet::new(),
            cached: HashMap::new(),
            cache_order: VecDeque::new(),
            cached_bytes: 0,
            missing: HashMap::new(),
            missing_per_peer: HashMap::new(),
            max_cached,
            max_cached_bytes,
        }
    }

    /// Add a peer (starts in eager set).
    pub fn add_peer(&mut self, peer: NodeId) {
        if !self.lazy_peers.contains(&peer) {
            self.eager_peers.insert(peer);
        }
    }

    /// Remove a peer from both sets and drop any pending `IHave`s from it.
    pub fn remove_peer(&mut self, peer: &NodeId) {
        self.eager_peers.remove(peer);
        self.lazy_peers.remove(peer);
        if self.missing_per_peer.remove(peer).is_some() {
            self.missing.retain(|_, entry| entry.from != *peer);
        }
    }

    /// Move a peer from eager to lazy (on Prune or duplicate Gossip).
    pub fn move_to_lazy(&mut self, peer: &NodeId) {
        if self.eager_peers.remove(peer) {
            self.lazy_peers.insert(*peer);
        }
    }

    /// Move a peer from lazy to eager (on Graft).
    pub fn move_to_eager(&mut self, peer: &NodeId) {
        if self.lazy_peers.remove(peer) {
            self.eager_peers.insert(*peer);
        }
    }

    /// Check if we've already received this message (O(1)).
    pub fn has_message(&self, id: &MessageId) -> bool {
        self.cached.contains_key(id)
    }

    /// Record a new message. Returns `true` if it was actually new.
    /// Enforces BOTH `max_cached` count limit and `max_cached_bytes` byte limit.
    pub fn record_message(
        &mut self,
        message_id: MessageId,
        origin: NodeId,
        payload: Vec<u8>,
    ) -> bool {
        if self.cached.contains_key(&message_id) {
            return false;
        }

        let payload_len = payload.len();
        self.cached.insert(
            message_id,
            CachedMessage {
                message_id,
                origin,
                payload,
            },
        );
        self.cache_order.push_back(message_id);
        self.cached_bytes = self.cached_bytes.saturating_add(payload_len);

        // Evict oldest while over message count OR total byte cap.
        while self.cache_order.len() > self.max_cached || self.cached_bytes > self.max_cached_bytes
        {
            let Some(old_id) = self.cache_order.pop_front() else {
                break;
            };
            if let Some(old) = self.cached.remove(&old_id) {
                self.cached_bytes = self.cached_bytes.saturating_sub(old.payload.len());
            }
        }

        // Clear from missing if we were waiting for it.
        if let Some(removed) = self.missing.remove(&message_id) {
            self.decrement_missing_peer(&removed.from);
        }

        true
    }

    /// Get a cached message by ID in O(1) (for Graft responses).
    pub fn get_cached(&self, id: &MessageId) -> Option<&CachedMessage> {
        self.cached.get(id)
    }

    /// Record an IHave for a message we haven't seen.
    /// Returns `true` if we actually need this message and bounds allow tracking it.
    pub fn record_ihave(&mut self, message_id: MessageId, from: NodeId, now_ms: f64) -> bool {
        if self.cached.contains_key(&message_id) {
            return false;
        }
        if self.missing.contains_key(&message_id) {
            return false;
        }
        if self.missing.len() >= MAX_MISSING_TOTAL {
            debug!("Dropping IHave {message_id} from {from}: global missing cap ({MAX_MISSING_TOTAL}) reached");
            return false;
        }
        let peer_count = self.missing_per_peer.get(&from).copied().unwrap_or(0);
        if peer_count >= MAX_MISSING_PER_PEER {
            debug!("Dropping IHave {message_id} from {from}: per-peer missing cap ({MAX_MISSING_PER_PEER}) reached");
            return false;
        }
        self.missing.insert(
            message_id,
            MissingMessage {
                from,
                received_at_ms: now_ms,
            },
        );
        self.missing_per_peer.insert(from, peer_count + 1);
        true
    }

    /// Check for expired IHave timers. Returns (message_id, peer_to_graft_from) pairs.
    pub fn expired_ihaves(&mut self, now_ms: f64, timeout_ms: f64) -> Vec<(MessageId, NodeId)> {
        let mut expired = Vec::new();
        self.missing.retain(|mid, entry| {
            if now_ms - entry.received_at_ms >= timeout_ms {
                expired.push((*mid, entry.from));
                false
            } else {
                true
            }
        });
        for &(_, peer) in &expired {
            self.decrement_missing_peer(&peer);
        }
        expired
    }

    fn decrement_missing_peer(&mut self, peer: &NodeId) {
        if let Some(count) = self.missing_per_peer.get_mut(peer) {
            if *count <= 1 {
                self.missing_per_peer.remove(peer);
            } else {
                *count -= 1;
            }
        }
    }

    /// Get the set of eager peers excluding a specific node (for forwarding).
    pub fn eager_peers_except(&self, exclude: &NodeId) -> Vec<NodeId> {
        self.eager_peers
            .iter()
            .filter(|p| *p != exclude)
            .copied()
            .collect()
    }

    /// Get all lazy peers (for sending IHave).
    pub fn lazy_peers_list(&self) -> Vec<NodeId> {
        self.lazy_peers.iter().copied().collect()
    }

    pub fn missing_count(&self) -> usize {
        self.missing.len()
    }

    pub fn cached_count(&self) -> usize {
        self.cached.len()
    }

    pub fn cached_bytes(&self) -> usize {
        self.cached_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nid() -> NodeId {
        NodeId::random()
    }

    fn mid() -> MessageId {
        MessageId::new()
    }

    #[test]
    fn new_peers_start_eager() {
        let mut state = PlumtreeState::new(100);
        let peer = nid();
        state.add_peer(peer);
        assert!(state.eager_peers.contains(&peer));
        assert!(!state.lazy_peers.contains(&peer));
    }

    #[test]
    fn move_to_lazy_and_back() {
        let mut state = PlumtreeState::new(100);
        let peer = nid();
        state.add_peer(peer);

        state.move_to_lazy(&peer);
        assert!(!state.eager_peers.contains(&peer));
        assert!(state.lazy_peers.contains(&peer));

        state.move_to_eager(&peer);
        assert!(state.eager_peers.contains(&peer));
        assert!(!state.lazy_peers.contains(&peer));
    }

    #[test]
    fn add_peer_respects_lazy() {
        let mut state = PlumtreeState::new(100);
        let peer = nid();
        state.add_peer(peer);
        state.move_to_lazy(&peer);

        state.add_peer(peer);
        assert!(!state.eager_peers.contains(&peer));
        assert!(state.lazy_peers.contains(&peer));
    }

    #[test]
    fn record_message_dedup() {
        let mut state = PlumtreeState::new(100);
        let m = mid();
        let origin = nid();

        assert!(state.record_message(m, origin, b"hello".to_vec()));
        assert!(!state.record_message(m, origin, b"hello".to_vec()));
    }

    #[test]
    fn cache_eviction() {
        let mut state = PlumtreeState::new(3);
        let origin = nid();

        let m1 = mid();
        let m2 = mid();
        let m3 = mid();
        let m4 = mid();

        state.record_message(m1, origin, b"1".to_vec());
        state.record_message(m2, origin, b"2".to_vec());
        state.record_message(m3, origin, b"3".to_vec());
        state.record_message(m4, origin, b"4".to_vec());

        assert!(!state.has_message(&m1));
        assert!(state.has_message(&m2));
        assert!(state.has_message(&m3));
        assert!(state.has_message(&m4));
    }

    #[test]
    fn cache_byte_cap_evicts_oldest_and_keeps_o1_lookup() {
        let mut state = PlumtreeState::with_limits(100, 100);
        let origin = nid();

        let m1 = mid();
        let m2 = mid();
        let m3 = mid();

        assert!(state.record_message(m1, origin, vec![1u8; 40]));
        assert!(state.record_message(m2, origin, vec![2u8; 40]));
        assert_eq!(state.cached_bytes(), 80);
        assert_eq!(state.cached_count(), 2);

        // Adding 40 more bytes (120 > 100) must evict m1, keeping m2 + m3 = 80 bytes.
        assert!(state.record_message(m3, origin, vec![3u8; 40]));
        assert!(!state.has_message(&m1));
        assert!(state.get_cached(&m1).is_none());
        assert_eq!(state.get_cached(&m2).unwrap().payload, vec![2u8; 40]);
        assert_eq!(state.get_cached(&m3).unwrap().payload, vec![3u8; 40]);
        assert_eq!(state.cached_bytes(), 80);
        assert_eq!(state.cached_count(), 2);
    }

    #[test]
    fn missing_bounded_per_peer_and_globally() {
        let mut state = PlumtreeState::new(100);

        // Single peer capped at MAX_MISSING_PER_PEER (64).
        let p1 = nid();
        for i in 0..100 {
            let ok = state.record_ihave(mid(), p1, i as f64);
            if i < MAX_MISSING_PER_PEER {
                assert!(ok, "should accept entry {i}");
            } else {
                assert!(!ok, "should reject entry {i} over per-peer cap");
            }
        }
        assert_eq!(state.missing_count(), MAX_MISSING_PER_PEER);

        // Removing p1 clears its missing entries too.
        state.remove_peer(&p1);
        assert_eq!(state.missing_count(), 0);

        // Global cap at MAX_MISSING_TOTAL (1024) across 20 distinct peers.
        let mut accepted = 0usize;
        for _ in 0..20 {
            let peer = nid();
            for _ in 0..MAX_MISSING_PER_PEER {
                if state.record_ihave(mid(), peer, 0.0) {
                    accepted += 1;
                }
            }
        }
        assert_eq!(accepted, MAX_MISSING_TOTAL);
        assert_eq!(state.missing_count(), MAX_MISSING_TOTAL);
    }

    #[test]
    fn get_cached_message() {
        let mut state = PlumtreeState::new(100);
        let m = mid();
        let origin = nid();

        state.record_message(m, origin, b"payload".to_vec());
        let cached = state.get_cached(&m).unwrap();
        assert_eq!(cached.payload, b"payload");
        assert_eq!(cached.origin, origin);
    }

    #[test]
    fn ihave_timeout_and_graft() {
        let mut state = PlumtreeState::new(100);
        let m = mid();
        let peer = nid();

        assert!(state.record_ihave(m, peer, 1000.0));
        assert!(state.expired_ihaves(1400.0, 500.0).is_empty());
        let expired = state.expired_ihaves(1500.0, 500.0);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].0, m);
        assert_eq!(expired[0].1, peer);
        assert_eq!(state.missing_count(), 0);
    }

    #[test]
    fn ihave_ignored_for_known_message() {
        let mut state = PlumtreeState::new(100);
        let m = mid();
        let origin = nid();
        let peer = nid();

        state.record_message(m, origin, b"data".to_vec());
        assert!(!state.record_ihave(m, peer, 1000.0));
    }

    #[test]
    fn ihave_not_duplicated() {
        let mut state = PlumtreeState::new(100);
        let m = mid();
        let peer1 = nid();
        let peer2 = nid();

        assert!(state.record_ihave(m, peer1, 1000.0));
        assert!(!state.record_ihave(m, peer2, 1001.0));
    }

    #[test]
    fn record_message_clears_missing() {
        let mut state = PlumtreeState::new(100);
        let m = mid();
        let peer = nid();
        let origin = nid();

        state.record_ihave(m, peer, 1000.0);
        state.record_message(m, origin, b"data".to_vec());
        assert!(state.expired_ihaves(2000.0, 500.0).is_empty());
        assert_eq!(state.missing_count(), 0);
    }

    #[test]
    fn eager_peers_except() {
        let mut state = PlumtreeState::new(100);
        let a = nid();
        let b = nid();
        let c = nid();
        state.add_peer(a);
        state.add_peer(b);
        state.add_peer(c);

        let except_b = state.eager_peers_except(&b);
        assert_eq!(except_b.len(), 2);
        assert!(!except_b.contains(&b));
    }

    #[test]
    fn remove_peer() {
        let mut state = PlumtreeState::new(100);
        let peer = nid();
        state.add_peer(peer);
        state.remove_peer(&peer);
        assert!(!state.eager_peers.contains(&peer));
        assert!(!state.lazy_peers.contains(&peer));
    }
}
