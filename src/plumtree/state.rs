use std::collections::{HashMap, HashSet, VecDeque};

use crate::identity::NodeId;
use crate::protocol::messages::MessageId;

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
    /// Recently received messages (bounded cache for dedup + retransmission).
    received: VecDeque<(MessageId, CachedMessage)>,
    /// Set of received message IDs for O(1) dedup check.
    received_ids: HashSet<MessageId>,
    /// IHave messages we've seen but haven't received the full message for.
    missing: HashMap<MessageId, MissingMessage>,
    /// Max number of cached messages.
    max_cached: usize,
}

impl PlumtreeState {
    pub fn new(max_cached: usize) -> Self {
        Self {
            eager_peers: HashSet::new(),
            lazy_peers: HashSet::new(),
            received: VecDeque::new(),
            received_ids: HashSet::new(),
            missing: HashMap::new(),
            max_cached,
        }
    }

    /// Add a peer (starts in eager set).
    pub fn add_peer(&mut self, peer: NodeId) {
        if !self.lazy_peers.contains(&peer) {
            self.eager_peers.insert(peer);
        }
    }

    /// Remove a peer from both sets.
    pub fn remove_peer(&mut self, peer: &NodeId) {
        self.eager_peers.remove(peer);
        self.lazy_peers.remove(peer);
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

    /// Check if we've already received this message.
    pub fn has_message(&self, id: &MessageId) -> bool {
        self.received_ids.contains(id)
    }

    /// Record a new message. Returns `true` if it was actually new.
    pub fn record_message(
        &mut self,
        message_id: MessageId,
        origin: NodeId,
        payload: Vec<u8>,
    ) -> bool {
        if self.received_ids.contains(&message_id) {
            return false;
        }

        self.received_ids.insert(message_id);
        self.received.push_back((
            message_id,
            CachedMessage {
                message_id,
                origin,
                payload,
            },
        ));

        // Evict oldest if over capacity
        while self.received.len() > self.max_cached {
            if let Some((old_id, _)) = self.received.pop_front() {
                self.received_ids.remove(&old_id);
            }
        }

        // Clear from missing if we were waiting for it
        self.missing.remove(&message_id);

        true
    }

    /// Get a cached message by ID (for Graft responses).
    pub fn get_cached(&self, id: &MessageId) -> Option<&CachedMessage> {
        // Linear scan is fine — Graft is rare and cache is bounded
        self.received.iter().find(|(mid, _)| mid == id).map(|(_, m)| m)
    }

    /// Record an IHave for a message we haven't seen.
    /// Returns `true` if we actually need this message (didn't have it and weren't already waiting).
    pub fn record_ihave(&mut self, message_id: MessageId, from: NodeId, now_ms: f64) -> bool {
        if self.received_ids.contains(&message_id) {
            return false;
        }
        // Only record if we're not already waiting for it
        if self.missing.contains_key(&message_id) {
            return false;
        }
        self.missing.insert(
            message_id,
            MissingMessage {
                from,
                received_at_ms: now_ms,
            },
        );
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
        expired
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn nid() -> NodeId {
        NodeId(Uuid::new_v4())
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

        // Adding again should not move from lazy to eager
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

        assert!(!state.has_message(&m1)); // evicted
        assert!(state.has_message(&m2));
        assert!(state.has_message(&m3));
        assert!(state.has_message(&m4));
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
        // Not expired yet
        assert!(state.expired_ihaves(1400.0, 500.0).is_empty());
        // Expired
        let expired = state.expired_ihaves(1500.0, 500.0);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].0, m);
        assert_eq!(expired[0].1, peer);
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
        // Second IHave for same message is ignored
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
        // No expired ihaves since the message arrived
        assert!(state.expired_ihaves(2000.0, 500.0).is_empty());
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
