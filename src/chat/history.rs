use std::collections::{HashSet, VecDeque};

use super::message::{Channel, DecryptedChatMessage};

pub const DEFAULT_MAX_MESSAGES: usize = 10_000;
pub const DEFAULT_MAX_BYTES: usize = 16 * 1024 * 1024;

type MsgKey = ([u8; 32], [u8; 16]);

fn message_byte_size(msg: &DecryptedChatMessage) -> usize {
    let channel_bytes = match &msg.channel {
        Channel::Room(r) => r.len(),
        _ => 0,
    };
    msg.plaintext.len().saturating_add(channel_bytes)
}

/// O(1) deduplicated, count- and byte-bounded chat history store.
pub struct ChatHistory {
    messages: VecDeque<DecryptedChatMessage>,
    seen: HashSet<MsgKey>,
    max_messages: usize,
    max_bytes: usize,
    total_bytes: usize,
}

impl ChatHistory {
    pub fn new(max_messages: usize) -> Self {
        Self::with_limits(max_messages, DEFAULT_MAX_BYTES)
    }

    pub fn with_limits(max_messages: usize, max_bytes: usize) -> Self {
        Self {
            messages: VecDeque::new(),
            seen: HashSet::new(),
            max_messages,
            max_bytes,
            total_bytes: 0,
        }
    }

    /// O(1) duplicate check keyed by `(sender_pub_key, msg_id)`.
    pub fn contains(&self, sender_pub_key: &[u8; 32], msg_id: &[u8; 16]) -> bool {
        self.seen.contains(&(*sender_pub_key, *msg_id))
    }

    /// Append a message to history.
    ///
    /// Returns `false` if a message with the same `(sender_pub_key, msg_id)` is
    /// already present, if `max_messages == 0`, or if the single message exceeds
    /// `max_bytes`. Otherwise evicts oldest messages in O(1) until both
    /// `max_messages` and `max_bytes` are satisfied, inserts the message, and
    /// returns `true`.
    pub fn append(&mut self, msg: DecryptedChatMessage) -> bool {
        if self.max_messages == 0 {
            return false;
        }
        let key = (msg.sender_pub_key, msg.msg_id);
        if self.seen.contains(&key) {
            return false;
        }
        let size = message_byte_size(&msg);
        if size > self.max_bytes {
            return false;
        }

        while self.messages.len() >= self.max_messages
            || self.total_bytes.saturating_add(size) > self.max_bytes
        {
            if let Some(evicted) = self.messages.pop_front() {
                self.seen.remove(&(evicted.sender_pub_key, evicted.msg_id));
                self.total_bytes = self.total_bytes.saturating_sub(message_byte_size(&evicted));
            } else {
                break;
            }
        }

        self.seen.insert(key);
        self.total_bytes = self.total_bytes.saturating_add(size);
        self.messages.push_back(msg);
        true
    }

    pub fn after(&self, timestamp_ms: u64) -> Vec<&DecryptedChatMessage> {
        self.messages
            .iter()
            .filter(|m| m.timestamp_ms > timestamp_ms)
            .collect()
    }

    /// Return a deterministically ordered, count- and byte-bounded page of
    /// messages strictly after `after_ms` matching `filter`, together with
    /// `(has_more, next_after_ms)`.
    pub fn after_paginated(
        &self,
        after_ms: u64,
        max_count: usize,
        max_bytes: usize,
        filter: impl Fn(&DecryptedChatMessage) -> bool,
    ) -> (Vec<&DecryptedChatMessage>, bool, u64) {
        if max_count == 0 {
            return (Vec::new(), false, after_ms);
        }

        let mut matching: Vec<&DecryptedChatMessage> = self
            .messages
            .iter()
            .filter(|m| m.timestamp_ms > after_ms && filter(m))
            .collect();
        if matching.is_empty() {
            return (Vec::new(), false, after_ms);
        }

        matching.sort_by(|a, b| {
            a.timestamp_ms
                .cmp(&b.timestamp_ms)
                .then_with(|| a.msg_id.cmp(&b.msg_id))
        });

        let mut page = Vec::with_capacity(max_count.min(matching.len()));
        let mut used_bytes = 0usize;
        let mut next_idx = 0usize;

        for (idx, msg) in matching.iter().enumerate() {
            if page.len() >= max_count {
                break;
            }
            let est_bytes = message_byte_size(msg).saturating_add(256);
            if !page.is_empty() && used_bytes.saturating_add(est_bytes) > max_bytes {
                break;
            }
            if page.is_empty() && message_byte_size(msg) > max_bytes {
                next_idx = idx + 1;
                continue;
            }
            used_bytes = used_bytes.saturating_add(est_bytes);
            page.push(*msg);
            next_idx = idx + 1;
        }

        if page.is_empty() {
            return (Vec::new(), false, after_ms);
        }

        let first_ts = page.first().unwrap().timestamp_ms;
        let last_ts = page.last().unwrap().timestamp_ms;

        // If the page cut across messages sharing `last_ts` and we still made
        // strict forward progress (`last_ts - 1 > after_ms`), back off cursor by
        // 1ms so the next page includes the remaining tied messages (dedup drops
        // any overlap).
        let next_after_ms = if next_idx < matching.len()
            && matching[next_idx].timestamp_ms == last_ts
            && first_ts < last_ts
            && last_ts.saturating_sub(1) > after_ms
        {
            last_ts - 1
        } else {
            last_ts
        };

        let has_more = matching[next_idx..]
            .iter()
            .any(|m| m.timestamp_ms > next_after_ms);

        (page, has_more, next_after_ms)
    }

    pub fn all(&self) -> &VecDeque<DecryptedChatMessage> {
        &self.messages
    }

    pub fn len(&self) -> usize {
        self.messages.len()
    }

    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_msg(sender: u8, id: u8, ts: u64, body: &[u8]) -> DecryptedChatMessage {
        DecryptedChatMessage {
            msg_id: [id; 16],
            sender_pub_key: [sender; 32],
            sender_node_id: None,
            channel: Channel::Broadcast,
            timestamp_ms: ts,
            plaintext: body.to_vec(),
            author_sig: Some([0xAA; 64]),
        }
    }

    #[test]
    fn dedup_and_count_eviction_are_exact() {
        let mut h = ChatHistory::with_limits(3, 1024);
        assert!(h.append(mk_msg(1, 1, 10, b"a")));
        // Exact duplicate rejected
        assert!(!h.append(mk_msg(1, 1, 10, b"a")));
        // Same msg_id from different sender allowed
        assert!(h.append(mk_msg(2, 1, 20, b"b")));
        assert!(h.append(mk_msg(1, 2, 30, b"c")));
        assert_eq!(h.len(), 3);
        assert!(h.contains(&[1u8; 32], &[1u8; 16]));

        // 4th message evicts oldest (1, 1)
        assert!(h.append(mk_msg(1, 3, 40, b"d")));
        assert_eq!(h.len(), 3);
        assert!(!h.contains(&[1u8; 32], &[1u8; 16]));
        assert!(h.contains(&[1u8; 32], &[3u8; 16]));
    }

    #[test]
    fn byte_cap_evicts_oldest_and_rejects_oversized() {
        let mut h = ChatHistory::with_limits(100, 10);
        // Oversized single message rejected without evicting existing entries
        assert!(h.append(mk_msg(1, 1, 10, b"12345")));
        assert!(!h.append(mk_msg(1, 2, 20, b"12345678901")));
        assert_eq!(h.len(), 1);
        assert_eq!(h.total_bytes(), 5);

        // Second 5-byte message fits exactly (5 + 5 = 10)
        assert!(h.append(mk_msg(1, 3, 30, b"abcde")));
        assert_eq!(h.len(), 2);
        assert_eq!(h.total_bytes(), 10);

        // Third 6-byte message evicts both oldest (10 - 5 - 5 + 6 = 6)
        assert!(h.append(mk_msg(1, 4, 40, b"abcdef")));
        assert_eq!(h.len(), 1);
        assert_eq!(h.total_bytes(), 6);
        assert!(!h.contains(&[1u8; 32], &[1u8; 16]));
        assert!(!h.contains(&[1u8; 32], &[3u8; 16]));
        assert!(h.contains(&[1u8; 32], &[4u8; 16]));
    }

    #[test]
    fn after_paginated_respects_count_bytes_filter_and_ties() {
        let mut h = ChatHistory::new(100);
        // Insert 5 messages with a timestamp tie at 200
        h.append(mk_msg(1, 1, 100, b"m1"));
        h.append(mk_msg(1, 2, 200, b"m2"));
        h.append(mk_msg(1, 3, 200, b"m3"));
        h.append(mk_msg(1, 4, 300, b"m4"));
        let mut unsigned = mk_msg(1, 5, 400, b"unsigned");
        unsigned.author_sig = None;
        h.append(unsigned);
        h.append(mk_msg(1, 6, 500, b"m6"));

        let mut cursor = 0u64;
        let mut collected = Vec::new();
        let mut seen = HashSet::new();
        for _ in 0..10 {
            let (page, has_more, next_cursor) =
                h.after_paginated(cursor, 2, 1024 * 1024, |m| m.author_sig.is_some());
            assert!(page.len() <= 2);
            for m in page {
                if seen.insert((m.sender_pub_key, m.msg_id)) {
                    collected.push(m.plaintext.clone());
                }
            }
            if !has_more {
                break;
            }
            assert!(next_cursor > cursor, "cursor must advance monotonically");
            cursor = next_cursor;
        }
        assert_eq!(
            collected,
            vec![
                b"m1".to_vec(),
                b"m2".to_vec(),
                b"m3".to_vec(),
                b"m4".to_vec(),
                b"m6".to_vec()
            ]
        );
    }
}
