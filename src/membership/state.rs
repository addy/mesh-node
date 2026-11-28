use std::collections::HashMap;
use std::time::Instant;

use tracing::warn;

use crate::crypto::{self, Keypair};
use crate::identity::NodeId;
use crate::protocol::messages::SignedScuttlebuttEntry;

/// Maximum number of known nodes tracked in [`ScuttlebuttState::entries`].
pub const MAX_KNOWN_NODES: usize = 512;

/// Maximum number of tombstones retained in [`ScuttlebuttState::tombstones`].
pub const MAX_TOMBSTONES: usize = 2_048;

/// Maximum number of delta entries sent or accepted per `ScuttlebuttDelta`.
pub const MAX_DELTAS_PER_MSG: usize = 512;

/// Maximum number of node entries sent or processed per `ScuttlebuttDigest`.
pub const MAX_DIGEST_ENTRIES: usize = 512;

/// Max allowed value size for `"nick"`.
pub const MAX_NICK_LEN: usize = 64;

/// Max allowed value size for `"status"`.
pub const MAX_STATUS_LEN: usize = 128;

/// Max allowed value size for `"prekey"`.
pub const MAX_PREKEY_LEN: usize = 512;

/// Stored verified KV entry, preserving the author's Ed25519 signature so it
/// can be relayed verbatim to other peers.
#[derive(Debug, Clone)]
struct StoredEntry {
    value: Vec<u8>,
    version: u64,
    signature: [u8; 64],
}

/// Canonical domain-separated bytes signed by `node` over a Scuttlebutt KV entry:
/// `b"mesh-sb-v2:" || mesh_id (32B) || node_id (32B) || (key.len() as u32 BE) || key || version (u64 BE) || (value.len() as u32 BE) || value`.
pub fn scuttlebutt_signing_bytes(
    mesh_id: &[u8; 32],
    node: &NodeId,
    key: &str,
    version: u64,
    value: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(11 + 32 + 32 + 4 + key.len() + 8 + 4 + value.len());
    buf.extend_from_slice(b"mesh-sb-v2:");
    buf.extend_from_slice(mesh_id);
    buf.extend_from_slice(node.as_bytes());
    buf.extend_from_slice(&(key.len() as u32).to_be_bytes());
    buf.extend_from_slice(key.as_bytes());
    buf.extend_from_slice(&version.to_be_bytes());
    buf.extend_from_slice(&(value.len() as u32).to_be_bytes());
    buf.extend_from_slice(value);
    buf
}

/// Allowlist check for Scuttlebutt KV key names.
pub fn is_allowed_key(key: &str) -> bool {
    matches!(key, "heartbeat" | "nick" | "status" | "prekey")
}

/// Validate that `(key, value)` conforms to the allowlist and per-key max size.
pub fn is_valid_kv(key: &str, value: &[u8]) -> bool {
    match key {
        "heartbeat" => value.is_empty(),
        "nick" => value.len() <= MAX_NICK_LEN,
        "status" => value.len() <= MAX_STATUS_LEN,
        "prekey" => value.len() <= MAX_PREKEY_LEN,
        _ => false,
    }
}

/// Scuttlebutt anti-entropy state (`mesh-node/2` signed KV).
///
/// Each node owns a key-value namespace and Ed25519-signs every entry it writes.
/// Peers verify `verify_strict` over canonical domain-separated bytes before
/// accepting or relaying any entry.
///
/// Allowlisted keys:
/// - `"heartbeat"` (0 bytes) — bumped periodically for failure detection
/// - `"nick"` (<= 64 bytes) — display nickname
/// - `"status"` (<= 128 bytes) — optional status text
/// - `"prekey"` (<= 512 bytes) — optional Wave 2B/3 encryption prekey bundle
///
/// Trust records (invitations & revocations) are stored separately in
/// [`crate::membership::trust::TrustStore`] so they survive node leaves/deaths.
pub struct ScuttlebuttState {
    /// `node -> (key -> StoredEntry)`
    entries: HashMap<NodeId, HashMap<String, StoredEntry>>,
    /// Our own node id — only we write to `entries[local_id]`.
    local_id: NodeId,
    /// Mesh identifier bound into every signature (`founder_pub_key` or `[0; 32]`).
    mesh_id: [u8; 32],
    /// Local Ed25519 signing keypair matching `local_id`.
    keypair: Keypair,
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
pub fn wall_clock_generation() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

impl ScuttlebuttState {
    /// State with generation 0 (versions 1, 2, 3, ...), signed by `keypair`.
    pub fn new_with_keypair(local_id: NodeId, keypair: Keypair, mesh_id: [u8; 32]) -> Self {
        Self::with_generation_and_keypair(local_id, 0, keypair, mesh_id)
    }

    /// State whose own keys are versioned in `generation`, signed by `keypair`.
    pub fn with_generation_and_keypair(
        local_id: NodeId,
        generation: u64,
        keypair: Keypair,
        mesh_id: [u8; 32],
    ) -> Self {
        let mut entries = HashMap::new();
        entries.insert(local_id, HashMap::new());
        Self {
            entries,
            local_id,
            mesh_id,
            keypair,
            version_base: generation << GENERATION_SHIFT,
            tombstones: HashMap::new(),
        }
    }

    /// Write an allowlisted key-value pair to our own namespace, auto-incrementing
    /// version (with `saturating_add(1)` capped strictly below `u64::MAX`) and
    /// Ed25519-signing the entry.
    ///
    /// Returns `false` if `(key, value)` violates the key allowlist or size limit.
    pub fn set_local(&mut self, key: &str, value: Vec<u8>) -> bool {
        if !is_valid_kv(key, &value) {
            warn!(
                "Rejecting local Scuttlebutt write for disallowed or oversized key '{key}' ({} bytes)",
                value.len()
            );
            return false;
        }
        let ns = self.entries.entry(self.local_id).or_default();
        let next_ver = ns
            .get(key)
            .map_or(self.version_base.saturating_add(1), |e| {
                e.version.saturating_add(1)
            })
            .min(u64::MAX - 1);
        let signing_bytes =
            scuttlebutt_signing_bytes(&self.mesh_id, &self.local_id, key, next_ver, &value);
        let signature = self.keypair.sign(&signing_bytes);
        ns.insert(
            key.to_string(),
            StoredEntry {
                value,
                version: next_ver,
                signature,
            },
        );
        true
    }

    /// Convenience: bump heartbeat counter (empty value, incremented version).
    pub fn bump_heartbeat(&mut self) {
        let _ = self.set_local("heartbeat", Vec::new());
    }

    /// Read a key's `(value, version)` from any node's namespace.
    pub fn get(&self, node: &NodeId, key: &str) -> Option<(&[u8], u64)> {
        let entry = self.entries.get(node)?.get(key)?;
        Some((entry.value.as_slice(), entry.version))
    }

    /// Build a digest: for each known node (up to [`MAX_DIGEST_ENTRIES`]), the
    /// max version per key.
    pub fn build_digest(&self) -> Vec<(NodeId, Vec<(String, u64)>)> {
        self.entries
            .iter()
            .take(MAX_DIGEST_ENTRIES)
            .map(|(&node, kvs)| {
                let versions: Vec<(String, u64)> =
                    kvs.iter().map(|(k, e)| (k.clone(), e.version)).collect();
                (node, versions)
            })
            .collect()
    }

    /// Given their digest, return signed deltas of entries we have that are
    /// newer (capped at [`MAX_DELTAS_PER_MSG`]).
    pub fn apply_digest(
        &self,
        their_digest: &[(NodeId, Vec<(String, u64)>)],
    ) -> Vec<SignedScuttlebuttEntry> {
        let mut deltas = Vec::new();

        // Build a lookup of their versions (bounded to MAX_DIGEST_ENTRIES).
        let their_versions: HashMap<NodeId, HashMap<&str, u64>> = their_digest
            .iter()
            .take(MAX_DIGEST_ENTRIES)
            .map(|(node, kvs)| {
                let map: HashMap<&str, u64> = kvs.iter().map(|(k, v)| (k.as_str(), *v)).collect();
                (*node, map)
            })
            .collect();

        'outer: for (&node, kvs) in &self.entries {
            let their_kvs = their_versions.get(&node);
            for (key, entry) in kvs {
                let their_ver = their_kvs
                    .and_then(|m| m.get(key.as_str()))
                    .copied()
                    .unwrap_or(0);
                if entry.version > their_ver {
                    deltas.push(SignedScuttlebuttEntry {
                        node,
                        key: key.clone(),
                        value: entry.value.clone(),
                        version: entry.version,
                        signature: entry.signature.to_vec(),
                    });
                    if deltas.len() >= MAX_DELTAS_PER_MSG {
                        break 'outer;
                    }
                }
            }
        }

        deltas
    }

    /// Whether their digest shows they hold allowlisted, non-tombstoned state
    /// we lack (ignoring our own namespace and respecting [`MAX_KNOWN_NODES`]).
    pub fn is_behind(&self, their_digest: &[(NodeId, Vec<(String, u64)>)]) -> bool {
        let at_node_cap = self.entries.len() >= MAX_KNOWN_NODES;
        their_digest
            .iter()
            .take(MAX_DIGEST_ENTRIES)
            .filter(|(node, _)| *node != self.local_id)
            .any(|(node, kvs)| match self.entries.get(node) {
                None => {
                    !at_node_cap
                        && kvs.iter().any(|(key, ver)| {
                            is_allowed_key(key)
                                && *ver > 0
                                && *ver < u64::MAX
                                && self.accepts(node, *ver)
                        })
                }
                Some(ours) => kvs.iter().any(|(key, ver)| {
                    is_allowed_key(key)
                        && *ver > 0
                        && *ver < u64::MAX
                        && self.accepts(node, *ver)
                        && ours.get(key).is_none_or(|e| *ver > e.version)
                }),
            })
    }

    /// Merge incoming signed deltas. Verifies ownership, key allowlist, value
    /// size limits, strict Ed25519 signature, tombstone floor, and capacity caps.
    /// Returns the set of node IDs whose state actually changed.
    pub fn apply_deltas(&mut self, deltas: &[SignedScuttlebuttEntry]) -> Vec<NodeId> {
        let mut changed = Vec::new();
        let mut revived = Vec::new();

        for entry in deltas.iter().take(MAX_DELTAS_PER_MSG) {
            // 1. Never overwrite our own namespace from external deltas.
            if entry.node == self.local_id {
                continue;
            }
            // Reject invalid version 0 or sentinel u64::MAX.
            if entry.version == 0 || entry.version == u64::MAX {
                continue;
            }
            // 2. Enforce key allowlist and max value size.
            if !is_valid_kv(&entry.key, &entry.value) {
                continue;
            }
            // Stale state about a node we forgot must not resurrect it.
            if !self.accepts(&entry.node, entry.version) {
                continue;
            }
            // Enforce max known nodes cap for newly-seen nodes.
            let is_new_node = !self.entries.contains_key(&entry.node);
            if is_new_node && self.entries.len() >= MAX_KNOWN_NODES {
                continue;
            }
            // Skip if we already hold an equal or newer version (before Ed25519 verify).
            let dominated = self
                .entries
                .get(&entry.node)
                .and_then(|ns| ns.get(&entry.key))
                .is_none_or(|existing| entry.version > existing.version);
            if !dominated {
                continue;
            }
            // 3. Verify strict Ed25519 signature under entry.node's public key.
            let Ok(sig): Result<[u8; 64], _> = entry.signature.as_slice().try_into() else {
                continue;
            };
            let signing_bytes = scuttlebutt_signing_bytes(
                &self.mesh_id,
                &entry.node,
                &entry.key,
                entry.version,
                &entry.value,
            );
            if !crypto::verify(entry.node.as_bytes(), &signing_bytes, &sig) {
                warn!(
                    "Dropping Scuttlebutt entry for {} key '{}' with invalid signature",
                    entry.node, entry.key
                );
                continue;
            }

            if self.tombstones.contains_key(&entry.node) && !revived.contains(&entry.node) {
                revived.push(entry.node);
            }

            let ns = self.entries.entry(entry.node).or_default();
            ns.insert(
                entry.key.clone(),
                StoredEntry {
                    value: entry.value.clone(),
                    version: entry.version,
                    signature: sig,
                },
            );
            if !changed.contains(&entry.node) {
                changed.push(entry.node);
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
        let Some(max) = kvs.values().map(|e| e.version).max() else {
            return;
        };
        let floor = match reason {
            Forget::Left => {
                let next_gen = generation_of(max).saturating_add(1);
                next_gen
                    .checked_shl(GENERATION_SHIFT)
                    .map_or(u64::MAX - 1, |v| v.saturating_sub(1))
            }
            Forget::Died => max,
        };

        if !self.tombstones.contains_key(node) && self.tombstones.len() >= MAX_TOMBSTONES {
            self.expire_tombstones(Instant::now());
            if self.tombstones.len() >= MAX_TOMBSTONES {
                if let Some((&oldest_node, _)) =
                    self.tombstones.iter().min_by_key(|(_, t)| t.until)
                {
                    self.tombstones.remove(&oldest_node);
                }
            }
        }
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

    /// Remove a node from the state (after declaring it dead or revoked).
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

    pub fn mesh_id(&self) -> [u8; 32] {
        self.mesh_id
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::EndpointId;

    fn peer() -> (NodeId, Keypair) {
        let kp = Keypair::generate();
        let id = NodeId(EndpointId::from_bytes(&kp.pub_key_bytes()).unwrap());
        (id, kp)
    }

    fn sign_entry(
        kp: &Keypair,
        node: NodeId,
        mesh_id: &[u8; 32],
        key: &str,
        value: Vec<u8>,
        version: u64,
    ) -> SignedScuttlebuttEntry {
        let bytes = scuttlebutt_signing_bytes(mesh_id, &node, key, version, &value);
        SignedScuttlebuttEntry {
            node,
            key: key.to_string(),
            value,
            version,
            signature: kp.sign(&bytes).to_vec(),
        }
    }

    #[test]
    fn set_local_increments_version() {
        let (id, kp) = peer();
        let mut state = ScuttlebuttState::new_with_keypair(id, kp, [0u8; 32]);
        assert!(state.set_local("nick", b"bar".to_vec()));
        assert_eq!(state.get(&id, "nick").unwrap().1, 1);

        assert!(state.set_local("nick", b"baz".to_vec()));
        assert_eq!(state.get(&id, "nick").unwrap().1, 2);
        assert_eq!(state.get(&id, "nick").unwrap().0, b"baz");
    }

    #[test]
    fn bump_heartbeat() {
        let (id, kp) = peer();
        let mut state = ScuttlebuttState::new_with_keypair(id, kp, [0u8; 32]);
        state.bump_heartbeat();
        state.bump_heartbeat();
        state.bump_heartbeat();
        assert_eq!(state.get(&id, "heartbeat").unwrap().1, 3);
    }

    #[test]
    fn digest_reflects_state() {
        let (id, kp) = peer();
        let mut state = ScuttlebuttState::new_with_keypair(id, kp, [0u8; 32]);
        assert!(state.set_local("nick", b"alice".to_vec()));
        assert!(state.set_local("status", b"online".to_vec()));

        let digest = state.build_digest();
        assert_eq!(digest.len(), 1);
        let (node, kvs) = &digest[0];
        assert_eq!(*node, id);
        assert_eq!(kvs.len(), 2);
    }

    #[test]
    fn apply_digest_returns_missing_deltas() {
        let (id_a, kp_a) = peer();
        let (id_b, kp_b) = peer();

        let mut state_a = ScuttlebuttState::new_with_keypair(id_a, kp_a, [0u8; 32]);
        state_a.bump_heartbeat();
        state_a.bump_heartbeat(); // version 2

        let state_b = ScuttlebuttState::new_with_keypair(id_b, kp_b, [0u8; 32]);
        let b_digest = state_b.build_digest();

        let deltas = state_a.apply_digest(&b_digest);
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].node, id_a);
        assert_eq!(deltas[0].key, "heartbeat");
        assert_eq!(deltas[0].version, 2);
    }

    #[test]
    fn apply_deltas_merges_valid_signed_and_rejects_forged_or_tampered() {
        let (id_a, kp_a) = peer();
        let (id_b, kp_b) = peer();
        let (_id_evil, kp_evil) = peer();
        let mesh_id = [7u8; 32];

        let mut state_b = ScuttlebuttState::new_with_keypair(id_b, kp_b, mesh_id);

        // Valid signed entries from A.
        let valid_hb = sign_entry(&kp_a, id_a, &mesh_id, "heartbeat", Vec::new(), 5);
        let valid_nick = sign_entry(&kp_a, id_a, &mesh_id, "nick", b"alice".to_vec(), 1);

        let changed = state_b.apply_deltas(&[valid_hb, valid_nick.clone()]);
        assert_eq!(changed, vec![id_a]);
        assert_eq!(state_b.get(&id_a, "heartbeat").unwrap().1, 5);
        assert_eq!(state_b.get(&id_a, "nick").unwrap().0, b"alice");

        // Older version should not overwrite.
        let old_hb = sign_entry(&kp_a, id_a, &mesh_id, "heartbeat", Vec::new(), 3);
        assert!(state_b.apply_deltas(&[old_hb]).is_empty());
        assert_eq!(state_b.get(&id_a, "heartbeat").unwrap().1, 5);

        // Tampered value with A's original signature -> rejected!
        let mut tampered = valid_nick.clone();
        tampered.value = b"mallory".to_vec();
        tampered.version = 2;
        assert!(state_b.apply_deltas(&[tampered]).is_empty());
        assert_eq!(state_b.get(&id_a, "nick").unwrap().0, b"alice");

        // Forged entry signed by evil key claiming to be A (even with version u64::MAX - 1 or u64::MAX) -> rejected!
        let forged_max = sign_entry(&kp_evil, id_a, &mesh_id, "nick", b"pwned".to_vec(), u64::MAX);
        let forged_high = sign_entry(
            &kp_evil,
            id_a,
            &mesh_id,
            "nick",
            b"pwned".to_vec(),
            u64::MAX - 1,
        );
        assert!(state_b.apply_deltas(&[forged_max, forged_high]).is_empty());
        assert_eq!(state_b.get(&id_a, "nick").unwrap().0, b"alice");

        // Wrong mesh_id -> rejected!
        let wrong_mesh = sign_entry(&kp_a, id_a, &[9u8; 32], "nick", b"other".to_vec(), 2);
        assert!(state_b.apply_deltas(&[wrong_mesh]).is_empty());
        assert_eq!(state_b.get(&id_a, "nick").unwrap().0, b"alice");
    }

    #[test]
    fn rejects_disallowed_keys_and_oversized_values() {
        let (id_a, kp_a) = peer();
        let (id_b, kp_b) = peer();
        let mesh_id = [0u8; 32];

        let mut state_b = ScuttlebuttState::new_with_keypair(id_b, kp_b, mesh_id);

        // Disallowed key (even validly signed!) -> rejected.
        let bad_key = sign_entry(&kp_a, id_a, &mesh_id, "invite:deadbeef", b"x".to_vec(), 1);
        // Oversized nick (>64B) -> rejected.
        let big_nick = sign_entry(&kp_a, id_a, &mesh_id, "nick", vec![b'a'; 65], 1);
        // Non-empty heartbeat -> rejected.
        let bad_hb = sign_entry(&kp_a, id_a, &mesh_id, "heartbeat", vec![1], 1);
        // Oversized status (>128B) -> rejected.
        let big_status = sign_entry(&kp_a, id_a, &mesh_id, "status", vec![b's'; 129], 1);
        // Oversized prekey (>512B) -> rejected.
        let big_prekey = sign_entry(&kp_a, id_a, &mesh_id, "prekey", vec![0xAA; 513], 1);

        assert!(state_b
            .apply_deltas(&[bad_key, big_nick, bad_hb, big_status, big_prekey])
            .is_empty());
        assert!(!state_b.contains_node(&id_a));

        // Valid max-sized nick (64B) and prekey (512B) -> accepted.
        let ok_nick = sign_entry(&kp_a, id_a, &mesh_id, "nick", vec![b'a'; 64], 1);
        let ok_prekey = sign_entry(&kp_a, id_a, &mesh_id, "prekey", vec![0xBB; 512], 1);
        assert_eq!(state_b.apply_deltas(&[ok_nick, ok_prekey]), vec![id_a]);
    }

    #[test]
    fn apply_deltas_ignores_self() {
        let (id, kp) = peer();
        let mesh_id = [0u8; 32];
        let mut state = ScuttlebuttState::new_with_keypair(id, kp.clone(), mesh_id);
        state.bump_heartbeat(); // version 1

        // Even a validly signed external delta for our own ID must be ignored.
        let deltas = vec![sign_entry(&kp, id, &mesh_id, "heartbeat", Vec::new(), 99)];
        assert!(state.apply_deltas(&deltas).is_empty());
        assert_eq!(state.get(&id, "heartbeat").unwrap().1, 1);
    }

    #[test]
    fn full_anti_entropy_cycle() {
        let (id_a, kp_a) = peer();
        let (id_b, kp_b) = peer();
        let mesh_id = [0u8; 32];

        let mut state_a = ScuttlebuttState::new_with_keypair(id_a, kp_a, mesh_id);
        let mut state_b = ScuttlebuttState::new_with_keypair(id_b, kp_b, mesh_id);

        state_a.bump_heartbeat();
        state_a.set_local("nick", b"alice".to_vec());

        state_b.bump_heartbeat();
        state_b.set_local("nick", b"bob".to_vec());

        let deltas_for_a = state_b.apply_digest(&state_a.build_digest());
        let deltas_for_b = state_a.apply_digest(&state_b.build_digest());

        state_a.apply_deltas(&deltas_for_a);
        state_b.apply_deltas(&deltas_for_b);

        assert!(state_a.contains_node(&id_b));
        assert!(state_b.contains_node(&id_a));
        assert_eq!(state_a.get(&id_b, "nick").unwrap().0, b"bob");
        assert_eq!(state_b.get(&id_a, "nick").unwrap().0, b"alice");
    }

    #[test]
    fn is_behind_false_when_in_sync() {
        let (id_a, kp_a) = peer();
        let (id_b, kp_b) = peer();
        let mut a = ScuttlebuttState::new_with_keypair(id_a, kp_a, [0u8; 32]);
        let mut b = ScuttlebuttState::new_with_keypair(id_b, kp_b, [0u8; 32]);
        a.bump_heartbeat();
        b.bump_heartbeat();
        b.apply_deltas(&a.apply_digest(&b.build_digest()));
        a.apply_deltas(&b.apply_digest(&a.build_digest()));
        assert!(!a.is_behind(&b.build_digest()));
        assert!(!b.is_behind(&a.build_digest()));
    }

    #[test]
    fn is_behind_true_on_higher_version() {
        let (id_a, kp_a) = peer();
        let (id_b, kp_b) = peer();
        let mut a = ScuttlebuttState::new_with_keypair(id_a, kp_a, [0u8; 32]);
        let mut b = ScuttlebuttState::new_with_keypair(id_b, kp_b, [0u8; 32]);
        a.bump_heartbeat();
        b.apply_deltas(&a.apply_digest(&b.build_digest()));
        a.bump_heartbeat();
        assert!(b.is_behind(&a.build_digest()));
        assert!(!a.is_behind(&b.build_digest()));
    }

    #[test]
    fn is_behind_true_on_unknown_node_or_key() {
        let (id_a, kp_a) = peer();
        let (id_b, _) = peer();
        let (id_c, kp_c) = peer();
        let mut a = ScuttlebuttState::new_with_keypair(id_a, kp_a, [0u8; 32]);

        assert!(a.is_behind(&[(id_b, vec![("heartbeat".to_string(), 1)])]));
        assert!(!a.is_behind(&[(id_b, Vec::new())]));
        // Unknown disallowed key should not claim we are behind.
        assert!(!a.is_behind(&[(id_b, vec![("bogus_key".to_string(), 1)])]));

        a.apply_deltas(&[sign_entry(&kp_c, id_c, &[0u8; 32], "heartbeat", Vec::new(), 1)]);
        assert!(a.is_behind(&[(id_c, vec![("nick".to_string(), 1)])]));
    }

    #[test]
    fn is_behind_ignores_own_namespace() {
        let (id_a, kp_a) = peer();
        let a = ScuttlebuttState::new_with_keypair(id_a, kp_a, [0u8; 32]);
        assert!(!a.is_behind(&[(id_a, vec![("heartbeat".to_string(), 99)])]));
    }

    fn digests_in_one_round(a: &mut ScuttlebuttState, b: &mut ScuttlebuttState) -> usize {
        enum Msg {
            Digest(Vec<(NodeId, Vec<(String, u64)>)>),
            Delta(Vec<SignedScuttlebuttEntry>),
        }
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
        let (id_a, kp_a) = peer();
        let (id_b, kp_b) = peer();
        let mut a = ScuttlebuttState::new_with_keypair(id_a, kp_a, [0u8; 32]);
        let mut b = ScuttlebuttState::new_with_keypair(id_b, kp_b, [0u8; 32]);
        a.bump_heartbeat();
        b.bump_heartbeat();

        assert!(digests_in_one_round(&mut a, &mut b) <= 2);
        assert_eq!(a.build_digest().len(), 2);
        assert_eq!(b.build_digest().len(), 2);

        assert_eq!(digests_in_one_round(&mut a, &mut b), 1);

        for _ in 0..10 {
            a.bump_heartbeat();
            b.bump_heartbeat();
            assert!(digests_in_one_round(&mut a, &mut b) <= 2);
            assert!(!a.is_behind(&b.build_digest()) && !b.is_behind(&a.build_digest()));
        }
    }

    #[test]
    fn restarted_incarnation_supersedes_old_state() {
        let (id_a, kp_a) = peer();
        let (id_b, kp_b) = peer();
        let mut a = ScuttlebuttState::new_with_keypair(id_a, kp_a, [0u8; 32]);

        let mut b_old = ScuttlebuttState::with_generation_and_keypair(
            id_b,
            1_000,
            kp_b.clone(),
            [0u8; 32],
        );
        for _ in 0..50 {
            b_old.bump_heartbeat();
        }
        b_old.set_local("nick", b"bob".to_vec());
        a.apply_deltas(&b_old.apply_digest(&a.build_digest()));
        assert_eq!(
            a.get(&id_b, "heartbeat").unwrap().1,
            (1_000 << GENERATION_SHIFT) + 50
        );

        let mut b_new =
            ScuttlebuttState::with_generation_and_keypair(id_b, 1_001, kp_b, [0u8; 32]);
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
        let (id_a, kp_a) = peer();
        let (id_b, kp_b) = peer();
        let (id_c, kp_c) = peer();
        let mut a = ScuttlebuttState::new_with_keypair(id_a, kp_a, [0u8; 32]);
        let mut c = ScuttlebuttState::new_with_keypair(id_c, kp_c, [0u8; 32]);
        let mut b =
            ScuttlebuttState::with_generation_and_keypair(id_b, 5, kp_b.clone(), [0u8; 32]);
        b.bump_heartbeat();
        a.apply_deltas(&b.apply_digest(&a.build_digest()));
        b.bump_heartbeat();
        c.apply_deltas(&b.apply_digest(&c.build_digest()));

        a.forget(&id_b, Forget::Left, later());
        assert!(!a.contains_node(&id_b));
        assert!(!a.is_behind(&c.build_digest()));
        assert!(a.apply_deltas(&c.apply_digest(&a.build_digest())).is_empty());
        assert!(!a.contains_node(&id_b));

        let mut b2 = ScuttlebuttState::with_generation_and_keypair(id_b, 6, kp_b, [0u8; 32]);
        b2.bump_heartbeat();
        assert!(a.is_behind(&b2.build_digest()));
        assert_eq!(a.apply_deltas(&b2.apply_digest(&a.build_digest())), vec![id_b]);
        assert!(a.contains_node(&id_b));
    }

    #[test]
    fn forget_died_takes_back_a_newer_heartbeat() {
        let (id_a, kp_a) = peer();
        let (id_b, kp_b) = peer();
        let mut a = ScuttlebuttState::new_with_keypair(id_a, kp_a, [0u8; 32]);
        let mut b =
            ScuttlebuttState::with_generation_and_keypair(id_b, 5, kp_b.clone(), [0u8; 32]);
        b.bump_heartbeat();
        a.apply_deltas(&b.apply_digest(&a.build_digest()));
        let held = a.get(&id_b, "heartbeat").unwrap().1;

        a.forget(&id_b, Forget::Died, later());
        assert!(a
            .apply_deltas(&[sign_entry(&kp_b, id_b, &[0u8; 32], "heartbeat", Vec::new(), held)])
            .is_empty());
        assert_eq!(
            a.apply_deltas(&[sign_entry(
                &kp_b,
                id_b,
                &[0u8; 32],
                "heartbeat",
                Vec::new(),
                held + 1
            )]),
            vec![id_b]
        );
    }

    #[test]
    fn tombstones_expire() {
        let (id_a, kp_a) = peer();
        let (id_b, kp_b) = peer();
        let mut a = ScuttlebuttState::new_with_keypair(id_a, kp_a, [0u8; 32]);
        let hb3 = sign_entry(&kp_b, id_b, &[0u8; 32], "heartbeat", Vec::new(), 3);
        a.apply_deltas(std::slice::from_ref(&hb3));
        let now = Instant::now();
        a.forget(&id_b, Forget::Left, now + std::time::Duration::from_secs(1));
        a.expire_tombstones(now);
        assert!(a.apply_deltas(std::slice::from_ref(&hb3)).is_empty());
        a.expire_tombstones(now + std::time::Duration::from_secs(2));
        assert_eq!(a.apply_deltas(&[hb3]), vec![id_b]);
    }

    #[test]
    fn digest_exchange_stays_bounded_with_tombstones() {
        let (id_a, kp_a) = peer();
        let (id_b, kp_b) = peer();
        let (id_c, kp_c) = peer();
        let mut a = ScuttlebuttState::new_with_keypair(id_a, kp_a, [0u8; 32]);
        let mut c = ScuttlebuttState::new_with_keypair(id_c, kp_c, [0u8; 32]);
        a.bump_heartbeat();
        c.bump_heartbeat();
        let b_delta = [sign_entry(&kp_b, id_b, &[0u8; 32], "heartbeat", Vec::new(), 7)];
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
        assert_eq!(digests_in_one_round(&mut a, &mut c), 1);
        assert_eq!(digests_in_one_round(&mut c, &mut a), 1);
    }

    #[test]
    fn generation_zero_keeps_plain_counters() {
        let (id, kp) = peer();
        let mut s = ScuttlebuttState::new_with_keypair(id, kp, [0u8; 32]);
        s.bump_heartbeat();
        assert_eq!(s.get(&id, "heartbeat").unwrap().1, 1);
        assert_eq!(generation_of(1), 0);
        let g = wall_clock_generation();
        assert!(g > 0);
        assert_eq!(generation_of((g << GENERATION_SHIFT) + 5), g);
    }

    #[test]
    fn remove_node() {
        let (id_a, kp_a) = peer();
        let (id_b, kp_b) = peer();

        let mut state = ScuttlebuttState::new_with_keypair(id_a, kp_a, [0u8; 32]);
        let deltas = vec![sign_entry(&kp_b, id_b, &[0u8; 32], "heartbeat", Vec::new(), 1)];
        state.apply_deltas(&deltas);
        assert!(state.contains_node(&id_b));

        state.remove_node(&id_b);
        assert!(!state.contains_node(&id_b));

        state.remove_node(&id_a);
        assert!(state.contains_node(&id_a));
    }
}
