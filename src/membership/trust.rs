use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tracing::warn;

use crate::error::{MeshError, Result};
use crate::identity::NodeId;
use crate::invitation::{self, Invitation, KeyRotation, Revocation, Role, TrustRecord};

/// Maximum number of verified trust records held in a [`TrustStore`].
pub const MAX_TRUST_RECORDS: usize = 4_096;

/// Maximum number of trust records sent in a single `ScuttlebuttDelta`.
pub const MAX_TRUST_RECORDS_PER_DELTA: usize = 256;

/// On-disk file header for persisted trust stores.
const TRUST_STORE_MAGIC: &[u8; 8] = b"MESHTRS2";

/// Maximum on-disk file size accepted when loading a persisted trust store (8 MiB).
const MAX_TRUST_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Evaluated snapshot of the trust graph at a given timestamp.
#[derive(Debug, Default)]
struct TrustEvaluation {
    roots: HashSet<[u8; 32]>,
    roles: HashMap<[u8; 32], Role>,
    depth: HashMap<[u8; 32], usize>,
    /// Forward edges (`depth[u] < depth[v]`) in the BFS invitation DAG from roots.
    forward_children: HashMap<[u8; 32], HashSet<[u8; 32]>>,
    /// All revoked or rotation-retired keys (cannot authenticate or receive traffic).
    revoked: HashSet<[u8; 32]>,
    /// Applied `(old_pub_key, new_pub_key)` planned key rotations.
    rotations: HashSet<([u8; 32], [u8; 32])>,
    authorized_records: HashSet<[u8; 32]>,
}

impl TrustEvaluation {
    /// Returns true if `target` is strictly in `revoker`'s forward invitation subtree.
    fn is_strict_descendant(&self, revoker: &[u8; 32], target: &[u8; 32]) -> bool {
        if revoker == target {
            return false;
        }
        let Some(&revoker_depth) = self.depth.get(revoker) else {
            return false;
        };
        let Some(&target_depth) = self.depth.get(target) else {
            return false;
        };
        if target_depth <= revoker_depth {
            return false;
        }

        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(*revoker);
        visited.insert(*revoker);

        while let Some(curr) = queue.pop_front() {
            if let Some(children) = self.forward_children.get(&curr) {
                for &child in children {
                    if child == *target {
                        return true;
                    }
                    if visited.insert(child) {
                        queue.push_back(child);
                    }
                }
            }
        }
        false
    }

    /// Check whether `rev` is authorized under this evaluation snapshot.
    fn is_revocation_authorized(&self, rev: &Revocation) -> bool {
        // Never revoke a root / Founder, and revoked keys have no authority.
        if self.roots.contains(&rev.revoked_pub_key) {
            return false;
        }
        if self.revoked.contains(&rev.revoker_pub_key) {
            return false;
        }
        let Some(&revoker_role) = self.roles.get(&rev.revoker_pub_key) else {
            return false;
        };
        let target_role = self.roles.get(&rev.revoked_pub_key).copied();
        match revoker_role {
            Role::Founder => !matches!(target_role, Some(Role::Founder)),
            Role::Admin => !matches!(target_role, Some(Role::Founder | Role::Admin)),
            Role::Member => {
                matches!(target_role, Some(Role::Member))
                    && self.is_strict_descendant(&rev.revoker_pub_key, &rev.revoked_pub_key)
            }
        }
    }
}

/// Durable, mesh-wide store of cryptographically verified [`TrustRecord`]s
/// (invitations and revocations), completely independent of ephemeral
/// per-node Scuttlebutt namespaces.
///
/// Records survive permanently even after their author gracefully leaves or
/// dies, and optionally persist atomically (`0o600`) to disk across restarts.
pub struct TrustStore {
    mesh_id: [u8; 32],
    founder_pub_key: Option<[u8; 32]>,
    our_pub_key: [u8; 32],
    records: HashMap<[u8; 32], TrustRecord>,
    persist_path: Option<PathBuf>,
}

impl TrustStore {
    /// Create a new [`TrustStore`]. If `persist_path` is provided and exists,
    /// verified records are loaded from disk immediately.
    pub fn new(
        our_pub_key: [u8; 32],
        founder_pub_key: Option<[u8; 32]>,
        persist_path: Option<PathBuf>,
    ) -> Self {
        let mesh_id = founder_pub_key.unwrap_or([0u8; 32]);
        let mut store = Self {
            mesh_id,
            founder_pub_key,
            our_pub_key,
            records: HashMap::new(),
            persist_path: None,
        };

        if let Some(ref path) = persist_path {
            match load_records_from_disk(path) {
                Ok(Some(loaded)) => {
                    let now = invitation::now_ms();
                    let _ = store.apply_records(loaded, now);
                }
                Ok(None) => {}
                Err(e) => {
                    warn!("Failed to load trust store from {}: {e}", path.display());
                }
            }
        }
        store.persist_path = persist_path;
        store
    }

    pub fn mesh_id(&self) -> [u8; 32] {
        self.mesh_id
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// All verified record IDs currently stored.
    pub fn record_ids(&self) -> Vec<[u8; 32]> {
        self.records.keys().copied().collect()
    }

    /// Whether `their_ids` lists at least one record ID we do not hold yet
    /// (and we still have capacity to store new records).
    pub fn is_behind(&self, their_ids: &[[u8; 32]]) -> bool {
        if self.records.len() >= MAX_TRUST_RECORDS {
            return false;
        }
        their_ids
            .iter()
            .take(MAX_TRUST_RECORDS)
            .any(|id| !self.records.contains_key(id))
    }

    /// Return verified records we hold that are missing from `their_ids`,
    /// ordered topologically (invitations by ascending BFS depth first, then
    /// revocations) and capped at `max_count`.
    pub fn missing_for(&self, their_ids: &[[u8; 32]], max_count: usize) -> Vec<TrustRecord> {
        let their_set: HashSet<&[u8; 32]> = their_ids.iter().take(MAX_TRUST_RECORDS).collect();
        let eval = self.evaluate_records(&self.records, invitation::now_ms());

        let mut missing: Vec<(u8, usize, &TrustRecord)> = self
            .records
            .iter()
            .filter(|(id, _)| !their_set.contains(id))
            .map(|(_, rec)| match rec {
                TrustRecord::Invitation(inv) => {
                    let depth = eval.depth.get(&inv.sponsor_pub_key).copied().unwrap_or(usize::MAX);
                    (0u8, depth, rec)
                }
                TrustRecord::KeyRotation(rot) => (1u8, rot.seq as usize, rec),
                TrustRecord::Revocation(_) => (2u8, usize::MAX, rec),
            })
            .collect();

        missing.sort_by_key(|(kind, depth, _)| (*kind, *depth));
        missing
            .into_iter()
            .take(max_count)
            .map(|(_, _, rec)| rec.clone())
            .collect()
    }

    /// Returns `true` if `pub_key` is currently an authorized, non-revoked
    /// member (or trusted root) of the mesh at `now_ms`.
    pub fn is_invited(&self, pub_key: &[u8; 32], now_ms: u64) -> bool {
        let eval = self.evaluate_records(&self.records, now_ms);
        !eval.revoked.contains(pub_key) && eval.roles.contains_key(pub_key)
    }

    /// Returns `true` if `pub_key` has an active, authorized revocation at `now_ms`.
    pub fn is_revoked(&self, pub_key: &[u8; 32], now_ms: u64) -> bool {
        let eval = self.evaluate_records(&self.records, now_ms);
        eval.revoked.contains(pub_key)
    }

    /// Returns the effective role of `pub_key` if admitted and not revoked.
    pub fn role_of(&self, pub_key: &[u8; 32], now_ms: u64) -> Option<Role> {
        let eval = self.evaluate_records(&self.records, now_ms);
        if eval.revoked.contains(pub_key) {
            return None;
        }
        eval.roles.get(pub_key).copied()
    }

    /// Validate and insert a locally created [`Invitation`].
    /// Returns `Ok(true)` if newly inserted, `Ok(false)` if already present.
    pub fn insert_local_invitation(&mut self, inv: Invitation, now_ms: u64) -> Result<bool> {
        if inv.mesh_id != self.mesh_id {
            return Err(MeshError::Unauthorized("invitation mesh_id mismatch".into()));
        }
        if !invitation::verify_invitation(&inv, now_ms) {
            return Err(MeshError::Unauthorized(
                "invalid, expired, self-signed, or founder-role invitation".into(),
            ));
        }
        let eval = self.evaluate_records(&self.records, now_ms);
        if eval.revoked.contains(&inv.sponsor_pub_key) {
            return Err(MeshError::Unauthorized("sponsor key is revoked".into()));
        }
        let Some(&sponsor_role) = eval.roles.get(&inv.sponsor_pub_key) else {
            return Err(MeshError::Unauthorized("sponsor is not an admitted member".into()));
        };
        if !sponsor_role.can_invite(inv.role) {
            return Err(MeshError::Unauthorized(format!(
                "{sponsor_role} cannot invite role {}",
                inv.role
            )));
        }
        if eval.revoked.contains(&inv.invitee_pub_key) {
            return Err(MeshError::Unauthorized(
                "cannot invite a revoked public key".into(),
            ));
        }

        let record = TrustRecord::Invitation(inv);
        let id = record.record_id();
        if self.records.contains_key(&id) {
            return Ok(false);
        }
        if self.records.len() >= MAX_TRUST_RECORDS {
            return Err(MeshError::Config("trust store capacity reached".into()));
        }
        self.records.insert(id, record);
        self.persist_if_configured();
        Ok(true)
    }

    /// Validate and insert a locally created [`Revocation`].
    /// Returns `Ok(true)` if `rev.revoked_pub_key` newly transitioned to revoked.
    pub fn insert_local_revocation(&mut self, rev: Revocation, now_ms: u64) -> Result<bool> {
        if rev.mesh_id != self.mesh_id {
            return Err(MeshError::Unauthorized("revocation mesh_id mismatch".into()));
        }
        if !invitation::verify_revocation(&rev) {
            return Err(MeshError::Unauthorized(
                "invalid or self-targeted revocation".into(),
            ));
        }
        let eval = self.evaluate_records(&self.records, now_ms);
        if !eval.is_revocation_authorized(&rev) {
            return Err(MeshError::Unauthorized(
                "revoker lacks authority to revoke target key".into(),
            ));
        }
        let was_revoked = eval.revoked.contains(&rev.revoked_pub_key);
        let record = TrustRecord::Revocation(rev);
        let id = record.record_id();
        if !self.records.contains_key(&id) {
            if self.records.len() >= MAX_TRUST_RECORDS {
                return Err(MeshError::Config("trust store capacity reached".into()));
            }
            self.records.insert(id, record);
            self.persist_if_configured();
        }
        Ok(!was_revoked)
    }

    /// Validate and insert a locally created dual-signed [`KeyRotation`].
    /// Returns `Ok(true)` if newly inserted and authorized.
    pub fn insert_local_key_rotation(&mut self, rot: KeyRotation, now_ms: u64) -> Result<bool> {
        if rot.mesh_id != self.mesh_id {
            return Err(MeshError::Unauthorized(
                "key rotation mesh_id mismatch".into(),
            ));
        }
        if !invitation::verify_key_rotation(&rot) {
            return Err(MeshError::Unauthorized(
                "invalid, self-targeted, or single-signed key rotation".into(),
            ));
        }
        let eval = self.evaluate_records(&self.records, now_ms);
        if eval.revoked.contains(&rot.old_pub_key) {
            return Err(MeshError::Unauthorized(
                "old key is already revoked or retired".into(),
            ));
        }
        if eval.revoked.contains(&rot.new_pub_key) {
            return Err(MeshError::Unauthorized(
                "new key is revoked or already retired".into(),
            ));
        }
        if !eval.roles.contains_key(&rot.old_pub_key) {
            return Err(MeshError::Unauthorized(
                "old key does not hold a valid mesh role".into(),
            ));
        }
        let record = TrustRecord::KeyRotation(rot);
        let id = record.record_id();
        if self.records.contains_key(&id) {
            return Ok(false);
        }
        if self.records.len() >= MAX_TRUST_RECORDS {
            return Err(MeshError::Config("trust store capacity reached".into()));
        }
        self.records.insert(id, record);
        self.persist_if_configured();
        Ok(true)
    }

    /// Verify and merge incoming [`TrustRecord`]s (from gossip or disk).
    ///
    /// Evaluates the combined graph in a fixed-point pass so out-of-order
    /// delegation chains (`[Admin->Member, Founder->Admin]`) and key rotations
    /// converge in a single batch while outsider-signed / unauthorized records
    /// are rejected and never occupy store capacity.
    ///
    /// Returns the public keys that newly transitioned from non-revoked to revoked.
    pub fn apply_records(&mut self, incoming: Vec<TrustRecord>, now_ms: u64) -> Vec<[u8; 32]> {
        self.apply_records_detailed(incoming, now_ms).0
    }

    /// Like [`Self::apply_records`], returning `(newly_revoked_pub_keys, newly_applied_rotations)`.
    pub fn apply_records_detailed(
        &mut self,
        incoming: Vec<TrustRecord>,
        now_ms: u64,
    ) -> (Vec<[u8; 32]>, Vec<([u8; 32], [u8; 32])>) {
        if incoming.is_empty() {
            return (Vec::new(), Vec::new());
        }

        let before = self.evaluate_records(&self.records, now_ms);

        let mut candidates: HashMap<[u8; 32], TrustRecord> = HashMap::new();
        for rec in incoming.into_iter().take(MAX_TRUST_RECORDS) {
            if *rec.mesh_id() != self.mesh_id {
                continue;
            }
            let valid = match &rec {
                TrustRecord::Invitation(inv) => invitation::verify_invitation(inv, now_ms),
                TrustRecord::Revocation(rev) => {
                    invitation::verify_revocation(rev)
                        && self.founder_pub_key.is_none_or(|f| rev.revoked_pub_key != f)
                }
                TrustRecord::KeyRotation(rot) => invitation::verify_key_rotation(rot),
            };
            if !valid {
                continue;
            }
            let id = rec.record_id();
            if self.records.contains_key(&id) {
                continue;
            }
            candidates.insert(id, rec);
        }

        if candidates.is_empty() {
            return (Vec::new(), Vec::new());
        }

        // Evaluate combined records (existing + cryptographically valid candidates).
        let mut combined = self.records.clone();
        for (id, rec) in &candidates {
            combined.insert(*id, rec.clone());
        }
        let eval = self.evaluate_records(&combined, now_ms);

        let mut added = false;
        for (id, rec) in candidates {
            if self.records.len() >= MAX_TRUST_RECORDS {
                warn!("TrustStore capacity ({MAX_TRUST_RECORDS}) reached; dropping excess record");
                break;
            }
            if eval.authorized_records.contains(&id) {
                self.records.insert(id, rec);
                added = true;
            }
        }

        if added {
            self.persist_if_configured();
        }

        let after = self.evaluate_records(&self.records, now_ms);
        let newly_revoked = after
            .revoked
            .into_iter()
            .filter(|pk| !before.revoked.contains(pk))
            .collect();
        let newly_rotated = after
            .rotations
            .into_iter()
            .filter(|pair| !before.rotations.contains(pair))
            .collect();
        (newly_revoked, newly_rotated)
    }

    /// Compute the effective trust graph (roots, roles, BFS depths, forward
    /// sponsor DAG, active revocations, applied key rotations, and authorized
    /// record IDs) at `now_ms`.
    fn evaluate_records(
        &self,
        records: &HashMap<[u8; 32], TrustRecord>,
        now_ms: u64,
    ) -> TrustEvaluation {
        let mut valid_invs: Vec<([u8; 32], &Invitation)> = Vec::new();
        let mut valid_revs: Vec<([u8; 32], &Revocation)> = Vec::new();
        let mut valid_rots: Vec<([u8; 32], &KeyRotation)> = Vec::new();

        for (&id, rec) in records {
            if *rec.mesh_id() != self.mesh_id {
                continue;
            }
            match rec {
                TrustRecord::Invitation(inv) => {
                    if invitation::verify_invitation(inv, now_ms) {
                        valid_invs.push((id, inv));
                    }
                }
                TrustRecord::Revocation(rev) => {
                    if invitation::verify_revocation(rev) {
                        valid_revs.push((id, rev));
                    }
                }
                TrustRecord::KeyRotation(rot) => {
                    if invitation::verify_key_rotation(rot) {
                        valid_rots.push((id, rot));
                    }
                }
            }
        }
        // Sort rotations deterministically by `(seq, record_id)` so conflicting rotations
        // for the same `old_pub_key` resolve identically across all nodes.
        valid_rots.sort_by_key(|(id, rot)| (rot.seq, *id));

        // Determine initial trusted roots.
        let mut roots: HashSet<[u8; 32]> = match self.founder_pub_key {
            Some(founder) => HashSet::from([founder]),
            None => self.compute_unpinned_roots(&valid_invs),
        };

        // `explicitly_revoked`: revoked via `Revocation` (invitations by them are invalidated).
        // `retired`: retired old keys from planned `KeyRotation` (cannot authenticate/act,
        //   but historical invitations authored before rotation keep existing members admitted).
        let mut explicitly_revoked: HashSet<[u8; 32]> = HashSet::new();
        let mut retired: HashSet<[u8; 32]> = HashSet::new();
        let mut rotated_grants: HashMap<[u8; 32], (Role, usize)> = HashMap::new();
        let mut applied_rotations: HashSet<([u8; 32], [u8; 32])> = HashSet::new();
        let mut authorized_revs: HashSet<[u8; 32]> = HashSet::new();
        let mut authorized_rots: HashSet<[u8; 32]> = HashSet::new();

        // Fixed-point loop: compute roles/DAG, apply authorized KeyRotations and Revocations,
        // repeating until convergence.
        let (roles, depth, forward_children, authorized_invs) = loop {
            let (roles, depth, mut forward_children, authorized_invs) =
                compute_invitation_dag(&roots, &rotated_grants, &valid_invs, &explicitly_revoked);

            // Propagate parent -> old forward edges to parent -> new for rotated keys so
            // member subtree revocation authority survives a child's key rotation.
            for &(old_pk, new_pk) in &applied_rotations {
                let parents: Vec<[u8; 32]> = forward_children
                    .iter()
                    .filter(|(_, children)| children.contains(&old_pk))
                    .map(|(p, _)| *p)
                    .collect();
                for parent in parents {
                    forward_children.entry(parent).or_default().insert(new_pk);
                }
            }

            let all_revoked: HashSet<[u8; 32]> =
                explicitly_revoked.union(&retired).copied().collect();

            // Active roots (non-retired founders) cannot be revoked.
            let active_roots: HashSet<[u8; 32]> =
                roots.difference(&retired).copied().collect();

            let snapshot = TrustEvaluation {
                roots: active_roots,
                roles,
                depth,
                forward_children,
                revoked: all_revoked,
                rotations: applied_rotations.clone(),
                authorized_records: HashSet::new(),
            };

            // 1. Apply authorized Revocations FIRST so a revoked key can never
            //    escape revocation via a competing KeyRotation.
            let mut rev_progressed = false;
            for &(rev_id, rev) in &valid_revs {
                if snapshot.is_revocation_authorized(rev) {
                    authorized_revs.insert(rev_id);
                    if explicitly_revoked.insert(rev.revoked_pub_key) {
                        rev_progressed = true;
                    }
                }
            }
            if rev_progressed {
                continue;
            }

            // 2. Only once all currently authorized Revocations have settled,
            //    apply authorized planned KeyRotations where `old_pub_key` still
            //    holds a valid, non-revoked, non-retired role.
            let mut rot_progressed = false;
            for &(rot_id, rot) in &valid_rots {
                if authorized_rots.contains(&rot_id) {
                    continue;
                }
                if explicitly_revoked.contains(&rot.old_pub_key)
                    || retired.contains(&rot.old_pub_key)
                    || explicitly_revoked.contains(&rot.new_pub_key)
                    || retired.contains(&rot.new_pub_key)
                {
                    continue;
                }
                let Some(&old_role) = snapshot.roles.get(&rot.old_pub_key) else {
                    continue;
                };
                let old_depth = snapshot.depth.get(&rot.old_pub_key).copied().unwrap_or(0);

                authorized_rots.insert(rot_id);
                retired.insert(rot.old_pub_key);
                applied_rotations.insert((rot.old_pub_key, rot.new_pub_key));

                if old_role == Role::Founder || roots.contains(&rot.old_pub_key) {
                    roots.insert(rot.new_pub_key);
                }
                rotated_grants
                    .entry(rot.new_pub_key)
                    .and_modify(|(r, d)| {
                        if old_role.rank() > r.rank() {
                            *r = old_role;
                        }
                        if old_depth < *d {
                            *d = old_depth;
                        }
                    })
                    .or_insert((old_role, old_depth));
                rot_progressed = true;
            }

            if !rot_progressed {
                break (
                    snapshot.roles,
                    snapshot.depth,
                    snapshot.forward_children,
                    authorized_invs,
                );
            }
        };

        let revoked: HashSet<[u8; 32]> = explicitly_revoked.union(&retired).copied().collect();
        let mut authorized_records = authorized_invs;
        authorized_records.extend(authorized_revs);
        authorized_records.extend(authorized_rots);

        TrustEvaluation {
            roots,
            roles,
            depth,
            forward_children,
            revoked,
            rotations: applied_rotations,
            authorized_records,
        }
    }

    /// In unpinned mode (`founder_pub_key == None`), `our_pub_key` is a trusted
    /// root, and any valid invitation chain leading to `our_pub_key` elevates
    /// the top-level sponsor(s) of that chain to trusted roots (so Founder
    /// reconnect succeeds even without pinning). Descendants of `our_pub_key`
    /// cannot become ancestors via back-edges.
    fn compute_unpinned_roots(&self, valid_invs: &[([u8; 32], &Invitation)]) -> HashSet<[u8; 32]> {
        // First collect keys reachable forward from our_pub_key so a descendant
        // cannot forge a back-edge to claim root status.
        let mut our_descendants = HashSet::new();
        let mut fwd = VecDeque::new();
        fwd.push_back(self.our_pub_key);
        while let Some(curr) = fwd.pop_front() {
            for &(_, inv) in valid_invs {
                if inv.sponsor_pub_key == curr
                    && inv.invitee_pub_key != self.our_pub_key
                    && our_descendants.insert(inv.invitee_pub_key)
                {
                    fwd.push_back(inv.invitee_pub_key);
                }
            }
        }

        // Walk backwards along valid invitations to our_pub_key.
        let mut ancestors = HashSet::from([self.our_pub_key]);
        let mut back = VecDeque::new();
        back.push_back(self.our_pub_key);
        while let Some(curr) = back.pop_front() {
            for &(_, inv) in valid_invs {
                if inv.invitee_pub_key == curr
                    && !our_descendants.contains(&inv.sponsor_pub_key)
                    && ancestors.insert(inv.sponsor_pub_key)
                {
                    back.push_back(inv.sponsor_pub_key);
                }
            }
        }

        // Top-level ancestors (those without a sponsor inside `ancestors`) are roots.
        let mut roots: HashSet<[u8; 32]> = ancestors
            .iter()
            .copied()
            .filter(|k| {
                !valid_invs
                    .iter()
                    .any(|(_, inv)| inv.invitee_pub_key == *k && ancestors.contains(&inv.sponsor_pub_key))
            })
            .collect();

        if roots.is_empty() {
            roots.insert(self.our_pub_key);
        }
        roots
    }

    fn persist_if_configured(&self) {
        let Some(ref path) = self.persist_path else {
            return;
        };
        let records: Vec<TrustRecord> = self.records.values().cloned().collect();
        if let Err(e) = save_records_to_disk(path, &records) {
            warn!("Failed to persist trust store to {}: {e}", path.display());
        }
    }
}

/// Build the BFS invitation DAG and role map starting from `roots` and
/// `rotated_grants`, skipping any key in `revoked`.
#[allow(clippy::type_complexity)]
fn compute_invitation_dag(
    roots: &HashSet<[u8; 32]>,
    rotated_grants: &HashMap<[u8; 32], (Role, usize)>,
    valid_invs: &[([u8; 32], &Invitation)],
    revoked: &HashSet<[u8; 32]>,
) -> (
    HashMap<[u8; 32], Role>,
    HashMap<[u8; 32], usize>,
    HashMap<[u8; 32], HashSet<[u8; 32]>>,
    HashSet<[u8; 32]>,
) {
    let mut roles: HashMap<[u8; 32], Role> = HashMap::new();
    let mut depth: HashMap<[u8; 32], usize> = HashMap::new();
    let mut forward_children: HashMap<[u8; 32], HashSet<[u8; 32]>> = HashMap::new();
    let mut authorized_invs: HashSet<[u8; 32]> = HashSet::new();

    for &r in roots {
        roles.insert(r, Role::Founder);
        depth.insert(r, 0);
    }
    for (&pk, &(role, d)) in rotated_grants {
        if revoked.contains(&pk) {
            continue;
        }
        roles
            .entry(pk)
            .and_modify(|existing| {
                if role.rank() > existing.rank() {
                    *existing = role;
                }
            })
            .or_insert(role);
        depth
            .entry(pk)
            .and_modify(|existing| {
                if d < *existing {
                    *existing = d;
                }
            })
            .or_insert(d);
    }

    // Repeatedly relax invitations until fixed point (handles arbitrary chain
    // depth and role upgrades from Member -> Admin if a Founder later promotes).
    loop {
        let mut progressed = false;
        for &(inv_id, inv) in valid_invs {
            if revoked.contains(&inv.sponsor_pub_key) {
                continue;
            }
            let Some(&sponsor_role) = roles.get(&inv.sponsor_pub_key) else {
                continue;
            };
            if !sponsor_role.can_invite(inv.role) {
                continue;
            }
            // The sponsor IS authorized to issue this invitation, even if the
            // invitee was later revoked (storing the record lets peers see the
            // full history without re-requesting it).
            authorized_invs.insert(inv_id);

            if revoked.contains(&inv.invitee_pub_key) {
                continue;
            }

            let sponsor_depth = depth[&inv.sponsor_pub_key];
            let candidate_depth = sponsor_depth.saturating_add(1);
            match depth.get(&inv.invitee_pub_key).copied() {
                None => {
                    depth.insert(inv.invitee_pub_key, candidate_depth);
                    progressed = true;
                }
                Some(existing) if candidate_depth < existing => {
                    depth.insert(inv.invitee_pub_key, candidate_depth);
                    progressed = true;
                }
                _ => {}
            }

            match roles.get(&inv.invitee_pub_key).copied() {
                None => {
                    roles.insert(inv.invitee_pub_key, inv.role);
                    progressed = true;
                }
                Some(existing) if inv.role.rank() > existing.rank() => {
                    roles.insert(inv.invitee_pub_key, inv.role);
                    progressed = true;
                }
                _ => {}
            }
        }
        if !progressed {
            break;
        }
    }

    // Build forward sponsor edges strictly respecting BFS depth (`depth[u] < depth[v]`),
    // eliminating cycles, back-edges, and sibling hijacks.
    for &(_, inv) in valid_invs {
        if revoked.contains(&inv.sponsor_pub_key) || revoked.contains(&inv.invitee_pub_key) {
            continue;
        }
        let Some(&sponsor_role) = roles.get(&inv.sponsor_pub_key) else {
            continue;
        };
        if !sponsor_role.can_invite(inv.role) {
            continue;
        }
        if let (Some(&du), Some(&dv)) = (depth.get(&inv.sponsor_pub_key), depth.get(&inv.invitee_pub_key)) {
            if du < dv {
                forward_children
                    .entry(inv.sponsor_pub_key)
                    .or_default()
                    .insert(inv.invitee_pub_key);
            }
        }
    }

    (roles, depth, forward_children, authorized_invs)
}

/// Atomically persist trust records to `path` with `0o600` permissions on Unix.
fn save_records_to_disk(path: &Path, records: &[TrustRecord]) -> io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }

    let body = bincode::serialize(records).map_err(io::Error::other)?;
    let mut data = Vec::with_capacity(TRUST_STORE_MAGIC.len() + body.len());
    data.extend_from_slice(TRUST_STORE_MAGIC);
    data.extend_from_slice(&body);

    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(format!(".{:016x}.tmp", rand::random::<u64>()));
    let tmp = path.with_file_name(tmp_name);

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = options.open(&tmp).and_then(|mut file| {
        file.write_all(&data)?;
        file.sync_all()
    });
    let result = result.and_then(|()| std::fs::rename(&tmp, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Load persisted trust records from `path`, returning `Ok(None)` if not found.
fn load_records_from_disk(path: &Path) -> io::Result<Option<Vec<TrustRecord>>> {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if data.len() < TRUST_STORE_MAGIC.len() || &data[..TRUST_STORE_MAGIC.len()] != TRUST_STORE_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid trust store file header",
        ));
    }
    use bincode::Options;
    let records: Vec<TrustRecord> = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .with_limit(MAX_TRUST_FILE_BYTES)
        .deserialize(&data[TRUST_STORE_MAGIC.len()..])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some(records))
}

// ── Local-only single/bounded-use JoinTokenStore ────────────────────

/// Maximum number of active join tokens retained locally.
pub const MAX_JOIN_TOKENS: usize = 64;

/// Maximum failed redemption guesses per peer within [`REDEMPTION_RATE_WINDOW`].
pub const MAX_FAILED_REDEMPTIONS_PER_MIN: usize = 5;

/// Sliding window for per-peer failed join-token redemption rate limiting.
pub const REDEMPTION_RATE_WINDOW: Duration = Duration::from_secs(60);

/// Maximum distinct peers tracked in the failed-redemption rate limiter.
const MAX_RATE_TRACKED_PEERS: usize = 1_024;

struct JoinTokenEntry {
    /// `SHA-256(token_secret)` — raw bearer secrets are never stored.
    token_hash: [u8; 32],
    expires_at: Instant,
    remaining_uses: u32,
    role: Role,
}

/// Local-only store of single-use / bounded-use join capabilities.
///
/// Join tokens are NEVER gossiped over Scuttlebutt. When redeemed by a
/// non-revoked peer, the host mints a standard signed Ed25519 [`Invitation`]
/// and inserts it into [`TrustStore`].
pub struct JoinTokenStore {
    entries: Vec<JoinTokenEntry>,
    failed_attempts: HashMap<NodeId, VecDeque<Instant>>,
}

impl Default for JoinTokenStore {
    fn default() -> Self {
        Self::new()
    }
}

impl JoinTokenStore {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            failed_attempts: HashMap::new(),
        }
    }

    /// Number of currently stored (not yet pruned) token entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn prune_expired(&mut self, now: Instant) {
        self.entries
            .retain(|e| e.expires_at > now && e.remaining_uses > 0);
    }

    /// Mint a new random 32-byte join token secret, storing only its SHA-256
    /// digest alongside `uses`, `ttl`, and `role`.
    pub fn create(&mut self, uses: u32, ttl: Duration, role: Role, now: Instant) -> [u8; 32] {
        use rand::RngCore;

        self.prune_expired(now);

        let mut secret = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut secret);
        let token_hash: [u8; 32] = Sha256::digest(secret).into();

        // Never delegate Role::Founder via a join token.
        let effective_role = match role {
            Role::Founder => Role::Member,
            other => other,
        };

        if self.entries.len() >= MAX_JOIN_TOKENS {
            self.entries.remove(0);
        }

        self.entries.push(JoinTokenEntry {
            token_hash,
            expires_at: now + ttl,
            remaining_uses: uses,
            role: effective_role,
        });

        secret
    }

    /// Attempt to redeem `token` on behalf of `peer`.
    ///
    /// Performs per-peer failed-attempt rate limiting (max 5 failures / 60s)
    /// and constant-time SHA-256 comparison across all active tokens.
    /// Returns `Some(Role)` on success (atomically decrementing `remaining_uses`
    /// and removing exhausted entries), or `None` on failure / rate-limit.
    pub fn redeem(&mut self, peer: NodeId, token: &[u8; 32], now: Instant) -> Option<Role> {
        self.prune_expired(now);

        // Enforce per-peer sliding-window failure rate limit before checking tokens.
        if let Some(attempts) = self.failed_attempts.get_mut(&peer) {
            while attempts
                .front()
                .is_some_and(|t| now.saturating_duration_since(*t) >= REDEMPTION_RATE_WINDOW)
            {
                attempts.pop_front();
            }
            if attempts.len() >= MAX_FAILED_REDEMPTIONS_PER_MIN {
                return None;
            }
        }

        let candidate_hash: [u8; 32] = Sha256::digest(token).into();

        // Scan every active entry in constant time without short-circuiting so
        // response timing does not leak token position or prefix matches.
        let mut matched_idx: Option<usize> = None;
        for (idx, entry) in self.entries.iter().enumerate() {
            let eq = entry.token_hash.ct_eq(&candidate_hash);
            if bool::from(eq) && entry.remaining_uses > 0 && entry.expires_at > now {
                matched_idx = Some(idx);
            }
        }

        if let Some(idx) = matched_idx {
            let entry = &mut self.entries[idx];
            entry.remaining_uses -= 1;
            let role = entry.role;
            if entry.remaining_uses == 0 {
                self.entries.remove(idx);
            }
            return Some(role);
        }

        // Record failed guess for rate-limiting.
        if !self.failed_attempts.contains_key(&peer)
            && self.failed_attempts.len() >= MAX_RATE_TRACKED_PEERS
        {
            // Evict expired buckets first; if still full, drop an arbitrary key.
            self.failed_attempts.retain(|_, q| {
                q.back()
                    .is_some_and(|t| now.saturating_duration_since(*t) < REDEMPTION_RATE_WINDOW)
            });
            if self.failed_attempts.len() >= MAX_RATE_TRACKED_PEERS {
                if let Some(&victim) = self.failed_attempts.keys().next() {
                    self.failed_attempts.remove(&victim);
                }
            }
        }
        self.failed_attempts
            .entry(peer)
            .or_default()
            .push_back(now);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Keypair;
    use crate::invitation::{create_invitation, create_revocation};

    #[test]
    fn pinned_founder_delegation_chain_and_authority() {
        let founder = Keypair::generate();
        let admin = Keypair::generate();
        let admin2 = Keypair::generate();
        let member1 = Keypair::generate();
        let member2 = Keypair::generate();
        let member3 = Keypair::generate();
        let outsider = Keypair::generate();
        let mesh_id = founder.pub_key_bytes();

        let mut store = TrustStore::new(member1.pub_key_bytes(), Some(mesh_id), None);

        // Founder is implicitly invited & Founder role (solves SEC-15 reconnect deadlock!).
        assert!(store.is_invited(&founder.pub_key_bytes(), 1_000));
        assert_eq!(store.role_of(&founder.pub_key_bytes(), 1_000), Some(Role::Founder));

        // Founder -> Admin -> Member1 -> Member2, delivered out of order in one batch.
        let inv_f_a = create_invitation(&founder, mesh_id, admin.pub_key_bytes(), Role::Admin, 100, None);
        let inv_a_m1 = create_invitation(&admin, mesh_id, member1.pub_key_bytes(), Role::Member, 200, None);
        let inv_m1_m2 = create_invitation(&member1, mesh_id, member2.pub_key_bytes(), Role::Member, 300, None);
        let inv_f_m3 = create_invitation(&founder, mesh_id, member3.pub_key_bytes(), Role::Member, 400, None);
        let inv_f_a2 = create_invitation(&founder, mesh_id, admin2.pub_key_bytes(), Role::Admin, 450, None);

        // Reverse order!
        store.apply_records(
            vec![
                TrustRecord::Invitation(inv_m1_m2),
                TrustRecord::Invitation(inv_a_m1),
                TrustRecord::Invitation(inv_f_a),
                TrustRecord::Invitation(inv_f_m3),
                TrustRecord::Invitation(inv_f_a2),
            ],
            1_000,
        );

        assert_eq!(store.role_of(&admin.pub_key_bytes(), 1_000), Some(Role::Admin));
        assert_eq!(store.role_of(&member1.pub_key_bytes(), 1_000), Some(Role::Member));
        assert_eq!(store.role_of(&member2.pub_key_bytes(), 1_000), Some(Role::Member));
        assert_eq!(store.role_of(&member3.pub_key_bytes(), 1_000), Some(Role::Member));

        // Admin CANNOT invite another Admin.
        let rogue_admin = Keypair::generate();
        let inv_a_bad = create_invitation(
            &admin,
            mesh_id,
            rogue_admin.pub_key_bytes(),
            Role::Admin,
            500,
            None,
        );
        store.apply_records(vec![TrustRecord::Invitation(inv_a_bad)], 1_000);
        assert!(!store.is_invited(&rogue_admin.pub_key_bytes(), 1_000));

        // Self-invitation rejected.
        let self_inv = create_invitation(
            &outsider,
            mesh_id,
            outsider.pub_key_bytes(),
            Role::Member,
            500,
            None,
        );
        store.apply_records(vec![TrustRecord::Invitation(self_inv)], 1_000);
        assert!(!store.is_invited(&outsider.pub_key_bytes(), 1_000));

        // Outsider inviting someone else rejected.
        let victim = Keypair::generate();
        let out_inv = create_invitation(
            &outsider,
            mesh_id,
            victim.pub_key_bytes(),
            Role::Member,
            500,
            None,
        );
        store.apply_records(vec![TrustRecord::Invitation(out_inv)], 1_000);
        assert!(!store.is_invited(&victim.pub_key_bytes(), 1_000));

        // Expired invitation rejected.
        let expired_key = Keypair::generate();
        let exp_inv = create_invitation(
            &founder,
            mesh_id,
            expired_key.pub_key_bytes(),
            Role::Member,
            500,
            Some(900),
        );
        store.apply_records(vec![TrustRecord::Invitation(exp_inv)], 1_000);
        assert!(!store.is_invited(&expired_key.pub_key_bytes(), 1_000));

        // Outsider revocation rejected.
        let out_rev = create_revocation(&outsider, mesh_id, member1.pub_key_bytes(), 600);
        let newly = store.apply_records(vec![TrustRecord::Revocation(out_rev)], 1_000);
        assert!(newly.is_empty());
        assert!(!store.is_revoked(&member1.pub_key_bytes(), 1_000));

        // Member revoking Founder, Admin, sponsor, or unrelated Member3 -> ALL REJECTED.
        for target in [
            founder.pub_key_bytes(),
            admin.pub_key_bytes(),
            member3.pub_key_bytes(),
        ] {
            let rev = create_revocation(&member1, mesh_id, target, 600);
            assert!(store.apply_records(vec![TrustRecord::Revocation(rev)], 1_000).is_empty());
            assert!(!store.is_revoked(&target, 1_000));
        }

        // Member2 (descendant of Member1) trying to back-edge invite Member1 and revoke Member1 -> REJECTED!
        let back_inv = create_invitation(&member2, mesh_id, member1.pub_key_bytes(), Role::Member, 650, None);
        let back_rev = create_revocation(&member2, mesh_id, member1.pub_key_bytes(), 660);
        let newly = store.apply_records(
            vec![TrustRecord::Invitation(back_inv), TrustRecord::Revocation(back_rev)],
            1_000,
        );
        assert!(newly.is_empty());
        assert!(!store.is_revoked(&member1.pub_key_bytes(), 1_000));

        // Member1 revoking Member2 (strictly in Member1's subtree) -> ALLOWED!
        let rev_m1_m2 = create_revocation(&member1, mesh_id, member2.pub_key_bytes(), 700);
        let newly = store.apply_records(vec![TrustRecord::Revocation(rev_m1_m2)], 1_000);
        assert_eq!(newly, vec![member2.pub_key_bytes()]);
        assert!(store.is_revoked(&member2.pub_key_bytes(), 1_000));
        assert!(!store.is_invited(&member2.pub_key_bytes(), 1_000));

        // Admin revoking Founder or Admin2 -> REJECTED!
        let rev_a_f = create_revocation(&admin, mesh_id, founder.pub_key_bytes(), 750);
        let rev_a_a2 = create_revocation(&admin, mesh_id, admin2.pub_key_bytes(), 750);
        assert!(store
            .apply_records(
                vec![TrustRecord::Revocation(rev_a_f), TrustRecord::Revocation(rev_a_a2)],
                1_000
            )
            .is_empty());
        assert!(!store.is_revoked(&founder.pub_key_bytes(), 1_000));
        assert!(!store.is_revoked(&admin2.pub_key_bytes(), 1_000));

        // Admin revoking Member3 (even though invited by Founder) -> ALLOWED!
        let rev_a_m3 = create_revocation(&admin, mesh_id, member3.pub_key_bytes(), 800);
        let newly = store.apply_records(vec![TrustRecord::Revocation(rev_a_m3)], 1_000);
        assert_eq!(newly, vec![member3.pub_key_bytes()]);
        assert!(store.is_revoked(&member3.pub_key_bytes(), 1_000));

        // Founder revoking Admin2 -> ALLOWED!
        let rev_f_a2 = create_revocation(&founder, mesh_id, admin2.pub_key_bytes(), 850);
        let newly = store.apply_records(vec![TrustRecord::Revocation(rev_f_a2)], 1_000);
        assert_eq!(newly, vec![admin2.pub_key_bytes()]);
        assert!(store.is_revoked(&admin2.pub_key_bytes(), 1_000));
    }

    #[test]
    fn unpinned_mode_founder_reconnect_and_outsider_rejection() {
        let founder = Keypair::generate();
        let member = Keypair::generate();
        let outsider = Keypair::generate();
        let mesh_id = [0u8; 32];

        // Member starts unpinned; receives Founder -> Member invitation.
        let mut member_store = TrustStore::new(member.pub_key_bytes(), None, None);
        let inv = create_invitation(&founder, mesh_id, member.pub_key_bytes(), Role::Member, 100, None);
        member_store.apply_records(vec![TrustRecord::Invitation(inv)], 200);

        // Founder is now a trusted root on Member (solves SEC-15 reconnect deadlock in unpinned mode too!).
        assert!(member_store.is_invited(&founder.pub_key_bytes(), 200));
        assert_eq!(member_store.role_of(&founder.pub_key_bytes(), 200), Some(Role::Founder));

        // Member cannot revoke Founder.
        let bad_rev = create_revocation(&member, mesh_id, founder.pub_key_bytes(), 250);
        assert!(member_store.insert_local_revocation(bad_rev, 300).is_err());

        // Outsider cannot invite or revoke anyone.
        let target = Keypair::generate();
        let out_inv = create_invitation(&outsider, mesh_id, target.pub_key_bytes(), Role::Member, 250, None);
        let out_rev = create_revocation(&outsider, mesh_id, member.pub_key_bytes(), 250);
        let newly = member_store.apply_records(
            vec![TrustRecord::Invitation(out_inv), TrustRecord::Revocation(out_rev)],
            300,
        );
        assert!(newly.is_empty());
        assert!(!member_store.is_invited(&target.pub_key_bytes(), 300));
        assert!(!member_store.is_revoked(&member.pub_key_bytes(), 300));
    }

    #[test]
    fn trust_store_persists_atomically_across_restarts() {
        let dir = std::env::temp_dir().join(format!(
            "mesh-node-trust-test-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let path = dir.join("trust.bin");

        let founder = Keypair::generate();
        let bob = Keypair::generate();
        let carol = Keypair::generate();
        let mesh_id = founder.pub_key_bytes();

        {
            let mut store = TrustStore::new(founder.pub_key_bytes(), Some(mesh_id), Some(path.clone()));
            let inv_b = create_invitation(&founder, mesh_id, bob.pub_key_bytes(), Role::Member, 100, None);
            let inv_c = create_invitation(&founder, mesh_id, carol.pub_key_bytes(), Role::Member, 100, None);
            let rev_c = create_revocation(&founder, mesh_id, carol.pub_key_bytes(), 200);
            assert!(store.insert_local_invitation(inv_b, 300).unwrap());
            assert!(store.insert_local_invitation(inv_c, 300).unwrap());
            assert!(store.insert_local_revocation(rev_c, 300).unwrap());
        }

        // Reload fresh TrustStore from disk.
        let reloaded = TrustStore::new(founder.pub_key_bytes(), Some(mesh_id), Some(path.clone()));
        assert!(reloaded.is_invited(&bob.pub_key_bytes(), 400));
        assert!(reloaded.is_revoked(&carol.pub_key_bytes(), 400));
        assert!(!reloaded.is_invited(&carol.pub_key_bytes(), 400));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_mesh_id_records_rejected() {
        let founder_a = Keypair::generate();
        let founder_b = Keypair::generate();
        let bob = Keypair::generate();

        let mut store_a = TrustStore::new(
            founder_a.pub_key_bytes(),
            Some(founder_a.pub_key_bytes()),
            None,
        );
        // Invitation signed by founder_a, but for mesh B!
        let cross_mesh_inv = create_invitation(
            &founder_a,
            founder_b.pub_key_bytes(),
            bob.pub_key_bytes(),
            Role::Member,
            100,
            None,
        );
        store_a.apply_records(vec![TrustRecord::Invitation(cross_mesh_inv)], 200);
        assert!(!store_a.is_invited(&bob.pub_key_bytes(), 200));
    }

    #[test]
    fn join_token_single_use_mints_invitation_and_rejects_second_use() {
        let founder = Keypair::generate();
        let bob = Keypair::generate();
        let carol = Keypair::generate();
        let mesh_id = founder.pub_key_bytes();
        let mut trust = TrustStore::new(founder.pub_key_bytes(), Some(mesh_id), None);
        let mut tokens = JoinTokenStore::new();

        let t0 = Instant::now();
        let secret = tokens.create(1, Duration::from_secs(60), Role::Member, t0);

        let bob_id = NodeId(iroh::EndpointId::from_bytes(&bob.pub_key_bytes()).unwrap());
        let carol_id = NodeId(iroh::EndpointId::from_bytes(&carol.pub_key_bytes()).unwrap());

        // First redemption succeeds and mints a genuine signed Ed25519 Invitation.
        let role = tokens
            .redeem(bob_id, &secret, t0 + Duration::from_secs(5))
            .expect("first use must succeed");
        assert_eq!(role, Role::Member);
        let inv = create_invitation(&founder, mesh_id, bob.pub_key_bytes(), role, 1_000, None);
        assert!(trust.insert_local_invitation(inv, 1_000).unwrap());
        assert!(trust.is_invited(&bob.pub_key_bytes(), 1_000));

        // Second redemption of the same single-use token MUST fail.
        assert!(
            tokens
                .redeem(carol_id, &secret, t0 + Duration::from_secs(6))
                .is_none(),
            "single-use token must be exhausted after 1st redemption"
        );
        assert!(tokens.is_empty());
    }

    #[test]
    fn join_token_expired_and_capacity_bounds() {
        let mut tokens = JoinTokenStore::new();
        let t0 = Instant::now();
        let peer = NodeId::random();

        let exp_secret = tokens.create(2, Duration::from_secs(10), Role::Member, t0);
        // Expired at t0 + 10s
        assert!(tokens
            .redeem(peer, &exp_secret, t0 + Duration::from_secs(10))
            .is_none());

        // Bounded to MAX_JOIN_TOKENS (64)
        for _ in 0..(MAX_JOIN_TOKENS + 10) {
            tokens.create(1, Duration::from_secs(60), Role::Member, t0);
        }
        assert_eq!(tokens.len(), MAX_JOIN_TOKENS);
    }

    #[test]
    fn join_token_rate_limits_brute_force_per_peer() {
        let mut tokens = JoinTokenStore::new();
        let t0 = Instant::now();
        let secret = tokens.create(2, Duration::from_secs(120), Role::Member, t0);
        let attacker = NodeId::random();
        let innocent = NodeId::random();

        // 5 failed guesses from attacker trip the per-peer rate limit.
        for i in 0..MAX_FAILED_REDEMPTIONS_PER_MIN {
            let guess = [i as u8; 32];
            assert!(tokens
                .redeem(attacker, &guess, t0 + Duration::from_secs(1))
                .is_none());
        }

        // Even the real secret is now rejected for attacker within the 60s window!
        assert!(
            tokens
                .redeem(attacker, &secret, t0 + Duration::from_secs(2))
                .is_none(),
            "rate-limited peer must be rejected even if it guesses the real token"
        );

        // An innocent peer is unaffected and can still redeem the real token.
        assert_eq!(
            tokens.redeem(innocent, &secret, t0 + Duration::from_secs(2)),
            Some(Role::Member)
        );

        // After the 60s rate-limit window expires, attacker's counter clears.
        assert_eq!(
            tokens.redeem(attacker, &secret, t0 + Duration::from_secs(62)),
            Some(Role::Member)
        );
    }

    #[test]
    fn revoked_peer_cannot_reenter_even_with_valid_join_token() {
        let founder = Keypair::generate();
        let mallory = Keypair::generate();
        let mesh_id = founder.pub_key_bytes();
        let mut trust = TrustStore::new(founder.pub_key_bytes(), Some(mesh_id), None);
        let mut tokens = JoinTokenStore::new();

        // Invite then revoke Mallory.
        let inv = create_invitation(&founder, mesh_id, mallory.pub_key_bytes(), Role::Member, 100, None);
        trust.insert_local_invitation(inv, 100).unwrap();
        let rev = create_revocation(&founder, mesh_id, mallory.pub_key_bytes(), 200);
        trust.insert_local_revocation(rev, 200).unwrap();
        assert!(trust.is_revoked(&mallory.pub_key_bytes(), 300));

        // Even with a fresh valid join token, revocation check comes first and blocks re-entry!
        let t0 = Instant::now();
        let _secret = tokens.create(1, Duration::from_secs(60), Role::Member, t0);
        assert!(trust.is_revoked(&mallory.pub_key_bytes(), 300));
        // Even if someone tried inserting an invitation for a revoked key, TrustStore rejects it too.
        let inv2 = create_invitation(&founder, mesh_id, mallory.pub_key_bytes(), Role::Member, 300, None);
        assert!(trust.insert_local_invitation(inv2, 300).is_err());
    }

    #[test]
    fn key_rotation_transfers_member_admin_and_founder_authority_and_retires_old_keys() {
        let founder_old = Keypair::generate();
        let founder_new = Keypair::generate();
        let admin_old = Keypair::generate();
        let admin_new = Keypair::generate();
        let member_old = Keypair::generate();
        let member_new = Keypair::generate();
        let outsider_old = Keypair::generate();
        let outsider_new = Keypair::generate();
        let mesh_id = founder_old.pub_key_bytes();

        let mut store = TrustStore::new(founder_old.pub_key_bytes(), Some(mesh_id), None);

        // Founder invites Admin and Member.
        store
            .insert_local_invitation(
                create_invitation(&founder_old, mesh_id, admin_old.pub_key_bytes(), Role::Admin, 100, None),
                100,
            )
            .unwrap();
        store
            .insert_local_invitation(
                create_invitation(&admin_old, mesh_id, member_old.pub_key_bytes(), Role::Member, 110, None),
                110,
            )
            .unwrap();

        // 1. Member rotates old -> new.
        let rot_m = invitation::create_key_rotation_at(&member_old, &member_new, mesh_id, 1, 200);
        let (revoked, rotated) =
            store.apply_records_detailed(vec![TrustRecord::KeyRotation(rot_m)], 200);
        assert_eq!(revoked, vec![member_old.pub_key_bytes()]);
        assert_eq!(
            rotated,
            vec![(member_old.pub_key_bytes(), member_new.pub_key_bytes())]
        );
        assert_eq!(store.role_of(&member_new.pub_key_bytes(), 200), Some(Role::Member));
        assert!(store.is_invited(&member_new.pub_key_bytes(), 200));
        assert!(!store.is_invited(&member_old.pub_key_bytes(), 200));
        assert!(store.is_revoked(&member_old.pub_key_bytes(), 200));

        // 2. Admin rotates old -> new: retains Admin authority, old retired, member_new stays admitted!
        let rot_a = invitation::create_key_rotation_at(&admin_old, &admin_new, mesh_id, 1, 300);
        store.apply_records(vec![TrustRecord::KeyRotation(rot_a)], 300);
        assert_eq!(store.role_of(&admin_new.pub_key_bytes(), 300), Some(Role::Admin));
        assert!(store.is_revoked(&admin_old.pub_key_bytes(), 300));
        assert_eq!(
            store.role_of(&member_new.pub_key_bytes(), 300),
            Some(Role::Member),
            "existing members invited by rotated Admin must remain admitted"
        );
        // Rotated Admin can invite new members!
        let late_member = Keypair::generate();
        store
            .insert_local_invitation(
                create_invitation(&admin_new, mesh_id, late_member.pub_key_bytes(), Role::Member, 310, None),
                310,
            )
            .unwrap();
        assert_eq!(store.role_of(&late_member.pub_key_bytes(), 310), Some(Role::Member));

        // 3. Founder rotates old -> new: new Founder gets Role::Founder in roots, old Founder retired!
        let rot_f = invitation::create_key_rotation_at(&founder_old, &founder_new, mesh_id, 1, 400);
        store.apply_records(vec![TrustRecord::KeyRotation(rot_f)], 400);
        assert_eq!(store.role_of(&founder_new.pub_key_bytes(), 400), Some(Role::Founder));
        assert!(store.is_revoked(&founder_old.pub_key_bytes(), 400));
        assert!(!store.is_invited(&founder_old.pub_key_bytes(), 400));
        // Admin cannot revoke rotated Founder!
        let bad_rev = create_revocation(&admin_new, mesh_id, founder_new.pub_key_bytes(), 410);
        store.apply_records(vec![TrustRecord::Revocation(bad_rev)], 410);
        assert_eq!(store.role_of(&founder_new.pub_key_bytes(), 410), Some(Role::Founder));
        // Rotated Founder CAN revoke Admin!
        let good_rev = create_revocation(&founder_new, mesh_id, admin_new.pub_key_bytes(), 420);
        store.apply_records(vec![TrustRecord::Revocation(good_rev)], 420);
        assert!(store.is_revoked(&admin_new.pub_key_bytes(), 420));

        // 4. Outsider rotation and single-signed/forged rotation are rejected!
        let rot_outsider =
            invitation::create_key_rotation_at(&outsider_old, &outsider_new, mesh_id, 1, 500);
        store.apply_records(vec![TrustRecord::KeyRotation(rot_outsider)], 500);
        assert!(!store.is_invited(&outsider_new.pub_key_bytes(), 500));

        // Revoked key cannot escape revocation by rotating!
        let escape_kp = Keypair::generate();
        let rot_escape =
            invitation::create_key_rotation_at(&admin_new, &escape_kp, mesh_id, 2, 510);
        store.apply_records(vec![TrustRecord::KeyRotation(rot_escape)], 510);
        assert!(!store.is_invited(&escape_kp.pub_key_bytes(), 510));
    }
}
