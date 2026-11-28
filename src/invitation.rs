use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::{self, Keypair};

/// Role hierarchy in the mesh trust model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Role {
    Founder,
    Admin,
    Member,
}

impl Role {
    fn as_tag(self) -> u8 {
        match self {
            Role::Founder => 0,
            Role::Admin => 1,
            Role::Member => 2,
        }
    }

    /// Higher numeric rank means greater privilege.
    pub fn rank(self) -> u8 {
        match self {
            Role::Founder => 2,
            Role::Admin => 1,
            Role::Member => 0,
        }
    }

    /// Whether a holder of `self` is allowed to invite someone with `target_role`.
    pub fn can_invite(self, target_role: Role) -> bool {
        match (self, target_role) {
            // Founder can never be delegated via invitation.
            (_, Role::Founder) => false,
            (Role::Founder, Role::Admin | Role::Member) => true,
            (Role::Admin | Role::Member, Role::Member) => true,
            (Role::Admin | Role::Member, Role::Admin) => false,
        }
    }
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Role::Founder => f.write_str("founder"),
            Role::Admin => f.write_str("admin"),
            Role::Member => f.write_str("member"),
        }
    }
}

/// Current wall-clock timestamp in milliseconds since Unix epoch.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invitation {
    pub mesh_id: [u8; 32],
    pub invitee_pub_key: [u8; 32],
    pub sponsor_pub_key: [u8; 32],
    pub role: Role,
    pub issued_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub signature: Vec<u8>, // 64 bytes
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revocation {
    pub mesh_id: [u8; 32],
    pub revoked_pub_key: [u8; 32],
    pub revoker_pub_key: [u8; 32],
    pub issued_at_ms: u64,
    pub signature: Vec<u8>, // 64 bytes
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustRecord {
    Invitation(Invitation),
    Revocation(Revocation),
}

impl TrustRecord {
    pub fn mesh_id(&self) -> &[u8; 32] {
        match self {
            TrustRecord::Invitation(inv) => &inv.mesh_id,
            TrustRecord::Revocation(rev) => &rev.mesh_id,
        }
    }

    /// Deterministic content-addressed ID (`SHA-256` over canonical bytes + signature).
    pub fn record_id(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        match self {
            TrustRecord::Invitation(inv) => {
                hasher.update(invitation_signing_bytes(inv));
                hasher.update(&inv.signature);
            }
            TrustRecord::Revocation(rev) => {
                hasher.update(revocation_signing_bytes(rev));
                hasher.update(&rev.signature);
            }
        }
        hasher.finalize().into()
    }
}

/// Canonical domain-separated signing bytes covering ALL fields of an [`Invitation`].
pub fn invitation_signing_bytes(inv: &Invitation) -> Vec<u8> {
    let mut data = Vec::with_capacity(15 + 32 + 32 + 32 + 1 + 8 + 1 + 8);
    data.extend_from_slice(b"mesh-invite-v2:");
    data.extend_from_slice(&inv.mesh_id);
    data.extend_from_slice(&inv.invitee_pub_key);
    data.extend_from_slice(&inv.sponsor_pub_key);
    data.push(inv.role.as_tag());
    data.extend_from_slice(&inv.issued_at_ms.to_be_bytes());
    match inv.expires_at_ms {
        Some(exp) => {
            data.push(1);
            data.extend_from_slice(&exp.to_be_bytes());
        }
        None => {
            data.push(0);
            data.extend_from_slice(&0u64.to_be_bytes());
        }
    }
    data
}

/// Canonical domain-separated signing bytes covering ALL fields of a [`Revocation`].
pub fn revocation_signing_bytes(rev: &Revocation) -> Vec<u8> {
    let mut data = Vec::with_capacity(15 + 32 + 32 + 32 + 8);
    data.extend_from_slice(b"mesh-revoke-v2:");
    data.extend_from_slice(&rev.mesh_id);
    data.extend_from_slice(&rev.revoked_pub_key);
    data.extend_from_slice(&rev.revoker_pub_key);
    data.extend_from_slice(&rev.issued_at_ms.to_be_bytes());
    data
}

pub fn create_invitation(
    keypair: &Keypair,
    mesh_id: [u8; 32],
    invitee_pub_key: [u8; 32],
    role: Role,
    issued_at_ms: u64,
    expires_at_ms: Option<u64>,
) -> Invitation {
    let mut inv = Invitation {
        mesh_id,
        invitee_pub_key,
        sponsor_pub_key: keypair.pub_key_bytes(),
        role,
        issued_at_ms,
        expires_at_ms,
        signature: Vec::new(),
    };
    let signing_bytes = invitation_signing_bytes(&inv);
    inv.signature = keypair.sign(&signing_bytes).to_vec();
    inv
}

/// Verify cryptographic validity and basic structural invariants of an [`Invitation`].
///
/// Rejects:
/// - invalid Ed25519 signature (`verify_strict`),
/// - self-signed invitation (`sponsor == invitee`),
/// - delegating `Role::Founder`,
/// - expired invitation (`expires_at_ms.is_some_and(|e| now_ms >= e)`).
///
/// Authority of `sponsor_pub_key` within the mesh trust graph is checked by [`crate::membership::trust::TrustStore`].
pub fn verify_invitation(inv: &Invitation, now_ms: u64) -> bool {
    if inv.sponsor_pub_key == inv.invitee_pub_key {
        return false;
    }
    if inv.role == Role::Founder {
        return false;
    }
    if inv.expires_at_ms.is_some_and(|exp| now_ms >= exp) {
        return false;
    }
    let Ok(sig): Result<[u8; 64], _> = inv.signature.as_slice().try_into() else {
        return false;
    };
    let signing_bytes = invitation_signing_bytes(inv);
    crypto::verify(&inv.sponsor_pub_key, &signing_bytes, &sig)
}

pub fn create_revocation(
    keypair: &Keypair,
    mesh_id: [u8; 32],
    revoked_pub_key: [u8; 32],
    issued_at_ms: u64,
) -> Revocation {
    let mut rev = Revocation {
        mesh_id,
        revoked_pub_key,
        revoker_pub_key: keypair.pub_key_bytes(),
        issued_at_ms,
        signature: Vec::new(),
    };
    let signing_bytes = revocation_signing_bytes(&rev);
    rev.signature = keypair.sign(&signing_bytes).to_vec();
    rev
}

/// Verify cryptographic validity and basic structural invariants of a [`Revocation`].
///
/// Rejects:
/// - invalid Ed25519 signature (`verify_strict`),
/// - self-revocation (`revoker == revoked`).
///
/// Authority of `revoker_pub_key` to revoke `revoked_pub_key` (including the
/// absolute ban on revoking the Founder) is checked by [`crate::membership::trust::TrustStore`].
pub fn verify_revocation(rev: &Revocation) -> bool {
    if rev.revoker_pub_key == rev.revoked_pub_key {
        return false;
    }
    let Ok(sig): Result<[u8; 64], _> = rev.signature.as_slice().try_into() else {
        return false;
    };
    let signing_bytes = revocation_signing_bytes(rev);
    crypto::verify(&rev.revoker_pub_key, &signing_bytes, &sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_and_verify_invitation() {
        let sponsor = Keypair::generate();
        let invitee = Keypair::generate();
        let mesh_id = sponsor.pub_key_bytes();
        let inv = create_invitation(
            &sponsor,
            mesh_id,
            invitee.pub_key_bytes(),
            Role::Member,
            1_000,
            Some(2_000),
        );
        assert!(verify_invitation(&inv, 1_500));
        // Expired at or past expires_at_ms
        assert!(!verify_invitation(&inv, 2_000));
        assert!(!verify_invitation(&inv, 2_500));
    }

    #[test]
    fn self_invitation_rejected() {
        let self_kp = Keypair::generate();
        let inv = create_invitation(
            &self_kp,
            [0u8; 32],
            self_kp.pub_key_bytes(),
            Role::Member,
            1_000,
            None,
        );
        assert!(!verify_invitation(&inv, 1_000));
    }

    #[test]
    fn founder_role_invitation_rejected() {
        let sponsor = Keypair::generate();
        let invitee = Keypair::generate();
        let inv = create_invitation(
            &sponsor,
            sponsor.pub_key_bytes(),
            invitee.pub_key_bytes(),
            Role::Founder,
            1_000,
            None,
        );
        assert!(!verify_invitation(&inv, 1_000));
    }

    #[test]
    fn tampered_invitation_fields_fail() {
        let sponsor = Keypair::generate();
        let invitee = Keypair::generate();
        let inv = create_invitation(
            &sponsor,
            sponsor.pub_key_bytes(),
            invitee.pub_key_bytes(),
            Role::Member,
            1_000,
            Some(5_000),
        );

        let mut bad_mesh = inv.clone();
        bad_mesh.mesh_id[0] ^= 0xFF;
        assert!(!verify_invitation(&bad_mesh, 1_000));

        let mut bad_invitee = inv.clone();
        bad_invitee.invitee_pub_key[0] ^= 0xFF;
        assert!(!verify_invitation(&bad_invitee, 1_000));

        let mut bad_role = inv.clone();
        bad_role.role = Role::Admin;
        assert!(!verify_invitation(&bad_role, 1_000));

        let mut bad_exp = inv.clone();
        bad_exp.expires_at_ms = None;
        assert!(!verify_invitation(&bad_exp, 1_000));

        let mut bad_issued = inv.clone();
        bad_issued.issued_at_ms = 1_001;
        assert!(!verify_invitation(&bad_issued, 1_000));
    }

    #[test]
    fn create_and_verify_revocation() {
        let founder = Keypair::generate();
        let target = Keypair::generate();
        let rev = create_revocation(&founder, founder.pub_key_bytes(), target.pub_key_bytes(), 1_000);
        assert!(verify_revocation(&rev));

        let mut bad = rev.clone();
        bad.mesh_id[0] ^= 1;
        assert!(!verify_revocation(&bad));

        // Self-revocation rejected
        let self_rev =
            create_revocation(&founder, founder.pub_key_bytes(), founder.pub_key_bytes(), 1_000);
        assert!(!verify_revocation(&self_rev));
    }

    #[test]
    fn record_id_is_deterministic_and_unique() {
        let sponsor = Keypair::generate();
        let invitee = Keypair::generate();
        let inv = create_invitation(
            &sponsor,
            sponsor.pub_key_bytes(),
            invitee.pub_key_bytes(),
            Role::Member,
            1_000,
            None,
        );
        let r1 = TrustRecord::Invitation(inv.clone());
        let r2 = TrustRecord::Invitation(inv);
        assert_eq!(r1.record_id(), r2.record_id());

        let rev = TrustRecord::Revocation(create_revocation(
            &sponsor,
            sponsor.pub_key_bytes(),
            invitee.pub_key_bytes(),
            1_000,
        ));
        assert_ne!(r1.record_id(), rev.record_id());
    }
}
