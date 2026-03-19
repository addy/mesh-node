use serde::{Deserialize, Serialize};

use crate::crypto::{self, Keypair};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Invitation {
    pub invitee_pub_key: [u8; 32],
    pub sponsor_pub_key: [u8; 32],
    pub signature: Vec<u8>, // 64 bytes
}

pub fn create_invitation(keypair: &Keypair, invitee_pub_key: [u8; 32]) -> Invitation {
    let mut data = b"mesh-invite:".to_vec();
    data.extend_from_slice(&invitee_pub_key);
    let signature = keypair.sign(&data);
    Invitation {
        invitee_pub_key,
        sponsor_pub_key: keypair.pub_key_bytes(),
        signature: signature.to_vec(),
    }
}

pub fn verify_invitation(inv: &Invitation) -> bool {
    let Ok(sig): Result<[u8; 64], _> = inv.signature.as_slice().try_into() else {
        return false;
    };
    let mut data = b"mesh-invite:".to_vec();
    data.extend_from_slice(&inv.invitee_pub_key);
    crypto::verify(&inv.sponsor_pub_key, &data, &sig)
}

pub fn scuttlebutt_key(invitee_pub_key: &[u8; 32]) -> String {
    format!("invite:{}", crypto::to_hex(invitee_pub_key))
}

// ── Revocation ─────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Revocation {
    pub revoked_pub_key: [u8; 32],
    pub revoker_pub_key: [u8; 32],
    pub signature: Vec<u8>, // 64 bytes
}

pub fn create_revocation(keypair: &Keypair, revoked_pub_key: [u8; 32]) -> Revocation {
    let mut data = b"mesh-revoke:".to_vec();
    data.extend_from_slice(&revoked_pub_key);
    let signature = keypair.sign(&data);
    Revocation {
        revoked_pub_key,
        revoker_pub_key: keypair.pub_key_bytes(),
        signature: signature.to_vec(),
    }
}

pub fn verify_revocation(rev: &Revocation) -> bool {
    let Ok(sig): Result<[u8; 64], _> = rev.signature.as_slice().try_into() else {
        return false;
    };
    let mut data = b"mesh-revoke:".to_vec();
    data.extend_from_slice(&rev.revoked_pub_key);
    crypto::verify(&rev.revoker_pub_key, &data, &sig)
}

pub fn scuttlebutt_revoke_key(pub_key: &[u8; 32]) -> String {
    format!("revoke:{}", crypto::to_hex(pub_key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_and_verify() {
        let sponsor = Keypair::generate();
        let invitee = Keypair::generate();
        let inv = create_invitation(&sponsor, invitee.pub_key_bytes());
        assert!(verify_invitation(&inv));
    }

    #[test]
    fn tampered_invitation_fails() {
        let sponsor = Keypair::generate();
        let invitee = Keypair::generate();
        let mut inv = create_invitation(&sponsor, invitee.pub_key_bytes());
        inv.invitee_pub_key[0] ^= 0xFF;
        assert!(!verify_invitation(&inv));
    }

    #[test]
    fn wrong_sponsor_fails() {
        let sponsor = Keypair::generate();
        let invitee = Keypair::generate();
        let other = Keypair::generate();
        let mut inv = create_invitation(&sponsor, invitee.pub_key_bytes());
        inv.sponsor_pub_key = other.pub_key_bytes();
        assert!(!verify_invitation(&inv));
    }

    #[test]
    fn scuttlebutt_key_format() {
        let key = [0xABu8; 32];
        let skey = scuttlebutt_key(&key);
        assert!(skey.starts_with("invite:"));
        assert_eq!(skey.len(), 7 + 64); // "invite:" + 64 hex chars
    }
}
