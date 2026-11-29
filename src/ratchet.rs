//! Forward-secrecy & post-compromise-security primitives for `mesh-node`:
//! - Signed rotatable X25519 prekey bundles ([`SignedPreKeyBundle`])
//! - Pairwise X3DH + Double Ratchet ([`DoubleRatchetSession`], [`PeerRatchetSessions`])
//! - Epoch-ratcheted Sender Keys for O(1) Broadcast & Room E2EE
//!   ([`LocalSenderKey`], [`RemoteSenderKey`], [`SenderKeyDistribution`])

use std::collections::HashMap;
use std::time::{Duration, Instant};

use rand::RngCore;
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::chat::message::{canonical_channel_bytes, Channel};
use crate::crypto::{self, CryptoError, Keypair};
use crate::membership::state::MAX_PREKEY_LEN;

/// Maximum skipped message keys retained per Double Ratchet session.
pub const MAX_SKIPPED_KEYS: usize = 100;
/// Maximum message-index jump accepted in a single Double Ratchet message.
pub const MAX_SKIP_PER_MESSAGE: u32 = 64;
/// Maximum lifetime for skipped Double Ratchet message keys (24 hours).
pub const SKIPPED_KEY_TTL: Duration = Duration::from_secs(24 * 3600);

/// Maximum messages sent before a [`LocalSenderKey`] signals rotation.
pub const SENDER_KEY_ROTATE_MSGS: u32 = 500;
/// Maximum age before a [`LocalSenderKey`] signals rotation (24 hours).
pub const SENDER_KEY_ROTATE_AGE: Duration = Duration::from_secs(24 * 3600);
/// Maximum skipped message keys retained per [`RemoteSenderKey`].
pub const MAX_SKIPPED_SENDER_KEYS: usize = 100;
/// Maximum forward chain jump accepted in a single [`RemoteSenderKey`] message.
pub const MAX_SENDER_KEY_ADVANCE: u32 = 64;

/// Returns `true` iff `pk` is a non-zero, contributory (non-low-order) X25519 public key.
pub fn is_valid_x25519_public(pk: &[u8; 32]) -> bool {
    if *pk == [0u8; 32] {
        return false;
    }
    // A fixed non-zero clamped scalar multiplied by any of the 8 low-order
    // Curve25519 points produces the all-zero shared secret (`was_contributory() == false`).
    let probe = StaticSecret::from([9u8; 32]);
    probe
        .diffie_hellman(&X25519PublicKey::from(*pk))
        .was_contributory()
}

/// Deterministic order-independent 64-byte pair `min(a, b) || max(a, b)`.
pub fn canonical_pair(a: &[u8; 32], b: &[u8; 32]) -> [u8; 64] {
    let mut out = [0u8; 64];
    if a <= b {
        out[..32].copy_from_slice(a);
        out[32..].copy_from_slice(b);
    } else {
        out[..32].copy_from_slice(b);
        out[32..].copy_from_slice(a);
    }
    out
}

// ── 1. Signed Rotatable X25519 Prekey Bundles ───────────────────────────

/// Ed25519-signed rotatable X25519 Signed PreKey bundle published via Scuttlebutt `"prekey"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPreKeyBundle {
    pub mesh_id: [u8; 32],
    pub identity_pub_key: [u8; 32],
    pub prekey_id: u32,
    pub spk_pub: [u8; 32],
    pub created_at_ms: u64,
    pub signature: Vec<u8>, // 64 bytes
}

impl SignedPreKeyBundle {
    /// Canonical signing payload:
    /// `b"mesh-prekey-v1:" || mesh_id || identity_pub_key || prekey_id (u32 BE) || spk_pub || created_at_ms (u64 BE)`.
    pub fn signing_bytes(&self) -> Vec<u8> {
        const PREFIX: &[u8] = b"mesh-prekey-v1:";
        let mut out = Vec::with_capacity(PREFIX.len() + 32 + 32 + 4 + 32 + 8);
        out.extend_from_slice(PREFIX);
        out.extend_from_slice(&self.mesh_id);
        out.extend_from_slice(&self.identity_pub_key);
        out.extend_from_slice(&self.prekey_id.to_be_bytes());
        out.extend_from_slice(&self.spk_pub);
        out.extend_from_slice(&self.created_at_ms.to_be_bytes());
        out
    }

    /// Create and Ed25519-sign a [`SignedPreKeyBundle`] for `spk_secret`.
    pub fn create(
        keypair: &Keypair,
        mesh_id: [u8; 32],
        prekey_id: u32,
        spk_secret: &StaticSecret,
        now_ms: u64,
    ) -> Self {
        let spk_pub = X25519PublicKey::from(spk_secret).to_bytes();
        let mut bundle = Self {
            mesh_id,
            identity_pub_key: keypair.pub_key_bytes(),
            prekey_id,
            spk_pub,
            created_at_ms: now_ms,
            signature: Vec::new(),
        };
        let bytes = bundle.signing_bytes();
        bundle.signature = keypair.sign(&bytes).to_vec();
        bundle
    }

    /// Verify strict Ed25519 signature, `mesh_id == expected_mesh_id`, and valid contributory X25519 key.
    pub fn verify(&self, expected_mesh_id: &[u8; 32]) -> bool {
        if &self.mesh_id != expected_mesh_id {
            return false;
        }
        if !is_valid_x25519_public(&self.spk_pub) {
            return false;
        }
        let Ok(sig): Result<[u8; 64], _> = self.signature.as_slice().try_into() else {
            return false;
        };
        let bytes = self.signing_bytes();
        crypto::verify(&self.identity_pub_key, &bytes, &sig)
    }

    /// Serialize using bincode for Scuttlebutt `"prekey"` storage.
    pub fn to_bytes(&self) -> Result<Vec<u8>, bincode::Error> {
        bincode::serialize(self)
    }

    /// Deserialize from Scuttlebutt `"prekey"` bytes with strict size limit.
    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        use bincode::Options;
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .reject_trailing_bytes()
            .with_limit(MAX_PREKEY_LEN as u64)
            .deserialize(data)
            .ok()
    }
}

// ── 2. Pairwise X3DH + Double Ratchet ───────────────────────────────────

/// Initial X3DH handshake header attached until the responder replies and ratchets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct X3dhInitHeader {
    pub initiator_ek_pub: [u8; 32],
    pub responder_prekey_id: u32,
}

/// Per-message Double Ratchet header carrying current DH ratchet key and counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatchetHeader {
    pub dh_pub: [u8; 32],
    pub pn: u32,
    pub n: u32,
}

/// Canonical AAD for Double Ratchet ChaCha20-Poly1305 AEAD:
/// `b"mesh-dr-v1:" || mesh_id || sender_pub || recipient_pub || header.dh_pub || header.pn (BE) || header.n (BE) || msg_id || timestamp_ms (BE)`.
pub fn ratchet_aad(
    mesh_id: &[u8; 32],
    sender_pub: &[u8; 32],
    recipient_pub: &[u8; 32],
    header: &RatchetHeader,
    msg_id: &[u8; 16],
    timestamp_ms: u64,
) -> Vec<u8> {
    const PREFIX: &[u8] = b"mesh-dr-v1:";
    let mut out = Vec::with_capacity(PREFIX.len() + 32 + 32 + 32 + 32 + 4 + 4 + 16 + 8);
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(mesh_id);
    out.extend_from_slice(sender_pub);
    out.extend_from_slice(recipient_pub);
    out.extend_from_slice(&header.dh_pub);
    out.extend_from_slice(&header.pn.to_be_bytes());
    out.extend_from_slice(&header.n.to_be_bytes());
    out.extend_from_slice(msg_id);
    out.extend_from_slice(&timestamp_ms.to_be_bytes());
    out
}

/// Root-key KDF: `HKDF-SHA256(salt = root_key, ikm = dh_out, info = b"mesh-dr-rk-v1")` -> `(new_rk, new_ck)`.
fn kdf_rk(
    root_key: &[u8; 32],
    dh_out: &[u8; 32],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let prk = crypto::hkdf_extract(root_key, dh_out);
    let mut okm = Zeroizing::new([0u8; 64]);
    crypto::hkdf_expand(&*prk, b"mesh-dr-rk-v1", &mut *okm).expect("64 <= 255 * 32");
    let mut new_rk = Zeroizing::new([0u8; 32]);
    let mut new_ck = Zeroizing::new([0u8; 32]);
    new_rk.copy_from_slice(&okm[..32]);
    new_ck.copy_from_slice(&okm[32..]);
    (new_rk, new_ck)
}

/// Symmetric chain-key KDF:
/// `msg_key = HMAC-SHA256(chain_key, [0x01])`, `next_ck = HMAC-SHA256(chain_key, [0x02])`.
fn kdf_ck(chain_key: &[u8; 32]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let msg_key = crypto::hmac_sha256(chain_key, &[0x01]);
    let next_ck = crypto::hmac_sha256(chain_key, &[0x02]);
    (next_ck, msg_key)
}

fn clone_static_secret(secret: &StaticSecret) -> StaticSecret {
    let raw = Zeroizing::new(secret.to_bytes());
    StaticSecret::from(*raw)
}

/// Pairwise Signal-style Double Ratchet session initialized via X3DH.
pub struct DoubleRatchetSession {
    dh_self: StaticSecret,
    dh_remote: Option<X25519PublicKey>,
    root_key: Zeroizing<[u8; 32]>,
    send_chain_key: Option<Zeroizing<[u8; 32]>>,
    recv_chain_key: Option<Zeroizing<[u8; 32]>>,
    send_n: u32,
    recv_n: u32,
    prev_send_n: u32,
    skipped: HashMap<([u8; 32], u32), (Zeroizing<[u8; 32]>, Instant)>,
    /// Attached to outgoing messages on an initiator session until the responder replies.
    pending_x3dh: Option<X3dhInitHeader>,
    /// On a responder session, the initiator's X3DH ephemeral pubkey that established this session.
    established_x3dh_ek: Option<[u8; 32]>,
    /// Whether at least one message has been successfully decrypted on this session.
    has_received: bool,
}

impl DoubleRatchetSession {
    /// X3DH Initiator: verifies `peer_bundle`, performs 3-DH X3DH (checking `was_contributory()`
    /// on every DH), derives the shared root key, and initializes the first sending ratchet chain.
    pub fn init_initiator(
        our_keypair: &Keypair,
        mesh_id: [u8; 32],
        peer_bundle: &SignedPreKeyBundle,
    ) -> Result<(Self, X3dhInitHeader), CryptoError> {
        if !peer_bundle.verify(&mesh_id) {
            return Err(CryptoError::InvalidData);
        }

        let our_ik_x25519 = our_keypair.x25519_secret();
        let peer_ik_x25519 = crypto::pub_key_to_x25519(&peer_bundle.identity_pub_key)?;
        let peer_spk = X25519PublicKey::from(peer_bundle.spk_pub);

        let ek_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let ek_pub = X25519PublicKey::from(&ek_secret);

        let dh1 = our_ik_x25519.diffie_hellman(&peer_spk);
        let dh2 = ek_secret.diffie_hellman(&peer_ik_x25519);
        let dh3 = ek_secret.diffie_hellman(&peer_spk);
        if !dh1.was_contributory() || !dh2.was_contributory() || !dh3.was_contributory() {
            return Err(CryptoError::InvalidData);
        }

        let mut ikm = Zeroizing::new([0u8; 96]);
        ikm[..32].copy_from_slice(dh1.as_bytes());
        ikm[32..64].copy_from_slice(dh2.as_bytes());
        ikm[64..].copy_from_slice(dh3.as_bytes());

        let mut salt = [0u8; 13 + 32];
        salt[..13].copy_from_slice(b"mesh-x3dh-v1:");
        salt[13..].copy_from_slice(&mesh_id);
        let info = canonical_pair(&our_keypair.pub_key_bytes(), &peer_bundle.identity_pub_key);
        let sk = crypto::hkdf_sha256(&salt, &*ikm, &info);

        // Fresh local DH ratchet keypair and first send chain.
        let dh_self = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let dh_send = dh_self.diffie_hellman(&peer_spk);
        if !dh_send.was_contributory() {
            return Err(CryptoError::InvalidData);
        }
        let (root_key, send_ck) = kdf_rk(&sk, dh_send.as_bytes());

        let x3dh_init = X3dhInitHeader {
            initiator_ek_pub: ek_pub.to_bytes(),
            responder_prekey_id: peer_bundle.prekey_id,
        };

        let session = Self {
            dh_self,
            dh_remote: Some(peer_spk),
            root_key,
            send_chain_key: Some(send_ck),
            recv_chain_key: None,
            send_n: 0,
            recv_n: 0,
            prev_send_n: 0,
            skipped: HashMap::new(),
            pending_x3dh: Some(x3dh_init.clone()),
            established_x3dh_ek: Some(x3dh_init.initiator_ek_pub),
            has_received: false,
        };
        Ok((session, x3dh_init))
    }

    /// X3DH Responder: mirrors the 3-DH calculation using `our_spk_secret`, checks
    /// `was_contributory()` on every DH, derives the identical shared root key, and
    /// initializes the responder ratchet session with `dh_self = our_spk_secret`.
    pub fn init_responder(
        our_keypair: &Keypair,
        our_spk_secret: &StaticSecret,
        mesh_id: [u8; 32],
        peer_pub_key: &[u8; 32],
        x3dh_init: &X3dhInitHeader,
    ) -> Result<Self, CryptoError> {
        if !is_valid_x25519_public(&x3dh_init.initiator_ek_pub) {
            return Err(CryptoError::InvalidData);
        }

        let our_ik_x25519 = our_keypair.x25519_secret();
        let peer_ik_x25519 = crypto::pub_key_to_x25519(peer_pub_key)?;
        let ek_pub = X25519PublicKey::from(x3dh_init.initiator_ek_pub);

        let dh1 = our_spk_secret.diffie_hellman(&peer_ik_x25519);
        let dh2 = our_ik_x25519.diffie_hellman(&ek_pub);
        let dh3 = our_spk_secret.diffie_hellman(&ek_pub);
        if !dh1.was_contributory() || !dh2.was_contributory() || !dh3.was_contributory() {
            return Err(CryptoError::InvalidData);
        }

        let mut ikm = Zeroizing::new([0u8; 96]);
        ikm[..32].copy_from_slice(dh1.as_bytes());
        ikm[32..64].copy_from_slice(dh2.as_bytes());
        ikm[64..].copy_from_slice(dh3.as_bytes());

        let mut salt = [0u8; 13 + 32];
        salt[..13].copy_from_slice(b"mesh-x3dh-v1:");
        salt[13..].copy_from_slice(&mesh_id);
        let info = canonical_pair(&our_keypair.pub_key_bytes(), peer_pub_key);
        let sk = crypto::hkdf_sha256(&salt, &*ikm, &info);

        Ok(Self {
            dh_self: clone_static_secret(our_spk_secret),
            dh_remote: None,
            root_key: sk,
            send_chain_key: None,
            recv_chain_key: None,
            send_n: 0,
            recv_n: 0,
            prev_send_n: 0,
            skipped: HashMap::new(),
            pending_x3dh: None,
            established_x3dh_ek: Some(x3dh_init.initiator_ek_pub),
            has_received: false,
        })
    }

    pub fn current_dh_pub(&self) -> [u8; 32] {
        X25519PublicKey::from(&self.dh_self).to_bytes()
    }

    pub fn pending_x3dh(&self) -> Option<&X3dhInitHeader> {
        self.pending_x3dh.as_ref()
    }

    pub fn established_x3dh_ek(&self) -> Option<[u8; 32]> {
        self.established_x3dh_ek
    }

    pub fn can_send(&self) -> bool {
        self.send_chain_key.is_some()
    }

    pub fn has_received(&self) -> bool {
        self.has_received
    }

    pub fn skipped_count(&self) -> usize {
        self.skipped.len()
    }

    /// Encrypt `plaintext` under the current sending chain key, advancing the chain
    /// and immediately zeroizing the consumed chain and message keys.
    #[allow(clippy::too_many_arguments)]
    pub fn encrypt(
        &mut self,
        mesh_id: &[u8; 32],
        sender_pub: &[u8; 32],
        recipient_pub: &[u8; 32],
        msg_id: &[u8; 16],
        timestamp_ms: u64,
        plaintext: &[u8],
    ) -> Result<(RatchetHeader, [u8; 12], Vec<u8>, Option<X3dhInitHeader>), CryptoError> {
        let Some(ref send_ck) = self.send_chain_key else {
            return Err(CryptoError::InvalidData);
        };

        let (next_ck, msg_key) = kdf_ck(send_ck);
        let header = RatchetHeader {
            dh_pub: self.current_dh_pub(),
            pn: self.prev_send_n,
            n: self.send_n,
        };
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);

        let aad = ratchet_aad(
            mesh_id,
            sender_pub,
            recipient_pub,
            &header,
            msg_id,
            timestamp_ms,
        );
        let ciphertext = crypto::aead_encrypt(&msg_key, &nonce, &aad, plaintext)?;

        // Commit advanced send chain (old send_ck is dropped & zeroized immediately).
        self.send_chain_key = Some(next_ck);
        self.send_n = self.send_n.saturating_add(1);
        Ok((header, nonce, ciphertext, self.pending_x3dh.clone()))
    }

    fn prune_expired_skipped(&mut self, now: Instant) {
        self.skipped
            .retain(|_, (_, inserted_at)| now.saturating_duration_since(*inserted_at) < SKIPPED_KEY_TTL);
    }

    fn insert_skipped(
        skipped: &mut HashMap<([u8; 32], u32), (Zeroizing<[u8; 32]>, Instant)>,
        key: ([u8; 32], u32),
        msg_key: Zeroizing<[u8; 32]>,
        now: Instant,
    ) {
        if skipped.len() >= MAX_SKIPPED_KEYS && !skipped.contains_key(&key) {
            if let Some(oldest_key) = skipped
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(k, _)| *k)
            {
                skipped.remove(&oldest_key);
            }
        }
        skipped.insert(key, (msg_key, now));
    }

    /// Decrypt `ciphertext`, performing a DH ratchet step if `header.dh_pub` changed,
    /// caching out-of-order skipped keys (bounded to 100 / 24h), and rejecting replays.
    ///
    /// State is only mutated AFTER AEAD authentication succeeds, so forged or corrupted
    /// packets can never desynchronize the ratchet.
    #[allow(clippy::too_many_arguments)]
    pub fn decrypt(
        &mut self,
        mesh_id: &[u8; 32],
        sender_pub: &[u8; 32],
        recipient_pub: &[u8; 32],
        msg_id: &[u8; 16],
        timestamp_ms: u64,
        header: &RatchetHeader,
        nonce: &[u8; 12],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let now = Instant::now();
        self.prune_expired_skipped(now);

        let aad = ratchet_aad(
            mesh_id,
            sender_pub,
            recipient_pub,
            header,
            msg_id,
            timestamp_ms,
        );

        // 1. Check skipped keys first (out-of-order delivery).
        if let Some((mk, _)) = self.skipped.get(&(header.dh_pub, header.n)) {
            let plaintext = crypto::aead_decrypt(mk, nonce, &aad, ciphertext)?;
            // Consume and zeroize only after AEAD authentication succeeds!
            self.skipped.remove(&(header.dh_pub, header.n));
            self.has_received = true;
            return Ok(plaintext);
        }

        let needs_dh_ratchet = self.dh_remote.map(|k| k.to_bytes()) != Some(header.dh_pub);
        let mut staged_skipped: Vec<(([u8; 32], u32), Zeroizing<[u8; 32]>)> = Vec::new();

        if needs_dh_ratchet {
            if !is_valid_x25519_public(&header.dh_pub) {
                return Err(CryptoError::InvalidData);
            }
            if header.n > MAX_SKIP_PER_MESSAGE {
                return Err(CryptoError::InvalidData);
            }

            // Stage skipped keys from the previous receive chain up to `header.pn`.
            if let (Some(prev_remote), Some(ref prev_recv_ck)) =
                (self.dh_remote, &self.recv_chain_key)
            {
                if header.pn < self.recv_n {
                    return Err(CryptoError::DecryptionFailed);
                }
                let gap = header.pn - self.recv_n;
                if gap > MAX_SKIP_PER_MESSAGE {
                    return Err(CryptoError::InvalidData);
                }
                let mut ck = Zeroizing::new(**prev_recv_ck);
                let prev_remote_bytes = prev_remote.to_bytes();
                for i in self.recv_n..header.pn {
                    let (next_ck, mk) = kdf_ck(&ck);
                    staged_skipped.push(((prev_remote_bytes, i), mk));
                    ck = next_ck;
                }
            }

            // Compute DH ratchet receive step.
            let new_remote = X25519PublicKey::from(header.dh_pub);
            let dh_recv = self.dh_self.diffie_hellman(&new_remote);
            if !dh_recv.was_contributory() {
                return Err(CryptoError::InvalidData);
            }
            let (rk1, mut recv_ck) = kdf_rk(&self.root_key, dh_recv.as_bytes());

            // Advance receive chain to `header.n`, staging skipped keys.
            for i in 0..header.n {
                let (next_ck, mk) = kdf_ck(&recv_ck);
                staged_skipped.push(((header.dh_pub, i), mk));
                recv_ck = next_ck;
            }
            let (final_recv_ck, msg_key) = kdf_ck(&recv_ck);

            // Authenticate & decrypt BEFORE mutating ratchet state!
            let plaintext = crypto::aead_decrypt(&msg_key, nonce, &aad, ciphertext)?;

            // Compute DH ratchet send step (fresh local DH keypair -> PCS!).
            let new_dh_self = StaticSecret::random_from_rng(rand::rngs::OsRng);
            let dh_send = new_dh_self.diffie_hellman(&new_remote);
            if !dh_send.was_contributory() {
                return Err(CryptoError::InvalidData);
            }
            let (rk2, send_ck) = kdf_rk(&rk1, dh_send.as_bytes());

            // Commit state atomically (old keys dropped & zeroized).
            for (k, mk) in staged_skipped {
                Self::insert_skipped(&mut self.skipped, k, mk, now);
            }
            self.prev_send_n = self.send_n;
            self.send_n = 0;
            self.recv_n = header.n.saturating_add(1);
            self.dh_remote = Some(new_remote);
            self.dh_self = new_dh_self;
            self.root_key = rk2;
            self.recv_chain_key = Some(final_recv_ck);
            self.send_chain_key = Some(send_ck);
            self.pending_x3dh = None;
            self.has_received = true;
            return Ok(plaintext);
        }

        // Same remote DH key: symmetric receive chain advance.
        let Some(ref current_recv_ck) = self.recv_chain_key else {
            return Err(CryptoError::DecryptionFailed);
        };
        if header.n < self.recv_n {
            // Replay of already-consumed message index (not in skipped map).
            return Err(CryptoError::DecryptionFailed);
        }
        let gap = header.n - self.recv_n;
        if gap > MAX_SKIP_PER_MESSAGE {
            return Err(CryptoError::InvalidData);
        }

        let mut ck = Zeroizing::new(**current_recv_ck);
        for i in self.recv_n..header.n {
            let (next_ck, mk) = kdf_ck(&ck);
            staged_skipped.push(((header.dh_pub, i), mk));
            ck = next_ck;
        }
        let (final_recv_ck, msg_key) = kdf_ck(&ck);

        // Authenticate & decrypt BEFORE mutating ratchet state!
        let plaintext = crypto::aead_decrypt(&msg_key, nonce, &aad, ciphertext)?;

        for (k, mk) in staged_skipped {
            Self::insert_skipped(&mut self.skipped, k, mk, now);
        }
        self.recv_chain_key = Some(final_recv_ck);
        self.recv_n = header.n.saturating_add(1);
        self.has_received = true;
        Ok(plaintext)
    }
}

/// Per-peer Double Ratchet state manager handling simultaneous X3DH initiation
/// and peer restarts cleanly without dropping in-flight messages.
pub struct PeerRatchetSessions {
    primary: DoubleRatchetSession,
    secondary: Option<DoubleRatchetSession>,
}

impl PeerRatchetSessions {
    pub fn new(primary: DoubleRatchetSession) -> Self {
        Self {
            primary,
            secondary: None,
        }
    }

    pub fn primary(&self) -> &DoubleRatchetSession {
        &self.primary
    }

    pub fn primary_mut(&mut self) -> &mut DoubleRatchetSession {
        &mut self.primary
    }

    /// Decrypt an incoming message from `peer_pub`, handling:
    /// 1. Normal decryption under `primary` (or `secondary` for in-flight messages).
    /// 2. Simultaneous X3DH initiation (deterministic tie-break `our_pub < peer_pub`
    ///    while preserving the responder session in `secondary` so neither peer drops
    ///    the other's first DMs!).
    /// 3. Peer restart with a fresh `x3dh_init`.
    #[allow(clippy::too_many_arguments)]
    pub fn decrypt_incoming<F>(
        &mut self,
        our_keypair: &Keypair,
        mesh_id: [u8; 32],
        peer_pub: &[u8; 32],
        msg_id: &[u8; 16],
        timestamp_ms: u64,
        x3dh_init: Option<&X3dhInitHeader>,
        header: &RatchetHeader,
        nonce: &[u8; 12],
        ciphertext: &[u8],
        lookup_spk: F,
    ) -> Result<Vec<u8>, CryptoError>
    where
        F: FnOnce(u32) -> Option<StaticSecret>,
    {
        let our_pub = our_keypair.pub_key_bytes();

        // 1. Try primary session first (covers normal flow + multi-msg burst with same x3dh_ek).
        if let Ok(pt) = self.primary.decrypt(
            &mesh_id,
            peer_pub,
            &our_pub,
            msg_id,
            timestamp_ms,
            header,
            nonce,
            ciphertext,
        ) {
            return Ok(pt);
        }

        // 2. Try secondary session (covers in-flight messages during simultaneous initiation or rotation).
        if let Some(ref mut sec) = self.secondary {
            if let Ok(pt) = sec.decrypt(
                &mesh_id,
                peer_pub,
                &our_pub,
                msg_id,
                timestamp_ms,
                header,
                nonce,
                ciphertext,
            ) {
                return Ok(pt);
            }
        }

        // 3. If message carries a fresh X3DH init header, establish a responder session.
        let Some(init) = x3dh_init else {
            return Err(CryptoError::DecryptionFailed);
        };
        let Some(spk_secret) = lookup_spk(init.responder_prekey_id) else {
            return Err(CryptoError::DecryptionFailed);
        };

        let mut responder = DoubleRatchetSession::init_responder(
            our_keypair,
            &spk_secret,
            mesh_id,
            peer_pub,
            init,
        )?;
        let pt = responder.decrypt(
            &mesh_id,
            peer_pub,
            &our_pub,
            msg_id,
            timestamp_ms,
            header,
            nonce,
            ciphertext,
        )?;

        // Simultaneous initiation tie-break when our primary was also an unacknowledged initiator:
        // lower public key keeps its initiator session as primary and stores responder in secondary;
        // higher public key adopts the responder session as primary so both sides converge.
        if self.primary.pending_x3dh().is_some() && our_pub < *peer_pub {
            self.secondary = Some(responder);
        } else {
            let old_primary = std::mem::replace(&mut self.primary, responder);
            self.secondary = Some(old_primary);
        }

        Ok(pt)
    }
}

// ── 3. Epoch-Ratcheted Sender Keys for Broadcast & Rooms ────────────────

/// Signed distribution message carrying a sender's current Sender Key epoch & chain state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderKeyDistribution {
    pub mesh_id: [u8; 32],
    pub sender_pub_key: [u8; 32],
    pub epoch: u32,
    pub chain_id: [u8; 16],
    pub iteration: u32,
    pub chain_key: [u8; 32],
    pub signature: Vec<u8>, // 64 bytes
}

impl SenderKeyDistribution {
    /// Canonical signing bytes:
    /// `b"mesh-skd-v1:" || mesh_id || sender_pub_key || epoch (BE) || chain_id || iteration (BE) || chain_key`.
    pub fn signing_bytes(&self) -> Vec<u8> {
        const PREFIX: &[u8] = b"mesh-skd-v1:";
        let mut out = Vec::with_capacity(PREFIX.len() + 32 + 32 + 4 + 16 + 4 + 32);
        out.extend_from_slice(PREFIX);
        out.extend_from_slice(&self.mesh_id);
        out.extend_from_slice(&self.sender_pub_key);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.chain_id);
        out.extend_from_slice(&self.iteration.to_be_bytes());
        out.extend_from_slice(&self.chain_key);
        out
    }

    pub fn verify(&self, expected_mesh_id: &[u8; 32]) -> bool {
        if &self.mesh_id != expected_mesh_id {
            return false;
        }
        let Ok(sig): Result<[u8; 64], _> = self.signature.as_slice().try_into() else {
            return false;
        };
        let bytes = self.signing_bytes();
        crypto::verify(&self.sender_pub_key, &bytes, &sig)
    }

    /// Zeroize the embedded symmetric `chain_key` bytes in place.
    pub fn zeroize_secrets(&mut self) {
        self.chain_key.zeroize();
    }
}

/// Canonical AAD for a Sender Key broadcast/room ciphertext:
/// `b"mesh-sk-v1:" || mesh_id || sender_pub_key || canonical(channel) || msg_id || timestamp_ms (BE) || epoch (BE) || chain_id || iteration (BE)`.
#[allow(clippy::too_many_arguments)]
pub fn sender_key_aad(
    mesh_id: &[u8; 32],
    sender_pub_key: &[u8; 32],
    channel: &Channel,
    msg_id: &[u8; 16],
    timestamp_ms: u64,
    epoch: u32,
    chain_id: &[u8; 16],
    iteration: u32,
) -> Vec<u8> {
    const PREFIX: &[u8] = b"mesh-sk-v1:";
    let chan = canonical_channel_bytes(channel);
    let mut out = Vec::with_capacity(PREFIX.len() + 32 + 32 + chan.len() + 16 + 8 + 4 + 16 + 4);
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(mesh_id);
    out.extend_from_slice(sender_pub_key);
    out.extend_from_slice(&chan);
    out.extend_from_slice(msg_id);
    out.extend_from_slice(&timestamp_ms.to_be_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(chain_id);
    out.extend_from_slice(&iteration.to_be_bytes());
    out
}

/// Our local symmetric-ratchet Sender Key used to encrypt O(1) Broadcast & Room messages.
pub struct LocalSenderKey {
    pub epoch: u32,
    pub chain_id: [u8; 16],
    pub iteration: u32,
    chain_key: Zeroizing<[u8; 32]>,
    pub created_at: Instant,
}

impl LocalSenderKey {
    /// Generate a fresh random [`LocalSenderKey`] for `epoch`.
    pub fn new(epoch: u32) -> Self {
        let mut chain_id = [0u8; 16];
        let mut chain_key = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut chain_id);
        rand::rngs::OsRng.fill_bytes(&mut *chain_key);
        Self {
            epoch,
            chain_id,
            iteration: 0,
            chain_key,
            created_at: Instant::now(),
        }
    }

    /// Derive the next `(iteration, message_key)` and immediately ratchet & zeroize the old chain key.
    pub fn next_message_key(&mut self) -> (u32, Zeroizing<[u8; 32]>) {
        let iter = self.iteration;
        let msg_key = crypto::hmac_sha256(&*self.chain_key, &[0x01]);
        let next_ck = crypto::hmac_sha256(&*self.chain_key, &[0x02]);
        self.chain_key = next_ck; // previous Zeroizing<[u8; 32]> is zeroized on drop!
        self.iteration = self.iteration.saturating_add(1);
        (iter, msg_key)
    }

    /// Whether this Sender Key should rotate to a fresh epoch (`>= 500` msgs or `>= 24h`).
    pub fn needs_rotation(&self) -> bool {
        self.iteration >= SENDER_KEY_ROTATE_MSGS
            || self.created_at.elapsed() >= SENDER_KEY_ROTATE_AGE
    }

    /// Rotate to `epoch + 1` with fresh random `chain_id` & `chain_key`, zeroizing the old chain key.
    pub fn rotate(&mut self) -> u32 {
        let next_epoch = self.epoch.saturating_add(1);
        *self = Self::new(next_epoch);
        next_epoch
    }

    /// Build a signed [`SenderKeyDistribution`] carrying ONLY the current chain state
    /// (`iteration`, `chain_key`) — NEVER any past message or chain keys.
    pub fn to_distribution(&self, keypair: &Keypair, mesh_id: [u8; 32]) -> SenderKeyDistribution {
        let mut dist = SenderKeyDistribution {
            mesh_id,
            sender_pub_key: keypair.pub_key_bytes(),
            epoch: self.epoch,
            chain_id: self.chain_id,
            iteration: self.iteration,
            chain_key: *self.chain_key,
            signature: Vec::new(),
        };
        let bytes = dist.signing_bytes();
        dist.signature = keypair.sign(&bytes).to_vec();
        dist
    }
}

/// Receiver-side symmetric-ratchet state for a remote peer's Sender Key.
pub struct RemoteSenderKey {
    pub epoch: u32,
    pub chain_id: [u8; 16],
    pub next_iter: u32,
    chain_key: Zeroizing<[u8; 32]>,
    skipped: HashMap<u32, Zeroizing<[u8; 32]>>,
}

impl RemoteSenderKey {
    /// Initialize receiver state from a verified [`SenderKeyDistribution`].
    pub fn from_distribution(dist: &SenderKeyDistribution) -> Self {
        Self {
            epoch: dist.epoch,
            chain_id: dist.chain_id,
            next_iter: dist.iteration,
            chain_key: Zeroizing::new(dist.chain_key),
            skipped: HashMap::new(),
        }
    }

    /// Derive (or pop from bounded skipped cache) the message key for `iter`.
    ///
    /// - Rejects any `iter` that was already consumed (strict replay protection &
    ///   per-message forward secrecy: past keys are permanently irrecoverable!).
    /// - Rejects jumps larger than [`MAX_SENDER_KEY_ADVANCE`] (64).
    /// - Bounds skipped cache to [`MAX_SKIPPED_SENDER_KEYS`] (100), zeroizing evicted keys.
    pub fn decrypt_at(&mut self, iter: u32) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        if let Some(mk) = self.skipped.remove(&iter) {
            return Ok(mk);
        }
        if iter < self.next_iter {
            return Err(CryptoError::DecryptionFailed);
        }
        let jump = iter - self.next_iter;
        if jump > MAX_SENDER_KEY_ADVANCE {
            return Err(CryptoError::InvalidData);
        }

        while self.next_iter < iter {
            let mk = crypto::hmac_sha256(&*self.chain_key, &[0x01]);
            let next_ck = crypto::hmac_sha256(&*self.chain_key, &[0x02]);
            if self.skipped.len() >= MAX_SKIPPED_SENDER_KEYS {
                if let Some(&lowest) = self.skipped.keys().min() {
                    self.skipped.remove(&lowest);
                }
            }
            self.skipped.insert(self.next_iter, mk);
            self.chain_key = next_ck;
            self.next_iter = self.next_iter.saturating_add(1);
        }

        let msg_key = crypto::hmac_sha256(&*self.chain_key, &[0x01]);
        let next_ck = crypto::hmac_sha256(&*self.chain_key, &[0x02]);
        self.chain_key = next_ck;
        self.next_iter = self.next_iter.saturating_add(1);
        Ok(msg_key)
    }

    pub fn skipped_count(&self) -> usize {
        self.skipped.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_prekey_bundle_create_verify_and_tamper_rejection() {
        let kp = Keypair::generate();
        let mesh_id = [0x11u8; 32];
        let spk_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);

        let bundle = SignedPreKeyBundle::create(&kp, mesh_id, 1, &spk_secret, 1_700_000_000_000);
        assert!(bundle.verify(&mesh_id));

        // Round-trip serialization fits well within MAX_PREKEY_LEN (512 bytes).
        let encoded = bundle.to_bytes().unwrap();
        assert!(encoded.len() <= MAX_PREKEY_LEN);
        let decoded = SignedPreKeyBundle::from_bytes(&encoded).unwrap();
        assert_eq!(decoded, bundle);
        assert!(decoded.verify(&mesh_id));

        // Wrong mesh_id rejected.
        assert!(!bundle.verify(&[0x22u8; 32]));

        // Tampered prekey_id rejected.
        let mut bad_id = bundle.clone();
        bad_id.prekey_id = 2;
        assert!(!bad_id.verify(&mesh_id));

        // Tampered spk_pub rejected.
        let mut bad_spk = bundle.clone();
        bad_spk.spk_pub[0] ^= 0xFF;
        assert!(!bad_spk.verify(&mesh_id));

        // Zero / low-order spk_pub rejected even if freshly signed by keypair!
        let mut low_order = bundle.clone();
        low_order.spk_pub = [0u8; 32];
        low_order.signature = kp.sign(&low_order.signing_bytes()).to_vec();
        assert!(!low_order.verify(&mesh_id));
    }

    #[test]
    fn x3dh_double_ratchet_multi_turn_pcs_out_of_order_and_replay_rejection() {
        let mesh_id = [0x33u8; 32];
        let alice_kp = Keypair::generate();
        let bob_kp = Keypair::generate();
        let alice_pub = alice_kp.pub_key_bytes();
        let bob_pub = bob_kp.pub_key_bytes();

        let bob_spk = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let bob_bundle = SignedPreKeyBundle::create(&bob_kp, mesh_id, 7, &bob_spk, 1_000);

        // 1. Alice initiates X3DH session to Bob.
        let (mut alice, init_hdr) =
            DoubleRatchetSession::init_initiator(&alice_kp, mesh_id, &bob_bundle).unwrap();
        assert_eq!(init_hdr.responder_prekey_id, 7);

        // Alice sends 3 messages (m0, m1, m2) BEFORE Bob replies; deliver out-of-order: m2, then m0, then m1!
        let id0 = [0u8; 16];
        let id1 = [1u8; 16];
        let id2 = [2u8; 16];
        let (h0, n0, ct0, x0) = alice
            .encrypt(&mesh_id, &alice_pub, &bob_pub, &id0, 100, b"msg 0")
            .unwrap();
        let (h1, n1, ct1, _) = alice
            .encrypt(&mesh_id, &alice_pub, &bob_pub, &id1, 101, b"msg 1")
            .unwrap();
        let (h2, n2, ct2, x2) = alice
            .encrypt(&mesh_id, &alice_pub, &bob_pub, &id2, 102, b"msg 2")
            .unwrap();
        assert!(x0.is_some());
        assert_eq!(h0.dh_pub, h1.dh_pub);
        assert_eq!(h1.dh_pub, h2.dh_pub);

        // Bob initializes responder from x2 and decrypts m2 first (skipping m0 and m1).
        let mut bob = DoubleRatchetSession::init_responder(
            &bob_kp,
            &bob_spk,
            mesh_id,
            &alice_pub,
            x2.as_ref().unwrap(),
        )
        .unwrap();
        assert_eq!(
            bob.decrypt(&mesh_id, &alice_pub, &bob_pub, &id2, 102, &h2, &n2, &ct2)
                .unwrap(),
            b"msg 2"
        );
        assert_eq!(bob.skipped_count(), 2);

        // Out-of-order decryption of m0 and m1 via skipped keys.
        assert_eq!(
            bob.decrypt(&mesh_id, &alice_pub, &bob_pub, &id0, 100, &h0, &n0, &ct0)
                .unwrap(),
            b"msg 0"
        );
        assert_eq!(
            bob.decrypt(&mesh_id, &alice_pub, &bob_pub, &id1, 101, &h1, &n1, &ct1)
                .unwrap(),
            b"msg 1"
        );
        assert_eq!(bob.skipped_count(), 0);

        // Replay of m0, m1, m2 MUST ALL FAIL (forward secrecy: keys deleted!).
        assert!(bob
            .decrypt(&mesh_id, &alice_pub, &bob_pub, &id0, 100, &h0, &n0, &ct0)
            .is_err());
        assert!(bob
            .decrypt(&mesh_id, &alice_pub, &bob_pub, &id2, 102, &h2, &n2, &ct2)
            .is_err());

        // 2. Multi-turn ping-pong proving DH ratchet advances (dh_pub changes across turns = PCS!).
        let id_b1 = [10u8; 16];
        let (hb1, nb1, ctb1, xb1) = bob
            .encrypt(&mesh_id, &bob_pub, &alice_pub, &id_b1, 200, b"bob turn 1")
            .unwrap();
        assert!(xb1.is_none());
        assert_eq!(
            alice
                .decrypt(&mesh_id, &bob_pub, &alice_pub, &id_b1, 200, &hb1, &nb1, &ctb1)
                .unwrap(),
            b"bob turn 1"
        );

        let id_a2 = [11u8; 16];
        let (ha2, na2, cta2, xa2) = alice
            .encrypt(&mesh_id, &alice_pub, &bob_pub, &id_a2, 300, b"alice turn 2")
            .unwrap();
        assert!(xa2.is_none(), "x3dh_init must clear after first responder reply");
        assert_ne!(
            ha2.dh_pub, h0.dh_pub,
            "Alice's DH ratchet key must advance on turn 2 (PCS!)"
        );
        assert_eq!(
            bob.decrypt(&mesh_id, &alice_pub, &bob_pub, &id_a2, 300, &ha2, &na2, &cta2)
                .unwrap(),
            b"alice turn 2"
        );

        let id_b2 = [12u8; 16];
        let (hb2, nb2, ctb2, _) = bob
            .encrypt(&mesh_id, &bob_pub, &alice_pub, &id_b2, 400, b"bob turn 2")
            .unwrap();
        assert_ne!(
            hb2.dh_pub, hb1.dh_pub,
            "Bob's DH ratchet key must advance on turn 2 (PCS!)"
        );
        assert_eq!(
            alice
                .decrypt(&mesh_id, &bob_pub, &alice_pub, &id_b2, 400, &hb2, &nb2, &ctb2)
                .unwrap(),
            b"bob turn 2"
        );
    }

    #[test]
    fn simultaneous_x3dh_initiation_preserves_both_first_messages_and_converges() {
        let mesh_id = [0x44u8; 32];
        let kp1 = Keypair::generate();
        let kp2 = Keypair::generate();
        let (alice_kp, bob_kp) = if kp1.pub_key_bytes() < kp2.pub_key_bytes() {
            (kp1, kp2)
        } else {
            (kp2, kp1)
        };
        let alice_pub = alice_kp.pub_key_bytes();
        let bob_pub = bob_kp.pub_key_bytes();

        let alice_spk = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let bob_spk = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let alice_bundle = SignedPreKeyBundle::create(&alice_kp, mesh_id, 1, &alice_spk, 1_000);
        let bob_bundle = SignedPreKeyBundle::create(&bob_kp, mesh_id, 1, &bob_spk, 1_000);

        // Both initiate concurrently!
        let (alice_init, _) =
            DoubleRatchetSession::init_initiator(&alice_kp, mesh_id, &bob_bundle).unwrap();
        let (bob_init, _) =
            DoubleRatchetSession::init_initiator(&bob_kp, mesh_id, &alice_bundle).unwrap();
        let mut alice_mgr = PeerRatchetSessions::new(alice_init);
        let mut bob_mgr = PeerRatchetSessions::new(bob_init);

        // Both send their first DM before receiving the other's.
        let id_a = [1u8; 16];
        let (ha, na, cta, xa) = alice_mgr
            .primary_mut()
            .encrypt(&mesh_id, &alice_pub, &bob_pub, &id_a, 10, b"hi bob")
            .unwrap();
        let id_b = [2u8; 16];
        let (hb, nb, ctb, xb) = bob_mgr
            .primary_mut()
            .encrypt(&mesh_id, &bob_pub, &alice_pub, &id_b, 11, b"hi alice")
            .unwrap();

        // Both decrypt the other's first DM without dropping either!
        let pt_on_alice = alice_mgr
            .decrypt_incoming(
                &alice_kp,
                mesh_id,
                &bob_pub,
                &id_b,
                11,
                xb.as_ref(),
                &hb,
                &nb,
                &ctb,
                |_| Some(clone_static_secret(&alice_spk)),
            )
            .unwrap();
        assert_eq!(pt_on_alice, b"hi alice");

        let pt_on_bob = bob_mgr
            .decrypt_incoming(
                &bob_kp,
                mesh_id,
                &alice_pub,
                &id_a,
                10,
                xa.as_ref(),
                &ha,
                &na,
                &cta,
                |_| Some(clone_static_secret(&bob_spk)),
            )
            .unwrap();
        assert_eq!(pt_on_bob, b"hi bob");

        // Follow-up exchange converges seamlessly onto a single session!
        let id_b2 = [3u8; 16];
        let (hb2, nb2, ctb2, xb2) = bob_mgr
            .primary_mut()
            .encrypt(&mesh_id, &bob_pub, &alice_pub, &id_b2, 20, b"bob converged")
            .unwrap();
        let pt_a2 = alice_mgr
            .decrypt_incoming(
                &alice_kp,
                mesh_id,
                &bob_pub,
                &id_b2,
                20,
                xb2.as_ref(),
                &hb2,
                &nb2,
                &ctb2,
                |_| Some(clone_static_secret(&alice_spk)),
            )
            .unwrap();
        assert_eq!(pt_a2, b"bob converged");

        let id_a2 = [4u8; 16];
        let (ha2, na2, cta2, xa2) = alice_mgr
            .primary_mut()
            .encrypt(&mesh_id, &alice_pub, &bob_pub, &id_a2, 21, b"alice converged")
            .unwrap();
        let pt_b2 = bob_mgr
            .decrypt_incoming(
                &bob_kp,
                mesh_id,
                &alice_pub,
                &id_a2,
                21,
                xa2.as_ref(),
                &ha2,
                &na2,
                &cta2,
                |_| Some(clone_static_secret(&bob_spk)),
            )
            .unwrap();
        assert_eq!(pt_b2, b"alice converged");
    }

    #[test]
    fn sender_keys_ratchet_out_of_order_forward_secrecy_replay_and_epoch_rotation() {
        let mesh_id = [0x55u8; 32];
        let alice_kp = Keypair::generate();

        let mut local = LocalSenderKey::new(1);
        let dist0 = local.to_distribution(&alice_kp, mesh_id);
        assert!(dist0.verify(&mesh_id));
        assert!(!dist0.verify(&[0x99u8; 32]));

        let mut remote = RemoteSenderKey::from_distribution(&dist0);

        // Generate keys for iterations 0, 1, 2.
        let (i0, k0) = local.next_message_key();
        let (i1, k1) = local.next_message_key();
        let (i2, k2) = local.next_message_key();
        assert_eq!((i0, i1, i2), (0, 1, 2));
        assert_ne!(&*k0, &*k1);
        assert_ne!(&*k1, &*k2);

        // Out-of-order decryption: iter 2 first, then iter 0, then iter 1.
        assert_eq!(&*remote.decrypt_at(2).unwrap(), &*k2);
        assert_eq!(remote.skipped_count(), 2);
        assert_eq!(&*remote.decrypt_at(0).unwrap(), &*k0);
        assert_eq!(&*remote.decrypt_at(1).unwrap(), &*k1);
        assert_eq!(remote.skipped_count(), 0);

        // Replay of any consumed iteration fails!
        assert!(remote.decrypt_at(0).is_err());
        assert!(remote.decrypt_at(1).is_err());
        assert!(remote.decrypt_at(2).is_err());

        // Strict forward secrecy: a late-joining peer receiving current distribution at iter 3
        // CANNOT recover past message keys (iter 0, 1, 2)!
        let dist3 = local.to_distribution(&alice_kp, mesh_id);
        assert_eq!(dist3.iteration, 3);
        let mut late_remote = RemoteSenderKey::from_distribution(&dist3);
        assert!(late_remote.decrypt_at(0).is_err());
        assert!(late_remote.decrypt_at(2).is_err());
        let (i3, k3) = local.next_message_key();
        assert_eq!(i3, 3);
        assert_eq!(&*late_remote.decrypt_at(3).unwrap(), &*k3);

        // Rotation advances epoch with a brand-new chain_id and key.
        let old_chain_id = local.chain_id;
        let new_epoch = local.rotate();
        assert_eq!(new_epoch, 2);
        assert_eq!(local.iteration, 0);
        assert_ne!(local.chain_id, old_chain_id);
        let (e2_i0, e2_k0) = local.next_message_key();
        assert_eq!(e2_i0, 0);
        // Old remote key at epoch 1 cannot decrypt epoch 2 key.
        let mut old_epoch_remote = RemoteSenderKey::from_distribution(&dist0);
        let old_k0 = old_epoch_remote.decrypt_at(0).unwrap();
        assert_ne!(&*old_k0, &*e2_k0);
    }
}
