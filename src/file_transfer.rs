use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bincode::Options;
use iroh::endpoint::{Connection, RecvStream, SendStream, VarInt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use zeroize::Zeroizing;

use crate::chat::message::Channel;
use crate::crypto;
use crate::error::{MeshError, Result};
use crate::event::MeshEvent;
use crate::identity::NodeId;
use crate::membership::actor::MembershipQuery;
use crate::transport::iroh::IrohTransport;

/// Secondary ALPN negotiated for E2EE P2P file transfer streams.
pub const FILE_ALPN: &[u8] = b"mesh-node/file/1";

/// Plaintext chunk size per AEAD frame (64 KiB).
pub const FILE_CHUNK_SIZE: usize = 64 * 1024;

/// Default maximum offered or accepted file size (50 MiB).
pub const DEFAULT_MAX_FILE_SIZE: u64 = 50 * 1024 * 1024;

/// Maximum concurrent inbound `mesh-node/file/1` streams served simultaneously.
pub const MAX_CONCURRENT_FILE_STREAMS: usize = 4;

/// Maximum lifetime of an active outbound or inbound file offer (30 minutes).
const OFFER_TTL: Duration = Duration::from_secs(30 * 60);

/// Handshake and per-chunk idle timeout on a `mesh-node/file/1` stream.
const FILE_STREAM_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum number of tracked inbound or outbound offers.
const MAX_OFFERS: usize = 64;

/// Maximum serialized `FileStreamRequest` frame size.
const MAX_REQUEST_FRAME_LEN: usize = 256;

/// Maximum safe filename character length after sanitization.
const MAX_SAFE_FILENAME_CHARS: usize = 128;

/// Minimum byte increment between progress events (256 KiB).
const PROGRESS_BYTE_INTERVAL: u64 = 256 * 1024;

/// Minimum time interval between progress events (100 ms).
const PROGRESS_TIME_INTERVAL: Duration = Duration::from_millis(100);

/// AEAD AAD domain prefix for file chunks.
const CHUNK_AAD_PREFIX: &[u8] = b"mesh-file-v1:";

/// Stream reply status byte: transfer authorized, chunks follow.
pub const STREAM_STATUS_OK: u8 = 0;

/// Stream reply status byte: transfer rejected (unauthorized, missing, expired, or invalid).
pub const STREAM_STATUS_REJECTED: u8 = 1;

/// Wire request sent by the receiver as the first frame on a `mesh-node/file/1` bi-stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStreamRequest {
    pub transfer_id: [u8; 16],
}

/// Summary returned by [`crate::MeshNode::offer_file`].
#[derive(Debug, Clone)]
pub struct FileOfferInfo {
    pub transfer_id: [u8; 16],
    pub filename: String,
    pub size: u64,
    pub sha256: [u8; 32],
    pub channel: Channel,
    pub msg_id: [u8; 16],
    pub timestamp_ms: u64,
}

/// Public metadata for a pending inbound file offer awaiting user acceptance.
#[derive(Debug, Clone)]
pub struct PendingFileOffer {
    pub transfer_id: [u8; 16],
    pub sender_pub_key: [u8; 32],
    pub sender_node_id: NodeId,
    pub channel: Channel,
    pub filename: String,
    pub size: u64,
    pub sha256: [u8; 32],
}

struct OutboundOffer {
    path: PathBuf,
    size: u64,
    channel: Channel,
    transfer_key: Zeroizing<[u8; 32]>,
    created_at: Instant,
}

struct InboundOffer {
    sender_pub_key: [u8; 32],
    sender_node_id: NodeId,
    channel: Channel,
    filename: String,
    size: u64,
    sha256: [u8; 32],
    transfer_key: Zeroizing<[u8; 32]>,
    created_at: Instant,
}

/// Deterministic 12-byte AEAD nonce for chunk `idx`: `[0, 0, 0, 0, idx_be[0..8]]`.
/// Unique per chunk under each transfer's random 32-byte `transfer_key`.
pub fn chunk_nonce(idx: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&idx.to_be_bytes());
    nonce
}

/// Canonical AAD binding chunk ciphertext to `transfer_id`, chunk index `idx`, and `is_final`.
pub fn chunk_aad(transfer_id: &[u8; 16], idx: u64, is_final: bool) -> [u8; 38] {
    let mut aad = [0u8; 38];
    aad[..13].copy_from_slice(CHUNK_AAD_PREFIX);
    aad[13..29].copy_from_slice(transfer_id);
    aad[29..37].copy_from_slice(&idx.to_be_bytes());
    aad[37] = if is_final { 1 } else { 0 };
    aad
}

/// Encrypt a single file chunk with ChaCha20-Poly1305.
pub fn encrypt_chunk(
    transfer_key: &[u8; 32],
    transfer_id: &[u8; 16],
    idx: u64,
    is_final: bool,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let nonce = chunk_nonce(idx);
    let aad = chunk_aad(transfer_id, idx, is_final);
    crypto::aead_encrypt(transfer_key, &nonce, &aad, plaintext)
        .map_err(|_| MeshError::Transport("file chunk encryption failed".into()))
}

/// Decrypt and authenticate a single file chunk with ChaCha20-Poly1305.
pub fn decrypt_chunk(
    transfer_key: &[u8; 32],
    transfer_id: &[u8; 16],
    idx: u64,
    is_final: bool,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let nonce = chunk_nonce(idx);
    let aad = chunk_aad(transfer_id, idx, is_final);
    crypto::aead_decrypt(transfer_key, &nonce, &aad, ciphertext)
        .map_err(|_| MeshError::Transport("file chunk decryption/authentication failed".into()))
}

/// Encode a `FileStreamRequest` into a length-prefixed wire frame (`[u32 BE len][bincode]`).
pub fn encode_stream_request(req: &FileStreamRequest) -> Result<Vec<u8>> {
    let body = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .serialize(req)
        .map_err(MeshError::Codec)?;
    if body.is_empty() || body.len() > MAX_REQUEST_FRAME_LEN {
        return Err(MeshError::InvalidInput("file stream request exceeds limit".into()));
    }
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Decode a `FileStreamRequest` body with strict fixed-int and length bounds.
pub fn decode_stream_request(bytes: &[u8]) -> Result<FileStreamRequest> {
    if bytes.is_empty() || bytes.len() > MAX_REQUEST_FRAME_LEN {
        return Err(MeshError::InvalidInput("invalid file stream request length".into()));
    }
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .with_limit(MAX_REQUEST_FRAME_LEN as u64)
        .deserialize(bytes)
        .map_err(MeshError::Codec)
}

fn is_windows_reserved_name(stem: &str) -> bool {
    let upper = stem.trim_end_matches(' ').to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Strictly sanitize an untrusted remote filename for safe cross-platform storage.
///
/// - Strips any directory prefix across BOTH `/` and `\`.
/// - Strips NUL, C0/C1 control characters, and Windows-illegal chars (`<>:"/\|?*`).
/// - Trims leading/trailing whitespace and trailing dots/spaces.
/// - Falls back to `"file.bin"` for empty, `"."`, or `".."`.
/// - Prefixes Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`,
///   `LPT1`..`LPT9`, case-insensitive before the first `.`) with `"_"`.
/// - Caps length at 128 chars while preserving UTF-8 char boundaries and extension when possible.
pub fn sanitize_filename(raw: &str) -> String {
    let basename = raw.rsplit(['/', '\\']).next().unwrap_or("");

    let mut cleaned: String = basename
        .chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
        })
        .collect();

    cleaned = cleaned.trim().trim_end_matches(['.', ' ']).to_string();

    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return "file.bin".to_string();
    }

    let stem_before_dot = cleaned.split('.').next().unwrap_or("");
    if is_windows_reserved_name(stem_before_dot) {
        cleaned.insert(0, '_');
    }

    if cleaned.chars().count() > MAX_SAFE_FILENAME_CHARS {
        if let Some(dot_idx) = cleaned.rfind('.') {
            let ext = &cleaned[dot_idx..];
            let ext_chars = ext.chars().count();
            if dot_idx > 0
                && ext_chars > 1
                && ext_chars <= 16
                && ext_chars < MAX_SAFE_FILENAME_CHARS
            {
                let keep_stem = MAX_SAFE_FILENAME_CHARS - ext_chars;
                let stem: String = cleaned[..dot_idx].chars().take(keep_stem).collect();
                let stem = stem.trim_end_matches(['.', ' ']);
                if !stem.is_empty() {
                    cleaned = format!("{stem}{ext}");
                } else {
                    cleaned = cleaned.chars().take(MAX_SAFE_FILENAME_CHARS).collect();
                }
            } else {
                cleaned = cleaned.chars().take(MAX_SAFE_FILENAME_CHARS).collect();
            }
        } else {
            cleaned = cleaned.chars().take(MAX_SAFE_FILENAME_CHARS).collect();
        }
        cleaned = cleaned.trim().trim_end_matches(['.', ' ']).to_string();
        if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
            return "file.bin".to_string();
        }
    }

    cleaned
}

/// Choose a non-overwriting destination path inside `dest_dir` for `safe_name`.
///
/// If `dest_dir.join(safe_name)` exists, tries `<stem>-1.<ext>`, `<stem>-2.<ext>`, ... up to 9999.
pub fn unique_dest_path(dest_dir: &Path, safe_name: &str) -> PathBuf {
    let initial = dest_dir.join(safe_name);
    if !initial.exists() {
        return initial;
    }

    let (stem, ext) = match safe_name.rfind('.') {
        Some(dot) if dot > 0 && dot + 1 < safe_name.len() => {
            (&safe_name[..dot], Some(&safe_name[dot + 1..]))
        }
        _ => (safe_name, None),
    };

    for i in 1..=9999u32 {
        let candidate_name = match ext {
            Some(e) => format!("{stem}-{i}.{e}"),
            None => format!("{stem}-{i}"),
        };
        let candidate = dest_dir.join(candidate_name);
        if !candidate.exists() {
            return candidate;
        }
    }

    let mut suffix = [0u8; 4];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut suffix);
    let hex = crypto::to_hex(&suffix);
    let fallback_name = match ext {
        Some(e) => format!("{stem}-{hex}.{e}"),
        None => format!("{stem}-{hex}"),
    };
    dest_dir.join(fallback_name)
}

/// Format a byte count into a compact human-readable string (e.g. `"1.5 MiB"`).
pub fn format_human_size(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if b < MIB {
        format!("{:.1} KiB", b / KIB)
    } else if b < GIB {
        format!("{:.1} MiB", b / MIB)
    } else {
        format!("{:.2} GiB", b / GIB)
    }
}

/// Compute SHA-256 and exact byte length of a local file in streaming 64 KiB chunks.
pub fn hash_local_file(path: &Path, max_size: u64) -> Result<(String, u64, [u8; 32])> {
    use std::io::Read;

    let meta = std::fs::metadata(path).map_err(|e| {
        MeshError::InvalidInput(format!("cannot read file '{}': {e}", path.display()))
    })?;
    if !meta.is_file() {
        return Err(MeshError::InvalidInput(format!(
            "'{}' is not a regular file",
            path.display()
        )));
    }
    let size = meta.len();
    if size > max_size {
        return Err(MeshError::InvalidInput(format!(
            "file size ({size} bytes) exceeds maximum allowed ({max_size} bytes)"
        )));
    }
    let raw_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file.bin");
    let safe_name = sanitize_filename(raw_name);

    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; FILE_CHUNK_SIZE];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_size {
            return Err(MeshError::InvalidInput(format!(
                "file grew beyond maximum allowed size ({max_size} bytes)"
            )));
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(&digest);
    Ok((safe_name, total, sha256))
}

/// Manages outbound and inbound E2EE file offers and serves/receives `mesh-node/file/1` streams.
///
/// Holds NO reference to [`IrohTransport`] or [`iroh::Endpoint`] so dropping [`crate::MeshNode`]
/// can never form reference cycles that keep UDP sockets bound.
pub struct FileTransferManager {
    max_file_size_bytes: u64,
    event_tx: broadcast::Sender<MeshEvent>,
    membership_query_tx: Option<mpsc::Sender<MembershipQuery>>,
    outbound_offers: Mutex<HashMap<[u8; 16], OutboundOffer>>,
    inbound_offers: Mutex<HashMap<[u8; 16], InboundOffer>>,
    in_progress: Mutex<HashSet<[u8; 16]>>,
    shutdown: CancellationToken,
}

impl FileTransferManager {
    pub fn new(
        max_file_size_bytes: u64,
        event_tx: broadcast::Sender<MeshEvent>,
        membership_query_tx: Option<mpsc::Sender<MembershipQuery>>,
        shutdown: CancellationToken,
    ) -> Self {
        Self {
            max_file_size_bytes,
            event_tx,
            membership_query_tx,
            outbound_offers: Mutex::new(HashMap::new()),
            inbound_offers: Mutex::new(HashMap::new()),
            in_progress: Mutex::new(HashSet::new()),
            shutdown,
        }
    }

    pub fn max_file_size_bytes(&self) -> u64 {
        self.max_file_size_bytes
    }

    /// Register an outbound file offer that peers can pull over `mesh-node/file/1`.
    pub fn register_outbound_offer(
        &self,
        transfer_id: [u8; 16],
        path: PathBuf,
        size: u64,
        channel: Channel,
        transfer_key: Zeroizing<[u8; 32]>,
    ) {
        let mut map = self
            .outbound_offers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        map.retain(|_, o| now.saturating_duration_since(o.created_at) < OFFER_TTL);
        if map.len() >= MAX_OFFERS && !map.contains_key(&transfer_id) {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, o)| o.created_at)
                .map(|(k, _)| *k)
            {
                map.remove(&oldest);
            }
        }
        map.insert(
            transfer_id,
            OutboundOffer {
                path,
                size,
                channel,
                transfer_key,
                created_at: now,
            },
        );
    }

    /// Remove an outbound offer (e.g. if sending the chat offer failed).
    pub fn remove_outbound_offer(&self, transfer_id: &[u8; 16]) {
        let mut map = self
            .outbound_offers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.remove(transfer_id);
    }

    /// Register an inbound file offer decrypted by `ChatActor`.
    /// Returns the sanitized filename if accepted into the pending map, or `None` if ignored
    /// (e.g. exceeds `max_file_size_bytes`).
    #[allow(clippy::too_many_arguments)]
    pub fn register_inbound_offer(
        &self,
        transfer_id: [u8; 16],
        sender_pub_key: [u8; 32],
        sender_node_id: NodeId,
        channel: Channel,
        raw_filename: &str,
        size: u64,
        sha256: [u8; 32],
        transfer_key: [u8; 32],
    ) -> Option<String> {
        let key = Zeroizing::new(transfer_key);
        if size > self.max_file_size_bytes {
            warn!(
                "Ignoring file offer {} from {}: size {} exceeds cap {}",
                &crypto::to_hex(&transfer_id)[..8],
                sender_node_id,
                size,
                self.max_file_size_bytes
            );
            return None;
        }
        let safe_name = sanitize_filename(raw_filename);
        let mut map = self
            .inbound_offers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        map.retain(|_, o| now.saturating_duration_since(o.created_at) < OFFER_TTL);
        if map.len() >= MAX_OFFERS && !map.contains_key(&transfer_id) {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, o)| o.created_at)
                .map(|(k, _)| *k)
            {
                map.remove(&oldest);
            }
        }
        map.insert(
            transfer_id,
            InboundOffer {
                sender_pub_key,
                sender_node_id,
                channel,
                filename: safe_name.clone(),
                size,
                sha256,
                transfer_key: key,
                created_at: now,
            },
        );
        Some(safe_name)
    }

    /// Snapshot all non-expired pending inbound file offers.
    pub fn pending_inbound_offers(&self) -> Vec<PendingFileOffer> {
        let mut map = self
            .inbound_offers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        map.retain(|_, o| now.saturating_duration_since(o.created_at) < OFFER_TTL);
        let mut out: Vec<PendingFileOffer> = map
            .iter()
            .map(|(id, o)| PendingFileOffer {
                transfer_id: *id,
                sender_pub_key: o.sender_pub_key,
                sender_node_id: o.sender_node_id,
                channel: o.channel.clone(),
                filename: o.filename.clone(),
                size: o.size,
                sha256: o.sha256,
            })
            .collect();
        out.sort_by_key(|o| o.transfer_id);
        out
    }

    /// Decline and remove an inbound offer (zeroizing its `transfer_key`).
    pub fn decline_inbound_offer(&self, transfer_id: [u8; 16]) -> bool {
        let mut map = self
            .inbound_offers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.remove(&transfer_id).is_some()
    }

    async fn is_peer_revoked(&self, peer: NodeId) -> bool {
        let Some(ref tx) = self.membership_query_tx else {
            return false;
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        if tx
            .send(MembershipQuery::CheckRevocation {
                pub_key: *peer.as_bytes(),
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            return false;
        }
        reply_rx.await.unwrap_or(false)
    }

    /// Serve an inbound `mesh-node/file/1` QUIC connection from an already-admitted `peer`.
    pub async fn handle_inbound_connection(&self, peer: NodeId, conn: Connection) {
        let accepted = tokio::select! {
            _ = self.shutdown.cancelled() => {
                conn.close(VarInt::from_u32(0), b"shutting down");
                return;
            }
            res = tokio::time::timeout(FILE_STREAM_TIMEOUT, conn.accept_bi()) => res,
        };
        let (mut send, mut recv) = match accepted {
            Ok(Ok(streams)) => streams,
            Ok(Err(e)) => {
                debug!("file accept_bi failed from {peer}: {e}");
                conn.close(VarInt::from_u32(0), b"accept_bi error");
                return;
            }
            Err(_) => {
                debug!("file accept_bi timed out from {peer}");
                conn.close(VarInt::from_u32(0), b"accept_bi timeout");
                return;
            }
        };

        if let Err(e) = self.serve_file_stream(peer, &mut send, &mut recv).await {
            debug!("file serve stream error for {peer}: {e}");
        }
        let _ = send.finish();
        // Wait briefly for the receiver to consume buffered stream data before closing conn.
        let _ = tokio::time::timeout(Duration::from_secs(2), send.stopped()).await;
        conn.close(VarInt::from_u32(0), b"done");
    }

    async fn serve_file_stream(
        &self,
        peer: NodeId,
        send: &mut SendStream,
        recv: &mut RecvStream,
    ) -> Result<()> {
        let mut len_buf = [0u8; 4];
        read_exact_timeout(recv, &mut len_buf, &self.shutdown).await?;
        let req_len = u32::from_be_bytes(len_buf) as usize;
        if req_len == 0 || req_len > MAX_REQUEST_FRAME_LEN {
            let _ = write_all_timeout(send, &[STREAM_STATUS_REJECTED], &self.shutdown).await;
            return Err(MeshError::InvalidInput("invalid request length".into()));
        }

        let mut req_buf = vec![0u8; req_len];
        read_exact_timeout(recv, &mut req_buf, &self.shutdown).await?;
        let req = match decode_stream_request(&req_buf) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_all_timeout(send, &[STREAM_STATUS_REJECTED], &self.shutdown).await;
                return Err(e);
            }
        };

        if self.is_peer_revoked(peer).await {
            warn!("Rejecting file transfer request from revoked peer {peer}");
            let _ = write_all_timeout(send, &[STREAM_STATUS_REJECTED], &self.shutdown).await;
            return Err(MeshError::Unauthorized("peer revoked".into()));
        }

        // Lookup offer and verify authorization.
        let authorized_offer: Option<(PathBuf, u64, Zeroizing<[u8; 32]>)> = {
            let mut map = self
                .outbound_offers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            map.retain(|_, o| now.saturating_duration_since(o.created_at) < OFFER_TTL);
            map.get(&req.transfer_id).and_then(|offer| {
                let allowed = match &offer.channel {
                    Channel::Direct(recipient) => *recipient == peer,
                    Channel::Broadcast | Channel::Room(_) => true,
                };
                if allowed {
                    Some((
                        offer.path.clone(),
                        offer.size,
                        Zeroizing::new(*offer.transfer_key),
                    ))
                } else {
                    None
                }
            })
        };

        let Some((path, expected_size, transfer_key)) = authorized_offer else {
            warn!(
                "Rejecting unauthorized or unknown file request {} from {}",
                &crypto::to_hex(&req.transfer_id)[..8],
                peer
            );
            let _ = write_all_timeout(send, &[STREAM_STATUS_REJECTED], &self.shutdown).await;
            return Err(MeshError::Unauthorized("offer not found or unauthorized".into()));
        };

        let mut file = match tokio::fs::File::open(&path).await {
            Ok(f) => f,
            Err(e) => {
                let _ = write_all_timeout(send, &[STREAM_STATUS_REJECTED], &self.shutdown).await;
                return Err(MeshError::Io(e));
            }
        };
        let meta = match file.metadata().await {
            Ok(m) if m.is_file() && m.len() == expected_size => m,
            _ => {
                let _ = write_all_timeout(send, &[STREAM_STATUS_REJECTED], &self.shutdown).await;
                return Err(MeshError::InvalidInput("source file changed or unavailable".into()));
            }
        };
        let total_size = meta.len();

        // Authorize!
        write_all_timeout(send, &[STREAM_STATUS_OK], &self.shutdown).await?;

        if total_size == 0 {
            let ct = encrypt_chunk(&transfer_key, &req.transfer_id, 0, true, &[])?;
            let mut hdr = [0u8; 5];
            hdr[0..4].copy_from_slice(&(ct.len() as u32).to_be_bytes());
            hdr[4] = 1;
            write_all_timeout(send, &hdr, &self.shutdown).await?;
            write_all_timeout(send, &ct, &self.shutdown).await?;
            return Ok(());
        }

        let mut buf = vec![0u8; FILE_CHUNK_SIZE];
        let mut bytes_sent: u64 = 0;
        let mut idx: u64 = 0;

        while bytes_sent < total_size {
            let remaining = (total_size - bytes_sent) as usize;
            let to_read = remaining.min(FILE_CHUNK_SIZE);
            let mut filled = 0usize;
            while filled < to_read {
                let n = file.read(&mut buf[filled..to_read]).await?;
                if n == 0 {
                    return Err(MeshError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "source file truncated during send",
                    )));
                }
                filled += n;
            }
            bytes_sent += filled as u64;
            let is_final = bytes_sent >= total_size;
            let ct = encrypt_chunk(&transfer_key, &req.transfer_id, idx, is_final, &buf[..filled])?;
            let mut hdr = [0u8; 5];
            hdr[0..4].copy_from_slice(&(ct.len() as u32).to_be_bytes());
            hdr[4] = if is_final { 1 } else { 0 };
            write_all_timeout(send, &hdr, &self.shutdown).await?;
            write_all_timeout(send, &ct, &self.shutdown).await?;
            idx = idx
                .checked_add(1)
                .ok_or_else(|| MeshError::Transport("chunk counter overflow".into()))?;
        }

        Ok(())
    }

    /// Accept and download a pending inbound file offer over `mesh-node/file/1`.
    pub async fn accept_file(
        &self,
        transport: &IrohTransport,
        transfer_id: [u8; 16],
        dest_dir: &Path,
    ) -> Result<PathBuf> {
        let (peer, safe_name, expected_size, expected_sha256, transfer_key) = {
            let mut map = self
                .inbound_offers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            map.retain(|_, o| now.saturating_duration_since(o.created_at) < OFFER_TTL);
            let Some(offer) = map.get(&transfer_id) else {
                return Err(MeshError::InvalidInput(
                    "file offer not found or expired".into(),
                ));
            };
            if offer.size > self.max_file_size_bytes {
                return Err(MeshError::InvalidInput(format!(
                    "offered file size ({} bytes) exceeds limit ({} bytes)",
                    offer.size, self.max_file_size_bytes
                )));
            }
            (
                offer.sender_node_id,
                offer.filename.clone(),
                offer.size,
                offer.sha256,
                Zeroizing::new(*offer.transfer_key),
            )
        };

        {
            let mut active = self.in_progress.lock().unwrap_or_else(|e| e.into_inner());
            if !active.insert(transfer_id) {
                return Err(MeshError::InvalidInput(
                    "file transfer is already in progress".into(),
                ));
            }
        }
        struct ActiveGuard<'a> {
            set: &'a Mutex<HashSet<[u8; 16]>>,
            id: [u8; 16],
        }
        impl Drop for ActiveGuard<'_> {
            fn drop(&mut self) {
                if let Ok(mut guard) = self.set.lock() {
                    guard.remove(&self.id);
                }
            }
        }
        let _active_guard = ActiveGuard {
            set: &self.in_progress,
            id: transfer_id,
        };

        let result = self
            .download_file_inner(
                transport,
                transfer_id,
                peer,
                &safe_name,
                expected_size,
                expected_sha256,
                &transfer_key,
                dest_dir,
            )
            .await;

        match result {
            Ok(final_path) => {
                // Remove offer from inbound_offers (zeroizing transfer_key on drop).
                self.inbound_offers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&transfer_id);
                let _ = self.event_tx.send(MeshEvent::FileTransferCompleted {
                    transfer_id,
                    peer,
                    filename: safe_name,
                    path: final_path.clone(),
                    bytes: expected_size,
                });
                Ok(final_path)
            }
            Err(err) => {
                let _ = self.event_tx.send(MeshEvent::FileTransferFailed {
                    transfer_id,
                    peer,
                    filename: safe_name,
                    reason: err.to_string(),
                });
                Err(err)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn download_file_inner(
        &self,
        transport: &IrohTransport,
        transfer_id: [u8; 16],
        peer: NodeId,
        safe_name: &str,
        expected_size: u64,
        expected_sha256: [u8; 32],
        transfer_key: &[u8; 32],
        dest_dir: &Path,
    ) -> Result<PathBuf> {
        let (conn, mut send, mut recv) = transport.open_file_stream(peer).await?;
        let req_frame = encode_stream_request(&FileStreamRequest { transfer_id })?;
        write_all_timeout(&mut send, &req_frame, &self.shutdown).await?;
        let _ = send.finish();

        let mut status = [0u8; 1];
        read_exact_timeout(&mut recv, &mut status, &self.shutdown).await?;
        if status[0] != STREAM_STATUS_OK {
            conn.close(VarInt::from_u32(0), b"rejected");
            return Err(MeshError::Unauthorized(
                "file transfer rejected by sender".into(),
            ));
        }

        tokio::fs::create_dir_all(dest_dir).await?;
        let short_id = &crypto::to_hex(&transfer_id)[..8];
        let part_path = dest_dir.join(format!(".{safe_name}.{short_id}.part"));

        let mut open_opts = tokio::fs::OpenOptions::new();
        open_opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            open_opts.mode(0o600);
        }
        let mut part_file = open_opts.open(&part_path).await?;

        let stream_res = self
            .receive_chunks_into(
                &mut recv,
                &mut part_file,
                transfer_id,
                peer,
                safe_name,
                expected_size,
                expected_sha256,
                transfer_key,
            )
            .await;

        drop(part_file);
        conn.close(VarInt::from_u32(0), b"done");

        if let Err(e) = stream_res {
            let _ = tokio::fs::remove_file(&part_path).await;
            return Err(e);
        }

        let final_path = unique_dest_path(dest_dir, safe_name);
        if let Err(e) = tokio::fs::rename(&part_path, &final_path).await {
            let _ = tokio::fs::remove_file(&part_path).await;
            return Err(MeshError::Io(e));
        }
        Ok(final_path)
    }

    #[allow(clippy::too_many_arguments)]
    async fn receive_chunks_into(
        &self,
        recv: &mut RecvStream,
        file: &mut tokio::fs::File,
        transfer_id: [u8; 16],
        peer: NodeId,
        safe_name: &str,
        expected_size: u64,
        expected_sha256: [u8; 32],
        transfer_key: &[u8; 32],
    ) -> Result<()> {
        let size_cap = expected_size.min(self.max_file_size_bytes);
        let mut hasher = Sha256::new();
        let mut received_bytes: u64 = 0;
        let mut idx: u64 = 0;
        let mut last_progress_bytes: u64 = 0;
        let mut last_progress_at = Instant::now();

        loop {
            let mut hdr = [0u8; 5];
            read_exact_timeout(recv, &mut hdr, &self.shutdown).await?;
            let ct_len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
            let is_final_byte = hdr[4];
            if is_final_byte > 1 {
                return Err(MeshError::Transport("invalid chunk final flag".into()));
            }
            let is_final = is_final_byte == 1;
            if !(16..=FILE_CHUNK_SIZE + 16).contains(&ct_len) {
                return Err(MeshError::Transport(format!(
                    "chunk ciphertext length {ct_len} out of bounds"
                )));
            }

            let mut ct_buf = vec![0u8; ct_len];
            read_exact_timeout(recv, &mut ct_buf, &self.shutdown).await?;

            let plaintext = decrypt_chunk(transfer_key, &transfer_id, idx, is_final, &ct_buf)?;
            let next_total = received_bytes
                .checked_add(plaintext.len() as u64)
                .ok_or_else(|| MeshError::Transport("file size overflow".into()))?;
            if next_total > size_cap {
                return Err(MeshError::Transport(format!(
                    "received bytes ({next_total}) exceeded expected size ({size_cap})"
                )));
            }

            if !plaintext.is_empty() {
                hasher.update(&plaintext);
                file.write_all(&plaintext).await?;
            }
            received_bytes = next_total;

            let should_emit = is_final
                || received_bytes.saturating_sub(last_progress_bytes) >= PROGRESS_BYTE_INTERVAL
                || last_progress_at.elapsed() >= PROGRESS_TIME_INTERVAL;
            if should_emit {
                last_progress_bytes = received_bytes;
                last_progress_at = Instant::now();
                let _ = self.event_tx.send(MeshEvent::FileTransferProgress {
                    transfer_id,
                    peer,
                    filename: safe_name.to_string(),
                    bytes_done: received_bytes,
                    total_bytes: expected_size,
                });
            }

            if is_final {
                break;
            }
            idx = idx
                .checked_add(1)
                .ok_or_else(|| MeshError::Transport("chunk counter overflow".into()))?;
        }

        if received_bytes != expected_size {
            return Err(MeshError::Transport(format!(
                "file size mismatch: expected {expected_size} bytes, got {received_bytes}"
            )));
        }

        let digest = hasher.finalize();
        if !bool::from(digest.as_slice().ct_eq(&expected_sha256)) {
            return Err(MeshError::Transport(
                "file SHA-256 verification failed".into(),
            ));
        }

        file.sync_all().await?;
        Ok(())
    }
}

async fn read_exact_timeout(
    recv: &mut RecvStream,
    buf: &mut [u8],
    shutdown: &CancellationToken,
) -> Result<()> {
    tokio::select! {
        _ = shutdown.cancelled() => Err(MeshError::Shutdown),
        res = tokio::time::timeout(FILE_STREAM_TIMEOUT, recv.read_exact(buf)) => {
            match res {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(MeshError::Transport(format!("file stream read failed: {e}"))),
                Err(_) => Err(MeshError::Transport("file stream read timed out".into())),
            }
        }
    }
}

async fn write_all_timeout(
    send: &mut SendStream,
    buf: &[u8],
    shutdown: &CancellationToken,
) -> Result<()> {
    tokio::select! {
        _ = shutdown.cancelled() => Err(MeshError::Shutdown),
        res = tokio::time::timeout(FILE_STREAM_TIMEOUT, send.write_all(buf)) => {
            match res {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(MeshError::Transport(format!("file stream write failed: {e}"))),
                Err(_) => Err(MeshError::Transport("file stream write timed out".into())),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_filename_blocks_traversal_reserved_and_control_chars() {
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename("..\\..\\win.ini"), "win.ini");
        assert_eq!(sanitize_filename("C:\\dir\\a.txt"), "a.txt");
        assert_eq!(sanitize_filename("/abs/path/photo.png"), "photo.png");
        assert_eq!(sanitize_filename("CON.txt"), "_CON.txt");
        assert_eq!(sanitize_filename("con"), "_con");
        assert_eq!(sanitize_filename("NUL"), "_NUL");
        assert_eq!(sanitize_filename("com1.log"), "_com1.log");
        assert_eq!(sanitize_filename("LPT9.dat"), "_LPT9.dat");
        assert_eq!(sanitize_filename("bad\x00\x07\x1bname<>:?*.txt"), "badname.txt");
        assert_eq!(sanitize_filename(""), "file.bin");
        assert_eq!(sanitize_filename("   "), "file.bin");
        assert_eq!(sanitize_filename("."), "file.bin");
        assert_eq!(sanitize_filename(".."), "file.bin");
        assert_eq!(sanitize_filename("..."), "file.bin");
        assert_eq!(sanitize_filename("dir/"), "file.bin");
        assert_eq!(sanitize_filename("trailing.dots...   "), "trailing.dots");

        let long_name = format!("{}.tar.gz", "a".repeat(200));
        let sanitized_long = sanitize_filename(&long_name);
        assert!(sanitized_long.chars().count() <= 128);
        assert!(sanitized_long.ends_with(".gz"), "got {sanitized_long}");

        // Multi-byte UTF-8 boundary preservation
        let unicode_long = format!("{}.txt", "🔥".repeat(150));
        let sanitized_uni = sanitize_filename(&unicode_long);
        assert!(sanitized_uni.chars().count() <= 128);
        assert!(sanitized_uni.ends_with(".txt"));
    }

    #[test]
    fn unique_dest_path_never_overwrites_existing_files() {
        let dir = std::env::temp_dir().join(format!(
            "mesh_node_unique_dest_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let p0 = unique_dest_path(&dir, "report.pdf");
        assert_eq!(p0, dir.join("report.pdf"));
        std::fs::write(&p0, b"first").unwrap();

        let p1 = unique_dest_path(&dir, "report.pdf");
        assert_eq!(p1, dir.join("report-1.pdf"));
        std::fs::write(&p1, b"second").unwrap();

        let p2 = unique_dest_path(&dir, "report.pdf");
        assert_eq!(p2, dir.join("report-2.pdf"));

        let no_ext_0 = unique_dest_path(&dir, "README");
        std::fs::write(&no_ext_0, b"a").unwrap();
        let no_ext_1 = unique_dest_path(&dir, "README");
        assert_eq!(no_ext_1, dir.join("README-1"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chunk_aead_roundtrip_and_tamper_rejection() {
        let key = [0x42u8; 32];
        let transfer_id = [0x99u8; 16];
        let plaintext = b"end-to-end encrypted chunk payload";

        let ct = encrypt_chunk(&key, &transfer_id, 7, false, plaintext).unwrap();
        let pt = decrypt_chunk(&key, &transfer_id, 7, false, &ct).unwrap();
        assert_eq!(pt, plaintext);

        // Wrong chunk index fails AAD/nonce verification.
        assert!(decrypt_chunk(&key, &transfer_id, 8, false, &ct).is_err());
        // Wrong is_final flag fails AAD verification.
        assert!(decrypt_chunk(&key, &transfer_id, 7, true, &ct).is_err());
        // Wrong transfer_id fails AAD verification.
        let mut other_id = transfer_id;
        other_id[0] ^= 1;
        assert!(decrypt_chunk(&key, &other_id, 7, false, &ct).is_err());
        // Bit flip in ciphertext fails Poly1305 tag verification.
        let mut tampered = ct.clone();
        tampered[0] ^= 0x80;
        assert!(decrypt_chunk(&key, &transfer_id, 7, false, &tampered).is_err());

        // Empty final chunk authenticates cleanly (0-byte files).
        let empty_ct = encrypt_chunk(&key, &transfer_id, 0, true, &[]).unwrap();
        let empty_pt = decrypt_chunk(&key, &transfer_id, 0, true, &empty_ct).unwrap();
        assert!(empty_pt.is_empty());
    }

    #[test]
    fn format_human_size_formats_units_cleanly() {
        assert_eq!(format_human_size(0), "0 B");
        assert_eq!(format_human_size(512), "512 B");
        assert_eq!(format_human_size(1536), "1.5 KiB");
        assert_eq!(format_human_size(2 * 1024 * 1024), "2.0 MiB");
    }
}
