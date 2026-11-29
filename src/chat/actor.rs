use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::RngCore;
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use zeroize::{Zeroize, Zeroizing};

use crate::chat::history::{ChatHistory, DEFAULT_MAX_BYTES, DEFAULT_MAX_MESSAGES};
use crate::chat::message::*;
use crate::crypto::{self, Keypair};
use crate::error::{MeshError, Result};
use crate::event::MeshEvent;
use crate::identity::NodeId;
use crate::membership::actor::MembershipQuery;
use crate::plumtree::actor::PlumtreeCommand;

/// Maximum future clock skew tolerated on incoming chat messages (5 minutes).
pub const MAX_FUTURE_SKEW_MS: u64 = 300_000;
/// Maximum number of `(sender_pub_key, msg_id)` entries kept in the dedup ring.
const MAX_SEEN_IDS: usize = 20_000;
/// Maximum tracked peers in sync rate-limit and auto-pagination maps.
const MAX_SYNC_PEERS: usize = 512;
/// Default per-peer cooldown between answered `SyncRequest`s.
pub const DEFAULT_SYNC_COOLDOWN: Duration = Duration::from_secs(1);
/// Maximum pages automatically requested for a single `SyncFrom` session.
const MAX_AUTO_SYNC_PAGES: u8 = 10;
/// Outgoing per-channel cooldown for ephemeral typing indicators.
const TYPING_TX_COOLDOWN: Duration = Duration::from_secs(3);
/// Incoming per-peer cooldown for ephemeral typing indicators.
const TYPING_RX_COOLDOWN: Duration = Duration::from_secs(2);
/// Maximum entries tracked in typing rate-limit maps.
const MAX_TYPING_ENTRIES: usize = 512;

pub enum ChatCommand {
    SendBroadcast {
        plaintext: Vec<u8>,
        reply: oneshot::Sender<Result<DecryptedChatMessage>>,
    },
    SendRoom {
        room: String,
        plaintext: Vec<u8>,
        reply: oneshot::Sender<Result<DecryptedChatMessage>>,
    },
    SendDirect {
        recipient: NodeId,
        plaintext: Vec<u8>,
        reply: oneshot::Sender<Result<DecryptedChatMessage>>,
    },
    SendTyping {
        channel: Channel,
    },
    GetHistory {
        after_ms: u64,
        reply: oneshot::Sender<Vec<DecryptedChatMessage>>,
    },
    SyncFrom {
        peer: NodeId,
        after_ms: u64,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Seed the in-memory history with previously persisted messages.
    /// Only signed broadcast/room messages are served in sync responses.
    LoadHistory {
        messages: Vec<DecryptedChatMessage>,
    },
}

pub struct ChatActor {
    our_node_id: NodeId,
    mesh_id: [u8; 32],
    our_pub_key: [u8; 32],
    keypair: Keypair,
    x25519_secret: x25519_dalek::StaticSecret,
    plumtree_cmd_tx: mpsc::Sender<PlumtreeCommand>,
    membership_query_tx: mpsc::Sender<MembershipQuery>,
    event_tx: broadcast::Sender<MeshEvent>,
    mut_event_rx: broadcast::Receiver<MeshEvent>,
    direct_msg_rx: mpsc::Receiver<(NodeId, Vec<u8>)>,
    history: ChatHistory,
    seen_order: VecDeque<([u8; 32], [u8; 16])>,
    seen_set: HashSet<([u8; 32], [u8; 16])>,
    last_sync_request: HashMap<NodeId, Instant>,
    sync_cooldown: Duration,
    active_sync_pages: HashMap<NodeId, u8>,
    last_typing_tx: HashMap<Channel, Instant>,
    last_typing_rx: HashMap<NodeId, Instant>,
    cmd_rx: mpsc::Receiver<ChatCommand>,
    shutdown: CancellationToken,
}

impl ChatActor {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        our_node_id: NodeId,
        mesh_id: [u8; 32],
        keypair: Keypair,
        plumtree_cmd_tx: mpsc::Sender<PlumtreeCommand>,
        membership_query_tx: mpsc::Sender<MembershipQuery>,
        event_tx: broadcast::Sender<MeshEvent>,
        direct_msg_rx: mpsc::Receiver<(NodeId, Vec<u8>)>,
        cmd_rx: mpsc::Receiver<ChatCommand>,
        shutdown: CancellationToken,
    ) -> Self {
        let mut_event_rx = event_tx.subscribe();
        let our_pub_key = keypair.pub_key_bytes();
        let x25519_secret = keypair.x25519_secret();

        Self {
            our_node_id,
            mesh_id,
            our_pub_key,
            keypair,
            x25519_secret,
            plumtree_cmd_tx,
            membership_query_tx,
            event_tx,
            mut_event_rx,
            direct_msg_rx,
            history: ChatHistory::with_limits(DEFAULT_MAX_MESSAGES, DEFAULT_MAX_BYTES),
            seen_order: VecDeque::new(),
            seen_set: HashSet::new(),
            last_sync_request: HashMap::new(),
            sync_cooldown: DEFAULT_SYNC_COOLDOWN,
            active_sync_pages: HashMap::new(),
            last_typing_tx: HashMap::new(),
            last_typing_rx: HashMap::new(),
            cmd_rx,
            shutdown,
        }
    }

    /// Override the per-peer `SyncRequest` rate-limit cooldown (useful in tests).
    pub fn with_sync_cooldown(mut self, cooldown: Duration) -> Self {
        self.sync_cooldown = cooldown;
        self
    }

    pub async fn run(mut self) {
        loop {
            tokio::select! {
                _ = self.shutdown.cancelled() => break,

                Some(cmd) = self.cmd_rx.recv() => {
                    self.handle_command(cmd).await;
                }
                Some((sender, payload)) = self.direct_msg_rx.recv() => {
                    self.handle_direct(sender, payload).await;
                }
                event = self.mut_event_rx.recv() => {
                    if let Ok(MeshEvent::BroadcastReceived { origin, payload, .. }) = event {
                        self.handle_broadcast(origin, payload).await;
                    }
                }
            }
        }
    }

    async fn handle_command(&mut self, cmd: ChatCommand) {
        match cmd {
            ChatCommand::SendBroadcast { plaintext, reply } => {
                let result = self.send_group(Channel::Broadcast, plaintext).await;
                let _ = reply.send(result);
            }
            ChatCommand::SendRoom {
                room,
                plaintext,
                reply,
            } => {
                let result = if !validate_room_name(&room) {
                    Err(MeshError::InvalidInput(format!(
                        "invalid room name (must be 1..={MAX_ROOM_NAME_LEN} non-whitespace bytes)"
                    )))
                } else {
                    self.send_group(Channel::Room(room), plaintext).await
                };
                let _ = reply.send(result);
            }
            ChatCommand::SendDirect {
                recipient,
                plaintext,
                reply,
            } => {
                let result = self.send_direct(recipient, plaintext).await;
                let _ = reply.send(result);
            }
            ChatCommand::SendTyping { channel } => {
                self.send_typing(channel).await;
            }
            ChatCommand::GetHistory { after_ms, reply } => {
                let messages = self.history.after(after_ms).into_iter().cloned().collect();
                let _ = reply.send(messages);
            }
            ChatCommand::SyncFrom {
                peer,
                after_ms,
                reply,
            } => {
                let result = self.sync_from(peer, after_ms).await;
                let _ = reply.send(result);
            }
            ChatCommand::LoadHistory { messages } => {
                for msg in messages {
                    // Defense-in-depth: never seed DMs or unsigned records into sync history.
                    if matches!(msg.channel, Channel::Broadcast | Channel::Room(_))
                        && msg.author_sig.is_some()
                    {
                        self.record_seen(msg.sender_pub_key, msg.msg_id);
                        self.history.append(msg);
                    }
                }
            }
        }
    }

    fn is_seen(&self, sender_pub_key: &[u8; 32], msg_id: &[u8; 16]) -> bool {
        self.seen_set.contains(&(*sender_pub_key, *msg_id))
            || self.history.contains(sender_pub_key, msg_id)
    }

    fn record_seen(&mut self, sender_pub_key: [u8; 32], msg_id: [u8; 16]) {
        let key = (sender_pub_key, msg_id);
        if self.seen_set.insert(key) {
            if self.seen_order.len() >= MAX_SEEN_IDS {
                if let Some(oldest) = self.seen_order.pop_front() {
                    self.seen_set.remove(&oldest);
                }
            }
            self.seen_order.push_back(key);
        }
    }

    fn build_signed_message(
        &self,
        channel: Channel,
        plaintext: &[u8],
        recipients: &[(NodeId, [u8; 32])],
    ) -> Result<(ChatMessage, [u8; 64])> {
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(MeshError::InvalidInput(format!(
                "plaintext length {} exceeds maximum {MAX_PLAINTEXT_LEN} bytes",
                plaintext.len()
            )));
        }

        let mut msg_id = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut msg_id);
        let timestamp_ms = now_ms();

        let mut dek = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *dek);
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);

        let aad = content_aad(
            &self.mesh_id,
            &msg_id,
            &self.our_pub_key,
            &channel,
            timestamp_ms,
        );
        let ciphertext = crypto::aead_encrypt(&dek, &nonce, &aad, plaintext)
            .map_err(|_| MeshError::Transport("content encryption failed".into()))?;

        let mut wrapped_keys = Vec::with_capacity(recipients.len().min(MAX_WRAPPED_KEYS));
        for (peer_id, pub_key) in recipients.iter().take(MAX_WRAPPED_KEYS) {
            let Ok(recipient_x25519) = crypto::pub_key_to_x25519(pub_key) else {
                warn!("Skipping DEK wrap for peer {peer_id}: invalid public key");
                continue;
            };
            let w_aad = wrap_aad(&self.mesh_id, &msg_id, &self.our_pub_key, pub_key);
            let Ok(wrapped_dek) =
                crypto::encrypt_for_aad(&recipient_x25519, wrap_info(), &w_aad, &*dek)
            else {
                warn!("Skipping DEK wrap for peer {peer_id}: encryption failed");
                continue;
            };
            wrapped_keys.push(WrappedKey {
                recipient_pub_key: *pub_key,
                wrapped_dek,
            });
        }

        let author_bytes = author_signing_bytes(
            &self.mesh_id,
            &msg_id,
            &self.our_pub_key,
            &channel,
            timestamp_ms,
            plaintext,
        );
        let author_sig_arr = self.keypair.sign(&author_bytes);

        let env_bytes = envelope_signing_bytes(
            &self.mesh_id,
            &msg_id,
            &self.our_pub_key,
            &channel,
            timestamp_ms,
            &nonce,
            &ciphertext,
            &author_sig_arr,
        );
        let envelope_sig_arr = self.keypair.sign(&env_bytes);

        let msg = ChatMessage {
            msg_id,
            sender_pub_key: self.our_pub_key,
            channel,
            timestamp_ms,
            nonce,
            ciphertext,
            wrapped_keys,
            author_sig: author_sig_arr.to_vec(),
            envelope_sig: envelope_sig_arr.to_vec(),
        };

        Ok((msg, author_sig_arr))
    }

    async fn send_group(
        &mut self,
        channel: Channel,
        plaintext: Vec<u8>,
    ) -> Result<DecryptedChatMessage> {
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(MeshError::InvalidInput(format!(
                "plaintext length {} exceeds maximum {MAX_PLAINTEXT_LEN} bytes",
                plaintext.len()
            )));
        }

        let all_pub_keys = self.get_all_pub_keys().await?;
        let (chat_msg, author_sig) =
            self.build_signed_message(channel.clone(), &plaintext, &all_pub_keys)?;
        let msg_id = chat_msg.msg_id;
        let timestamp_ms = chat_msg.timestamp_ms;

        let payload = chat_msg.to_plumtree_payload().map_err(MeshError::Codec)?;

        let (plumtree_reply_tx, plumtree_reply_rx) = oneshot::channel();
        self.plumtree_cmd_tx
            .send(PlumtreeCommand::Broadcast {
                payload,
                reply: plumtree_reply_tx,
            })
            .await
            .map_err(|_| MeshError::ActorStopped)?;
        let _ = plumtree_reply_rx.await;

        let record = DecryptedChatMessage {
            msg_id,
            sender_pub_key: self.our_pub_key,
            sender_node_id: Some(self.our_node_id),
            channel,
            timestamp_ms,
            plaintext,
            author_sig: Some(author_sig),
        };
        self.record_seen(self.our_pub_key, msg_id);
        self.history.append(record.clone());

        Ok(record)
    }

    async fn send_direct(
        &mut self,
        recipient: NodeId,
        plaintext: Vec<u8>,
    ) -> Result<DecryptedChatMessage> {
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(MeshError::InvalidInput(format!(
                "plaintext length {} exceeds maximum {MAX_PLAINTEXT_LEN} bytes",
                plaintext.len()
            )));
        }

        let pub_key = self
            .get_pub_key(recipient)
            .await?
            .ok_or(MeshError::PeerNotFound)?;

        let (chat_msg, author_sig) = self.build_signed_message(
            Channel::Direct(recipient),
            &plaintext,
            &[(recipient, pub_key)],
        )?;
        if chat_msg.wrapped_keys.is_empty() {
            return Err(MeshError::Transport(
                "invalid recipient public key".into(),
            ));
        }

        let msg_id = chat_msg.msg_id;
        let timestamp_ms = chat_msg.timestamp_ms;
        let payload =
            encode_wire_payload(&ChatWireMessage::Chat(chat_msg)).map_err(MeshError::Codec)?;

        let (plumtree_reply_tx, plumtree_reply_rx) = oneshot::channel();
        self.plumtree_cmd_tx
            .send(PlumtreeCommand::Send {
                target: recipient,
                payload,
                reply: plumtree_reply_tx,
            })
            .await
            .map_err(|_| MeshError::ActorStopped)?;
        plumtree_reply_rx
            .await
            .map_err(|_| MeshError::ActorStopped)??;

        let record = DecryptedChatMessage {
            msg_id,
            sender_pub_key: self.our_pub_key,
            sender_node_id: Some(self.our_node_id),
            channel: Channel::Direct(recipient),
            timestamp_ms,
            plaintext,
            author_sig: Some(author_sig),
        };
        self.record_seen(self.our_pub_key, msg_id);
        self.history.append(record.clone());

        Ok(record)
    }

    async fn send_typing(&mut self, channel: Channel) {
        if let Channel::Room(ref room) = channel {
            if !validate_room_name(room) {
                return;
            }
        }
        let now = Instant::now();
        if let Some(prev) = self.last_typing_tx.get(&channel) {
            if now.duration_since(*prev) < TYPING_TX_COOLDOWN {
                return;
            }
        }
        if self.last_typing_tx.len() >= MAX_TYPING_ENTRIES
            && !self.last_typing_tx.contains_key(&channel)
        {
            self.last_typing_tx
                .retain(|_, t| now.duration_since(*t) < TYPING_TX_COOLDOWN);
            if self.last_typing_tx.len() >= MAX_TYPING_ENTRIES {
                if let Some(oldest) = self
                    .last_typing_tx
                    .iter()
                    .min_by_key(|(_, t)| **t)
                    .map(|(k, _)| k.clone())
                {
                    self.last_typing_tx.remove(&oldest);
                }
            }
        }
        self.last_typing_tx.insert(channel.clone(), now);

        let Ok(payload) = encode_wire_payload(&ChatWireMessage::Typing {
            channel: channel.clone(),
        }) else {
            return;
        };

        match channel {
            Channel::Direct(recipient) => {
                let (reply_tx, _) = oneshot::channel();
                let _ = self
                    .plumtree_cmd_tx
                    .send(PlumtreeCommand::Send {
                        target: recipient,
                        payload,
                        reply: reply_tx,
                    })
                    .await;
            }
            Channel::Broadcast | Channel::Room(_) => {
                let (reply_tx, _) = oneshot::channel();
                let _ = self
                    .plumtree_cmd_tx
                    .send(PlumtreeCommand::Broadcast {
                        payload,
                        reply: reply_tx,
                    })
                    .await;
            }
        }
    }

    async fn handle_incoming_typing(&mut self, peer: NodeId, channel: Channel) {
        if peer == self.our_node_id {
            return;
        }
        if let Channel::Room(ref room) = channel {
            if !validate_room_name(room) {
                return;
            }
        }
        if self.is_revoked(*peer.as_bytes()).await {
            return;
        }
        let now = Instant::now();
        if let Some(prev) = self.last_typing_rx.get(&peer) {
            if now.duration_since(*prev) < TYPING_RX_COOLDOWN {
                return;
            }
        }
        if self.last_typing_rx.len() >= MAX_TYPING_ENTRIES
            && !self.last_typing_rx.contains_key(&peer)
        {
            self.last_typing_rx
                .retain(|_, t| now.duration_since(*t) < TYPING_RX_COOLDOWN);
            if self.last_typing_rx.len() >= MAX_TYPING_ENTRIES {
                if let Some(oldest) = self
                    .last_typing_rx
                    .iter()
                    .min_by_key(|(_, t)| **t)
                    .map(|(k, _)| *k)
                {
                    self.last_typing_rx.remove(&oldest);
                }
            }
        }
        self.last_typing_rx.insert(peer, now);
        let _ = self.event_tx.send(MeshEvent::PeerTyping { peer, channel });
    }

    async fn sync_from(&mut self, peer: NodeId, after_ms: u64) -> Result<()> {
        if self.active_sync_pages.len() >= MAX_SYNC_PEERS
            && !self.active_sync_pages.contains_key(&peer)
        {
            self.active_sync_pages.clear();
        }
        self.active_sync_pages.insert(peer, 1);

        let wire_msg = ChatWireMessage::SyncRequest {
            after_ms,
            limit: MAX_SYNC_MESSAGES as u16,
            requester_pub_key: self.our_pub_key,
            target_node_id: peer,
        };
        let payload = encode_wire_payload(&wire_msg).map_err(MeshError::Codec)?;

        let (reply_tx, reply_rx) = oneshot::channel();
        self.plumtree_cmd_tx
            .send(PlumtreeCommand::Send {
                target: peer,
                payload,
                reply: reply_tx,
            })
            .await
            .map_err(|_| MeshError::ActorStopped)?;
        reply_rx
            .await
            .map_err(|_| MeshError::ActorStopped)??;

        Ok(())
    }

    /// Handle an authenticated point-to-point `Message::Direct` payload.
    /// Payloads beginning with `CHAT_MAGIC` are processed as chat protocol
    /// messages (DMs, `SyncRequest`, `SyncResponse`); all other payloads are
    /// emitted as `MeshEvent::DirectMessageReceived`.
    async fn handle_direct(&mut self, sender: NodeId, payload: Vec<u8>) {
        if payload.first() != Some(&CHAT_MAGIC) {
            let _ = self.event_tx.send(MeshEvent::DirectMessageReceived {
                from: sender,
                payload,
            });
            return;
        }
        let Some(wire_msg) = parse_wire_payload(&payload) else {
            return;
        };
        match wire_msg {
            ChatWireMessage::Chat(chat_msg) => {
                self.process_incoming_chat(&chat_msg, Some(sender)).await;
            }
            ChatWireMessage::SyncRequest {
                after_ms,
                limit,
                requester_pub_key,
                target_node_id,
            } => {
                if target_node_id == self.our_node_id {
                    if sender.as_bytes() != &requester_pub_key {
                        warn!(
                            "Ignoring SyncRequest from {sender} with mismatched requester_pub_key"
                        );
                        return;
                    }
                    self.handle_sync_request(sender, after_ms, limit, requester_pub_key)
                        .await;
                }
            }
            ChatWireMessage::SyncResponse {
                messages,
                has_more,
                next_after_ms,
            } => {
                for synced in messages.iter().take(MAX_SYNC_MESSAGES) {
                    self.process_synced_message(synced).await;
                }
                if has_more && next_after_ms > 0 {
                    let pages = self.active_sync_pages.get(&sender).copied().unwrap_or(0);
                    if pages > 0 && pages < MAX_AUTO_SYNC_PAGES {
                        self.active_sync_pages.insert(sender, pages + 1);
                        let wire = ChatWireMessage::SyncRequest {
                            after_ms: next_after_ms,
                            limit: MAX_SYNC_MESSAGES as u16,
                            requester_pub_key: self.our_pub_key,
                            target_node_id: sender,
                        };
                        if let Ok(next_payload) = encode_wire_payload(&wire) {
                            let tx = self.plumtree_cmd_tx.clone();
                            let delay = self.sync_cooldown + Duration::from_millis(50);
                            let shutdown = self.shutdown.clone();
                            tokio::spawn(async move {
                                tokio::select! {
                                    _ = shutdown.cancelled() => return,
                                    _ = tokio::time::sleep(delay) => {}
                                }
                                let (reply_tx, _) = oneshot::channel();
                                let _ = tx
                                    .send(PlumtreeCommand::Send {
                                        target: sender,
                                        payload: next_payload,
                                        reply: reply_tx,
                                    })
                                    .await;
                            });
                        }
                    } else {
                        self.active_sync_pages.remove(&sender);
                    }
                } else {
                    self.active_sync_pages.remove(&sender);
                }
            }
            ChatWireMessage::DeliveryAck { msg_id } => {
                if !self.is_revoked(*sender.as_bytes()).await {
                    let _ = self
                        .event_tx
                        .send(MeshEvent::MessageDelivered { peer: sender, msg_id });
                }
            }
            ChatWireMessage::Typing { channel } => {
                if let Channel::Direct(target) = channel {
                    if target == self.our_node_id {
                        self.handle_incoming_typing(sender, channel).await;
                    }
                }
            }
        }
    }

    async fn handle_broadcast(&mut self, origin: NodeId, payload: Vec<u8>) {
        let Some(wire_msg) = parse_wire_payload(&payload) else {
            return;
        };

        // Over Plumtree Gossip, ONLY accept public Broadcast and Room messages/typing;
        // DMs, DeliveryAcks, and history sync travel strictly point-to-point over Message::Direct.
        match wire_msg {
            ChatWireMessage::Chat(chat_msg) => {
                if matches!(chat_msg.channel, Channel::Broadcast | Channel::Room(_)) {
                    self.process_incoming_chat(&chat_msg, None).await;
                }
            }
            ChatWireMessage::Typing { channel } => {
                if matches!(channel, Channel::Broadcast | Channel::Room(_)) {
                    self.handle_incoming_typing(origin, channel).await;
                }
            }
            _ => {}
        }
    }

    async fn process_incoming_chat(&mut self, msg: &ChatMessage, transport_sender: Option<NodeId>) {
        // 1. Structural size and count bounds.
        if msg.ciphertext.len() > MAX_PLAINTEXT_LEN + 16
            || msg.wrapped_keys.len() > MAX_WRAPPED_KEYS
        {
            warn!("Rejecting oversized ChatMessage");
            return;
        }
        if let Channel::Room(ref room) = msg.channel {
            if !validate_room_name(room) {
                warn!("Rejecting ChatMessage with invalid room name");
                return;
            }
        }

        // 2. Clock skew cap (5 minutes into the future).
        if msg.timestamp_ms > now_ms().saturating_add(MAX_FUTURE_SKEW_MS) {
            warn!("Rejecting ChatMessage with future timestamp");
            return;
        }

        // 3. Drop own echoed broadcasts and already-seen (sender, msg_id) replays.
        if msg.sender_pub_key == self.our_pub_key
            || self.is_seen(&msg.sender_pub_key, &msg.msg_id)
        {
            return;
        }

        // 4. Verify envelope_sig BEFORE doing any DH / decryption.
        let Ok(author_sig_arr): std::result::Result<[u8; 64], _> =
            msg.author_sig.as_slice().try_into()
        else {
            warn!("Rejecting ChatMessage with invalid author_sig length");
            return;
        };
        let Ok(envelope_sig_arr): std::result::Result<[u8; 64], _> =
            msg.envelope_sig.as_slice().try_into()
        else {
            warn!("Rejecting ChatMessage with invalid envelope_sig length");
            return;
        };

        let env_bytes = envelope_signing_bytes(
            &self.mesh_id,
            &msg.msg_id,
            &msg.sender_pub_key,
            &msg.channel,
            msg.timestamp_ms,
            &msg.nonce,
            &msg.ciphertext,
            &msg.author_sig,
        );
        if !crypto::verify(&msg.sender_pub_key, &env_bytes, &envelope_sig_arr) {
            warn!("Rejecting ChatMessage with invalid envelope_sig");
            return;
        }

        // 5. Reject revoked senders.
        if self.is_revoked(msg.sender_pub_key).await {
            warn!("Rejecting ChatMessage from revoked sender");
            return;
        }

        // 6 & 7. Enforce transport/channel binding.
        match &msg.channel {
            Channel::Direct(target) => {
                let Some(sender) = transport_sender else {
                    warn!("Rejecting Channel::Direct message received outside direct transport");
                    return;
                };
                if *target != self.our_node_id || sender.as_bytes() != &msg.sender_pub_key {
                    warn!("Rejecting spoofed or misdirected Channel::Direct message");
                    return;
                }
            }
            Channel::Broadcast | Channel::Room(_) => {}
        }

        // 8. Locate our WrappedKey, unwrap DEK via HKDF-SHA256 ECIES with wrap_aad,
        // and decrypt content with content_aad.
        let Some(wrapped) = msg
            .wrapped_keys
            .iter()
            .find(|wk| wk.recipient_pub_key == self.our_pub_key)
        else {
            return;
        };

        let w_aad = wrap_aad(
            &self.mesh_id,
            &msg.msg_id,
            &msg.sender_pub_key,
            &self.our_pub_key,
        );
        let Ok(mut dek_vec) = crypto::decrypt_for_aad(
            &self.x25519_secret,
            wrap_info(),
            &w_aad,
            &wrapped.wrapped_dek,
        ) else {
            warn!("Failed to unwrap DEK for ChatMessage");
            return;
        };
        if dek_vec.len() != 32 {
            dek_vec.zeroize();
            warn!("Unwrapped DEK has invalid length");
            return;
        }
        let mut dek = Zeroizing::new([0u8; 32]);
        dek.copy_from_slice(&dek_vec);
        dek_vec.zeroize();

        let aad = content_aad(
            &self.mesh_id,
            &msg.msg_id,
            &msg.sender_pub_key,
            &msg.channel,
            msg.timestamp_ms,
        );
        let Ok(plaintext) = crypto::aead_decrypt(&dek, &msg.nonce, &aad, &msg.ciphertext) else {
            warn!("Failed to decrypt ChatMessage ciphertext");
            return;
        };
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            warn!("Decrypted ChatMessage exceeds MAX_PLAINTEXT_LEN");
            return;
        }

        // 9. Verify author_sig over canonical author_signing_bytes(..., &plaintext).
        let author_bytes = author_signing_bytes(
            &self.mesh_id,
            &msg.msg_id,
            &msg.sender_pub_key,
            &msg.channel,
            msg.timestamp_ms,
            &plaintext,
        );
        if !crypto::verify(&msg.sender_pub_key, &author_bytes, &author_sig_arr) {
            warn!("Rejecting ChatMessage with invalid author_sig");
            return;
        }

        // 10. Record, append (skipping duplicate emit if history rejects), and emit event.
        let sender_node_id = self.resolve_node_id(&msg.sender_pub_key).await;
        self.record_seen(msg.sender_pub_key, msg.msg_id);

        let decrypted = DecryptedChatMessage {
            msg_id: msg.msg_id,
            sender_pub_key: msg.sender_pub_key,
            sender_node_id,
            channel: msg.channel.clone(),
            timestamp_ms: msg.timestamp_ms,
            plaintext: plaintext.clone(),
            author_sig: Some(author_sig_arr),
        };
        if !self.history.append(decrypted) {
            return;
        }

        let _ = self.event_tx.send(MeshEvent::ChatMessageReceived {
            msg_id: msg.msg_id,
            sender_pub_key: msg.sender_pub_key,
            sender_node_id,
            channel: msg.channel.clone(),
            plaintext,
            timestamp_ms: msg.timestamp_ms,
            author_sig: author_sig_arr,
        });

        // Best-effort DM delivery ACK sent back point-to-point (never persisted in ChatHistory).
        if matches!(msg.channel, Channel::Direct(_)) {
            if let Some(sender) = transport_sender {
                if let Ok(ack_payload) =
                    encode_wire_payload(&ChatWireMessage::DeliveryAck { msg_id: msg.msg_id })
                {
                    let (reply_tx, _) = oneshot::channel();
                    let _ = self
                        .plumtree_cmd_tx
                        .send(PlumtreeCommand::Send {
                            target: sender,
                            payload: ack_payload,
                            reply: reply_tx,
                        })
                        .await;
                }
            }
        }
    }

    async fn process_synced_message(&mut self, synced: &SyncedChatMessage) {
        if synced.ciphertext.len() > MAX_PLAINTEXT_LEN + 16 {
            warn!("Rejecting oversized SyncedChatMessage");
            return;
        }
        // NEVER accept Direct messages via history sync.
        match &synced.channel {
            Channel::Broadcast => {}
            Channel::Room(r) if validate_room_name(r) => {}
            _ => {
                warn!("Rejecting SyncedChatMessage with disallowed channel");
                return;
            }
        }
        if synced.timestamp_ms > now_ms().saturating_add(MAX_FUTURE_SKEW_MS) {
            warn!("Rejecting SyncedChatMessage with future timestamp");
            return;
        }
        if self.is_seen(&synced.sender_pub_key, &synced.msg_id) {
            return;
        }
        let Ok(author_sig_arr): std::result::Result<[u8; 64], _> =
            synced.author_sig.as_slice().try_into()
        else {
            warn!("Rejecting SyncedChatMessage with invalid author_sig length");
            return;
        };

        let w_aad = wrap_aad(
            &self.mesh_id,
            &synced.msg_id,
            &synced.sender_pub_key,
            &self.our_pub_key,
        );
        let Ok(mut dek_vec) = crypto::decrypt_for_aad(
            &self.x25519_secret,
            wrap_info(),
            &w_aad,
            &synced.wrapped_dek,
        ) else {
            warn!("Failed to unwrap DEK for SyncedChatMessage");
            return;
        };
        if dek_vec.len() != 32 {
            dek_vec.zeroize();
            return;
        }
        let mut dek = Zeroizing::new([0u8; 32]);
        dek.copy_from_slice(&dek_vec);
        dek_vec.zeroize();

        let aad = content_aad(
            &self.mesh_id,
            &synced.msg_id,
            &synced.sender_pub_key,
            &synced.channel,
            synced.timestamp_ms,
        );
        let Ok(plaintext) = crypto::aead_decrypt(&dek, &synced.nonce, &aad, &synced.ciphertext)
        else {
            warn!("Failed to decrypt SyncedChatMessage ciphertext");
            return;
        };
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return;
        }

        // Verify original author's signature — prevents syncing peers from forging or modifying history!
        let author_bytes = author_signing_bytes(
            &self.mesh_id,
            &synced.msg_id,
            &synced.sender_pub_key,
            &synced.channel,
            synced.timestamp_ms,
            &plaintext,
        );
        if !crypto::verify(&synced.sender_pub_key, &author_bytes, &author_sig_arr) {
            warn!("Rejecting forged or tampered SyncedChatMessage (invalid author_sig)");
            return;
        }

        let sender_node_id = if synced.sender_pub_key == self.our_pub_key {
            Some(self.our_node_id)
        } else {
            self.resolve_node_id(&synced.sender_pub_key).await
        };
        self.record_seen(synced.sender_pub_key, synced.msg_id);

        let decrypted = DecryptedChatMessage {
            msg_id: synced.msg_id,
            sender_pub_key: synced.sender_pub_key,
            sender_node_id,
            channel: synced.channel.clone(),
            timestamp_ms: synced.timestamp_ms,
            plaintext: plaintext.clone(),
            author_sig: Some(author_sig_arr),
        };
        if !self.history.append(decrypted) {
            return;
        }

        let _ = self.event_tx.send(MeshEvent::ChatMessageReceived {
            msg_id: synced.msg_id,
            sender_pub_key: synced.sender_pub_key,
            sender_node_id,
            channel: synced.channel.clone(),
            plaintext,
            timestamp_ms: synced.timestamp_ms,
            author_sig: author_sig_arr,
        });
    }

    async fn handle_sync_request(
        &mut self,
        sender: NodeId,
        after_ms: u64,
        limit: u16,
        requester_pub_key: [u8; 32],
    ) {
        if sender.as_bytes() != &requester_pub_key {
            warn!("Ignoring SyncRequest from {sender} with mismatched requester_pub_key");
            return;
        }

        // Per-peer rate limit (bounded map).
        let now = Instant::now();
        if !self.sync_cooldown.is_zero() {
            if let Some(prev) = self.last_sync_request.get(&sender) {
                if now.duration_since(*prev) < self.sync_cooldown {
                    debug!("Rate-limiting SyncRequest from {sender}");
                    return;
                }
            }
            if self.last_sync_request.len() >= MAX_SYNC_PEERS
                && !self.last_sync_request.contains_key(&sender)
            {
                let cooldown = self.sync_cooldown;
                self.last_sync_request
                    .retain(|_, t| now.duration_since(*t) < cooldown);
                if self.last_sync_request.len() >= MAX_SYNC_PEERS {
                    if let Some(oldest_peer) = self
                        .last_sync_request
                        .iter()
                        .min_by_key(|(_, t)| **t)
                        .map(|(k, _)| *k)
                    {
                        self.last_sync_request.remove(&oldest_peer);
                    }
                }
            }
            self.last_sync_request.insert(sender, now);
        }

        // Verify requester is a known, non-revoked member before doing any crypto.
        let Some(node_id) = self.resolve_node_id(&requester_pub_key).await else {
            warn!("Ignoring SyncRequest from unknown requester {sender}");
            return;
        };
        if self.is_revoked(requester_pub_key).await {
            warn!("Ignoring SyncRequest from revoked member {node_id}");
            return;
        }
        let Ok(recipient_x25519) = crypto::pub_key_to_x25519(&requester_pub_key) else {
            warn!("Ignoring SyncRequest with invalid public key from {node_id}");
            return;
        };

        let effective_limit = (limit as usize).clamp(1, MAX_SYNC_MESSAGES);
        let (page, has_more, next_after_ms) = self.history.after_paginated(
            after_ms,
            effective_limit,
            MAX_SYNC_RESPONSE_BYTES,
            |m| {
                matches!(m.channel, Channel::Broadcast | Channel::Room(_))
                    && m.author_sig.is_some()
            },
        );
        if page.is_empty() {
            return;
        }

        let mut synced_messages = Vec::with_capacity(page.len());
        for msg in page {
            let Some(author_sig) = msg.author_sig else {
                continue;
            };
            let mut dek = Zeroizing::new([0u8; 32]);
            rand::rngs::OsRng.fill_bytes(&mut *dek);
            let mut nonce = [0u8; 12];
            rand::rngs::OsRng.fill_bytes(&mut nonce);

            let aad = content_aad(
                &self.mesh_id,
                &msg.msg_id,
                &msg.sender_pub_key,
                &msg.channel,
                msg.timestamp_ms,
            );
            let Ok(ciphertext) = crypto::aead_encrypt(&dek, &nonce, &aad, &msg.plaintext) else {
                warn!("Failed to encrypt synced message content for {node_id}");
                return;
            };
            let w_aad = wrap_aad(
                &self.mesh_id,
                &msg.msg_id,
                &msg.sender_pub_key,
                &requester_pub_key,
            );
            let Ok(wrapped_dek) =
                crypto::encrypt_for_aad(&recipient_x25519, wrap_info(), &w_aad, &*dek)
            else {
                warn!("Failed to wrap synced message DEK for {node_id}");
                return;
            };

            synced_messages.push(SyncedChatMessage {
                msg_id: msg.msg_id,
                sender_pub_key: msg.sender_pub_key,
                channel: msg.channel.clone(),
                timestamp_ms: msg.timestamp_ms,
                nonce,
                ciphertext,
                wrapped_dek,
                author_sig: author_sig.to_vec(),
            });
        }

        let wire_msg = ChatWireMessage::SyncResponse {
            messages: synced_messages,
            has_more,
            next_after_ms,
        };
        let Ok(payload) = encode_wire_payload(&wire_msg) else {
            warn!("Failed to encode SyncResponse for {node_id}");
            return;
        };

        let (reply_tx, _) = oneshot::channel();
        let _ = self
            .plumtree_cmd_tx
            .send(PlumtreeCommand::Send {
                target: node_id,
                payload,
                reply: reply_tx,
            })
            .await;
    }

    async fn is_revoked(&self, pub_key: [u8; 32]) -> bool {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .membership_query_tx
            .send(MembershipQuery::CheckRevocation {
                pub_key,
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            return false;
        }
        reply_rx.await.unwrap_or(false)
    }

    async fn resolve_node_id(&self, pub_key: &[u8; 32]) -> Option<NodeId> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.membership_query_tx
            .send(MembershipQuery::GetAllPubKeys { reply: reply_tx })
            .await
            .ok()?;

        let pub_keys = reply_rx.await.ok()?;
        pub_keys
            .iter()
            .find(|(_, pk)| pk == pub_key)
            .map(|(id, _)| *id)
    }

    async fn get_all_pub_keys(&self) -> Result<Vec<(NodeId, [u8; 32])>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.membership_query_tx
            .send(MembershipQuery::GetAllPubKeys { reply: reply_tx })
            .await
            .map_err(|_| MeshError::ActorStopped)?;
        reply_rx.await.map_err(|_| MeshError::ActorStopped)
    }

    async fn get_pub_key(&self, node_id: NodeId) -> Result<Option<[u8; 32]>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.membership_query_tx
            .send(MembershipQuery::GetPubKey {
                node_id,
                reply: reply_tx,
            })
            .await
            .map_err(|_| MeshError::ActorStopped)?;
        reply_rx.await.map_err(|_| MeshError::ActorStopped)
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node_id_for(kp: &Keypair) -> NodeId {
        NodeId(iroh::EndpointId::from_bytes(&kp.pub_key_bytes()).expect("valid ed25519 pubkey"))
    }

    fn sign_history_record(
        mesh_id: [u8; 32],
        kp: &Keypair,
        msg_id: [u8; 16],
        channel: Channel,
        timestamp_ms: u64,
        plaintext: &[u8],
    ) -> DecryptedChatMessage {
        let pub_key = kp.pub_key_bytes();
        let author_bytes =
            author_signing_bytes(&mesh_id, &msg_id, &pub_key, &channel, timestamp_ms, plaintext);
        let sig = kp.sign(&author_bytes);
        DecryptedChatMessage {
            msg_id,
            sender_pub_key: pub_key,
            sender_node_id: Some(node_id_for(kp)),
            channel,
            timestamp_ms,
            plaintext: plaintext.to_vec(),
            author_sig: Some(sig),
        }
    }

    fn build_valid_chat(
        mesh_id: [u8; 32],
        sender_kp: &Keypair,
        recipient_pub: [u8; 32],
        channel: Channel,
        timestamp_ms: u64,
        plaintext: &[u8],
    ) -> ChatMessage {
        let mut msg_id = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut msg_id);
        let mut dek = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *dek);
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);

        let sender_pub = sender_kp.pub_key_bytes();
        let aad = content_aad(&mesh_id, &msg_id, &sender_pub, &channel, timestamp_ms);
        let ciphertext = crypto::aead_encrypt(&dek, &nonce, &aad, plaintext).unwrap();
        let w_aad = wrap_aad(&mesh_id, &msg_id, &sender_pub, &recipient_pub);
        let rx_pub = crypto::pub_key_to_x25519(&recipient_pub).unwrap();
        let wrapped_dek = crypto::encrypt_for_aad(&rx_pub, wrap_info(), &w_aad, &*dek).unwrap();

        let author_bytes =
            author_signing_bytes(&mesh_id, &msg_id, &sender_pub, &channel, timestamp_ms, plaintext);
        let author_sig = sender_kp.sign(&author_bytes);
        let env_bytes = envelope_signing_bytes(
            &mesh_id,
            &msg_id,
            &sender_pub,
            &channel,
            timestamp_ms,
            &nonce,
            &ciphertext,
            &author_sig,
        );
        let envelope_sig = sender_kp.sign(&env_bytes);

        ChatMessage {
            msg_id,
            sender_pub_key: sender_pub,
            channel,
            timestamp_ms,
            nonce,
            ciphertext,
            wrapped_keys: vec![WrappedKey {
                recipient_pub_key: recipient_pub,
                wrapped_dek,
            }],
            author_sig: author_sig.to_vec(),
            envelope_sig: envelope_sig.to_vec(),
        }
    }

    #[tokio::test]
    async fn handle_sync_request_excludes_direct_messages_unsigned_and_handles_invalid_keys() {
        let mesh_id = [7u8; 32];
        let our_kp = Keypair::generate();
        let our_id = node_id_for(&our_kp);
        let requester_kp = Keypair::generate();
        let requester_pub = requester_kp.pub_key_bytes();
        let requester_id = node_id_for(&requester_kp);
        let third_party = NodeId::random();

        let (plumtree_tx, mut plumtree_rx) = mpsc::channel::<PlumtreeCommand>(16);
        let (membership_tx, mut membership_rx) = mpsc::channel::<MembershipQuery>(16);
        let (event_tx, _) = broadcast::channel(16);
        let (_direct_tx, direct_rx) = mpsc::channel(16);
        let (_cmd_tx, cmd_rx) = mpsc::channel(16);
        let shutdown = CancellationToken::new();

        let membership_task = tokio::spawn(async move {
            while let Some(q) = membership_rx.recv().await {
                match q {
                    MembershipQuery::GetAllPubKeys { reply } => {
                        let _ = reply.send(vec![(requester_id, requester_pub)]);
                    }
                    MembershipQuery::CheckRevocation { reply, .. } => {
                        let _ = reply.send(false);
                    }
                    _ => {}
                }
            }
        });

        let mut actor = ChatActor::new(
            our_id,
            mesh_id,
            our_kp.clone(),
            plumtree_tx,
            membership_tx,
            event_tx,
            direct_rx,
            cmd_rx,
            shutdown,
        );

        // Seed history with 1 signed broadcast, 1 signed room, 1 unsigned legacy broadcast, and 2 private DMs.
        actor.history.append(sign_history_record(
            mesh_id,
            &our_kp,
            [1u8; 16],
            Channel::Broadcast,
            100,
            b"public broadcast",
        ));
        actor.history.append(sign_history_record(
            mesh_id,
            &our_kp,
            [2u8; 16],
            Channel::Room("ops".into()),
            150,
            b"room ops alert",
        ));
        actor.history.append(DecryptedChatMessage {
            msg_id: [3u8; 16],
            sender_pub_key: our_kp.pub_key_bytes(),
            sender_node_id: Some(our_id),
            channel: Channel::Broadcast,
            timestamp_ms: 175,
            plaintext: b"unsigned legacy".to_vec(),
            author_sig: None,
        });
        actor.history.append(sign_history_record(
            mesh_id,
            &our_kp,
            [4u8; 16],
            Channel::Direct(third_party),
            200,
            b"top secret DM to third party",
        ));
        actor.history.append(DecryptedChatMessage {
            msg_id: [5u8; 16],
            sender_pub_key: *third_party.as_bytes(),
            sender_node_id: Some(third_party),
            channel: Channel::Direct(our_id),
            timestamp_ms: 300,
            plaintext: b"private DM from third party".to_vec(),
            author_sig: Some([0xBB; 64]),
        });

        // 1. Invalid key ([0xFF; 32]) must return cleanly without panicking or sending.
        actor
            .handle_sync_request(third_party, 0, 50, [0xFF; 32])
            .await;
        assert!(plumtree_rx.try_recv().is_err());

        // 2. Valid member sync request must ONLY return the signed Broadcast + Room messages.
        actor
            .handle_sync_request(requester_id, 0, 50, requester_pub)
            .await;
        let cmd = plumtree_rx.recv().await.expect("expected SyncResponse send");
        let payload = match cmd {
            PlumtreeCommand::Send { target, payload, .. } => {
                assert_eq!(target, requester_id);
                payload
            }
            _ => panic!("expected PlumtreeCommand::Send"),
        };

        let wire = parse_wire_payload(&payload).expect("valid wire payload");
        let (messages, has_more, next_after_ms) = match wire {
            ChatWireMessage::SyncResponse {
                messages,
                has_more,
                next_after_ms,
            } => (messages, has_more, next_after_ms),
            _ => panic!("expected SyncResponse"),
        };
        assert_eq!(
            messages.len(),
            2,
            "Only signed Broadcast and Room messages may be returned in SyncResponse"
        );
        assert!(!has_more);
        assert_eq!(next_after_ms, 150);
        assert_eq!(messages[0].channel, Channel::Broadcast);
        assert_eq!(messages[1].channel, Channel::Room("ops".into()));

        // Verify requester can unwrap DEK, decrypt with header AAD, and verify original author_sig.
        for (synced, expected) in messages
            .iter()
            .zip([b"public broadcast".as_slice(), b"room ops alert".as_slice()])
        {
            let w_aad = wrap_aad(&mesh_id, &synced.msg_id, &synced.sender_pub_key, &requester_pub);
            let dek_vec = crypto::decrypt_for_aad(
                &requester_kp.x25519_secret(),
                wrap_info(),
                &w_aad,
                &synced.wrapped_dek,
            )
            .unwrap();
            let dek: [u8; 32] = dek_vec.try_into().unwrap();
            let c_aad = content_aad(
                &mesh_id,
                &synced.msg_id,
                &synced.sender_pub_key,
                &synced.channel,
                synced.timestamp_ms,
            );
            let pt = crypto::aead_decrypt(&dek, &synced.nonce, &c_aad, &synced.ciphertext).unwrap();
            assert_eq!(pt, expected);
            let sig: [u8; 64] = synced.author_sig.as_slice().try_into().unwrap();
            let ab = author_signing_bytes(
                &mesh_id,
                &synced.msg_id,
                &synced.sender_pub_key,
                &synced.channel,
                synced.timestamp_ms,
                &pt,
            );
            assert!(crypto::verify(&synced.sender_pub_key, &ab, &sig));
        }

        drop(actor);
        let _ = membership_task.await;
    }

    #[tokio::test]
    async fn handle_direct_routes_non_chat_and_rejects_spoofed_sync_request() {
        let mesh_id = [8u8; 32];
        let our_kp = Keypair::generate();
        let our_id = node_id_for(&our_kp);
        let peer_a = NodeId::random();
        let peer_b = NodeId::random();

        let (plumtree_tx, mut plumtree_rx) = mpsc::channel::<PlumtreeCommand>(16);
        let (membership_tx, mut membership_rx) = mpsc::channel::<MembershipQuery>(16);
        let (event_tx, mut event_rx) = broadcast::channel(16);
        let (_direct_tx, direct_rx) = mpsc::channel(16);
        let (_cmd_tx, cmd_rx) = mpsc::channel(16);
        let shutdown = CancellationToken::new();

        let membership_task = tokio::spawn(async move {
            while let Some(q) = membership_rx.recv().await {
                match q {
                    MembershipQuery::GetAllPubKeys { reply } => {
                        let _ = reply.send(vec![
                            (peer_a, *peer_a.as_bytes()),
                            (peer_b, *peer_b.as_bytes()),
                        ]);
                    }
                    MembershipQuery::CheckRevocation { reply, .. } => {
                        let _ = reply.send(false);
                    }
                    _ => {}
                }
            }
        });

        let mut actor = ChatActor::new(
            our_id,
            mesh_id,
            our_kp,
            plumtree_tx,
            membership_tx,
            event_tx,
            direct_rx,
            cmd_rx,
            shutdown,
        );

        // 1. Non-chat payload emits MeshEvent::DirectMessageReceived.
        actor
            .handle_direct(peer_a, b"raw-app-payload".to_vec())
            .await;
        match event_rx.try_recv().unwrap() {
            MeshEvent::DirectMessageReceived { from, payload } => {
                assert_eq!(from, peer_a);
                assert_eq!(payload, b"raw-app-payload");
            }
            other => panic!("expected DirectMessageReceived, got {other:?}"),
        }

        // 2. SyncRequest where authenticated sender != requester_pub_key must be ignored.
        let spoofed_sync = encode_wire_payload(&ChatWireMessage::SyncRequest {
            after_ms: 0,
            limit: 50,
            requester_pub_key: *peer_b.as_bytes(),
            target_node_id: our_id,
        })
        .unwrap();
        actor.handle_direct(peer_a, spoofed_sync).await;
        assert!(plumtree_rx.try_recv().is_err());

        drop(actor);
        let _ = membership_task.await;
    }

    #[tokio::test]
    async fn incoming_chat_enforces_signatures_aad_channel_skew_revocation_and_dedup() {
        let mesh_id = [9u8; 32];
        let our_kp = Keypair::generate();
        let our_id = node_id_for(&our_kp);
        let our_pub = our_kp.pub_key_bytes();

        let alice_kp = Keypair::generate();
        let alice_id = node_id_for(&alice_kp);
        let alice_pub = alice_kp.pub_key_bytes();

        let mallory_kp = Keypair::generate();
        let mallory_id = node_id_for(&mallory_kp);
        let mallory_pub = mallory_kp.pub_key_bytes();

        let revoked_kp = Keypair::generate();
        let revoked_id = node_id_for(&revoked_kp);
        let revoked_pub = revoked_kp.pub_key_bytes();

        let (plumtree_tx, _plumtree_rx) = mpsc::channel::<PlumtreeCommand>(16);
        let (membership_tx, mut membership_rx) = mpsc::channel::<MembershipQuery>(32);
        let (event_tx, mut event_rx) = broadcast::channel(32);
        let (_direct_tx, direct_rx) = mpsc::channel(16);
        let (_cmd_tx, cmd_rx) = mpsc::channel(16);
        let shutdown = CancellationToken::new();

        let membership_task = tokio::spawn(async move {
            while let Some(q) = membership_rx.recv().await {
                match q {
                    MembershipQuery::GetAllPubKeys { reply } => {
                        let _ = reply.send(vec![
                            (alice_id, alice_pub),
                            (mallory_id, mallory_pub),
                        ]);
                    }
                    MembershipQuery::CheckRevocation { pub_key, reply } => {
                        let _ = reply.send(pub_key == revoked_pub);
                    }
                    _ => {}
                }
            }
        });

        let mut actor = ChatActor::new(
            our_id,
            mesh_id,
            our_kp,
            plumtree_tx,
            membership_tx,
            event_tx,
            direct_rx,
            cmd_rx,
            shutdown,
        );

        let now = now_ms();

        // 1. Valid broadcast from Alice succeeds once; replay is deduplicated.
        let valid = build_valid_chat(
            mesh_id,
            &alice_kp,
            our_pub,
            Channel::Broadcast,
            now,
            b"authentic hello",
        );
        actor.process_incoming_chat(&valid, None).await;
        actor.process_incoming_chat(&valid, None).await; // exact replay
        match event_rx.try_recv().unwrap() {
            MeshEvent::ChatMessageReceived {
                msg_id,
                sender_pub_key,
                plaintext,
                ..
            } => {
                assert_eq!(msg_id, valid.msg_id);
                assert_eq!(sender_pub_key, alice_pub);
                assert_eq!(plaintext, b"authentic hello");
            }
            other => panic!("expected ChatMessageReceived, got {other:?}"),
        }
        assert!(event_rx.try_recv().is_err(), "replay must not re-emit");
        assert_eq!(actor.history.len(), 1, "replay must not duplicate history");

        // 2. Impersonation: Mallory signs message but claims sender_pub_key = alice_pub.
        let mut impersonated = build_valid_chat(
            mesh_id,
            &mallory_kp,
            our_pub,
            Channel::Broadcast,
            now,
            b"i am alice",
        );
        impersonated.sender_pub_key = alice_pub;
        actor.process_incoming_chat(&impersonated, None).await;
        assert!(event_rx.try_recv().is_err(), "impersonation must be rejected");

        // 3. Tampered channel (Broadcast -> Room and Broadcast -> Direct).
        let base = build_valid_chat(
            mesh_id,
            &alice_kp,
            our_pub,
            Channel::Broadcast,
            now,
            b"channel test",
        );
        let mut tampered_chan = base.clone();
        tampered_chan.channel = Channel::Room("evil".into());
        actor.process_incoming_chat(&tampered_chan, None).await;
        assert!(event_rx.try_recv().is_err(), "tampered channel must fail");

        let mut tampered_dm = base.clone();
        tampered_dm.channel = Channel::Direct(our_id);
        actor.process_incoming_chat(&tampered_dm, Some(alice_id)).await;
        assert!(event_rx.try_recv().is_err(), "Broadcast->Direct tamper must fail");

        // 4. Tampered timestamp_ms.
        let mut tampered_ts = base.clone();
        tampered_ts.timestamp_ms = now.saturating_sub(1);
        actor.process_incoming_chat(&tampered_ts, None).await;
        assert!(event_rx.try_recv().is_err(), "tampered timestamp must fail");

        // 5. Tampered ciphertext.
        let mut tampered_ct = base.clone();
        tampered_ct.ciphertext[0] ^= 0xFF;
        actor.process_incoming_chat(&tampered_ct, None).await;
        assert!(event_rx.try_recv().is_err(), "tampered ciphertext must fail");

        // 6. Valid envelope_sig but forged author_sig (bad author_sig over different plaintext).
        let mut bad_author = build_valid_chat(
            mesh_id,
            &alice_kp,
            our_pub,
            Channel::Broadcast,
            now,
            b"real text",
        );
        let wrong_author_bytes = author_signing_bytes(
            &mesh_id,
            &bad_author.msg_id,
            &alice_pub,
            &Channel::Broadcast,
            now,
            b"different text",
        );
        let wrong_author_sig = alice_kp.sign(&wrong_author_bytes);
        bad_author.author_sig = wrong_author_sig.to_vec();
        let re_env = envelope_signing_bytes(
            &mesh_id,
            &bad_author.msg_id,
            &alice_pub,
            &Channel::Broadcast,
            now,
            &bad_author.nonce,
            &bad_author.ciphertext,
            &bad_author.author_sig,
        );
        bad_author.envelope_sig = alice_kp.sign(&re_env).to_vec();
        actor.process_incoming_chat(&bad_author, None).await;
        assert!(
            event_rx.try_recv().is_err(),
            "mismatched author_sig must be rejected even with valid envelope_sig"
        );

        // 7. Future timestamp (>5 min skew) rejected even when validly signed.
        let future_msg = build_valid_chat(
            mesh_id,
            &alice_kp,
            our_pub,
            Channel::Broadcast,
            now + MAX_FUTURE_SKEW_MS + 60_000,
            b"from the future",
        );
        actor.process_incoming_chat(&future_msg, None).await;
        assert!(event_rx.try_recv().is_err(), "future timestamp must be rejected");

        // 8. DM cross-channel / wrong transport_sender checks.
        let dm = build_valid_chat(
            mesh_id,
            &alice_kp,
            our_pub,
            Channel::Direct(our_id),
            now,
            b"real dm",
        );
        // Arriving via broadcast (transport_sender = None) must be rejected.
        actor.process_incoming_chat(&dm, None).await;
        assert!(event_rx.try_recv().is_err(), "DM over broadcast must be rejected");
        // Arriving via wrong transport_sender (mallory forwarding Alice's DM) must be rejected.
        actor.process_incoming_chat(&dm, Some(mallory_id)).await;
        assert!(
            event_rx.try_recv().is_err(),
            "DM with mismatched transport_sender must be rejected"
        );
        // Arriving directly from Alice succeeds.
        actor.process_incoming_chat(&dm, Some(alice_id)).await;
        assert!(matches!(
            event_rx.try_recv().unwrap(),
            MeshEvent::ChatMessageReceived {
                channel: Channel::Direct(_),
                ..
            }
        ));

        // 9. Revoked sender's live broadcast and DM are rejected.
        let revoked_bcast = build_valid_chat(
            mesh_id,
            &revoked_kp,
            our_pub,
            Channel::Broadcast,
            now,
            b"revoked broadcast",
        );
        actor.process_incoming_chat(&revoked_bcast, None).await;
        assert!(event_rx.try_recv().is_err(), "revoked broadcast must be rejected");

        let revoked_dm = build_valid_chat(
            mesh_id,
            &revoked_kp,
            our_pub,
            Channel::Direct(our_id),
            now,
            b"revoked dm",
        );
        actor.process_incoming_chat(&revoked_dm, Some(revoked_id)).await;
        assert!(event_rx.try_recv().is_err(), "revoked DM must be rejected");

        drop(actor);
        let _ = membership_task.await;
    }

    #[tokio::test]
    async fn sync_rejects_forged_history_and_enforces_pagination_and_rate_limit() {
        let mesh_id = [10u8; 32];
        let alice_kp = Keypair::generate();
        let alice_id = node_id_for(&alice_kp);
        let alice_pub = alice_kp.pub_key_bytes();

        let syncer_kp = Keypair::generate();
        let syncer_id = node_id_for(&syncer_kp);

        let bob_kp = Keypair::generate();
        let bob_id = node_id_for(&bob_kp);
        let bob_pub = bob_kp.pub_key_bytes();

        let carol_kp = Keypair::generate();
        let carol_id = node_id_for(&carol_kp);
        let carol_pub = carol_kp.pub_key_bytes();

        // Setup Bob (receiver) to test process_synced_message against forged/tampered messages.
        let (bob_pt_tx, _bob_pt_rx) = mpsc::channel::<PlumtreeCommand>(16);
        let (bob_mem_tx, mut bob_mem_rx) = mpsc::channel::<MembershipQuery>(16);
        let (bob_ev_tx, mut bob_ev_rx) = broadcast::channel(16);
        let (_b_dir_tx, b_dir_rx) = mpsc::channel(16);
        let (_b_cmd_tx, b_cmd_rx) = mpsc::channel(16);
        let bob_mem_task = tokio::spawn(async move {
            while let Some(q) = bob_mem_rx.recv().await {
                match q {
                    MembershipQuery::GetAllPubKeys { reply } => {
                        let _ = reply.send(vec![(alice_id, alice_pub)]);
                    }
                    MembershipQuery::CheckRevocation { reply, .. } => {
                        let _ = reply.send(false);
                    }
                    _ => {}
                }
            }
        });
        let mut bob_actor = ChatActor::new(
            bob_id,
            mesh_id,
            bob_kp.clone(),
            bob_pt_tx,
            bob_mem_tx,
            bob_ev_tx,
            b_dir_rx,
            b_cmd_rx,
            CancellationToken::new(),
        );

        let now = now_ms();
        let orig_rec = sign_history_record(
            mesh_id,
            &alice_kp,
            [0x42; 16],
            Channel::Room("ops".into()),
            now,
            b"original alice message",
        );

        // Helper to wrap a SyncedChatMessage to Bob with arbitrary plaintext & author_sig.
        let make_synced = |msg_id: [u8; 16],
                           sender_pub: [u8; 32],
                           channel: Channel,
                           ts: u64,
                           plaintext: &[u8],
                           author_sig: Vec<u8>|
         -> SyncedChatMessage {
            let mut dek = Zeroizing::new([0u8; 32]);
            rand::rngs::OsRng.fill_bytes(&mut *dek);
            let mut nonce = [0u8; 12];
            rand::rngs::OsRng.fill_bytes(&mut nonce);
            let aad = content_aad(&mesh_id, &msg_id, &sender_pub, &channel, ts);
            let ciphertext = crypto::aead_encrypt(&dek, &nonce, &aad, plaintext).unwrap();
            let w_aad = wrap_aad(&mesh_id, &msg_id, &sender_pub, &bob_pub);
            let bob_x = crypto::pub_key_to_x25519(&bob_pub).unwrap();
            let wrapped_dek = crypto::encrypt_for_aad(&bob_x, wrap_info(), &w_aad, &*dek).unwrap();
            SyncedChatMessage {
                msg_id,
                sender_pub_key: sender_pub,
                channel,
                timestamp_ms: ts,
                nonce,
                ciphertext,
                wrapped_dek,
                author_sig,
            }
        };

        // 1. Tampered plaintext with original author_sig -> MUST be rejected!
        let tampered_synced = make_synced(
            orig_rec.msg_id,
            alice_pub,
            Channel::Room("ops".into()),
            now,
            b"MODIFIED BY EVIL SYNCER",
            orig_rec.author_sig.unwrap().to_vec(),
        );
        bob_actor.process_synced_message(&tampered_synced).await;
        assert!(
            bob_ev_rx.try_recv().is_err(),
            "modified synced message must fail author_sig verification"
        );

        // 2. Forged signature (signed by syncer, claiming sender = alice) -> MUST be rejected!
        let forged_bytes = author_signing_bytes(
            &mesh_id,
            &[0x43; 16],
            &alice_pub,
            &Channel::Broadcast,
            now,
            b"forged by syncer",
        );
        let forged_sig = syncer_kp.sign(&forged_bytes).to_vec();
        let forged_synced = make_synced(
            [0x43; 16],
            alice_pub,
            Channel::Broadcast,
            now,
            b"forged by syncer",
            forged_sig,
        );
        bob_actor.process_synced_message(&forged_synced).await;
        assert!(
            bob_ev_rx.try_recv().is_err(),
            "forged synced message must fail author_sig verification"
        );

        // 3. Channel::Direct inside SyncResponse -> MUST be rejected even with valid signature!
        let dm_rec = sign_history_record(
            mesh_id,
            &alice_kp,
            [0x44; 16],
            Channel::Direct(bob_id),
            now,
            b"dm in sync",
        );
        let dm_synced = make_synced(
            dm_rec.msg_id,
            alice_pub,
            Channel::Direct(bob_id),
            now,
            b"dm in sync",
            dm_rec.author_sig.unwrap().to_vec(),
        );
        bob_actor.process_synced_message(&dm_synced).await;
        assert!(
            bob_ev_rx.try_recv().is_err(),
            "Direct channel must be rejected in SyncResponse"
        );

        // 4. Authentic synced Room message succeeds!
        let valid_synced = make_synced(
            orig_rec.msg_id,
            alice_pub,
            Channel::Room("ops".into()),
            now,
            b"original alice message",
            orig_rec.author_sig.unwrap().to_vec(),
        );
        bob_actor.process_synced_message(&valid_synced).await;
        match bob_ev_rx.try_recv().unwrap() {
            MeshEvent::ChatMessageReceived {
                channel,
                plaintext,
                sender_pub_key,
                ..
            } => {
                assert_eq!(channel, Channel::Room("ops".into()));
                assert_eq!(plaintext, b"original alice message");
                assert_eq!(sender_pub_key, alice_pub);
            }
            other => panic!("expected ChatMessageReceived, got {other:?}"),
        }

        // 5. Pagination & rate-limiting on syncer actor.
        let (sync_pt_tx, mut sync_pt_rx) = mpsc::channel::<PlumtreeCommand>(16);
        let (sync_mem_tx, mut sync_mem_rx) = mpsc::channel::<MembershipQuery>(16);
        let (sync_ev_tx, _) = broadcast::channel(16);
        let (_s_dir_tx, s_dir_rx) = mpsc::channel(16);
        let (_s_cmd_tx, s_cmd_rx) = mpsc::channel(16);
        let sync_mem_task = tokio::spawn(async move {
            while let Some(q) = sync_mem_rx.recv().await {
                match q {
                    MembershipQuery::GetAllPubKeys { reply } => {
                        let _ = reply.send(vec![(bob_id, bob_pub), (carol_id, carol_pub)]);
                    }
                    MembershipQuery::CheckRevocation { reply, .. } => {
                        let _ = reply.send(false);
                    }
                    _ => {}
                }
            }
        });
        let mut syncer = ChatActor::new(
            syncer_id,
            mesh_id,
            syncer_kp.clone(),
            sync_pt_tx,
            sync_mem_tx,
            sync_ev_tx,
            s_dir_rx,
            s_cmd_rx,
            CancellationToken::new(),
        )
        .with_sync_cooldown(Duration::from_secs(10));

        for i in 1u8..=5 {
            syncer.history.append(sign_history_record(
                mesh_id,
                &syncer_kp,
                [i; 16],
                Channel::Broadcast,
                (i as u64) * 1000,
                format!("msg {i}").as_bytes(),
            ));
        }

        // Bob requests page 1 with limit=2 -> succeeds with 2 messages, has_more=true, next_after_ms=2000.
        syncer.handle_sync_request(bob_id, 0, 2, bob_pub).await;
        let cmd = sync_pt_rx.try_recv().expect("page 1 must be sent");
        let payload = match cmd {
            PlumtreeCommand::Send { payload, .. } => payload,
            _ => panic!("expected Send"),
        };
        match parse_wire_payload(&payload).unwrap() {
            ChatWireMessage::SyncResponse {
                messages,
                has_more,
                next_after_ms,
            } => {
                assert_eq!(messages.len(), 2);
                assert!(has_more);
                assert_eq!(next_after_ms, 2000);
            }
            other => panic!("expected SyncResponse, got {other:?}"),
        }

        // Immediate second request from Bob is rate-limited!
        syncer.handle_sync_request(bob_id, 2000, 2, bob_pub).await;
        assert!(
            sync_pt_rx.try_recv().is_err(),
            "immediate repeat SyncRequest from same peer must be rate-limited"
        );

        // Request from Carol (different peer) is NOT rate-limited!
        syncer.handle_sync_request(carol_id, 2000, 2, carol_pub).await;
        let cmd2 = sync_pt_rx
            .try_recv()
            .expect("different peer must not be rate-limited");
        let payload2 = match cmd2 {
            PlumtreeCommand::Send { payload, .. } => payload,
            _ => panic!("expected Send"),
        };
        match parse_wire_payload(&payload2).unwrap() {
            ChatWireMessage::SyncResponse {
                messages,
                has_more,
                next_after_ms,
            } => {
                assert_eq!(messages.len(), 2);
                assert!(has_more);
                assert_eq!(next_after_ms, 4000);
            }
            other => panic!("expected SyncResponse, got {other:?}"),
        }

        drop(syncer);
        drop(bob_actor);
        let _ = sync_mem_task.await;
        let _ = bob_mem_task.await;
    }

    #[tokio::test]
    async fn send_rejects_oversized_plaintext_and_invalid_room_name() {
        let kp = Keypair::generate();
        let id = node_id_for(&kp);
        let (pt_tx, _pt_rx) = mpsc::channel(8);
        let (mem_tx, _mem_rx) = mpsc::channel(8);
        let (ev_tx, _) = broadcast::channel(8);
        let (_dir_tx, dir_rx) = mpsc::channel(8);
        let (_cmd_tx, cmd_rx) = mpsc::channel(8);

        let mut actor = ChatActor::new(
            id,
            [1u8; 32],
            kp,
            pt_tx,
            mem_tx,
            ev_tx,
            dir_rx,
            cmd_rx,
            CancellationToken::new(),
        );

        let too_big = vec![b'x'; MAX_PLAINTEXT_LEN + 1];
        assert!(matches!(
            actor.send_group(Channel::Broadcast, too_big.clone()).await,
            Err(MeshError::InvalidInput(_))
        ));
        assert!(matches!(
            actor.send_direct(NodeId::random(), too_big).await,
            Err(MeshError::InvalidInput(_))
        ));

        let (tx, rx) = oneshot::channel();
        actor
            .handle_command(ChatCommand::SendRoom {
                room: "".into(),
                plaintext: b"hi".to_vec(),
                reply: tx,
            })
            .await;
        assert!(matches!(rx.await.unwrap(), Err(MeshError::InvalidInput(_))));

        let (tx, rx) = oneshot::channel();
        actor
            .handle_command(ChatCommand::SendRoom {
                room: "a".repeat(65),
                plaintext: b"hi".to_vec(),
                reply: tx,
            })
            .await;
        assert!(matches!(rx.await.unwrap(), Err(MeshError::InvalidInput(_))));
    }

    #[tokio::test]
    async fn dm_sends_delivery_ack_and_receiver_emits_message_delivered() {
        let mesh_id = [0x42u8; 32];
        let alice_kp = Keypair::generate();
        let bob_kp = Keypair::generate();
        let alice_id = node_id_for(&alice_kp);
        let bob_id = node_id_for(&bob_kp);
        let alice_pub = alice_kp.pub_key_bytes();
        let bob_pub = bob_kp.pub_key_bytes();

        let (bob_pt_tx, mut bob_pt_rx) = mpsc::channel(8);
        let (bob_mem_tx, mut bob_mem_rx) = mpsc::channel(8);
        let (bob_ev_tx, mut bob_ev_rx) = broadcast::channel(16);
        let (_b_dir_tx, b_dir_rx) = mpsc::channel(8);
        let (_b_cmd_tx, b_cmd_rx) = mpsc::channel(8);

        let bob_mem_task = tokio::spawn(async move {
            while let Some(q) = bob_mem_rx.recv().await {
                match q {
                    MembershipQuery::CheckRevocation { reply, .. } => {
                        let _ = reply.send(false);
                    }
                    MembershipQuery::GetAllPubKeys { reply } => {
                        let _ = reply.send(vec![(alice_id, alice_pub)]);
                    }
                    _ => {}
                }
            }
        });

        let mut bob_actor = ChatActor::new(
            bob_id,
            mesh_id,
            bob_kp.clone(),
            bob_pt_tx,
            bob_mem_tx,
            bob_ev_tx,
            b_dir_rx,
            b_cmd_rx,
            CancellationToken::new(),
        );

        let dm = build_valid_chat(
            mesh_id,
            &alice_kp,
            bob_pub,
            Channel::Direct(bob_id),
            now_ms(),
            b"secret dm",
        );
        let expected_msg_id = dm.msg_id;
        let wire = encode_wire_payload(&ChatWireMessage::Chat(dm)).unwrap();

        // Bob receives the DM over direct transport -> emits ChatMessageReceived AND sends DeliveryAck.
        bob_actor.handle_direct(alice_id, wire).await;
        match bob_ev_rx.try_recv().expect("Bob must emit ChatMessageReceived") {
            MeshEvent::ChatMessageReceived { msg_id, .. } => assert_eq!(msg_id, expected_msg_id),
            other => panic!("unexpected event: {other:?}"),
        }

        let ack_payload = match bob_pt_rx.try_recv().expect("Bob must send DeliveryAck") {
            PlumtreeCommand::Send { target, payload, .. } => {
                assert_eq!(target, alice_id);
                payload
            }
            _ => panic!("DeliveryAck must be sent via PlumtreeCommand::Send"),
        };
        assert_eq!(
            bob_actor.history.after(0).len(),
            1,
            "DeliveryAck must not add an extra ChatHistory record"
        );

        // Alice receives DeliveryAck -> emits MeshEvent::MessageDelivered and keeps history empty.
        let (alice_pt_tx, _alice_pt_rx) = mpsc::channel(8);
        let (alice_mem_tx, mut alice_mem_rx) = mpsc::channel(8);
        let (alice_ev_tx, mut alice_ev_rx) = broadcast::channel(16);
        let (_a_dir_tx, a_dir_rx) = mpsc::channel(8);
        let (_a_cmd_tx, a_cmd_rx) = mpsc::channel(8);
        let alice_mem_task = tokio::spawn(async move {
            while let Some(q) = alice_mem_rx.recv().await {
                if let MembershipQuery::CheckRevocation { reply, .. } = q {
                    let _ = reply.send(false);
                }
            }
        });

        let mut alice_actor = ChatActor::new(
            alice_id,
            mesh_id,
            alice_kp,
            alice_pt_tx,
            alice_mem_tx,
            alice_ev_tx,
            a_dir_rx,
            a_cmd_rx,
            CancellationToken::new(),
        );
        alice_actor.handle_direct(bob_id, ack_payload).await;
        match alice_ev_rx.try_recv().expect("Alice must emit MessageDelivered") {
            MeshEvent::MessageDelivered { peer, msg_id } => {
                assert_eq!(peer, bob_id);
                assert_eq!(msg_id, expected_msg_id);
            }
            other => panic!("unexpected event: {other:?}"),
        }
        assert!(alice_actor.history.after(0).is_empty());

        drop(bob_actor);
        drop(alice_actor);
        let _ = bob_mem_task.await;
        let _ = alice_mem_task.await;
    }

    #[tokio::test]
    async fn typing_enforces_tx_rx_rate_limits_channel_scope_and_revocation() {
        let mesh_id = [0x99u8; 32];
        let alice_kp = Keypair::generate();
        let bob_kp = Keypair::generate();
        let revoked_kp = Keypair::generate();
        let alice_id = node_id_for(&alice_kp);
        let bob_id = node_id_for(&bob_kp);
        let revoked_id = node_id_for(&revoked_kp);
        let revoked_pub = revoked_kp.pub_key_bytes();

        let (pt_tx, mut pt_rx) = mpsc::channel(16);
        let (mem_tx, mut mem_rx) = mpsc::channel(16);
        let (ev_tx, mut ev_rx) = broadcast::channel(16);
        let (_dir_tx, dir_rx) = mpsc::channel(8);
        let (_cmd_tx, cmd_rx) = mpsc::channel(8);

        let mem_task = tokio::spawn(async move {
            while let Some(q) = mem_rx.recv().await {
                if let MembershipQuery::CheckRevocation { pub_key, reply } = q {
                    let _ = reply.send(pub_key == revoked_pub);
                }
            }
        });

        let mut actor = ChatActor::new(
            alice_id,
            mesh_id,
            alice_kp,
            pt_tx,
            mem_tx,
            ev_tx,
            dir_rx,
            cmd_rx,
            CancellationToken::new(),
        );

        // TX: Broadcast typing sends once, immediate 2nd call on same channel is rate-limited,
        // different channel (Direct) succeeds immediately.
        actor.send_typing(Channel::Broadcast).await;
        assert!(matches!(pt_rx.try_recv(), Ok(PlumtreeCommand::Broadcast { .. })));
        actor.send_typing(Channel::Broadcast).await;
        assert!(pt_rx.try_recv().is_err(), "2nd immediate broadcast typing must be dropped");

        actor.send_typing(Channel::Direct(bob_id)).await;
        assert!(matches!(
            pt_rx.try_recv(),
            Ok(PlumtreeCommand::Send { target, .. }) if target == bob_id
        ));

        // RX: Direct typing over broadcast must be rejected.
        let spoofed_direct =
            encode_wire_payload(&ChatWireMessage::Typing { channel: Channel::Direct(alice_id) })
                .unwrap();
        actor.handle_broadcast(bob_id, spoofed_direct).await;
        assert!(ev_rx.try_recv().is_err());

        // RX: Broadcast typing from revoked peer must be rejected.
        let broadcast_typing =
            encode_wire_payload(&ChatWireMessage::Typing { channel: Channel::Broadcast }).unwrap();
        actor.handle_broadcast(revoked_id, broadcast_typing.clone()).await;
        assert!(ev_rx.try_recv().is_err());

        // RX: Valid broadcast typing from Bob emits once, immediate 2nd is rate-limited.
        actor.handle_broadcast(bob_id, broadcast_typing.clone()).await;
        match ev_rx.try_recv().expect("Bob typing must emit") {
            MeshEvent::PeerTyping { peer, channel } => {
                assert_eq!(peer, bob_id);
                assert_eq!(channel, Channel::Broadcast);
            }
            other => panic!("unexpected event: {other:?}"),
        }
        actor.handle_broadcast(bob_id, broadcast_typing).await;
        assert!(ev_rx.try_recv().is_err(), "2nd immediate RX typing from Bob must be dropped");
        assert!(actor.history.after(0).is_empty(), "Typing must never be stored in history");

        drop(actor);
        let _ = mem_task.await;
    }
}
