use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::{broadcast, mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::chat::history::ChatHistory;
use crate::chat::message::*;
use crate::crypto::{self, Keypair};
use crate::error::{MeshError, Result};
use crate::event::MeshEvent;
use crate::identity::NodeId;
use crate::membership::actor::MembershipQuery;
use crate::plumtree::actor::PlumtreeCommand;

pub enum ChatCommand {
    SendBroadcast {
        plaintext: Vec<u8>,
        reply: oneshot::Sender<Result<()>>,
    },
    SendDirect {
        recipient: NodeId,
        plaintext: Vec<u8>,
        reply: oneshot::Sender<Result<()>>,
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
    /// These become available for sync responses to new peers.
    LoadHistory {
        messages: Vec<DecryptedChatMessage>,
    },
}

pub struct ChatActor {
    our_node_id: NodeId,
    our_pub_key: [u8; 32],
    x25519_secret: x25519_dalek::StaticSecret,
    plumtree_cmd_tx: mpsc::Sender<PlumtreeCommand>,
    membership_query_tx: mpsc::Sender<MembershipQuery>,
    event_tx: broadcast::Sender<MeshEvent>,
    mut_event_rx: broadcast::Receiver<MeshEvent>,
    history: ChatHistory,
    cmd_rx: mpsc::Receiver<ChatCommand>,
    shutdown: CancellationToken,
}

impl ChatActor {
    pub fn new(
        our_node_id: NodeId,
        keypair: &Keypair,
        plumtree_cmd_tx: mpsc::Sender<PlumtreeCommand>,
        membership_query_tx: mpsc::Sender<MembershipQuery>,
        event_tx: broadcast::Sender<MeshEvent>,
        cmd_rx: mpsc::Receiver<ChatCommand>,
        shutdown: CancellationToken,
    ) -> Self {
        let mut_event_rx = event_tx.subscribe();
        let our_pub_key = keypair.pub_key_bytes();
        let x25519_secret = keypair.x25519_secret();

        Self {
            our_node_id,
            our_pub_key,
            x25519_secret,
            plumtree_cmd_tx,
            membership_query_tx,
            event_tx,
            mut_event_rx,
            history: ChatHistory::new(10_000),
            cmd_rx,
            shutdown,
        }
    }

    pub async fn run(mut self) {
        loop {
            tokio::select! {
                _ = self.shutdown.cancelled() => break,

                Some(cmd) = self.cmd_rx.recv() => {
                    self.handle_command(cmd).await;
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
                let result = self.send_broadcast(plaintext).await;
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
                    self.history.append(msg);
                }
            }
        }
    }

    async fn send_broadcast(&mut self, plaintext: Vec<u8>) -> Result<()> {
        let all_pub_keys = self.get_all_pub_keys().await?;

        let mut envelopes = Vec::new();
        for (peer_id, pub_key) in &all_pub_keys {
            let Ok(recipient_x25519) = crypto::pub_key_to_x25519(pub_key) else {
                warn!("Skipping broadcast encryption for peer {peer_id}: invalid public key");
                continue;
            };
            let Ok(ciphertext) = crypto::encrypt_for(&recipient_x25519, &plaintext) else {
                warn!("Skipping broadcast encryption for peer {peer_id}: encryption failed");
                continue;
            };
            envelopes.push(EncryptedEnvelope {
                recipient_pub_key: *pub_key,
                ciphertext,
            });
        }

        let timestamp_ms = now_ms();

        let chat_msg = ChatMessage {
            sender_pub_key: self.our_pub_key,
            channel: Channel::Broadcast,
            timestamp_ms,
            envelopes,
        };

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

        // Store plaintext directly in own history (no self-decrypt)
        self.history.append(DecryptedChatMessage {
            sender_pub_key: self.our_pub_key,
            sender_node_id: Some(self.our_node_id),
            channel: Channel::Broadcast,
            timestamp_ms,
            plaintext,
        });

        Ok(())
    }

    async fn send_direct(&mut self, recipient: NodeId, plaintext: Vec<u8>) -> Result<()> {
        let pub_key = self
            .get_pub_key(recipient)
            .await?
            .ok_or(MeshError::PeerNotFound)?;

        let recipient_x25519 = crypto::pub_key_to_x25519(&pub_key)
            .map_err(|_| MeshError::Transport("invalid recipient public key".into()))?;
        let ciphertext = crypto::encrypt_for(&recipient_x25519, &plaintext)
            .map_err(|_| MeshError::Transport("encryption failed".into()))?;

        let timestamp_ms = now_ms();

        let chat_msg = ChatMessage {
            sender_pub_key: self.our_pub_key,
            channel: Channel::Direct(recipient),
            timestamp_ms,
            envelopes: vec![EncryptedEnvelope {
                recipient_pub_key: pub_key,
                ciphertext,
            }],
        };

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

        self.history.append(DecryptedChatMessage {
            sender_pub_key: self.our_pub_key,
            sender_node_id: Some(self.our_node_id),
            channel: Channel::Direct(recipient),
            timestamp_ms,
            plaintext,
        });

        Ok(())
    }

    async fn sync_from(&mut self, peer: NodeId, after_ms: u64) -> Result<()> {
        let wire_msg = ChatWireMessage::SyncRequest {
            after_ms,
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

    async fn handle_broadcast(&mut self, origin: NodeId, payload: Vec<u8>) {
        let Some(wire_msg) = parse_wire_payload(&payload) else {
            return;
        };

        match wire_msg {
            ChatWireMessage::Chat(chat_msg) => {
                self.process_incoming_chat(&chat_msg).await;
            }
            ChatWireMessage::SyncRequest {
                after_ms,
                requester_pub_key,
                target_node_id,
            } => {
                if target_node_id == self.our_node_id {
                    if origin.as_bytes() != &requester_pub_key {
                        warn!(
                            "Ignoring SyncRequest from {origin} with mismatched requester_pub_key"
                        );
                        return;
                    }
                    self.handle_sync_request(after_ms, requester_pub_key).await;
                }
            }
            ChatWireMessage::SyncResponse { messages } => {
                for msg in &messages {
                    self.process_incoming_chat(msg).await;
                }
            }
        }
    }

    async fn process_incoming_chat(&mut self, msg: &ChatMessage) {
        let envelope = msg
            .envelopes
            .iter()
            .find(|e| e.recipient_pub_key == self.our_pub_key);
        let Some(envelope) = envelope else {
            return;
        };

        let Ok(plaintext) = crypto::decrypt_for(&self.x25519_secret, &envelope.ciphertext) else {
            warn!("Failed to decrypt chat message");
            return;
        };

        let sender_node_id = self.resolve_node_id(&msg.sender_pub_key).await;

        let decrypted = DecryptedChatMessage {
            sender_pub_key: msg.sender_pub_key,
            sender_node_id,
            channel: msg.channel.clone(),
            timestamp_ms: msg.timestamp_ms,
            plaintext: plaintext.clone(),
        };

        self.history.append(decrypted);

        let _ = self.event_tx.send(MeshEvent::ChatMessageReceived {
            sender_pub_key: msg.sender_pub_key,
            sender_node_id,
            channel: msg.channel.clone(),
            plaintext,
            timestamp_ms: msg.timestamp_ms,
        });
    }

    async fn handle_sync_request(&mut self, after_ms: u64, requester_pub_key: [u8; 32]) {
        // Verify requester is a known, non-revoked member before doing any crypto.
        let Some(node_id) = self.resolve_node_id(&requester_pub_key).await else {
            warn!("Ignoring SyncRequest from unknown requester");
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

        // SEC-02 stopgap: strictly filter to Channel::Broadcast ONLY — NEVER
        // re-encrypt or return private Channel::Direct messages.
        let messages: Vec<_> = self
            .history
            .after(after_ms)
            .into_iter()
            .filter(|m| matches!(m.channel, Channel::Broadcast))
            .collect();
        if messages.is_empty() {
            return;
        }

        let mut chat_messages = Vec::with_capacity(messages.len());
        for msg in messages {
            let Ok(ciphertext) = crypto::encrypt_for(&recipient_x25519, &msg.plaintext) else {
                warn!("Failed to encrypt synced message for {node_id}");
                return;
            };
            chat_messages.push(ChatMessage {
                sender_pub_key: msg.sender_pub_key,
                channel: msg.channel.clone(),
                timestamp_ms: msg.timestamp_ms,
                envelopes: vec![EncryptedEnvelope {
                    recipient_pub_key: requester_pub_key,
                    ciphertext,
                }],
            });
        }

        let wire_msg = ChatWireMessage::SyncResponse {
            messages: chat_messages,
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

    #[tokio::test]
    async fn handle_sync_request_excludes_direct_messages_and_handles_invalid_keys() {
        let our_kp = Keypair::generate();
        let our_id = NodeId(iroh::SecretKey::from_bytes(&[1u8; 32]).public());
        let requester_kp = Keypair::generate();
        let requester_pub = requester_kp.pub_key_bytes();
        let requester_id = NodeId(
            iroh::EndpointId::from_bytes(&requester_pub).expect("valid ed25519 pubkey"),
        );
        let third_party = NodeId::random();

        let (plumtree_tx, mut plumtree_rx) = mpsc::channel::<PlumtreeCommand>(16);
        let (membership_tx, mut membership_rx) = mpsc::channel::<MembershipQuery>(16);
        let (event_tx, _) = broadcast::channel(16);
        let (_cmd_tx, cmd_rx) = mpsc::channel(16);
        let shutdown = CancellationToken::new();

        // Mock MembershipActor answering GetAllPubKeys and CheckRevocation.
        let mock_req_id = requester_id;
        let mock_req_pub = requester_pub;
        let membership_task = tokio::spawn(async move {
            while let Some(q) = membership_rx.recv().await {
                match q {
                    MembershipQuery::GetAllPubKeys { reply } => {
                        let _ = reply.send(vec![(mock_req_id, mock_req_pub)]);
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
            &our_kp,
            plumtree_tx,
            membership_tx,
            event_tx,
            cmd_rx,
            shutdown,
        );

        // Seed history with 1 public broadcast and 2 private DMs.
        actor.history.append(DecryptedChatMessage {
            sender_pub_key: our_kp.pub_key_bytes(),
            sender_node_id: Some(our_id),
            channel: Channel::Broadcast,
            timestamp_ms: 100,
            plaintext: b"public broadcast".to_vec(),
        });
        actor.history.append(DecryptedChatMessage {
            sender_pub_key: our_kp.pub_key_bytes(),
            sender_node_id: Some(our_id),
            channel: Channel::Direct(third_party),
            timestamp_ms: 200,
            plaintext: b"top secret DM to third party".to_vec(),
        });
        actor.history.append(DecryptedChatMessage {
            sender_pub_key: *third_party.as_bytes(),
            sender_node_id: Some(third_party),
            channel: Channel::Direct(our_id),
            timestamp_ms: 300,
            plaintext: b"private DM from third party".to_vec(),
        });

        // 1. Invalid key ([0xFF; 32]) must return cleanly without panicking or sending.
        actor.handle_sync_request(0, [0xFF; 32]).await;
        assert!(plumtree_rx.try_recv().is_err());

        // 2. Valid member sync request must ONLY return the Channel::Broadcast message.
        actor.handle_sync_request(0, requester_pub).await;
        let cmd = plumtree_rx.recv().await.expect("expected SyncResponse send");
        let payload = match cmd {
            PlumtreeCommand::Send { target, payload, .. } => {
                assert_eq!(target, requester_id);
                payload
            }
            _ => panic!("expected PlumtreeCommand::Send"),
        };

        let wire = parse_wire_payload(&payload).expect("valid wire payload");
        let messages = match wire {
            ChatWireMessage::SyncResponse { messages } => messages,
            _ => panic!("expected SyncResponse"),
        };
        assert_eq!(messages.len(), 1, "DM messages must never be returned in SyncResponse");
        assert_eq!(messages[0].channel, Channel::Broadcast);
        let decrypted = crypto::decrypt_for(
            &requester_kp.x25519_secret(),
            &messages[0].envelopes[0].ciphertext,
        )
        .unwrap();
        assert_eq!(decrypted, b"public broadcast");

        drop(actor);
        let _ = membership_task.await;
    }
}
