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
        for (_, pub_key) in &all_pub_keys {
            let recipient_x25519 = crypto::pub_key_to_x25519(pub_key);
            let ciphertext = crypto::encrypt_for(&recipient_x25519, &plaintext);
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

        let payload = chat_msg.to_plumtree_payload();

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

        let recipient_x25519 = crypto::pub_key_to_x25519(&pub_key);
        let ciphertext = crypto::encrypt_for(&recipient_x25519, &plaintext);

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

        let payload = encode_wire_payload(&ChatWireMessage::Chat(chat_msg));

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
        let payload = encode_wire_payload(&wire_msg);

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

    async fn handle_broadcast(&mut self, _origin: NodeId, payload: Vec<u8>) {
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
        let messages = self.history.after(after_ms);
        if messages.is_empty() {
            return;
        }

        let recipient_x25519 = crypto::pub_key_to_x25519(&requester_pub_key);
        let mut chat_messages = Vec::new();

        for msg in messages {
            let ciphertext = crypto::encrypt_for(&recipient_x25519, &msg.plaintext);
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
        let payload = encode_wire_payload(&wire_msg);

        if let Some(node_id) = self.resolve_node_id(&requester_pub_key).await {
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
