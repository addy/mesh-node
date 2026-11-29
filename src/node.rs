use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{sleep, Duration};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::chat::actor::{ChatActor, ChatCommand, ChatControl};
use crate::chat::content::ChatContent;
use crate::chat::message::{validate_room_name, Channel, DecryptedChatMessage};
use crate::config::{AddressLookupMode, MeshConfig};
use crate::crypto::Keypair;
use crate::diag::{NodeDiagnostics, PeerLinkDiag, RelayDiag};
use crate::discovery::actor::{DiscoveryActor, DiscoveryCommand, SeedDiag};
use crate::error::{MeshError, Result};
use crate::event::MeshEvent;
use crate::file_transfer::{hash_local_file, FileOfferInfo, FileTransferManager, PendingFileOffer};
use crate::identity::{NodeId, NodeInfo};
use crate::invitation::{self, KeyRotation, Role};
use crate::membership::actor::{MembershipActor, MembershipQuery};
use crate::netcfg::{encode_invite_bundle, DiscoverySettings, InviteBundleV1, RelayBundle};
use crate::plumtree::actor::{PlumtreeActor, PlumtreeCommand, PlumtreeControl};
use crate::protocol::messages::Message;
use crate::router::MessageRouter;
use crate::topology::actor::{KnockInfo, TopologyActor, TopologyCommand, TopologyControl};
use crate::topology::departed::DepartedPeers;
use crate::transport::iroh::IrohTransport;
use iroh::SecretKey;
use iroh_tickets::endpoint::EndpointTicket;

/// The main mesh node — a thin launcher that wires actors together.
pub struct MeshNode {
    id: NodeId,
    info: NodeInfo,
    keypair: Keypair,
    mesh_id: [u8; 32],
    founder_pub_key: Option<[u8; 32]>,
    require_invitation: bool,
    relay_mode_label: String,
    address_lookup_label: String,
    mdns_enabled: bool,
    min_degree: usize,
    tcp: Arc<IrohTransport>,
    file_manager: Arc<FileTransferManager>,
    event_tx: broadcast::Sender<MeshEvent>,
    topology_cmd_tx: mpsc::Sender<TopologyCommand>,
    plumtree_cmd_tx: mpsc::Sender<PlumtreeCommand>,
    discovery_cmd_tx: mpsc::Sender<DiscoveryCommand>,
    chat_cmd_tx: mpsc::Sender<ChatCommand>,
    membership_query_tx: mpsc::Sender<MembershipQuery>,
    rotation_seq: AtomicU64,
    /// Stops the actors on shutdown.
    shutdown: CancellationToken,
    actors: Vec<JoinHandle<()>>,
}

impl MeshNode {
    /// Start a new mesh node with the given configuration.
    pub async fn start(mut config: MeshConfig) -> Result<Self> {
        use zeroize::{Zeroize, Zeroizing};

        // ── Identity ──────────────────────────────────────────────────
        // Extract and zeroize `keypair_seed` immediately before cloning `config`
        // into actors so zero actors retain a copy of the master seed.
        // The iroh secret key and the chat keypair are derived from the SAME
        // 32-byte seed, so the node's iroh NodeId equals its chat / invitation
        // public key (`id.as_bytes()`).
        let seed_buf = config.keypair_seed.take().map(Zeroizing::new);
        let join_token = config.join_token.take().map(Zeroizing::new);
        let founder_pub_key = config.founder_pub_key;
        let require_invitation = config.require_invitation;
        let relay_mode_label = format_relay_mode_label(&config.relay_mode);
        let address_lookup_label = format_address_lookup_label(&config.address_lookup);
        let mdns_enabled = config.enable_mdns;
        let min_degree = config.min_degree;
        let secret_key = match seed_buf {
            Some(seed) => SecretKey::from_bytes(&seed),
            None => SecretKey::generate(),
        };
        let mut raw_secret = Zeroizing::new(secret_key.to_bytes());
        let keypair = Keypair::from_seed(*raw_secret);
        raw_secret.zeroize();
        let id = NodeId(secret_key.public());
        let info = NodeInfo { id };
        let mesh_id = config.mesh_id();
        info!("Starting mesh node {id}");

        // ── Event bus + cross-cutting channels ───────────────────────
        let (incoming_tx, incoming_rx) = mpsc::channel(256);
        let (event_tx, _) = broadcast::channel(256);
        let (disconnect_tx, disconnect_rx) = mpsc::channel(64);
        let (membership_query_tx, membership_query_rx) = mpsc::channel(32);
        let shutdown = CancellationToken::new();

        // ── E2EE P2P file transfer manager (holds NO Endpoint ref) ───
        let file_manager = Arc::new(FileTransferManager::new(
            config.max_file_size_bytes,
            event_tx.clone(),
            Some(membership_query_tx.clone()),
            shutdown.clone(),
        ));

        // ── iroh transport (endpoint + accept router + mDNS) ─────────
        let tcp = Arc::new(
            IrohTransport::new_with_file_manager(
                secret_key,
                &config,
                incoming_tx,
                disconnect_tx.clone(),
                Some(file_manager.clone()),
            )
            .await?,
        );

        // ── Actor channels ───────────────────────────────────────────
        let (membership_msg_tx, membership_msg_rx) = mpsc::channel(256);
        let (plumtree_msg_tx, plumtree_msg_rx) = mpsc::channel(256);
        let (topology_msg_tx, topology_msg_rx) = mpsc::channel(256);
        let (direct_msg_tx, direct_msg_rx) = mpsc::channel(256);

        let (topology_cmd_tx, topology_cmd_rx) = mpsc::channel(16);
        let (plumtree_cmd_tx, plumtree_cmd_rx) = mpsc::channel(16);
        let (discovery_cmd_tx, discovery_cmd_rx) = mpsc::channel(16);
        let (chat_cmd_tx, chat_cmd_rx) = mpsc::channel(16);

        // Dedicated non-lossy internal control channels (SEC-19)
        let (topology_ctrl_tx, topology_ctrl_rx) = mpsc::channel::<TopologyControl>(256);
        let (plumtree_ctrl_tx, plumtree_ctrl_rx) = mpsc::channel::<PlumtreeControl>(256);
        let (chat_ctrl_tx, chat_ctrl_rx) = mpsc::channel::<ChatControl>(256);

        // Inter-actor query channels
        let (alive_query_tx, alive_query_rx) = mpsc::channel(16);

        let departed = DepartedPeers::default();
        let mut actors = Vec::new();

        // ── Message router ───────────────────────────────────────────
        let router = MessageRouter::new(
            membership_msg_tx,
            plumtree_msg_tx,
            topology_msg_tx,
            direct_msg_tx,
            tcp.clone(),
        );
        actors.push(router.spawn(incoming_rx, shutdown.clone()));

        // ── Topology actor ───────────────────────────────────────────
        let topology_actor = TopologyActor::new(
            id,
            info.clone(),
            config.clone(),
            tcp.clone(),
            event_tx.clone(),
            plumtree_ctrl_tx.clone(),
            chat_ctrl_tx.clone(),
            topology_msg_rx,
            topology_cmd_rx,
            topology_ctrl_rx,
            disconnect_rx,
            disconnect_tx.clone(),
            alive_query_tx,
            Some(membership_query_tx.clone()),
            config.require_invitation,
            departed.clone(),
            shutdown.clone(),
        );
        actors.push(tokio::spawn(topology_actor.run()));

        // ── Membership actor ─────────────────────────────────────────
        let membership_actor = MembershipActor::new(
            id,
            info.clone(),
            keypair.clone(),
            config.clone(),
            tcp.clone(),
            event_tx.clone(),
            topology_ctrl_tx,
            plumtree_ctrl_tx,
            chat_ctrl_tx,
            membership_msg_rx,
            alive_query_rx,
            membership_query_rx,
            shutdown.clone(),
        );
        actors.push(tokio::spawn(membership_actor.run()));

        // ── Plumtree actor ───────────────────────────────────────────
        let plumtree_actor = PlumtreeActor::new(
            id,
            config.clone(),
            tcp.clone(),
            event_tx.clone(),
            plumtree_msg_rx,
            plumtree_cmd_rx,
            plumtree_ctrl_rx,
            shutdown.clone(),
        );
        actors.push(tokio::spawn(plumtree_actor.run()));

        // ── Chat actor ───────────────────────────────────────────────
        let chat_actor = ChatActor::new(
            id,
            mesh_id,
            keypair.clone(),
            plumtree_cmd_tx.clone(),
            membership_query_tx.clone(),
            event_tx.clone(),
            direct_msg_rx,
            chat_cmd_rx,
            shutdown.clone(),
        )
        .with_control_rx(chat_ctrl_rx)
        .with_ephemeral_mode(config.ephemeral_mode)
        .with_file_manager(file_manager.clone());
        actors.push(tokio::spawn(chat_actor.run()));

        // ── Discovery actor ──────────────────────────────────────────
        let (discovery_ready_tx, discovery_ready_rx) = oneshot::channel();
        let discovery_actor = DiscoveryActor::new(
            info.clone(),
            join_token,
            config.clone(),
            tcp.clone(),
            event_tx.clone(),
            disconnect_tx,
            discovery_cmd_rx,
            Some(membership_query_tx.clone()),
            discovery_ready_tx,
            departed,
            shutdown.clone(),
        );
        actors.push(tokio::spawn(discovery_actor.run()));

        // Wait for the initial discovery pass to complete (seed dial + mDNS up).
        let _ = discovery_ready_rx.await;

        // Wait for initial connectivity without stalling 1-seed or seedless startups.
        if !config.seed_peers.is_empty() {
            let target = config.min_degree.min(config.seed_peers.len());
            let _ = tokio::time::timeout(config.startup_readiness_timeout, async {
                loop {
                    if tcp.peer_count().await >= target {
                        break;
                    }
                    sleep(Duration::from_millis(50)).await;
                }
            })
            .await;
        } else if config.enable_mdns {
            let mdns_timeout = config.startup_readiness_timeout.min(Duration::from_secs(1));
            let _ = tokio::time::timeout(mdns_timeout, async {
                loop {
                    if tcp.peer_count().await >= config.min_degree {
                        break;
                    }
                    sleep(Duration::from_millis(50)).await;
                }
            })
            .await;
        }

        info!("Mesh node {id} started");
        Ok(Self {
            id,
            info,
            keypair,
            mesh_id,
            founder_pub_key,
            require_invitation,
            relay_mode_label,
            address_lookup_label,
            mdns_enabled,
            min_degree,
            tcp,
            file_manager,
            event_tx,
            topology_cmd_tx,
            plumtree_cmd_tx,
            discovery_cmd_tx,
            chat_cmd_tx,
            membership_query_tx,
            rotation_seq: AtomicU64::new(1),
            shutdown,
            actors,
        })
    }

    /// This node's full iroh address (id + home relay + direct addrs).
    pub fn endpoint_addr(&self) -> iroh::EndpointAddr {
        self.tcp.endpoint_addr()
    }

    /// The local UDP socket addresses the node's endpoint is bound to.
    pub fn bound_sockets(&self) -> Vec<std::net::SocketAddr> {
        self.tcp.bound_sockets()
    }

    /// The home relay this node is connected to right now, if any.
    pub fn home_relay(&self) -> Option<iroh::RelayUrl> {
        self.tcp.home_relay()
    }

    /// Wait up to `timeout` for a connected home relay. Returns `None` when
    /// relays are disabled or the relay could not be reached / refused us.
    pub async fn wait_home_relay(&self, timeout: Duration) -> Option<iroh::RelayUrl> {
        self.tcp.wait_home_relay(timeout).await
    }

    /// Whether relays were explicitly disabled (`RelayMode::Disabled`).
    pub fn relays_disabled(&self) -> bool {
        self.tcp.relays_disabled()
    }

    /// Structured diagnostic status for each home relay observed by iroh.
    pub fn relay_diagnostics(&self) -> Vec<RelayDiag> {
        self.tcp.relay_diagnostics()
    }

    /// Wait up to `timeout` for either a connected home relay or an explicit
    /// authentication refusal, returning the latest [`RelayDiag`] snapshot.
    pub async fn wait_relay_or_auth_error(&self, timeout: Duration) -> Vec<RelayDiag> {
        self.tcp.wait_relay_or_auth_error(timeout).await
    }

    /// Snapshot per-peer QUIC path and RTT telemetry for all admitted peers.
    pub async fn peer_diagnostics(&self) -> Vec<PeerLinkDiag> {
        self.tcp.peer_diagnostics().await
    }

    /// Collect a full live diagnostic snapshot of this node: bound sockets,
    /// home relay status/errors, address lookup & mDNS state, seed status, and
    /// per-peer QUIC path & RTT telemetry.
    pub async fn diagnostics(&self) -> NodeDiagnostics {
        let bound_sockets = self.tcp.bound_sockets();
        let relay_status = self.tcp.relay_diagnostics();
        let peer_links = self.tcp.peer_diagnostics().await;
        let seeds = self.seed_status().await;
        NodeDiagnostics {
            node_id: self.id,
            bound_sockets,
            relay_mode: self.relay_mode_label.clone(),
            relays_disabled: self.tcp.relays_disabled(),
            relay_status,
            address_lookup: self.address_lookup_label.clone(),
            mdns_enabled: self.mdns_enabled,
            mdns_active: self.tcp.mdns_active(),
            seeds,
            peer_links,
            min_degree: self.min_degree,
        }
    }

    /// A shareable ticket encoding this node's address, for bootstrapping peers.
    pub fn ticket(&self) -> iroh_tickets::endpoint::EndpointTicket {
        iroh_tickets::endpoint::EndpointTicket::new(self.tcp.endpoint_addr())
    }

    /// Broadcast data to all nodes via the Plumtree epidemic broadcast tree.
    pub async fn broadcast(&self, data: &[u8]) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.plumtree_cmd_tx
            .send(PlumtreeCommand::Broadcast {
                payload: data.to_vec(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| crate::error::MeshError::ActorStopped)?;
        let _ = reply_rx.await;
        Ok(())
    }

    /// Send data directly to a specific peer.
    pub async fn send(&self, target: NodeId, data: &[u8]) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.plumtree_cmd_tx
            .send(PlumtreeCommand::Send {
                target,
                payload: data.to_vec(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| crate::error::MeshError::ActorStopped)?;
        reply_rx
            .await
            .map_err(|_| crate::error::MeshError::ActorStopped)?
    }

    /// Send an encrypted broadcast chat message to all nodes.
    pub async fn send_chat(&self, plaintext: &[u8]) -> Result<()> {
        self.send_chat_with_record(plaintext).await.map(|_| ())
    }

    /// Send an encrypted broadcast chat message and return the local signed record
    /// (carrying `msg_id`, `timestamp_ms`, and `author_sig`) for persistence.
    pub async fn send_chat_with_record(&self, plaintext: &[u8]) -> Result<DecryptedChatMessage> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.chat_cmd_tx
            .send(ChatCommand::SendBroadcast {
                plaintext: plaintext.to_vec(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| crate::error::MeshError::ActorStopped)?;
        reply_rx
            .await
            .map_err(|_| crate::error::MeshError::ActorStopped)?
    }

    /// Send an encrypted room chat message (`Channel::Room(room)`) to all nodes.
    pub async fn send_room_chat(&self, room: &str, plaintext: &[u8]) -> Result<()> {
        self.send_room_chat_with_record(room, plaintext)
            .await
            .map(|_| ())
    }

    /// Send an encrypted room chat message and return the local signed record.
    pub async fn send_room_chat_with_record(
        &self,
        room: &str,
        plaintext: &[u8],
    ) -> Result<DecryptedChatMessage> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.chat_cmd_tx
            .send(ChatCommand::SendRoom {
                room: room.to_string(),
                plaintext: plaintext.to_vec(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| crate::error::MeshError::ActorStopped)?;
        reply_rx
            .await
            .map_err(|_| crate::error::MeshError::ActorStopped)?
    }

    /// Send an encrypted direct chat message to a specific node.
    pub async fn send_direct_chat(&self, recipient: NodeId, plaintext: &[u8]) -> Result<()> {
        self.send_direct_chat_with_record(recipient, plaintext)
            .await
            .map(|_| ())
    }

    /// Send an encrypted direct chat message and return the local signed record.
    pub async fn send_direct_chat_with_record(
        &self,
        recipient: NodeId,
        plaintext: &[u8],
    ) -> Result<DecryptedChatMessage> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.chat_cmd_tx
            .send(ChatCommand::SendDirect {
                recipient,
                plaintext: plaintext.to_vec(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| crate::error::MeshError::ActorStopped)?;
        reply_rx
            .await
            .map_err(|_| crate::error::MeshError::ActorStopped)?
    }

    /// Get decrypted chat message history after a given timestamp.
    pub async fn chat_history(&self, after_ms: u64) -> Vec<DecryptedChatMessage> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .chat_cmd_tx
            .send(ChatCommand::GetHistory {
                after_ms,
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            return Vec::new();
        }
        reply_rx.await.unwrap_or_default()
    }

    /// Sync chat history from a specific peer.
    pub async fn sync_chat_from(&self, peer: NodeId, after_ms: u64) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.chat_cmd_tx
            .send(ChatCommand::SyncFrom {
                peer,
                after_ms,
                reply: reply_tx,
            })
            .await
            .map_err(|_| crate::error::MeshError::ActorStopped)?;
        reply_rx
            .await
            .map_err(|_| crate::error::MeshError::ActorStopped)?
    }

    /// Load previously persisted messages into the ChatActor's in-memory history.
    /// These become available for sync responses when new peers join.
    pub async fn load_chat_history(&self, messages: Vec<DecryptedChatMessage>) -> Result<()> {
        self.chat_cmd_tx
            .send(ChatCommand::LoadHistory { messages })
            .await
            .map_err(|_| crate::error::MeshError::ActorStopped)?;
        Ok(())
    }

    /// Offer a local file for end-to-end encrypted P2P transfer over `mesh-node/file/1`.
    ///
    /// Computes SHA-256 on a blocking thread, generates a random per-transfer
    /// ChaCha20-Poly1305 key, registers the outbound offer, and sends a
    /// [`ChatContent::FileOffer`] over the specified encrypted chat `channel`.
    pub async fn offer_file(&self, channel: Channel, path: &Path) -> Result<FileOfferInfo> {
        use rand::RngCore;
        use zeroize::Zeroizing;

        if let Channel::Room(ref room) = channel {
            if !validate_room_name(room) {
                return Err(MeshError::InvalidInput(format!(
                    "invalid room name '{room}'"
                )));
            }
        }

        let path_owned = path.to_path_buf();
        let max_size = self.file_manager.max_file_size_bytes();
        let (safe_name, size, sha256) =
            tokio::task::spawn_blocking(move || hash_local_file(&path_owned, max_size))
                .await
                .map_err(|e| MeshError::Transport(format!("file hash task failed: {e}")))??;

        let mut transfer_id = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut transfer_id);
        let mut transfer_key = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *transfer_key);

        let content = ChatContent::FileOffer {
            transfer_id,
            filename: safe_name.clone(),
            size,
            sha256,
            transfer_key: *transfer_key,
        };
        let encoded = content.encode()?;

        self.file_manager.register_outbound_offer(
            transfer_id,
            path.to_path_buf(),
            size,
            channel.clone(),
            transfer_key,
        );

        let send_res = match &channel {
            Channel::Direct(recipient) => self.send_direct_chat_with_record(*recipient, &encoded).await,
            Channel::Room(room) => self.send_room_chat_with_record(room, &encoded).await,
            Channel::Broadcast => self.send_chat_with_record(&encoded).await,
        };
        let rec = match send_res {
            Ok(rec) => rec,
            Err(e) => {
                self.file_manager.remove_outbound_offer(&transfer_id);
                return Err(e);
            }
        };

        Ok(FileOfferInfo {
            transfer_id,
            filename: safe_name,
            size,
            sha256,
            channel,
            msg_id: rec.msg_id,
            timestamp_ms: rec.timestamp_ms,
        })
    }

    /// Accept and download a pending inbound file offer into `dest_dir`.
    pub async fn accept_file(&self, transfer_id: [u8; 16], dest_dir: &Path) -> Result<PathBuf> {
        self.file_manager
            .accept_file(&self.tcp, transfer_id, dest_dir)
            .await
    }

    /// Spawn an asynchronous background download for `transfer_id` into `dest_dir`
    /// without blocking UI event loops. Progress, completion, and failure are reported
    /// via `MeshEvent::FileTransfer*`.
    pub fn spawn_accept_file(
        &self,
        transfer_id: [u8; 16],
        dest_dir: PathBuf,
    ) -> JoinHandle<Result<PathBuf>> {
        let fm = self.file_manager.clone();
        let tcp = self.tcp.clone();
        tokio::spawn(async move { fm.accept_file(&tcp, transfer_id, &dest_dir).await })
    }

    /// List all unexpired pending inbound file offers.
    pub async fn pending_file_offers(&self) -> Vec<PendingFileOffer> {
        self.file_manager.pending_inbound_offers()
    }

    /// Decline and remove a pending inbound file offer (zeroizing its transfer key).
    pub async fn decline_file(&self, transfer_id: [u8; 16]) -> bool {
        self.file_manager.decline_inbound_offer(transfer_id)
    }

    /// Open a raw secondary `mesh-node/file/1` bidirectional QUIC stream to `peer`.
    pub async fn open_file_stream(
        &self,
        peer: NodeId,
    ) -> Result<(
        iroh::endpoint::Connection,
        iroh::endpoint::SendStream,
        iroh::endpoint::RecvStream,
    )> {
        self.tcp.open_file_stream(peer).await
    }

    /// Invite a node (by pub_key) with an explicit [`Role`] and optional expiration
    /// timestamp (Unix ms), storing the signed [`Invitation`] in the durable trust
    /// store and actively dialling the invitee.
    pub async fn invite_with_role(
        &self,
        invitee_pub_key: [u8; 32],
        role: Role,
        expires_at_ms: Option<u64>,
    ) -> Result<()> {
        let inv = invitation::create_invitation(
            &self.keypair,
            self.mesh_id,
            invitee_pub_key,
            role,
            invitation::now_ms(),
            expires_at_ms,
        );

        let (reply_tx, reply_rx) = oneshot::channel();
        self.membership_query_tx
            .send(MembershipQuery::Invite {
                invitation: inv,
                reply: reply_tx,
            })
            .await
            .map_err(|_| crate::error::MeshError::ActorStopped)?;
        reply_rx
            .await
            .map_err(|_| crate::error::MeshError::ActorStopped)??;

        if let Ok(endpoint_id) = iroh::EndpointId::from_bytes(&invitee_pub_key) {
            let peer = NodeId(endpoint_id);
            if peer != self.id {
                let _ = self
                    .discovery_cmd_tx
                    .try_send(DiscoveryCommand::DialPeer(peer));
            }
        }
        Ok(())
    }

    /// Invite a node (by pub_key) as a [`Role::Member`] with no expiration, and
    /// actively dial it so LAN and WAN joiners connect immediately without
    /// waiting on backoff.
    pub async fn invite(&self, invitee_pub_key: [u8; 32]) -> Result<()> {
        self.invite_with_role(invitee_pub_key, Role::Member, None)
            .await
    }

    /// Revoke a node's key, immediately disconnecting it across the mesh and
    /// recording the signed [`Revocation`] in the durable trust store.
    pub async fn revoke(&self, revoked_pub_key: [u8; 32]) -> Result<()> {
        let rev = invitation::create_revocation(
            &self.keypair,
            self.mesh_id,
            revoked_pub_key,
            invitation::now_ms(),
        );

        let (reply_tx, reply_rx) = oneshot::channel();
        self.membership_query_tx
            .send(MembershipQuery::Revoke {
                revocation: rev,
                reply: reply_tx,
            })
            .await
            .map_err(|_| crate::error::MeshError::ActorStopped)?;
        reply_rx
            .await
            .map_err(|_| crate::error::MeshError::ActorStopped)??;
        Ok(())
    }

    /// Generate and publish a fresh signed X25519 prekey bundle (returning new `prekey_id`).
    pub async fn rotate_prekey(&self) -> Result<u32> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.chat_cmd_tx
            .send(ChatCommand::RotatePrekey { reply: reply_tx })
            .await
            .map_err(|_| MeshError::ActorStopped)?;
        reply_rx.await.map_err(|_| MeshError::ActorStopped)?
    }

    /// Immediately rotate our local Sender Key epoch (zeroizing the old chain key)
    /// and distribute the new epoch key to non-revoked members (returning new `epoch`).
    pub async fn rotate_sender_key(&self) -> Result<u32> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.chat_cmd_tx
            .send(ChatCommand::RotateSenderKey { reply: reply_tx })
            .await
            .map_err(|_| MeshError::ActorStopped)?;
        reply_rx.await.map_err(|_| MeshError::ActorStopped)?
    }

    /// Publish a dual-signed planned [`KeyRotation`] transferring this node's
    /// mesh role to `new_seed`'s identity key and retiring the old identity key.
    pub async fn rotate_identity_key(&self, new_seed: [u8; 32]) -> Result<KeyRotation> {
        let new_kp = Keypair::from_seed(new_seed);
        let seq = self.rotation_seq.fetch_add(1, Ordering::Relaxed);
        let rot = invitation::create_key_rotation(&self.keypair, &new_kp, self.mesh_id, seq);

        let (reply_tx, reply_rx) = oneshot::channel();
        self.membership_query_tx
            .send(MembershipQuery::RotateKey {
                rotation: rot.clone(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| MeshError::ActorStopped)?;
        reply_rx.await.map_err(|_| MeshError::ActorStopped)??;
        Ok(rot)
    }

    /// Set this node's display nickname (propagated via signed Scuttlebutt).
    pub async fn set_nick(&self, nick: &str) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.membership_query_tx
            .send(MembershipQuery::SetLocal {
                key: "nick".to_string(),
                value: nick.as_bytes().to_vec(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| MeshError::ActorStopped)?;
        reply_rx
            .await
            .map_err(|_| MeshError::ActorStopped)??;
        let _ = self
            .discovery_cmd_tx
            .try_send(DiscoveryCommand::UpdateNick(nick.to_string()));
        Ok(())
    }

    /// Set this node's presence status text (propagated via signed Scuttlebutt).
    /// Pass an empty string (or whitespace) to clear the status.
    /// Rejects inputs exceeding [`crate::membership::state::MAX_STATUS_LEN`] (128 bytes).
    pub async fn set_status(&self, status: &str) -> Result<()> {
        let trimmed = status.trim();
        if trimmed.len() > crate::membership::state::MAX_STATUS_LEN {
            return Err(MeshError::InvalidInput(format!(
                "status length {} exceeds maximum {} bytes",
                trimmed.len(),
                crate::membership::state::MAX_STATUS_LEN
            )));
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        self.membership_query_tx
            .send(MembershipQuery::SetLocal {
                key: "status".to_string(),
                value: trimmed.as_bytes().to_vec(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| MeshError::ActorStopped)?;
        reply_rx
            .await
            .map_err(|_| MeshError::ActorStopped)?
    }

    /// Emit an ephemeral typing indicator for `channel` (best-effort, rate-limited
    /// to once per 3 seconds per channel, never stored in history or Scuttlebutt).
    pub async fn send_typing(&self, channel: crate::chat::message::Channel) -> Result<()> {
        if let crate::chat::message::Channel::Room(ref room) = channel {
            if !crate::chat::message::validate_room_name(room) {
                return Err(MeshError::InvalidInput(format!(
                    "invalid room name (must be 1..={} non-whitespace bytes)",
                    crate::chat::message::MAX_ROOM_NAME_LEN
                )));
            }
        }
        self.chat_cmd_tx
            .send(ChatCommand::SendTyping { channel })
            .await
            .map_err(|_| MeshError::ActorStopped)?;
        Ok(())
    }

    /// Mint a single-use or bounded-use one-step invite bundle (`mesh-invite://v1/...`)
    /// carrying this node's endpoint address, pinned founder key (when invite-only),
    /// optional custom relay/discovery settings, and a short-lived join token.
    pub async fn create_invite_bundle(
        &self,
        uses: u32,
        ttl: Duration,
        relay: Option<RelayBundle>,
        discovery: Option<DiscoverySettings>,
        sponsor_nick: Option<String>,
    ) -> Result<String> {
        if uses == 0 {
            return Err(MeshError::InvalidInput(
                "invite bundle uses must be at least 1".into(),
            ));
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        self.membership_query_tx
            .send(MembershipQuery::CreateJoinToken {
                uses,
                ttl,
                role: Role::Member,
                reply: reply_tx,
            })
            .await
            .map_err(|_| MeshError::ActorStopped)?;
        let join_token = reply_rx.await.map_err(|_| MeshError::ActorStopped)?;

        let founder_pub_key = if self.require_invitation {
            self.founder_pub_key.or(Some(self.pub_key()))
        } else {
            self.founder_pub_key
        };

        let mut bundle = InviteBundleV1 {
            seed: self.endpoint_addr(),
            founder_pub_key,
            relay,
            discovery,
            join_token: Some(join_token),
            sponsor_nick,
        };
        let encoded = encode_invite_bundle(&bundle);
        bundle.zeroize_secrets();
        encoded
    }

    /// Snapshot pending knock-to-join requests from uninvited peers.
    pub async fn pending_knocks(&self) -> Vec<KnockInfo> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .topology_cmd_tx
            .send(TopologyCommand::GetPendingKnocks(reply_tx))
            .await
            .is_err()
        {
            return Vec::new();
        }
        reply_rx.await.unwrap_or_default()
    }

    /// Approve a pending knock-to-join request: removes the knock, mints and
    /// gossips a signed [`crate::invitation::Invitation`], and actively dials
    /// the peer back for instant admission.
    pub async fn approve_join(&self, peer: NodeId) -> Result<()> {
        self.topology_cmd_tx
            .send(TopologyCommand::RemoveKnock(peer))
            .await
            .map_err(|_| MeshError::ActorStopped)?;
        self.invite(*peer.as_bytes()).await
    }

    /// Deny a pending knock-to-join request, removing it from the queue and
    /// silently muting further knocks from `peer` for 10 minutes.
    pub async fn deny_join(&self, peer: NodeId) -> Result<()> {
        self.topology_cmd_tx
            .send(TopologyCommand::DenyKnock(peer))
            .await
            .map_err(|_| MeshError::ActorStopped)?;
        Ok(())
    }

    /// Dynamically add (or update) a seed ticket at runtime and dial immediately.
    pub async fn add_seed(&self, ticket: EndpointTicket) -> Result<()> {
        self.discovery_cmd_tx
            .send(DiscoveryCommand::AddSeed(ticket))
            .await
            .map_err(|_| MeshError::ActorStopped)?;
        Ok(())
    }

    /// Remove a configured seed peer at runtime.
    pub async fn remove_seed(&self, peer: NodeId) -> Result<()> {
        self.discovery_cmd_tx
            .send(DiscoveryCommand::RemoveSeed(peer))
            .await
            .map_err(|_| MeshError::ActorStopped)?;
        Ok(())
    }

    /// Clear all seed/LAN backoff and rejection-pause timers and dial immediately.
    pub async fn reconnect(&self) -> Result<()> {
        self.discovery_cmd_tx
            .send(DiscoveryCommand::ResetBackoff)
            .await
            .map_err(|_| MeshError::ActorStopped)?;
        Ok(())
    }

    /// Query live diagnostic status for all configured seed peers.
    pub async fn seed_status(&self) -> Vec<SeedDiag> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .discovery_cmd_tx
            .send(DiscoveryCommand::GetSeedStatus(reply_tx))
            .await
            .is_err()
        {
            return Vec::new();
        }
        reply_rx.await.unwrap_or_default()
    }

    /// Get all known mesh members with their pub_key and nick.
    pub async fn members(
        &self,
    ) -> Vec<crate::membership::actor::MemberInfo> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .membership_query_tx
            .send(MembershipQuery::GetMembers {
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            return Vec::new();
        }
        reply_rx.await.unwrap_or_default()
    }

    /// Get this node's Ed25519 public key.
    pub fn pub_key(&self) -> [u8; 32] {
        self.keypair.pub_key_bytes()
    }

    /// Subscribe to mesh events.
    ///
    /// Events emitted before the call are not replayed. In particular,
    /// [`start`](Self::start) can block for `startup_readiness_timeout`, and peers
    /// that join meanwhile emit their `NodeJoined` with no subscriber. Use
    /// [`subscribe_with_members`](Self::subscribe_with_members) to also learn
    /// about them.
    pub fn subscribe(&self) -> broadcast::Receiver<MeshEvent> {
        self.event_tx.subscribe()
    }

    /// Subscribe to mesh events, then snapshot the current members.
    ///
    /// Subscribing first closes the gap: a member either is in the snapshot or
    /// joins later and shows up on the receiver (possibly both, so callers
    /// should dedupe). Callers treat each snapshot member as joined.
    pub async fn subscribe_with_members(
        &self,
    ) -> (
        broadcast::Receiver<MeshEvent>,
        Vec<crate::membership::actor::MemberInfo>,
    ) {
        let rx = self.event_tx.subscribe();
        let members = self.members().await;
        (rx, members)
    }

    /// Get list of directly connected peer IDs.
    pub async fn connections(&self) -> Vec<NodeId> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .topology_cmd_tx
            .send(TopologyCommand::GetConnections(reply_tx))
            .await
            .is_err()
        {
            return Vec::new();
        }
        reply_rx.await.unwrap_or_default()
    }

    /// Get this node's ID.
    pub fn id(&self) -> NodeId {
        self.id
    }

    /// Get this node's info.
    pub fn info(&self) -> &NodeInfo {
        &self.info
    }

    /// Gracefully shut down the node.
    pub async fn shutdown(self) -> Result<()> {
        info!("Shutting down mesh node {}", self.id);

        // Stop dialling and accepting, and stop the actors, *before* the Leave:
        // otherwise peers dropping our links trigger our own rebalance /
        // reseed, which redials them and re-joins us for a moment.
        self.tcp.begin_close();
        self.shutdown.cancel();

        // Notify peers
        let leave = Message::Leave { id: self.id };
        self.tcp.broadcast_msg(leave).await;

        // Give a moment for the leave message to propagate
        sleep(Duration::from_millis(100)).await;

        // Gracefully shut down the iroh endpoint (drains QUIC close frames so peers
        // see a clean leave instead of a sudden failure that trips phi-accrual).
        self.tcp.shutdown().await;

        // Wait for the actors to exit so they drop their endpoint handles: the
        // UDP sockets close only once every handle is gone (lets a restart in
        // the same process rebind the port). An actor stuck mid-await (e.g. a
        // dial) ends when the closed endpoint fails it; don't wait forever.
        for actor in self.actors {
            if tokio::time::timeout(Duration::from_secs(5), actor).await.is_err() {
                warn!("an actor did not stop within 5 s of shutdown");
            }
        }

        info!("Mesh node {} shut down", self.id);
        Ok(())
    }
}

fn format_relay_mode_label(mode: &iroh::RelayMode) -> String {
    match mode {
        iroh::RelayMode::Default => "default (n0)".into(),
        iroh::RelayMode::Staging => "staging (n0)".into(),
        iroh::RelayMode::Disabled => "disabled".into(),
        iroh::RelayMode::Custom(map) => {
            let urls: Vec<String> = map
                .urls::<Vec<_>>()
                .into_iter()
                .map(|u| u.to_string())
                .collect();
            if urls.is_empty() {
                "custom".into()
            } else {
                format!("custom ({})", urls.join(", "))
            }
        }
    }
}

fn format_address_lookup_label(mode: &AddressLookupMode) -> String {
    match mode {
        AddressLookupMode::N0 => "n0 (DNS/pkarr)".into(),
        AddressLookupMode::Custom {
            pkarr_relay,
            dns_origin,
        } => match dns_origin {
            Some(origin) => format!("custom ({pkarr_relay}, dns={origin})"),
            None => format!("custom ({pkarr_relay})"),
        },
        AddressLookupMode::None => "none".into(),
    }
}
