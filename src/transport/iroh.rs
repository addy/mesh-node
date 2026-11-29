use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::sink::SinkExt;
use futures::stream::StreamExt;
use iroh::address_lookup::{DnsAddressLookup, PkarrPublisher, PkarrResolver};
use iroh::endpoint::{presets, BindOpts};
use iroh::endpoint::{Connection, ConnectionError, RecvStream, SendStream, VarInt};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, RelayMode, RelayUrl, SecretKey, Watcher};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use tokio::sync::{mpsc, Mutex, Semaphore};
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, warn};

use crate::config::{AddressLookupMode, MeshConfig};
use crate::diag::{is_auth_denied_error, LinkPathKind, PeerLinkDiag, RelayDiag};
use crate::error::{MeshError, Result};
use crate::file_transfer::{FileTransferManager, FILE_ALPN, MAX_CONCURRENT_FILE_STREAMS};
use crate::identity::NodeId;
use crate::protocol::codec::MessageCodec;
use crate::protocol::messages::Message;

/// The ALPN protocol identifier negotiated on every mesh-node QUIC connection.
/// Both `connect()` and the accept-side [`Router`] must agree on this exact value.
pub const MESH_ALPN: &[u8] = b"mesh-node/2";

/// Maximum time to wait for a peer's outbound channel to accept a message before
/// giving up so a single slow-reading peer cannot stall actors.
const SEND_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum time an inbound/outbound link may remain unadmitted before being closed.
const PENDING_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum time to wait for a dialer to open the initial bidirectional stream.
const ACCEPT_BI_TIMEOUT: Duration = Duration::from_secs(5);

/// Expiration window for outbound dial markers (used to validate `ConnectAccept`).
const OUTBOUND_DIAL_TTL: Duration = Duration::from_secs(60);

/// Internal command queued to a peer's write loop.
enum OutboundCmd {
    Msg(Message),
    /// Flush one final message (e.g. `ConnectReject`), finish the send stream,
    /// wait briefly for peer close, then close the QUIC connection.
    SendAndClose(Message),
}

/// A handle to send messages to a specific peer over its QUIC bi-stream.
#[derive(Clone)]
pub struct PeerSender {
    tx: mpsc::Sender<OutboundCmd>,
}

impl PeerSender {
    pub async fn send(
        &self,
        msg: Message,
    ) -> std::result::Result<(), mpsc::error::SendError<Message>> {
        self.tx.send(OutboundCmd::Msg(msg)).await.map_err(|e| match e.0 {
            OutboundCmd::Msg(m) | OutboundCmd::SendAndClose(m) => mpsc::error::SendError(m),
        })
    }

    async fn send_and_close(
        &self,
        msg: Message,
    ) -> std::result::Result<(), mpsc::error::SendError<Message>> {
        self.tx
            .send(OutboundCmd::SendAndClose(msg))
            .await
            .map_err(|e| match e.0 {
                OutboundCmd::Msg(m) | OutboundCmd::SendAndClose(m) => mpsc::error::SendError(m),
            })
    }
}

/// One registered link to a peer. `conn_id` is unique per registration so a
/// stale peer loop can tell whether the map entry is still its own; `dialer` is
/// the node that opened the connection (drives the duplicate tie-break);
/// `admitted` becomes true only after `TopologyActor` completes admission.
struct PeerEntry {
    sender: PeerSender,
    conn_id: u64,
    dialer: NodeId,
    conn: Connection,
    admitted: Arc<AtomicBool>,
}

/// Frame delivered from the transport read loop to [`crate::router::MessageRouter`]:
/// `(authenticated_peer_id, message, was_admitted_at_read)`.
pub type TransportFrame = (NodeId, Message, bool);

type Connections = Arc<Mutex<HashMap<NodeId, PeerEntry>>>;

/// Source of unique per-registration connection ids.
static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(0);

/// QUIC application close code for a connection dropped because another
/// connection to the same peer won the duplicate tie-break. The receiving side
/// must not treat this as the peer going away.
const DUPLICATE_CONN: VarInt = VarInt::from_u32(1);

/// Decrements `pending_accepts` when dropped so early returns or cancellations
/// never leak connection-cap slots.
struct PendingAcceptGuard(Arc<AtomicUsize>);

impl Drop for PendingAcceptGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The other-family address for a port-only bind: `other` itself if its port is
/// free, else the same IP on port 0 (with a warning). The probe socket is closed
/// before iroh binds, so a race can still lose the port; that is reported after
/// the bind.
fn other_family_bind_addr(family: &str, other: SocketAddr) -> SocketAddr {
    match std::net::UdpSocket::bind(other) {
        Ok(_probe) => other,
        Err(e) => {
            let fallback = SocketAddr::new(other.ip(), 0);
            warn!(
                "port {} is not available for {family} ({e}); binding {family} on an ephemeral port",
                other.port()
            );
            fallback
        }
    }
}

/// Manages iroh QUIC connections: accepting, dialing, sending, and receiving.
///
/// This mirrors the surface the actors expect from the old TCP transport
/// (`send_to`, `broadcast_msg`, `connected_peers`, `peer_count`, `disconnect`,
/// `connect`). Each peer link is a single long-lived bidirectional QUIC stream
/// framed with the existing [`MessageCodec`]. The peer's [`NodeId`] is
/// authenticated by iroh's TLS layer, so there is no "learn the id from the first
/// message" step — inbound connections expose `Connection::remote_id()` directly.
pub struct IrohTransport {
    endpoint: Endpoint,
    router: Router,
    /// `None` if mDNS could not start (e.g. no usable network interface). LAN
    /// auto-discovery is then unavailable, but seed-based bootstrap still works.
    mdns: Option<MdnsAddressLookup>,
    connections: Connections,
    /// Peers we actively dialed outbound (used to reject unsolicited `ConnectAccept`).
    outbound_dials: Arc<Mutex<HashMap<NodeId, Instant>>>,
    incoming_tx: mpsc::Sender<TransportFrame>,
    connect_timeout: Duration,
    relay_disabled: bool,
    /// Set by [`begin_close`](Self::begin_close): no new dials or accepts.
    closing: Arc<AtomicBool>,
}

impl IrohTransport {
    /// Build the endpoint, register LAN (mDNS) discovery, and start the accept loop.
    ///
    /// - `incoming_tx` receives `(peer_id, message, was_admitted)` for every inbound frame.
    /// - `disconnect_tx` is notified with a peer id whenever an *inbound* connection
    ///   closes; outbound connections report through the `disconnect_tx` passed to
    ///   [`IrohTransport::connect`].
    pub async fn new(
        secret_key: SecretKey,
        config: &MeshConfig,
        incoming_tx: mpsc::Sender<TransportFrame>,
        disconnect_tx: mpsc::Sender<NodeId>,
    ) -> Result<Self> {
        Self::new_with_file_manager(secret_key, config, incoming_tx, disconnect_tx, None).await
    }

    /// Build the endpoint with optional `mesh-node/file/1` secondary stream handler.
    pub async fn new_with_file_manager(
        secret_key: SecretKey,
        config: &MeshConfig,
        incoming_tx: mpsc::Sender<TransportFrame>,
        disconnect_tx: mpsc::Sender<NodeId>,
        file_manager: Option<Arc<FileTransferManager>>,
    ) -> Result<Self> {
        let bind_addr = config.bind_addr;
        let relay_disabled = matches!(config.relay_mode, RelayMode::Disabled);
        let enable_mdns = config.enable_mdns;
        let connect_timeout = config.connect_timeout;
        let alpns = if file_manager.is_some() {
            vec![MESH_ALPN.to_vec(), FILE_ALPN.to_vec()]
        } else {
            vec![MESH_ALPN.to_vec()]
        };
        // Start from `presets::Minimal` (crypto provider only) and add relays and
        // address lookups explicitly, so the relay choice and the discovery choice
        // are independent. Relay `Default` + lookup `N0` is exactly `presets::N0`.
        let mut builder = Endpoint::builder(presets::Minimal)
            .secret_key(secret_key)
            .alpns(alpns)
            .relay_mode(config.relay_mode.clone());
        builder = match &config.address_lookup {
            AddressLookupMode::N0 => builder
                .address_lookup(PkarrPublisher::n0_dns())
                .address_lookup(DnsAddressLookup::n0_dns()),
            AddressLookupMode::Custom {
                pkarr_relay,
                dns_origin,
            } => {
                let builder = builder
                    .address_lookup(PkarrPublisher::builder(pkarr_relay.clone()))
                    .address_lookup(PkarrResolver::builder(pkarr_relay.clone()));
                match dns_origin {
                    Some(origin) => builder.address_lookup(DnsAddressLookup::builder(origin.clone())),
                    None => builder,
                }
            }
            AddressLookupMode::None => builder,
        };
        if let Some(tls) = &config.relay_ca_tls {
            builder = builder.ca_tls_config(tls.clone());
        }
        // A port-only bind (unspecified IP, e.g. `--port P`) pins P on BOTH address
        // families: a `bind_addr` only replaces the default socket of its own
        // family, which would leave the other one on an ephemeral port. The
        // other family is best-effort (hosts without IPv6).
        //
        // Once we add a user-defined bind for the other family, iroh drops its
        // own ephemeral default for that family, so a failed bind of P there
        // would leave the node with no socket of that family at all. Probe P
        // first and fall back to an ephemeral port if it is taken.
        let dual_stack = bind_addr.filter(|a| a.ip().is_unspecified() && a.port() != 0);
        if let Some(addr) = bind_addr {
            builder = builder
                .bind_addr(addr)
                .map_err(|e| MeshError::Transport(format!("invalid bind addr: {e}")))?;
        }
        let other_family = dual_stack.map(|addr| {
            let (family, other): (&str, SocketAddr) = if addr.is_ipv4() {
                ("IPv6", (Ipv6Addr::UNSPECIFIED, addr.port()).into())
            } else {
                ("IPv4", (Ipv4Addr::UNSPECIFIED, addr.port()).into())
            };
            other_family_bind_addr(family, other)
        });
        if let Some(other) = other_family {
            builder = builder
                .bind_addr_with_opts(other, BindOpts::default().set_is_required(false))
                .map_err(|e| MeshError::Transport(format!("invalid bind addr: {e}")))?;
        }
        let endpoint = builder
            .bind()
            .await
            .map_err(|e| MeshError::Transport(format!("endpoint bind failed: {e}")))?;
        if let Some(other) = other_family {
            let sockets = endpoint.bound_sockets();
            let family = if other.is_ipv6() { "IPv6" } else { "IPv4" };
            let bound = sockets.iter().any(|s| {
                s.is_ipv6() == other.is_ipv6() && (other.port() == 0 || s.port() == other.port())
            });
            if !bound {
                warn!("could not bind {other} for {family}; continuing without {family} (bound: {sockets:?})");
            }
        }

        // LAN auto-discovery via mDNS (replaces the old UDP broadcast). Registered
        // post-bind so we can also `subscribe()` to its discovery events for the
        // bootstrap path. Non-fatal: if mDNS can't start (no usable interface),
        // seed-based bootstrap still works.
        let mdns = if enable_mdns {
            match MdnsAddressLookup::builder().build(endpoint.id()) {
                Ok(mdns) => {
                    if let Ok(lookup) = endpoint.address_lookup() {
                        lookup.add(mdns.clone());
                    }
                    Some(mdns)
                }
                Err(e) => {
                    warn!("mDNS LAN discovery unavailable: {e}");
                    None
                }
            }
        } else {
            None
        };

        let connections: Connections = Arc::new(Mutex::new(HashMap::new()));
        let outbound_dials = Arc::new(Mutex::new(HashMap::new()));
        let closing = Arc::new(AtomicBool::new(false));
        let max_connections = (config.max_degree.saturating_mul(4).saturating_add(16)).max(32);

        let proto = MeshProto {
            connections: connections.clone(),
            incoming_tx: incoming_tx.clone(),
            disconnect_tx,
            closing: closing.clone(),
            max_connections,
            pending_accepts: Arc::new(AtomicUsize::new(0)),
        };
        let mut router_builder = Router::builder(endpoint.clone()).accept(MESH_ALPN, proto);
        if let Some(manager) = file_manager {
            let file_proto = FileProto {
                connections: connections.clone(),
                closing: closing.clone(),
                semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_FILE_STREAMS)),
                manager,
            };
            router_builder = router_builder.accept(FILE_ALPN, file_proto);
        }
        let router = router_builder.spawn();

        debug!("iroh endpoint bound: id={}", endpoint.id().fmt_short());

        Ok(Self {
            endpoint,
            router,
            mdns,
            connections,
            outbound_dials,
            incoming_tx,
            connect_timeout,
            relay_disabled,
            closing,
        })
    }

    /// Stop making and accepting connections (existing links stay up). The
    /// first step of a graceful shutdown, before Leave is sent, so a leaving
    /// node neither redials peers nor takes their redials.
    pub fn begin_close(&self) {
        self.closing.store(true, Ordering::SeqCst);
    }

    /// This node's id (its iroh `EndpointId` / ed25519 public key).
    pub fn node_id(&self) -> NodeId {
        NodeId(self.endpoint.id())
    }

    /// This node's full address (id + home relay + direct addrs), suitable for
    /// encoding into a shareable ticket.
    pub fn endpoint_addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// The local UDP socket addresses the endpoint is bound to.
    pub fn bound_sockets(&self) -> Vec<std::net::SocketAddr> {
        self.endpoint.bound_sockets()
    }

    /// Whether LAN mDNS discovery is currently active.
    pub fn mdns_active(&self) -> bool {
        self.mdns.is_some()
    }

    /// Whether relays were explicitly disabled (`RelayMode::Disabled`).
    pub fn relays_disabled(&self) -> bool {
        self.relay_disabled
    }

    /// The URL of the home relay this node is currently connected to, if any.
    pub fn home_relay(&self) -> Option<RelayUrl> {
        self.endpoint
            .home_relay_status()
            .get()
            .into_iter()
            .find(|status| status.is_connected())
            .map(|status| status.url().clone())
    }

    /// Structured diagnostic status for each home relay observed by iroh.
    pub fn relay_diagnostics(&self) -> Vec<RelayDiag> {
        self.endpoint
            .home_relay_status()
            .get()
            .into_iter()
            .map(|status| {
                let last_error = status.last_error().map(|e| format!("{e:#}"));
                let auth_denied = last_error
                    .as_deref()
                    .is_some_and(is_auth_denied_error);
                RelayDiag {
                    url: status.url().clone(),
                    connected: status.is_connected(),
                    last_error,
                    auth_denied,
                }
            })
            .collect()
    }

    /// Wait up to `timeout` for either a connected home relay or an explicit
    /// authentication refusal, returning the latest [`RelayDiag`] snapshot.
    pub async fn wait_relay_or_auth_error(&self, timeout: Duration) -> Vec<RelayDiag> {
        if self.relay_disabled {
            return Vec::new();
        }
        let initial = self.relay_diagnostics();
        if initial.iter().any(|r| r.connected || r.auth_denied) {
            return initial;
        }
        let mut stream = self.endpoint.home_relay_status().stream();
        let _ = tokio::time::timeout(timeout, async {
            while let Some(statuses) = stream.next().await {
                let done = statuses.iter().any(|s| {
                    s.is_connected()
                        || s.last_error()
                            .is_some_and(|e| is_auth_denied_error(&format!("{e:#}")))
                });
                if done {
                    break;
                }
            }
        })
        .await;
        self.relay_diagnostics()
    }

    /// Snapshot per-peer QUIC path and RTT telemetry for all admitted peers.
    /// Drops the connections mutex before querying `conn.paths()`.
    pub async fn peer_diagnostics(&self) -> Vec<PeerLinkDiag> {
        let snapshot: Vec<(NodeId, Connection)> = {
            let conns = self.connections.lock().await;
            conns
                .iter()
                .filter(|(_, entry)| entry.admitted.load(Ordering::Acquire))
                .map(|(id, entry)| (*id, entry.conn.clone()))
                .collect()
        };

        let mut results = Vec::with_capacity(snapshot.len());
        for (peer, conn) in snapshot {
            let paths = conn.paths();
            let mut direct_paths = 0usize;
            let mut relayed_paths = 0usize;
            let mut selected_path = LinkPathKind::Unknown;
            let mut selected_rtt = None;
            let mut fallback_path = LinkPathKind::Unknown;
            let mut fallback_rtt = None;

            for path in paths.iter() {
                if path.is_ip() {
                    direct_paths += 1;
                } else if path.is_relay() {
                    relayed_paths += 1;
                }

                let kind = match path.remote_addr() {
                    iroh::TransportAddr::Ip(addr) => LinkPathKind::Direct(*addr),
                    iroh::TransportAddr::Relay(url) => LinkPathKind::Relayed(url.clone()),
                    _ => LinkPathKind::Unknown,
                };
                let rtt = path.rtt();

                if fallback_rtt.is_none() {
                    fallback_rtt = Some(rtt);
                    fallback_path = kind.clone();
                }
                if path.is_selected() {
                    selected_path = kind;
                    selected_rtt = Some(rtt);
                }
            }

            if selected_path == LinkPathKind::Unknown && fallback_path != LinkPathKind::Unknown {
                selected_path = fallback_path;
            }
            let rtt = selected_rtt.or(fallback_rtt);

            results.push(PeerLinkDiag {
                peer,
                selected_path,
                rtt,
                direct_paths,
                relayed_paths,
            });
        }
        results.sort_by(|a, b| a.peer.as_bytes().cmp(b.peer.as_bytes()));
        results
    }

    /// Wait up to `timeout` for a connected home relay; `None` if relays are
    /// disabled or none connected in time (e.g. the relay refused our token).
    pub async fn wait_home_relay(&self, timeout: Duration) -> Option<RelayUrl> {
        if self.relay_disabled {
            return None;
        }
        // Bounded: with a refused token the endpoint never comes online.
        let _ = tokio::time::timeout(timeout, self.endpoint.online()).await;
        self.home_relay()
    }

    /// Dial a peer by its [`NodeId`]. iroh resolves the id to network paths via its
    /// discovery services (mDNS on the LAN, n0 DNS/pkarr globally) and relays.
    pub async fn connect(
        &self,
        peer: NodeId,
        disconnect_tx: mpsc::Sender<NodeId>,
    ) -> Result<PeerSender> {
        self.connect_addr(EndpointAddr::new(peer.0), disconnect_tx)
            .await
    }

    /// Dial a peer by a full [`EndpointAddr`] (e.g. resolved from a seed ticket,
    /// which carries the home relay so the first connection works before discovery
    /// converges).
    pub async fn connect_addr(
        &self,
        addr: EndpointAddr,
        disconnect_tx: mpsc::Sender<NodeId>,
    ) -> Result<PeerSender> {
        let peer = NodeId(addr.id);
        if self.closing.load(Ordering::SeqCst) {
            return Err(MeshError::Transport("shutting down".into()));
        }
        // Record our intent to dial BEFORE opening the QUIC connection so a
        // fast ConnectAccept can never race ahead of the marker.
        self.mark_outbound_dial(peer).await;
        let conn = match tokio::time::timeout(
            self.connect_timeout,
            self.endpoint.connect(addr, MESH_ALPN),
        )
        .await
        {
            Ok(Ok(conn)) => conn,
            Ok(Err(e)) => {
                if !self.connections.lock().await.contains_key(&peer) {
                    self.clear_outbound_dial(&peer).await;
                }
                return Err(MeshError::Transport(format!("connect failed: {e}")));
            }
            Err(_) => {
                if !self.connections.lock().await.contains_key(&peer) {
                    self.clear_outbound_dial(&peer).await;
                }
                return Err(MeshError::Transport("connect timed out".into()));
            }
        };
        // Open the single long-lived bi-stream. We must write before the peer's
        // accept_bi() resolves; the first ConnectRequest frame (sent by the caller
        // via the returned PeerSender) does that.
        let (send, recv) = match conn.open_bi().await {
            Ok(streams) => streams,
            Err(e) => {
                conn.close(VarInt::from_u32(0), b"open_bi failed");
                if !self.connections.lock().await.contains_key(&peer) {
                    self.clear_outbound_dial(&peer).await;
                }
                return Err(MeshError::Transport(format!("open_bi failed: {e}")));
            }
        };
        debug!("dialed {peer}");
        Ok(register_and_spawn(
            peer,
            self.node_id(),
            conn,
            send,
            recv,
            self.connections.clone(),
            self.incoming_tx.clone(),
            disconnect_tx,
        )
        .await)
    }

    /// Open a secondary `mesh-node/file/1` bidirectional QUIC stream to `peer`.
    /// Prefers live addresses from any existing mesh connection to `peer`, falling
    /// back to `EndpointAddr::new(peer.0)` for multi-hop / lookup resolution.
    pub async fn open_file_stream(
        &self,
        peer: NodeId,
    ) -> Result<(Connection, SendStream, RecvStream)> {
        if self.closing.load(Ordering::SeqCst) {
            return Err(MeshError::Transport("shutting down".into()));
        }
        let existing_conn = {
            let conns = self.connections.lock().await;
            conns.get(&peer).map(|entry| entry.conn.clone())
        };
        let addr = match existing_conn {
            Some(conn) => {
                let addrs: Vec<iroh::TransportAddr> = conn
                    .paths()
                    .iter()
                    .map(|p| p.remote_addr().clone())
                    .collect();
                if addrs.is_empty() {
                    EndpointAddr::new(peer.0)
                } else {
                    EndpointAddr::from_parts(peer.0, addrs)
                }
            }
            None => EndpointAddr::new(peer.0),
        };
        let conn = match tokio::time::timeout(
            self.connect_timeout,
            self.endpoint.connect(addr, FILE_ALPN),
        )
        .await
        {
            Ok(Ok(conn)) => conn,
            Ok(Err(e)) => {
                return Err(MeshError::Transport(format!("file connect failed: {e}")));
            }
            Err(_) => {
                return Err(MeshError::Transport("file connect timed out".into()));
            }
        };
        let (send, recv) = match tokio::time::timeout(self.connect_timeout, conn.open_bi()).await {
            Ok(Ok(streams)) => streams,
            Ok(Err(e)) => {
                conn.close(VarInt::from_u32(0), b"open_bi failed");
                return Err(MeshError::Transport(format!("file open_bi failed: {e}")));
            }
            Err(_) => {
                conn.close(VarInt::from_u32(0), b"open_bi timeout");
                return Err(MeshError::Transport("file open_bi timed out".into()));
            }
        };
        Ok((conn, send, recv))
    }

    /// Mark a connected peer as admitted after topology handshake succeeds.
    pub async fn admit_peer(&self, peer: &NodeId) {
        if let Some(entry) = self.connections.lock().await.get(peer) {
            entry.admitted.store(true, Ordering::Release);
        }
    }

    /// Whether `peer` currently has an admitted link.
    pub async fn is_admitted(&self, peer: &NodeId) -> bool {
        self.connections
            .lock()
            .await
            .get(peer)
            .is_some_and(|entry| entry.admitted.load(Ordering::Acquire))
    }

    /// Record that we initiated an outbound dial to `peer`.
    pub async fn mark_outbound_dial(&self, peer: NodeId) {
        let mut dials = self.outbound_dials.lock().await;
        dials.retain(|_, at| at.elapsed() < OUTBOUND_DIAL_TTL);
        dials.insert(peer, Instant::now());
    }

    /// Whether we recently initiated an outbound dial to `peer`.
    pub async fn has_outbound_dial(&self, peer: &NodeId) -> bool {
        let mut dials = self.outbound_dials.lock().await;
        dials.retain(|_, at| at.elapsed() < OUTBOUND_DIAL_TTL);
        dials.contains_key(peer)
    }

    /// Clear any outbound dial marker for `peer`.
    pub async fn clear_outbound_dial(&self, peer: &NodeId) {
        self.outbound_dials.lock().await.remove(peer);
    }

    /// A clone of the mDNS handle, if LAN discovery is available. The discovery actor
    /// calls `.subscribe()` on it to learn which local peers exist so it can dial them
    /// (replacing the old UDP broadcast request/response).
    pub fn mdns(&self) -> Option<MdnsAddressLookup> {
        self.mdns.clone()
    }

    pub async fn send_to(&self, peer: NodeId, msg: Message) -> Result<()> {
        let sender = {
            let conns = self.connections.lock().await;
            conns.get(&peer).map(|entry| entry.sender.clone())
        };
        let Some(sender) = sender else {
            return Err(MeshError::PeerNotFound);
        };
        match tokio::time::timeout(SEND_TIMEOUT, sender.send(msg)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(MeshError::PeerNotFound),
            Err(_) => {
                warn!("send_to({peer}) timed out after {SEND_TIMEOUT:?}; slow peer");
                Err(MeshError::Transport(format!("send to {peer} timed out")))
            }
        }
    }

    /// Broadcast a message to all **admitted** peers without holding the
    /// connections mutex across `.await`.
    pub async fn broadcast_msg(&self, msg: Message) {
        let targets: Vec<(NodeId, PeerSender)> = {
            let conns = self.connections.lock().await;
            conns
                .iter()
                .filter(|(_, entry)| entry.admitted.load(Ordering::Acquire))
                .map(|(id, entry)| (*id, entry.sender.clone()))
                .collect()
        };
        let sends = targets.into_iter().map(|(id, sender)| {
            let msg = msg.clone();
            async move {
                match tokio::time::timeout(SEND_TIMEOUT, sender.send(msg)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => warn!("Failed to send to {id}"),
                    Err(_) => warn!("Broadcast send to {id} timed out after {SEND_TIMEOUT:?}"),
                }
            }
        });
        futures::future::join_all(sends).await;
    }

    /// Remove `peer` from connections and immediately close its QUIC connection.
    pub async fn disconnect(&self, peer: &NodeId) {
        let removed = self.connections.lock().await.remove(peer);
        self.clear_outbound_dial(peer).await;
        if let Some(entry) = removed {
            entry.conn.close(VarInt::from_u32(0), b"disconnected");
        }
    }

    /// Remove `peer` from connections, flush one final frame (e.g. `ConnectReject`)
    /// onto its stream, and close the QUIC connection cleanly.
    pub async fn send_and_disconnect(&self, peer: NodeId, msg: Message) {
        let removed = self.connections.lock().await.remove(&peer);
        self.clear_outbound_dial(&peer).await;
        if let Some(entry) = removed {
            let queued = tokio::time::timeout(
                Duration::from_millis(500),
                entry.sender.send_and_close(msg),
            )
            .await;
            if !matches!(queued, Ok(Ok(()))) {
                entry.conn.close(VarInt::from_u32(0), b"rejected");
            }
        }
    }

    /// Returns only **admitted** connected peers.
    pub async fn connected_peers(&self) -> Vec<NodeId> {
        self.connections
            .lock()
            .await
            .iter()
            .filter(|(_, entry)| entry.admitted.load(Ordering::Acquire))
            .map(|(id, _)| *id)
            .collect()
    }

    /// Returns the number of **admitted** connected peers.
    pub async fn peer_count(&self) -> usize {
        self.connections
            .lock()
            .await
            .values()
            .filter(|entry| entry.admitted.load(Ordering::Acquire))
            .count()
    }

    /// Gracefully shut down the accept loop and endpoint, draining QUIC close
    /// frames so peers observe a clean leave instead of a sudden failure.
    pub async fn shutdown(&self) {
        if let Err(e) = self.router.shutdown().await {
            warn!("router shutdown error: {e}");
        }
    }
}

/// Handler for inbound connections, registered on the [`Router`] for `MESH_ALPN`.
#[derive(Clone)]
struct MeshProto {
    connections: Connections,
    incoming_tx: mpsc::Sender<TransportFrame>,
    disconnect_tx: mpsc::Sender<NodeId>,
    closing: Arc<AtomicBool>,
    max_connections: usize,
    pending_accepts: Arc<AtomicUsize>,
}

impl std::fmt::Debug for MeshProto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MeshProto")
    }
}

impl ProtocolHandler for MeshProto {
    async fn accept(&self, conn: Connection) -> std::result::Result<(), AcceptError> {
        // The remote id is authenticated by the QUIC/TLS handshake.
        let peer = NodeId(conn.remote_id());
        if self.closing.load(Ordering::SeqCst) {
            debug!("refusing connection from {peer}: shutting down");
            conn.close(VarInt::from_u32(0), b"shutting down");
            return Ok(());
        }

        // Enforce hard concurrent connection cap before waiting on accept_bi().
        let in_flight = self.pending_accepts.fetch_add(1, Ordering::AcqRel);
        let _guard = PendingAcceptGuard(self.pending_accepts.clone());
        {
            let map = self.connections.lock().await;
            if !map.contains_key(&peer) && map.len().saturating_add(in_flight) >= self.max_connections
            {
                warn!(
                    "refusing connection from {peer}: connection cap ({}) reached",
                    self.max_connections
                );
                conn.close(VarInt::from_u32(0), b"too many connections");
                return Ok(());
            }
        }

        // accept_bi() resolves once the dialer writes its first frame; bound wait time.
        let (send, recv) = match tokio::time::timeout(ACCEPT_BI_TIMEOUT, conn.accept_bi()).await {
            Ok(Ok(streams)) => streams,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                warn!("closing inbound connection from {peer}: accept_bi timed out");
                conn.close(VarInt::from_u32(0), b"accept_bi timeout");
                return Ok(());
            }
        };
        debug!("accepted connection from {peer}");
        register_and_spawn(
            peer,
            peer,
            conn,
            send,
            recv,
            self.connections.clone(),
            self.incoming_tx.clone(),
            self.disconnect_tx.clone(),
        )
        .await;
        Ok(())
    }
}

/// Handler for inbound secondary E2EE file transfer connections on `FILE_ALPN`.
#[derive(Clone)]
struct FileProto {
    connections: Connections,
    closing: Arc<AtomicBool>,
    semaphore: Arc<Semaphore>,
    manager: Arc<FileTransferManager>,
}

impl std::fmt::Debug for FileProto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FileProto")
    }
}

impl ProtocolHandler for FileProto {
    async fn accept(&self, conn: Connection) -> std::result::Result<(), AcceptError> {
        let peer = NodeId(conn.remote_id());
        if self.closing.load(Ordering::SeqCst) {
            debug!("refusing file connection from {peer}: shutting down");
            conn.close(VarInt::from_u32(0), b"shutting down");
            return Ok(());
        }

        let admitted = {
            let map = self.connections.lock().await;
            map.get(&peer)
                .is_some_and(|entry| entry.admitted.load(Ordering::Acquire))
        };
        if !admitted {
            warn!("refusing file stream from unadmitted peer {peer}");
            conn.close(VarInt::from_u32(0), b"unadmitted");
            return Ok(());
        }

        let Ok(permit) = self.semaphore.clone().try_acquire_owned() else {
            warn!("refusing file stream from {peer}: concurrent file stream limit reached");
            conn.close(VarInt::from_u32(0), b"too many file streams");
            return Ok(());
        };

        let manager = self.manager.clone();
        let connections = self.connections.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let still_admitted = {
                let map = connections.lock().await;
                map.get(&peer)
                    .is_some_and(|entry| entry.admitted.load(Ordering::Acquire))
            };
            if !still_admitted {
                conn.close(VarInt::from_u32(0), b"unadmitted");
                return;
            }
            manager.handle_inbound_connection(peer, conn).await;
        });
        Ok(())
    }
}

/// Register a peer in the connections map and spawn its read/write loop.
///
/// The spawned task takes ownership of the [`Connection`] to keep it alive for the
/// lifetime of the link (for inbound connections this is what prevents the router
/// from dropping the connection when `accept()` returns).
///
/// Duplicate policy: at most one connection per peer. If both nodes dial each
/// other at once there are two connections, and both sides must keep the *same*
/// one, so the tie-break is deterministic: keep the connection whose `dialer`
/// has the lower [`NodeId`]. (The two dialers are exactly {us, peer}, so the
/// accept path never needs our own id.) If both were dialed by the same node (a
/// reconnect), or the existing connection is already closed, the new one wins.
/// The loser is closed with [`DUPLICATE_CONN`]. If the *new* connection loses,
/// no loop is spawned and the existing link's sender is returned, so a dialing
/// caller's `ConnectRequest` goes over the surviving link.
#[allow(clippy::too_many_arguments)]
async fn register_and_spawn(
    peer: NodeId,
    dialer: NodeId,
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
    connections: Connections,
    incoming_tx: mpsc::Sender<TransportFrame>,
    disconnect_tx: mpsc::Sender<NodeId>,
) -> PeerSender {
    let mut map = connections.lock().await;
    if let Some(existing) = map.get(&peer) {
        let existing_wins = existing.conn.close_reason().is_none() && existing.dialer < dialer;
        if existing_wins {
            debug!("dropping duplicate connection to {peer} (dialed by {dialer})");
            conn.close(DUPLICATE_CONN, b"duplicate connection");
            return existing.sender.clone();
        }
        debug!("replacing connection to {peer} (new one dialed by {dialer})");
        existing.conn.close(DUPLICATE_CONN, b"duplicate connection");
    }
    let (tx, rx) = mpsc::channel::<OutboundCmd>(64);
    let sender = PeerSender { tx };
    let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
    let admitted = Arc::new(AtomicBool::new(false));
    map.insert(
        peer,
        PeerEntry {
            sender: sender.clone(),
            conn_id,
            dialer,
            conn: conn.clone(),
            admitted: admitted.clone(),
        },
    );
    drop(map);
    tokio::spawn(run_peer_loop(
        peer,
        conn_id,
        admitted,
        conn,
        send,
        recv,
        rx,
        connections,
        incoming_tx,
        disconnect_tx,
    ));
    sender
}

/// The per-peer duplex loop: forward outbound `Message`s onto the QUIC stream and
/// decode inbound frames to `incoming_tx`. Enforces a pending handshake timeout
/// so unadmitted connections cannot linger indefinitely.
#[allow(clippy::too_many_arguments)]
async fn run_peer_loop(
    peer: NodeId,
    conn_id: u64,
    admitted: Arc<AtomicBool>,
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
    mut write_rx: mpsc::Receiver<OutboundCmd>,
    connections: Connections,
    incoming_tx: mpsc::Sender<TransportFrame>,
    disconnect_tx: mpsc::Sender<NodeId>,
) {
    let mut framed_write = FramedWrite::new(send, MessageCodec);
    let mut framed_read = FramedRead::new(recv, MessageCodec);

    let handshake_deadline = tokio::time::sleep(PENDING_HANDSHAKE_TIMEOUT);
    tokio::pin!(handshake_deadline);
    let mut handshake_checked = false;

    loop {
        tokio::select! {
            _ = &mut handshake_deadline, if !handshake_checked => {
                handshake_checked = true;
                if !admitted.load(Ordering::Acquire) {
                    warn!("Closing unadmitted connection from {peer} after handshake timeout");
                    break;
                }
            }
            maybe_cmd = write_rx.recv() => {
                match maybe_cmd {
                    Some(OutboundCmd::Msg(msg)) => {
                        if framed_write.send(msg).await.is_err() {
                            break;
                        }
                    }
                    Some(OutboundCmd::SendAndClose(msg)) => {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(1),
                            framed_write.send(msg),
                        )
                        .await;
                        let _ = framed_write.get_mut().finish();
                        // Give peer a brief window to read ConnectReject before hard close.
                        let _ = tokio::time::timeout(
                            Duration::from_millis(100),
                            conn.closed(),
                        )
                        .await;
                        break;
                    }
                    // The PeerSender was dropped (e.g. disconnect requested).
                    None => break,
                }
            }
            frame = framed_read.next() => {
                match frame {
                    Some(Ok(msg)) => {
                        let was_admitted = admitted.load(Ordering::Acquire);
                        if incoming_tx.send((peer, msg, was_admitted)).await.is_err() {
                            break;
                        }
                    }
                    Some(Err(e)) => {
                        warn!("read error from {peer}: {e}");
                        break;
                    }
                    None => break,
                }
            }
        }
    }

    // Cleanup: remove our entry, notify the topology actor, and close the
    // connection. If the map now holds a *different* connection for this peer, we
    // were superseded: leave the live link alone and stay quiet. (An absent entry
    // means an explicit `disconnect()`, which still notifies, as before.) Also stay
    // quiet if the peer closed us as a duplicate: it is keeping another link.
    let mut map = connections.lock().await;
    let superseded = match map.get(&peer) {
        Some(entry) if entry.conn_id == conn_id => {
            map.remove(&peer);
            false
        }
        Some(_) => true,
        None => false,
    };
    drop(map);
    let closed_as_duplicate = matches!(
        conn.close_reason(),
        Some(ConnectionError::ApplicationClosed(ref close)) if close.error_code == DUPLICATE_CONN
    );
    if !superseded && !closed_as_duplicate {
        let _ = disconnect_tx.send(peer).await;
    }
    conn.close(VarInt::from_u32(0), b"closed");
    debug!("connection to {peer} closed");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cfg() -> MeshConfig {
        MeshConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            relay_mode: RelayMode::Disabled,
            address_lookup: AddressLookupMode::None,
            enable_mdns: false,
            ..MeshConfig::default()
        }
    }

    /// A stalled peer whose outbound channel is full must NOT hold the global
    /// `connections` mutex or block sends/queries for healthy peers.
    #[tokio::test]
    async fn stalled_peer_does_not_deadlock_transport() {
        let cfg = test_cfg();
        let (in_tx_a, _in_rx_a) = mpsc::channel(16);
        let (disc_tx_a, _disc_rx_a) = mpsc::channel(16);
        let transport_a = Arc::new(
            IrohTransport::new(SecretKey::generate(), &cfg, in_tx_a, disc_tx_a)
                .await
                .unwrap(),
        );

        let (in_tx_b, _in_rx_b) = mpsc::channel(16);
        let (disc_tx_b, _disc_rx_b) = mpsc::channel(16);
        let transport_b = Arc::new(
            IrohTransport::new(SecretKey::generate(), &cfg, in_tx_b, disc_tx_b)
                .await
                .unwrap(),
        );

        let (disc_out_tx, _disc_out_rx) = mpsc::channel(16);
        let _ = transport_a
            .connect_addr(transport_b.endpoint_addr(), disc_out_tx)
            .await
            .unwrap();
        let peer_b = transport_b.node_id();
        transport_a.admit_peer(&peer_b).await;

        // Replace peer_b's sender with a stalled capacity-1 channel that nobody drains.
        let stalled_peer = NodeId::random();
        let (stalled_tx, _stalled_rx) = mpsc::channel::<OutboundCmd>(1);
        stalled_tx
            .send(OutboundCmd::Msg(Message::Leave { id: stalled_peer }))
            .await
            .unwrap();
        {
            let mut map = transport_a.connections.lock().await;
            let real_conn = map.get(&peer_b).unwrap().conn.clone();
            map.insert(
                stalled_peer,
                PeerEntry {
                    sender: PeerSender { tx: stalled_tx },
                    conn_id: 999_999,
                    dialer: stalled_peer,
                    conn: real_conn,
                    admitted: Arc::new(AtomicBool::new(true)),
                },
            );
        }

        // Start a send to the stalled peer in the background.
        let t_send = transport_a.clone();
        let stalled_task = tokio::spawn(async move {
            t_send
                .send_to(stalled_peer, Message::Leave { id: stalled_peer })
                .await
        });

        // Give the background send a moment to enter its await.
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Operations on the transport & healthy peer must succeed immediately without deadlock!
        let healthy_res = tokio::time::timeout(
            Duration::from_millis(500),
            transport_a.send_to(peer_b, Message::Prune { from: transport_a.node_id() }),
        )
        .await;
        assert!(
            matches!(healthy_res, Ok(Ok(()))),
            "healthy peer send blocked by stalled peer: {healthy_res:?}"
        );

        let count_res = tokio::time::timeout(Duration::from_millis(500), transport_a.peer_count()).await;
        assert_eq!(count_res.unwrap(), 2);

        // The stalled send must fail cleanly after SEND_TIMEOUT rather than hanging forever.
        let stalled_res = tokio::time::timeout(Duration::from_secs(4), stalled_task)
            .await
            .expect("stalled send task hung")
            .unwrap();
        assert!(stalled_res.is_err());

        // Broadcast must also complete cleanly within timeout without hanging.
        let bcast = tokio::time::timeout(
            Duration::from_secs(4),
            transport_a.broadcast_msg(Message::Prune {
                from: transport_a.node_id(),
            }),
        )
        .await;
        assert!(bcast.is_ok(), "broadcast_msg hung on stalled peer");

        transport_a.shutdown().await;
        transport_b.shutdown().await;
    }
}
