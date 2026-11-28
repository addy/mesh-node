use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures::sink::SinkExt;
use futures::stream::StreamExt;
use iroh::address_lookup::{DnsAddressLookup, PkarrPublisher, PkarrResolver};
use iroh::endpoint::{presets, BindOpts};
use iroh::endpoint::{Connection, ConnectionError, RecvStream, SendStream, VarInt};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, RelayMode, RelayUrl, SecretKey, Watcher};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use tokio::sync::{mpsc, Mutex};
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, warn};

use crate::config::{AddressLookupMode, MeshConfig};
use crate::error::{MeshError, Result};
use crate::identity::NodeId;
use crate::protocol::codec::MessageCodec;
use crate::protocol::messages::Message;

/// The ALPN protocol identifier negotiated on every mesh-node QUIC connection.
/// Both `connect()` and the accept-side [`Router`] must agree on this exact value.
pub const MESH_ALPN: &[u8] = b"mesh-node/1";

/// A handle to send messages to a specific peer over its QUIC bi-stream.
#[derive(Clone)]
pub struct PeerSender {
    tx: mpsc::Sender<Message>,
}

impl PeerSender {
    pub async fn send(&self, msg: Message) -> std::result::Result<(), mpsc::error::SendError<Message>> {
        self.tx.send(msg).await
    }
}

/// One registered link to a peer. `conn_id` is unique per registration so a
/// stale peer loop can tell whether the map entry is still its own; `dialer` is
/// the node that opened the connection (drives the duplicate tie-break).
struct PeerEntry {
    sender: PeerSender,
    conn_id: u64,
    dialer: NodeId,
    conn: Connection,
}

type Connections = Arc<Mutex<HashMap<NodeId, PeerEntry>>>;

/// Source of unique per-registration connection ids.
static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(0);

/// QUIC application close code for a connection dropped because another
/// connection to the same peer won the duplicate tie-break. The receiving side
/// must not treat this as the peer going away.
const DUPLICATE_CONN: VarInt = VarInt::from_u32(1);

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
    incoming_tx: mpsc::Sender<(NodeId, Message)>,
    connect_timeout: Duration,
    relay_disabled: bool,
    /// Set by [`begin_close`](Self::begin_close): no new dials or accepts.
    closing: Arc<AtomicBool>,
}

impl IrohTransport {
    /// Build the endpoint, register LAN (mDNS) discovery, and start the accept loop.
    ///
    /// - `incoming_tx` receives `(peer_id, message)` for every inbound frame.
    /// - `disconnect_tx` is notified with a peer id whenever an *inbound* connection
    ///   closes; outbound connections report through the `disconnect_tx` passed to
    ///   [`IrohTransport::connect`].
    pub async fn new(
        secret_key: SecretKey,
        config: &MeshConfig,
        incoming_tx: mpsc::Sender<(NodeId, Message)>,
        disconnect_tx: mpsc::Sender<NodeId>,
    ) -> Result<Self> {
        let bind_addr = config.bind_addr;
        let relay_disabled = matches!(config.relay_mode, RelayMode::Disabled);
        let enable_mdns = config.enable_mdns;
        let connect_timeout = config.connect_timeout;
        // Start from `presets::Minimal` (crypto provider only) and add relays and
        // address lookups explicitly, so the relay choice and the discovery choice
        // are independent. Relay `Default` + lookup `N0` is exactly `presets::N0`.
        let mut builder = Endpoint::builder(presets::Minimal)
            .secret_key(secret_key)
            .alpns(vec![MESH_ALPN.to_vec()])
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
        let closing = Arc::new(AtomicBool::new(false));

        let proto = MeshProto {
            connections: connections.clone(),
            incoming_tx: incoming_tx.clone(),
            disconnect_tx,
            closing: closing.clone(),
        };
        let router = Router::builder(endpoint.clone())
            .accept(MESH_ALPN, proto)
            .spawn();

        debug!("iroh endpoint bound: id={}", endpoint.id().fmt_short());

        Ok(Self {
            endpoint,
            router,
            mdns,
            connections,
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

    /// The URL of the home relay this node is currently connected to, if any.
    pub fn home_relay(&self) -> Option<RelayUrl> {
        self.endpoint
            .home_relay_status()
            .get()
            .into_iter()
            .find(|status| status.is_connected())
            .map(|status| status.url().clone())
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
        let conn = tokio::time::timeout(self.connect_timeout, self.endpoint.connect(addr, MESH_ALPN))
            .await
            .map_err(|_| MeshError::Transport("connect timed out".into()))?
            .map_err(|e| MeshError::Transport(format!("connect failed: {e}")))?;
        // Open the single long-lived bi-stream. We must write before the peer's
        // accept_bi() resolves; the first ConnectRequest frame (sent by the caller
        // via the returned PeerSender) does that.
        let (send, recv) = conn
            .open_bi()
            .await
            .map_err(|e| MeshError::Transport(format!("open_bi failed: {e}")))?;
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

    /// A clone of the mDNS handle, if LAN discovery is available. The discovery actor
    /// calls `.subscribe()` on it to learn which local peers exist so it can dial them
    /// (replacing the old UDP broadcast request/response).
    pub fn mdns(&self) -> Option<MdnsAddressLookup> {
        self.mdns.clone()
    }

    pub async fn send_to(&self, peer: NodeId, msg: Message) -> Result<()> {
        let conns = self.connections.lock().await;
        if let Some(entry) = conns.get(&peer) {
            entry.sender.send(msg).await.map_err(|_| MeshError::PeerNotFound)
        } else {
            Err(MeshError::PeerNotFound)
        }
    }

    pub async fn broadcast_msg(&self, msg: Message) {
        let conns = self.connections.lock().await;
        for (id, entry) in conns.iter() {
            if entry.sender.send(msg.clone()).await.is_err() {
                warn!("Failed to send to {id}");
            }
        }
    }

    pub async fn disconnect(&self, peer: &NodeId) {
        self.connections.lock().await.remove(peer);
    }

    pub async fn connected_peers(&self) -> Vec<NodeId> {
        self.connections.lock().await.keys().copied().collect()
    }

    pub async fn peer_count(&self) -> usize {
        self.connections.lock().await.len()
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
    incoming_tx: mpsc::Sender<(NodeId, Message)>,
    disconnect_tx: mpsc::Sender<NodeId>,
    closing: Arc<AtomicBool>,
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
        // accept_bi() resolves once the dialer writes its first frame.
        let (send, recv) = conn.accept_bi().await?;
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
    incoming_tx: mpsc::Sender<(NodeId, Message)>,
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
    let (tx, rx) = mpsc::channel::<Message>(64);
    let sender = PeerSender { tx };
    let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
    map.insert(
        peer,
        PeerEntry {
            sender: sender.clone(),
            conn_id,
            dialer,
            conn: conn.clone(),
        },
    );
    drop(map);
    tokio::spawn(run_peer_loop(
        peer,
        conn_id,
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
/// decode inbound frames to `incoming_tx`. Mirrors the old TCP `spawn_connection`
/// loop, minus the "learn peer id from first message" step.
#[allow(clippy::too_many_arguments)]
async fn run_peer_loop(
    peer: NodeId,
    conn_id: u64,
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
    mut write_rx: mpsc::Receiver<Message>,
    connections: Connections,
    incoming_tx: mpsc::Sender<(NodeId, Message)>,
    disconnect_tx: mpsc::Sender<NodeId>,
) {
    let mut framed_write = FramedWrite::new(send, MessageCodec);
    let mut framed_read = FramedRead::new(recv, MessageCodec);

    loop {
        tokio::select! {
            maybe_msg = write_rx.recv() => {
                match maybe_msg {
                    Some(msg) => {
                        if framed_write.send(msg).await.is_err() {
                            break;
                        }
                    }
                    // The PeerSender was dropped (e.g. disconnect requested).
                    None => break,
                }
            }
            frame = framed_read.next() => {
                match frame {
                    Some(Ok(msg)) => {
                        if incoming_tx.send((peer, msg)).await.is_err() {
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
