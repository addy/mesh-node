use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures::stream::StreamExt;
use futures::SinkExt;
use socket2::SockRef;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};
use tokio_util::codec::Framed;
use tracing::{debug, error, warn};

use crate::identity::NodeId;
use crate::protocol::codec::MessageCodec;
use crate::protocol::messages::Message;

/// A handle to send messages to a specific peer over TCP.
#[derive(Clone)]
pub struct PeerSender {
    tx: mpsc::Sender<Message>,
}

impl PeerSender {
    pub async fn send(&self, msg: Message) -> Result<(), mpsc::error::SendError<Message>> {
        self.tx.send(msg).await
    }
}

/// Manages TCP connections: listening, connecting, sending, and receiving.
pub struct TcpTransport {
    listener_addr: SocketAddr,
    connections: Arc<Mutex<HashMap<NodeId, PeerSender>>>,
    incoming_tx: mpsc::Sender<(NodeId, Message)>,
    connect_timeout: Duration,
}

impl TcpTransport {
    pub fn new(
        listener_addr: SocketAddr,
        incoming_tx: mpsc::Sender<(NodeId, Message)>,
        connect_timeout: Duration,
    ) -> Self {
        Self {
            listener_addr,
            connections: Arc::new(Mutex::new(HashMap::new())),
            incoming_tx,
            connect_timeout,
        }
    }

    /// Start accepting inbound TCP connections. Returns the actual bound address.
    pub async fn listen(
        &self,
    ) -> crate::error::Result<(TcpListener, SocketAddr)> {
        let listener = TcpListener::bind(self.listener_addr).await?;
        let addr = listener.local_addr()?;
        debug!("TCP listening on {addr}");
        Ok((listener, addr))
    }

    /// Accept loop: spawns a task per inbound connection.
    pub fn spawn_accept_loop(
        &self,
        listener: TcpListener,
        disconnect_tx: mpsc::Sender<NodeId>,
    ) {
        let connections = self.connections.clone();
        let incoming_tx = self.incoming_tx.clone();

        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, peer_addr)) => {
                        debug!("Inbound TCP from {peer_addr}");
                        enable_keepalive(&stream);
                        Self::spawn_connection(
                            stream,
                            None,
                            connections.clone(),
                            incoming_tx.clone(),
                            disconnect_tx.clone(),
                        );
                    }
                    Err(e) => {
                        error!("TCP accept error: {e}");
                    }
                }
            }
        });
    }

    /// Establish an outbound connection and register it.
    pub async fn connect(
        &self,
        peer_id: NodeId,
        addr: SocketAddr,
        disconnect_tx: mpsc::Sender<NodeId>,
    ) -> crate::error::Result<PeerSender> {
        let stream = tokio::time::timeout(self.connect_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))??;
        enable_keepalive(&stream);
        debug!("Outbound TCP to {peer_id} at {addr}");

        let sender = Self::spawn_connection(
            stream,
            Some(peer_id),
            self.connections.clone(),
            self.incoming_tx.clone(),
            disconnect_tx,
        );
        Ok(sender)
    }

    /// Establish an outbound connection to an unknown peer (no known NodeId yet).
    /// The peer's ID will be learned from the first message received.
    pub async fn connect_unknown(
        &self,
        addr: SocketAddr,
        disconnect_tx: mpsc::Sender<NodeId>,
    ) -> crate::error::Result<PeerSender> {
        let stream = tokio::time::timeout(self.connect_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))??;
        enable_keepalive(&stream);
        debug!("Outbound TCP to unknown peer at {addr}");

        let sender = Self::spawn_connection(
            stream,
            None,
            self.connections.clone(),
            self.incoming_tx.clone(),
            disconnect_tx,
        );
        Ok(sender)
    }

    fn spawn_connection(
        stream: TcpStream,
        known_id: Option<NodeId>,
        connections: Arc<Mutex<HashMap<NodeId, PeerSender>>>,
        incoming_tx: mpsc::Sender<(NodeId, Message)>,
        disconnect_tx: mpsc::Sender<NodeId>,
    ) -> PeerSender {
        let (write_tx, mut write_rx) = mpsc::channel::<Message>(64);
        let sender = PeerSender { tx: write_tx };

        if let Some(id) = known_id {
            let sender_clone = sender.clone();
            let connections_clone = connections.clone();
            tokio::spawn(async move {
                connections_clone.lock().await.insert(id, sender_clone);
            });
        }

        let sender_for_register = sender.clone();

        tokio::spawn(async move {
            let framed = Framed::new(stream, MessageCodec);
            let (mut sink, mut stream_rx) = framed.split::<Message>();

            let mut peer_id = known_id;

            loop {
                tokio::select! {
                    Some(msg) = write_rx.recv() => {
                        if sink.send(msg).await.is_err() {
                            break;
                        }
                    }
                    frame = stream_rx.next() => {
                        match frame {
                            Some(Ok(msg)) => {
                                // Learn peer ID from first message if unknown
                                if peer_id.is_none() {
                                    let id = extract_node_id(&msg);
                                    if let Some(id) = id {
                                        peer_id = Some(id);
                                        connections.lock().await.insert(id, sender_for_register.clone());
                                    }
                                }

                                if let Some(id) = peer_id {
                                    if incoming_tx.send((id, msg)).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Some(Err(e)) => {
                                warn!("TCP read error: {e}");
                                break;
                            }
                            None => break,
                        }
                    }
                }
            }

            // Cleanup
            if let Some(id) = peer_id {
                connections.lock().await.remove(&id);
                let _ = disconnect_tx.send(id).await;
                debug!("TCP connection to {id} closed");
            }
        });

        sender
    }

    pub async fn send_to(&self, peer: NodeId, msg: Message) -> crate::error::Result<()> {
        let conns = self.connections.lock().await;
        if let Some(sender) = conns.get(&peer) {
            sender
                .send(msg)
                .await
                .map_err(|_| crate::error::MeshError::PeerNotFound)
        } else {
            Err(crate::error::MeshError::PeerNotFound)
        }
    }

    pub async fn broadcast_msg(&self, msg: Message) {
        let conns = self.connections.lock().await;
        for (id, sender) in conns.iter() {
            if sender.send(msg.clone()).await.is_err() {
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
}

fn enable_keepalive(stream: &TcpStream) {
    let sock = SockRef::from(stream);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let keepalive = keepalive.with_retries(3);

    if let Err(e) = sock.set_tcp_keepalive(&keepalive) {
        warn!("Failed to set TCP keepalive: {e}");
    }
}

fn extract_node_id(msg: &Message) -> Option<NodeId> {
    match msg {
        Message::ConnectRequest { from } => Some(from.id),
        Message::ConnectAccept { from } => Some(from.id),
        Message::ConnectReject { from, .. } => Some(*from),
        Message::Leave { id } => Some(*id),
        Message::ScuttlebuttDigest { from, .. } => Some(*from),
        Message::ScuttlebuttDelta { from, .. } => Some(*from),
        Message::Gossip { from, .. } => Some(*from),
        Message::IHave { from, .. } => Some(*from),
        Message::Graft { from, .. } => Some(*from),
        Message::Prune { from } => Some(*from),
        _ => None,
    }
}
