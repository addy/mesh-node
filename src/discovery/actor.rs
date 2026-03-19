use std::net::SocketAddr;
use std::sync::Arc;

use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::time::{sleep, Duration};
use tracing::{info, warn};

use crate::config::MeshConfig;
use crate::discovery::broadcast as discovery;
use crate::event::MeshEvent;
use crate::identity::{NodeId, NodeInfo};
use crate::protocol::messages::Message;
use crate::transport::tcp::TcpTransport;
use crate::transport::udp::UdpTransport;

/// Commands sent to the DiscoveryActor.
pub enum DiscoveryCommand {
    /// Trigger a re-discovery cycle (e.g., after all connections lost).
    Rediscover,
}

/// Query to get current members for discovery responses.
pub struct MemberQuery(pub oneshot::Sender<Vec<NodeInfo>>);

pub struct DiscoveryActor {
    our_id: NodeId,
    our_info: NodeInfo,
    config: MeshConfig,
    tcp: Arc<TcpTransport>,
    event_tx: broadcast::Sender<MeshEvent>,
    disconnect_tx: mpsc::Sender<NodeId>,
    cmd_rx: mpsc::Receiver<DiscoveryCommand>,
    member_query_tx: mpsc::Sender<MemberQuery>,
    mut_event_rx: broadcast::Receiver<MeshEvent>,
    /// Signalled after the initial discovery cycle completes.
    ready_tx: Option<oneshot::Sender<()>>,
}

impl DiscoveryActor {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        our_id: NodeId,
        our_info: NodeInfo,
        config: MeshConfig,
        tcp: Arc<TcpTransport>,
        event_tx: broadcast::Sender<MeshEvent>,
        disconnect_tx: mpsc::Sender<NodeId>,
        cmd_rx: mpsc::Receiver<DiscoveryCommand>,
        member_query_tx: mpsc::Sender<MemberQuery>,
        ready_tx: oneshot::Sender<()>,
    ) -> Self {
        let mut_event_rx = event_tx.subscribe();
        Self {
            our_id,
            our_info,
            config,
            tcp,
            event_tx,
            disconnect_tx,
            cmd_rx,
            member_query_tx,
            mut_event_rx,
            ready_tx: Some(ready_tx),
        }
    }

    pub async fn run(mut self) {
        // Start the discovery responder immediately so we can respond to
        // other nodes' discovery requests while performing our own discovery.
        self.spawn_discovery_responder().await;

        // Initial discovery
        self.discover().await;

        // Signal that initial discovery is complete
        if let Some(tx) = self.ready_tx.take() {
            let _ = tx.send(());
        }

        // After initial discovery, listen for events
        loop {
            tokio::select! {
                Some(cmd) = self.cmd_rx.recv() => {
                    match cmd {
                        DiscoveryCommand::Rediscover => {
                            info!("Re-discovery triggered");
                            self.discover().await;
                        }
                    }
                }

                event = self.mut_event_rx.recv() => {
                    if let Ok(MeshEvent::Disconnected) = event {
                        info!("Disconnected event received, starting recovery discovery");
                        self.discover().await;
                    }
                }
            }
        }
    }

    async fn discover(&mut self) {
        if self.config.seed_peers.is_empty() {
            self.discover_via_broadcast().await;
        } else {
            self.discover_via_seeds().await;
        }
    }

    async fn discover_via_broadcast(&mut self) {
        let discovery_udp = match UdpTransport::bind(
            "0.0.0.0:0".parse().unwrap(),
            self.config.discovery_port,
        )
        .await
        {
            Ok(u) => Arc::new(u),
            Err(e) => {
                warn!("Failed to bind discovery UDP: {e}");
                return;
            }
        };

        let result = discovery::discover_peers(
            &discovery_udp,
            self.our_id,
            self.our_info.tcp_addr,
            self.our_info.pub_key,
            &self.config,
        )
        .await;

        if let Some(discovery_result) = result {
            let peers_to_connect: Vec<NodeInfo> = discovery_result
                .peers
                .into_iter()
                .take(self.config.max_degree)
                .collect();

            for peer in peers_to_connect {
                self.connect_to_peer(peer).await;
            }
        } else {
            info!("No peers discovered — we are the first node");
        }
    }

    async fn discover_via_seeds(&mut self) {
        let connect_msg = Message::ConnectRequest {
            from: self.our_info.clone(),
        };

        let mut connected = 0;
        for addr in self.config.seed_peers.clone() {
            if connected >= self.config.max_degree {
                break;
            }
            // Skip ourselves
            if addr == self.our_info.tcp_addr {
                continue;
            }
            match self
                .tcp
                .connect_unknown(addr, self.disconnect_tx.clone())
                .await
            {
                Ok(sender) => {
                    if sender.send(connect_msg.clone()).await.is_ok() {
                        info!("Connected to seed peer at {addr}");
                        connected += 1;
                    }
                }
                Err(e) => {
                    warn!("Failed to connect to seed {addr}: {e}");
                }
            }
        }

        if connected == 0 {
            info!("No seed peers reachable — we are the first node");
        }
    }

    async fn connect_to_peer(&self, peer: NodeInfo) {
        let connect_msg = Message::ConnectRequest {
            from: self.our_info.clone(),
        };

        match self
            .tcp
            .connect(peer.id, peer.tcp_addr, self.disconnect_tx.clone())
            .await
        {
            Ok(sender) => {
                if sender.send(connect_msg).await.is_ok() {
                    info!("Connected to peer {} via discovery", peer.id);
                    let _ = self.event_tx.send(MeshEvent::ConnectionEstablished(peer.id));
                }
            }
            Err(e) => {
                warn!("Failed to connect to peer {}: {e}", peer.id);
            }
        }
    }

    async fn spawn_discovery_responder(&self) {
        let listen_addr: SocketAddr = format!("0.0.0.0:{}", self.config.discovery_port)
            .parse()
            .unwrap();

        let discovery_listener =
            match UdpTransport::bind_reuse(listen_addr, self.config.discovery_port).await {
                Ok(u) => Arc::new(u),
                Err(e) => {
                    warn!("Failed to bind discovery listener: {e}");
                    return;
                }
            };

        let (members_tx, members_rx) = mpsc::channel(16);
        discovery::spawn_discovery_responder(
            discovery_listener,
            self.our_id,
            self.our_info.tcp_addr,
            self.our_info.pub_key,
            members_rx,
        );

        // Periodically update the discovery responder with current members
        let member_query_tx = self.member_query_tx.clone();
        tokio::spawn(async move {
            loop {
                sleep(Duration::from_secs(5)).await;
                let (reply_tx, reply_rx) = oneshot::channel();
                if member_query_tx.send(MemberQuery(reply_tx)).await.is_err() {
                    break;
                }
                if let Ok(members) = reply_rx.await {
                    if members_tx.send(members).await.is_err() {
                        break;
                    }
                }
            }
        });
    }
}
