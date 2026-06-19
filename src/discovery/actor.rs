use std::sync::Arc;

use futures::stream::StreamExt;
use iroh_mdns_address_lookup::DiscoveryEvent;
use tokio::sync::{broadcast, mpsc, oneshot};
use tracing::{info, warn};

use crate::config::MeshConfig;
use crate::event::MeshEvent;
use crate::identity::{NodeId, NodeInfo};
use crate::protocol::messages::Message;
use crate::transport::iroh::IrohTransport;

/// Commands sent to the DiscoveryActor.
pub enum DiscoveryCommand {
    /// Trigger a re-discovery cycle (e.g., after all connections lost).
    Rediscover,
}

pub struct DiscoveryActor {
    our_info: NodeInfo,
    config: MeshConfig,
    tcp: Arc<IrohTransport>,
    event_tx: broadcast::Sender<MeshEvent>,
    disconnect_tx: mpsc::Sender<NodeId>,
    cmd_rx: mpsc::Receiver<DiscoveryCommand>,
    mut_event_rx: broadcast::Receiver<MeshEvent>,
    /// Signalled after the initial discovery cycle completes.
    ready_tx: Option<oneshot::Sender<()>>,
}

impl DiscoveryActor {
    pub fn new(
        our_info: NodeInfo,
        config: MeshConfig,
        tcp: Arc<IrohTransport>,
        event_tx: broadcast::Sender<MeshEvent>,
        disconnect_tx: mpsc::Sender<NodeId>,
        cmd_rx: mpsc::Receiver<DiscoveryCommand>,
        ready_tx: oneshot::Sender<()>,
    ) -> Self {
        let mut_event_rx = event_tx.subscribe();
        Self {
            our_info,
            config,
            tcp,
            event_tx,
            disconnect_tx,
            cmd_rx,
            mut_event_rx,
            ready_tx: Some(ready_tx),
        }
    }

    pub async fn run(mut self) {
        // LAN auto-discovery runs continuously in the background: as mDNS surfaces
        // local peers, we dial them (up to max_degree). This replaces the old UDP
        // broadcast request/response cycle.
        self.spawn_lan_discovery();

        // Bootstrap via configured seed tickets (WAN / cross-network entry point).
        self.connect_to_seeds().await;

        // Signal that the initial discovery pass is complete.
        if let Some(tx) = self.ready_tx.take() {
            let _ = tx.send(());
        }

        loop {
            tokio::select! {
                Some(cmd) = self.cmd_rx.recv() => {
                    match cmd {
                        DiscoveryCommand::Rediscover => {
                            info!("Re-discovery triggered");
                            self.connect_to_seeds().await;
                        }
                    }
                }

                event = self.mut_event_rx.recv() => {
                    if let Ok(MeshEvent::Disconnected) = event {
                        info!("Disconnected event received, re-bootstrapping via seeds");
                        self.connect_to_seeds().await;
                    }
                }
            }
        }
    }

    /// Spawn a long-lived task that dials peers as mDNS discovers them on the LAN.
    /// No-op if mDNS is unavailable (bootstrap then relies on seeds).
    fn spawn_lan_discovery(&self) {
        let Some(mdns) = self.tcp.mdns() else {
            return;
        };
        let tcp = self.tcp.clone();
        let disconnect_tx = self.disconnect_tx.clone();
        let event_tx = self.event_tx.clone();
        let our_info = self.our_info.clone();
        let max_degree = self.config.max_degree;

        tokio::spawn(async move {
            let mut events = mdns.subscribe().await;
            while let Some(ev) = events.next().await {
                if let DiscoveryEvent::Discovered { endpoint_info, .. } = ev {
                    let peer = NodeId(endpoint_info.endpoint_id);
                    if peer == our_info.id {
                        continue;
                    }
                    if tcp.peer_count().await >= max_degree {
                        continue;
                    }
                    if tcp.connected_peers().await.contains(&peer) {
                        continue;
                    }
                    connect_to_peer(&tcp, &disconnect_tx, &event_tx, &our_info, peer).await;
                }
            }
        });
    }

    async fn connect_to_seeds(&self) {
        let mut connected = 0usize;
        for ticket in &self.config.seed_peers {
            if connected >= self.config.max_degree {
                break;
            }
            let addr = ticket.endpoint_addr().clone();
            // Skip ourselves.
            if addr.id == self.our_info.id.0 {
                continue;
            }
            let peer = NodeId(addr.id);
            let connect_msg = Message::ConnectRequest {
                from: self.our_info.clone(),
            };
            match self
                .tcp
                .connect_addr(addr, self.disconnect_tx.clone())
                .await
            {
                Ok(sender) => {
                    if sender.send(connect_msg).await.is_ok() {
                        info!("Connected to seed peer {peer}");
                        connected += 1;
                    }
                }
                Err(e) => {
                    warn!("Failed to connect to seed {peer}: {e}");
                }
            }
        }

        if connected == 0 && !self.config.seed_peers.is_empty() {
            info!("No seed peers reachable — we may be the first node");
        }
    }
}

/// Dial a peer by id and send the initial `ConnectRequest`.
async fn connect_to_peer(
    tcp: &Arc<IrohTransport>,
    disconnect_tx: &mpsc::Sender<NodeId>,
    event_tx: &broadcast::Sender<MeshEvent>,
    our_info: &NodeInfo,
    peer: NodeId,
) {
    let connect_msg = Message::ConnectRequest {
        from: our_info.clone(),
    };
    match tcp.connect(peer, disconnect_tx.clone()).await {
        Ok(sender) => {
            if sender.send(connect_msg).await.is_ok() {
                info!("Connected to peer {peer} via discovery");
                let _ = event_tx.send(MeshEvent::ConnectionEstablished(peer));
            }
        }
        Err(e) => {
            warn!("Failed to connect to peer {peer}: {e}");
        }
    }
}
