use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::sleep;
use tracing::{debug, info, warn};

use crate::config::MeshConfig;
use crate::identity::{NodeId, NodeInfo};
use crate::protocol::messages::Message;
use crate::transport::udp::UdpTransport;

/// Result of a discovery attempt.
pub struct DiscoveryResult {
    pub peers: Vec<NodeInfo>,
}

/// Run the discovery protocol: broadcast a request and collect responses.
pub async fn discover_peers(
    udp: &UdpTransport,
    our_id: NodeId,
    our_tcp_addr: SocketAddr,
    our_pub_key: [u8; 32],
    config: &MeshConfig,
) -> Option<DiscoveryResult> {
    let msg = Message::DiscoveryRequest {
        id: our_id,
        tcp_addr: our_tcp_addr,
        pub_key: our_pub_key,
    };

    let mut delay = config.recovery_base_delay;

    for attempt in 0..config.max_discovery_retries {
        debug!("Discovery attempt {}/{}", attempt + 1, config.max_discovery_retries);

        if let Err(e) = udp.broadcast(&msg).await {
            warn!("Discovery broadcast failed: {e}");
        }

        // Collect responses for a short window
        let mut peers = Vec::new();
        let deadline = sleep(Duration::from_millis(500));
        tokio::pin!(deadline);

        loop {
            tokio::select! {
                _ = &mut deadline => break,
                result = udp.recv_from() => {
                    match result {
                        Ok((Message::DiscoveryResponse { id, tcp_addr, pub_key, members }, _)) => {
                            if id != our_id {
                                peers.push(NodeInfo { id, tcp_addr, pub_key });
                                for m in members {
                                    if m.id != our_id && !peers.iter().any(|p| p.id == m.id) {
                                        peers.push(m);
                                    }
                                }
                            }
                        }
                        Ok(_) => {} // Ignore non-discovery messages during discovery
                        Err(e) => {
                            warn!("UDP recv error during discovery: {e}");
                            break;
                        }
                    }
                }
            }
        }

        if !peers.is_empty() {
            info!("Discovered {} peer(s)", peers.len());
            return Some(DiscoveryResult { peers });
        }

        // Exponential backoff
        sleep(delay).await;
        delay = (delay * 2).min(Duration::from_secs(30));
    }

    warn!("Discovery failed after {} retries", config.max_discovery_retries);
    None
}

/// Spawn a task that listens for discovery requests and responds.
pub fn spawn_discovery_responder(
    udp: Arc<UdpTransport>,
    our_id: NodeId,
    our_tcp_addr: SocketAddr,
    our_pub_key: [u8; 32],
    members_rx: mpsc::Receiver<Vec<NodeInfo>>,
) {
    let members = Arc::new(tokio::sync::Mutex::new(Vec::<NodeInfo>::new()));

    // Spawn a task to keep members up-to-date
    let members_updater = members.clone();
    let mut members_rx = members_rx;
    tokio::spawn(async move {
        while let Some(new_members) = members_rx.recv().await {
            *members_updater.lock().await = new_members;
        }
    });

    tokio::spawn(async move {
        loop {
            match udp.recv_from().await {
                Ok((Message::DiscoveryRequest { id, .. }, src)) => {
                    if id == our_id {
                        continue;
                    }
                    debug!("Discovery request from {id} at {src}");

                    let current_members = members.lock().await.clone();
                    let response = Message::DiscoveryResponse {
                        id: our_id,
                        tcp_addr: our_tcp_addr,
                        pub_key: our_pub_key,
                        members: current_members,
                    };
                    if let Err(e) = udp.send_to(&response, src).await {
                        warn!("Failed to send discovery response: {e}");
                    }
                }
                Ok(_) => {} // Ignore non-discovery messages on this listener
                Err(e) => {
                    warn!("Discovery responder recv error: {e}");
                    sleep(Duration::from_millis(100)).await;
                }
            }
        }
    });
}
