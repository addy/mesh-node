use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::UdpSocket;
use tracing::{debug, warn};

use crate::protocol::messages::Message;

/// UDP transport for discovery and SWIM protocol messages.
pub struct UdpTransport {
    socket: Arc<UdpSocket>,
    discovery_port: u16,
}

impl UdpTransport {
    pub async fn bind(addr: SocketAddr, discovery_port: u16) -> crate::error::Result<Self> {
        let socket = UdpSocket::bind(addr).await?;
        socket.set_broadcast(true)?;
        debug!("UDP bound on {}", socket.local_addr()?);
        Ok(Self {
            socket: Arc::new(socket),
            discovery_port,
        })
    }

    /// Bind with SO_REUSEPORT so multiple nodes on the same machine can share the port.
    pub async fn bind_reuse(addr: SocketAddr, discovery_port: u16) -> crate::error::Result<Self> {
        use std::net::UdpSocket as StdUdpSocket;

        let std_socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        std_socket.set_reuse_address(true)?;
        #[cfg(unix)]
        std_socket.set_reuse_port(true)?;
        std_socket.set_broadcast(true)?;
        std_socket.set_nonblocking(true)?;
        std_socket.bind(&addr.into())?;

        let std_udp: StdUdpSocket = std_socket.into();
        let socket = UdpSocket::from_std(std_udp)?;
        debug!("UDP (reuse) bound on {}", socket.local_addr()?);
        Ok(Self {
            socket: Arc::new(socket),
            discovery_port,
        })
    }

    pub fn socket(&self) -> Arc<UdpSocket> {
        self.socket.clone()
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Send a message to a specific address.
    pub async fn send_to(&self, msg: &Message, addr: SocketAddr) -> crate::error::Result<()> {
        let data = msg.encode()?;
        self.socket.send_to(&data, addr).await?;
        Ok(())
    }

    /// Broadcast a message on the discovery port to the LAN.
    pub async fn broadcast(&self, msg: &Message) -> crate::error::Result<()> {
        let data = msg.encode()?;
        let broadcast_addr: SocketAddr = format!("255.255.255.255:{}", self.discovery_port)
            .parse()
            .unwrap();
        self.socket.send_to(&data, broadcast_addr).await?;
        debug!("Broadcast sent to {broadcast_addr}");
        Ok(())
    }

    /// Receive a single message and the sender's address.
    pub async fn recv_from(&self) -> crate::error::Result<(Message, SocketAddr)> {
        let mut buf = vec![0u8; 65535];
        loop {
            let (len, addr) = self.socket.recv_from(&mut buf).await?;
            match Message::decode(&buf[..len]) {
                Ok(msg) => return Ok((msg, addr)),
                Err(e) => {
                    warn!("UDP decode error from {addr}: {e}");
                    continue;
                }
            }
        }
    }
}
