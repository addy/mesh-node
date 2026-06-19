use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

pub use iroh::EndpointId;

/// Unique identifier for a mesh node.
///
/// This is the node's iroh [`EndpointId`] — an ed25519 public key. The same key
/// is the node's transport identity (used by iroh for authenticated QUIC
/// connections), its Scuttlebutt/Plumtree/topology key, and — via
/// [`NodeId::as_bytes`] — its chat encryption / invitation-signing public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NodeId(pub EndpointId);

impl NodeId {
    /// The raw 32-byte ed25519 public key.
    ///
    /// This is also the node's chat public key (ECIES recipient key + invitation
    /// signature verification key).
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// Generate a fresh random identity. Used by tests; production identities
    /// come from the iroh endpoint's secret key.
    pub fn random() -> Self {
        Self(iroh::SecretKey::generate().public())
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.fmt_short())
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({})", self.0.fmt_short())
    }
}

impl FromStr for NodeId {
    type Err = iroh::KeyParsingError;

    /// Parse a node id from its hex or base32 string form.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(EndpointId::from_str(s)?))
    }
}

impl From<EndpointId> for NodeId {
    fn from(id: EndpointId) -> Self {
        Self(id)
    }
}

impl From<NodeId> for EndpointId {
    fn from(node: NodeId) -> Self {
        node.0
    }
}

impl From<NodeId> for iroh::EndpointAddr {
    fn from(node: NodeId) -> Self {
        iroh::EndpointAddr::new(node.0)
    }
}

/// Publicly-shared information about a mesh node.
///
/// Addressing is by [`NodeId`] alone — iroh resolves the id to network paths via
/// its discovery services (n0 DNS/pkarr for WAN, mDNS for LAN) and relay fallback.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeInfo {
    pub id: NodeId,
}
