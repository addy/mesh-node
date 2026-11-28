use std::fmt;

#[derive(Debug)]
pub enum MeshError {
    Io(std::io::Error),
    Codec(Box<bincode::ErrorKind>),
    /// An iroh transport-layer error (bind, dial, stream, etc.).
    Transport(String),
    AlreadyRunning,
    NotRunning,
    PeerNotFound,
    ConnectionRejected(String),
    DiscoveryFailed,
    Shutdown,
    ActorStopped,
    /// Invalid user-supplied configuration (relay / discovery settings, ...).
    Config(String),
    /// Caller lacks trust authority for the requested action (e.g. invite/revoke).
    Unauthorized(String),
    /// Invalid caller input (e.g. oversized plaintext or malformed room name).
    InvalidInput(String),
}

impl fmt::Display for MeshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "IO error: {e}"),
            Self::Codec(e) => write!(f, "Codec error: {e}"),
            Self::Transport(e) => write!(f, "Transport error: {e}"),
            Self::AlreadyRunning => write!(f, "Node is already running"),
            Self::NotRunning => write!(f, "Node is not running"),
            Self::PeerNotFound => write!(f, "Peer not found"),
            Self::ConnectionRejected(reason) => write!(f, "Connection rejected: {reason}"),
            Self::DiscoveryFailed => write!(f, "Discovery failed after max retries"),
            Self::Shutdown => write!(f, "Node is shutting down"),
            Self::ActorStopped => write!(f, "Actor has stopped"),
            Self::Config(e) => write!(f, "Config error: {e}"),
            Self::Unauthorized(e) => write!(f, "Unauthorized: {e}"),
            Self::InvalidInput(e) => write!(f, "Invalid input: {e}"),
        }
    }
}

impl std::error::Error for MeshError {}

impl From<std::io::Error> for MeshError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<Box<bincode::ErrorKind>> for MeshError {
    fn from(e: Box<bincode::ErrorKind>) -> Self {
        Self::Codec(e)
    }
}

pub type Result<T> = std::result::Result<T, MeshError>;
