use std::collections::BTreeMap;

/// Model-safe node identifier. Maps 1:1 to Stateright `Id` index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModelNodeId(pub u8);

/// Deterministic, hashable message identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModelMessageId {
    pub origin: u8,
    pub seq: u16,
}

/// Finite payload enum (replaces `Vec<u8>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Payload {
    Empty,
    Data(u8),
}

/// Finite key enum (replaces `String` keys in scuttlebutt).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScuttlebuttKey {
    Heartbeat,
    TcpAddr,
}

/// A single scuttlebutt entry: value + version.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScuttlebuttEntry {
    pub value: Payload,
    pub version: u64,
}

/// Digest item for a single key: (key, max_version).
pub type DigestEntry = (ScuttlebuttKey, u64);

/// Full digest for one node: (node_id, vec of key digests).
pub type NodeDigest = (ModelNodeId, Vec<DigestEntry>);

/// A single delta: (node_id, key, value, version).
pub type Delta = (ModelNodeId, ScuttlebuttKey, Payload, u64);

/// Configuration for the model checker.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ModelConfig {
    pub node_count: u8,
    pub max_ticks: u64,
    pub max_cached_messages: usize,
    pub min_degree: usize,
    pub max_degree: usize,
    /// Logical clock ticks before a node is considered dead.
    pub failure_threshold: u64,
    /// Logical clock ticks before an IHave is considered expired.
    pub ihave_timeout_ticks: u64,
    /// Maximum version number for scuttlebutt entries (caps state space).
    pub max_version: u64,
    /// Maximum number of in-flight messages in the network (bounds BFS).
    pub max_network_messages: usize,
}

impl Default for ModelConfig {
    fn default() -> Self {
        Self {
            node_count: 3,
            max_ticks: 2,
            max_cached_messages: 3,
            min_degree: 2,
            max_degree: 3,
            failure_threshold: 2,
            ihave_timeout_ticks: 1,
            max_version: 3,
            max_network_messages: 12,
        }
    }
}

/// Per-node scuttlebutt state: node -> (key -> entry).
pub type ScuttlebuttMap = BTreeMap<ModelNodeId, BTreeMap<ScuttlebuttKey, ScuttlebuttEntry>>;
