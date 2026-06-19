use std::net::SocketAddr;
use std::time::Duration;

use iroh::RelayMode;
use iroh_tickets::endpoint::EndpointTicket;

/// Configuration for a mesh node.
#[derive(Debug, Clone)]
pub struct MeshConfig {
    /// Optional fixed UDP socket to bind the iroh endpoint to. `None` lets iroh
    /// pick an ephemeral port (the usual choice — peers are addressed by NodeId,
    /// not socket address).
    pub bind_addr: Option<SocketAddr>,
    /// Relay configuration. `RelayMode::Default` uses n0's public relays for NAT
    /// traversal / fallback; `RelayMode::Disabled` is LAN/direct-only.
    pub relay_mode: RelayMode,
    /// Enable LAN auto-discovery via mDNS. Disable for hermetic environments
    /// (e.g. tests) that bootstrap purely via seeds.
    pub enable_mdns: bool,

    // ── Topology ─────────────────────────────────────────────────────
    /// Minimum number of direct connections per node.
    pub min_degree: usize,
    /// Maximum number of direct connections per node.
    pub max_degree: usize,
    /// Interval between topology audit / rebalance checks.
    pub rebalance_interval: Duration,

    // ── Discovery ────────────────────────────────────────────────────
    /// Seed peers to bootstrap from (empty = rely on LAN mDNS discovery). Each
    /// ticket carries a NodeId plus addressing hints (home relay / direct addrs).
    pub seed_peers: Vec<EndpointTicket>,
    /// Maximum number of discovery retries before going offline.
    pub max_discovery_retries: u32,
    /// Base delay for exponential backoff in recovery mode.
    pub recovery_base_delay: Duration,

    // ── Connectivity ─────────────────────────────────────────────────
    /// Timeout for outbound connection attempts. Iroh's first connect can take
    /// seconds (discovery + hole-punch + relay), so this is generous.
    pub connect_timeout: Duration,
    /// Time to wait for min_degree connections before returning from start().
    pub startup_readiness_timeout: Duration,

    // ── Scuttlebutt ──────────────────────────────────────────────────
    /// Interval between Scuttlebutt gossip rounds (digest exchange).
    pub gossip_interval: Duration,
    /// Interval between local heartbeat bumps.
    pub heartbeat_interval: Duration,
    /// Interval between phi accrual failure-detection checks.
    pub phi_check_interval: Duration,
    /// Phi threshold above which a node is declared dead.
    pub phi_threshold: f64,
    /// Maximum number of heartbeat inter-arrival samples to keep.
    pub phi_max_samples: usize,

    // ── Plumtree ─────────────────────────────────────────────────────
    /// Timeout before grafting on a missing IHave message.
    pub ihave_timeout: Duration,
    /// Interval for checking expired IHave timers.
    pub ihave_check_interval: Duration,
    /// Maximum number of cached broadcast messages.
    pub max_cached_messages: usize,

    // ── Chat / Identity ────────────────────────────────────────────
    /// Deterministic identity seed (the iroh secret key + ed25519 chat key are
    /// both derived from this). None = random.
    pub keypair_seed: Option<[u8; 32]>,
    /// Require invitation for incoming connections.
    pub require_invitation: bool,
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self {
            bind_addr: None,
            relay_mode: RelayMode::Default,
            enable_mdns: true,

            min_degree: 2,
            max_degree: 3,
            rebalance_interval: Duration::from_secs(5),

            seed_peers: Vec::new(),
            max_discovery_retries: 10,
            recovery_base_delay: Duration::from_millis(500),

            connect_timeout: Duration::from_secs(10),
            startup_readiness_timeout: Duration::from_secs(8),

            gossip_interval: Duration::from_secs(1),
            heartbeat_interval: Duration::from_millis(500),
            phi_check_interval: Duration::from_secs(1),
            phi_threshold: 8.0,
            phi_max_samples: 200,

            ihave_timeout: Duration::from_millis(500),
            ihave_check_interval: Duration::from_millis(100),
            max_cached_messages: 1000,

            keypair_seed: None,
            require_invitation: false,
        }
    }
}

impl MeshConfig {
    /// Returns a config with defaults tuned for WAN (high-latency, less reliable) networks.
    pub fn wan_default() -> Self {
        Self {
            heartbeat_interval: Duration::from_secs(2),
            gossip_interval: Duration::from_secs(5),
            phi_check_interval: Duration::from_secs(5),
            phi_threshold: 16.0,
            ihave_timeout: Duration::from_secs(3),
            ihave_check_interval: Duration::from_millis(500),
            rebalance_interval: Duration::from_secs(30),
            recovery_base_delay: Duration::from_secs(2),
            connect_timeout: Duration::from_secs(20),
            startup_readiness_timeout: Duration::from_secs(15),
            ..Default::default()
        }
    }
}
