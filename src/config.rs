use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use iroh::tls::CaTlsConfig;
use iroh::RelayMode;
use iroh_tickets::endpoint::EndpointTicket;
use url::Url;

/// How the node publishes its address and looks up peers' addresses by NodeId
/// (iroh "address lookup", a.k.a. discovery). Independent of the relay choice.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AddressLookupMode {
    /// n0's public DNS / pkarr servers (what `presets::N0` uses).
    #[default]
    N0,
    /// A self-hosted iroh-dns-server: publish + resolve via the pkarr relay over
    /// HTTP, plus DNS lookups under `dns_origin` when that is set.
    Custom {
        pkarr_relay: Url,
        dns_origin: Option<String>,
    },
    /// No global address lookup (tickets / mDNS only).
    None,
}

/// Configuration for a mesh node.
///
/// `Debug` is hand-written so relay auth tokens and the identity seed never
/// end up in logs.
#[derive(Clone)]
pub struct MeshConfig {
    /// Optional fixed UDP socket to bind the iroh endpoint to. `None` lets iroh
    /// pick an ephemeral port (the usual choice — peers are addressed by NodeId,
    /// not socket address).
    pub bind_addr: Option<SocketAddr>,
    /// Relay configuration. `RelayMode::Default` uses n0's public relays for NAT
    /// traversal / fallback; `RelayMode::Disabled` uses direct paths only (address
    /// lookup is separate: see `address_lookup`).
    pub relay_mode: RelayMode,
    /// Global address lookup (publishing + resolving NodeId -> addresses).
    pub address_lookup: AddressLookupMode,
    /// TLS roots used for relays / pkarr / DNS-over-HTTPS. `None` = iroh's
    /// default (embedded web PKI roots). Mostly for tests with self-signed relays.
    pub relay_ca_tls: Option<CaTlsConfig>,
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
    /// Optional inactivity timeout before expiring a ghost node that has
    /// fewer than `MIN_SAMPLES` heartbeat intervals. `None` defaults to
    /// `gossip_interval.saturating_mul(20).max(Duration::from_secs(15))`.
    pub ghost_timeout: Option<Duration>,

    // ── Plumtree ─────────────────────────────────────────────────────
    /// Timeout before grafting on a missing IHave message.
    pub ihave_timeout: Duration,
    /// Interval for checking expired IHave timers.
    pub ihave_check_interval: Duration,
    /// Maximum number of cached broadcast messages.
    pub max_cached_messages: usize,

    // ── Chat / Identity / Trust ────────────────────────────────────
    /// Deterministic identity seed (the iroh secret key + ed25519 chat key are
    /// both derived from this). None = random.
    pub keypair_seed: Option<[u8; 32]>,
    /// Require invitation for incoming connections.
    pub require_invitation: bool,
    /// Optional pinned Founder public key (root of trust and `mesh_id`).
    /// When `None`, runs in unpinned mode (`mesh_id = [0u8; 32]`) where the
    /// local key and any sponsor chain leading to it act as trusted roots.
    pub founder_pub_key: Option<[u8; 32]>,
    /// Optional file path for durable `0o600` persistence of verified
    /// invitations and revocations (`TrustStore`).
    pub trust_store_path: Option<PathBuf>,
    /// Optional initial display nickname sent in `ConnectRequest` hints.
    pub initial_nick: Option<String>,
    /// Optional single-use / bounded-use 32-byte join capability consumed on
    /// initial connect and zeroized once admitted (never persisted).
    pub join_token: Option<[u8; 32]>,
    /// Strict zero-retention forward secrecy mode: when `true`, `ChatActor`
    /// never stores decrypted messages in `ChatHistory` and refuses `SyncRequest`.
    pub ephemeral_mode: bool,
    /// Maximum offered or accepted file size in bytes (default: 50 MiB).
    pub max_file_size_bytes: u64,
}

impl std::fmt::Debug for MeshConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeshConfig")
            .field("bind_addr", &self.bind_addr)
            .field("relay_mode", &crate::netcfg::describe_relay_mode(&self.relay_mode))
            .field("address_lookup", &self.address_lookup)
            .field("relay_ca_tls", &self.relay_ca_tls.as_ref().map(|_| "<custom>"))
            .field("enable_mdns", &self.enable_mdns)
            .field("min_degree", &self.min_degree)
            .field("max_degree", &self.max_degree)
            .field("rebalance_interval", &self.rebalance_interval)
            .field("seed_peers", &self.seed_peers)
            .field("max_discovery_retries", &self.max_discovery_retries)
            .field("recovery_base_delay", &self.recovery_base_delay)
            .field("connect_timeout", &self.connect_timeout)
            .field("startup_readiness_timeout", &self.startup_readiness_timeout)
            .field("gossip_interval", &self.gossip_interval)
            .field("heartbeat_interval", &self.heartbeat_interval)
            .field("phi_check_interval", &self.phi_check_interval)
            .field("phi_threshold", &self.phi_threshold)
            .field("phi_max_samples", &self.phi_max_samples)
            .field("ghost_timeout", &self.ghost_timeout)
            .field("ihave_timeout", &self.ihave_timeout)
            .field("ihave_check_interval", &self.ihave_check_interval)
            .field("max_cached_messages", &self.max_cached_messages)
            .field("keypair_seed", &self.keypair_seed.map(|_| "<redacted>"))
            .field("require_invitation", &self.require_invitation)
            .field(
                "founder_pub_key",
                &self.founder_pub_key.map(|k| crate::crypto::to_hex(&k[..4])),
            )
            .field("trust_store_path", &self.trust_store_path)
            .field("initial_nick", &self.initial_nick)
            .field("join_token", &self.join_token.map(|_| "<redacted>"))
            .field("ephemeral_mode", &self.ephemeral_mode)
            .field("max_file_size_bytes", &self.max_file_size_bytes)
            .finish()
    }
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self {
            bind_addr: None,
            relay_mode: RelayMode::Default,
            address_lookup: AddressLookupMode::N0,
            relay_ca_tls: None,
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
            ghost_timeout: None,

            ihave_timeout: Duration::from_millis(500),
            ihave_check_interval: Duration::from_millis(100),
            max_cached_messages: 1000,

            keypair_seed: None,
            require_invitation: false,
            founder_pub_key: None,
            trust_store_path: None,
            initial_nick: None,
            join_token: None,
            ephemeral_mode: false,
            max_file_size_bytes: crate::file_transfer::DEFAULT_MAX_FILE_SIZE,
        }
    }
}

impl MeshConfig {
    /// Effective mesh identifier (`founder_pub_key` when pinned, else `[0u8; 32]`).
    pub fn mesh_id(&self) -> [u8; 32] {
        self.founder_pub_key.unwrap_or([0u8; 32])
    }

    /// Effective inactivity timeout for expiring `< MIN_SAMPLES` ghost nodes.
    pub fn effective_ghost_timeout(&self) -> Duration {
        self.ghost_timeout.unwrap_or_else(|| {
            self.gossip_interval
                .saturating_mul(20)
                .max(Duration::from_secs(15))
        })
    }
    /// Zeroize any secret material held in this config (`keypair_seed`).
    ///
    /// Note: `Drop` is not implemented directly on `MeshConfig` in Wave 1 because
    /// external callers construct it with struct update syntax (`..base`), which
    /// Rust forbids on `Drop` types with non-`Copy` fields (E0509). `MeshNode::start`
    /// immediately extracts `keypair_seed` into `Zeroizing<[u8; 32]>` before cloning
    /// `MeshConfig` into actors.
    pub fn zeroize_secrets(&mut self) {
        use zeroize::Zeroize;
        if let Some(ref mut seed) = self.keypair_seed {
            seed.zeroize();
        }
        self.keypair_seed = None;
        if let Some(ref mut token) = self.join_token {
            token.zeroize();
        }
        self.join_token = None;
    }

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
