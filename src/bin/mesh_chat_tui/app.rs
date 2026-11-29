use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crossterm::event::{Event, EventStream, KeyCode, KeyEvent, KeyModifiers};
use futures::StreamExt;
use iroh::RelayMode;
use iroh_tickets::endpoint::EndpointTicket;
use mesh_node::chat::message::{validate_room_name, Channel};
use mesh_node::crypto;
use mesh_node::event::MeshEvent;
use mesh_node::file_transfer::{format_human_size, sanitize_filename};
use mesh_node::identity::NodeId;
use mesh_node::membership::actor::MemberInfo;
use mesh_node::netcfg::{
    self, check_ticket_relay_mismatch, describe_home_relay, parse_invite_bundle, parse_seed,
    DiscoverySettings, NetArgs, RelayBundle, RelayChoice, RelaySettings,
};
use mesh_node::protocol::messages::RejectReason;
use mesh_node::{
    ChatContent, KnockInfo, MeshConfig, MeshNode, NodeDiagnostics, PeerLinkDiag, SeedState,
};
use ratatui::DefaultTerminal;
use tokio::sync::{broadcast, oneshot};

use crate::config::{self, ChatConfig};
use crate::ui;
use crate::ui::input::TextInput;

const INPUT_HISTORY_CAP: usize = 50;

const KNOWN_COMMANDS: &[&str] = &[
    "/accept",
    "/approve",
    "/clear",
    "/decline",
    "/delete",
    "/deny",
    "/diag",
    "/dm",
    "/edit",
    "/export-key",
    "/help",
    "/invite",
    "/invite-link",
    "/join",
    "/knocks",
    "/me",
    "/members",
    "/nick",
    "/part",
    "/quit",
    "/react",
    "/reconnect",
    "/reply",
    "/revoke",
    "/search",
    "/seed",
    "/send",
    "/status",
    "/ticket",
    "/transfers",
    "/verify",
];

#[derive(Debug, Clone, Default)]
pub struct LaunchOptions {
    pub nick: Option<String>,
    pub seeds: Vec<String>,
    pub join: Option<String>,
    pub wan: bool,
    pub no_invite_only: bool,
    pub net: NetArgs,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ActivePane {
    General,
    Room(String),
    Direct(NodeId),
}

#[derive(Debug, Clone)]
struct TabCompletionState {
    prefix_start: usize,
    candidates: Vec<String>,
    idx: usize,
    last_result: String,
}

pub struct StartedNode {
    pub node: MeshNode,
    pub events: broadcast::Receiver<MeshEvent>,
    pub initial_members: Vec<MemberInfo>,
    pub initial_diag: NodeDiagnostics,
    pub connection_count: usize,
    pub relay_mode: RelayMode,
    pub min_degree: usize,
    pub seed_count: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Screen {
    Setup,
    Chat,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Popup {
    Invite,
    Members,
    Knocks,
    Diag,
    Search,
    Verify {
        peer_id: NodeId,
        pub_key: [u8; 32],
        nick: String,
        safety_number: String,
        emojis: [&'static str; 4],
        verified: bool,
    },
    Help,
    Identity,
    ExportKey { out_path: PathBuf },
    Confirm(String),
    ConfirmRevoke { pub_key: [u8; 32], display: String },
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayHealth {
    Connected,
    Connecting,
    Disabled,
    Error(String),
}

pub fn derive_relay_health(diag: &NodeDiagnostics) -> RelayHealth {
    if diag.relays_disabled {
        return RelayHealth::Disabled;
    }
    if diag.relay_status.iter().any(|r| r.connected) {
        return RelayHealth::Connected;
    }
    if diag.relay_status.iter().any(|r| r.auth_denied) {
        return RelayHealth::Error("relay auth denied".into());
    }
    if diag.relay_status.iter().any(|r| r.last_error.is_some()) {
        return RelayHealth::Error("relay error".into());
    }
    RelayHealth::Connecting
}

#[derive(Debug, Clone)]
pub struct ChatMsg {
    pub msg_id: [u8; 16],
    pub sender_nick: String,
    pub sender_pub_key: [u8; 32],
    pub is_self: bool,
    pub is_dm: bool,
    pub room: Option<String>,
    pub dm_peer_id: Option<[u8; 32]>,
    pub dm_target_nick: Option<String>,
    pub is_system: bool,
    pub text: String,
    pub timestamp_ms: u64,
    pub author_sig: Option<[u8; 64]>,
    pub reply_to: Option<[u8; 16]>,
    pub reactions: Vec<(String, Vec<[u8; 32]>)>,
    pub edited: bool,
    pub deleted: bool,
    pub delivered: bool,
}

#[derive(Debug, Clone)]
pub struct TuiFileOffer {
    pub transfer_id: [u8; 16],
    pub sender_nick: String,
    pub filename: String,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct ActiveFileTransfer {
    pub transfer_id: [u8; 16],
    pub filename: String,
    pub bytes_done: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    SendBroadcast(String),
    SendRoom(String, String),
    SendDM(NodeId, String, String),
    SendContent {
        channel: Channel,
        content: ChatContent,
        dm_target_nick: Option<String>,
    },
    OfferFile {
        channel: Channel,
        path: PathBuf,
        dm_target_nick: Option<String>,
    },
    AcceptFile {
        transfer_id: [u8; 16],
        filename: String,
        total_bytes: u64,
        dest_dir: PathBuf,
    },
    DeclineFile([u8; 16]),
    SendTyping(Channel),
    SetStatus(String),
    Invite([u8; 32]),
    Revoke([u8; 32]),
    SetNick(String),
    RefreshMembers,
    FinalizeJoin(NodeId),
    SyncHistory(NodeId),
    CreateInviteLink {
        uses: u32,
        ttl_mins: u64,
        include_relay_token: bool,
    },
    RefreshKnocks,
    RefreshDiagnostics,
    ApproveJoin(NodeId),
    DenyJoin(NodeId),
    AddSeed(EndpointTicket),
    RemoveSeed(NodeId),
    Reconnect,
    ListSeeds,
}

pub struct App {
    pub should_quit: bool,
    pub data_dir: PathBuf,
    launch: LaunchOptions,
    pub screen: Screen,
    pub setup_step: u8,
    pub setup_input: TextInput,
    /// Contextual hint shown under the current setup step (e.g. custom relay mismatch).
    pub setup_hint: Option<String>,
    /// Validation error shown under the current setup step.
    pub setup_error: Option<String>,
    /// Set when `--join` pre-configured seed/relay/discovery and only nick is needed.
    setup_join_preconfigured: bool,
    /// Single-use join token parsed from a `mesh-invite://v1/...` link (RAM only; never persisted).
    pub pending_join_token: Option<[u8; 32]>,

    pub keypair_seed: [u8; 32],
    pub our_pub_key: [u8; 32],
    pub our_nick: String,
    pub our_status: Option<String>,
    pub our_ticket: Option<String>,

    pub node: Option<MeshNode>,
    pub node_starting: bool,

    pub messages: Vec<ChatMsg>,
    pub input: TextInput,
    pub input_history: VecDeque<String>,
    pub history_idx: Option<usize>,
    pub history_draft: String,
    tab_state: Option<TabCompletionState>,

    pub panes: Vec<ActivePane>,
    pub active_pane_idx: usize,
    pub unread_counts: HashMap<ActivePane, usize>,
    pub highlighted_msg_id: Option<[u8; 16]>,

    pub scroll_offset: usize,
    pub auto_scroll: bool,
    pub unread_while_scrolled: usize,
    pub last_max_scroll: Cell<Option<usize>>,
    pub last_msg_inner_width: Cell<u16>,
    pub last_frame_width: Cell<u16>,
    pub sidebar_visible: Option<bool>,

    pub members: Vec<MemberInfo>,
    pub members_scroll: usize,
    pub pending_knocks: Vec<KnockInfo>,
    pub knocks_selected: usize,
    pub peer_links: HashMap<NodeId, PeerLinkDiag>,
    pub diagnostics: Option<NodeDiagnostics>,
    pub relay_health: RelayHealth,
    pub min_degree: usize,
    pub diag_scroll: u16,

    pub typing_peers: HashMap<(ActivePane, NodeId), Instant>,
    last_typing_sent: Option<(ActivePane, Instant)>,

    pub pending_file_offers: Vec<TuiFileOffer>,
    pub active_transfer: Option<ActiveFileTransfer>,

    pub popup: Option<Popup>,
    pub popup_input: TextInput,
    pub search_input: TextInput,
    pub search_selected: usize,

    pub status: Option<(String, Instant)>,
    /// Persistent rejection banner (cleared on ConnectionEstablished or Esc).
    pub rejection_banner: Option<String>,
    pub connection_count: usize,
    /// Active home relay, or "n0 default" / "disabled" / "custom: … (not connected)".
    pub relay_label: String,
    relay_mode: Option<RelayMode>,

    pub config: ChatConfig,
    pub pending_actions: Vec<Action>,

    pending_join_logs: Vec<(NodeId, Instant)>,
    seen_nodes: std::collections::HashSet<NodeId>,
    seen_msg_ids: std::collections::HashSet<([u8; 32], [u8; 16])>,
    last_saved_known_peers: Vec<String>,
    pub persist_history: bool,
    has_synced_history: bool,
}

impl App {
    #[allow(dead_code)]
    pub fn new() -> Self {
        Self::with_options(config::config_dir(), LaunchOptions::default())
    }

    pub fn with_options(data_dir: PathBuf, launch: LaunchOptions) -> Self {
        Self {
            should_quit: false,
            data_dir,
            launch,
            screen: Screen::Setup,
            setup_step: 0,
            setup_input: TextInput::new(),
            setup_hint: None,
            setup_error: None,
            setup_join_preconfigured: false,
            pending_join_token: None,
            keypair_seed: [0u8; 32],
            our_pub_key: [0u8; 32],
            our_nick: String::new(),
            our_status: None,
            our_ticket: None,
            node: None,
            node_starting: false,
            messages: Vec::new(),
            input: TextInput::new(),
            input_history: VecDeque::new(),
            history_idx: None,
            history_draft: String::new(),
            tab_state: None,
            panes: vec![ActivePane::General],
            active_pane_idx: 0,
            unread_counts: HashMap::new(),
            highlighted_msg_id: None,
            scroll_offset: 0,
            auto_scroll: true,
            unread_while_scrolled: 0,
            last_max_scroll: Cell::new(None),
            last_msg_inner_width: Cell::new(0),
            last_frame_width: Cell::new(80),
            sidebar_visible: None,
            members: Vec::new(),
            members_scroll: 0,
            pending_knocks: Vec::new(),
            knocks_selected: 0,
            peer_links: HashMap::new(),
            diagnostics: None,
            relay_health: RelayHealth::Connecting,
            min_degree: 2,
            diag_scroll: 0,
            typing_peers: HashMap::new(),
            last_typing_sent: None,
            pending_file_offers: Vec::new(),
            active_transfer: None,
            popup: None,
            popup_input: TextInput::new(),
            search_input: TextInput::new(),
            search_selected: 0,
            status: None,
            rejection_banner: None,
            connection_count: 0,
            relay_label: "starting…".into(),
            relay_mode: None,
            config: ChatConfig::default(),
            pending_actions: Vec::new(),
            pending_join_logs: Vec::new(),
            seen_nodes: std::collections::HashSet::new(),
            seen_msg_ids: std::collections::HashSet::new(),
            last_saved_known_peers: Vec::new(),
            persist_history: false,
            has_synced_history: false,
        }
    }

    /// Apply `--join` invite bundle into `self.config` and `self.pending_join_token`.
    pub fn apply_invite_bundle_str(&mut self, link: &str) -> Result<String, String> {
        let mut bundle = parse_invite_bundle(link).map_err(|e| format!("Invalid invite link: {e}"))?;
        let relay_cfg = bundle
            .relay
            .as_ref()
            .map(RelayBundle::to_settings)
            .unwrap_or_default();
        let discovery_cfg = bundle.discovery.clone().unwrap_or_default();
        if let Err(e) = relay_cfg.to_relay_mode_with_env_token(None) {
            bundle.zeroize_secrets();
            return Err(format!("Invalid invite relay: {e}"));
        }
        if let Err(e) = discovery_cfg.to_address_lookup() {
            bundle.zeroize_secrets();
            return Err(format!("Invalid invite discovery: {e}"));
        }
        let seed_str = EndpointTicket::new(bundle.seed.clone()).to_string();
        if !self.config.seed_peers.contains(&seed_str) {
            self.config.seed_peers.insert(0, seed_str);
        }
        self.config.founder_pub_key = bundle.founder_pub_key.map(|k| crypto::to_hex(&k));
        self.config.relay = relay_cfg;
        self.config.discovery = discovery_cfg;
        // Keep join_token in RAM only — NEVER written to config.toml!
        self.pending_join_token = bundle.join_token.take();
        let status = match bundle.sponsor_nick.as_deref() {
            Some(s) if !s.trim().is_empty() => {
                format!("Joining via {}'s invite...", sanitize_text(s))
            }
            _ => "Joining via invite link...".into(),
        };
        bundle.zeroize_secrets();
        Ok(status)
    }

    pub async fn run(mut self, mut terminal: DefaultTerminal) -> color_eyre::Result<()> {
        // Load identity.key, or create it if missing. Never replace an existing
        // file we can't use: exit with the error instead (main restores the
        // terminal first).
        self.keypair_seed = config::load_or_create_identity_in(&self.data_dir).map_err(|e| {
            color_eyre::eyre::eyre!(
                "{e}\nidentity.key was not changed; fix or move it, then restart."
            )
        })?;
        let kp = crypto::Keypair::from_seed(self.keypair_seed);
        self.our_pub_key = kp.pub_key_bytes();

        // Load config or enter setup. An invalid config.toml is reported on
        // screen and left untouched (never fall through to setup, which would
        // overwrite it).
        let mut start_now = false;
        let launch = self.launch.clone();
        match config::load_config_in(&self.data_dir) {
            Ok(Some(cfg)) => {
                self.our_nick = cfg.nick.clone();
                self.config = cfg;
                if let Some(ref nick) = launch.nick {
                    let trimmed = nick.trim();
                    if !trimmed.is_empty() {
                        self.our_nick = trimmed.to_string();
                        self.config.nick = self.our_nick.clone();
                    }
                }
                if let Some(ref join_link) = launch.join {
                    match self.apply_invite_bundle_str(join_link) {
                        Ok(status) => self.set_status(status),
                        Err(e) => self.popup = Some(Popup::Error(e)),
                    }
                }
                for seed in &launch.seeds {
                    if !self.config.seed_peers.contains(seed) {
                        self.config.seed_peers.push(seed.clone());
                    }
                }
                if launch.wan {
                    self.config.wan_mode = true;
                }
                if launch.no_invite_only {
                    self.config.require_invitation = false;
                }
                crate::apply_net_args_if_set(&mut self.config, &launch.net);
                self.screen = Screen::Chat;
                start_now = true;
            }
            Ok(None) => {
                if launch.wan {
                    self.config.wan_mode = true;
                }
                if launch.no_invite_only {
                    self.config.require_invitation = false;
                }
                for seed in &launch.seeds {
                    if !self.config.seed_peers.contains(seed) {
                        self.config.seed_peers.push(seed.clone());
                    }
                }
                let mut join_ok = false;
                if let Some(ref join_link) = launch.join {
                    match self.apply_invite_bundle_str(join_link) {
                        Ok(status) => {
                            self.set_status(status);
                            join_ok = true;
                        }
                        Err(e) => {
                            self.setup_error = Some(e);
                        }
                    }
                }
                crate::apply_net_args_if_set(&mut self.config, &launch.net);

                if let Some(ref nick) = launch.nick {
                    let trimmed = nick.trim();
                    if !trimmed.is_empty() {
                        self.our_nick = trimmed.to_string();
                        self.config.nick = self.our_nick.clone();
                        self.setup_input.set(trimmed);
                    }
                }

                if join_ok && !self.our_nick.is_empty() {
                    let _ = config::save_config_in(&self.data_dir, &self.config);
                    self.screen = Screen::Chat;
                    start_now = true;
                } else {
                    self.setup_join_preconfigured = join_ok;
                    self.screen = Screen::Setup;
                }
            }
            Err(e) => {
                self.screen = Screen::Chat;
                self.relay_label = "config error".into();
                self.popup = Some(Popup::Error(format!(
                    "Invalid config ({e}). The file was not changed; fix it and restart."
                )));
            }
        }

        // Load encrypted persisted chat history from disk (migrating legacy v1 automatically).
        self.persist_history = true;
        match config::try_load_history_in(&self.data_dir, &self.keypair_seed) {
            Ok(records) => {
                for stored in records {
                    if !stored.is_system
                        && !self
                            .seen_msg_ids
                            .insert((stored.sender_pub_key, stored.msg_id))
                    {
                        continue;
                    }
                    let (is_dm, room, dm_peer_id, dm_target_nick) = match stored.channel {
                        config::StoredChannel::Broadcast => (false, None, None, None),
                        config::StoredChannel::Room(r) => {
                            let safe_r = sanitize_text(&r);
                            self.ensure_pane(ActivePane::Room(safe_r.clone()));
                            (false, Some(safe_r), None, None)
                        }
                        config::StoredChannel::Direct { peer_id, peer_nick } => {
                            if let Some(bytes) = peer_id {
                                if let Ok(ep) = iroh::EndpointId::from_bytes(&bytes) {
                                    self.ensure_pane(ActivePane::Direct(NodeId(ep)));
                                }
                            }
                            (
                                true,
                                None,
                                peer_id,
                                peer_nick.map(|s| sanitize_text(&s)),
                            )
                        }
                    };
                    let (body, reply_to) = match ChatContent::decode(stored.text.as_bytes()) {
                        ChatContent::Text { body, reply_to } => (sanitize_text(&body), reply_to),
                        _ => (sanitize_text(&stored.text), None),
                    };
                    self.messages.push(ChatMsg {
                        msg_id: stored.msg_id,
                        sender_nick: sanitize_text(&stored.sender_nick),
                        sender_pub_key: stored.sender_pub_key,
                        is_self: stored.is_self,
                        is_dm,
                        room,
                        dm_peer_id,
                        dm_target_nick,
                        is_system: stored.is_system,
                        text: body,
                        timestamp_ms: stored.timestamp_ms,
                        author_sig: stored.author_sig,
                        reply_to,
                        reactions: Vec::new(),
                        edited: false,
                        deleted: false,
                        delivered: false,
                    });
                }
            }
            Err(e) => {
                self.set_status(format!("History unreadable: {e}"));
            }
        }

        // Start node in a background task so the TUI renders immediately and Ctrl+C always exits!
        let mut mesh_rx: Option<broadcast::Receiver<MeshEvent>> = None;
        let mut start_node_rx: Option<oneshot::Receiver<Result<StartedNode, String>>> = None;
        if start_now {
            match self.spawn_start_node() {
                Ok(rx) => start_node_rx = Some(rx),
                Err(e) => {
                    self.popup = Some(Popup::Error(format!("Start failed: {e}")));
                }
            }
        }

        let mut events = EventStream::new();
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        let mut member_refresh = tokio::time::interval(Duration::from_secs(5));
        tick.tick().await;
        member_refresh.tick().await;

        loop {
            terminal.draw(|frame| self.render(frame))?;

            tokio::select! {
                _ = tick.tick() => {
                    self.on_tick();
                }

                _ = member_refresh.tick() => {
                    if self.node.is_some() {
                        self.pending_actions.push(Action::RefreshMembers);
                    }
                }

                Some(Ok(event)) = events.next() => {
                    self.handle_crossterm_event(event);
                }

                started = recv_start(&mut start_node_rx) => {
                    self.node_starting = false;
                    start_node_rx = None;
                    match started {
                        Ok(Ok(s)) => {
                            mesh_rx = Some(self.install_started_node(s));
                        }
                        Ok(Err(e)) => {
                            self.relay_label = "start failed".into();
                            self.popup = Some(Popup::Error(format!("Start failed: {e}")));
                        }
                        Err(_) => {
                            self.relay_label = "start cancelled".into();
                        }
                    }
                }

                mesh_event = recv_mesh(&mut mesh_rx) => {
                    if let Ok(ev) = mesh_event {
                        self.handle_mesh_event(ev);
                    }
                }
            }

            // Drain pending actions
            let actions: Vec<Action> = std::mem::take(&mut self.pending_actions);
            for action in actions {
                self.execute_action(action).await;
            }

            // Setup → Chat transition
            if self.screen == Screen::Setup && !self.our_nick.is_empty() && self.setup_step == 255
            {
                self.screen = Screen::Chat;
                match self.spawn_start_node() {
                    Ok(rx) => start_node_rx = Some(rx),
                    Err(e) => {
                        self.popup = Some(Popup::Error(format!("Start failed: {e}")));
                    }
                }
            }

            if self.should_quit {
                if let Some(node) = self.node.take() {
                    let _ = node.shutdown().await;
                }
                break;
            }
        }

        Ok(())
    }

    fn spawn_start_node(&mut self) -> Result<oneshot::Receiver<Result<StartedNode, String>>, String> {
        let mut seed_peers = Vec::new();
        let mut seen_seed_ids = std::collections::HashSet::new();
        for seed in &self.config.seed_peers {
            if let Some(ticket) = parse_seed(seed) {
                let id = NodeId(ticket.endpoint_addr().id);
                if *id.as_bytes() != self.our_pub_key && seen_seed_ids.insert(id) {
                    seed_peers.push(ticket);
                }
            }
        }
        // Load fallback bootstrap seeds from known_peers.toml (ONB-05).
        let cached_peers = config::load_known_peers_in(&self.data_dir);
        self.last_saved_known_peers = cached_peers.clone();
        for peer_str in &cached_peers {
            if let Some(ticket) = parse_seed(peer_str) {
                let id = NodeId(ticket.endpoint_addr().id);
                if *id.as_bytes() != self.our_pub_key && seen_seed_ids.insert(id) {
                    seed_peers.push(ticket);
                }
            }
        }
        let seed_count = seed_peers.len();

        // Pin founder_pub_key across restarts; for a fresh host starting a new
        // network with empty seeds, automatically pin our own public key.
        let founder_pub_key = match self.config.founder_pub_key.as_deref() {
            Some(hex) => crypto::from_hex(hex).and_then(|b| <[u8; 32]>::try_from(b).ok()),
            None if self.config.seed_peers.is_empty() && self.our_pub_key != [0u8; 32] => {
                self.config.founder_pub_key = Some(crypto::to_hex(&self.our_pub_key));
                let _ = config::save_config_in(&self.data_dir, &self.config);
                Some(self.our_pub_key)
            }
            None => None,
        };

        let base = if self.config.wan_mode {
            MeshConfig::wan_default()
        } else {
            MeshConfig::default()
        };

        // If no seeds, this is the first node — don't block on futile discovery.
        let (retries, base_delay) = if seed_peers.is_empty() {
            (1, Duration::from_millis(50))
        } else {
            (base.max_discovery_retries, base.recovery_base_delay)
        };

        let join_token = self.pending_join_token.take();
        let mut config = MeshConfig {
            bind_addr: None,
            seed_peers,
            keypair_seed: Some(self.keypair_seed),
            require_invitation: self.config.require_invitation,
            founder_pub_key,
            trust_store_path: Some(self.data_dir.join("trust.bin")),
            initial_nick: Some(self.our_nick.clone()),
            join_token,
            max_discovery_retries: retries,
            recovery_base_delay: base_delay,
            ..base
        };
        netcfg::apply_settings(&mut config, &self.config.relay, &self.config.discovery)
            .map_err(|e| format!("{e} (check [relay] / [discovery] in config.toml)"))?;
        let relay_mode = config.relay_mode.clone();
        let min_degree = config.min_degree;
        self.relay_label = describe_home_relay(None, &relay_mode);
        self.node_starting = true;

        // Seed ChatActor with persisted signed Broadcast/Room history ONLY so it
        // can serve authentic sync responses (NEVER load DMs or unsigned legacy records!).
        let persisted: Vec<mesh_node::chat::message::DecryptedChatMessage> = self
            .messages
            .iter()
            .filter(|m| !m.is_system && !m.is_dm && m.author_sig.is_some())
            .map(|m| mesh_node::chat::message::DecryptedChatMessage {
                msg_id: m.msg_id,
                sender_pub_key: m.sender_pub_key,
                sender_node_id: None,
                channel: match &m.room {
                    Some(r) => Channel::Room(r.clone()),
                    None => Channel::Broadcast,
                },
                timestamp_ms: m.timestamp_ms,
                plaintext: m.text.as_bytes().to_vec(),
                author_sig: m.author_sig,
            })
            .collect();
        let our_nick = self.our_nick.clone();

        let (tx, rx) = oneshot::channel();
        tokio::spawn(async move {
            let res = async move {
                let node = MeshNode::start(config).await.map_err(|e| e.to_string())?;
                node.set_nick(&our_nick).await.map_err(|e| e.to_string())?;
                if !persisted.is_empty() {
                    let _ = node.load_chat_history(persisted).await;
                }
                let connection_count = node.connections().await.len();
                let initial_diag = node.diagnostics().await;
                let (events, initial_members) = node.subscribe_with_members().await;
                Ok(StartedNode {
                    node,
                    events,
                    initial_members,
                    initial_diag,
                    connection_count,
                    relay_mode,
                    min_degree,
                    seed_count,
                })
            }
            .await;
            let _ = tx.send(res);
        });
        Ok(rx)
    }

    fn install_started_node(&mut self, started: StartedNode) -> broadcast::Receiver<MeshEvent> {
        self.our_ticket = Some(started.node.ticket().to_string());
        self.relay_label = describe_home_relay(started.node.home_relay().as_ref(), &started.relay_mode);
        self.relay_mode = Some(started.relay_mode);
        self.connection_count = started.connection_count;
        self.min_degree = started.min_degree;
        self.apply_diagnostics(started.initial_diag);
        self.node = Some(started.node);
        self.members = started.initial_members;
        self.sort_members();
        let joined: Vec<NodeId> = self.members.iter().map(|m| m.node_id).collect();
        for id in joined {
            if self.mark_joined(id) {
                let nick = self.nick_for_node(id);
                self.push_system_msg(format!("{nick} joined"));
            }
        }
        let status = if self.connection_count > 0 {
            format!("Connected ({} links)", self.connection_count)
        } else if started.seed_count > 0 {
            format!("Connecting to {} seed(s)...", started.seed_count)
        } else {
            "Listening (no peers yet)".into()
        };
        self.set_status(status);
        started.events
    }

    pub fn apply_diagnostics(&mut self, diag: NodeDiagnostics) {
        self.relay_health = derive_relay_health(&diag);
        self.min_degree = diag.min_degree;
        self.peer_links = diag
            .peer_links
            .iter()
            .map(|p| (p.peer, p.clone()))
            .collect();
        self.diagnostics = Some(diag);
    }

    fn sort_members(&mut self) {
        self.members.sort_by(|a, b| {
            let na = a.nick.as_deref().unwrap_or("").to_lowercase();
            let nb = b.nick.as_deref().unwrap_or("").to_lowercase();
            na.cmp(&nb).then_with(|| a.pub_key.cmp(&b.pub_key))
        });
    }

    async fn execute_action(&mut self, action: Action) {
        match action {
            Action::SendBroadcast(text) => {
                let res = match &self.node {
                    Some(node) => Some(node.send_chat_with_record(text.as_bytes()).await),
                    None => None,
                };
                match res {
                    Some(Ok(rec)) => {
                        self.push_own_msg(
                            rec.msg_id,
                            &text,
                            false,
                            None,
                            None,
                            None,
                            rec.timestamp_ms,
                            rec.author_sig,
                            None,
                        );
                    }
                    Some(Err(e)) => self.set_status(format!("Send failed: {e}")),
                    None => self.set_status("Not connected to mesh".into()),
                }
            }
            Action::SendRoom(room, text) => {
                let res = match &self.node {
                    Some(node) => Some(node.send_room_chat_with_record(&room, text.as_bytes()).await),
                    None => None,
                };
                match res {
                    Some(Ok(rec)) => {
                        self.push_own_msg(
                            rec.msg_id,
                            &text,
                            false,
                            Some(room),
                            None,
                            None,
                            rec.timestamp_ms,
                            rec.author_sig,
                            None,
                        );
                    }
                    Some(Err(e)) => self.set_status(format!("Room send failed: {e}")),
                    None => self.set_status("Not connected to mesh".into()),
                }
            }
            Action::SendDM(target, target_nick, text) => {
                let res = match &self.node {
                    Some(node) => Some(node.send_direct_chat_with_record(target, text.as_bytes()).await),
                    None => None,
                };
                match res {
                    Some(Ok(rec)) => {
                        self.push_own_msg(
                            rec.msg_id,
                            &text,
                            true,
                            None,
                            Some(*target.as_bytes()),
                            Some(target_nick),
                            rec.timestamp_ms,
                            rec.author_sig,
                            None,
                        );
                    }
                    Some(Err(e)) => self.set_status(format!("DM failed: {e}")),
                    None => self.set_status("Not connected to mesh".into()),
                }
            }
            Action::SendContent {
                channel,
                content,
                dm_target_nick,
            } => {
                let encoded = match content.encode() {
                    Ok(b) => b,
                    Err(e) => {
                        self.set_status(format!("Encode failed: {e}"));
                        return;
                    }
                };
                let res = match (&self.node, &channel) {
                    (Some(node), Channel::Broadcast) => {
                        Some(node.send_chat_with_record(&encoded).await)
                    }
                    (Some(node), Channel::Room(r)) => {
                        Some(node.send_room_chat_with_record(r, &encoded).await)
                    }
                    (Some(node), Channel::Direct(target)) => {
                        Some(node.send_direct_chat_with_record(*target, &encoded).await)
                    }
                    (None, _) => None,
                };
                match res {
                    Some(Ok(rec)) => {
                        let our_pk = self.our_pub_key;
                        match content {
                            ChatContent::Text { body, reply_to } => {
                                let (is_dm, room, dm_peer_id) = match channel {
                                    Channel::Broadcast => (false, None, None),
                                    Channel::Room(r) => (false, Some(r), None),
                                    Channel::Direct(target) => {
                                        (true, None, Some(*target.as_bytes()))
                                    }
                                };
                                self.push_own_msg(
                                    rec.msg_id,
                                    &body,
                                    is_dm,
                                    room,
                                    dm_peer_id,
                                    dm_target_nick,
                                    rec.timestamp_ms,
                                    rec.author_sig,
                                    reply_to,
                                );
                            }
                            other => {
                                self.apply_content_mutation(our_pk, other);
                            }
                        }
                    }
                    Some(Err(e)) => self.set_status(format!("Send failed: {e}")),
                    None => self.set_status("Not connected to mesh".into()),
                }
            }
            Action::OfferFile {
                channel,
                path,
                dm_target_nick,
            } => {
                let res = match &self.node {
                    Some(node) => Some(node.offer_file(channel.clone(), &path).await),
                    None => None,
                };
                match res {
                    Some(Ok(info)) => {
                        let short = &crypto::to_hex(&info.transfer_id)[..8];
                        let safe_name = sanitize_text(&info.filename);
                        let summary = format!(
                            "📎 {} offered {safe_name} ({}) [id: {short}]",
                            self.our_nick,
                            format_human_size(info.size)
                        );
                        let (is_dm, room, dm_peer_id) = match channel {
                            Channel::Broadcast => (false, None, None),
                            Channel::Room(r) => (false, Some(r), None),
                            Channel::Direct(target) => (true, None, Some(*target.as_bytes())),
                        };
                        self.push_own_msg(
                            info.msg_id,
                            &summary,
                            is_dm,
                            room,
                            dm_peer_id,
                            dm_target_nick,
                            info.timestamp_ms,
                            None,
                            None,
                        );
                        self.set_status(format!(
                            "Offered {safe_name} ({}) [{short}]",
                            format_human_size(info.size)
                        ));
                    }
                    Some(Err(e)) => self.set_status(format!("File offer failed: {e}")),
                    None => self.set_status("Not connected to mesh".into()),
                }
            }
            Action::AcceptFile {
                transfer_id,
                filename,
                total_bytes,
                dest_dir,
            } => {
                if let Some(node) = &self.node {
                    self.active_transfer = Some(ActiveFileTransfer {
                        transfer_id,
                        filename: sanitize_text(&filename),
                        bytes_done: 0,
                        total_bytes,
                    });
                    let _ = node.spawn_accept_file(transfer_id, dest_dir);
                    self.set_status(format!("Downloading {}...", sanitize_text(&filename)));
                } else {
                    self.set_status("Not connected to mesh".into());
                }
            }
            Action::DeclineFile(transfer_id) => {
                self.pending_file_offers
                    .retain(|o| o.transfer_id != transfer_id);
                if let Some(node) = &self.node {
                    let _ = node.decline_file(transfer_id).await;
                }
                self.set_status(format!(
                    "Declined file offer [{}]",
                    &crypto::to_hex(&transfer_id)[..8]
                ));
            }
            Action::SendTyping(channel) => {
                if let Some(node) = &self.node {
                    let _ = node.send_typing(channel).await;
                }
            }
            Action::SetStatus(text) => {
                let res = match &self.node {
                    Some(node) => Some(node.set_status(&text).await),
                    None => None,
                };
                match res {
                    Some(Ok(())) => {
                        let trimmed = sanitize_text(text.trim());
                        if trimmed.is_empty() {
                            self.our_status = None;
                            self.set_status("Status cleared".into());
                        } else {
                            self.our_status = Some(trimmed.clone());
                            self.set_status(format!("Status set: {trimmed}"));
                        }
                    }
                    Some(Err(e)) => self.set_status(format!("Status failed: {e}")),
                    None => self.set_status("Not connected to mesh".into()),
                }
            }
            Action::Invite(pub_key) => {
                let res = match &self.node {
                    Some(node) => Some(node.invite(pub_key).await),
                    None => None,
                };
                match res {
                    Some(Ok(())) => {
                        let short = crypto::to_hex(&pub_key[..4]);
                        self.popup = Some(Popup::Confirm(format!("Invited [{short}]")));
                    }
                    Some(Err(e)) => {
                        self.popup = Some(Popup::Error(format!("Invite failed: {e}")));
                    }
                    None => {
                        self.popup = Some(Popup::Error("Not connected to mesh".into()));
                    }
                }
            }
            Action::Revoke(pub_key) => {
                let res = match &self.node {
                    Some(node) => Some(node.revoke(pub_key).await),
                    None => None,
                };
                match res {
                    Some(Ok(())) => {
                        let short = crypto::to_hex(&pub_key[..4]);
                        self.set_status(format!("Revoked [{short}]"));
                    }
                    Some(Err(e)) => self.set_status(format!("Revoke failed: {e}")),
                    None => self.set_status("Not connected to mesh".into()),
                }
            }
            Action::SetNick(new_nick) => {
                let res = match &self.node {
                    Some(node) => Some(node.set_nick(&new_nick).await),
                    None => None,
                };
                match res {
                    Some(Ok(())) => {
                        self.our_nick = new_nick.clone();
                        self.config.nick = new_nick.clone();
                        if let Err(e) = config::save_config_in(&self.data_dir, &self.config) {
                            self.set_status(format!(
                                "Nick set to {new_nick} (config save failed: {e})"
                            ));
                        } else {
                            self.set_status(format!("Nickname changed to {new_nick}"));
                        }
                    }
                    Some(Err(e)) => self.set_status(format!("Nick change failed: {e}")),
                    None => self.set_status("Not connected to mesh".into()),
                }
            }
            Action::RefreshMembers => {
                let snapshot = match &self.node {
                    Some(node) => {
                        let members = node.members().await;
                        let conn_count = node.connections().await.len();
                        let ticket = node.ticket().to_string();
                        let home_relay = node.home_relay();
                        let knocks = node.pending_knocks().await;
                        let diag = node.diagnostics().await;
                        Some((members, conn_count, ticket, home_relay, knocks, diag))
                    }
                    None => None,
                };
                if let Some((members, conn_count, ticket, home_relay, knocks, diag)) = snapshot {
                    self.members = members;
                    self.sort_members();
                    self.connection_count = conn_count;
                    self.our_ticket = Some(ticket);
                    self.pending_knocks = knocks;
                    self.apply_diagnostics(diag);
                    if !self.pending_knocks.is_empty() {
                        self.knocks_selected = self
                            .knocks_selected
                            .min(self.pending_knocks.len().saturating_sub(1));
                    } else {
                        self.knocks_selected = 0;
                    }
                    if let Some(mode) = &self.relay_mode {
                        self.relay_label = describe_home_relay(home_relay.as_ref(), mode);
                    }
                    // Auto-save up to 8 recently seen alive peers to known_peers.toml (ONB-05).
                    if self.persist_history && !self.members.is_empty() {
                        let mut updated: Vec<String> = self
                            .members
                            .iter()
                            .map(|m| m.node_id.to_string())
                            .collect();
                        for prev in &self.last_saved_known_peers {
                            if updated.len() >= config::MAX_KNOWN_PEERS {
                                break;
                            }
                            if !updated.contains(prev) {
                                updated.push(prev.clone());
                            }
                        }
                        updated.truncate(config::MAX_KNOWN_PEERS);
                        if updated != self.last_saved_known_peers {
                            if config::save_known_peers_in(&self.data_dir, &updated).is_ok() {
                                self.last_saved_known_peers = updated;
                            }
                        }
                    }
                }
            }
            Action::FinalizeJoin(id) => {
                let snapshot = match &self.node {
                    Some(node) => Some((node.members().await, node.connections().await.len())),
                    None => None,
                };
                if let Some((members, conn_count)) = snapshot {
                    self.members = members;
                    self.sort_members();
                    self.connection_count = conn_count;
                }
                if self.mark_joined(id) {
                    let nick = self.nick_for_node(id);
                    self.push_system_msg(format!("{nick} joined"));
                }
            }
            Action::SyncHistory(peer_id) => {
                let after_ms = self.last_non_system_timestamp_ms().saturating_sub(60_000);
                let result = if let Some(node) = &self.node {
                    node.sync_chat_from(peer_id, after_ms).await
                } else {
                    return;
                };
                match result {
                    Ok(()) => self.set_status("Syncing history...".into()),
                    Err(e) => self.set_status(format!("History sync failed: {e}")),
                }
            }
            Action::CreateInviteLink {
                uses,
                ttl_mins,
                include_relay_token,
            } => {
                let relay_bundle =
                    RelayBundle::from_settings(&self.config.relay, include_relay_token);
                let has_relay_token = relay_bundle
                    .as_ref()
                    .is_some_and(|r| r.auth_token.is_some());
                let discovery_bundle = if self.config.discovery == DiscoverySettings::default() {
                    None
                } else {
                    Some(self.config.discovery.clone())
                };
                let res = match &self.node {
                    Some(node) => Some(
                        node.create_invite_bundle(
                            uses,
                            Duration::from_secs(ttl_mins.saturating_mul(60)),
                            relay_bundle,
                            discovery_bundle,
                            Some(self.our_nick.clone()),
                        )
                        .await,
                    ),
                    None => None,
                };
                match res {
                    Some(Ok(link)) => {
                        copy_to_clipboard_osc52(&link);
                        let warn_line = if has_relay_token {
                            "\nWarning: Includes relay token — share privately!"
                        } else {
                            ""
                        };
                        self.set_status(format!(
                            "Invite link copied ({uses} use, {ttl_mins}m){}",
                            if has_relay_token {
                                " [Includes relay token — share privately]"
                            } else {
                                ""
                            }
                        ));
                        self.popup = Some(Popup::Confirm(format!(
                            "Invite link copied to clipboard ({uses} use(s), {ttl_mins} min):{warn_line}\n\n{link}"
                        )));
                    }
                    Some(Err(e)) => {
                        self.popup = Some(Popup::Error(format!("Invite link failed: {e}")));
                    }
                    None => {
                        self.popup = Some(Popup::Error("Not connected to mesh".into()));
                    }
                }
            }
            Action::RefreshKnocks => {
                if let Some(node) = &self.node {
                    self.pending_knocks = node.pending_knocks().await;
                    if !self.pending_knocks.is_empty() {
                        self.knocks_selected = self
                            .knocks_selected
                            .min(self.pending_knocks.len().saturating_sub(1));
                    } else {
                        self.knocks_selected = 0;
                    }
                }
            }
            Action::RefreshDiagnostics => {
                let snapshot = match &self.node {
                    Some(node) => {
                        let diag = node.diagnostics().await;
                        let home_relay = node.home_relay();
                        let conn_count = node.connections().await.len();
                        Some((diag, home_relay, conn_count))
                    }
                    None => None,
                };
                if let Some((diag, home_relay, conn_count)) = snapshot {
                    self.connection_count = conn_count;
                    self.apply_diagnostics(diag);
                    if let Some(mode) = &self.relay_mode {
                        self.relay_label = describe_home_relay(home_relay.as_ref(), mode);
                    }
                }
            }
            Action::ApproveJoin(peer) => {
                let res = match &self.node {
                    Some(node) => Some(node.approve_join(peer).await),
                    None => None,
                };
                self.pending_knocks.retain(|k| k.peer != peer);
                let short = crypto::to_hex(&peer.as_bytes()[..4]);
                match res {
                    Some(Ok(())) => self.set_status(format!("Approved [{short}] — dialing back")),
                    Some(Err(e)) => self.set_status(format!("Approve failed: {e}")),
                    None => self.set_status("Not connected to mesh".into()),
                }
            }
            Action::DenyJoin(peer) => {
                let res = match &self.node {
                    Some(node) => Some(node.deny_join(peer).await),
                    None => None,
                };
                self.pending_knocks.retain(|k| k.peer != peer);
                let short = crypto::to_hex(&peer.as_bytes()[..4]);
                match res {
                    Some(Ok(())) => self.set_status(format!("Denied [{short}] (muted 10m)")),
                    Some(Err(e)) => self.set_status(format!("Deny failed: {e}")),
                    None => self.set_status("Not connected to mesh".into()),
                }
            }
            Action::AddSeed(ticket) => {
                let short = crypto::to_hex(&ticket.endpoint_addr().id.as_bytes()[..4]);
                let res = match &self.node {
                    Some(node) => Some(node.add_seed(ticket).await),
                    None => None,
                };
                match res {
                    Some(Ok(())) => self.set_status(format!("Added seed [{short}] — dialing...")),
                    Some(Err(e)) => self.set_status(format!("Add seed failed: {e}")),
                    None => self.set_status("Saved seed (node not started)".into()),
                }
            }
            Action::RemoveSeed(peer) => {
                let short = crypto::to_hex(&peer.as_bytes()[..4]);
                let res = match &self.node {
                    Some(node) => Some(node.remove_seed(peer).await),
                    None => None,
                };
                match res {
                    Some(Ok(())) => self.set_status(format!("Removed seed [{short}]")),
                    Some(Err(e)) => self.set_status(format!("Remove seed failed: {e}")),
                    None => self.set_status("Removed seed from config".into()),
                }
            }
            Action::Reconnect => {
                let res = match &self.node {
                    Some(node) => Some(node.reconnect().await),
                    None => None,
                };
                match res {
                    Some(Ok(())) => {
                        self.rejection_banner = None;
                        self.set_status("Reconnecting to seeds...".into());
                    }
                    Some(Err(e)) => self.set_status(format!("Reconnect failed: {e}")),
                    None => self.set_status("Not connected to mesh".into()),
                }
            }
            Action::ListSeeds => {
                let diags = match &self.node {
                    Some(node) => node.seed_status().await,
                    None => Vec::new(),
                };
                if self.config.seed_peers.is_empty() && diags.is_empty() {
                    self.popup = Some(Popup::Confirm(
                        "No seeds configured.\nUse /seed add <ticket|nodeid> to add one.".into(),
                    ));
                } else {
                    let mut lines = vec!["Configured seeds:".to_string()];
                    for (idx, raw) in self.config.seed_peers.iter().enumerate() {
                        let parsed_id = parse_seed(raw).map(|t| NodeId(t.endpoint_addr().id));
                        let state_str = parsed_id
                            .and_then(|id| diags.iter().find(|d| d.peer == id))
                            .map(|d| format_seed_state(&d.state))
                            .unwrap_or_else(|| "configured".into());
                        let label = parsed_id
                            .map(|id| format!("{id}"))
                            .unwrap_or_else(|| raw.chars().take(24).collect());
                        lines.push(format!("  {}. {}  [{}]", idx + 1, label, state_str));
                    }
                    self.popup = Some(Popup::Confirm(lines.join("\n")));
                }
            }
        }
    }

    pub fn last_non_system_timestamp_ms(&self) -> u64 {
        self.messages
            .iter()
            .filter(|m| !m.is_system)
            .map(|m| m.timestamp_ms)
            .max()
            .unwrap_or(0)
    }

    pub fn active_pane(&self) -> &ActivePane {
        self.panes
            .get(self.active_pane_idx)
            .unwrap_or(&ActivePane::General)
    }

    pub fn ensure_pane(&mut self, pane: ActivePane) -> usize {
        if let Some(idx) = self.panes.iter().position(|p| p == &pane) {
            idx
        } else {
            self.panes.push(pane);
            self.panes.len() - 1
        }
    }

    pub fn switch_to_pane_idx(&mut self, idx: usize) {
        if idx < self.panes.len() {
            self.active_pane_idx = idx;
            let pane = self.panes[idx].clone();
            self.unread_counts.remove(&pane);
            self.jump_to_bottom();
        }
    }

    pub fn switch_to_pane(&mut self, pane: ActivePane) {
        let idx = self.ensure_pane(pane);
        self.switch_to_pane_idx(idx);
    }

    pub fn pane_label(&self, pane: &ActivePane) -> String {
        match pane {
            ActivePane::General => "#general".into(),
            ActivePane::Room(r) => format!("#{r}"),
            ActivePane::Direct(id) => {
                let nick = self
                    .members
                    .iter()
                    .find(|m| m.node_id == *id)
                    .and_then(|m| m.nick.as_deref().map(sanitize_text))
                    .unwrap_or_else(|| crypto::to_hex(&id.as_bytes()[..4]));
                format!("@{nick}")
            }
        }
    }

    pub fn msg_pane(&self, msg: &ChatMsg) -> ActivePane {
        if msg.is_system {
            return ActivePane::General;
        }
        if msg.is_dm {
            if let Some(bytes) = msg.dm_peer_id {
                if let Ok(ep) = iroh::EndpointId::from_bytes(&bytes) {
                    return ActivePane::Direct(NodeId(ep));
                }
            }
            return ActivePane::General;
        }
        if let Some(ref r) = msg.room {
            ActivePane::Room(r.clone())
        } else {
            ActivePane::General
        }
    }

    pub fn active_channel(&self) -> Channel {
        match self.active_pane() {
            ActivePane::General => Channel::Broadcast,
            ActivePane::Room(r) => Channel::Room(r.clone()),
            ActivePane::Direct(id) => Channel::Direct(*id),
        }
    }

    pub fn is_sidebar_shown(&self, frame_width: u16) -> bool {
        self.sidebar_visible.unwrap_or(frame_width >= 70)
    }

    pub fn is_peer_verified(&self, pub_key: &[u8; 32]) -> bool {
        let hex = crypto::to_hex(pub_key);
        self.config
            .verified_peers
            .iter()
            .any(|v| v.eq_ignore_ascii_case(&hex))
    }

    pub fn active_typing_nicks(&self) -> Vec<String> {
        let active = self.active_pane();
        let mut nicks: Vec<String> = self
            .typing_peers
            .iter()
            .filter(|((pane, _), when)| pane == active && when.elapsed() <= Duration::from_secs(5))
            .map(|((_, peer), _)| self.nick_for_node(*peer))
            .collect();
        nicks.sort();
        nicks.dedup();
        nicks
    }

    pub fn search_matches(&self) -> Vec<usize> {
        let query = self.search_input.as_str().trim().to_lowercase();
        let mut out = Vec::new();
        for (idx, m) in self.messages.iter().enumerate().rev() {
            if m.is_system || m.deleted {
                continue;
            }
            if query.is_empty()
                || m.text.to_lowercase().contains(&query)
                || m.sender_nick.to_lowercase().contains(&query)
            {
                out.push(idx);
                if out.len() >= 50 {
                    break;
                }
            }
        }
        out
    }

    pub fn apply_content_mutation(&mut self, sender_pub_key: [u8; 32], content: ChatContent) {
        match content {
            ChatContent::Reaction {
                target,
                emoji,
                remove,
            } => {
                let clean_emoji = sanitize_text(&emoji);
                if clean_emoji.is_empty() {
                    return;
                }
                if let Some(msg) = self.messages.iter_mut().find(|m| m.msg_id == target) {
                    if remove {
                        if let Some(pos) = msg.reactions.iter().position(|(e, _)| e == &clean_emoji)
                        {
                            msg.reactions[pos].1.retain(|pk| pk != &sender_pub_key);
                            if msg.reactions[pos].1.is_empty() {
                                msg.reactions.remove(pos);
                            }
                        }
                    } else if let Some((_, senders)) =
                        msg.reactions.iter_mut().find(|(e, _)| e == &clean_emoji)
                    {
                        if !senders.contains(&sender_pub_key) {
                            senders.push(sender_pub_key);
                        }
                    } else {
                        msg.reactions.push((clean_emoji, vec![sender_pub_key]));
                    }
                }
            }
            ChatContent::Edit { target, new_body } => {
                if let Some(msg) = self.messages.iter_mut().find(|m| m.msg_id == target) {
                    // Strict sender verification: ignore forged edits from other peers!
                    if msg.sender_pub_key == sender_pub_key && !msg.deleted {
                        msg.text = sanitize_text(&new_body);
                        msg.edited = true;
                    }
                }
            }
            ChatContent::Delete { target } => {
                if let Some(msg) = self.messages.iter_mut().find(|m| m.msg_id == target) {
                    // Strict sender verification: ignore forged deletes from other peers!
                    if msg.sender_pub_key == sender_pub_key {
                        msg.text = "[deleted]".into();
                        msg.deleted = true;
                        msg.reactions.clear();
                    }
                }
            }
            ChatContent::Text { .. } | ChatContent::FileOffer { .. } => {}
        }
    }

    pub fn handle_mesh_event(&mut self, event: MeshEvent) {
        match event {
            MeshEvent::ChatMessageReceived {
                msg_id,
                sender_pub_key,
                sender_node_id,
                channel,
                plaintext,
                timestamp_ms,
                author_sig,
            } => {
                let is_self = sender_pub_key == self.our_pub_key;
                let nick = if is_self {
                    self.our_nick.clone()
                } else {
                    sanitize_text(&self.resolve_nick(&sender_pub_key, sender_node_id))
                };
                let (is_dm, room, dm_peer_id) = match channel {
                    Channel::Broadcast => (false, None, None),
                    Channel::Room(r) => (false, Some(sanitize_text(&r)), None),
                    Channel::Direct(target) => {
                        let peer_bytes = if is_self {
                            *target.as_bytes()
                        } else {
                            sender_node_id
                                .map(|id| *id.as_bytes())
                                .unwrap_or(sender_pub_key)
                        };
                        (true, None, Some(peer_bytes))
                    }
                };
                match ChatContent::decode(&plaintext) {
                    ChatContent::Text { body, reply_to } => {
                        let text = sanitize_text(&body);
                        let mentioned = !is_self && contains_mention(&text, &self.our_nick);
                        if self.config.notifications && !is_self && (is_dm || mentioned) {
                            emit_terminal_bell();
                        }
                        self.push_msg(ChatMsg {
                            msg_id,
                            sender_nick: nick,
                            sender_pub_key,
                            is_self,
                            is_dm,
                            room,
                            dm_peer_id,
                            dm_target_nick: None,
                            is_system: false,
                            text,
                            timestamp_ms,
                            author_sig: Some(author_sig),
                            reply_to,
                            reactions: Vec::new(),
                            edited: false,
                            deleted: false,
                            delivered: false,
                        });
                        if self.auto_scroll {
                            self.scroll_offset = 0;
                        }
                    }
                    ChatContent::FileOffer {
                        transfer_id,
                        filename,
                        size,
                        ..
                    } => {
                        let safe_name = sanitize_text(&sanitize_filename(&filename));
                        let short = &crypto::to_hex(&transfer_id)[..8];
                        let offer_text = format!(
                            "📎 {nick} offered {safe_name} ({}) — /accept {short}",
                            format_human_size(size)
                        );
                        if self.config.notifications && !is_self && is_dm {
                            emit_terminal_bell();
                        }
                        self.push_msg(ChatMsg {
                            msg_id,
                            sender_nick: nick,
                            sender_pub_key,
                            is_self,
                            is_dm,
                            room,
                            dm_peer_id,
                            dm_target_nick: None,
                            is_system: false,
                            text: offer_text,
                            timestamp_ms,
                            author_sig: Some(author_sig),
                            reply_to: None,
                            reactions: Vec::new(),
                            edited: false,
                            deleted: false,
                            delivered: false,
                        });
                        if self.auto_scroll {
                            self.scroll_offset = 0;
                        }
                    }
                    mutation => {
                        self.apply_content_mutation(sender_pub_key, mutation);
                    }
                }
            }
            MeshEvent::MessageDelivered { peer, msg_id } => {
                let peer_bytes = *peer.as_bytes();
                if let Some(msg) = self.messages.iter_mut().find(|m| {
                    m.is_self
                        && m.is_dm
                        && m.msg_id == msg_id
                        && m.dm_peer_id == Some(peer_bytes)
                }) {
                    msg.delivered = true;
                }
            }
            MeshEvent::PeerTyping { peer, channel } => {
                let pane = match channel {
                    Channel::Broadcast => ActivePane::General,
                    Channel::Room(r) => ActivePane::Room(sanitize_text(&r)),
                    Channel::Direct(_) => ActivePane::Direct(peer),
                };
                self.typing_peers.insert((pane, peer), Instant::now());
            }
            MeshEvent::NodeJoined(id) => {
                if !self.seen_nodes.contains(&id)
                    && !self.pending_join_logs.iter().any(|(nid, _)| *nid == id)
                {
                    self.pending_actions.push(Action::RefreshMembers);
                    self.pending_join_logs.push((id, Instant::now()));
                }
            }
            MeshEvent::NodeLeft(id) | MeshEvent::NodeDied(id) => {
                self.pending_join_logs.retain(|(nid, _)| *nid != id);
                if self.seen_nodes.remove(&id) {
                    let nick = self.nick_for_node(id);
                    self.pending_actions.push(Action::RefreshMembers);
                    self.push_system_msg(format!("{nick} left"));
                }
            }
            MeshEvent::PeerRevoked(id) => {
                self.pending_join_logs.retain(|(nid, _)| *nid != id);
                let nick = self.nick_for_node(id);
                self.seen_nodes.remove(&id);
                self.pending_actions.push(Action::RefreshMembers);
                self.push_system_msg(format!("{nick} was revoked"));
            }
            MeshEvent::KeyRotated { old_peer, new_peer } => {
                self.pending_join_logs.retain(|(nid, _)| *nid != old_peer);
                let nick = self.nick_for_node(old_peer);
                self.seen_nodes.remove(&old_peer);
                self.pending_actions.push(Action::RefreshMembers);
                self.push_system_msg(format!(
                    "{nick} rotated identity key -> {}",
                    crypto::to_hex(&new_peer.as_bytes()[..4])
                ));
            }
            MeshEvent::ConnectionEstablished(_) => {
                self.rejection_banner = None;
                self.pending_actions.push(Action::RefreshMembers);
            }
            MeshEvent::ConnectionRejected { peer, reason } => {
                let banner = match reason {
                    RejectReason::AwaitingApproval | RejectReason::NoInvitation => {
                        format!(
                            "Waiting for invite/approval from {peer} — share key (F3) or wait"
                        )
                    }
                    RejectReason::KeyRevoked => {
                        format!("Access denied: your key was revoked by {peer}")
                    }
                    RejectReason::InvalidJoinToken => {
                        "Invite link expired or already used — ask host for a new link".into()
                    }
                    RejectReason::AtMaxDegree => {
                        format!("Peer {peer} is at capacity — retrying...")
                    }
                    RejectReason::Other(msg) => {
                        format!("Rejected by {peer}: {}", sanitize_text(&msg))
                    }
                };
                self.rejection_banner = Some(banner);
            }
            MeshEvent::JoinRequested { peer, nick } => {
                let safe_nick = nick.as_deref().map(sanitize_text).filter(|s| !s.is_empty());
                if let Some(existing) = self.pending_knocks.iter_mut().find(|k| k.peer == peer) {
                    existing.age_secs = 0;
                    if safe_nick.is_some() {
                        existing.nick = safe_nick.clone();
                    }
                } else {
                    if self.pending_knocks.len() >= 16 {
                        self.pending_knocks.remove(0);
                    }
                    self.pending_knocks.push(KnockInfo {
                        peer,
                        nick: safe_nick.clone(),
                        age_secs: 0,
                    });
                }
                let short = crypto::to_hex(&peer.as_bytes()[..4]);
                let label = match safe_nick {
                    Some(n) => format!("{n} [{short}]"),
                    None => format!("[{short}]"),
                };
                self.set_status(format!(
                    "{label} wants to join — press F5 to review (/approve)"
                ));
                self.pending_actions.push(Action::RefreshKnocks);
            }
            MeshEvent::SeedDialFailed { peer, reason } => {
                self.set_status(format!(
                    "Seed {peer} dial failed: {}",
                    sanitize_text(&reason)
                ));
            }
            MeshEvent::FileOfferReceived {
                transfer_id,
                sender_pub_key,
                sender_node_id,
                filename,
                size,
                ..
            } => {
                let nick = sanitize_text(&self.resolve_nick(&sender_pub_key, sender_node_id));
                let safe_name = sanitize_text(&sanitize_filename(&filename));
                let short = &crypto::to_hex(&transfer_id)[..8];
                if !self
                    .pending_file_offers
                    .iter()
                    .any(|o| o.transfer_id == transfer_id)
                {
                    if self.pending_file_offers.len() >= 64 {
                        self.pending_file_offers.remove(0);
                    }
                    self.pending_file_offers.push(TuiFileOffer {
                        transfer_id,
                        sender_nick: nick.clone(),
                        filename: safe_name.clone(),
                        size,
                    });
                }
                self.set_status(format!(
                    "📎 {nick} offered {safe_name} ({}) — /accept {short}",
                    format_human_size(size)
                ));
            }
            MeshEvent::FileTransferProgress {
                transfer_id,
                filename,
                bytes_done,
                total_bytes,
                ..
            } => {
                self.active_transfer = Some(ActiveFileTransfer {
                    transfer_id,
                    filename: sanitize_text(&filename),
                    bytes_done,
                    total_bytes,
                });
            }
            MeshEvent::FileTransferCompleted {
                transfer_id,
                filename,
                path,
                bytes,
                ..
            } => {
                if self
                    .active_transfer
                    .as_ref()
                    .is_some_and(|a| a.transfer_id == transfer_id)
                {
                    self.active_transfer = None;
                }
                self.pending_file_offers
                    .retain(|o| o.transfer_id != transfer_id);
                let safe_name = sanitize_text(&filename);
                let path_str = sanitize_text(&path.display().to_string());
                self.push_system_msg(format!(
                    "Saved {safe_name} ({}) -> {path_str}",
                    format_human_size(bytes)
                ));
                self.set_status(format!("Saved {safe_name} -> {path_str}"));
            }
            MeshEvent::FileTransferFailed {
                transfer_id,
                filename,
                reason,
                ..
            } => {
                if self
                    .active_transfer
                    .as_ref()
                    .is_some_and(|a| a.transfer_id == transfer_id)
                {
                    self.active_transfer = None;
                }
                let safe_name = sanitize_text(&filename);
                let safe_reason = sanitize_text(&reason);
                self.push_system_msg(format!("File transfer failed ({safe_name}): {safe_reason}"));
                self.set_status(format!("Transfer failed: {safe_reason}"));
            }
            MeshEvent::Disconnected => {
                self.set_status("Disconnected!".into());
            }
            MeshEvent::Recovering => {
                self.set_status("Recovering...".into());
            }
            _ => {}
        }
    }

    fn render(&self, frame: &mut ratatui::Frame) {
        match self.screen {
            Screen::Setup => {
                ui::setup::render(
                    frame,
                    &self.our_pub_key,
                    self.setup_step,
                    &self.setup_input,
                    self.setup_hint.as_deref(),
                    self.setup_error.as_deref(),
                );
            }
            Screen::Chat => {
                ui::chat::render(frame, self);
                if let Some(ref popup) = self.popup {
                    ui::popup::render(frame, popup, self);
                }
            }
        }
    }

    #[cfg(test)]
    pub fn handle_key_for_test(&mut self, key: KeyEvent) {
        self.handle_crossterm_event(Event::Key(key));
    }

    fn handle_crossterm_event(&mut self, event: Event) {
        match event {
            Event::Paste(s) => {
                match self.screen {
                    Screen::Setup => self.setup_input.insert_str(&s),
                    Screen::Chat => match self.popup {
                        Some(Popup::Invite) => self.popup_input.insert_str(&s),
                        Some(Popup::Search) => {
                            self.search_input.insert_str(&s);
                            self.search_selected = 0;
                        }
                        None => {
                            self.input.insert_str(&s);
                            self.history_idx = None;
                            self.tab_state = None;
                        }
                        _ => {}
                    },
                }
                return;
            }
            Event::Key(key) => {
                // Only handle key press, not release/repeat
                if key.kind != crossterm::event::KeyEventKind::Press {
                    return;
                }

                // Global: Ctrl+C
                if key.code == KeyCode::Char('c')
                    && key.modifiers.contains(KeyModifiers::CONTROL)
                {
                    self.should_quit = true;
                    return;
                }

                match &self.screen {
                    Screen::Setup => self.handle_setup_key(key),
                    Screen::Chat => {
                        if self.popup.is_some() {
                            self.handle_popup_key(key);
                        } else {
                            self.handle_chat_key(key);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// Apply one submitted setup line. Returns `true` when setup is complete.
    /// Steps: 0 nick, 1 invite link or seed peer, 2 relay URL (empty = n0 relays), 3 relay token.
    fn setup_submit(&mut self, val: String) -> bool {
        self.setup_error = None;
        match self.setup_step {
            0 => {
                if val.is_empty() {
                    return false;
                }
                self.our_nick = val;
                self.setup_hint = None;
                self.setup_input.clear();
                if self.setup_join_preconfigured {
                    return true;
                }
                self.setup_step = 1;
                false
            }
            1 => {
                if val.is_empty() {
                    // Fresh host starting a new network: pin our own key as Founder.
                    if self.our_pub_key != [0u8; 32] {
                        self.config.founder_pub_key = Some(crypto::to_hex(&self.our_pub_key));
                    }
                    self.setup_hint = None;
                    self.setup_input.clear();
                    self.setup_step = 2;
                    return false;
                }
                if val.starts_with("mesh-invite://") {
                    match parse_invite_bundle(&val) {
                        Ok(mut bundle) => {
                            let relay_cfg = bundle
                                .relay
                                .as_ref()
                                .map(RelayBundle::to_settings)
                                .unwrap_or_default();
                            let discovery_cfg = bundle.discovery.clone().unwrap_or_default();
                            if let Err(e) = relay_cfg.to_relay_mode_with_env_token(None) {
                                bundle.zeroize_secrets();
                                self.setup_error = Some(format!("Invalid invite relay: {e}"));
                                return false;
                            }
                            if let Err(e) = discovery_cfg.to_address_lookup() {
                                bundle.zeroize_secrets();
                                self.setup_error = Some(format!("Invalid invite discovery: {e}"));
                                return false;
                            }
                            self.config.seed_peers =
                                vec![EndpointTicket::new(bundle.seed.clone()).to_string()];
                            self.config.founder_pub_key =
                                bundle.founder_pub_key.map(|k| crypto::to_hex(&k));
                            self.config.relay = relay_cfg;
                            self.config.discovery = discovery_cfg;
                            // Keep join_token in RAM only — NEVER written to config.toml!
                            self.pending_join_token = bundle.join_token.take();
                            let status = match bundle.sponsor_nick.as_deref() {
                                Some(s) if !s.trim().is_empty() => {
                                    format!("Joining via {}'s invite...", sanitize_text(s))
                                }
                                _ => "Joining via invite link...".into(),
                            };
                            bundle.zeroize_secrets();
                            self.set_status(status);
                            self.setup_hint = None;
                            self.setup_input.clear();
                            return true;
                        }
                        Err(e) => {
                            self.setup_error = Some(format!("Invalid invite link: {e}"));
                            return false;
                        }
                    }
                }
                let Some(ticket) = parse_seed(&val) else {
                    self.setup_error = Some(
                        "Invalid seed: paste an invite link (mesh-invite://...), ticket, or NodeId"
                            .into(),
                    );
                    return false;
                };
                self.config.seed_peers.push(val);
                if let Some(relay_url) = check_ticket_relay_mismatch(&ticket, &self.config.relay) {
                    let url_str = relay_url.to_string();
                    self.setup_hint = Some(format!(
                        "Seed uses custom relay {url_str} — press Enter to use it (token prompt next)"
                    ));
                    self.setup_input.set(&url_str);
                } else {
                    self.setup_hint = None;
                    self.setup_input.clear();
                }
                self.setup_step = 2;
                false
            }
            2 => {
                if val.is_empty() {
                    self.setup_hint = None;
                    self.setup_input.clear();
                    return true; // n0 public relays
                }
                let relay = RelaySettings {
                    mode: RelayChoice::Custom,
                    urls: vec![val],
                    ..Default::default()
                };
                if let Err(e) = relay.to_relay_mode_with_env_token(None) {
                    self.setup_error = Some(e.to_string());
                    return false;
                }
                self.config.relay = relay;
                self.setup_hint = None;
                self.setup_input.clear();
                self.setup_step = 3;
                false
            }
            _ => {
                if !val.is_empty() {
                    self.config.relay.auth_token = Some(val);
                }
                self.setup_hint = None;
                self.setup_input.clear();
                true
            }
        }
    }

    fn handle_setup_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Enter => {
                let val = self.setup_input.as_str().trim().to_string();
                let done = self.setup_submit(val);
                if done {
                    self.config.nick = self.our_nick.clone();
                    match config::save_config_in(&self.data_dir, &self.config) {
                        Ok(()) => self.setup_step = 255, // signal transition
                        Err(e) => {
                            self.setup_error = Some(format!("Could not save config: {e}"))
                        }
                    }
                }
            }
            KeyCode::Esc => {
                if self.setup_step > 0 && self.setup_step < 255 {
                    self.setup_step -= 1;
                    self.setup_hint = None;
                    self.setup_error = None;
                    self.setup_input.clear();
                    if self.setup_step == 1 {
                        self.config.seed_peers.clear();
                        self.config.founder_pub_key = None;
                        self.pending_join_token = None;
                    } else if self.setup_step == 2 {
                        self.config.relay = RelaySettings::default();
                    }
                }
            }
            _ => {
                self.setup_input.handle_key(key);
            }
        }
    }

    fn scroll_up(&mut self, lines: usize) {
        self.auto_scroll = false;
        let next = self.scroll_offset.saturating_add(lines);
        if let Some(max_scroll) = self.last_max_scroll.get() {
            if max_scroll == 0 {
                self.scroll_offset = 0;
                self.auto_scroll = true;
                self.unread_while_scrolled = 0;
            } else {
                self.scroll_offset = next.min(max_scroll);
            }
        } else {
            self.scroll_offset = next;
        }
    }

    fn scroll_down(&mut self, lines: usize) {
        if self.scroll_offset > lines {
            self.scroll_offset -= lines;
        } else {
            self.jump_to_bottom();
        }
    }

    fn jump_to_bottom(&mut self) {
        self.scroll_offset = 0;
        self.auto_scroll = true;
        self.unread_while_scrolled = 0;
    }

    fn handle_chat_key(&mut self, key: KeyEvent) {
        if key.code != KeyCode::Tab {
            self.tab_state = None;
        }
        match key.code {
            KeyCode::Enter => self.submit_input(),
            KeyCode::Tab => self.handle_tab_completion(),
            KeyCode::PageUp => self.scroll_up(10),
            KeyCode::PageDown => self.scroll_down(10),
            KeyCode::Up if key.modifiers.contains(KeyModifiers::ALT) => self.scroll_up(1),
            KeyCode::Down if key.modifiers.contains(KeyModifiers::ALT) => self.scroll_down(1),
            KeyCode::Up => self.history_prev(),
            KeyCode::Down => self.history_next(),
            KeyCode::Left if key.modifiers.contains(KeyModifiers::ALT) => {
                if !self.panes.is_empty() {
                    let prev = (self.active_pane_idx + self.panes.len() - 1) % self.panes.len();
                    self.switch_to_pane_idx(prev);
                }
            }
            KeyCode::Right if key.modifiers.contains(KeyModifiers::ALT) => {
                if !self.panes.is_empty() {
                    let next = (self.active_pane_idx + 1) % self.panes.len();
                    self.switch_to_pane_idx(next);
                }
            }
            KeyCode::Char('n') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                if !self.panes.is_empty() {
                    let next = (self.active_pane_idx + 1) % self.panes.len();
                    self.switch_to_pane_idx(next);
                }
            }
            KeyCode::Char('p') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                if !self.panes.is_empty() {
                    let prev = (self.active_pane_idx + self.panes.len() - 1) % self.panes.len();
                    self.switch_to_pane_idx(prev);
                }
            }
            KeyCode::Char(c @ '1'..='9') if key.modifiers.contains(KeyModifiers::ALT) => {
                let idx = (c as usize) - ('1' as usize);
                self.switch_to_pane_idx(idx);
            }
            KeyCode::Char('s') if key.modifiers.contains(KeyModifiers::ALT) => {
                let currently_shown = self.is_sidebar_shown(self.last_frame_width.get());
                self.sidebar_visible = Some(!currently_shown);
            }
            KeyCode::Char('f') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.open_search_popup("");
            }
            KeyCode::Home if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.auto_scroll = false;
                self.scroll_offset = self.last_max_scroll.get().unwrap_or(usize::MAX);
            }
            KeyCode::End if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.jump_to_bottom();
            }
            KeyCode::End if self.input.is_empty() => {
                self.jump_to_bottom();
            }
            KeyCode::Esc => {
                if !self.input.is_empty() {
                    self.input.clear();
                    self.history_idx = None;
                } else {
                    self.rejection_banner = None;
                    self.highlighted_msg_id = None;
                }
            }
            KeyCode::F(1) => {
                self.popup = Some(Popup::Help);
            }
            KeyCode::Char('h') if key.modifiers.contains(KeyModifiers::ALT) => {
                self.popup = Some(Popup::Help);
            }
            KeyCode::F(2) => {
                self.members_scroll = 0;
                self.popup = Some(Popup::Members);
            }
            KeyCode::Char('m') if key.modifiers.contains(KeyModifiers::ALT) => {
                self.members_scroll = 0;
                self.popup = Some(Popup::Members);
            }
            KeyCode::F(3) => {
                self.popup = Some(Popup::Identity);
            }
            KeyCode::Char('e') if key.modifiers.contains(KeyModifiers::ALT) => {
                self.popup = Some(Popup::Identity);
            }
            KeyCode::F(4) => {
                self.popup_input.clear();
                self.popup = Some(Popup::Invite);
            }
            KeyCode::Char('i') if key.modifiers.contains(KeyModifiers::ALT) => {
                self.popup_input.clear();
                self.popup = Some(Popup::Invite);
            }
            KeyCode::F(5) => {
                self.open_knocks_popup();
            }
            KeyCode::Char('k') if key.modifiers.contains(KeyModifiers::ALT) => {
                self.open_knocks_popup();
            }
            KeyCode::F(6) => {
                self.open_diag_popup();
            }
            KeyCode::Char('d') if key.modifiers.contains(KeyModifiers::ALT) => {
                self.open_diag_popup();
            }
            _ => {
                let was_char = matches!(key.code, KeyCode::Char(_));
                if self.input.handle_key(key) {
                    self.history_idx = None;
                    if was_char
                        && self.node.is_some()
                        && !self.input.as_str().starts_with('/')
                        && !self.input.is_empty()
                    {
                        self.maybe_emit_typing();
                    }
                }
            }
        }
    }

    fn maybe_emit_typing(&mut self) {
        let pane = self.active_pane().clone();
        let should_send = match &self.last_typing_sent {
            Some((prev_pane, when)) => prev_pane != &pane || when.elapsed() >= Duration::from_secs(3),
            None => true,
        };
        if should_send {
            self.last_typing_sent = Some((pane, Instant::now()));
            let channel = self.active_channel();
            self.pending_actions.push(Action::SendTyping(channel));
        }
    }

    fn history_prev(&mut self) {
        if self.input_history.is_empty() {
            return;
        }
        match self.history_idx {
            None => {
                self.history_draft = self.input.as_str().to_string();
                self.history_idx = Some(0);
                self.input.set(&self.input_history[0]);
            }
            Some(idx) if idx + 1 < self.input_history.len() => {
                let next = idx + 1;
                self.history_idx = Some(next);
                self.input.set(&self.input_history[next]);
            }
            Some(_) => {}
        }
    }

    fn history_next(&mut self) {
        match self.history_idx {
            Some(0) => {
                self.history_idx = None;
                let draft = self.history_draft.clone();
                self.input.set(&draft);
            }
            Some(idx) => {
                let prev = idx - 1;
                self.history_idx = Some(prev);
                self.input.set(&self.input_history[prev]);
            }
            None => {}
        }
    }

    fn handle_tab_completion(&mut self) {
        if let Some(mut state) = self.tab_state.take() {
            if !state.candidates.is_empty() && self.input.as_str() == state.last_result {
                state.idx = (state.idx + 1) % state.candidates.len();
                let prefix = self.input.as_str()[..state.prefix_start].to_string();
                let completed = format!("{prefix}{}", state.candidates[state.idx]);
                self.input.set(&completed);
                state.last_result = completed;
                self.tab_state = Some(state);
                return;
            }
        }

        let current = self.input.as_str();
        if current.is_empty() {
            return;
        }

        // Case 1: completing a leading /command
        if current.starts_with('/') && !current.contains(char::is_whitespace) {
            let lower = current.to_ascii_lowercase();
            let candidates: Vec<String> = KNOWN_COMMANDS
                .iter()
                .filter(|cmd| cmd.starts_with(&lower))
                .map(|cmd| format!("{cmd} "))
                .collect();
            if !candidates.is_empty() {
                let first = candidates[0].clone();
                self.input.set(&first);
                if candidates.len() > 1 {
                    self.tab_state = Some(TabCompletionState {
                        prefix_start: 0,
                        candidates,
                        idx: 0,
                        last_result: first,
                    });
                }
            }
            return;
        }

        // Find start of last whitespace-delimited token
        let token_start = current
            .rfind(char::is_whitespace)
            .map(|i| i + current[i..].chars().next().map_or(1, char::len_utf8))
            .unwrap_or(0);
        let token = &current[token_start..];
        let before = &current[..token_start];

        // Case 2: #room completion
        if token.starts_with('#') {
            let lower = token.to_ascii_lowercase();
            let mut candidates: Vec<String> = self
                .panes
                .iter()
                .filter_map(|p| match p {
                    ActivePane::General => Some("#general".to_string()),
                    ActivePane::Room(r) => Some(format!("#{r}")),
                    ActivePane::Direct(_) => None,
                })
                .filter(|r| r.to_ascii_lowercase().starts_with(&lower))
                .map(|r| format!("{r} "))
                .collect();
            candidates.sort();
            candidates.dedup();
            if !candidates.is_empty() {
                let completed = format!("{before}{}", candidates[0]);
                self.input.set(&completed);
                if candidates.len() > 1 {
                    self.tab_state = Some(TabCompletionState {
                        prefix_start: token_start,
                        candidates,
                        idx: 0,
                        last_result: completed,
                    });
                }
            }
            return;
        }

        // Case 3: @nick mention completion
        if let Some(nick_prefix) = token.strip_prefix('@') {
            let lower = nick_prefix.to_ascii_lowercase();
            let mut candidates: Vec<String> = self
                .members
                .iter()
                .filter_map(|m| m.nick.as_deref().map(sanitize_text))
                .filter(|n| n.to_ascii_lowercase().starts_with(&lower))
                .map(|n| format!("@{n} "))
                .collect();
            candidates.sort();
            candidates.dedup();
            if !candidates.is_empty() {
                let completed = format!("{before}{}", candidates[0]);
                self.input.set(&completed);
                if candidates.len() > 1 {
                    self.tab_state = Some(TabCompletionState {
                        prefix_start: token_start,
                        candidates,
                        idx: 0,
                        last_result: completed,
                    });
                }
            }
            return;
        }

        // Case 4: member nick completion after /dm, /send, /verify, /revoke, /approve, /deny
        let first_cmd = current.split_whitespace().next().unwrap_or("");
        let arg_count = before.split_whitespace().count();
        if arg_count == 1
            && matches!(
                first_cmd,
                "/dm" | "/send" | "/verify" | "/revoke" | "/approve" | "/deny"
            )
        {
            let lower = token.to_ascii_lowercase();
            let mut candidates: Vec<String> = Vec::new();
            if matches!(first_cmd, "/approve" | "/deny") {
                for k in &self.pending_knocks {
                    if let Some(ref nick) = k.nick {
                        let clean = sanitize_text(nick);
                        if clean.to_ascii_lowercase().starts_with(&lower) {
                            candidates.push(format!("{clean} "));
                        }
                    }
                }
            }
            for m in &self.members {
                if let Some(ref nick) = m.nick {
                    let clean = sanitize_text(nick);
                    if clean.to_ascii_lowercase().starts_with(&lower) {
                        candidates.push(format!("{clean} "));
                    }
                }
            }
            candidates.sort();
            candidates.dedup();
            if !candidates.is_empty() {
                let completed = format!("{before}{}", candidates[0]);
                self.input.set(&completed);
                if candidates.len() > 1 {
                    self.tab_state = Some(TabCompletionState {
                        prefix_start: token_start,
                        candidates,
                        idx: 0,
                        last_result: completed,
                    });
                }
            }
        }
    }

    fn open_search_popup(&mut self, initial_query: &str) {
        self.search_input.set(initial_query);
        self.search_selected = 0;
        self.popup = Some(Popup::Search);
    }

    fn open_diag_popup(&mut self) {
        self.diag_scroll = 0;
        self.popup = Some(Popup::Diag);
        self.pending_actions.push(Action::RefreshDiagnostics);
    }

    fn open_knocks_popup(&mut self) {
        if !self.pending_knocks.is_empty() {
            self.knocks_selected = self
                .knocks_selected
                .min(self.pending_knocks.len().saturating_sub(1));
        } else {
            self.knocks_selected = 0;
        }
        self.popup = Some(Popup::Knocks);
        self.pending_actions.push(Action::RefreshKnocks);
    }

    fn handle_popup_key(&mut self, key: KeyEvent) {
        match &self.popup {
            Some(Popup::Invite) => match key.code {
                KeyCode::Esc => {
                    self.popup = None;
                    self.popup_input.clear();
                }
                KeyCode::Enter => {
                    let hex = self.popup_input.as_str().trim().to_string();
                    self.popup = None;
                    self.popup_input.clear();
                    self.do_invite(&hex);
                }
                KeyCode::Char('i') | KeyCode::Char('I') if self.popup_input.is_empty() => {
                    self.popup = None;
                    self.popup_input.clear();
                    self.pending_actions.push(Action::CreateInviteLink {
                        uses: 1,
                        ttl_mins: 15,
                        include_relay_token: true,
                    });
                }
                _ => {
                    self.popup_input.handle_key(key);
                }
            },
            Some(Popup::Knocks) => match key.code {
                KeyCode::Esc => {
                    self.popup = None;
                }
                KeyCode::Up => {
                    self.knocks_selected = self.knocks_selected.saturating_sub(1);
                }
                KeyCode::Down => {
                    if !self.pending_knocks.is_empty() {
                        let max_idx = self.pending_knocks.len() - 1;
                        self.knocks_selected = (self.knocks_selected + 1).min(max_idx);
                    }
                }
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    if !self.pending_knocks.is_empty() {
                        let idx = self
                            .knocks_selected
                            .min(self.pending_knocks.len() - 1);
                        let knock = self.pending_knocks.remove(idx);
                        self.knocks_selected = self
                            .knocks_selected
                            .min(self.pending_knocks.len().saturating_sub(1));
                        self.pending_actions.push(Action::ApproveJoin(knock.peer));
                        if self.pending_knocks.is_empty() {
                            self.popup = None;
                        }
                    } else {
                        self.popup = None;
                    }
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Char('d') | KeyCode::Char('D') => {
                    if !self.pending_knocks.is_empty() {
                        let idx = self
                            .knocks_selected
                            .min(self.pending_knocks.len() - 1);
                        let knock = self.pending_knocks.remove(idx);
                        self.knocks_selected = self
                            .knocks_selected
                            .min(self.pending_knocks.len().saturating_sub(1));
                        self.pending_actions.push(Action::DenyJoin(knock.peer));
                        if self.pending_knocks.is_empty() {
                            self.popup = None;
                        }
                    }
                }
                _ => {}
            },
            Some(Popup::ConfirmRevoke { pub_key, .. }) => {
                let pub_key = *pub_key;
                match key.code {
                    KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                        self.popup = None;
                        self.pending_actions.push(Action::Revoke(pub_key));
                    }
                    KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                        self.popup = None;
                        self.set_status("Revoke cancelled".into());
                    }
                    _ => {}
                }
            }
            Some(Popup::Identity) => match key.code {
                KeyCode::Char('i') | KeyCode::Char('I') => {
                    self.popup = None;
                    self.pending_actions.push(Action::CreateInviteLink {
                        uses: 1,
                        ttl_mins: 15,
                        include_relay_token: true,
                    });
                }
                KeyCode::Char('t') | KeyCode::Char('T') => {
                    if let Some(ticket) = self.our_ticket.clone() {
                        copy_to_clipboard_osc52(&ticket);
                        self.set_status("Copied ticket to clipboard".into());
                    } else {
                        self.set_status("No ticket available yet".into());
                    }
                }
                KeyCode::Char('k') | KeyCode::Char('K') => {
                    let hex = crypto::to_hex(&self.our_pub_key);
                    copy_to_clipboard_osc52(&hex);
                    self.set_status("Copied pub key to clipboard".into());
                }
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char(' ') => {
                    self.popup = None;
                }
                _ => {}
            },
            Some(Popup::ExportKey { out_path }) => {
                let out_path = out_path.clone();
                match key.code {
                    KeyCode::Esc => {
                        self.popup_input.clear();
                        self.popup = None;
                    }
                    KeyCode::Enter => {
                        let pass = zeroize::Zeroizing::new(self.popup_input.as_str().to_string());
                        self.popup_input.clear();
                        self.popup = None;
                        if pass.is_empty() {
                            self.popup = Some(Popup::Error(
                                "Passphrase cannot be empty".into(),
                            ));
                        } else {
                            self.export_identity_to(&out_path, &pass);
                        }
                    }
                    _ => {
                        self.popup_input.handle_key(key);
                    }
                }
            }
            Some(Popup::Diag) => match key.code {
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => {
                    self.popup = None;
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.diag_scroll = self.diag_scroll.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.diag_scroll = self.diag_scroll.saturating_add(1);
                }
                KeyCode::PageUp => {
                    self.diag_scroll = self.diag_scroll.saturating_sub(8);
                }
                KeyCode::PageDown => {
                    self.diag_scroll = self.diag_scroll.saturating_add(8);
                }
                KeyCode::Char('r') | KeyCode::Char('R') => {
                    self.pending_actions.push(Action::RefreshDiagnostics);
                }
                _ => {}
            },
            Some(Popup::Members) => match key.code {
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char(' ') => {
                    self.popup = None;
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.members_scroll = self.members_scroll.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    let max_scroll = self.members.len();
                    self.members_scroll = (self.members_scroll + 1).min(max_scroll);
                }
                KeyCode::PageUp => {
                    self.members_scroll = self.members_scroll.saturating_sub(8);
                }
                KeyCode::PageDown => {
                    let max_scroll = self.members.len();
                    self.members_scroll = (self.members_scroll + 8).min(max_scroll);
                }
                _ => {}
            },
            Some(Popup::Search) => match key.code {
                KeyCode::Esc => {
                    self.popup = None;
                }
                KeyCode::Up => {
                    self.search_selected = self.search_selected.saturating_sub(1);
                }
                KeyCode::Down => {
                    let matches = self.search_matches();
                    if !matches.is_empty() {
                        self.search_selected = (self.search_selected + 1).min(matches.len() - 1);
                    }
                }
                KeyCode::Enter => {
                    let matches = self.search_matches();
                    if let Some(&msg_idx) = matches.get(self.search_selected) {
                        if let Some(msg) = self.messages.get(msg_idx) {
                            let pane = self.msg_pane(msg);
                            let target_id = msg.msg_id;
                            self.switch_to_pane(pane);
                            self.highlighted_msg_id = Some(target_id);
                        }
                    }
                    self.popup = None;
                }
                _ => {
                    if self.search_input.handle_key(key) {
                        self.search_selected = 0;
                    }
                }
            },
            Some(Popup::Verify {
                pub_key, nick, ..
            }) => {
                let pub_key = *pub_key;
                let nick = nick.clone();
                match key.code {
                    KeyCode::Char('v') | KeyCode::Char('V') => {
                        let hex = crypto::to_hex(&pub_key);
                        let now_verified = if let Some(pos) = self
                            .config
                            .verified_peers
                            .iter()
                            .position(|v| v.eq_ignore_ascii_case(&hex))
                        {
                            self.config.verified_peers.remove(pos);
                            false
                        } else {
                            self.config.verified_peers.push(hex);
                            true
                        };
                        if let Some(Popup::Verify { verified, .. }) = self.popup.as_mut() {
                            *verified = now_verified;
                        }
                        if self.persist_history {
                            let _ = config::save_config_in(&self.data_dir, &self.config);
                        }
                        self.set_status(if now_verified {
                            format!("Verified safety number for {nick}")
                        } else {
                            format!("Removed verification for {nick}")
                        });
                    }
                    KeyCode::Esc | KeyCode::Enter | KeyCode::Char(' ') => {
                        self.popup = None;
                    }
                    _ => {}
                }
            }
            Some(Popup::Confirm(_))
            | Some(Popup::Error(_))
            | Some(Popup::Help) => match key.code {
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char(' ') => {
                    self.popup = None;
                }
                _ => {}
            },
            None => {}
        }
    }

    fn resolve_member_target(&self, target: &str) -> Result<&MemberInfo, String> {
        let lower = target.to_lowercase();
        let is_hex_prefix =
            target.len() >= 4 && target.chars().all(|c| c.is_ascii_hexdigit());

        let matches: Vec<&MemberInfo> = self
            .members
            .iter()
            .filter(|m| {
                let nick_match = m
                    .nick
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(target));
                let hex_match = is_hex_prefix
                    && crypto::to_hex(&m.pub_key).starts_with(&lower);
                nick_match || hex_match
            })
            .collect();

        match matches.len() {
            0 => Err(format!("Unknown member: {target}")),
            1 => Ok(matches[0]),
            _ => {
                let choices: Vec<String> = matches
                    .iter()
                    .map(|m| {
                        let nick = m.nick.as_deref().unwrap_or("?");
                        let short = crypto::to_hex(&m.pub_key[..2]);
                        format!("{nick} [{short}]")
                    })
                    .collect();
                Err(format!(
                    "Ambiguous target '{target}': {}",
                    choices.join(", ")
                ))
            }
        }
    }

    fn resolve_msg_prefix(&self, raw_prefix: &str) -> Result<usize, String> {
        let trimmed = raw_prefix.trim().trim_start_matches('#');
        if trimmed.len() < 4 || !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("Message prefix must be at least 4 hex characters".into());
        }
        let lower = trimmed.to_ascii_lowercase();
        let active = self.active_pane();

        // Prefer matches in the active pane first
        let active_matches: Vec<usize> = self
            .messages
            .iter()
            .enumerate()
            .filter(|(_, m)| {
                !m.is_system
                    && &self.msg_pane(m) == active
                    && crypto::to_hex(&m.msg_id).starts_with(&lower)
            })
            .map(|(i, _)| i)
            .collect();

        let matches = if !active_matches.is_empty() {
            active_matches
        } else {
            self.messages
                .iter()
                .enumerate()
                .filter(|(_, m)| !m.is_system && crypto::to_hex(&m.msg_id).starts_with(&lower))
                .map(|(i, _)| i)
                .collect()
        };

        match matches.as_slice() {
            [idx] => Ok(*idx),
            [] => Err(format!("No message matching prefix '{trimmed}'")),
            _ => Err(format!(
                "Ambiguous message prefix '{trimmed}' ({} matches) — use more hex chars",
                matches.len()
            )),
        }
    }

    fn send_plain_to_active_pane(&mut self, text: String) {
        match self.active_pane().clone() {
            ActivePane::General => self.pending_actions.push(Action::SendBroadcast(text)),
            ActivePane::Room(r) => self.pending_actions.push(Action::SendRoom(r, text)),
            ActivePane::Direct(peer) => {
                let nick = self.nick_for_node(peer);
                self.pending_actions.push(Action::SendDM(peer, nick, text));
            }
        }
    }

    fn active_dm_target_nick(&self) -> Option<String> {
        match self.active_pane() {
            ActivePane::Direct(peer) => Some(self.nick_for_node(*peer)),
            _ => None,
        }
    }

    fn submit_input(&mut self) {
        let text = self.input.take();
        let text = text.trim().to_string();
        self.history_idx = None;
        self.history_draft.clear();
        self.tab_state = None;
        if text.is_empty() {
            return;
        }
        if self.input_history.front().map(String::as_str) != Some(text.as_str()) {
            self.input_history.push_front(text.clone());
            self.input_history.truncate(INPUT_HISTORY_CAP);
        }
        self.jump_to_bottom();

        if let Some(literal) = text.strip_prefix("//") {
            self.send_plain_to_active_pane(format!("/{literal}"));
            return;
        }

        if text.starts_with('/') {
            let (cmd, rest) = match text.split_once(char::is_whitespace) {
                Some((c, r)) => (c, r.trim()),
                None => (text.as_str(), ""),
            };

            match cmd {
                "/join" => {
                    let room = rest.trim().trim_start_matches('#').to_ascii_lowercase();
                    if room.is_empty() || !validate_room_name(&room) {
                        self.set_status("Usage: /join <#room> (1..=64 non-whitespace chars)".into());
                        return;
                    }
                    self.switch_to_pane(ActivePane::Room(room.clone()));
                    self.set_status(format!("Joined #{room}"));
                }
                "/part" => {
                    if self.active_pane_idx == 0 {
                        self.set_status("Cannot leave #general".into());
                    } else {
                        let removed = self.panes.remove(self.active_pane_idx);
                        let label = self.pane_label(&removed);
                        self.unread_counts.remove(&removed);
                        self.switch_to_pane_idx(0);
                        self.set_status(format!("Closed {label}"));
                    }
                }
                "/dm" => {
                    if rest.is_empty() {
                        self.set_status("Usage: /dm <nick|hex> [message]".into());
                        return;
                    }
                    let (target, maybe_msg) = match rest.split_once(char::is_whitespace) {
                        Some((t, m)) => (t, Some(m.trim())),
                        None => (rest, None),
                    };
                    match self.resolve_member_target(target) {
                        Ok(m) => {
                            let peer_id = m.node_id;
                            let target_nick = m
                                .nick
                                .as_deref()
                                .map(sanitize_text)
                                .unwrap_or_else(|| crypto::to_hex(&m.pub_key[..4]));
                            self.switch_to_pane(ActivePane::Direct(peer_id));
                            if let Some(msg) = maybe_msg.filter(|s| !s.is_empty()) {
                                self.pending_actions.push(Action::SendDM(
                                    peer_id,
                                    target_nick,
                                    msg.to_string(),
                                ));
                            } else {
                                self.set_status(format!("Opened DM with @{target_nick}"));
                            }
                        }
                        Err(err) => self.set_status(err),
                    }
                }
                "/reply" => {
                    let Some((prefix, body)) = rest.split_once(char::is_whitespace) else {
                        self.set_status("Usage: /reply <msg_prefix> <text>".into());
                        return;
                    };
                    let body = body.trim();
                    if body.is_empty() {
                        self.set_status("Usage: /reply <msg_prefix> <text>".into());
                        return;
                    }
                    match self.resolve_msg_prefix(prefix) {
                        Ok(idx) => {
                            let target_id = self.messages[idx].msg_id;
                            let channel = self.active_channel();
                            let dm_target_nick = self.active_dm_target_nick();
                            self.pending_actions.push(Action::SendContent {
                                channel,
                                content: ChatContent::Text {
                                    body: body.to_string(),
                                    reply_to: Some(target_id),
                                },
                                dm_target_nick,
                            });
                        }
                        Err(e) => self.set_status(e),
                    }
                }
                "/react" => {
                    let Some((prefix, emoji)) = rest.split_once(char::is_whitespace) else {
                        self.set_status("Usage: /react <msg_prefix> <emoji>".into());
                        return;
                    };
                    let emoji = emoji.trim();
                    if emoji.is_empty() {
                        self.set_status("Usage: /react <msg_prefix> <emoji>".into());
                        return;
                    }
                    match self.resolve_msg_prefix(prefix) {
                        Ok(idx) => {
                            let target_id = self.messages[idx].msg_id;
                            let already = self.messages[idx]
                                .reactions
                                .iter()
                                .any(|(e, senders)| e == emoji && senders.contains(&self.our_pub_key));
                            let channel = self.active_channel();
                            let dm_target_nick = self.active_dm_target_nick();
                            self.pending_actions.push(Action::SendContent {
                                channel,
                                content: ChatContent::Reaction {
                                    target: target_id,
                                    emoji: emoji.to_string(),
                                    remove: already,
                                },
                                dm_target_nick,
                            });
                        }
                        Err(e) => self.set_status(e),
                    }
                }
                "/edit" => {
                    let Some((prefix, new_body)) = rest.split_once(char::is_whitespace) else {
                        self.set_status("Usage: /edit <msg_prefix> <new_text>".into());
                        return;
                    };
                    let new_body = new_body.trim();
                    if new_body.is_empty() {
                        self.set_status("Usage: /edit <msg_prefix> <new_text>".into());
                        return;
                    }
                    match self.resolve_msg_prefix(prefix) {
                        Ok(idx) => {
                            if self.messages[idx].sender_pub_key != self.our_pub_key {
                                self.set_status("You can only edit your own messages".into());
                                return;
                            }
                            if self.messages[idx].deleted {
                                self.set_status("Cannot edit a deleted message".into());
                                return;
                            }
                            let target_id = self.messages[idx].msg_id;
                            let channel = self.active_channel();
                            let dm_target_nick = self.active_dm_target_nick();
                            self.pending_actions.push(Action::SendContent {
                                channel,
                                content: ChatContent::Edit {
                                    target: target_id,
                                    new_body: new_body.to_string(),
                                },
                                dm_target_nick,
                            });
                        }
                        Err(e) => self.set_status(e),
                    }
                }
                "/delete" => {
                    if rest.is_empty() {
                        self.set_status("Usage: /delete <msg_prefix>".into());
                        return;
                    }
                    match self.resolve_msg_prefix(rest) {
                        Ok(idx) => {
                            if self.messages[idx].sender_pub_key != self.our_pub_key {
                                self.set_status("You can only delete your own messages".into());
                                return;
                            }
                            let target_id = self.messages[idx].msg_id;
                            let channel = self.active_channel();
                            let dm_target_nick = self.active_dm_target_nick();
                            self.pending_actions.push(Action::SendContent {
                                channel,
                                content: ChatContent::Delete { target: target_id },
                                dm_target_nick,
                            });
                        }
                        Err(e) => self.set_status(e),
                    }
                }
                "/search" => {
                    self.open_search_popup(rest);
                }
                "/status" => {
                    self.pending_actions.push(Action::SetStatus(rest.to_string()));
                }
                "/verify" => {
                    if rest.is_empty() {
                        self.set_status("Usage: /verify <nick|hex>".into());
                        return;
                    }
                    match self.resolve_member_target(rest) {
                        Ok(m) => {
                            let peer_id = m.node_id;
                            let pub_key = m.pub_key;
                            let nick = m
                                .nick
                                .as_deref()
                                .map(sanitize_text)
                                .unwrap_or_else(|| crypto::to_hex(&pub_key[..4]));
                            let safety_number = crypto::safety_number(&self.our_pub_key, &pub_key);
                            let emojis = crypto::safety_emojis(&self.our_pub_key, &pub_key);
                            let verified = self.is_peer_verified(&pub_key);
                            self.popup = Some(Popup::Verify {
                                peer_id,
                                pub_key,
                                nick,
                                safety_number,
                                emojis,
                                verified,
                            });
                        }
                        Err(e) => self.set_status(e),
                    }
                }
                "/invite" => {
                    if rest.is_empty() {
                        self.popup_input.clear();
                        self.popup = Some(Popup::Invite);
                    } else {
                        self.do_invite(rest);
                    }
                }
                "/invite-link" => {
                    self.do_invite_link(rest);
                }
                "/approve" => {
                    self.do_approve_or_deny(rest, true);
                }
                "/deny" => {
                    self.do_approve_or_deny(rest, false);
                }
                "/knocks" => {
                    self.open_knocks_popup();
                }
                "/seed" => {
                    self.do_seed_cmd(rest);
                }
                "/reconnect" => {
                    self.pending_actions.push(Action::Reconnect);
                }
                "/revoke" => {
                    if rest.is_empty() {
                        self.set_status("Usage: /revoke <nick|hex>".into());
                    } else {
                        self.do_revoke(rest);
                    }
                }
                "/nick" => {
                    if rest.is_empty() {
                        self.set_status("Usage: /nick <new_nick>".into());
                    } else {
                        self.pending_actions
                            .push(Action::SetNick(rest.to_string()));
                    }
                }
                "/members" => {
                    self.members_scroll = 0;
                    self.popup = Some(Popup::Members);
                }
                "/me" => {
                    self.popup = Some(Popup::Identity);
                }
                "/ticket" => {
                    if let Some(ticket) = self.our_ticket.clone() {
                        copy_to_clipboard_osc52(&ticket);
                        self.set_status("Copied ticket to clipboard".into());
                        self.popup = Some(Popup::Confirm(format!(
                            "Copied ticket to clipboard:\n{ticket}"
                        )));
                    } else {
                        self.set_status("No ticket available yet".into());
                    }
                }
                "/clear" => {
                    self.messages.clear();
                    self.jump_to_bottom();
                }
                "/help" => {
                    self.popup = Some(Popup::Help);
                }
                "/quit" => {
                    self.should_quit = true;
                }
                "/diag" => {
                    self.open_diag_popup();
                }
                "/send" => {
                    self.do_send_file_cmd(rest);
                }
                "/accept" => {
                    self.do_accept_file_cmd(rest);
                }
                "/decline" => {
                    self.do_decline_file_cmd(rest);
                }
                "/transfers" => {
                    self.do_list_transfers_cmd();
                }
                "/export-key" => {
                    if rest.is_empty() {
                        self.set_status("Usage: /export-key <path>".into());
                    } else {
                        let out_path = PathBuf::from(rest);
                        if let Some(pass) = mesh_node::keystore::passphrase_from_env() {
                            self.export_identity_to(&out_path, &pass);
                        } else {
                            self.popup_input.clear();
                            self.popup = Some(Popup::ExportKey { out_path });
                        }
                    }
                }
                _ => {
                    self.set_status(format!("Unknown command '{cmd}'. Type /help"));
                }
            }
        } else {
            self.send_plain_to_active_pane(text);
        }
    }

    fn default_download_dir(&self) -> PathBuf {
        dirs::download_dir().unwrap_or_else(|| self.data_dir.join("downloads"))
    }

    fn resolve_file_offer_prefix(&self, raw: &str) -> Result<&TuiFileOffer, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            if self.pending_file_offers.len() == 1 {
                return Ok(&self.pending_file_offers[0]);
            }
            return Err("Specify a transfer ID prefix (see /transfers)".into());
        }
        if trimmed.len() < 4 || !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("Transfer ID prefix must be at least 4 hex characters".into());
        }
        let lower = trimmed.to_ascii_lowercase();
        let matches: Vec<&TuiFileOffer> = self
            .pending_file_offers
            .iter()
            .filter(|o| crypto::to_hex(&o.transfer_id).starts_with(&lower))
            .collect();
        match matches.as_slice() {
            [single] => Ok(single),
            [] => Err(format!("No pending file offer matching '{trimmed}'")),
            _ => Err(format!(
                "Ambiguous transfer ID prefix '{trimmed}' — specify more hex chars"
            )),
        }
    }

    fn do_send_file_cmd(&mut self, rest: &str) {
        let trimmed = rest.trim();
        if trimmed.is_empty() {
            self.set_status("Usage: /send [nick|hex] <path>".into());
            return;
        }
        let unquoted_full = trimmed.trim_matches('"');
        if let Some((first, second)) = trimmed.split_once(char::is_whitespace) {
            let second = second.trim().trim_matches('"');
            if !second.is_empty() && !std::path::Path::new(unquoted_full).exists() {
                if let Ok(member) = self.resolve_member_target(first) {
                    let peer_id = member.node_id;
                    let target_nick = member
                        .nick
                        .as_deref()
                        .map(sanitize_text)
                        .unwrap_or_else(|| crypto::to_hex(&member.pub_key[..4]));
                    self.pending_actions.push(Action::OfferFile {
                        channel: Channel::Direct(peer_id),
                        path: PathBuf::from(second),
                        dm_target_nick: Some(target_nick),
                    });
                    return;
                }
            }
        }
        let channel = self.active_channel();
        let dm_target_nick = self.active_dm_target_nick();
        self.pending_actions.push(Action::OfferFile {
            channel,
            path: PathBuf::from(unquoted_full),
            dm_target_nick,
        });
    }

    fn do_accept_file_cmd(&mut self, rest: &str) {
        let trimmed = rest.trim();
        let (id_arg, dest_arg) = match trimmed.split_once(char::is_whitespace) {
            Some((id, dest)) => (id.trim(), Some(dest.trim().trim_matches('"'))),
            None => (trimmed, None),
        };
        match self.resolve_file_offer_prefix(id_arg) {
            Ok(offer) => {
                let transfer_id = offer.transfer_id;
                let filename = offer.filename.clone();
                let total_bytes = offer.size;
                let dest_dir = dest_arg
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| self.default_download_dir());
                self.pending_actions.push(Action::AcceptFile {
                    transfer_id,
                    filename,
                    total_bytes,
                    dest_dir,
                });
            }
            Err(e) => self.set_status(e),
        }
    }

    fn do_decline_file_cmd(&mut self, rest: &str) {
        let trimmed = rest.trim();
        if trimmed.is_empty() && self.pending_file_offers.len() != 1 {
            self.set_status("Usage: /decline <id_prefix>".into());
            return;
        }
        match self.resolve_file_offer_prefix(trimmed) {
            Ok(offer) => {
                let transfer_id = offer.transfer_id;
                self.pending_actions.push(Action::DeclineFile(transfer_id));
            }
            Err(e) => self.set_status(e),
        }
    }

    fn do_list_transfers_cmd(&mut self) {
        let mut lines = Vec::new();
        if let Some(ref xfer) = self.active_transfer {
            let pct = if xfer.total_bytes == 0 {
                100
            } else {
                (xfer.bytes_done.min(xfer.total_bytes) * 100) / xfer.total_bytes
            };
            lines.push(format!(
                "Active download: {} ({pct}%, {}/{})",
                xfer.filename,
                format_human_size(xfer.bytes_done),
                format_human_size(xfer.total_bytes)
            ));
        }
        if self.pending_file_offers.is_empty() {
            if lines.is_empty() {
                lines.push("No pending file offers or active transfers.".into());
            } else {
                lines.push("No other pending offers.".into());
            }
        } else {
            lines.push(format!(
                "Pending file offers ({}):",
                self.pending_file_offers.len()
            ));
            for o in &self.pending_file_offers {
                let short = &crypto::to_hex(&o.transfer_id)[..8];
                lines.push(format!(
                    "  [{short}] {} ({}) from {} — /accept {short}",
                    o.filename,
                    format_human_size(o.size),
                    o.sender_nick
                ));
            }
        }
        self.popup = Some(Popup::Confirm(lines.join("\n")));
    }

    fn export_identity_to(&mut self, out_path: &std::path::Path, passphrase: &str) {
        let id_path = self.data_dir.join("identity.key");
        let env_pass = mesh_node::keystore::passphrase_from_env();
        let unlock_pass = env_pass
            .as_deref()
            .map(String::as_str)
            .or(Some(passphrase));
        match mesh_node::keystore::load_identity_flexible(&id_path, unlock_pass)
            .and_then(|seed| mesh_node::keystore::export_identity_backup(&seed, out_path, passphrase))
        {
            Ok(()) => {
                let msg = format!(
                    "Exported encrypted MKS1 identity backup to {}",
                    out_path.display()
                );
                self.set_status(msg.clone());
                self.popup = Some(Popup::Confirm(msg));
            }
            Err(e) => {
                self.popup = Some(Popup::Error(format!("Identity export failed: {e}")));
            }
        }
    }

    fn do_invite(&mut self, hex: &str) {
        let Some(bytes) = crypto::from_hex(hex) else {
            self.popup = Some(Popup::Error("Invalid hex".into()));
            return;
        };
        if bytes.len() != 32 {
            self.popup = Some(Popup::Error(format!(
                "Need 32 bytes (64 hex), got {}",
                bytes.len()
            )));
            return;
        }
        let mut pub_key = [0u8; 32];
        pub_key.copy_from_slice(&bytes);
        self.pending_actions.push(Action::Invite(pub_key));
    }

    fn do_invite_link(&mut self, args: &str) {
        let mut uses: u32 = 1;
        let mut ttl_mins: u64 = 15;
        let mut include_relay_token = true;
        let mut positional = Vec::new();
        for tok in args.split_whitespace() {
            if tok == "--no-relay-token" {
                include_relay_token = false;
            } else {
                positional.push(tok);
            }
        }
        if let Some(u) = positional.first() {
            match u.parse::<u32>() {
                Ok(v) if (1..=1000).contains(&v) => uses = v,
                _ => {
                    self.set_status(
                        "Usage: /invite-link [uses 1..1000] [ttl_min 1..10080] [--no-relay-token]"
                            .into(),
                    );
                    return;
                }
            }
        }
        if let Some(t) = positional.get(1) {
            match t.parse::<u64>() {
                Ok(v) if (1..=10080).contains(&v) => ttl_mins = v,
                _ => {
                    self.set_status(
                        "Usage: /invite-link [uses 1..1000] [ttl_min 1..10080] [--no-relay-token]"
                            .into(),
                    );
                    return;
                }
            }
        }
        if positional.len() > 2 {
            self.set_status(
                "Usage: /invite-link [uses] [ttl_min] [--no-relay-token]".into(),
            );
            return;
        }
        self.pending_actions.push(Action::CreateInviteLink {
            uses,
            ttl_mins,
            include_relay_token,
        });
    }

    fn resolve_knock_target(&self, target: &str) -> Result<NodeId, String> {
        let trimmed = target.trim();
        // Full 64-char hex pubkey works even if knock aged out of local cache.
        if trimmed.len() == 64 {
            if let Some(bytes) = crypto::from_hex(trimmed) {
                if let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) {
                    if let Ok(ep) = iroh::EndpointId::from_bytes(&arr) {
                        return Ok(NodeId(ep));
                    }
                }
            }
        }

        let lower = trimmed.to_ascii_lowercase();
        let is_hex_prefix =
            trimmed.len() >= 4 && trimmed.chars().all(|c| c.is_ascii_hexdigit());
        let matches: Vec<&KnockInfo> = self
            .pending_knocks
            .iter()
            .filter(|k| {
                let nick_match = k
                    .nick
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(trimmed));
                let hex_match = is_hex_prefix
                    && crypto::to_hex(k.peer.as_bytes()).starts_with(&lower);
                nick_match || hex_match
            })
            .collect();

        match matches.as_slice() {
            [] => Err(format!(
                "No pending join request matching '{trimmed}'. Press F5 to view queue."
            )),
            [single] => Ok(single.peer),
            many => {
                let choices: Vec<String> = many
                    .iter()
                    .map(|k| {
                        let nick = k.nick.as_deref().unwrap_or("?");
                        let short = crypto::to_hex(&k.peer.as_bytes()[..4]);
                        format!("{nick} [{short}]")
                    })
                    .collect();
                Err(format!("Ambiguous request '{trimmed}': {}", choices.join(", ")))
            }
        }
    }

    fn do_approve_or_deny(&mut self, rest: &str, approve: bool) {
        let verb = if approve { "/approve" } else { "/deny" };
        if rest.is_empty() {
            if self.pending_knocks.len() == 1 {
                let peer = self.pending_knocks.remove(0).peer;
                self.pending_actions.push(if approve {
                    Action::ApproveJoin(peer)
                } else {
                    Action::DenyJoin(peer)
                });
            } else if self.pending_knocks.is_empty() {
                self.set_status(format!("No pending join requests. Usage: {verb} <nick|hex>"));
            } else {
                self.open_knocks_popup();
            }
            return;
        }
        match self.resolve_knock_target(rest) {
            Ok(peer) => {
                self.pending_knocks.retain(|k| k.peer != peer);
                self.pending_actions.push(if approve {
                    Action::ApproveJoin(peer)
                } else {
                    Action::DenyJoin(peer)
                });
            }
            Err(e) => self.set_status(e),
        }
    }

    fn do_seed_cmd(&mut self, rest: &str) {
        let (sub, arg) = match rest.split_once(char::is_whitespace) {
            Some((s, a)) => (s, a.trim()),
            None => (rest, ""),
        };
        match sub {
            "add" => {
                if arg.is_empty() {
                    self.set_status("Usage: /seed add <ticket_or_nodeid>".into());
                    return;
                }
                let Some(ticket) = parse_seed(arg) else {
                    self.set_status("Invalid seed: pass a node ticket or NodeId".into());
                    return;
                };
                let new_id = NodeId(ticket.endpoint_addr().id);
                if *new_id.as_bytes() == self.our_pub_key {
                    self.set_status("Cannot add self as a seed peer".into());
                    return;
                }
                if let Some(relay_url) = check_ticket_relay_mismatch(&ticket, &self.config.relay) {
                    self.push_system_msg(format!(
                        "Warning: seed uses custom relay {relay_url} which is not in your [relay] config"
                    ));
                }
                // Replace existing entry for the same NodeId or append.
                let mut replaced = false;
                for existing in &mut self.config.seed_peers {
                    if parse_seed(existing)
                        .is_some_and(|t| NodeId(t.endpoint_addr().id) == new_id)
                    {
                        *existing = arg.to_string();
                        replaced = true;
                        break;
                    }
                }
                if !replaced {
                    self.config.seed_peers.push(arg.to_string());
                }
                if self.persist_history {
                    if let Err(e) = config::save_config_in(&self.data_dir, &self.config) {
                        self.set_status(format!("Seed added (config save failed: {e})"));
                    }
                }
                self.pending_actions.push(Action::AddSeed(ticket));
            }
            "list" | "" => {
                self.pending_actions.push(Action::ListSeeds);
            }
            "remove" | "rm" => {
                if arg.is_empty() {
                    self.set_status("Usage: /seed remove <idx_or_prefix>".into());
                    return;
                }
                let idx_match = arg
                    .parse::<usize>()
                    .ok()
                    .and_then(|one_based| one_based.checked_sub(1))
                    .filter(|&i| i < self.config.seed_peers.len());

                let target_idx = if let Some(i) = idx_match {
                    Some(i)
                } else {
                    let lower = arg.to_ascii_lowercase();
                    let matches: Vec<usize> = self
                        .config
                        .seed_peers
                        .iter()
                        .enumerate()
                        .filter(|(_, raw)| {
                            let id_match = parse_seed(raw).is_some_and(|t| {
                                let id = NodeId(t.endpoint_addr().id);
                                id.to_string().to_ascii_lowercase().starts_with(&lower)
                                    || crypto::to_hex(id.as_bytes()).starts_with(&lower)
                            });
                            id_match || raw.to_ascii_lowercase().starts_with(&lower)
                        })
                        .map(|(i, _)| i)
                        .collect();
                    match matches.as_slice() {
                        [single] => Some(*single),
                        [] => {
                            self.set_status(format!("No seed matching '{arg}'. Use /seed list."));
                            return;
                        }
                        _ => {
                            self.set_status(format!(
                                "Ambiguous seed '{arg}'. Use 1-based index from /seed list."
                            ));
                            return;
                        }
                    }
                };

                if let Some(i) = target_idx {
                    let removed_raw = self.config.seed_peers.remove(i);
                    if self.persist_history {
                        let _ = config::save_config_in(&self.data_dir, &self.config);
                    }
                    if let Some(ticket) = parse_seed(&removed_raw) {
                        let peer = NodeId(ticket.endpoint_addr().id);
                        self.pending_actions.push(Action::RemoveSeed(peer));
                    } else {
                        self.set_status("Removed invalid seed entry".into());
                    }
                }
            }
            _ => {
                self.set_status("Usage: /seed add <ticket> | /seed list | /seed remove <idx|prefix>".into());
            }
        }
    }

    fn do_revoke(&mut self, target: &str) {
        // First check if it's a full 64-char hex pub key
        if target.len() == 64 {
            if let Some(bytes) = crypto::from_hex(target) {
                if bytes.len() == 32 {
                    let mut pub_key = [0u8; 32];
                    pub_key.copy_from_slice(&bytes);
                    let short = crypto::to_hex(&pub_key[..4]);
                    let display = self
                        .members
                        .iter()
                        .find(|m| m.pub_key == pub_key)
                        .and_then(|m| m.nick.as_deref())
                        .map(|n| format!("{} [{short}]", sanitize_text(n)))
                        .unwrap_or_else(|| format!("[{short}]"));
                    self.popup = Some(Popup::ConfirmRevoke { pub_key, display });
                    return;
                }
            }
        }

        // Otherwise resolve by nick or unique >=4-char hex prefix
        match self.resolve_member_target(target) {
            Ok(m) => {
                let pub_key = m.pub_key;
                let short = crypto::to_hex(&pub_key[..4]);
                let display = m
                    .nick
                    .as_deref()
                    .map(|n| format!("{} [{short}]", sanitize_text(n)))
                    .unwrap_or_else(|| format!("[{short}]"));
                self.popup = Some(Popup::ConfirmRevoke { pub_key, display });
            }
            Err(err) => self.set_status(err),
        }
    }

    fn push_msg(&mut self, msg: ChatMsg) {
        // O(1) deduplication of non-system messages by (sender_pub_key, msg_id) (ERG-11).
        if !msg.is_system && !self.seen_msg_ids.insert((msg.sender_pub_key, msg.msg_id)) {
            return;
        }

        let pane = self.msg_pane(&msg);
        if !msg.is_system && pane != ActivePane::General {
            self.ensure_pane(pane.clone());
        }
        let is_active_pane = &pane == self.active_pane();
        if !msg.is_system && !is_active_pane && !msg.is_self {
            *self.unread_counts.entry(pane).or_insert(0) += 1;
        }

        if is_active_pane && !self.auto_scroll {
            let added_rows =
                ui::chat::msg_wrapped_rows(self, &msg, self.last_msg_inner_width.get());
            self.scroll_offset = self.scroll_offset.saturating_add(added_rows);
            if !msg.is_system {
                self.unread_while_scrolled = self.unread_while_scrolled.saturating_add(1);
            }
        }

        if self.persist_history {
            let channel = if msg.is_dm {
                config::StoredChannel::Direct {
                    peer_id: msg.dm_peer_id,
                    peer_nick: msg.dm_target_nick.clone(),
                }
            } else if let Some(ref room) = msg.room {
                config::StoredChannel::Room(room.clone())
            } else {
                config::StoredChannel::Broadcast
            };
            config::append_history_in(
                &self.data_dir,
                &self.keypair_seed,
                &config::StoredMsgV2 {
                    msg_id: msg.msg_id,
                    sender_nick: msg.sender_nick.clone(),
                    sender_pub_key: msg.sender_pub_key,
                    is_self: msg.is_self,
                    is_system: msg.is_system,
                    channel,
                    text: msg.text.clone(),
                    timestamp_ms: msg.timestamp_ms,
                    author_sig: msg.author_sig,
                },
            );
        }
        self.messages.push(msg);
    }

    #[allow(clippy::too_many_arguments)]
    fn push_own_msg(
        &mut self,
        msg_id: [u8; 16],
        text: &str,
        is_dm: bool,
        room: Option<String>,
        dm_peer_id: Option<[u8; 32]>,
        dm_target_nick: Option<String>,
        timestamp_ms: u64,
        author_sig: Option<[u8; 64]>,
        reply_to: Option<[u8; 16]>,
    ) {
        self.push_msg(ChatMsg {
            msg_id,
            sender_nick: self.our_nick.clone(),
            sender_pub_key: self.our_pub_key,
            is_self: true,
            is_dm,
            room,
            dm_peer_id,
            dm_target_nick,
            is_system: false,
            text: text.to_string(),
            timestamp_ms,
            author_sig,
            reply_to,
            reactions: Vec::new(),
            edited: false,
            deleted: false,
            delivered: false,
        });
    }

    fn push_system_msg(&mut self, text: String) {
        self.push_msg(ChatMsg {
            msg_id: rand::random(),
            sender_nick: String::new(),
            sender_pub_key: [0u8; 32],
            is_self: false,
            is_dm: false,
            room: None,
            dm_peer_id: None,
            dm_target_nick: None,
            is_system: true,
            text,
            timestamp_ms: now_ms(),
            author_sig: None,
            reply_to: None,
            reactions: Vec::new(),
            edited: false,
            deleted: false,
            delivered: false,
        });
    }

    /// Record `id` as joined; `false` if it was already seen. The first member
    /// ever seen (from the startup snapshot or a NodeJoined) queues the
    /// auto history sync.
    fn mark_joined(&mut self, id: NodeId) -> bool {
        if !self.seen_nodes.insert(id) {
            return false;
        }
        if !self.has_synced_history {
            self.has_synced_history = true;
            self.pending_actions.push(Action::SyncHistory(id));
        }
        true
    }

    fn set_status(&mut self, msg: String) {
        self.status = Some((msg, Instant::now()));
    }

    pub fn on_tick(&mut self) {
        // Expire status messages after 5 seconds
        if let Some((_, when)) = &self.status {
            if when.elapsed() > Duration::from_secs(5) {
                self.status = None;
            }
        }

        // Expire typing indicators after 5 seconds
        self.typing_peers
            .retain(|_, when| when.elapsed() <= Duration::from_secs(5));

        // Drain deferred join logs once 500ms elapses or nick has propagated
        if !self.pending_join_logs.is_empty() {
            let mut ready = Vec::new();
            let members = &self.members;
            self.pending_join_logs.retain(|(id, when)| {
                let has_nick = members
                    .iter()
                    .any(|m| m.node_id == *id && m.nick.is_some());
                if has_nick || when.elapsed() >= Duration::from_millis(500) {
                    ready.push(*id);
                    false
                } else {
                    true
                }
            });
            for id in ready {
                self.pending_actions.push(Action::FinalizeJoin(id));
            }
        }
    }

    fn resolve_nick(&self, pub_key: &[u8; 32], node_id: Option<NodeId>) -> String {
        if let Some(id) = node_id {
            if let Some(m) = self.members.iter().find(|m| m.node_id == id) {
                if let Some(ref nick) = m.nick {
                    return sanitize_text(nick);
                }
            }
        }
        crypto::to_hex(&pub_key[..4])
    }

    fn nick_for_node(&self, id: NodeId) -> String {
        self.members
            .iter()
            .find(|m| m.node_id == id)
            .and_then(|m| m.nick.as_deref().map(sanitize_text))
            .unwrap_or_else(|| format!("{id}"))
    }
}

fn format_seed_state(state: &SeedState) -> String {
    match state {
        SeedState::Connected => "connected".into(),
        SeedState::Dialing => "dialing".into(),
        SeedState::Backoff {
            retry_in_secs,
            last_error,
        } => match last_error {
            Some(err) => format!("retry in {retry_in_secs}s: {}", sanitize_text(err)),
            None => format!("retry in {retry_in_secs}s"),
        },
        SeedState::Rejected(reason) => format!("rejected: {reason}"),
    }
}

/// Strip ANSI escape sequences and C0/C1 control characters from untrusted peer strings.
pub fn sanitize_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    // CSI sequence: ESC [ ... final byte 0x40..=0x7E
                    chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    // OSC sequence: ESC ] ... BEL or ST (ESC \)
                    chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    // Two-byte escape sequence
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if c == '\t' {
            out.push(' ');
            continue;
        }
        let code = c as u32;
        if code <= 0x1F || code == 0x7F || (0x80..=0x9F).contains(&code) {
            continue;
        }
        out.push(c);
    }
    out
}

/// Pure-Rust standard RFC 4648 base64 encoder (used for OSC 52 clipboard copy).
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Emit an OSC 52 terminal escape sequence to copy `text` to the system clipboard.
pub fn copy_to_clipboard_osc52(text: &str) {
    let encoded = encode_base64(text.as_bytes());
    let mut stdout = std::io::stdout();
    let _ = write!(stdout, "\x1b]52;c;{encoded}\x07");
    let _ = stdout.flush();
}

/// Case-insensitive word-boundary check for `@our_nick` mentions.
pub fn contains_mention(text: &str, our_nick: &str) -> bool {
    let nick = our_nick.trim();
    if nick.is_empty() {
        return false;
    }
    let lower_text = text.to_lowercase();
    let needle = format!("@{}", nick.to_lowercase());
    let mut start = 0;
    while let Some(pos) = lower_text[start..].find(&needle) {
        let abs_pos = start + pos;
        let before_ok = abs_pos == 0
            || !lower_text[..abs_pos]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
        let after_pos = abs_pos + needle.len();
        let after_ok = after_pos == lower_text.len()
            || !lower_text[after_pos..]
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
        if before_ok && after_ok {
            return true;
        }
        start = abs_pos + 1;
    }
    false
}

/// Emit a terminal BEL (`\x07`) notification (skipped during unit tests).
fn emit_terminal_bell() {
    #[cfg(not(test))]
    {
        let mut stdout = std::io::stdout();
        let _ = write!(stdout, "\x07");
        let _ = stdout.flush();
    }
}

async fn recv_start(
    rx: &mut Option<oneshot::Receiver<Result<StartedNode, String>>>,
) -> Result<Result<StartedNode, String>, oneshot::error::RecvError> {
    match rx {
        Some(rx) => rx.await,
        None => std::future::pending().await,
    }
}

async fn recv_mesh(
    rx: &mut Option<broadcast::Receiver<MeshEvent>>,
) -> Result<MeshEvent, broadcast::error::RecvError> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn submit_all(app: &mut App, lines: &[&str]) -> bool {
        let mut done = false;
        for line in lines {
            assert!(!done, "setup finished before all lines were submitted");
            done = app.setup_submit(line.to_string());
        }
        done
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn startup_snapshot_member_counts_as_first_join() {
        let mut app = App::new();
        let (a, b) = (NodeId::random(), NodeId::random());
        // Snapshot member: joined once, and it drives the history sync.
        assert!(app.mark_joined(a));
        // A later NodeJoined for the same peer, and another peer: no second sync.
        assert!(!app.mark_joined(a));
        assert!(app.mark_joined(b));
        let syncs: Vec<NodeId> = app
            .pending_actions
            .iter()
            .filter_map(|act| match act {
                Action::SyncHistory(id) => Some(*id),
                _ => None,
            })
            .collect();
        assert_eq!(syncs, vec![a]);
    }

    #[test]
    fn setup_without_relay_keeps_n0_default() {
        let mut app = App::new();
        assert!(submit_all(&mut app, &["alice", "", ""]));
        assert_eq!(app.our_nick, "alice");
        assert!(app.config.seed_peers.is_empty());
        assert_eq!(app.config.relay, RelaySettings::default());
    }

    #[test]
    fn setup_with_relay_and_token() {
        let mut app = App::new();
        let valid_seed = crypto::to_hex(&crypto::Keypair::from_seed([9u8; 32]).pub_key_bytes());
        assert!(submit_all(
            &mut app,
            &["alice", &valid_seed, "https://relay.example.com", "tok"]
        ));
        assert_eq!(app.config.seed_peers, vec![valid_seed]);
        assert_eq!(app.config.relay.mode, RelayChoice::Custom);
        assert_eq!(
            app.config.relay.urls,
            vec!["https://relay.example.com".to_string()]
        );
        assert_eq!(app.config.relay.auth_token.as_deref(), Some("tok"));
    }

    #[test]
    fn setup_with_relay_and_no_token() {
        let mut app = App::new();
        assert!(submit_all(
            &mut app,
            &["alice", "", "https://relay.example.com", ""]
        ));
        assert_eq!(app.config.relay.mode, RelayChoice::Custom);
        assert_eq!(app.config.relay.auth_token, None);
    }

    #[test]
    fn setup_rejects_bad_relay_url_and_stays_on_step() {
        let mut app = App::new();
        assert!(!submit_all(&mut app, &["alice", "", "not a url"]));
        assert_eq!(app.setup_step, 2);
        assert!(app.setup_error.is_some());
        assert_eq!(app.config.relay, RelaySettings::default());
        // A valid URL then proceeds to the token step and clears the error.
        assert!(!app.setup_submit("https://relay.example.com".into()));
        assert_eq!(app.setup_step, 3);
        assert!(app.setup_error.is_none());
    }

    #[test]
    fn setup_rejects_invalid_seed_and_esc_goes_back() {
        let mut app = App::new();
        assert!(!app.setup_submit("alice".into()));
        assert_eq!(app.setup_step, 1);

        // Invalid seed is rejected and keeps user on step 1
        assert!(!app.setup_submit("not-a-valid-seed".into()));
        assert_eq!(app.setup_step, 1);
        assert!(app.setup_error.is_some());
        assert!(app.config.seed_peers.is_empty());

        // Pressing Esc on step 1 goes back to step 0 and clears error
        app.handle_setup_key(key(KeyCode::Esc));
        assert_eq!(app.setup_step, 0);
        assert!(app.setup_error.is_none());
    }

    #[test]
    fn setup_requires_nick() {
        let mut app = App::new();
        assert!(!app.setup_submit("  ".trim().to_string()));
        assert_eq!(app.setup_step, 0);
    }

    #[test]
    fn unknown_slash_command_never_broadcasts_and_double_slash_sends_literal() {
        let mut app = App::new();
        app.input.set("/nonexistent foo");
        app.submit_input();
        assert!(
            app.pending_actions.is_empty(),
            "unknown slash command must not emit SendBroadcast"
        );
        assert!(
            app.status
                .as_ref()
                .is_some_and(|(s, _)| s.contains("Unknown command")),
            "expected unknown command status"
        );

        app.input.set("//literal message");
        app.submit_input();
        assert_eq!(
            app.pending_actions,
            vec![Action::SendBroadcast("/literal message".into())]
        );
    }

    #[test]
    fn history_deduplicates_and_tracks_last_timestamp() {
        let mut app = App::new();
        let msg = ChatMsg {
            msg_id: [0xAB; 16],
            sender_nick: "bob".into(),
            sender_pub_key: [7u8; 32],
            is_self: false,
            is_dm: false,
            room: None,
            dm_peer_id: None,
            dm_target_nick: None,
            is_system: false,
            text: "hello".into(),
            timestamp_ms: 42_000,
            author_sig: Some([0x11; 64]),
            reply_to: None,
            reactions: Vec::new(),
            edited: false,
            deleted: false,
            delivered: false,
        };
        app.push_msg(msg.clone());
        app.push_msg(msg);
        assert_eq!(app.messages.len(), 1);
        assert_eq!(app.last_non_system_timestamp_ms(), 42_000);

        // Same text & timestamp with a different msg_id is NOT dropped.
        let msg2 = ChatMsg {
            msg_id: [0xCD; 16],
            sender_nick: "bob".into(),
            sender_pub_key: [7u8; 32],
            is_self: false,
            is_dm: false,
            room: None,
            dm_peer_id: None,
            dm_target_nick: None,
            is_system: false,
            text: "hello".into(),
            timestamp_ms: 42_000,
            author_sig: Some([0x22; 64]),
            reply_to: None,
            reactions: Vec::new(),
            edited: false,
            deleted: false,
            delivered: false,
        };
        app.push_msg(msg2);
        assert_eq!(app.messages.len(), 2);
    }

    #[test]
    fn sanitize_strips_ansi_and_control_chars() {
        let dirty = "\x1b[31mred\x1b[0m\x1b]52;c;evil\x07\x00hi\x07\u{0085}🔥";
        assert_eq!(sanitize_text(dirty), "redhi🔥");
    }

    #[test]
    fn dm_and_revoke_resolve_nick_hex_prefix_and_disambiguate() {
        let mut app = App::new();
        let n1 = NodeId::random();
        let n2 = NodeId::random();
        let mut pk1 = [0u8; 32];
        pk1[0] = 0xaa;
        pk1[1] = 0x11;
        let mut pk2 = [0u8; 32];
        pk2[0] = 0xbb;
        pk2[1] = 0x22;
        app.members = vec![
            MemberInfo {
                node_id: n1,
                pub_key: pk1,
                nick: Some("Alice".into()),
                status: None,
            },
            MemberInfo {
                node_id: n2,
                pub_key: pk2,
                nick: Some("alice".into()),
                status: None,
            },
        ];

        // Ambiguous nick must be refused with short IDs
        app.input.set("/dm alice hi");
        app.submit_input();
        assert!(app.pending_actions.is_empty());
        let status = &app.status.as_ref().unwrap().0;
        assert!(status.contains("aa11") && status.contains("bb22"), "{status}");

        // Unique >=4-char hex prefix succeeds
        app.input.set("/dm aa11 hello there");
        app.submit_input();
        assert_eq!(
            app.pending_actions,
            vec![Action::SendDM(n1, "Alice".into(), "hello there".into())]
        );

        // /revoke opens confirmation popup rather than revoking immediately
        app.pending_actions.clear();
        app.input.set("/revoke bb22");
        app.submit_input();
        assert!(app.pending_actions.is_empty());
        assert!(matches!(
            app.popup,
            Some(Popup::ConfirmRevoke { pub_key, .. }) if pub_key == pk2
        ));
    }

    #[test]
    fn base64_encodes_rfc4648_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn setup_step1_parses_invite_bundle_skips_relay_steps_and_keeps_join_token_ram_only() {
        use mesh_node::netcfg::{encode_invite_bundle, DiscoveryChoice, InviteBundleV1};

        let host_id = NodeId(iroh::SecretKey::from_bytes(&[7u8; 32]).public());
        let relay_url: iroh::RelayUrl = "https://relay.example.com/".parse().unwrap();
        let addr = iroh::EndpointAddr::new(host_id.0).with_relay_url(relay_url);
        let founder_key = [0xAA; 32];
        let join_tok = [0x77; 32];
        let bundle = InviteBundleV1 {
            seed: addr.clone(),
            founder_pub_key: Some(founder_key),
            relay: Some(RelayBundle {
                mode: RelayChoice::Custom,
                urls: vec!["https://relay.example.com".into()],
                auth_token: Some("relay-secret".into()),
                quic_port: Some(8443),
            }),
            discovery: Some(DiscoverySettings {
                mode: DiscoveryChoice::None,
                pkarr_relay: None,
                dns_origin: None,
                mdns: false,
            }),
            join_token: Some(join_tok),
            sponsor_nick: Some("alice".into()),
        };
        let link = encode_invite_bundle(&bundle).unwrap();

        let mut app = App::new();
        assert!(!app.setup_submit("bob".into()));
        assert_eq!(app.setup_step, 1);

        // Submitting mesh-invite://v1/... skips Steps 2 & 3 and returns done=true immediately.
        assert!(app.setup_submit(link));
        assert_eq!(app.our_nick, "bob");
        assert_eq!(app.pending_join_token, Some(join_tok));
        assert_eq!(
            app.config.founder_pub_key.as_deref(),
            Some(crypto::to_hex(&founder_key).as_str())
        );
        assert_eq!(app.config.relay.mode, RelayChoice::Custom);
        assert_eq!(app.config.relay.urls, vec!["https://relay.example.com".to_string()]);
        assert_eq!(app.config.relay.auth_token.as_deref(), Some("relay-secret"));
        assert_eq!(app.config.discovery.mode, DiscoveryChoice::None);
        assert!(!app.config.discovery.mdns);
        assert_eq!(app.config.seed_peers.len(), 1);
        assert!(
            app.status
                .as_ref()
                .is_some_and(|(s, _)| s.contains("alice")),
            "expected sponsor summary status"
        );

        // Verify serialized config.toml NEVER contains join_token!
        let toml_text = toml::to_string_pretty(&app.config).unwrap();
        assert!(!toml_text.contains("join_token"), "{toml_text}");
        assert!(!toml_text.contains(&crypto::to_hex(&join_tok)), "{toml_text}");
    }

    #[test]
    fn setup_step1_ticket_relay_mismatch_prefills_step2_and_sets_hint() {
        let host_id = NodeId(iroh::SecretKey::from_bytes(&[8u8; 32]).public());
        let custom_url: iroh::RelayUrl = "https://custom-relay.example.com/".parse().unwrap();
        let ticket = EndpointTicket::new(iroh::EndpointAddr::new(host_id.0).with_relay_url(custom_url.clone()));

        let mut app = App::new();
        assert!(!app.setup_submit("bob".into()));
        assert_eq!(app.setup_step, 1);
        assert!(!app.setup_submit(ticket.to_string()));
        assert_eq!(app.setup_step, 2);
        assert_eq!(app.setup_input.as_str(), custom_url.to_string());
        assert!(
            app.setup_hint
                .as_deref()
                .is_some_and(|h| h.contains("custom-relay.example.com")),
            "expected custom relay mismatch hint, got {:?}",
            app.setup_hint
        );
    }

    #[test]
    fn knocks_popup_approve_and_deny_actions_and_commands() {
        let mut app = App::new();
        let peer1 = NodeId::random();
        let peer2 = NodeId::random();

        app.handle_mesh_event(MeshEvent::JoinRequested {
            peer: peer1,
            nick: Some("bob".into()),
        });
        app.handle_mesh_event(MeshEvent::JoinRequested {
            peer: peer2,
            nick: Some("carol".into()),
        });
        assert_eq!(app.pending_knocks.len(), 2);
        assert!(app
            .status
            .as_ref()
            .is_some_and(|(s, _)| s.contains("F5") && s.contains("carol")));

        // Open Knocks popup via F5 and approve first entry with 'y'
        app.pending_actions.clear();
        app.handle_chat_key(key(KeyCode::F(5)));
        assert_eq!(app.popup, Some(Popup::Knocks));
        app.pending_actions.clear();
        app.handle_popup_key(key(KeyCode::Char('y')));
        assert_eq!(app.pending_actions, vec![Action::ApproveJoin(peer1)]);
        assert_eq!(app.pending_knocks.len(), 1);
        assert_eq!(app.popup, Some(Popup::Knocks));

        // Deny remaining entry with 'd' -> closes popup when empty
        app.pending_actions.clear();
        app.handle_popup_key(key(KeyCode::Char('d')));
        assert_eq!(app.pending_actions, vec![Action::DenyJoin(peer2)]);
        assert!(app.pending_knocks.is_empty());
        assert_eq!(app.popup, None);
    }

    #[test]
    fn connection_rejected_sets_persistent_banner_until_connected_or_esc() {
        let mut app = App::new();
        let peer = NodeId::random();
        app.handle_mesh_event(MeshEvent::ConnectionRejected {
            peer,
            reason: RejectReason::AwaitingApproval,
        });
        assert!(app
            .rejection_banner
            .as_deref()
            .is_some_and(|b| b.contains("Waiting for invite/approval")));

        // Normal status ticks must NOT clear the persistent rejection banner.
        app.on_tick();
        assert!(app.rejection_banner.is_some());

        // ConnectionEstablished clears it automatically.
        app.handle_mesh_event(MeshEvent::ConnectionEstablished(peer));
        assert!(app.rejection_banner.is_none());

        // KeyRevoked banner is dismissible with Esc when input is empty.
        app.handle_mesh_event(MeshEvent::ConnectionRejected {
            peer,
            reason: RejectReason::KeyRevoked,
        });
        assert!(app
            .rejection_banner
            .as_deref()
            .is_some_and(|b| b.contains("revoked")));
        app.handle_chat_key(key(KeyCode::Esc));
        assert!(app.rejection_banner.is_none());
    }

    #[test]
    fn invite_link_seed_and_reconnect_slash_commands_emit_actions() {
        let mut app = App::new();
        app.input.set("/invite-link 3 30 --no-relay-token");
        app.submit_input();
        assert_eq!(
            app.pending_actions,
            vec![Action::CreateInviteLink {
                uses: 3,
                ttl_mins: 30,
                include_relay_token: false,
            }]
        );

        app.pending_actions.clear();
        let seed_id = NodeId(iroh::SecretKey::from_bytes(&[12u8; 32]).public());
        let seed_ticket = EndpointTicket::new(iroh::EndpointAddr::new(seed_id.0));
        app.input.set(&format!("/seed add {seed_ticket}"));
        app.submit_input();
        assert_eq!(app.config.seed_peers.len(), 1);
        assert!(matches!(app.pending_actions.as_slice(), [Action::AddSeed(_)]));

        app.pending_actions.clear();
        app.input.set("/seed remove 1");
        app.submit_input();
        assert!(app.config.seed_peers.is_empty());
        assert_eq!(app.pending_actions, vec![Action::RemoveSeed(seed_id)]);

        app.pending_actions.clear();
        app.input.set("/reconnect");
        app.submit_input();
        assert_eq!(app.pending_actions, vec![Action::Reconnect]);
    }

    #[test]
    fn input_history_up_down_and_tab_completion() {
        let mut app = App::new();
        let bob_id = NodeId::random();
        app.members = vec![
            MemberInfo {
                node_id: bob_id,
                pub_key: *bob_id.as_bytes(),
                nick: Some("bob".into()),
                status: None,
            },
            MemberInfo {
                node_id: NodeId::random(),
                pub_key: [0x22; 32],
                nick: Some("bobby".into()),
                status: None,
            },
        ];
        app.ensure_pane(ActivePane::Room("ops".into()));

        // Input history Up/Down with draft restoration
        app.input.set("first message");
        app.submit_input();
        app.input.set("second message");
        app.submit_input();
        app.input.set("draft");

        app.handle_chat_key(key(KeyCode::Up));
        assert_eq!(app.input.as_str(), "second message");
        app.handle_chat_key(key(KeyCode::Up));
        assert_eq!(app.input.as_str(), "first message");
        app.handle_chat_key(key(KeyCode::Down));
        assert_eq!(app.input.as_str(), "second message");
        app.handle_chat_key(key(KeyCode::Down));
        assert_eq!(app.input.as_str(), "draft");

        // Tab completion for /commands (cycling /invite and /invite-link)
        app.input.set("/inv");
        app.handle_chat_key(key(KeyCode::Tab));
        assert_eq!(app.input.as_str(), "/invite ");
        app.handle_chat_key(key(KeyCode::Tab));
        assert_eq!(app.input.as_str(), "/invite-link ");

        // Tab completion for #rooms
        app.input.set("/join #op");
        app.handle_chat_key(key(KeyCode::Tab));
        assert_eq!(app.input.as_str(), "/join #ops ");

        // Tab completion for @nick and /dm nick
        app.input.set("hey @bo");
        app.handle_chat_key(key(KeyCode::Tab));
        assert_eq!(app.input.as_str(), "hey @bob ");
        app.handle_chat_key(key(KeyCode::Tab));
        assert_eq!(app.input.as_str(), "hey @bobby ");

        app.input.set("/dm bo");
        app.handle_chat_key(key(KeyCode::Tab));
        assert_eq!(app.input.as_str(), "/dm bob ");
    }

    #[test]
    fn multi_pane_switching_unread_badges_and_channel_routing() {
        let mut app = App::new();
        app.our_nick = "alice".into();
        let bob_id = NodeId::random();
        app.members = vec![MemberInfo {
            node_id: bob_id,
            pub_key: *bob_id.as_bytes(),
            nick: Some("bob".into()),
            status: None,
        }];

        // /join #ops creates Room pane and routes plain text to SendRoom
        app.input.set("/join #OPS");
        app.submit_input();
        assert_eq!(app.active_pane(), &ActivePane::Room("ops".into()));
        app.pending_actions.clear();
        app.input.set("deploying now");
        app.submit_input();
        assert_eq!(
            app.pending_actions,
            vec![Action::SendRoom("ops".into(), "deploying now".into())]
        );

        // /dm bob (no message) opens Direct pane and routes plain text to SendDM
        app.pending_actions.clear();
        app.input.set("/dm bob");
        app.submit_input();
        assert_eq!(app.active_pane(), &ActivePane::Direct(bob_id));
        assert!(app.pending_actions.is_empty());
        app.input.set("secret hi");
        app.submit_input();
        assert_eq!(
            app.pending_actions,
            vec![Action::SendDM(bob_id, "bob".into(), "secret hi".into())]
        );

        // Alt+1 jumps back to #general
        app.handle_chat_key(KeyEvent::new(KeyCode::Char('1'), KeyModifiers::ALT));
        assert_eq!(app.active_pane(), &ActivePane::General);

        // Incoming message to #ops while on #general increments unread count
        app.handle_mesh_event(MeshEvent::ChatMessageReceived {
            msg_id: [0x11; 16],
            sender_pub_key: *bob_id.as_bytes(),
            sender_node_id: Some(bob_id),
            channel: Channel::Room("ops".into()),
            plaintext: b"server up".to_vec(),
            timestamp_ms: 1000,
            author_sig: [0u8; 64],
        });
        assert_eq!(
            app.unread_counts.get(&ActivePane::Room("ops".into())),
            Some(&1)
        );

        // Ctrl+N switches to #ops and clears its unread badge
        app.handle_chat_key(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::CONTROL));
        assert_eq!(app.active_pane(), &ActivePane::Room("ops".into()));
        assert!(!app.unread_counts.contains_key(&ActivePane::Room("ops".into())));

        // /part closes #ops and returns to #general; /part on #general is refused
        app.input.set("/part");
        app.submit_input();
        assert_eq!(app.active_pane(), &ActivePane::General);
        assert!(!app.panes.contains(&ActivePane::Room("ops".into())));
        app.input.set("/part");
        app.submit_input();
        assert_eq!(app.panes.len(), 2); // General + Direct(bob)
    }

    #[test]
    fn rich_chat_content_reactions_and_sender_verified_edit_delete() {
        let mut app = App::new();
        app.our_nick = "alice".into();
        app.our_pub_key = [0xAA; 32];
        let bob_pk = [0xBB; 32];
        let mallory_pk = [0xCC; 32];
        let orig_id = [0x12, 0x34, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

        // Incoming original message from Bob
        let encoded_text = ChatContent::Text {
            body: "hello world".into(),
            reply_to: None,
        }
        .encode()
        .unwrap();
        app.handle_mesh_event(MeshEvent::ChatMessageReceived {
            msg_id: orig_id,
            sender_pub_key: bob_pk,
            sender_node_id: None,
            channel: Channel::Broadcast,
            plaintext: encoded_text,
            timestamp_ms: 10_000,
            author_sig: [0u8; 64],
        });
        assert_eq!(app.messages.len(), 1);
        assert_eq!(app.messages[0].text, "hello world");

        // Reactions from Alice & Bob aggregate and deduplicate per sender
        let react_add = ChatContent::Reaction {
            target: orig_id,
            emoji: "👍".into(),
            remove: false,
        }
        .encode()
        .unwrap();
        app.handle_mesh_event(MeshEvent::ChatMessageReceived {
            msg_id: [2u8; 16],
            sender_pub_key: app.our_pub_key,
            sender_node_id: None,
            channel: Channel::Broadcast,
            plaintext: react_add.clone(),
            timestamp_ms: 10_100,
            author_sig: [0u8; 64],
        });
        app.handle_mesh_event(MeshEvent::ChatMessageReceived {
            msg_id: [3u8; 16],
            sender_pub_key: app.our_pub_key, // duplicate from same sender
            sender_node_id: None,
            channel: Channel::Broadcast,
            plaintext: react_add.clone(),
            timestamp_ms: 10_200,
            author_sig: [0u8; 64],
        });
        app.handle_mesh_event(MeshEvent::ChatMessageReceived {
            msg_id: [4u8; 16],
            sender_pub_key: bob_pk,
            sender_node_id: None,
            channel: Channel::Broadcast,
            plaintext: react_add,
            timestamp_ms: 10_300,
            author_sig: [0u8; 64],
        });
        assert_eq!(app.messages[0].reactions.len(), 1);
        assert_eq!(app.messages[0].reactions[0].0, "👍");
        assert_eq!(app.messages[0].reactions[0].1.len(), 2);

        // /react on already-reacted message emits remove=true
        app.pending_actions.clear();
        app.input.set("/react 1234 👍");
        app.submit_input();
        assert_eq!(
            app.pending_actions,
            vec![Action::SendContent {
                channel: Channel::Broadcast,
                content: ChatContent::Reaction {
                    target: orig_id,
                    emoji: "👍".into(),
                    remove: true,
                },
                dm_target_nick: None,
            }]
        );

        // NEGATIVE TEST: Mallory's forged Edit and Delete MUST be ignored!
        let forged_edit = ChatContent::Edit {
            target: orig_id,
            new_body: "HACKED".into(),
        }
        .encode()
        .unwrap();
        app.handle_mesh_event(MeshEvent::ChatMessageReceived {
            msg_id: [5u8; 16],
            sender_pub_key: mallory_pk,
            sender_node_id: None,
            channel: Channel::Broadcast,
            plaintext: forged_edit,
            timestamp_ms: 10_400,
            author_sig: [0u8; 64],
        });
        assert_eq!(app.messages[0].text, "hello world");
        assert!(!app.messages[0].edited);

        let forged_delete = ChatContent::Delete { target: orig_id }.encode().unwrap();
        app.handle_mesh_event(MeshEvent::ChatMessageReceived {
            msg_id: [6u8; 16],
            sender_pub_key: mallory_pk,
            sender_node_id: None,
            channel: Channel::Broadcast,
            plaintext: forged_delete,
            timestamp_ms: 10_500,
            author_sig: [0u8; 64],
        });
        assert_eq!(app.messages[0].text, "hello world");
        assert!(!app.messages[0].deleted);

        // Legitimate Edit from Bob succeeds
        let real_edit = ChatContent::Edit {
            target: orig_id,
            new_body: "hello edited".into(),
        }
        .encode()
        .unwrap();
        app.handle_mesh_event(MeshEvent::ChatMessageReceived {
            msg_id: [7u8; 16],
            sender_pub_key: bob_pk,
            sender_node_id: None,
            channel: Channel::Broadcast,
            plaintext: real_edit,
            timestamp_ms: 10_600,
            author_sig: [0u8; 64],
        });
        assert_eq!(app.messages[0].text, "hello edited");
        assert!(app.messages[0].edited);

        // Legitimate Delete from Bob tombstones message
        let real_delete = ChatContent::Delete { target: orig_id }.encode().unwrap();
        app.handle_mesh_event(MeshEvent::ChatMessageReceived {
            msg_id: [8u8; 16],
            sender_pub_key: bob_pk,
            sender_node_id: None,
            channel: Channel::Broadcast,
            plaintext: real_delete,
            timestamp_ms: 10_700,
            author_sig: [0u8; 64],
        });
        assert_eq!(app.messages[0].text, "[deleted]");
        assert!(app.messages[0].deleted);
        assert!(app.messages[0].reactions.is_empty());
    }

    #[test]
    fn dm_delivery_ack_typing_expiry_mentions_search_and_verify_persistence() {
        let dir = std::env::temp_dir().join(format!(
            "mesh-tui-verify-test-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let mut app = App::with_options(dir.clone(), LaunchOptions::default());
        app.persist_history = true;
        app.our_nick = "alice".into();
        app.our_pub_key = [0x11; 32];
        let bob_id = NodeId::random();
        app.members = vec![MemberInfo {
            node_id: bob_id,
            pub_key: *bob_id.as_bytes(),
            nick: Some("bob".into()),
            status: Some("coding".into()),
        }];

        // DM delivery ACK upgrades delivered=false -> true
        let dm_id = [0x55; 16];
        app.push_own_msg(
            dm_id,
            "ping",
            true,
            None,
            Some(*bob_id.as_bytes()),
            Some("bob".into()),
            1000,
            None,
            None,
        );
        assert!(!app.messages[0].delivered);
        app.handle_mesh_event(MeshEvent::MessageDelivered {
            peer: bob_id,
            msg_id: dm_id,
        });
        assert!(app.messages[0].delivered);

        // Typing indicator displays and expires after 5s
        app.handle_mesh_event(MeshEvent::PeerTyping {
            peer: bob_id,
            channel: Channel::Broadcast,
        });
        assert_eq!(app.active_typing_nicks(), vec!["bob".to_string()]);
        app.typing_peers.insert(
            (ActivePane::General, bob_id),
            Instant::now() - Duration::from_secs(6),
        );
        app.on_tick();
        assert!(app.active_typing_nicks().is_empty());

        // @mention boundary checks
        assert!(contains_mention("hey @Alice!", "alice"));
        assert!(contains_mention("@alice", "alice"));
        assert!(!contains_mention("email bob@alice.com", "alice"));
        assert!(!contains_mention("hi @alice2", "alice"));

        // /search filters and Enter jumps to DM pane
        app.input.set("/search ping");
        app.submit_input();
        assert_eq!(app.popup, Some(Popup::Search));
        assert_eq!(app.search_matches().len(), 1);
        app.handle_popup_key(key(KeyCode::Enter));
        assert_eq!(app.popup, None);
        assert_eq!(app.active_pane(), &ActivePane::Direct(bob_id));
        assert_eq!(app.highlighted_msg_id, Some(dm_id));

        // /verify opens Popup::Verify, 'v' toggles and persists verified_peers in config.toml
        app.input.set("/verify bob");
        app.submit_input();
        assert!(matches!(app.popup, Some(Popup::Verify { verified: false, .. })));
        app.handle_popup_key(key(KeyCode::Char('v')));
        assert!(matches!(app.popup, Some(Popup::Verify { verified: true, .. })));
        assert!(app.is_peer_verified(bob_id.as_bytes()));
        let saved = config::load_config_in(&dir).unwrap().unwrap();
        assert_eq!(saved.verified_peers, vec![crypto::to_hex(bob_id.as_bytes())]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_transfer_slash_commands_parse_send_accept_decline_and_transfers() {
        let mut app = App::new();
        app.our_nick = "alice".into();
        app.our_pub_key = [0x11; 32];
        let bob_id = NodeId::random();
        app.members = vec![MemberInfo {
            node_id: bob_id,
            pub_key: *bob_id.as_bytes(),
            nick: Some("bob".into()),
            status: None,
        }];

        // 1. /send <path> in #general offers to Broadcast
        app.input.set("/send /tmp/notes.txt");
        app.submit_input();
        assert_eq!(
            app.pending_actions.pop(),
            Some(Action::OfferFile {
                channel: Channel::Broadcast,
                path: PathBuf::from("/tmp/notes.txt"),
                dm_target_nick: None,
            })
        );

        // 2. /send <nick> <path> sends DM offer to that member
        app.input.set("/send bob /tmp/secret.pdf");
        app.submit_input();
        assert_eq!(
            app.pending_actions.pop(),
            Some(Action::OfferFile {
                channel: Channel::Direct(bob_id),
                path: PathBuf::from("/tmp/secret.pdf"),
                dm_target_nick: Some("bob".into()),
            })
        );

        // 3. /send <path> in #ops room offers to Room("ops")
        app.switch_to_pane(ActivePane::Room("ops".into()));
        app.input.set("/send /tmp/deploy.log");
        app.submit_input();
        assert_eq!(
            app.pending_actions.pop(),
            Some(Action::OfferFile {
                channel: Channel::Room("ops".into()),
                path: PathBuf::from("/tmp/deploy.log"),
                dm_target_nick: None,
            })
        );

        // 4. Incoming FileOfferReceived + /accept <prefix> <dest_dir>
        let transfer_id = [0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        app.handle_mesh_event(MeshEvent::FileOfferReceived {
            transfer_id,
            sender_pub_key: *bob_id.as_bytes(),
            sender_node_id: Some(bob_id),
            channel: Channel::Direct(NodeId::random()),
            filename: "photo.png".into(),
            size: 1024,
            sha256: [0x55; 32],
        });
        assert_eq!(app.pending_file_offers.len(), 1);

        app.input.set("/transfers");
        app.submit_input();
        assert!(matches!(app.popup, Some(Popup::Confirm(ref s)) if s.contains("photo.png") && s.contains("deadbeef")));
        app.popup = None;

        app.input.set("/accept deadbeef /tmp/dl");
        app.submit_input();
        assert_eq!(
            app.pending_actions.pop(),
            Some(Action::AcceptFile {
                transfer_id,
                filename: "photo.png".into(),
                total_bytes: 1024,
                dest_dir: PathBuf::from("/tmp/dl"),
            })
        );

        // 5. /decline <prefix> queues Action::DeclineFile
        app.input.set("/decline deadbeef");
        app.submit_input();
        assert_eq!(app.pending_actions.pop(), Some(Action::DeclineFile(transfer_id)));
    }
}
