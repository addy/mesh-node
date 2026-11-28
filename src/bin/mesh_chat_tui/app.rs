use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crossterm::event::{Event, EventStream, KeyCode, KeyEvent, KeyModifiers};
use futures::StreamExt;
use mesh_node::chat::message::Channel;
use mesh_node::crypto;
use mesh_node::event::MeshEvent;
use mesh_node::identity::NodeId;
use mesh_node::membership::actor::MemberInfo;
use mesh_node::netcfg::{self, describe_home_relay, parse_seed, RelayChoice, RelaySettings};
use iroh::RelayMode;
use mesh_node::{MeshConfig, MeshNode};
use ratatui::DefaultTerminal;
use tokio::sync::broadcast;

use crate::config::{self, ChatConfig};
use crate::ui;

#[derive(Debug, Clone, PartialEq)]
pub enum Screen {
    Setup,
    Chat,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Popup {
    Invite,
    Members,
    Help,
    Identity,
    Confirm(String),
    Error(String),
}

#[derive(Debug, Clone)]
pub struct ChatMsg {
    pub sender_nick: String,
    pub sender_pub_key: [u8; 32],
    pub is_self: bool,
    pub is_dm: bool,
    pub is_system: bool,
    pub text: String,
    pub timestamp_ms: u64,
}

pub enum Action {
    SendBroadcast(String),
    SendDM(NodeId, String),
    Invite([u8; 32]),
    Revoke([u8; 32]),
    RefreshMembers,
    SyncHistory(NodeId),
}

pub struct App {
    pub should_quit: bool,
    pub screen: Screen,
    pub setup_step: u8,
    pub setup_input: String,
    /// Validation error shown under the current setup step.
    pub setup_error: Option<String>,

    pub keypair_seed: [u8; 32],
    pub our_pub_key: [u8; 32],
    pub our_nick: String,

    pub node: Option<MeshNode>,

    pub messages: Vec<ChatMsg>,
    pub input: String,
    pub cursor_pos: usize,
    pub scroll_offset: usize,
    pub auto_scroll: bool,

    pub members: Vec<MemberInfo>,

    pub popup: Option<Popup>,
    pub popup_input: String,

    pub status: Option<(String, Instant)>,
    pub connection_count: usize,
    /// Active home relay, or "n0 default" / "disabled" / "custom: … (not connected)".
    pub relay_label: String,
    relay_mode: Option<RelayMode>,

    pub config: ChatConfig,
    pub pending_actions: Vec<Action>,

    seen_nodes: std::collections::HashSet<NodeId>,
    has_synced_history: bool,
}

impl App {
    pub fn new() -> Self {
        Self {
            should_quit: false,
            screen: Screen::Setup,
            setup_step: 0,
            setup_input: String::new(),
            setup_error: None,
            keypair_seed: [0u8; 32],
            our_pub_key: [0u8; 32],
            our_nick: String::new(),
            node: None,
            messages: Vec::new(),
            input: String::new(),
            cursor_pos: 0,
            scroll_offset: 0,
            auto_scroll: true,
            members: Vec::new(),
            popup: None,
            popup_input: String::new(),
            status: None,
            connection_count: 0,
            relay_label: "starting…".into(),
            relay_mode: None,
            config: ChatConfig::default(),
            pending_actions: Vec::new(),
            seen_nodes: std::collections::HashSet::new(),
            has_synced_history: false,
        }
    }

    pub async fn run(mut self, mut terminal: DefaultTerminal) -> color_eyre::Result<()> {
        // Load identity.key, or create it if missing. Never replace an existing
        // file we can't use: exit with the error instead (main restores the
        // terminal first).
        self.keypair_seed = config::load_or_create_identity().map_err(|e| {
            color_eyre::eyre::eyre!("{e}\nidentity.key was not changed; fix or move it, then restart.")
        })?;
        let kp = crypto::Keypair::from_seed(self.keypair_seed);
        self.our_pub_key = kp.pub_key_bytes();

        // Load config or enter setup. An invalid config.toml is reported on
        // screen and left untouched (never fall through to setup, which would
        // overwrite it).
        let mut start_now = false;
        match config::load_config() {
            Ok(Some(cfg)) => {
                self.our_nick = cfg.nick.clone();
                self.config = cfg;
                self.screen = Screen::Chat;
                start_now = true;
            }
            Ok(None) => self.screen = Screen::Setup,
            Err(e) => {
                self.screen = Screen::Chat;
                self.relay_label = "config error".into();
                self.popup = Some(Popup::Error(format!(
                    "Invalid config ({e}). The file was not changed; fix it and restart."
                )));
            }
        }

        // Load persisted chat history from disk
        for stored in config::load_history() {
            self.messages.push(ChatMsg {
                sender_nick: stored.sender_nick,
                sender_pub_key: stored.sender_pub_key,
                is_self: stored.is_self,
                is_dm: stored.is_dm,
                is_system: stored.is_system,
                text: stored.text,
                timestamp_ms: stored.timestamp_ms,
            });
        }

        // If we have config, start node immediately
        let mut mesh_rx: Option<broadcast::Receiver<MeshEvent>> = None;
        if start_now {
            match self.start_node().await {
                Ok(rx) => mesh_rx = Some(rx),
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

                mesh_event = recv_mesh(&mut mesh_rx) => {
                    if let Ok(ev) = mesh_event {
                        self.handle_mesh_event(ev).await;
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
                match self.start_node().await {
                    Ok(rx) => mesh_rx = Some(rx),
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

    async fn start_node(&mut self) -> color_eyre::Result<broadcast::Receiver<MeshEvent>> {
        let mut seed_peers = Vec::new();
        for seed in &self.config.seed_peers {
            if let Some(ticket) = parse_seed(seed) {
                seed_peers.push(ticket);
            }
        }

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

        let mut config = MeshConfig {
            bind_addr: None,
            seed_peers,
            keypair_seed: Some(self.keypair_seed),
            require_invitation: true,
            max_discovery_retries: retries,
            recovery_base_delay: base_delay,
            ..base
        };
        netcfg::apply_settings(&mut config, &self.config.relay, &self.config.discovery)
            .map_err(|e| color_eyre::eyre::eyre!("{e} (check [relay] / [discovery] in config.toml)"))?;
        let relay_mode = config.relay_mode.clone();
        self.relay_label = describe_home_relay(None, &relay_mode);

        let node = MeshNode::start(config)
            .await
            .map_err(|e| color_eyre::eyre::eyre!("{e}"))?;
        node.set_nick(&self.our_nick)
            .await
            .map_err(|e| color_eyre::eyre::eyre!("{e}"))?;

        // Seed ChatActor with persisted history so it can serve sync requests.
        // DM channel targets aren't preserved on disk, so use a single throwaway
        // placeholder id (never used for routing — only marks the message as a DM).
        let dm_placeholder = NodeId::random();
        let persisted: Vec<mesh_node::chat::message::DecryptedChatMessage> = self
            .messages
            .iter()
            .filter(|m| !m.is_system)
            .map(|m| mesh_node::chat::message::DecryptedChatMessage {
                sender_pub_key: m.sender_pub_key,
                sender_node_id: None,
                channel: if m.is_dm {
                    Channel::Direct(dm_placeholder)
                } else {
                    Channel::Broadcast
                },
                timestamp_ms: m.timestamp_ms,
                plaintext: m.text.as_bytes().to_vec(),
            })
            .collect();
        if !persisted.is_empty() {
            let _ = node.load_chat_history(persisted).await;
        }

        self.relay_label = describe_home_relay(node.home_relay().as_ref(), &relay_mode);
        self.relay_mode = Some(relay_mode);
        // Subscribe, then snapshot: peers that joined while start() was blocked
        // on its readiness wait emitted their NodeJoined before we subscribed.
        let (rx, members) = node.subscribe_with_members().await;
        self.node = Some(node);
        self.members = members;
        let joined: Vec<NodeId> = self.members.iter().map(|m| m.node_id).collect();
        for id in joined {
            if self.mark_joined(id) {
                let nick = self.nick_for_node(id);
                self.push_system_msg(format!("{nick} joined"));
            }
        }
        self.set_status("Connected to mesh".into());
        Ok(rx)
    }

    async fn execute_action(&mut self, action: Action) {
        match action {
            Action::SendBroadcast(text) => {
                if let Some(node) = &self.node {
                    if let Err(e) = node.send_chat(text.as_bytes()).await {
                        self.set_status(format!("Send failed: {e}"));
                    } else {
                        self.push_own_msg(&text, false);
                    }
                }
            }
            Action::SendDM(target, text) => {
                if let Some(node) = &self.node {
                    if let Err(e) = node.send_direct_chat(target, text.as_bytes()).await {
                        self.set_status(format!("DM failed: {e}"));
                    } else {
                        self.push_own_msg(&text, true);
                    }
                }
            }
            Action::Invite(pub_key) => {
                if let Some(node) = &self.node {
                    match node.invite(pub_key).await {
                        Ok(()) => {
                            let short = crypto::to_hex(&pub_key[..4]);
                            self.popup = Some(Popup::Confirm(format!("Invited [{short}]")));
                        }
                        Err(e) => self.popup = Some(Popup::Error(format!("Invite failed: {e}"))),
                    }
                }
            }
            Action::Revoke(pub_key) => {
                if let Some(node) = &self.node {
                    match node.revoke(pub_key).await {
                        Ok(()) => {
                            let short = crypto::to_hex(&pub_key[..4]);
                            self.set_status(format!("Revoked [{short}]"));
                        }
                        Err(e) => self.set_status(format!("Revoke failed: {e}")),
                    }
                }
            }
            Action::RefreshMembers => {
                if let Some(node) = &self.node {
                    self.members = node.members().await;
                    self.connection_count = node.connections().await.len();
                    if let Some(mode) = &self.relay_mode {
                        self.relay_label = describe_home_relay(node.home_relay().as_ref(), mode);
                    }
                }
            }
            Action::SyncHistory(peer_id) => {
                let result = if let Some(node) = &self.node {
                    node.sync_chat_from(peer_id, 0).await
                } else {
                    return;
                };
                match result {
                    Ok(()) => self.set_status("Syncing history...".into()),
                    Err(e) => self.set_status(format!("History sync failed: {e}")),
                }
            }
        }
    }

    async fn handle_mesh_event(&mut self, event: MeshEvent) {
        match event {
            MeshEvent::ChatMessageReceived {
                sender_pub_key,
                sender_node_id,
                channel,
                plaintext,
                timestamp_ms,
            } => {
                if sender_pub_key == self.our_pub_key {
                    return;
                }
                let nick = self.resolve_nick(&sender_pub_key, sender_node_id);
                let is_dm = matches!(channel, Channel::Direct(_));
                self.push_msg(ChatMsg {
                    sender_nick: nick,
                    sender_pub_key,
                    is_self: false,
                    is_dm,
                    is_system: false,
                    text: String::from_utf8_lossy(&plaintext).to_string(),
                    timestamp_ms,
                });
                if self.auto_scroll {
                    self.scroll_offset = 0;
                }
            }
            MeshEvent::NodeJoined(id) => {
                if !self.seen_nodes.contains(&id) {
                    self.pending_actions.push(Action::RefreshMembers);
                    // Delay nick resolution to let gossip propagate
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    if let Some(node) = &self.node {
                        self.members = node.members().await;
                    }
                    if self.mark_joined(id) {
                        let nick = self.nick_for_node(id);
                        self.push_system_msg(format!("{nick} joined"));
                    }
                }
            }
            MeshEvent::NodeLeft(id) | MeshEvent::NodeDied(id) => {
                if self.seen_nodes.remove(&id) {
                    let nick = self.nick_for_node(id);
                    self.pending_actions.push(Action::RefreshMembers);
                    self.push_system_msg(format!("{nick} left"));
                }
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
                    self.setup_input.chars().count(),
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

    fn handle_crossterm_event(&mut self, event: Event) {
        let Event::Key(key) = event else { return };
        // Only handle key press, not release/repeat
        if key.kind != crossterm::event::KeyEventKind::Press {
            return;
        }

        // Global: Ctrl+C
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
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

/// Apply one submitted setup line. Returns `true` when setup is complete.
    /// Steps: 0 nick, 1 seed peer, 2 relay URL (empty = n0 relays), 3 relay token.
    fn setup_submit(&mut self, val: String) -> bool {
        self.setup_error = None;
        match self.setup_step {
            0 => {
                if val.is_empty() {
                    return false;
                }
                self.our_nick = val;
                self.setup_step = 1;
                false
            }
            1 => {
                if !val.is_empty() {
                    self.config.seed_peers.push(val);
                }
                self.setup_step = 2;
                false
            }
            2 => {
                if val.is_empty() {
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
                self.setup_step = 3;
                false
            }
            _ => {
                if !val.is_empty() {
                    self.config.relay.auth_token = Some(val);
                }
                true
            }
        }
    }

    fn handle_setup_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Enter => {
                let val = self.setup_input.trim().to_string();
                let step = self.setup_step;
                let done = self.setup_submit(val);
                if self.setup_step != step || done {
                    self.setup_input.clear();
                }
                if done {
                    self.config.nick = self.our_nick.clone();
                    match config::save_config(&self.config) {
                        Ok(()) => self.setup_step = 255, // signal transition
                        Err(e) => self.setup_error = Some(format!("Could not save config: {e}")),
                    }
                }
            }
            KeyCode::Backspace => {
                self.setup_input.pop();
            }
            KeyCode::Char(c) => {
                self.setup_input.push(c);
            }
            _ => {}
        }
    }

    fn handle_chat_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Enter => self.submit_input(),
            KeyCode::Backspace => {
                if self.cursor_pos > 0 {
                    self.input.remove(self.cursor_pos - 1);
                    self.cursor_pos -= 1;
                }
            }
            KeyCode::Left => {
                self.cursor_pos = self.cursor_pos.saturating_sub(1);
            }
            KeyCode::Right => {
                self.cursor_pos = (self.cursor_pos + 1).min(self.input.len());
            }
            KeyCode::Home => {
                self.cursor_pos = 0;
            }
            KeyCode::End => {
                self.cursor_pos = self.input.len();
            }
            KeyCode::PageUp => {
                self.auto_scroll = false;
                self.scroll_offset += 10;
            }
            KeyCode::PageDown => {
                if self.scroll_offset > 10 {
                    self.scroll_offset -= 10;
                } else {
                    self.scroll_offset = 0;
                    self.auto_scroll = true;
                }
            }
            KeyCode::Esc => {
                self.input.clear();
                self.cursor_pos = 0;
            }
            KeyCode::Char('i') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.popup_input.clear();
                self.popup = Some(Popup::Invite);
            }
            KeyCode::Char('m') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.popup = Some(Popup::Members);
            }
            KeyCode::Char('h') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.popup = Some(Popup::Help);
            }
            KeyCode::Char('e') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.popup = Some(Popup::Identity);
            }
            KeyCode::Char(c) => {
                self.input.insert(self.cursor_pos, c);
                self.cursor_pos += 1;
            }
            _ => {}
        }
    }

    fn handle_popup_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => {
                self.popup = None;
                self.popup_input.clear();
            }
            _ => {
                // Only Invite popup has text input
                if matches!(self.popup, Some(Popup::Invite)) {
                    match key.code {
                        KeyCode::Enter => {
                            let hex = self.popup_input.trim().to_string();
                            self.popup = None;
                            self.do_invite(&hex);
                            self.popup_input.clear();
                        }
                        KeyCode::Backspace => {
                            self.popup_input.pop();
                        }
                        KeyCode::Char(c) => {
                            self.popup_input.push(c);
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    fn submit_input(&mut self) {
        let text = self.input.trim().to_string();
        if text.is_empty() {
            return;
        }
        self.input.clear();
        self.cursor_pos = 0;
        self.auto_scroll = true;
        self.scroll_offset = 0;

        if let Some(rest) = text.strip_prefix("/dm ") {
            let parts: Vec<&str> = rest.splitn(2, ' ').collect();
            if parts.len() < 2 {
                self.set_status("Usage: /dm <nick> <message>".into());
                return;
            }
            let target_nick = parts[0];
            let msg = parts[1].to_string();
            if let Some(m) = self
                .members
                .iter()
                .find(|m| m.nick.as_deref() == Some(target_nick))
            {
                self.pending_actions
                    .push(Action::SendDM(m.node_id, msg));
            } else {
                self.set_status(format!("Unknown member: {target_nick}"));
            }
        } else if let Some(hex) = text.strip_prefix("/invite ") {
            self.do_invite(hex.trim());
        } else if let Some(hex) = text.strip_prefix("/revoke ") {
            self.do_revoke(hex.trim());
        } else if text == "/members" {
            self.popup = Some(Popup::Members);
        } else if text == "/me" {
            self.popup = Some(Popup::Identity);
        } else if text == "/help" {
            self.popup = Some(Popup::Help);
        } else if text == "/quit" {
            self.should_quit = true;
        } else {
            self.pending_actions.push(Action::SendBroadcast(text));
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

    fn do_revoke(&mut self, hex: &str) {
        let Some(bytes) = crypto::from_hex(hex) else {
            self.set_status("Invalid hex for revoke".into());
            return;
        };
        if bytes.len() != 32 {
            self.set_status(format!(
                "Need 32 bytes (64 hex), got {}",
                bytes.len()
            ));
            return;
        }
        let mut pub_key = [0u8; 32];
        pub_key.copy_from_slice(&bytes);
        self.pending_actions.push(Action::Revoke(pub_key));
    }

    fn push_msg(&mut self, msg: ChatMsg) {
        config::append_history(&config::StoredMsg {
            sender_nick: msg.sender_nick.clone(),
            sender_pub_key: msg.sender_pub_key,
            is_self: msg.is_self,
            is_dm: msg.is_dm,
            is_system: msg.is_system,
            text: msg.text.clone(),
            timestamp_ms: msg.timestamp_ms,
        });
        self.messages.push(msg);
    }

    fn push_own_msg(&mut self, text: &str, is_dm: bool) {
        self.push_msg(ChatMsg {
            sender_nick: self.our_nick.clone(),
            sender_pub_key: self.our_pub_key,
            is_self: true,
            is_dm,
            is_system: false,
            text: text.to_string(),
            timestamp_ms: now_ms(),
        });
    }

    fn push_system_msg(&mut self, text: String) {
        self.push_msg(ChatMsg {
            sender_nick: String::new(),
            sender_pub_key: [0u8; 32],
            is_self: false,
            is_dm: false,
            is_system: true,
            text,
            timestamp_ms: now_ms(),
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

    fn on_tick(&mut self) {
        // Expire status messages after 5 seconds
        if let Some((_, when)) = &self.status {
            if when.elapsed() > Duration::from_secs(5) {
                self.status = None;
            }
        }
        // Auto-dismiss confirm/error popups after 3 seconds
        // (only for non-interactive popups)
        // We don't track popup time here, so just leave them for Esc dismissal
    }

    fn resolve_nick(&self, pub_key: &[u8; 32], node_id: Option<NodeId>) -> String {
        if let Some(id) = node_id {
            if let Some(m) = self.members.iter().find(|m| m.node_id == id) {
                if let Some(ref nick) = m.nick {
                    return nick.clone();
                }
            }
        }
        crypto::to_hex(&pub_key[..4])
    }

    fn nick_for_node(&self, id: NodeId) -> String {
        self.members
            .iter()
            .find(|m| m.node_id == id)
            .and_then(|m| m.nick.clone())
            .unwrap_or_else(|| format!("{id}"))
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
        assert!(submit_all(
            &mut app,
            &["alice", "endpointseed", "https://relay.example.com", "tok"]
        ));
        assert_eq!(app.config.seed_peers, vec!["endpointseed".to_string()]);
        assert_eq!(app.config.relay.mode, RelayChoice::Custom);
        assert_eq!(app.config.relay.urls, vec!["https://relay.example.com".to_string()]);
        assert_eq!(app.config.relay.auth_token.as_deref(), Some("tok"));
    }

    #[test]
    fn setup_with_relay_and_no_token() {
        let mut app = App::new();
        assert!(submit_all(&mut app, &["alice", "", "https://relay.example.com", ""]));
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
    fn setup_requires_nick() {
        let mut app = App::new();
        assert!(!app.setup_submit("  ".trim().to_string()));
        assert_eq!(app.setup_step, 0);
    }
}
