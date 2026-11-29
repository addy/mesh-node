use mesh_node::LinkPathKind;
use ratatui::prelude::*;
use ratatui::widgets::{Block, Clear, List, ListItem, Paragraph, Scrollbar, ScrollbarOrientation, Wrap};

use crate::app::{sanitize_text, App, ChatMsg, RelayHealth};

use super::theme;

pub fn render(frame: &mut Frame, app: &App) {
    let has_banner = app.rejection_banner.is_some();
    let (main_area, banner_area, status_bar) = if has_banner {
        let [main, banner, status] = Layout::vertical([
            Constraint::Min(0),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .areas(frame.area());
        (main, Some(banner), status)
    } else {
        let [main, status] =
            Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(frame.area());
        (main, None, status)
    };

    let [chat_area, sidebar] =
        Layout::horizontal([Constraint::Min(0), Constraint::Length(22)]).areas(main_area);

    let [messages_area, input_area] =
        Layout::vertical([Constraint::Min(0), Constraint::Length(3)]).areas(chat_area);

    render_messages(frame, app, messages_area);
    render_input(frame, app, input_area);
    render_sidebar(frame, app, sidebar);
    if let (Some(banner_rect), Some(ref msg)) = (banner_area, &app.rejection_banner) {
        render_rejection_banner(frame, msg, banner_rect);
    }
    render_status(frame, app, status_bar);
}

fn render_rejection_banner(frame: &mut Frame, msg: &str, area: Rect) {
    let is_fatal = msg.starts_with("Access denied") || msg.starts_with("Invite link");
    let fg = if is_fatal {
        theme::ERROR
    } else {
        theme::SYSTEM_MSG
    };
    let line = Line::from(vec![
        Span::styled(" ! ", Style::new().fg(fg).bold()),
        Span::styled(msg, Style::new().fg(fg).bold()),
        Span::styled("  [Esc dismiss]", theme::dim()),
    ]);
    let paragraph = Paragraph::new(line).style(Style::new().bg(Color::from_u32(0x002d1b1e)));
    frame.render_widget(paragraph, area);
}

/// Compute the wrapped visual row count for a single message at `inner_width`.
pub fn msg_wrapped_rows(msg: &ChatMsg, inner_width: u16) -> usize {
    if inner_width == 0 {
        return 1;
    }
    super::wrapped_line_count(&[msg_to_line(msg)], inner_width).max(1)
}

fn render_messages(frame: &mut Frame, app: &App, area: Rect) {
    let block = Block::bordered()
        .title(" mesh-chat ")
        .title_alignment(Alignment::Center)
        .border_style(theme::border_style());

    let inner = block.inner(area);
    let visible_height = inner.height as usize;

    let lines: Vec<Line> = app.messages.iter().map(msg_to_line).collect();
    let total_rows = super::wrapped_line_count(&lines, inner.width);
    let paragraph = Paragraph::new(lines).wrap(Wrap { trim: false });

    let max_scroll = total_rows.saturating_sub(visible_height);
    app.last_msg_inner_width.set(inner.width);
    app.last_max_scroll.set(Some(max_scroll));

    let clamped_offset = app.scroll_offset.min(max_scroll);
    let scroll = if app.auto_scroll {
        max_scroll
    } else {
        max_scroll.saturating_sub(clamped_offset)
    };
    let scroll_u16 = scroll.min(u16::MAX as usize) as u16;

    let paragraph = paragraph.block(block).scroll((scroll_u16, 0));
    frame.render_widget(paragraph, area);

    if total_rows > visible_height {
        let mut scrollbar_state = ratatui::widgets::ScrollbarState::new(total_rows)
            .position(scroll)
            .viewport_content_length(visible_height);
        frame.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight),
            area,
            &mut scrollbar_state,
        );
    }

    // Subtle bottom-right unread badge when scrolled up
    if !app.auto_scroll && app.unread_while_scrolled > 0 && inner.height > 0 && inner.width > 4 {
        let label = format!(" ↓ {} new (End) ", app.unread_while_scrolled);
        let badge_w = (Span::raw(&label).width() as u16).min(inner.width);
        let badge_area = Rect::new(
            inner.right().saturating_sub(badge_w),
            inner.bottom().saturating_sub(1),
            badge_w,
            1,
        );
        frame.render_widget(Clear, badge_area);
        frame.render_widget(
            Paragraph::new(Span::styled(
                label,
                Style::new()
                    .fg(theme::BG)
                    .bg(theme::ACCENT)
                    .bold(),
            )),
            badge_area,
        );
    }
}

fn render_input(frame: &mut Frame, app: &App, area: Rect) {
    let block = Block::bordered().border_style(theme::border_style());
    let inner = block.inner(area);

    // Reserve 2 cols for "> "
    let viewport_w = inner.width.saturating_sub(2) as usize;
    let (visible, cursor_col) = app.input.visible_window(viewport_w);

    let prompt = Span::styled("> ", theme::accent());
    let text = Span::raw(visible);
    let paragraph = Paragraph::new(Line::from(vec![prompt, text])).block(block);

    frame.render_widget(paragraph, area);

    // Show cursor
    let cursor_x = inner.x + 2 + cursor_col;
    if cursor_x < inner.right() && inner.height > 0 {
        frame.set_cursor_position(Position::new(cursor_x, inner.y));
    }
}

fn render_sidebar(frame: &mut Frame, app: &App, area: Rect) {
    let title = format!(" Members ({}) ", app.members.len() + 1);
    let block = Block::bordered()
        .title(title)
        .border_style(theme::border_style());

    let mut items = vec![ListItem::new(Line::from(vec![
        Span::styled("* ", Style::new().fg(theme::SELF_MSG)),
        Span::styled(&app.our_nick, Style::new().fg(theme::SELF_MSG)),
    ]))];

    for m in &app.members {
        let nick = m
            .nick
            .as_deref()
            .map(sanitize_text)
            .unwrap_or_else(|| "?".into());
        let color = theme::nick_color(&m.pub_key);
        let (dot, dot_style) = match app.peer_links.get(&m.node_id) {
            Some(link) => match link.selected_path {
                LinkPathKind::Direct(_) => ("● ", Style::new().fg(theme::SELF_MSG)),
                LinkPathKind::Relayed(_) => ("◐ ", Style::new().fg(theme::SYSTEM_MSG)),
                LinkPathKind::Unknown => ("● ", theme::dim()),
            },
            None => ("○ ", theme::dim()),
        };
        items.push(ListItem::new(Line::from(vec![
            Span::styled(dot, dot_style),
            Span::styled(nick, Style::new().fg(color)),
        ])));
    }

    let list = List::new(items).block(block);
    frame.render_widget(list, area);
}

fn render_status(frame: &mut Frame, app: &App, area: Rect) {
    let (relay_dot, relay_dot_style, relay_pill) = match &app.relay_health {
        RelayHealth::Connected => ("● ", Style::new().fg(theme::SELF_MSG), None),
        RelayHealth::Connecting => ("○ ", Style::new().fg(theme::SYSTEM_MSG), None),
        RelayHealth::Disabled => ("○ ", theme::dim(), None),
        RelayHealth::Error(msg) => (
            "✗ ",
            Style::new().fg(theme::ERROR).bold(),
            Some(format!(" [{msg}]")),
        ),
    };

    let mut spans = vec![
        Span::styled(
            format!(" {} online", app.members.len() + 1),
            Style::new().fg(theme::ACCENT),
        ),
        Span::styled(
            format!(" | links: {}/{}", app.connection_count, app.min_degree),
            Style::new().fg(theme::FG),
        ),
        Span::styled(" | ", theme::dim()),
        Span::styled("F1", Style::new().fg(theme::FG).bold()),
        Span::styled(" help ", theme::dim()),
        Span::styled("F2", Style::new().fg(theme::FG).bold()),
        Span::styled(" members ", theme::dim()),
        Span::styled("F3", Style::new().fg(theme::FG).bold()),
        Span::styled(" me ", theme::dim()),
        Span::styled("F4", Style::new().fg(theme::FG).bold()),
        Span::styled(" invite ", theme::dim()),
        Span::styled(
            "F5",
            if app.pending_knocks.is_empty() {
                Style::new().fg(theme::FG).bold()
            } else {
                Style::new().fg(theme::SYSTEM_MSG).bold()
            },
        ),
        Span::styled(
            if app.pending_knocks.is_empty() {
                " knocks ".to_string()
            } else {
                format!(" knocks({}) ", app.pending_knocks.len())
            },
            if app.pending_knocks.is_empty() {
                theme::dim()
            } else {
                Style::new().fg(theme::SYSTEM_MSG).bold()
            },
        ),
        Span::styled("F6", Style::new().fg(theme::FG).bold()),
        Span::styled(" diag ", theme::dim()),
        Span::styled("| ", theme::dim()),
        Span::styled(relay_dot, relay_dot_style),
        Span::styled("relay: ", theme::dim()),
        Span::styled(&app.relay_label, Style::new().fg(theme::FG)),
    ];

    if let Some(pill) = relay_pill {
        spans.push(Span::styled(pill, Style::new().fg(theme::ERROR).bold()));
    }

    if let Some((ref msg, _)) = app.status {
        spans.push(Span::styled(" | ", theme::dim()));
        spans.push(Span::styled(msg, Style::new().fg(theme::SYSTEM_MSG)));
    }

    let line = Line::from(spans);
    let paragraph = Paragraph::new(line).style(Style::new().bg(Color::from_u32(0x001e293b)));
    frame.render_widget(paragraph, area);
}

fn msg_to_line(msg: &ChatMsg) -> Line<'_> {
    let time = format_time(msg.timestamp_ms);
    let mut spans = vec![Span::styled(
        format!("[{time}] "),
        Style::new().fg(theme::TIMESTAMP),
    )];

    if msg.is_system {
        spans.push(Span::styled(
            &msg.text,
            Style::new().fg(theme::SYSTEM_MSG).italic(),
        ));
    } else if msg.is_dm {
        let dm_tag = match &msg.dm_target_nick {
            Some(target) => format!("[DM -> {target}] "),
            None => "[DM] ".to_string(),
        };
        spans.push(Span::styled(dm_tag, Style::new().fg(theme::DM_COLOR).bold()));
        let color = if msg.is_self {
            theme::SELF_MSG
        } else {
            theme::nick_color(&msg.sender_pub_key)
        };
        spans.push(Span::styled(
            format!("{}: ", msg.sender_nick),
            Style::new().fg(color).bold(),
        ));
        spans.push(Span::styled(&msg.text, Style::new().fg(theme::FG).italic()));
    } else {
        if let Some(ref room) = msg.room {
            spans.push(Span::styled(
                format!("[#{room}] "),
                Style::new().fg(theme::ACCENT).bold(),
            ));
        }
        let color = if msg.is_self {
            theme::SELF_MSG
        } else {
            theme::nick_color(&msg.sender_pub_key)
        };
        spans.push(Span::styled(
            format!("{}: ", msg.sender_nick),
            Style::new().fg(color).bold(),
        ));
        spans.push(Span::raw(&msg.text));
    }

    Line::from(spans)
}

fn format_time(timestamp_ms: u64) -> String {
    let secs = (timestamp_ms / 1000) % 86400;
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    format!("{h:02}:{m:02}")
}

#[cfg(test)]
mod tests {
    use crate::app::{App, ChatMsg, Popup};
    use mesh_node::crypto;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn screen_with_size(app: &App, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal
            .draw(|f| {
                super::render(f, app);
                if let Some(ref popup) = app.popup {
                    super::super::popup::render(f, popup, app);
                }
            })
            .unwrap();
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect()
    }

    fn screen(app: &App, width: u16) -> String {
        screen_with_size(app, width, 30)
    }

    #[test]
    fn status_bar_and_identity_show_relay_and_links() {
        let mut app = App::new();
        app.connection_count = 3;
        app.relay_label = "https://relay.example.com/".into();
        let s = screen(&app, 160);
        assert!(s.contains("links: 3"), "{s}");
        assert!(s.contains("relay: https://relay.example.com/"), "{s}");
        app.popup = Some(Popup::Identity);
        assert!(screen(&app, 160).contains("Relay:   https://relay.example.com/"));
    }

    #[test]
    fn identity_popup_displays_ticket_and_unbroken_pubkey() {
        let mut app = App::new();
        app.our_nick = "alice".into();
        app.our_pub_key = [0xab; 32];
        app.our_ticket = Some("endpoint_sample_ticket_1234567890".into());
        app.popup = Some(Popup::Identity);

        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        terminal
            .draw(|f| {
                super::render(f, &app);
                if let Some(ref popup) = app.popup {
                    super::super::popup::render(f, popup, &app);
                }
            })
            .unwrap();
        let buf = terminal.backend().buffer();
        let rows: Vec<String> = (0..30)
            .map(|y| (0..100).map(|x| buf[(x, y)].symbol()).collect::<String>())
            .collect();
        let full = rows.join("\n");
        let expected_hex = crypto::to_hex(&app.our_pub_key);
        assert!(
            rows.iter().any(|r| r.contains(&expected_hex)),
            "64-char pubkey must appear unbroken on a single line:\n{full}"
        );
        assert!(
            full.contains("endpoint_sample_ticket_1234567890"),
            "ticket must be displayed:\n{full}"
        );
    }

    #[test]
    fn wrapped_line_scroll_keeps_newest_message_visible() {
        let mut app = App::new();
        // Add several long messages that wrap onto multiple rows in a small terminal
        for i in 0..8 {
            app.messages.push(ChatMsg {
                msg_id: [i as u8; 16],
                sender_nick: "alice".into(),
                sender_pub_key: [1u8; 32],
                is_self: false,
                is_dm: false,
                room: None,
                dm_peer_id: None,
                dm_target_nick: None,
                is_system: false,
                text: format!("msg {i}: {}", "longword ".repeat(15)),
                timestamp_ms: 1000 * i as u64,
                author_sig: None,
            });
        }
        app.messages.push(ChatMsg {
            msg_id: [9u8; 16],
            sender_nick: "bob".into(),
            sender_pub_key: [2u8; 32],
            is_self: false,
            is_dm: false,
            room: None,
            dm_peer_id: None,
            dm_target_nick: None,
            is_system: false,
            text: "NEWEST_TAIL_MARKER".into(),
            timestamp_ms: 9000,
            author_sig: None,
        });

        let text = screen_with_size(&app, 60, 14);
        assert!(
            text.contains("NEWEST_TAIL_MARKER"),
            "newest wrapped message must be visible at bottom:\n{text}"
        );
    }

    #[test]
    fn long_error_popup_wraps_instead_of_truncating() {
        let mut app = App::new();
        let msg = "Invalid config (line 3: invalid auth_token value). The file was not changed; fix it and restart. END";
        app.popup = Some(Popup::Error(msg.into()));
        let text = screen(&app, 60);
        assert!(
            text.contains("END"),
            "the end of a long error must be visible"
        );
    }

    #[test]
    fn knocks_popup_and_rejection_banner_render_cleanly() {
        let mut app = App::new();
        let peer = mesh_node::NodeId::random();
        app.pending_knocks.push(mesh_node::KnockInfo {
            peer,
            nick: Some("charlie".into()),
            age_secs: 12,
        });
        app.rejection_banner =
            Some("Waiting for invite/approval from host — share key (F3) or wait".into());
        app.popup = Some(Popup::Knocks);

        let text = screen(&app, 120);
        assert!(text.contains("Join Requests (1)"), "{text}");
        assert!(text.contains("charlie"), "{text}");
        assert!(text.contains("12s ago"), "{text}");
        assert!(text.contains("[y/Enter] approve"), "{text}");
        assert!(text.contains("Waiting for invite/approval"), "{text}");
        assert!(text.contains("knocks(1)"), "{text}");
    }

    #[test]
    fn diag_popup_members_badges_and_status_bar_relay_health_render() {
        use std::str::FromStr;
        use std::time::Duration;

        use crate::app::{Action, RelayHealth};
        use mesh_node::membership::actor::MemberInfo;
        use mesh_node::{
            LinkPathKind, NodeDiagnostics, PeerLinkDiag, RelayDiag, SeedDiag, SeedState,
        };

        let mut app = App::new();
        app.our_nick = "alice".into();
        app.connection_count = 2;
        app.min_degree = 3;
        app.relay_label = "custom: https://relay.example.com/ (not connected)".into();

        let bob_id = mesh_node::NodeId::random();
        let carol_id = mesh_node::NodeId::random();
        let dave_id = mesh_node::NodeId::random();
        let relay_url = iroh::RelayUrl::from_str("https://relay.example.com/").unwrap();

        app.members = vec![
            MemberInfo {
                node_id: bob_id,
                pub_key: *bob_id.as_bytes(),
                nick: Some("bob".into()),
                status: None,
            },
            MemberInfo {
                node_id: carol_id,
                pub_key: *carol_id.as_bytes(),
                nick: Some("carol".into()),
                status: None,
            },
            MemberInfo {
                node_id: dave_id,
                pub_key: *dave_id.as_bytes(),
                nick: Some("dave".into()),
                status: None,
            },
        ];

        let diag = NodeDiagnostics {
            node_id: mesh_node::NodeId::random(),
            bound_sockets: vec!["127.0.0.1:4242".parse().unwrap()],
            relay_mode: "custom (https://relay.example.com/)".into(),
            relays_disabled: false,
            relay_status: vec![RelayDiag {
                url: relay_url.clone(),
                connected: false,
                last_error: Some("not authorized".into()),
                auth_denied: true,
            }],
            address_lookup: "n0 (DNS/pkarr)".into(),
            mdns_enabled: true,
            mdns_active: true,
            seeds: vec![SeedDiag {
                peer: bob_id,
                relay_hint: Some(relay_url.clone()),
                state: SeedState::Connected,
            }],
            peer_links: vec![
                PeerLinkDiag {
                    peer: bob_id,
                    selected_path: LinkPathKind::Direct("192.168.1.20:7777".parse().unwrap()),
                    rtt: Some(Duration::from_millis(12)),
                    direct_paths: 1,
                    relayed_paths: 1,
                },
                PeerLinkDiag {
                    peer: carol_id,
                    selected_path: LinkPathKind::Relayed(relay_url.clone()),
                    rtt: Some(Duration::from_millis(72)),
                    direct_paths: 0,
                    relayed_paths: 1,
                },
            ],
            min_degree: 3,
        };
        app.apply_diagnostics(diag);
        assert_eq!(
            app.relay_health,
            RelayHealth::Error("relay auth denied".into())
        );

        // Status bar & sidebar checks
        let base_screen = screen(&app, 180);
        assert!(base_screen.contains("links: 2/3"), "{base_screen}");
        assert!(base_screen.contains("F6 diag"), "{base_screen}");
        assert!(base_screen.contains("[relay auth denied]"), "{base_screen}");
        assert!(base_screen.contains("● bob"), "{base_screen}");
        assert!(base_screen.contains("◐ carol"), "{base_screen}");
        assert!(base_screen.contains("○ dave"), "{base_screen}");

        // Popup::Members checks ([D 12ms], [R 72ms], [mesh])
        app.popup = Some(Popup::Members);
        let members_screen = screen(&app, 120);
        assert!(members_screen.contains("[D 12ms]"), "{members_screen}");
        assert!(members_screen.contains("[R 72ms]"), "{members_screen}");
        assert!(members_screen.contains("[mesh]"), "{members_screen}");

        // Popup::Diag checks (sockets, relay auth denied + hint, seeds, peer links)
        app.popup = Some(Popup::Diag);
        let diag_screen = screen(&app, 120);
        assert!(diag_screen.contains("Diagnostics"), "{diag_screen}");
        assert!(diag_screen.contains("127.0.0.1:4242"), "{diag_screen}");
        assert!(diag_screen.contains("auth denied"), "{diag_screen}");
        assert!(diag_screen.contains("MESH_RELAY_TOKEN"), "{diag_screen}");
        assert!(diag_screen.contains("Seeds (1):"), "{diag_screen}");
        assert!(diag_screen.contains("Connected Peers (2/3 min):"), "{diag_screen}");
        assert!(diag_screen.contains("[D 12ms]"), "{diag_screen}");
        assert!(diag_screen.contains("[R 72ms]"), "{diag_screen}");

        // Verify /diag opens Popup::Diag and queues RefreshDiagnostics
        app.screen = crate::app::Screen::Chat;
        app.popup = None;
        app.pending_actions.clear();
        app.input.set("/diag");
        app.handle_key_for_test(crossterm::event::KeyEvent::from(
            crossterm::event::KeyCode::Enter,
        ));
        assert_eq!(app.popup, Some(Popup::Diag));
        assert!(app.pending_actions.contains(&Action::RefreshDiagnostics));
    }
}
