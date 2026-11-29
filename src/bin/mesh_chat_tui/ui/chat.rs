use chrono::{Local, NaiveDate, TimeZone};
use mesh_node::{crypto, LinkPathKind};
use ratatui::prelude::*;
use ratatui::widgets::{Block, Clear, List, ListItem, Paragraph, Scrollbar, ScrollbarOrientation, Wrap};

use crate::app::{sanitize_text, App, ChatMsg, RelayHealth};

use super::theme;

pub fn render(frame: &mut Frame, app: &App) {
    app.last_frame_width.set(frame.area().width);

    let has_starting = app.node_starting;
    let has_banner = app.rejection_banner.is_some();

    let mut constraints = vec![Constraint::Length(1)]; // tab bar
    if has_starting {
        constraints.push(Constraint::Length(1));
    }
    constraints.push(Constraint::Min(0)); // main area
    if has_banner {
        constraints.push(Constraint::Length(1));
    }
    constraints.push(Constraint::Length(1)); // status bar

    let chunks = Layout::vertical(constraints).split(frame.area());
    let mut idx = 0;
    let tab_area = chunks[idx];
    idx += 1;
    let starting_area = if has_starting {
        let a = chunks[idx];
        idx += 1;
        Some(a)
    } else {
        None
    };
    let main_area = chunks[idx];
    idx += 1;
    let banner_area = if has_banner {
        let a = chunks[idx];
        idx += 1;
        Some(a)
    } else {
        None
    };
    let status_bar = chunks[idx];

    render_tab_bar(frame, app, tab_area);
    if let Some(area) = starting_area {
        render_starting_banner(frame, area);
    }

    let show_sidebar = app.is_sidebar_shown(frame.area().width);
    let (chat_area, sidebar_area) = if show_sidebar {
        let [chat, side] =
            Layout::horizontal([Constraint::Min(0), Constraint::Length(22)]).areas(main_area);
        (chat, Some(side))
    } else {
        (main_area, None)
    };

    let [messages_area, input_area] =
        Layout::vertical([Constraint::Min(0), Constraint::Length(3)]).areas(chat_area);

    render_messages(frame, app, messages_area);
    render_input(frame, app, input_area);
    if let Some(side) = sidebar_area {
        render_sidebar(frame, app, side);
    }
    if let (Some(banner_rect), Some(ref msg)) = (banner_area, &app.rejection_banner) {
        render_rejection_banner(frame, msg, banner_rect);
    }
    render_status(frame, app, status_bar);
}

fn render_tab_bar(frame: &mut Frame, app: &App, area: Rect) {
    let mut spans = vec![Span::raw(" ")];
    let max_w = area.width as usize;
    let mut used = 1usize;

    for (i, pane) in app.panes.iter().enumerate() {
        let is_active = i == app.active_pane_idx;
        let label = app.pane_label(pane);
        let unread = app.unread_counts.get(pane).copied().unwrap_or(0);
        let tab_text = if unread > 0 {
            format!("[{} {label} ({unread})]", i + 1)
        } else {
            format!("[{} {label}]", i + 1)
        };
        let tw = Span::raw(&tab_text).width() + 1;
        if used + tw > max_w && i > 0 {
            if used + 2 <= max_w {
                spans.push(Span::styled("…", theme::dim()));
            }
            break;
        }
        let style = if is_active {
            Style::new().fg(theme::BG).bg(theme::ACCENT).bold()
        } else if unread > 0 {
            Style::new().fg(theme::ACCENT).bold()
        } else {
            theme::dim()
        };
        spans.push(Span::styled(tab_text, style));
        spans.push(Span::raw(" "));
        used += tw;
    }

    let paragraph = Paragraph::new(Line::from(spans))
        .style(Style::new().bg(Color::from_u32(0x001e293b)));
    frame.render_widget(paragraph, area);
}

fn render_starting_banner(frame: &mut Frame, area: Rect) {
    let line = Line::from(vec![
        Span::styled(" ◌ ", Style::new().fg(theme::SYSTEM_MSG).bold()),
        Span::styled(
            "Starting mesh node… (Ctrl+C to cancel)",
            Style::new().fg(theme::SYSTEM_MSG).bold(),
        ),
    ]);
    let paragraph = Paragraph::new(line).style(Style::new().bg(Color::from_u32(0x001e293b)));
    frame.render_widget(paragraph, area);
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
pub fn msg_wrapped_rows(app: &App, msg: &ChatMsg, inner_width: u16) -> usize {
    if inner_width == 0 {
        return 1;
    }
    let lines = msg_to_lines(app, msg);
    super::wrapped_line_count(&lines, inner_width).max(1)
}

fn render_messages(frame: &mut Frame, app: &App, area: Rect) {
    let title = format!(" {} ", app.pane_label(app.active_pane()));
    let block = Block::bordered()
        .title(title)
        .title_alignment(Alignment::Center)
        .border_style(theme::border_style());

    let inner = block.inner(area);
    let visible_height = inner.height as usize;

    let active = app.active_pane();
    let mut lines: Vec<Line> = Vec::new();
    let mut last_date: Option<NaiveDate> = None;

    for msg in &app.messages {
        if &app.msg_pane(msg) != active {
            continue;
        }
        let (msg_date, _) = format_local_time(msg.timestamp_ms);
        if let Some(d) = msg_date {
            if let Some(prev) = last_date {
                if prev != d {
                    let divider = format!("── {} ──", d.format("%Y-%m-%d"));
                    lines.push(
                        Line::from(Span::styled(divider, theme::dim()))
                            .alignment(Alignment::Center),
                    );
                }
            }
            last_date = Some(d);
        }
        lines.extend(msg_to_lines(app, msg));
    }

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
    let typing = app.active_typing_nicks();
    let mut block = Block::bordered().border_style(theme::border_style());
    if !typing.is_empty() {
        let hint = if typing.len() == 1 {
            format!(" {} is typing… ", typing[0])
        } else {
            format!(" {} are typing… ", typing.join(", "))
        };
        block = block.title(Span::styled(hint, Style::new().fg(theme::ACCENT).italic()));
    }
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

    let mut self_spans = vec![
        Span::styled("* ", Style::new().fg(theme::SELF_MSG)),
        Span::styled(&app.our_nick, Style::new().fg(theme::SELF_MSG)),
    ];
    if let Some(ref st) = app.our_status {
        if !st.is_empty() {
            self_spans.push(Span::styled(format!(" ({st})"), theme::dim()));
        }
    }
    let mut items = vec![ListItem::new(Line::from(self_spans))];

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
        let mut spans = vec![
            Span::styled(dot, dot_style),
            Span::styled(nick, Style::new().fg(color)),
        ];
        if app.is_peer_verified(&m.pub_key) {
            spans.push(Span::styled(" ✓", Style::new().fg(theme::SELF_MSG).bold()));
        }
        if let Some(ref st) = m.status {
            let clean = sanitize_text(st);
            if !clean.is_empty() {
                spans.push(Span::styled(format!(" {clean}"), theme::dim()));
            }
        }
        items.push(ListItem::new(Line::from(spans)));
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

    if let Some(ref xfer) = app.active_transfer {
        let pct = if xfer.total_bytes == 0 {
            100usize
        } else {
            ((xfer.bytes_done.min(xfer.total_bytes) * 100) / xfer.total_bytes) as usize
        };
        let filled = (pct * 10) / 100;
        let bar = format!("{}{}", "█".repeat(filled), "░".repeat(10 - filled));
        spans.push(Span::styled(" | ", theme::dim()));
        spans.push(Span::styled(
            format!("↓ {} {pct}% [{bar}]", xfer.filename),
            Style::new().fg(theme::ACCENT).bold(),
        ));
    }

    if let Some((ref msg, _)) = app.status {
        spans.push(Span::styled(" | ", theme::dim()));
        spans.push(Span::styled(msg, Style::new().fg(theme::SYSTEM_MSG)));
    }

    let line = Line::from(spans);
    let paragraph = Paragraph::new(line).style(Style::new().bg(Color::from_u32(0x001e293b)));
    frame.render_widget(paragraph, area);
}

fn msg_to_lines<'a>(app: &'a App, msg: &'a ChatMsg) -> Vec<Line<'a>> {
    let mut out = Vec::new();
    let (_, time) = format_local_time(msg.timestamp_ms);
    let is_highlighted = app.highlighted_msg_id == Some(msg.msg_id);

    // Optional reply quote line
    if let Some(reply_id) = msg.reply_to {
        if !msg.deleted {
            let quote = match app.messages.iter().find(|m| m.msg_id == reply_id) {
                Some(target) => {
                    let snippet: String = target.text.chars().take(60).collect();
                    let ellipsis = if target.text.chars().count() > 60 { "…" } else { "" };
                    format!("  ↳ {}: {snippet}{ellipsis}", target.sender_nick)
                }
                None => format!("  ↳ [#{}]", crypto::to_hex(&reply_id[..2])),
            };
            out.push(Line::from(Span::styled(quote, theme::dim())));
        }
    }

    let mut spans = Vec::new();
    if is_highlighted {
        spans.push(Span::styled("► ", Style::new().fg(theme::ACCENT).bold()));
    }
    spans.push(Span::styled(
        format!("[{time}] "),
        Style::new().fg(theme::TIMESTAMP),
    ));

    if msg.is_system {
        spans.push(Span::styled(
            &msg.text,
            Style::new().fg(theme::SYSTEM_MSG).italic(),
        ));
    } else {
        let short_id = crypto::to_hex(&msg.msg_id[..2]);
        spans.push(Span::styled(format!("#{short_id} "), theme::dim()));

        if msg.is_dm {
            let dm_tag = match &msg.dm_target_nick {
                Some(target) => format!("[DM -> {target}] "),
                None => "[DM] ".to_string(),
            };
            spans.push(Span::styled(dm_tag, Style::new().fg(theme::DM_COLOR).bold()));
        } else if let Some(ref room) = msg.room {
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

        if msg.deleted {
            spans.push(Span::styled("[deleted]", theme::dim().italic()));
        } else {
            let body_style = if msg.is_dm {
                Style::new().fg(theme::FG).italic()
            } else {
                Style::new().fg(theme::FG)
            };
            spans.extend(mention_spans(&msg.text, &app.our_nick, body_style));
            if msg.edited {
                spans.push(Span::styled(" (edited)", theme::dim().italic()));
            }
        }

        if msg.is_self && msg.is_dm {
            if msg.delivered {
                spans.push(Span::styled(" ✓✓", Style::new().fg(theme::SELF_MSG).bold()));
            } else {
                spans.push(Span::styled(" ✓", theme::dim()));
            }
        }
    }

    out.push(Line::from(spans));

    // Optional reactions line
    if !msg.reactions.is_empty() && !msg.deleted {
        let mut r_spans = vec![Span::raw("  ")];
        for (emoji, senders) in &msg.reactions {
            r_spans.push(Span::styled(
                format!("[{emoji} {}] ", senders.len()),
                Style::new().fg(theme::ACCENT),
            ));
        }
        out.push(Line::from(r_spans));
    }

    out
}

fn mention_spans<'a>(text: &'a str, our_nick: &str, base_style: Style) -> Vec<Span<'a>> {
    let nick = our_nick.trim();
    if nick.is_empty() {
        return vec![Span::styled(text, base_style)];
    }
    let lower_text = text.to_lowercase();
    let needle = format!("@{}", nick.to_lowercase());
    // Fast path when byte lengths differ due to unicode case-folding
    if lower_text.len() != text.len() {
        return vec![Span::styled(text, base_style)];
    }

    let mut spans = Vec::new();
    let mut cursor = 0usize;
    let mut search_from = 0usize;
    while let Some(rel) = lower_text[search_from..].find(&needle) {
        let abs = search_from + rel;
        let end = abs + needle.len();
        let before_ok = abs == 0
            || !lower_text[..abs]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
        let after_ok = end == lower_text.len()
            || !lower_text[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
        if before_ok && after_ok {
            if abs > cursor {
                spans.push(Span::styled(&text[cursor..abs], base_style));
            }
            spans.push(Span::styled(
                &text[abs..end],
                Style::new().fg(theme::ACCENT).bold(),
            ));
            cursor = end;
            search_from = end;
        } else {
            search_from = abs + 1;
        }
    }
    if cursor < text.len() || spans.is_empty() {
        spans.push(Span::styled(&text[cursor..], base_style));
    }
    spans
}

pub fn format_local_time(timestamp_ms: u64) -> (Option<NaiveDate>, String) {
    if let Some(dt) = Local.timestamp_millis_opt(timestamp_ms as i64).single() {
        return (Some(dt.date_naive()), dt.format("%H:%M").to_string());
    }
    let secs = (timestamp_ms / 1000) % 86400;
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    (None, format!("{h:02}:{m:02}"))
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
                reply_to: None,
                reactions: Vec::new(),
                edited: false,
                deleted: false,
                delivered: false,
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
            reply_to: None,
            reactions: Vec::new(),
            edited: false,
            deleted: false,
            delivered: false,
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

    #[test]
    fn tab_bar_rich_messages_typing_verify_date_dividers_and_responsive_sidebar() {
        use crate::app::ActivePane;
        use mesh_node::membership::actor::MemberInfo;
        use std::time::Instant;

        let mut app = App::new();
        app.our_nick = "alice".into();
        app.our_pub_key = [0x11; 32];
        app.node_starting = true;
        let bob_id = mesh_node::NodeId::random();
        app.members = vec![MemberInfo {
            node_id: bob_id,
            pub_key: *bob_id.as_bytes(),
            nick: Some("bob".into()),
            status: Some("in-call".into()),
        }];
        app.config
            .verified_peers
            .push(crypto::to_hex(bob_id.as_bytes()));
        app.ensure_pane(ActivePane::Room("ops".into()));
        app.unread_counts.insert(ActivePane::Room("ops".into()), 3);

        // Two messages on different days (2 days apart) + reply + reaction + mention + edited
        let day1_ms: u64 = 1_700_000_000_000;
        let day2_ms: u64 = day1_ms + 2 * 86_400_000;
        let msg1_id = [0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        app.messages.push(ChatMsg {
            msg_id: msg1_id,
            sender_nick: "bob".into(),
            sender_pub_key: *bob_id.as_bytes(),
            is_self: false,
            is_dm: false,
            room: None,
            dm_peer_id: None,
            dm_target_nick: None,
            is_system: false,
            text: "hey @alice check this".into(),
            timestamp_ms: day1_ms,
            author_sig: None,
            reply_to: None,
            reactions: vec![("👍".into(), vec![[1u8; 32], [2u8; 32]])],
            edited: true,
            deleted: false,
            delivered: false,
        });
        app.messages.push(ChatMsg {
            msg_id: [0xef, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            sender_nick: "alice".into(),
            sender_pub_key: app.our_pub_key,
            is_self: true,
            is_dm: false,
            room: None,
            dm_peer_id: None,
            dm_target_nick: None,
            is_system: false,
            text: "got it!".into(),
            timestamp_ms: day2_ms,
            author_sig: None,
            reply_to: Some(msg1_id),
            reactions: Vec::new(),
            edited: false,
            deleted: false,
            delivered: false,
        });
        app.typing_peers
            .insert((ActivePane::General, bob_id), Instant::now());

        // Wide frame: shows tab bar, starting banner, date divider, reply, reactions, edited, typing, verified sidebar
        let wide = screen_with_size(&app, 100, 24);
        assert!(wide.contains("[1 #general]"), "{wide}");
        assert!(wide.contains("[2 #ops (3)]"), "{wide}");
        assert!(wide.contains("Starting mesh node"), "{wide}");
        assert!(wide.contains("── 2023-11-"), "{wide}");
        assert!(wide.contains("#abcd"), "{wide}");
        assert!(wide.contains("(edited)"), "{wide}");
        assert!(wide.contains("[👍") && wide.contains("2]"), "{wide}");
        assert!(wide.contains("↳ bob: hey @alice"), "{wide}");
        assert!(wide.contains("bob is typing…"), "{wide}");
        assert!(wide.contains("Members (2)"), "{wide}");
        assert!(wide.contains("✓"), "{wide}");

        // Narrow frame (<70 cols): sidebar auto-hides!
        let narrow = screen_with_size(&app, 60, 24);
        assert!(!narrow.contains("Members (2)"), "sidebar must auto-hide on narrow frames:\n{narrow}");

        // DM delivery checkmark ✓ -> ✓✓ rendering
        let dm_id = [0x99; 16];
        app.messages.push(ChatMsg {
            msg_id: dm_id,
            sender_nick: "alice".into(),
            sender_pub_key: app.our_pub_key,
            is_self: true,
            is_dm: true,
            room: None,
            dm_peer_id: Some(*bob_id.as_bytes()),
            dm_target_nick: Some("bob".into()),
            is_system: false,
            text: "private ping".into(),
            timestamp_ms: day2_ms + 1000,
            author_sig: None,
            reply_to: None,
            reactions: Vec::new(),
            edited: false,
            deleted: false,
            delivered: false,
        });
        app.switch_to_pane(ActivePane::Direct(bob_id));
        let dm_sent = screen_with_size(&app, 100, 20);
        assert!(dm_sent.contains("private ping ✓") && !dm_sent.contains("private ping ✓✓"), "{dm_sent}");
        app.messages.last_mut().unwrap().delivered = true;
        let dm_acked = screen_with_size(&app, 100, 20);
        assert!(dm_acked.contains("private ping ✓✓"), "{dm_acked}");

        // Popup::Members shows verified shield and Scuttlebutt status
        app.popup = Some(Popup::Members);
        let members_view = screen_with_size(&app, 100, 20);
        assert!(members_view.contains("in-call"), "{members_view}");
        assert!(members_view.contains("bob ✓"), "{members_view}");
    }

    #[test]
    fn file_offer_and_transfer_progress_render_cleanly() {
        use mesh_node::chat::message::Channel;
        use mesh_node::event::MeshEvent;
        use mesh_node::membership::actor::MemberInfo;
        use mesh_node::ChatContent;

        let mut app = App::new();
        app.our_nick = "alice".into();
        app.our_pub_key = [0x11; 32];
        let bob_id = mesh_node::NodeId::random();
        app.members = vec![MemberInfo {
            node_id: bob_id,
            pub_key: *bob_id.as_bytes(),
            nick: Some("bob".into()),
            status: None,
        }];

        let transfer_id = [0xab, 0xcd, 0xef, 0x01, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];
        let payload = ChatContent::FileOffer {
            transfer_id,
            filename: "diagram.png".into(),
            size: 204_800,
            sha256: [0x22; 32],
            transfer_key: [0x33; 32],
        }
        .encode()
        .unwrap();

        app.handle_mesh_event(MeshEvent::ChatMessageReceived {
            msg_id: [0x44; 16],
            sender_pub_key: *bob_id.as_bytes(),
            sender_node_id: Some(bob_id),
            channel: Channel::Broadcast,
            plaintext: payload,
            timestamp_ms: 1_700_000_000_000,
            author_sig: [0u8; 64],
        });
        app.handle_mesh_event(MeshEvent::FileOfferReceived {
            transfer_id,
            sender_pub_key: *bob_id.as_bytes(),
            sender_node_id: Some(bob_id),
            channel: Channel::Broadcast,
            filename: "diagram.png".into(),
            size: 204_800,
            sha256: [0x22; 32],
        });

        let offer_screen = screen_with_size(&app, 140, 20);
        assert!(offer_screen.contains("diagram.png"), "{offer_screen}");
        assert!(offer_screen.contains("/accept abcdef01"), "{offer_screen}");

        // Progress event renders compact progress bar in status bar.
        app.handle_mesh_event(MeshEvent::FileTransferProgress {
            transfer_id,
            peer: bob_id,
            filename: "diagram.png".into(),
            bytes_done: 86_016,
            total_bytes: 204_800,
        });
        let prog_screen = screen_with_size(&app, 180, 20);
        assert!(
            prog_screen.contains("↓ diagram.png 42% [████░░░░░░]"),
            "progress bar must render in status bar:\n{prog_screen}"
        );

        // Completion clears progress bar and shows saved path system message.
        app.handle_mesh_event(MeshEvent::FileTransferCompleted {
            transfer_id,
            peer: bob_id,
            filename: "diagram.png".into(),
            path: std::path::PathBuf::from("/tmp/downloads/diagram.png"),
            bytes: 204_800,
        });
        assert!(app.active_transfer.is_none());
        let done_screen = screen_with_size(&app, 180, 20);
        assert!(!done_screen.contains("↓ diagram.png"), "{done_screen}");
        assert!(done_screen.contains("Saved diagram.png"), "{done_screen}");
    }
}
