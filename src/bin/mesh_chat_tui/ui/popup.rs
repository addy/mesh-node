use mesh_node::{crypto, LinkPathKind, SeedState};
use ratatui::prelude::*;
use ratatui::widgets::{Block, Clear, List, ListItem, Paragraph, Wrap};

use crate::app::{sanitize_text, App, Popup};

use super::theme;

pub fn render(frame: &mut Frame, popup: &Popup, app: &App) {
    match popup {
        Popup::Invite => render_invite(frame, app),
        Popup::Members => render_members(frame, app),
        Popup::Knocks => render_knocks(frame, app),
        Popup::Diag => render_diag(frame, app),
        Popup::Search => render_search(frame, app),
        Popup::Verify {
            peer_id,
            pub_key,
            nick,
            safety_number,
            emojis,
            verified,
        } => render_verify(frame, *peer_id, pub_key, nick, safety_number, emojis, *verified),
        Popup::Help => render_help(frame),
        Popup::Identity => render_identity(frame, app),
        Popup::ExportKey { out_path } => render_export_key(frame, app, out_path),
        Popup::Confirm(msg) => render_message(frame, msg, theme::ACCENT),
        Popup::ConfirmRevoke { display, .. } => render_confirm_revoke(frame, display),
        Popup::Error(msg) => render_message(frame, msg, theme::ERROR),
    }
}

fn render_invite(frame: &mut Frame, app: &App) {
    let w = 74u16.min(frame.area().width.saturating_sub(2));
    let area = super::centered_rect(w, 10, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::bordered()
        .title(" Invite ")
        .title_alignment(Alignment::Center)
        .border_style(Style::new().fg(theme::ACCENT));

    let inner = block.inner(area);
    let viewport_w = inner.width.saturating_sub(4) as usize;
    let (visible, cursor_col) = app.popup_input.visible_window(viewport_w);

    let trimmed = app.popup_input.as_str().trim();
    let hex_len = trimmed.chars().count();
    let valid_hex = hex_len == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit());
    let counter_style = if valid_hex {
        Style::new().fg(theme::SELF_MSG).bold()
    } else {
        theme::dim()
    };

    let text = vec![
        Line::from(""),
        Line::from(vec![
            Span::styled(
                " Paste the invitee's public key ",
                Style::new().fg(theme::FG),
            ),
            Span::styled(format!("({hex_len}/64 hex)"), counter_style),
            Span::styled(":", Style::new().fg(theme::FG)),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(" > ", theme::accent()),
            Span::raw(visible),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            " [Enter] invite key  [i] copy invite link  [Esc] cancel",
            theme::dim(),
        )),
    ];

    frame.render_widget(Paragraph::new(text).block(block), area);

    let cursor_x = inner.x + 3 + cursor_col;
    let cursor_y = inner.y + 3;
    if cursor_x < inner.right() && cursor_y < inner.bottom() {
        frame.set_cursor_position(Position::new(cursor_x, cursor_y));
    }
}

fn render_export_key(frame: &mut Frame, app: &App, out_path: &std::path::Path) {
    let w = 74u16.min(frame.area().width.saturating_sub(2));
    let area = super::centered_rect(w, 10, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::bordered()
        .title(" Export Encrypted Identity (MKS1) ")
        .title_alignment(Alignment::Center)
        .border_style(Style::new().fg(theme::ACCENT));

    let inner = block.inner(area);
    let masked_len = app.popup_input.as_str().chars().count();
    let masked: String = "•".repeat(masked_len.min(inner.width.saturating_sub(6) as usize));
    let dest = sanitize_text(&out_path.display().to_string());

    let text = vec![
        Line::from(""),
        Line::from(vec![
            Span::styled(" Output: ", theme::dim()),
            Span::styled(dest, Style::new().fg(theme::FG)),
        ]),
        Line::from(Span::styled(
            " Enter backup passphrase (never logged or passed via argv):",
            Style::new().fg(theme::FG),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(" > ", theme::accent()),
            Span::raw(masked),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            " [Enter] export MKS1 backup  [Esc] cancel",
            theme::dim(),
        )),
    ];

    frame.render_widget(Paragraph::new(text).block(block), area);
}

fn render_members(frame: &mut Frame, app: &App) {
    let w = 72u16.min(frame.area().width.saturating_sub(2));
    let h = (app.members.len() as u16 + 7).min(frame.area().height.saturating_sub(4)).max(7);
    let area = super::centered_rect(w, h, frame.area());
    frame.render_widget(Clear, area);

    let title = format!(" Members ({}) ", app.members.len() + 1);
    let block = Block::bordered()
        .title(title)
        .title_alignment(Alignment::Center)
        .border_style(Style::new().fg(theme::ACCENT));

    let inner = block.inner(area);
    frame.render_widget(block, area);

    let [list_area, footer_area] =
        Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(inner);

    let mut self_spans = vec![
        Span::styled("* ", Style::new().fg(theme::SELF_MSG)),
        Span::styled(&app.our_nick, Style::new().fg(theme::SELF_MSG).bold()),
        Span::styled(
            format!("  {}", crypto::to_hex(&app.our_pub_key[..4])),
            theme::dim(),
        ),
    ];
    if let Some(ref st) = app.our_status {
        if !st.is_empty() {
            self_spans.push(Span::styled(format!("  \"{st}\""), theme::dim().italic()));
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
        let (badge, badge_style) = match app.peer_links.get(&m.node_id) {
            Some(link) => {
                let text = format!("  {}", link.selected_path.short_badge(link.rtt));
                let style = match link.selected_path {
                    LinkPathKind::Direct(_) => Style::new().fg(theme::SELF_MSG),
                    LinkPathKind::Relayed(_) => Style::new().fg(theme::SYSTEM_MSG),
                    LinkPathKind::Unknown => theme::dim(),
                };
                (text, style)
            }
            None => ("  [mesh]".to_string(), theme::dim()),
        };
        let mut spans = vec![
            Span::styled("  ", Style::default()),
            Span::styled(nick, Style::new().fg(color).bold()),
        ];
        if app.is_peer_verified(&m.pub_key) {
            spans.push(Span::styled(" ✓", Style::new().fg(theme::SELF_MSG).bold()));
        }
        spans.push(Span::styled(
            format!("  {}", crypto::to_hex(&m.pub_key[..4])),
            theme::dim(),
        ));
        spans.push(Span::styled(badge, badge_style));
        if let Some(ref st) = m.status {
            let clean = sanitize_text(st);
            if !clean.is_empty() {
                spans.push(Span::styled(format!("  \"{clean}\""), theme::dim().italic()));
            }
        }
        items.push(ListItem::new(Line::from(spans)));
    }

    let visible_rows = list_area.height as usize;
    let max_scroll = items.len().saturating_sub(visible_rows);
    let scroll = app.members_scroll.min(max_scroll);
    let visible_items: Vec<ListItem> = items.into_iter().skip(scroll).collect();

    frame.render_widget(List::new(visible_items), list_area);
    frame.render_widget(
        Paragraph::new(Span::styled(
            " [Up/Down/PgUp/PgDn] scroll  [Enter / Esc] close",
            theme::dim(),
        )),
        footer_area,
    );
}

fn render_search(frame: &mut Frame, app: &App) {
    let w = 78u16.min(frame.area().width.saturating_sub(2));
    let h = 22u16.min(frame.area().height.saturating_sub(2)).max(9);
    let area = super::centered_rect(w, h, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::bordered()
        .title(" Search Messages (Ctrl+F) ")
        .title_alignment(Alignment::Center)
        .border_style(Style::new().fg(theme::ACCENT));

    let inner = block.inner(area);
    frame.render_widget(block, area);

    let [input_area, results_area, footer_area] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .areas(inner);

    let viewport_w = input_area.width.saturating_sub(4) as usize;
    let (visible, cursor_col) = app.search_input.visible_window(viewport_w);
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" / ", theme::accent()),
            Span::raw(visible),
        ])),
        input_area,
    );
    let cursor_x = input_area.x + 3 + cursor_col;
    if cursor_x < input_area.right() && input_area.height > 0 {
        frame.set_cursor_position(Position::new(cursor_x, input_area.y));
    }

    let matches = app.search_matches();
    let mut items = Vec::new();
    if matches.is_empty() {
        items.push(ListItem::new(Span::styled(
            " No matching messages.",
            theme::dim(),
        )));
    } else {
        let selected = app.search_selected.min(matches.len().saturating_sub(1));
        let visible_h = results_area.height as usize;
        let skip = if selected >= visible_h && visible_h > 0 {
            selected + 1 - visible_h
        } else {
            0
        };
        for (i, &msg_idx) in matches.iter().enumerate().skip(skip).take(visible_h.max(1)) {
            let msg = &app.messages[msg_idx];
            let is_sel = i == selected;
            let prefix = if is_sel { " > " } else { "   " };
            let pane_lbl = app.pane_label(&app.msg_pane(msg));
            let (_, time) = super::chat::format_local_time(msg.timestamp_ms);
            let snippet: String = msg.text.chars().take(40).collect();
            let style = if is_sel {
                Style::new().fg(theme::ACCENT).bold()
            } else {
                Style::new().fg(theme::FG)
            };
            items.push(ListItem::new(Line::from(vec![
                Span::styled(prefix, style),
                Span::styled(format!("[{pane_lbl}] "), theme::dim()),
                Span::styled(format!("[{time}] "), Style::new().fg(theme::TIMESTAMP)),
                Span::styled(format!("{}: ", msg.sender_nick), style),
                Span::styled(snippet, style),
            ])));
        }
    }
    frame.render_widget(List::new(items), results_area);
    frame.render_widget(
        Paragraph::new(Span::styled(
            format!(
                " {} match(es)  [Up/Down] select  [Enter] jump  [Esc] close",
                matches.len()
            ),
            theme::dim(),
        )),
        footer_area,
    );
}

fn render_verify(
    frame: &mut Frame,
    peer_id: mesh_node::NodeId,
    pub_key: &[u8; 32],
    nick: &str,
    safety_number: &str,
    emojis: &[&'static str; 4],
    verified: bool,
) {
    let w = 68u16.min(frame.area().width.saturating_sub(2));
    let h = 14u16.min(frame.area().height.saturating_sub(2));
    let area = super::centered_rect(w, h, frame.area());
    frame.render_widget(Clear, area);

    let border_color = if verified {
        theme::SELF_MSG
    } else {
        theme::ACCENT
    };
    let block = Block::bordered()
        .title(" Verify Safety Number (SAS) ")
        .title_alignment(Alignment::Center)
        .border_style(Style::new().fg(border_color));

    let short = crypto::to_hex(&pub_key[..4]);
    let status_span = if verified {
        Span::styled("✓ VERIFIED", Style::new().fg(theme::SELF_MSG).bold())
    } else {
        Span::styled("Unverified", Style::new().fg(theme::SYSTEM_MSG).bold())
    };
    let emoji_line = emojis.join("  ");

    let text = vec![
        Line::from(""),
        Line::from(vec![
            Span::styled(" Peer:   ", theme::dim()),
            Span::styled(nick, Style::new().fg(theme::FG).bold()),
            Span::styled(format!("  [{short}] ({peer_id})"), theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" Status: ", theme::dim()),
            status_span,
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(" Number: ", theme::dim()),
            Span::styled(safety_number, Style::new().fg(theme::ACCENT).bold()),
        ]),
        Line::from(vec![
            Span::styled(" Emojis: ", theme::dim()),
            Span::styled(emoji_line, Style::new().fg(theme::FG).bold()),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            " Compare these out-of-band (voice/in-person) with your peer.",
            theme::dim(),
        )),
        Line::from(""),
        Line::from(Span::styled(
            " [v] toggle verified  [Enter / Esc] close",
            theme::dim(),
        )),
    ];

    frame.render_widget(
        Paragraph::new(text).block(block).wrap(Wrap { trim: false }),
        area,
    );
}

fn render_knocks(frame: &mut Frame, app: &App) {
    let w = 68u16.min(frame.area().width.saturating_sub(2));
    let rows = app.pending_knocks.len().max(1) as u16;
    let h = (rows + 6).min(frame.area().height.saturating_sub(4));
    let area = super::centered_rect(w, h, frame.area());
    frame.render_widget(Clear, area);

    let title = format!(" Join Requests ({}) ", app.pending_knocks.len());
    let block = Block::bordered()
        .title(title)
        .title_alignment(Alignment::Center)
        .border_style(Style::new().fg(theme::SYSTEM_MSG));

    let mut items = Vec::new();
    if app.pending_knocks.is_empty() {
        items.push(ListItem::new(Line::from(Span::styled(
            " No pending join requests.",
            theme::dim(),
        ))));
    } else {
        let selected = app
            .knocks_selected
            .min(app.pending_knocks.len().saturating_sub(1));
        for (idx, k) in app.pending_knocks.iter().enumerate() {
            let is_sel = idx == selected;
            let prefix = if is_sel { " > " } else { "   " };
            let nick = k
                .nick
                .as_deref()
                .map(sanitize_text)
                .unwrap_or_else(|| "unknown".into());
            let short = crypto::to_hex(&k.peer.as_bytes()[..4]);
            let style = if is_sel {
                Style::new().fg(theme::ACCENT).bold()
            } else {
                Style::new().fg(theme::FG)
            };
            items.push(ListItem::new(Line::from(vec![
                Span::styled(prefix, style),
                Span::styled(nick, style),
                Span::styled(format!(" [{short}]"), theme::dim()),
                Span::styled(format!("  {}s ago", k.age_secs), theme::dim()),
            ])));
        }
    }

    items.push(ListItem::new(""));
    items.push(ListItem::new(Span::styled(
        " [y/Enter] approve  [n/d] deny  [Up/Down] select  [Esc] close",
        theme::dim(),
    )));

    let list = List::new(items).block(block);
    frame.render_widget(list, area);
}

fn render_diag(frame: &mut Frame, app: &App) {
    let w = 78u16.min(frame.area().width.saturating_sub(2));
    let h = 26u16.min(frame.area().height.saturating_sub(2));
    let area = super::centered_rect(w, h, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::bordered()
        .title(" Diagnostics ")
        .title_alignment(Alignment::Center)
        .border_style(Style::new().fg(theme::ACCENT));

    let mut lines: Vec<Line> = Vec::new();
    match &app.diagnostics {
        None => {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                " Diagnostics unavailable (node not started yet).",
                theme::dim(),
            )));
        }
        Some(diag) => {
            // Bound UDP sockets
            let sockets_str = if diag.bound_sockets.is_empty() {
                "(none)".to_string()
            } else {
                diag.bound_sockets
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            lines.push(Line::from(vec![
                Span::styled(" Sockets: ", theme::dim()),
                Span::styled(sockets_str, Style::new().fg(theme::FG)),
            ]));

            // Home Relay status
            lines.push(Line::from(vec![
                Span::styled(" Relay:   ", theme::dim()),
                Span::styled(&diag.relay_mode, Style::new().fg(theme::FG)),
            ]));
            if diag.relays_disabled {
                lines.push(Line::from(Span::styled(
                    "   ○ disabled (direct paths only)",
                    theme::dim(),
                )));
            } else if diag.relay_status.is_empty() {
                lines.push(Line::from(Span::styled(
                    "   ○ connecting...",
                    Style::new().fg(theme::SYSTEM_MSG),
                )));
            } else {
                for r in &diag.relay_status {
                    if r.connected {
                        lines.push(Line::from(vec![
                            Span::styled("   ● connected ", Style::new().fg(theme::SELF_MSG)),
                            Span::styled(r.url.to_string(), Style::new().fg(theme::FG)),
                        ]));
                    } else if r.auth_denied {
                        lines.push(Line::from(vec![
                            Span::styled("   ✗ auth denied ", Style::new().fg(theme::ERROR).bold()),
                            Span::styled(r.url.to_string(), Style::new().fg(theme::FG)),
                        ]));
                        if let Some(ref err) = r.last_error {
                            lines.push(Line::from(Span::styled(
                                format!("     {err}"),
                                Style::new().fg(theme::ERROR),
                            )));
                        }
                        lines.push(Line::from(Span::styled(
                            "     Hint: check MESH_RELAY_TOKEN or [relay].auth_token",
                            Style::new().fg(theme::SYSTEM_MSG),
                        )));
                    } else if let Some(ref err) = r.last_error {
                        lines.push(Line::from(vec![
                            Span::styled("   ✗ error ", Style::new().fg(theme::ERROR).bold()),
                            Span::styled(r.url.to_string(), Style::new().fg(theme::FG)),
                        ]));
                        lines.push(Line::from(Span::styled(
                            format!("     {err}"),
                            Style::new().fg(theme::ERROR),
                        )));
                    } else {
                        lines.push(Line::from(vec![
                            Span::styled("   ○ connecting ", Style::new().fg(theme::SYSTEM_MSG)),
                            Span::styled(r.url.to_string(), Style::new().fg(theme::FG)),
                        ]));
                    }
                }
            }

            // Address Lookup & mDNS
            let mdns_text = match (diag.mdns_enabled, diag.mdns_active) {
                (true, true) => "enabled & active",
                (true, false) => "enabled (unavailable)",
                (false, _) => "disabled",
            };
            lines.push(Line::from(vec![
                Span::styled(" Lookup:  ", theme::dim()),
                Span::styled(&diag.address_lookup, Style::new().fg(theme::FG)),
                Span::styled("  |  mDNS: ", theme::dim()),
                Span::styled(
                    mdns_text,
                    if diag.mdns_enabled && !diag.mdns_active {
                        Style::new().fg(theme::SYSTEM_MSG)
                    } else {
                        Style::new().fg(theme::FG)
                    },
                ),
            ]));

            // Seed peers
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!(" Seeds ({}):", diag.seeds.len()),
                Style::new().fg(theme::ACCENT).bold(),
            )));
            if diag.seeds.is_empty() {
                lines.push(Line::from(Span::styled("   (none)", theme::dim())));
            } else {
                for s in &diag.seeds {
                    let short = crypto::to_hex(&s.peer.as_bytes()[..4]);
                    let hint = s
                        .relay_hint
                        .as_ref()
                        .map(|u| format!(" ({u})"))
                        .unwrap_or_default();
                    let (state_str, state_style) = match &s.state {
                        SeedState::Connected => {
                            ("connected".to_string(), Style::new().fg(theme::SELF_MSG))
                        }
                        SeedState::Dialing => {
                            ("dialing".to_string(), Style::new().fg(theme::SYSTEM_MSG))
                        }
                        SeedState::Backoff {
                            retry_in_secs,
                            last_error,
                        } => {
                            let desc = match last_error {
                                Some(e) => format!("retry in {retry_in_secs}s ({e})"),
                                None => format!("retry in {retry_in_secs}s"),
                            };
                            (desc, Style::new().fg(theme::SYSTEM_MSG))
                        }
                        SeedState::Rejected(r) => {
                            (format!("rejected: {r}"), Style::new().fg(theme::ERROR))
                        }
                    };
                    lines.push(Line::from(vec![
                        Span::styled(format!("   [{short}]"), Style::new().fg(theme::FG).bold()),
                        Span::styled(hint, theme::dim()),
                        Span::styled("  ", theme::dim()),
                        Span::styled(state_str, state_style),
                    ]));
                }
            }

            // Connected peers
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!(
                    " Connected Peers ({}/{} min):",
                    diag.peer_links.len(),
                    diag.min_degree
                ),
                Style::new().fg(theme::ACCENT).bold(),
            )));
            if diag.peer_links.is_empty() {
                lines.push(Line::from(Span::styled("   (none)", theme::dim())));
            } else {
                for p in &diag.peer_links {
                    let nick = app
                        .members
                        .iter()
                        .find(|m| m.node_id == p.peer)
                        .and_then(|m| m.nick.as_deref())
                        .map(sanitize_text)
                        .unwrap_or_else(|| crypto::to_hex(&p.peer.as_bytes()[..4]));
                    let badge = p.selected_path.short_badge(p.rtt);
                    let badge_style = match p.selected_path {
                        LinkPathKind::Direct(_) => Style::new().fg(theme::SELF_MSG).bold(),
                        LinkPathKind::Relayed(_) => Style::new().fg(theme::SYSTEM_MSG).bold(),
                        LinkPathKind::Unknown => theme::dim(),
                    };
                    lines.push(Line::from(vec![
                        Span::styled(format!("   {nick} "), Style::new().fg(theme::FG).bold()),
                        Span::styled(badge, badge_style),
                        Span::styled(format!("  {}", p.selected_path.describe()), theme::dim()),
                    ]));
                }
            }
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        " [r] refresh  [Up/Down] scroll  [Enter / Esc] close",
        theme::dim(),
    )));

    let paragraph = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false })
        .scroll((app.diag_scroll, 0));
    frame.render_widget(paragraph, area);
}

fn render_help(frame: &mut Frame) {
    let w = 74u16.min(frame.area().width.saturating_sub(2));
    let h = 36u16.min(frame.area().height.saturating_sub(2));
    let area = super::centered_rect(w, h, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::bordered()
        .title(" Help ")
        .title_alignment(Alignment::Center)
        .border_style(Style::new().fg(theme::ACCENT));

    let text = vec![
        Line::from(vec![
            Span::styled(" /join <#room>  /part  ", Style::new().fg(theme::FG).bold()),
            Span::styled("Open/switch room or close current pane", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /dm <n|hex> [msg]     ", Style::new().fg(theme::FG).bold()),
            Span::styled("Open DM pane or send direct message", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /send [n|hex] <path>  ", Style::new().fg(theme::FG).bold()),
            Span::styled("Offer E2EE file transfer (active pane or DM)", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /accept <id> [dir]    ", Style::new().fg(theme::FG).bold()),
            Span::styled("Download offer (/decline <id>, /transfers)", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /reply <id> <text>    ", Style::new().fg(theme::FG).bold()),
            Span::styled("Reply to message (#4-hex prefix)", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /react <id> <emoji>   ", Style::new().fg(theme::FG).bold()),
            Span::styled("Add or toggle emoji reaction", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /edit /delete <id>    ", Style::new().fg(theme::FG).bold()),
            Span::styled("Edit or delete your own message", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /search [query]       ", Style::new().fg(theme::FG).bold()),
            Span::styled("Search messages (Ctrl+F)", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /verify <n|hex>       ", Style::new().fg(theme::FG).bold()),
            Span::styled("Verify peer safety number (SAS)", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /status [text]        ", Style::new().fg(theme::FG).bold()),
            Span::styled("Set or clear presence status", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /invite-link [u] [m]  ", Style::new().fg(theme::FG).bold()),
            Span::styled("Create one-step invite link (--no-relay-token)", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /invite [key]         ", Style::new().fg(theme::FG).bold()),
            Span::styled("Invite by 64-char hex pub key", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /approve /deny <n|h>  ", Style::new().fg(theme::FG).bold()),
            Span::styled("Approve or deny pending join request", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /revoke <n|hex>       ", Style::new().fg(theme::FG).bold()),
            Span::styled("Revoke a member (with confirmation)", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /seed add|list|remove ", Style::new().fg(theme::FG).bold()),
            Span::styled("Manage bootstrap seeds (/reconnect)", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /nick <name>  /diag   ", Style::new().fg(theme::FG).bold()),
            Span::styled("Change nick / network diagnostics", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /export-key <path>    ", Style::new().fg(theme::FG).bold()),
            Span::styled("Export MKS1 encrypted identity backup", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /members /me /ticket  ", Style::new().fg(theme::FG).bold()),
            Span::styled("Members / identity / copy ticket", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /clear /help /quit    ", Style::new().fg(theme::FG).bold()),
            Span::styled("Clear view / help / exit (//literal)", theme::dim()),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(" Alt+1..9  Ctrl+N/P    ", Style::new().fg(theme::FG).bold()),
            Span::styled("Switch panes (Alt+Left/Right)", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" Ctrl+F    Alt+S       ", Style::new().fg(theme::FG).bold()),
            Span::styled("Search messages / toggle sidebar", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" Tab       Up / Down   ", Style::new().fg(theme::FG).bold()),
            Span::styled("Complete /cmd, #room, @nick / input history", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" F1..F6  Alt+H/M/E/I/K/D ", Style::new().fg(theme::FG).bold()),
            Span::styled("Help, Members, Me, Invite, Knocks, Diag", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" PgUp/Dn  Alt+Up/Dn    ", Style::new().fg(theme::FG).bold()),
            Span::styled("Scroll page / 1 line (Ctrl+Home/End)", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" Ctrl+W / Ctrl+U / ^C  ", Style::new().fg(theme::FG).bold()),
            Span::styled("Delete word / clear input / Quit", theme::dim()),
        ]),
        Line::from(""),
        Line::from(Span::styled(" [Enter / Esc] close", theme::dim())),
    ];

    frame.render_widget(
        Paragraph::new(text).block(block).wrap(Wrap { trim: false }),
        area,
    );
}

fn render_identity(frame: &mut Frame, app: &App) {
    let w = 78u16.min(frame.area().width.saturating_sub(2));
    let hex = crypto::to_hex(&app.our_pub_key);
    let ticket_str = app
        .our_ticket
        .as_deref()
        .unwrap_or("(starting node...)");

    let text = vec![
        Line::from(""),
        Line::from(vec![
            Span::styled(" Nick:    ", theme::dim()),
            Span::styled(&app.our_nick, Style::new().fg(theme::SELF_MSG).bold()),
        ]),
        Line::from(vec![
            Span::styled(" Pub Key: ", theme::dim()),
            Span::styled(hex, Style::new().fg(theme::FG)),
        ]),
        Line::from(vec![
            Span::styled(" Relay:   ", theme::dim()),
            Span::styled(&app.relay_label, Style::new().fg(theme::FG)),
        ]),
        Line::from(vec![
            Span::styled(" Ticket:  ", theme::dim()),
            Span::styled(ticket_str, Style::new().fg(theme::ACCENT)),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            " Share your ticket to connect peers, and your pub key for invites.",
            Style::new().fg(theme::DIM),
        )),
        Line::from(""),
        Line::from(Span::styled(
            " [i] Copy invite link  [t] Copy ticket  [k] Copy pub key  [Enter / Esc] close",
            theme::dim(),
        )),
    ];

    let inner_w = w.saturating_sub(2).max(1);
    let content_rows = super::wrapped_line_count(&text, inner_w) as u16;
    let para = Paragraph::new(text).wrap(Wrap { trim: false });
    let h = (content_rows + 3).min(frame.area().height.saturating_sub(2));
    let area = super::centered_rect(w, h, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::bordered()
        .title(" Your Identity ")
        .title_alignment(Alignment::Center)
        .border_style(Style::new().fg(theme::ACCENT));

    frame.render_widget(para.block(block), area);
}

fn render_confirm_revoke(frame: &mut Frame, display: &str) {
    let msg = format!("Revoke access for {display}?");
    let w = (msg.len() as u16 + 8)
        .min(frame.area().width.saturating_sub(4))
        .max(40);
    let area = super::centered_rect(w, 8, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::bordered()
        .title(" Confirm Revoke ")
        .title_alignment(Alignment::Center)
        .border_style(Style::new().fg(theme::ERROR));

    let text = vec![
        Line::from(""),
        Line::from(Span::styled(
            format!(" {msg}"),
            Style::new().fg(theme::ERROR).bold(),
        )),
        Line::from(""),
        Line::from(Span::styled(
            " [y / Enter] revoke   [n / Esc] cancel",
            theme::dim(),
        )),
    ];

    frame.render_widget(
        Paragraph::new(text).block(block).wrap(Wrap { trim: false }),
        area,
    );
}

fn render_message(frame: &mut Frame, msg: &str, color: Color) {
    let max_line = msg.lines().map(|l| l.chars().count()).max().unwrap_or(0);
    let w = (max_line as u16 + 6)
        .min(frame.area().width.saturating_sub(4))
        .max(32);
    let inner_w = w.saturating_sub(2).max(1);

    let mut text = vec![Line::from("")];
    for line in msg.lines() {
        text.push(Line::from(Span::styled(
            format!(" {line}"),
            Style::new().fg(color),
        )));
    }
    text.push(Line::from(""));
    text.push(Line::from(Span::styled(
        " [Enter / Esc] close",
        theme::dim(),
    )));

    let rows = super::wrapped_line_count(&text, inner_w) as u16;
    let para = Paragraph::new(text).wrap(Wrap { trim: false });
    let h = (rows + 2).min(frame.area().height.saturating_sub(2));
    let area = super::centered_rect(w, h, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::bordered().border_style(Style::new().fg(color));
    frame.render_widget(para.block(block), area);
}
