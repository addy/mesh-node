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
        Popup::Help => render_help(frame),
        Popup::Identity => render_identity(frame, app),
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

fn render_members(frame: &mut Frame, app: &App) {
    let w = 60u16.min(frame.area().width.saturating_sub(2));
    let h = (app.members.len() as u16 + 6).min(frame.area().height.saturating_sub(4));
    let area = super::centered_rect(w, h, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::bordered()
        .title(" Members ")
        .title_alignment(Alignment::Center)
        .border_style(Style::new().fg(theme::ACCENT));

    let mut items = vec![ListItem::new(Line::from(vec![
        Span::styled("* ", Style::new().fg(theme::SELF_MSG)),
        Span::styled(&app.our_nick, Style::new().fg(theme::SELF_MSG).bold()),
        Span::styled(
            format!("  {}", crypto::to_hex(&app.our_pub_key[..4])),
            theme::dim(),
        ),
    ]))];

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
        items.push(ListItem::new(Line::from(vec![
            Span::styled("  ", Style::default()),
            Span::styled(nick, Style::new().fg(color).bold()),
            Span::styled(
                format!("  {}", crypto::to_hex(&m.pub_key[..4])),
                theme::dim(),
            ),
            Span::styled(badge, badge_style),
        ])));
    }

    items.push(ListItem::new(""));
    items.push(ListItem::new(Span::styled(
        " [Enter / Esc] close",
        theme::dim(),
    )));

    let list = List::new(items).block(block);
    frame.render_widget(list, area);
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
    let w = 66u16.min(frame.area().width.saturating_sub(2));
    let h = 31u16.min(frame.area().height.saturating_sub(2));
    let area = super::centered_rect(w, h, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::bordered()
        .title(" Help ")
        .title_alignment(Alignment::Center)
        .border_style(Style::new().fg(theme::ACCENT));

    let text = vec![
        Line::from(vec![
            Span::styled(" /dm <n|hex> <m> ", Style::new().fg(theme::FG).bold()),
            Span::styled("Direct message (nick or hex prefix)", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /invite-link    ", Style::new().fg(theme::FG).bold()),
            Span::styled("[uses] [ttl_min] [--no-relay-token]", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /invite [key]   ", Style::new().fg(theme::FG).bold()),
            Span::styled("Invite by 64-char hex pub key", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /approve <n|hex>", Style::new().fg(theme::FG).bold()),
            Span::styled(" Approve a pending join request", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /deny <n|hex>   ", Style::new().fg(theme::FG).bold()),
            Span::styled("Deny & mute a join request (10m)", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /revoke <n|hex> ", Style::new().fg(theme::FG).bold()),
            Span::styled("Revoke a member (with confirmation)", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /seed add|list|remove ", Style::new().fg(theme::FG).bold()),
            Span::styled("Manage bootstrap seeds live", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /reconnect      ", Style::new().fg(theme::FG).bold()),
            Span::styled("Reset backoffs & redial seeds now", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /nick <name>    ", Style::new().fg(theme::FG).bold()),
            Span::styled("Change your nickname", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /members  /me   ", Style::new().fg(theme::FG).bold()),
            Span::styled("Show members / identity & ticket", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /ticket  /clear ", Style::new().fg(theme::FG).bold()),
            Span::styled("Copy ticket / clear chat window", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /diag  /status  ", Style::new().fg(theme::FG).bold()),
            Span::styled("Show network, relay & path diagnostics", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /help  /quit    ", Style::new().fg(theme::FG).bold()),
            Span::styled("Show help / exit (//text for literal /)", theme::dim()),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(" F1 / Alt+H      ", Style::new().fg(theme::FG).bold()),
            Span::styled("Help popup", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" F2 / Alt+M      ", Style::new().fg(theme::FG).bold()),
            Span::styled("Member list", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" F3 / Alt+E      ", Style::new().fg(theme::FG).bold()),
            Span::styled("Your identity, ticket & invite link", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" F4 / Alt+I      ", Style::new().fg(theme::FG).bold()),
            Span::styled("Invite popup", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" F5 / Alt+K      ", Style::new().fg(theme::FG).bold()),
            Span::styled("Pending join requests (knocks)", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" F6 / Alt+D      ", Style::new().fg(theme::FG).bold()),
            Span::styled("Network & path diagnostics (/diag)", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" PgUp/PgDn       ", Style::new().fg(theme::FG).bold()),
            Span::styled("Scroll page (Alt+Up/Dn: 1 line)", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" Ctrl+Home/End   ", Style::new().fg(theme::FG).bold()),
            Span::styled("Jump to top / bottom", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" Ctrl+W / Ctrl+U ", Style::new().fg(theme::FG).bold()),
            Span::styled("Delete word / clear input", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" Ctrl+C          ", Style::new().fg(theme::FG).bold()),
            Span::styled("Quit", theme::dim()),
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
