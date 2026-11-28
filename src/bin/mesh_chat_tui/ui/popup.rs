use mesh_node::crypto;
use ratatui::prelude::*;
use ratatui::widgets::{Block, Clear, List, ListItem, Paragraph, Wrap};

use crate::app::{App, Popup};

use super::theme;

pub fn render(frame: &mut Frame, popup: &Popup, app: &App) {
    match popup {
        Popup::Invite => render_invite(frame, app),
        Popup::Members => render_members(frame, app),
        Popup::Help => render_help(frame),
        Popup::Identity => render_identity(frame, app),
        Popup::Confirm(msg) => render_message(frame, msg, theme::ACCENT),
        Popup::Error(msg) => render_message(frame, msg, theme::ERROR),
    }
}

fn render_invite(frame: &mut Frame, app: &App) {
    let area = super::centered_rect(60, 10, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::bordered()
        .title(" Invite ")
        .title_alignment(Alignment::Center)
        .border_style(Style::new().fg(theme::ACCENT));

    let text = vec![
        Line::from(""),
        Line::from(Span::styled(
            " Paste the invitee's public key (64 hex chars):",
            Style::new().fg(theme::FG),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(" > ", theme::accent()),
            Span::raw(&app.popup_input),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            " [Enter] invite  [Esc] cancel",
            theme::dim(),
        )),
    ];

    frame.render_widget(Paragraph::new(text).block(block), area);

    let cursor_x = area.x + 4 + app.popup_input.len() as u16;
    let cursor_y = area.y + 4;
    if cursor_x < area.right() {
        frame.set_cursor_position(Position::new(cursor_x, cursor_y));
    }
}

fn render_members(frame: &mut Frame, app: &App) {
    let h = (app.members.len() as u16 + 6).min(frame.area().height.saturating_sub(4));
    let area = super::centered_rect(50, h, frame.area());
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
        let nick = m.nick.as_deref().unwrap_or("?");
        let color = theme::nick_color(&m.pub_key);
        items.push(ListItem::new(Line::from(vec![
            Span::styled("  ", Style::default()),
            Span::styled(nick, Style::new().fg(color).bold()),
            Span::styled(
                format!("  {}", crypto::to_hex(&m.pub_key[..4])),
                theme::dim(),
            ),
        ])));
    }

    items.push(ListItem::new(""));
    items.push(ListItem::new(Span::styled("[Esc] close", theme::dim())));

    let list = List::new(items).block(block);
    frame.render_widget(list, area);
}

fn render_help(frame: &mut Frame) {
    let area = super::centered_rect(48, 16, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::bordered()
        .title(" Help ")
        .title_alignment(Alignment::Center)
        .border_style(Style::new().fg(theme::ACCENT));

    let text = vec![
        Line::from(""),
        Line::from(vec![
            Span::styled(" Enter       ", Style::new().fg(theme::FG).bold()),
            Span::styled("Send message", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /dm <n> <m> ", Style::new().fg(theme::FG).bold()),
            Span::styled("Direct message", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /invite <k> ", Style::new().fg(theme::FG).bold()),
            Span::styled("Invite by pub key", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" /revoke <k> ", Style::new().fg(theme::FG).bold()),
            Span::styled("Revoke a pub key", theme::dim()),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(" Ctrl+I      ", Style::new().fg(theme::FG).bold()),
            Span::styled("Invite popup", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" Ctrl+M      ", Style::new().fg(theme::FG).bold()),
            Span::styled("Member list", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" Ctrl+E      ", Style::new().fg(theme::FG).bold()),
            Span::styled("Your identity", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" PgUp/PgDn   ", Style::new().fg(theme::FG).bold()),
            Span::styled("Scroll messages", theme::dim()),
        ]),
        Line::from(vec![
            Span::styled(" Ctrl+C      ", Style::new().fg(theme::FG).bold()),
            Span::styled("Quit", theme::dim()),
        ]),
        Line::from(""),
        Line::from(Span::styled(" [Esc] close", theme::dim())),
    ];

    frame.render_widget(
        Paragraph::new(text).block(block).wrap(Wrap { trim: false }),
        area,
    );
}

fn render_identity(frame: &mut Frame, app: &App) {
    let area = super::centered_rect(52, 11, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::bordered()
        .title(" Your Identity ")
        .title_alignment(Alignment::Center)
        .border_style(Style::new().fg(theme::ACCENT));

    let hex = crypto::to_hex(&app.our_pub_key);

    let text = vec![
        Line::from(""),
        Line::from(vec![
            Span::styled(" Nick:    ", theme::dim()),
            Span::styled(&app.our_nick, Style::new().fg(theme::SELF_MSG).bold()),
        ]),
        Line::from(vec![
            Span::styled(" Pub Key: ", theme::dim()),
            Span::styled(&hex[..32], Style::new().fg(theme::FG)),
        ]),
        Line::from(vec![
            Span::styled("          ", theme::dim()),
            Span::styled(&hex[32..], Style::new().fg(theme::FG)),
        ]),
        Line::from(vec![
            Span::styled(" Relay:   ", theme::dim()),
            Span::styled(&app.relay_label, Style::new().fg(theme::FG)),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            " Share your pub key for others to invite you.",
            Style::new().fg(theme::DIM),
        )),
        Line::from(""),
        Line::from(Span::styled(" [Esc] close", theme::dim())),
    ];

    frame.render_widget(Paragraph::new(text).block(block), area);
}

fn render_message(frame: &mut Frame, msg: &str, color: Color) {
    let w = (msg.len() as u16 + 6).min(frame.area().width.saturating_sub(4)).max(30);
    // Long messages (e.g. config errors) wrap instead of being cut off.
    let text_w = w.saturating_sub(3).max(1) as usize;
    let rows = msg.chars().count().div_ceil(text_w) as u16;
    let area = super::centered_rect(w, rows + 4, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::bordered().border_style(Style::new().fg(color));
    let text = vec![
        Line::from(""),
        Line::from(Span::styled(format!(" {msg}"), Style::new().fg(color))),
        Line::from(""),
    ];

    frame.render_widget(Paragraph::new(text).block(block).wrap(Wrap { trim: false }), area);
}
