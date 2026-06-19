use mesh_node::crypto;
use ratatui::prelude::*;
use ratatui::widgets::{Block, Clear, Paragraph, Wrap};

use super::theme;

pub fn render(frame: &mut Frame, pub_key: &[u8; 32], step: u8, input: &str, cursor: usize) {
    // Dim background
    frame.render_widget(
        Paragraph::new("").style(Style::new().bg(theme::BG)),
        frame.area(),
    );

    let w = 52u16.min(frame.area().width.saturating_sub(4));
    let h = 16u16.min(frame.area().height.saturating_sub(2));
    let area = super::centered_rect(w, h, frame.area());

    frame.render_widget(Clear, area);

    let hex = crypto::to_hex(pub_key);
    let short = &hex[..16];

    let text = if step == 0 {
        vec![
            Line::from(""),
            Line::from(Span::styled(
                " Your identity has been created.",
                Style::new().fg(theme::FG),
            )),
            Line::from(""),
            Line::from(vec![
                Span::styled(" Public Key: ", Style::new().fg(theme::DIM)),
                Span::styled(format!("{short}..."), theme::accent()),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                " Choose a nickname:",
                Style::new().fg(theme::FG),
            )),
            Line::from(vec![
                Span::styled(" > ", theme::accent()),
                Span::raw(input),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                " [Enter] to continue",
                Style::new().fg(theme::DIM),
            )),
        ]
    } else {
        vec![
            Line::from(""),
            Line::from(Span::styled(
                " Seed peer (or Enter to start new network):",
                Style::new().fg(theme::FG),
            )),
            Line::from(""),
            Line::from(Span::styled(
                " paste a node ticket (endpoint…) or NodeId",
                Style::new().fg(theme::DIM),
            )),
            Line::from(""),
            Line::from(vec![
                Span::styled(" > ", theme::accent()),
                Span::raw(input),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                " [Enter] to continue",
                Style::new().fg(theme::DIM),
            )),
        ]
    };

    let block = Block::bordered()
        .title(" mesh-chat ")
        .title_alignment(Alignment::Center)
        .border_style(theme::border_style());

    let paragraph = Paragraph::new(text)
        .block(block)
        .wrap(Wrap { trim: false });

    frame.render_widget(paragraph, area);

    // Cursor
    let cursor_y = area.y + if step == 0 { 7 } else { 6 };
    let cursor_x = area.x + 4 + cursor as u16;
    if cursor_x < area.right() && cursor_y < area.bottom() {
        frame.set_cursor_position(Position::new(cursor_x, cursor_y));
    }
}
