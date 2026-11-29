use mesh_node::crypto;
use ratatui::prelude::*;
use ratatui::widgets::{Block, Clear, Paragraph, Wrap};

use super::input::TextInput;
use super::theme;

/// What the input line shows: the relay token step is masked.
#[allow(dead_code)]
pub fn display_input(step: u8, input: &str) -> String {
    if step == 3 {
        "•".repeat(input.chars().count())
    } else {
        input.to_string()
    }
}

pub fn render(
    frame: &mut Frame,
    pub_key: &[u8; 32],
    step: u8,
    input: &TextInput,
    hint: Option<&str>,
    error: Option<&str>,
) {
    // Dim background
    frame.render_widget(
        Paragraph::new("").style(Style::new().bg(theme::BG)),
        frame.area(),
    );

    let w = 84u16.min(frame.area().width.saturating_sub(2));
    let h = 18u16.min(frame.area().height.saturating_sub(2));
    let area = super::centered_rect(w, h, frame.area());

    frame.render_widget(Clear, area);

    let block = Block::bordered()
        .title(" mesh-chat ")
        .title_alignment(Alignment::Center)
        .border_style(theme::border_style());

    let inner = block.inner(area);
    // Account for " > " prefix (3 cols) plus 1 col right margin
    let viewport_w = inner.width.saturating_sub(4) as usize;
    let (visible_text, cursor_col) = if step == 3 {
        input.visible_window_masked(viewport_w, '•')
    } else {
        let (s, c) = input.visible_window(viewport_w);
        (s.to_string(), c)
    };

    let hex = crypto::to_hex(pub_key);
    let short = &hex[..16];

    let (mut text, input_line_idx) = if step == 0 {
        (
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
                    Span::raw(visible_text),
                ]),
                Line::from(""),
                Line::from(Span::styled(
                    " [Enter] to continue",
                    Style::new().fg(theme::DIM),
                )),
            ],
            6usize,
        )
    } else if step == 2 || step == 3 {
        let (prompt, hint_line) = if step == 2 {
            let h = match hint {
                Some(h) => Line::from(Span::styled(
                    format!(" {h}"),
                    Style::new().fg(theme::SYSTEM_MSG),
                )),
                None => Line::from(Span::styled(
                    " e.g. https://relay.example.com",
                    Style::new().fg(theme::DIM),
                )),
            };
            (" Relay URL (Enter = n0 public relays):", h)
        } else {
            (
                " Relay token (Enter = none):",
                Line::from(Span::styled(
                    " env MESH_RELAY_TOKEN overrides it",
                    Style::new().fg(theme::DIM),
                )),
            )
        };
        (
            vec![
                Line::from(""),
                Line::from(Span::styled(prompt, Style::new().fg(theme::FG))),
                Line::from(""),
                hint_line,
                Line::from(""),
                Line::from(vec![
                    Span::styled(" > ", theme::accent()),
                    Span::raw(visible_text),
                ]),
                Line::from(""),
                Line::from(Span::styled(
                    " [Enter] continue  [Esc] back",
                    Style::new().fg(theme::DIM),
                )),
            ],
            5usize,
        )
    } else {
        (
            vec![
                Line::from(""),
                Line::from(Span::styled(
                    " Paste invite link (mesh-invite://...), node ticket, or Enter for new network:",
                    Style::new().fg(theme::FG),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    " invite links auto-configure relay & discovery in one step",
                    Style::new().fg(theme::DIM),
                )),
                Line::from(""),
                Line::from(vec![
                    Span::styled(" > ", theme::accent()),
                    Span::raw(visible_text),
                ]),
                Line::from(""),
                Line::from(Span::styled(
                    " [Enter] continue  [Esc] back",
                    Style::new().fg(theme::DIM),
                )),
            ],
            5usize,
        )
    };

    if let Some(err) = error {
        text.push(Line::from(""));
        text.push(Line::from(Span::styled(
            format!(" {err}"),
            Style::new().fg(theme::ERROR),
        )));
    }

    let cursor_row_offset = super::wrapped_line_count(&text[..input_line_idx], inner.width) as u16;

    let paragraph = Paragraph::new(text)
        .block(block)
        .wrap(Wrap { trim: false });

    frame.render_widget(paragraph, area);

    // Cursor
    let cursor_y = inner.y + cursor_row_offset;
    let cursor_x = inner.x + 3 + cursor_col;
    if cursor_x < inner.right() && cursor_y < inner.bottom() {
        frame.set_cursor_position(Position::new(cursor_x, cursor_y));
    }
}

#[cfg(test)]
mod tests {
    use super::{display_input, render};
    use crate::ui::input::TextInput;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn draw(step: u8, input_str: &str, hint: Option<&str>, error: Option<&str>) -> String {
        let mut input = TextInput::new();
        input.set(input_str);
        let mut terminal = Terminal::new(TestBackend::new(90, 24)).unwrap();
        terminal
            .draw(|f| render(f, &[1u8; 32], step, &input, hint, error))
            .unwrap();
        let buf = terminal.backend().buffer();
        buf.content().iter().map(|c| c.symbol()).collect()
    }

    #[test]
    fn relay_steps_render_prompts_and_mask_token() {
        let screen = draw(
            2,
            "https://relay.example.com",
            Some("Seed uses custom relay https://relay.example.com"),
            Some("Config error: bad"),
        );
        assert!(
            screen.contains("Relay URL (Enter = n0 public relays)"),
            "{screen}"
        );
        assert!(screen.contains("https://relay.example.com"));
        assert!(screen.contains("Seed uses custom relay"));
        assert!(screen.contains("Config error: bad"));

        let screen = draw(3, "s3cret", None, None);
        assert!(screen.contains("Relay token (Enter = none)"), "{screen}");
        assert!(!screen.contains("s3cret"), "token must be masked");
        assert!(screen.contains("••••••"));
    }

    #[test]
    fn step_one_mentions_invite_link() {
        let screen = draw(1, "", None, None);
        assert!(screen.contains("mesh-invite://"), "{screen}");
    }

    #[test]
    fn token_step_is_masked() {
        assert_eq!(display_input(3, "s3cret"), "••••••");
        assert_eq!(
            display_input(2, "https://r.example.com"),
            "https://r.example.com"
        );
    }
}
