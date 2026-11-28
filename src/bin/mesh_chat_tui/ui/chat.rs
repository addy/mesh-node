use ratatui::prelude::*;
use ratatui::widgets::{Block, List, ListItem, Paragraph, Scrollbar, ScrollbarOrientation, Wrap};

use crate::app::{App, ChatMsg};

use super::theme;

pub fn render(frame: &mut Frame, app: &App) {
    let [main_area, status_bar] =
        Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(frame.area());

    let [chat_area, sidebar] =
        Layout::horizontal([Constraint::Min(0), Constraint::Length(22)]).areas(main_area);

    let [messages_area, input_area] =
        Layout::vertical([Constraint::Min(0), Constraint::Length(3)]).areas(chat_area);

    render_messages(frame, app, messages_area);
    render_input(frame, app, input_area);
    render_sidebar(frame, app, sidebar);
    render_status(frame, app, status_bar);
}

fn render_messages(frame: &mut Frame, app: &App, area: Rect) {
    let block = Block::bordered()
        .title(" mesh-chat ")
        .title_alignment(Alignment::Center)
        .border_style(theme::border_style());

    let inner = block.inner(area);
    let visible_height = inner.height as usize;

    let lines: Vec<Line> = app.messages.iter().map(msg_to_line).collect();
    let total = lines.len();

    let scroll = if app.auto_scroll {
        total.saturating_sub(visible_height)
    } else {
        total
            .saturating_sub(visible_height)
            .saturating_sub(app.scroll_offset)
    };

    let paragraph = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false })
        .scroll((scroll as u16, 0));

    frame.render_widget(paragraph, area);

    if total > visible_height {
        let mut scrollbar_state = ratatui::widgets::ScrollbarState::new(total)
            .position(scroll)
            .viewport_content_length(visible_height);
        frame.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight),
            area,
            &mut scrollbar_state,
        );
    }
}

fn render_input(frame: &mut Frame, app: &App, area: Rect) {
    let block = Block::bordered().border_style(theme::border_style());
    let inner = block.inner(area);

    let prompt = Span::styled("> ", theme::accent());
    let text = Span::raw(&app.input);
    let paragraph = Paragraph::new(Line::from(vec![prompt, text])).block(block);

    frame.render_widget(paragraph, area);

    // Show cursor
    let cursor_x = inner.x + 2 + app.cursor_pos as u16;
    if cursor_x < inner.right() {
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
        let nick = m.nick.as_deref().unwrap_or("?");
        let color = theme::nick_color(&m.pub_key);
        items.push(ListItem::new(Line::from(vec![
            Span::styled("  ", Style::default()),
            Span::styled(nick, Style::new().fg(color)),
        ])));
    }

    let list = List::new(items).block(block);
    frame.render_widget(list, area);
}

fn render_status(frame: &mut Frame, app: &App, area: Rect) {
    let mut spans = vec![
        Span::styled(
            format!(" {} online", app.members.len() + 1),
            Style::new().fg(theme::ACCENT),
        ),
        Span::styled(" | ", theme::dim()),
        Span::styled("^I", Style::new().fg(theme::FG).bold()),
        Span::styled(" invite ", theme::dim()),
        Span::styled("^M", Style::new().fg(theme::FG).bold()),
        Span::styled(" members ", theme::dim()),
        Span::styled("^H", Style::new().fg(theme::FG).bold()),
        Span::styled(" help ", theme::dim()),
        Span::styled(" | relay: ", theme::dim()),
        Span::styled(&app.relay_label, Style::new().fg(theme::FG)),
    ];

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
        spans.push(Span::styled("[DM] ", Style::new().fg(theme::DM_COLOR).bold()));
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
    use crate::app::{App, Popup};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn screen(app: &App, width: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, 30)).unwrap();
        terminal
            .draw(|f| {
                super::render(f, app);
                if let Some(ref popup) = app.popup {
                    super::super::popup::render(f, popup, app);
                }
            })
            .unwrap();
        terminal.backend().buffer().content().iter().map(|c| c.symbol()).collect()
    }

    #[test]
    fn status_bar_and_identity_show_relay() {
        let mut app = App::new();
        app.relay_label = "https://relay.example.com/".into();
        assert!(screen(&app, 160).contains("relay: https://relay.example.com/"));
        app.popup = Some(Popup::Identity);
        assert!(screen(&app, 160).contains("Relay:   https://relay.example.com/"));
    }

    #[test]
    fn long_error_popup_wraps_instead_of_truncating() {
        let mut app = App::new();
        let msg = "Invalid config (line 3: invalid auth_token value). The file was not changed; fix it and restart. END";
        app.popup = Some(Popup::Error(msg.into()));
        let text = screen(&app, 60);
        assert!(text.contains("END"), "the end of a long error must be visible");
    }
}
