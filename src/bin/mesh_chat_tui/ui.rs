pub mod chat;
pub mod input;
pub mod popup;
pub mod setup;
pub mod theme;

use ratatui::layout::Rect;
use ratatui::text::{Line, Span};

pub fn centered_rect(width: u16, height: u16, area: Rect) -> Rect {
    let x = area.x + area.width.saturating_sub(width) / 2;
    let y = area.y + area.height.saturating_sub(height) / 2;
    Rect::new(x, y, width.min(area.width), height.min(area.height))
}

/// Compute the visual row count for `lines` wrapped at `max_width` (matching
/// ratatui's `Wrap { trim: false }` word-wrap behavior using display widths).
pub fn wrapped_line_count(lines: &[Line<'_>], max_width: u16) -> usize {
    let max_w = max_width as usize;
    if max_w == 0 {
        return 0;
    }

    let mut total = 0usize;
    for line in lines {
        let mut full = String::new();
        for span in &line.spans {
            full.push_str(span.content.as_ref());
        }
        if full.is_empty() {
            total += 1;
            continue;
        }

        let mut rows = 1usize;
        let mut col = 0usize;
        let mut chars = full.char_indices().peekable();
        while let Some(&(start, first_ch)) = chars.peek() {
            let is_ws = first_ch.is_whitespace();
            let mut end = start;
            while let Some(&(idx, ch)) = chars.peek() {
                if ch.is_whitespace() != is_ws {
                    break;
                }
                end = idx + ch.len_utf8();
                chars.next();
            }
            let token = &full[start..end];
            let tw = Span::raw(token).width();
            if col + tw <= max_w {
                col += tw;
            } else if !is_ws && tw <= max_w {
                rows += 1;
                col = tw;
            } else {
                if !is_ws && col > 0 {
                    rows += 1;
                    col = 0;
                }
                for ch in token.chars() {
                    let mut buf = [0u8; 4];
                    let s: &str = ch.encode_utf8(&mut buf);
                    let cw = Span::raw(s).width();
                    if col + cw > max_w && col > 0 {
                        rows += 1;
                        col = cw;
                    } else {
                        col += cw;
                    }
                }
            }
        }
        total += rows;
    }
    total
}
