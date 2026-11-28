use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::text::Span;

/// Single-line UTF-8-safe text input with horizontal viewport scrolling.
///
/// Invariant: `byte_cursor` is ALWAYS a valid UTF-8 char boundary in `0..=buf.len()`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TextInput {
    buf: String,
    byte_cursor: usize,
}

impl TextInput {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn as_str(&self) -> &str {
        &self.buf
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn char_len(&self) -> usize {
        self.buf.chars().count()
    }

    #[allow(dead_code)]
    pub fn set(&mut self, s: &str) {
        self.clear();
        self.insert_str(s);
    }

    pub fn clear(&mut self) {
        self.buf.clear();
        self.byte_cursor = 0;
    }

    pub fn take(&mut self) -> String {
        self.byte_cursor = 0;
        std::mem::take(&mut self.buf)
    }

    pub fn insert_char(&mut self, c: char) {
        if c == '\r' || c == '\n' {
            return;
        }
        self.buf.insert(self.byte_cursor, c);
        self.byte_cursor += c.len_utf8();
    }

    /// Insert a string at the cursor, stripping `\r` and `\n` for single-line safety.
    pub fn insert_str(&mut self, s: &str) {
        if s.is_empty() {
            return;
        }
        let cleaned: String = s.chars().filter(|&c| c != '\r' && c != '\n').collect();
        if cleaned.is_empty() {
            return;
        }
        self.buf.insert_str(self.byte_cursor, &cleaned);
        self.byte_cursor += cleaned.len();
    }

    pub fn backspace(&mut self) -> bool {
        if self.byte_cursor == 0 {
            return false;
        }
        let prev = self.prev_char_boundary(self.byte_cursor);
        self.buf.remove(prev);
        self.byte_cursor = prev;
        true
    }

    pub fn delete(&mut self) -> bool {
        if self.byte_cursor >= self.buf.len() {
            return false;
        }
        self.buf.remove(self.byte_cursor);
        true
    }

    pub fn move_left(&mut self) {
        if self.byte_cursor > 0 {
            self.byte_cursor = self.prev_char_boundary(self.byte_cursor);
        }
    }

    pub fn move_right(&mut self) {
        if self.byte_cursor < self.buf.len() {
            self.byte_cursor = self.next_char_boundary(self.byte_cursor);
        }
    }

    pub fn move_home(&mut self) {
        self.byte_cursor = 0;
    }

    pub fn move_end(&mut self) {
        self.byte_cursor = self.buf.len();
    }

    /// Delete the word immediately before the cursor (`Ctrl+W`).
    pub fn delete_word_back(&mut self) {
        if self.byte_cursor == 0 {
            return;
        }
        let mut idx = self.byte_cursor;
        // Skip trailing whitespace before cursor
        while idx > 0 {
            let prev = self.prev_char_boundary(idx);
            let ch = self.buf[prev..idx].chars().next().unwrap();
            if ch.is_whitespace() {
                idx = prev;
            } else {
                break;
            }
        }
        // Skip non-whitespace word characters
        while idx > 0 {
            let prev = self.prev_char_boundary(idx);
            let ch = self.buf[prev..idx].chars().next().unwrap();
            if !ch.is_whitespace() {
                idx = prev;
            } else {
                break;
            }
        }
        self.buf.drain(idx..self.byte_cursor);
        self.byte_cursor = idx;
    }

    /// Handle common single-line editing keys. Returns `true` if handled.
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        match key.code {
            KeyCode::Backspace => {
                self.backspace();
                true
            }
            KeyCode::Delete => {
                self.delete();
                true
            }
            KeyCode::Left => {
                self.move_left();
                true
            }
            KeyCode::Right => {
                self.move_right();
                true
            }
            KeyCode::Home if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.move_home();
                true
            }
            KeyCode::End if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.move_end();
                true
            }
            KeyCode::Char('w') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.delete_word_back();
                true
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.clear();
                true
            }
            KeyCode::Char(c)
                if !key.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
                    || (key.modifiers.contains(KeyModifiers::CONTROL)
                        && key.modifiers.contains(KeyModifiers::ALT)) =>
            {
                self.insert_char(c);
                true
            }
            _ => false,
        }
    }

    /// Compute the horizontally scrolled visible slice and cursor column within `[0, viewport_width - 1]`.
    pub fn visible_window(&self, viewport_width: usize) -> (&str, u16) {
        if viewport_width == 0 {
            return ("", 0);
        }

        let prefix = &self.buf[..self.byte_cursor];
        let prefix_width = display_width(prefix);

        let start_byte = if prefix_width < viewport_width {
            0
        } else {
            // Keep cursor at column <= viewport_width - 1 so it stays inside the viewport.
            let max_before_cursor = viewport_width.saturating_sub(1);
            let mut acc = 0usize;
            let mut start = self.byte_cursor;
            for (idx, ch) in prefix.char_indices().rev() {
                let cw = char_width(ch);
                if acc + cw > max_before_cursor {
                    break;
                }
                acc += cw;
                start = idx;
            }
            start
        };

        let cursor_col = display_width(&self.buf[start_byte..self.byte_cursor]);
        let mut total_w = cursor_col;
        let mut end_byte = self.byte_cursor;
        for (rel_idx, ch) in self.buf[self.byte_cursor..].char_indices() {
            let cw = char_width(ch);
            if total_w + cw > viewport_width {
                break;
            }
            total_w += cw;
            end_byte = self.byte_cursor + rel_idx + ch.len_utf8();
        }

        (&self.buf[start_byte..end_byte], cursor_col as u16)
    }

    /// Like `visible_window`, but masks every character with `mask` (e.g. `'•'`).
    pub fn visible_window_masked(&self, viewport_width: usize, mask: char) -> (String, u16) {
        let mut masked = TextInput::new();
        let total_chars = self.char_len();
        let cursor_chars = self.buf[..self.byte_cursor].chars().count();
        masked.buf = std::iter::repeat_n(mask, total_chars).collect();
        masked.byte_cursor = cursor_chars * mask.len_utf8();
        let (slice, col) = masked.visible_window(viewport_width);
        (slice.to_string(), col)
    }

    fn prev_char_boundary(&self, idx: usize) -> usize {
        self.buf[..idx]
            .char_indices()
            .next_back()
            .map(|(i, _)| i)
            .unwrap_or(0)
    }

    fn next_char_boundary(&self, idx: usize) -> usize {
        self.buf[idx..]
            .chars()
            .next()
            .map(|c| idx + c.len_utf8())
            .unwrap_or(self.buf.len())
    }
}

fn display_width(s: &str) -> usize {
    Span::raw(s).width()
}

fn char_width(c: char) -> usize {
    let mut buf = [0u8; 4];
    let s: &str = c.encode_utf8(&mut buf);
    Span::raw(s).width()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_and_emoji_editing_never_panics() {
        let mut input = TextInput::new();
        for c in "🔥héllo🦀".chars() {
            input.insert_char(c);
        }
        assert_eq!(input.as_str(), "🔥héllo🦀");
        assert_eq!(input.char_len(), 7);

        // Move left past 🦀 and o, insert !
        input.move_left();
        input.move_left();
        input.insert_char('!');
        assert_eq!(input.as_str(), "🔥héll!o🦀");

        // Backspace removes !
        assert!(input.backspace());
        assert_eq!(input.as_str(), "🔥héllo🦀");

        // Delete removes o
        assert!(input.delete());
        assert_eq!(input.as_str(), "🔥héll🦀");

        // Home + Delete removes 🔥
        input.move_home();
        assert!(input.delete());
        assert_eq!(input.as_str(), "héll🦀");

        // End + Backspace removes 🦀
        input.move_end();
        assert!(input.backspace());
        assert_eq!(input.as_str(), "héll");
    }

    #[test]
    fn ctrl_w_and_ctrl_u_and_paste_strip_newlines() {
        let mut input = TextInput::new();
        input.insert_str("hello   world\r\nfoo");
        assert_eq!(input.as_str(), "hello   worldfoo");

        input.delete_word_back();
        assert_eq!(input.as_str(), "hello   ");

        input.delete_word_back();
        assert_eq!(input.as_str(), "");

        input.set("one two");
        input.clear();
        assert!(input.is_empty());
    }

    #[test]
    fn horizontal_scroll_window_keeps_cursor_in_viewport() {
        let mut input = TextInput::new();
        input.set("🔥héllo🦀");
        // Widths: 🔥(2) + h(1) + é(1) + l(1) + l(1) + o(1) + 🦀(2) = 9
        let (vis, col) = input.visible_window(6);
        assert_eq!(vis, "llo🦀");
        assert_eq!(col, 5);
        assert!((col as usize) < 6);

        // Move cursor to home: should show start of string
        input.move_home();
        let (vis, col) = input.visible_window(6);
        assert_eq!(vis, "🔥héll");
        assert_eq!(col, 0);

        // Long 150-char ticket
        let ticket = format!("endpoint{}", "a".repeat(142));
        input.set(&ticket);
        let (vis, col) = input.visible_window(40);
        assert_eq!(vis.len(), 39);
        assert_eq!(col, 39);
    }
}
