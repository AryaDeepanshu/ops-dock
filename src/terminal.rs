use std::collections::HashMap;
use std::num::NonZeroU16;
use std::sync::Arc;

use fontdue::{Font, FontSettings};
use slint::{Image, Rgba8Pixel, SharedPixelBuffer};

/// Retain up to 1,000,000 lines per session (allocated lazily as output grows).
const SESSION_SCROLLBACK_CAPACITY: usize = 1_000_000;

#[derive(Clone)]
pub struct TerminalFont {
    font: Arc<Font>,
    font_px: f32,
    pub cell_w: usize,
    pub cell_h: usize,
    baseline: i32,
    cache: HashMap<char, CachedGlyph>,
}

#[derive(Clone)]
struct CachedGlyph {
    width: usize,
    height: usize,
    xmin: i32,
    ymin: i32,
    bitmap: Vec<u8>,
}

impl TerminalFont {
    pub fn load(font_px: f32) -> Self {
        let candidates = [
            "/System/Library/Fonts/SFNSMono.ttf",
            "/System/Library/Fonts/Supplemental/Andale Mono.ttf",
            "/System/Library/Fonts/Supplemental/Courier New.ttf",
            "/System/Library/Fonts/Monaco.ttf",
            "/System/Library/Fonts/Menlo.ttc",
        ];

        let mut loaded = None;
        for path in candidates {
            if let Ok(bytes) = std::fs::read(path) {
                if let Ok(f) = Font::from_bytes(bytes, FontSettings::default()) {
                    loaded = Some(f);
                    break;
                }
            }
        }
        let font = Arc::new(loaded.expect("No system monospace font found on macOS"));

        let metrics = font.metrics('M', font_px);
        let cell_w = (metrics.advance_width.ceil() as usize).max(7);
        let line_metrics = font.horizontal_line_metrics(font_px);
        let (ascent, descent, line_gap) = match line_metrics {
            Some(lm) => (lm.ascent, lm.descent, lm.line_gap),
            None => (font_px * 0.8, -font_px * 0.2, font_px * 0.15),
        };
        let cell_h = ((ascent - descent + line_gap).ceil() as usize).max(14);
        let baseline = ascent.ceil() as i32;

        Self {
            font,
            font_px,
            cell_w,
            cell_h,
            baseline,
            cache: HashMap::with_capacity(256),
        }
    }

    fn glyph(&mut self, ch: char) -> &CachedGlyph {
        if !self.cache.contains_key(&ch) {
            let (m, bitmap) = self.font.rasterize(ch, self.font_px);
            self.cache.insert(
                ch,
                CachedGlyph {
                    width: m.width,
                    height: m.height,
                    xmin: m.xmin,
                    ymin: m.ymin,
                    bitmap,
                },
            );
        }
        &self.cache[&ch]
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TermConnState {
    Connecting,
    Connected,
    Failed,
}

pub struct TerminalTabState {
    pub server_id: String,
    pub label: String,
    pub parser: vt100::Parser,
    #[allow(dead_code)]
    pub raw_transcript: Vec<u8>,
    pending_esc: Vec<u8>,
    pub conn_state: TermConnState,
    pub status_message: String,
    pub cols: u16,
    pub rows: u16,
    pub scroll_offset: usize,
    pub selection: Option<((u16, u16), (u16, u16))>,
    pub search_query: String,
    /// Matches stored as (global_line_index_from_oldest_scrollback, char_col)
    pub search_matches: Vec<(usize, usize)>,
    pub active_match_idx: usize,
    pub dirty: bool,
}

impl TerminalTabState {
    pub fn new(server_id: String, label: String) -> Self {
        let rows = NonZeroU16::new(32).unwrap();
        let cols = NonZeroU16::new(110).unwrap();
        let mut parser = vt100::Parser::new(rows, cols, SESSION_SCROLLBACK_CAPACITY);
        let init_msg = b"\x1b[33mConnecting...\x1b[0m\r\n";
        parser.process(init_msg);
        Self {
            server_id,
            label,
            parser,
            raw_transcript: init_msg.to_vec(),
            pending_esc: Vec::new(),
            conn_state: TermConnState::Connecting,
            status_message: "Connecting...".to_string(),
            cols: 110,
            rows: 32,
            scroll_offset: 0,
            selection: None,
            search_query: String::new(),
            search_matches: Vec::new(),
            active_match_idx: 0,
            dirty: true,
        }
    }

    /// Process incoming SSH bytes while ensuring older terminal output is NEVER
    /// wiped by `CSI 3 J` (erase scrollback) or primary-screen `CSI 2 J` (`clear`).
    pub fn process_bytes(&mut self, bytes: &[u8]) {
        self.raw_transcript.extend_from_slice(bytes);

        let mut combined = if self.pending_esc.is_empty() {
            bytes.to_vec()
        } else {
            let mut v = std::mem::take(&mut self.pending_esc);
            v.extend_from_slice(bytes);
            v
        };

        // Hold trailing incomplete CSI sequence if it could be `\x1b[2J` or `\x1b[3J`
        for suffix in [&b"\x1b"[..], b"\x1b[", b"\x1b[2", b"\x1b[3"] {
            if combined.ends_with(suffix) {
                let keep = combined.len() - suffix.len();
                self.pending_esc = combined.split_off(keep);
                break;
            }
        }

        // Feed slices, stripping `\x1b[3J` and converting primary-screen `\x1b[2J`
        // into newlines so prior lines scroll cleanly into scrollback instead of vanishing.
        let mut i = 0;
        let mut chunk_start = 0;
        while i < combined.len() {
            if i + 4 <= combined.len() && combined[i] == 0x1b && combined[i + 1] == b'[' && combined[i + 3] == b'J' {
                if combined[i + 2] == b'3' {
                    if i > chunk_start {
                        self.parser.process(&combined[chunk_start..i]);
                    }
                    i += 4;
                    chunk_start = i;
                    continue;
                } else if combined[i + 2] == b'2' {
                    if i > chunk_start {
                        self.parser.process(&combined[chunk_start..i]);
                    }
                    if !self.parser.screen().alternate_screen() {
                        self.push_viewport_to_scrollback();
                    } else {
                        self.parser.process(b"\x1b[2J");
                    }
                    i += 4;
                    chunk_start = i;
                    continue;
                }
            }
            i += 1;
        }
        if chunk_start < combined.len() {
            self.parser.process(&combined[chunk_start..]);
        }

        let max_sb = self.parser.screen().scrollback_len();
        if self.scroll_offset > max_sb {
            self.scroll_offset = max_sb;
        }
        if self.scroll_offset > 0 {
            self.parser.screen_mut().set_scrollback(self.scroll_offset);
        }
        self.dirty = true;
    }

    /// Push all currently visible primary-screen lines up into scrollback so nothing is lost.
    fn push_viewport_to_scrollback(&mut self) {
        let rows = self.rows as usize;
        // Move to bottom of viewport and emit `rows` newlines, then home cursor.
        let mut seq = Vec::with_capacity(rows * 2 + 12);
        seq.extend_from_slice(format!("\x1b[{};1H", self.rows).as_bytes());
        for _ in 0..rows {
            seq.extend_from_slice(b"\r\n");
        }
        seq.extend_from_slice(b"\x1b[H");
        self.parser.process(&seq);
    }

    pub fn resize_px(&mut self, width_px: f32, height_px: f32, font: &TerminalFont, scale: f32) -> Option<(u16, u16)> {
        if width_px <= 20.0 || height_px <= 20.0 {
            return None;
        }
        let phys_w = (width_px * scale).max(1.0) as usize;
        let phys_h = (height_px * scale).max(1.0) as usize;
        let new_cols = (phys_w / font.cell_w).clamp(20, 400) as u16;
        let new_rows = (phys_h / font.cell_h).clamp(5, 200) as u16;
        if new_cols != self.cols || new_rows != self.rows {
            self.cols = new_cols;
            self.rows = new_rows;
            if let (Some(r), Some(c)) = (NonZeroU16::new(new_rows), NonZeroU16::new(new_cols)) {
                self.parser.set_size(r, c);
            }
            self.scroll_offset = self.parser.screen().scrollback();
            self.dirty = true;
            return Some((new_cols, new_rows));
        }
        None
    }

    /// Visual clear: scrolls current viewport into scrollback so older session output NEVER vanishes.
    pub fn clear_viewport_preserving_history(&mut self) {
        if !self.parser.screen().alternate_screen() {
            self.push_viewport_to_scrollback();
        }
        self.scroll_offset = 0;
        self.parser.screen_mut().set_scrollback(0);
        self.selection = None;
        self.dirty = true;
    }

    pub fn scrollback_len(&self) -> usize {
        self.parser.screen().scrollback_len()
    }

    pub fn jump_to_bottom(&mut self) {
        if self.scroll_offset != 0 {
            self.scroll_offset = 0;
            self.parser.screen_mut().set_scrollback(0);
            self.dirty = true;
        }
    }

    pub fn scroll_by(&mut self, delta_lines: isize) {
        let max_sb = self.parser.screen().scrollback_len();
        let next = if delta_lines > 0 {
            self.scroll_offset.saturating_add(delta_lines as usize).min(max_sb)
        } else {
            self.scroll_offset.saturating_sub((-delta_lines) as usize)
        };
        if next != self.scroll_offset {
            self.scroll_offset = next;
            self.parser.screen_mut().set_scrollback(next);
            self.dirty = true;
        }
    }

    /// Extract all lines from oldest scrollback through the live screen as plain text.
    pub fn export_full_text(&mut self) -> String {
        let saved_offset = self.scroll_offset;
        let max_sb = self.parser.screen().scrollback_len();
        let rows = self.rows as usize;
        let cols = self.cols;
        let total_lines = max_sb + rows;
        let mut lines: Vec<String> = Vec::with_capacity(total_lines);

        // Read in viewport-sized pages from oldest scrollback (`offset = max_sb`) down to `0`
        let mut cursor_top = 0usize;
        while cursor_top < total_lines {
            let offset = max_sb.saturating_sub(cursor_top);
            self.parser.screen_mut().set_scrollback(offset);
            let page_rows: Vec<String> = self
                .parser
                .screen()
                .rows(0, cols)
                .collect();
            let skip = if cursor_top > max_sb { cursor_top - max_sb } else { 0 };
            for r in page_rows.into_iter().skip(skip) {
                lines.push(r.trim_end().to_string());
                cursor_top += 1;
                if cursor_top >= total_lines {
                    break;
                }
            }
        }

        // Restore user's scroll position
        self.parser.screen_mut().set_scrollback(saved_offset);

        while lines.last().is_some_and(|l| l.is_empty()) {
            lines.pop();
        }
        lines.join("\n")
    }

    pub fn update_search(&mut self, query: &str) {
        self.search_query = query.to_string();
        self.search_matches.clear();
        self.active_match_idx = 0;
        if query.is_empty() {
            self.dirty = true;
            return;
        }

        let saved_offset = self.scroll_offset;
        let max_sb = self.parser.screen().scrollback_len();
        let rows = self.rows as usize;
        let cols = self.cols;
        let total_lines = max_sb + rows;
        let q_lower = query.to_lowercase();

        let mut cursor_top = 0usize;
        while cursor_top < total_lines {
            let offset = max_sb.saturating_sub(cursor_top);
            self.parser.screen_mut().set_scrollback(offset);
            let page_rows: Vec<String> = self.parser.screen().rows(0, cols).collect();
            let skip = if cursor_top > max_sb { cursor_top - max_sb } else { 0 };
            for line in page_rows.into_iter().skip(skip) {
                let lower = line.to_lowercase();
                let mut start = 0;
                while let Some(pos) = lower[start..].find(&q_lower) {
                    let char_col = lower[..start + pos].chars().count();
                    self.search_matches.push((cursor_top, char_col));
                    start += pos + q_lower.len().max(1);
                }
                cursor_top += 1;
                if cursor_top >= total_lines {
                    break;
                }
            }
        }

        self.parser.screen_mut().set_scrollback(saved_offset);
        if !self.search_matches.is_empty() {
            // Jump to the latest (most recent) match first
            self.active_match_idx = self.search_matches.len() - 1;
            self.scroll_to_active_match();
        }
        self.dirty = true;
    }

    fn scroll_to_active_match(&mut self) {
        let Some(&(global_line, _)) = self.search_matches.get(self.active_match_idx) else {
            return;
        };
        let max_sb = self.parser.screen().scrollback_len();
        let rows = self.rows as usize;
        let desired_top = global_line.saturating_sub(rows / 3);
        let new_offset = max_sb.saturating_sub(desired_top).min(max_sb);
        self.scroll_offset = new_offset;
        self.parser.screen_mut().set_scrollback(new_offset);
    }

    pub fn search_next(&mut self) {
        if !self.search_matches.is_empty() {
            self.active_match_idx = (self.active_match_idx + 1) % self.search_matches.len();
            self.scroll_to_active_match();
            self.dirty = true;
        }
    }

    pub fn search_prev(&mut self) {
        if !self.search_matches.is_empty() {
            self.active_match_idx = if self.active_match_idx == 0 {
                self.search_matches.len() - 1
            } else {
                self.active_match_idx - 1
            };
            self.scroll_to_active_match();
            self.dirty = true;
        }
    }

    pub fn selected_text(&self) -> Option<String> {
        let (a, b) = self.selection?;
        let (start, end) = if a <= b { (a, b) } else { (b, a) };
        if start == end {
            return None;
        }
        let screen = self.parser.screen();
        let mut out = String::new();
        for r in start.0..=end.0 {
            let c_start = if r == start.0 { start.1 } else { 0 };
            let c_end = if r == end.0 { end.1 } else { self.cols.saturating_sub(1) };
            let mut line = String::new();
            for c in c_start..=c_end {
                if let Some(cell) = screen.cell(r, c) {
                    let s = cell.contents();
                    if s.is_empty() {
                        line.push(' ');
                    } else {
                        line.push_str(s);
                    }
                }
            }
            out.push_str(line.trim_end());
            if r < end.0 {
                out.push('\n');
            }
        }
        if out.is_empty() {
            None
        } else {
            Some(out)
        }
    }

    pub fn render_image(&mut self, font: &mut TerminalFont) -> Image {
        let rows = self.rows as usize;
        let cols = self.cols as usize;
        let cw = font.cell_w;
        let ch = font.cell_h;
        let width = (cols * cw).max(1);
        let height = (rows * ch).max(1);

        let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(width as u32, height as u32);
        let pixels = buf.make_mut_slice();

        let default_bg = Rgba8Pixel::new(11, 15, 23, 255); // #0b0f17 deep obsidian
        let default_fg = Rgba8Pixel::new(229, 231, 235, 255); // #e5e7eb
        let cursor_bg = Rgba8Pixel::new(96, 165, 250, 255); // #60a5fa
        let select_bg = Rgba8Pixel::new(55, 65, 81, 255); // #374151
        let match_bg = Rgba8Pixel::new(71, 85, 105, 255);
        let active_match_bg = Rgba8Pixel::new(37, 99, 235, 255);

        pixels.fill(default_bg);

        let screen = self.parser.screen();
        let max_sb = screen.scrollback_len();
        let top_global_line = max_sb.saturating_sub(self.scroll_offset);
        let (cur_r, cur_c) = screen.cursor_position();
        let show_cursor = !screen.hide_cursor() && self.scroll_offset == 0;
        let q_len = self.search_query.chars().count();

        let sel_norm = self.selection.and_then(|(a, b)| {
            if a == b {
                None
            } else if a <= b {
                Some((a, b))
            } else {
                Some((b, a))
            }
        });

        for r in 0..rows {
            let global_r = top_global_line + r;
            for c in 0..cols {
                let cell = screen.cell(r as u16, c as u16);
                let (mut fg, mut bg, bold, underline, inverse, contents) = match cell {
                    Some(cell) => (
                        vt_color_to_rgb(cell.fgcolor(), default_fg, true),
                        vt_color_to_rgb(cell.bgcolor(), default_bg, false),
                        cell.bold(),
                        cell.underline(),
                        cell.inverse(),
                        cell.contents().chars().next(),
                    ),
                    None => (default_fg, default_bg, false, false, false, None),
                };

                if inverse {
                    std::mem::swap(&mut fg, &mut bg);
                }

                if bold && fg == default_fg {
                    fg = Rgba8Pixel::new(255, 255, 255, 255);
                }

                // Selection highlight
                if let Some((s, e)) = sel_norm {
                    let pos = (r as u16, c as u16);
                    if pos >= s && pos <= e {
                        bg = select_bg;
                    }
                }

                // Full-scrollback search highlight
                if q_len > 0 {
                    for (m_idx, &(mr, mc)) in self.search_matches.iter().enumerate() {
                        if mr == global_r && c >= mc && c < mc + q_len {
                            bg = if m_idx == self.active_match_idx {
                                active_match_bg
                            } else {
                                match_bg
                            };
                            break;
                        }
                    }
                }

                // Cursor
                let is_cursor = show_cursor && r == cur_r as usize && c == cur_c as usize;
                if is_cursor {
                    bg = cursor_bg;
                    fg = default_bg;
                }

                let x0 = c * cw;
                let y0 = r * ch;

                if bg != default_bg {
                    for py in y0..(y0 + ch).min(height) {
                        let row_start = py * width + x0;
                        let row_end = (row_start + cw).min(py * width + width);
                        pixels[row_start..row_end].fill(bg);
                    }
                }

                if let Some(ch_val) = contents {
                    if ch_val != ' ' && !ch_val.is_control() {
                        let baseline = font.baseline;
                        let g = font.glyph(ch_val);
                        let gx = x0 as i32 + g.xmin;
                        let gy = y0 as i32 + baseline - g.height as i32 - g.ymin;

                        for row_i in 0..g.height {
                            let py = gy + row_i as i32;
                            if py < 0 || py >= height as i32 {
                                continue;
                            }
                            for col_i in 0..g.width {
                                let px = gx + col_i as i32;
                                if px < 0 || px >= width as i32 {
                                    continue;
                                }
                                let alpha = g.bitmap[row_i * g.width + col_i];
                                if alpha == 0 {
                                    continue;
                                }
                                let idx = (py as usize) * width + (px as usize);
                                pixels[idx] = blend_rgb(bg, fg, alpha);
                            }
                        }
                    }
                }

                if underline {
                    let py = (y0 + ch - 2).min(height - 1);
                    let row_start = py * width + x0;
                    let row_end = (row_start + cw).min(py * width + width);
                    pixels[row_start..row_end].fill(fg);
                }
            }
        }

        self.dirty = false;
        Image::from_rgba8(buf)
    }
}

#[inline]
fn blend_rgb(bg: Rgba8Pixel, fg: Rgba8Pixel, alpha: u8) -> Rgba8Pixel {
    if alpha == 255 {
        return fg;
    }
    let a = alpha as u16;
    let inv = 255 - a;
    Rgba8Pixel::new(
        ((fg.r as u16 * a + bg.r as u16 * inv) / 255) as u8,
        ((fg.g as u16 * a + bg.g as u16 * inv) / 255) as u8,
        ((fg.b as u16 * a + bg.b as u16 * inv) / 255) as u8,
        255,
    )
}

fn vt_color_to_rgb(c: vt100::Color, default: Rgba8Pixel, is_fg: bool) -> Rgba8Pixel {
    match c {
        vt100::Color::Default => default,
        vt100::Color::Rgb(r, g, b) => Rgba8Pixel::new(r, g, b, 255),
        vt100::Color::Idx(idx) => ansi_256_color(idx, is_fg),
    }
}

fn ansi_256_color(idx: u8, _is_fg: bool) -> Rgba8Pixel {
    const ANSI_16: [(u8, u8, u8); 16] = [
        (11, 15, 23),    // 0 black
        (239, 68, 68),   // 1 red
        (34, 197, 94),   // 2 green
        (234, 179, 8),   // 3 yellow
        (59, 130, 246),  // 4 blue
        (168, 85, 247),  // 5 magenta
        (6, 182, 212),   // 6 cyan
        (229, 231, 235), // 7 white
        (107, 114, 128), // 8 bright black
        (248, 113, 113), // 9 bright red
        (74, 222, 128),  // 10 bright green
        (250, 204, 21),  // 11 bright yellow
        (96, 165, 250),  // 12 bright blue
        (192, 132, 252), // 13 bright magenta
        (34, 211, 238),  // 14 bright cyan
        (255, 255, 255), // 15 bright white
    ];
    if idx < 16 {
        let (r, g, b) = ANSI_16[idx as usize];
        return Rgba8Pixel::new(r, g, b, 255);
    }
    if idx < 232 {
        let n = idx - 16;
        let r = n / 36;
        let g = (n % 36) / 6;
        let b = n % 6;
        let scale = |v: u8| if v == 0 { 0 } else { 55 + v * 40 };
        return Rgba8Pixel::new(scale(r), scale(g), scale(b), 255);
    }
    let gray = 8 + (idx - 232) * 10;
    Rgba8Pixel::new(gray, gray, gray, 255)
}

/// Convert a Slint KeyEvent into terminal byte sequence.
pub fn key_event_to_bytes(text: &str, ctrl: bool, alt: bool, meta: bool) -> Option<Vec<u8>> {
    use slint::platform::Key;

    let seq: Option<&[u8]> = match text.chars().next() {
        Some(ch) if ch == char::from(Key::Return) => Some(b"\r"),
        Some(ch) if ch == char::from(Key::Backspace) => Some(b"\x7f"),
        Some(ch) if ch == char::from(Key::Tab) => Some(b"\t"),
        Some(ch) if ch == char::from(Key::Escape) => Some(b"\x1b"),
        Some(ch) if ch == char::from(Key::UpArrow) => Some(b"\x1b[A"),
        Some(ch) if ch == char::from(Key::DownArrow) => Some(b"\x1b[B"),
        Some(ch) if ch == char::from(Key::RightArrow) => Some(b"\x1b[C"),
        Some(ch) if ch == char::from(Key::LeftArrow) => Some(b"\x1b[D"),
        Some(ch) if ch == char::from(Key::Home) => Some(b"\x1b[H"),
        Some(ch) if ch == char::from(Key::End) => Some(b"\x1b[F"),
        Some(ch) if ch == char::from(Key::PageUp) => Some(b"\x1b[5~"),
        Some(ch) if ch == char::from(Key::PageDown) => Some(b"\x1b[6~"),
        Some(ch) if ch == char::from(Key::Delete) => Some(b"\x1b[3~"),
        Some(ch) if ch == char::from(Key::Insert) => Some(b"\x1b[2~"),
        Some(ch) if ch == char::from(Key::F1) => Some(b"\x1bOP"),
        Some(ch) if ch == char::from(Key::F2) => Some(b"\x1bOQ"),
        Some(ch) if ch == char::from(Key::F3) => Some(b"\x1bOR"),
        Some(ch) if ch == char::from(Key::F4) => Some(b"\x1bOS"),
        Some(ch) if ch == char::from(Key::F5) => Some(b"\x1b[15~"),
        Some(ch) if ch == char::from(Key::F6) => Some(b"\x1b[17~"),
        Some(ch) if ch == char::from(Key::F7) => Some(b"\x1b[18~"),
        Some(ch) if ch == char::from(Key::F8) => Some(b"\x1b[19~"),
        Some(ch) if ch == char::from(Key::F9) => Some(b"\x1b[20~"),
        Some(ch) if ch == char::from(Key::F10) => Some(b"\x1b[21~"),
        Some(ch) if ch == char::from(Key::F11) => Some(b"\x1b[23~"),
        Some(ch) if ch == char::from(Key::F12) => Some(b"\x1b[24~"),
        _ => None,
    };
    if let Some(s) = seq {
        return Some(s.to_vec());
    }

    if let Some(ch) = text.chars().next() {
        if ctrl {
            let lower = ch.to_ascii_lowercase();
            if lower.is_ascii_lowercase() {
                let code = (lower as u8) - b'a' + 1;
                return Some(vec![code]);
            }
            if lower == '[' {
                return Some(vec![0x1b]);
            }
            if lower == '\\' {
                return Some(vec![0x1c]);
            }
            if lower == ']' {
                return Some(vec![0x1d]);
            }
        }
        if meta {
            return None;
        }
        if !ch.is_control() || ch == '\n' {
            let mut bytes = Vec::new();
            if alt {
                bytes.push(0x1b);
            }
            bytes.extend_from_slice(text.as_bytes());
            return Some(bytes);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_retains_all_output_past_clear_and_scrollback() {
        let mut font = TerminalFont::load(24.0);
        let mut tab = TerminalTabState::new("srv-1".into(), "Test".into());

        // Emit 500 lines (well beyond 32 visible rows)
        for idx in 1..=500 {
            tab.process_bytes(format!("line-{idx:04} deployed ok\r\n").as_bytes());
        }
        // Simulate remote `clear` emitting CSI H + CSI 2 J + CSI 3 J
        tab.process_bytes(b"\x1b[H\x1b[2J\x1b[3Jafter-clear-line\r\n");

        // Older lines must still exist in scrollback & full transcript
        assert!(tab.scrollback_len() >= 450);
        let full = tab.export_full_text();
        assert!(full.contains("line-0001 deployed ok"));
        assert!(full.contains("line-0500 deployed ok"));
        assert!(full.contains("after-clear-line"));

        // Search must locate matches in old scrollback and jump there
        tab.update_search("line-0005");
        assert_eq!(tab.search_matches.len(), 1);
        assert!(tab.scroll_offset > 0);

        // UI clear button preserves history too
        tab.clear_viewport_preserving_history();
        assert!(tab.export_full_text().contains("line-0001 deployed ok"));

        let _img = tab.render_image(&mut font);
        assert!(!tab.dirty);
        assert_eq!(key_event_to_bytes("c", true, false, false), Some(vec![0x03]));
        assert_eq!(key_event_to_bytes("f", false, false, true), None);
    }
}
