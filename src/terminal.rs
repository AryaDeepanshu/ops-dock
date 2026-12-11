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
    /// Incremental lowercase cache of scrollback lines `0..sb_indexed` for sub-ms search.
    sb_lines_lower: Vec<String>,
    sb_indexed: usize,
    pub conn_state: TermConnState,
    pub status_message: String,
    pub cols: u16,
    pub rows: u16,
    pub scroll_offset: usize,
    pub scroll_accum_y: f32,
    pub selection: Option<((usize, u16), (usize, u16))>,
    pub search_query: String,
    /// Sorted matches as (global_line_index_from_oldest_scrollback, char_col)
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
            sb_lines_lower: Vec::new(),
            sb_indexed: 0,
            conn_state: TermConnState::Connecting,
            status_message: "Connecting...".to_string(),
            cols: 110,
            rows: 32,
            scroll_offset: 0,
            scroll_accum_y: 0.0,
            selection: None,
            search_query: String::new(),
            search_matches: Vec::new(),
            active_match_idx: 0,
            dirty: true,
        }
    }

    pub fn is_alternate_screen(&self) -> bool {
        self.parser.screen().alternate_screen()
    }

    pub fn is_application_cursor(&self) -> bool {
        self.parser.screen().application_cursor()
    }

    pub fn mouse_reporting_active(&self) -> bool {
        self.parser.screen().mouse_protocol_mode() != vt100::MouseProtocolMode::None
    }

    pub fn mouse_click_bytes(&self, row: u16, col: u16, press: bool) -> Option<Vec<u8>> {
        if !self.mouse_reporting_active() {
            return None;
        }
        let r = row.min(self.rows.saturating_sub(1));
        let c = col.min(self.cols.saturating_sub(1));
        Some(encode_mouse_event(
            self.parser.screen().mouse_protocol_encoding(),
            0,
            c,
            r,
            press,
        ))
    }

    /// Translate mouse-wheel scrolling into terminal input when inside an alternate-screen
    /// TUI (`nano`, `less`, `man`, `vim`) or when mouse reporting (`nano -m`, `htop`) is enabled.
    /// Returns `None` in normal shell mode so the viewport scrolls session history instead.
    pub fn scroll_input_bytes(&self, lines: isize, row: u16, col: u16) -> Option<Vec<u8>> {
        if lines == 0 {
            return None;
        }
        let up = lines > 0;
        let steps = lines.unsigned_abs().min(8);

        if self.mouse_reporting_active() {
            let btn = if up { 64 } else { 65 };
            let enc = self.parser.screen().mouse_protocol_encoding();
            let r = row.min(self.rows.saturating_sub(1));
            let c = col.min(self.cols.saturating_sub(1));
            let single = encode_mouse_event(enc, btn, c, r, true);
            let mut out = Vec::with_capacity(single.len() * steps);
            for _ in 0..steps {
                out.extend_from_slice(&single);
            }
            return Some(out);
        }

        if self.is_alternate_screen() {
            let seq: &[u8] = match (up, self.is_application_cursor()) {
                (true, true) => b"\x1bOA",
                (true, false) => b"\x1b[A",
                (false, true) => b"\x1bOB",
                (false, false) => b"\x1b[B",
            };
            let mut out = Vec::with_capacity(seq.len() * steps);
            for _ in 0..steps {
                out.extend_from_slice(seq);
            }
            return Some(out);
        }

        None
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

        for suffix in [&b"\x1b"[..], b"\x1b[", b"\x1b[2", b"\x1b[3"] {
            if combined.ends_with(suffix) {
                let keep = combined.len() - suffix.len();
                self.pending_esc = combined.split_off(keep);
                break;
            }
        }

        let mut i = 0;
        let mut chunk_start = 0;
        while i < combined.len() {
            if i + 4 <= combined.len()
                && combined[i] == 0x1b
                && combined[i + 1] == b'['
                && combined[i + 3] == b'J'
            {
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

    /// Incrementally index any newly pushed scrollback rows so searches never
    /// rescan old history with `set_scrollback`.
    fn sync_scrollback_index(&mut self) {
        let max_sb = self.parser.screen().scrollback_len();
        if max_sb < self.sb_indexed {
            self.sb_lines_lower.clear();
            self.sb_indexed = 0;
        }
        if max_sb == self.sb_indexed {
            return;
        }

        let saved_offset = self.scroll_offset;
        let rows = self.rows as usize;
        let cols = self.cols;
        let mut cursor = self.sb_indexed;
        while cursor < max_sb {
            let offset = max_sb.saturating_sub(cursor);
            self.parser.screen_mut().set_scrollback(offset);
            let take = (max_sb - cursor).min(rows);
            let page: Vec<String> = self
                .parser
                .screen()
                .rows(0, cols)
                .take(take)
                .map(|r| r.trim_end().to_lowercase())
                .collect();
            cursor += page.len();
            self.sb_lines_lower.extend(page);
            if take == 0 {
                break;
            }
        }
        self.sb_indexed = self.sb_lines_lower.len();
        self.parser.screen_mut().set_scrollback(saved_offset);
    }

    fn push_viewport_to_scrollback(&mut self) {
        let rows = self.rows as usize;
        let mut seq = Vec::with_capacity(rows * 2 + 12);
        seq.extend_from_slice(format!("\x1b[{};1H", self.rows).as_bytes());
        for _ in 0..rows {
            seq.extend_from_slice(b"\r\n");
        }
        seq.extend_from_slice(b"\x1b[H");
        self.parser.process(&seq);
    }

    pub fn resize_px(
        &mut self,
        width_px: f32,
        height_px: f32,
        font: &TerminalFont,
        scale: f32,
    ) -> Option<(u16, u16)> {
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
            // Reflow/resize changes scrollback line wrapping; invalidate incremental index
            self.sb_lines_lower.clear();
            self.sb_indexed = 0;
            self.dirty = true;
            return Some((new_cols, new_rows));
        }
        None
    }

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

    pub fn export_full_text(&mut self) -> String {
        let saved_offset = self.scroll_offset;
        let max_sb = self.parser.screen().scrollback_len();
        let rows = self.rows as usize;
        let cols = self.cols;
        let total_lines = max_sb + rows;
        let mut lines: Vec<String> = Vec::with_capacity(total_lines);

        let mut cursor_top = 0usize;
        while cursor_top < total_lines {
            let offset = max_sb.saturating_sub(cursor_top);
            self.parser.screen_mut().set_scrollback(offset);
            let page_rows: Vec<String> = self.parser.screen().rows(0, cols).collect();
            let skip = if cursor_top > max_sb { cursor_top - max_sb } else { 0 };
            for r in page_rows.into_iter().skip(skip) {
                lines.push(r.trim_end().to_string());
                cursor_top += 1;
                if cursor_top >= total_lines {
                    break;
                }
            }
        }

        self.parser.screen_mut().set_scrollback(saved_offset);

        while lines.last().is_some_and(|l| l.is_empty()) {
            lines.pop();
        }
        lines.join("\n")
    }

    pub fn update_search(&mut self, query: &str) {
        let prev_query = self.search_query.clone();
        self.search_query = query.to_string();
        if query.is_empty() {
            self.search_matches.clear();
            self.active_match_idx = 0;
            self.dirty = true;
            return;
        }

        self.sync_scrollback_index();
        let q_lower = query.to_lowercase();
        let max_sb = self.sb_lines_lower.len();

        // Collect current live viewport lines (just `rows` lines, usually ~32)
        let saved_offset = self.scroll_offset;
        if saved_offset != 0 {
            self.parser.screen_mut().set_scrollback(0);
        }
        let live_lower: Vec<String> = self
            .parser
            .screen()
            .rows(0, self.cols)
            .map(|r| r.trim_end().to_lowercase())
            .collect();
        if saved_offset != 0 {
            self.parser.screen_mut().set_scrollback(saved_offset);
        }

        // Fast incremental refinement when extending the previous non-empty query
        let prev_lower = prev_query.to_lowercase();
        let mut matches = Vec::new();
        if !prev_lower.is_empty() && q_lower.starts_with(&prev_lower) && !self.search_matches.is_empty() {
            let mut last_checked_row: Option<usize> = None;
            for &(row_idx, _) in &self.search_matches {
                if row_idx < max_sb && last_checked_row != Some(row_idx) {
                    last_checked_row = Some(row_idx);
                    find_matches_in_line(&self.sb_lines_lower[row_idx], row_idx, &q_lower, &mut matches);
                }
            }
            for (r, line) in live_lower.iter().enumerate() {
                find_matches_in_line(line, max_sb + r, &q_lower, &mut matches);
            }
        } else {
            for (r, line) in self.sb_lines_lower.iter().enumerate() {
                find_matches_in_line(line, r, &q_lower, &mut matches);
            }
            for (r, line) in live_lower.iter().enumerate() {
                find_matches_in_line(line, max_sb + r, &q_lower, &mut matches);
            }
        }

        self.search_matches = matches;
        if !self.search_matches.is_empty() {
            self.active_match_idx = self.search_matches.len() - 1;
            self.scroll_to_active_match();
        } else {
            self.active_match_idx = 0;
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

    pub fn top_global_line(&self) -> usize {
        let max_sb = self.parser.screen().scrollback_len();
        max_sb.saturating_sub(self.scroll_offset)
    }

    pub fn viewport_to_global(&self, vp_row: u16, col: u16) -> (usize, u16) {
        let max_row = self.rows.saturating_sub(1);
        let r = vp_row.min(max_row) as usize;
        let c = col.min(self.cols.saturating_sub(1));
        (self.top_global_line() + r, c)
    }

    pub fn scroll_to_ratio(&mut self, ratio: f32) {
        let max_sb = self.parser.screen().scrollback_len();
        let r = ratio.clamp(0.0, 1.0);
        let top_line = ((max_sb as f32) * r).round() as usize;
        let next = max_sb.saturating_sub(top_line).min(max_sb);
        if next != self.scroll_offset {
            self.scroll_offset = next;
            self.parser.screen_mut().set_scrollback(next);
            self.dirty = true;
        }
    }

    fn read_global_line(&mut self, global_line: usize) -> Vec<char> {
        let saved_offset = self.scroll_offset;
        let max_sb = self.parser.screen().scrollback_len();
        let max_global = max_sb + self.rows.saturating_sub(1) as usize;
        let target = global_line.min(max_global);
        let offset = max_sb.saturating_sub(target);
        self.parser.screen_mut().set_scrollback(offset);
        let vp_r = if target > max_sb {
            (target - max_sb) as u16
        } else {
            0
        };
        let screen = self.parser.screen();
        let mut chars = Vec::with_capacity(self.cols as usize);
        for c in 0..self.cols {
            let ch = screen
                .cell(vp_r, c)
                .and_then(|cell| cell.contents().chars().next())
                .unwrap_or(' ');
            chars.push(ch);
        }
        self.parser.screen_mut().set_scrollback(saved_offset);
        chars
    }

    pub fn word_bounds_at(&mut self, global_line: usize, col: u16) -> ((usize, u16), (usize, u16)) {
        let chars = self.read_global_line(global_line);
        if chars.is_empty() {
            return ((global_line, 0), (global_line, 0));
        }
        let idx = (col as usize).min(chars.len() - 1);
        let is_ws = chars[idx].is_whitespace();
        let mut start = idx;
        while start > 0 && chars[start - 1].is_whitespace() == is_ws {
            start -= 1;
        }
        let mut end = idx;
        while end + 1 < chars.len() && chars[end + 1].is_whitespace() == is_ws {
            end += 1;
        }
        // Trim trailing whitespace run back to the last character if selecting blank padding
        if is_ws {
            return ((global_line, start as u16), (global_line, end as u16));
        }
        ((global_line, start as u16), (global_line, end as u16))
    }

    pub fn line_bounds_at(&self, global_line: usize) -> ((usize, u16), (usize, u16)) {
        let max_c = self.cols.saturating_sub(1);
        ((global_line, 0), (global_line, max_c))
    }

    pub fn selected_text(&mut self) -> Option<String> {
        let (a, b) = self.selection?;
        let (start, end) = if a <= b { (a, b) } else { (b, a) };
        if start == end {
            return None;
        }

        let saved_offset = self.scroll_offset;
        let max_sb = self.parser.screen().scrollback_len();
        let max_global = max_sb + self.rows.saturating_sub(1) as usize;
        let r_start = start.0.min(max_global);
        let r_end = end.0.min(max_global);
        let max_col = self.cols.saturating_sub(1);

        let mut out = String::new();
        let mut cur = r_start;
        while cur <= r_end {
            let offset = max_sb.saturating_sub(cur);
            self.parser.screen_mut().set_scrollback(offset);
            let vp_row_start = if cur > max_sb { cur - max_sb } else { 0 };
            let screen = self.parser.screen();
            let mut progressed = false;
            for vp_r in vp_row_start..(self.rows as usize) {
                if cur > r_end {
                    break;
                }
                let c_start = if cur == r_start { start.1.min(max_col) } else { 0 };
                let c_end = if cur == r_end { end.1.min(max_col) } else { max_col };
                let mut line = String::new();
                if c_start <= c_end {
                    for c in c_start..=c_end {
                        if let Some(cell) = screen.cell(vp_r as u16, c) {
                            let s = cell.contents();
                            if s.is_empty() {
                                line.push(' ');
                            } else {
                                line.push_str(s);
                            }
                        }
                    }
                }
                out.push_str(line.trim_end());
                if cur < r_end {
                    out.push('\n');
                }
                cur += 1;
                progressed = true;
            }
            if !progressed {
                break;
            }
        }

        self.parser.screen_mut().set_scrollback(saved_offset);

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

        let default_bg = Rgba8Pixel::new(11, 15, 23, 255);
        let default_fg = Rgba8Pixel::new(229, 231, 235, 255);
        let cursor_bg = Rgba8Pixel::new(96, 165, 250, 255);
        let select_bg = Rgba8Pixel::new(55, 65, 81, 255);
        let match_bg = Rgba8Pixel::new(71, 85, 105, 255);
        let active_match_bg = Rgba8Pixel::new(37, 99, 235, 255);

        pixels.fill(default_bg);

        let screen = self.parser.screen();
        let max_sb = screen.scrollback_len();
        let top_global_line = max_sb.saturating_sub(self.scroll_offset);
        let end_global_line = top_global_line + rows;
        let (cur_r, cur_c) = screen.cursor_position();
        let show_cursor = !screen.hide_cursor() && self.scroll_offset == 0;
        let q_len = self.search_query.chars().count();

        // Binary-search only the search matches inside the currently visible rows
        let vis_match_slice = if q_len > 0 && !self.search_matches.is_empty() {
            let start = self
                .search_matches
                .partition_point(|&(mr, _)| mr < top_global_line);
            let end = self
                .search_matches
                .partition_point(|&(mr, _)| mr < end_global_line);
            (start, &self.search_matches[start..end])
        } else {
            (0, &[][..])
        };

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
            // Slice visible matches for just this single row
            let row_m_start = vis_match_slice.1.partition_point(|&(mr, _)| mr < global_r);
            let row_m_end = vis_match_slice.1.partition_point(|&(mr, _)| mr <= global_r);
            let row_matches = &vis_match_slice.1[row_m_start..row_m_end];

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

                if let Some((s, e)) = sel_norm {
                    let pos = (global_r, c as u16);
                    if pos >= s && pos <= e {
                        bg = select_bg;
                    }
                }

                if q_len > 0 && !row_matches.is_empty() {
                    for (local_i, &(_mr, mc)) in row_matches.iter().enumerate() {
                        if c >= mc && c < mc + q_len {
                            let global_idx = vis_match_slice.0 + row_m_start + local_i;
                            bg = if global_idx == self.active_match_idx {
                                active_match_bg
                            } else {
                                match_bg
                            };
                            break;
                        }
                    }
                }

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
fn find_matches_in_line(line: &str, row_idx: usize, q_lower: &str, out: &mut Vec<(usize, usize)>) {
    if line.len() < q_lower.len() {
        return;
    }
    let mut start = 0;
    while let Some(pos) = line[start..].find(q_lower) {
        let byte_pos = start + pos;
        let char_col = if line.is_ascii() {
            byte_pos
        } else {
            line[..byte_pos].chars().count()
        };
        out.push((row_idx, char_col));
        start = byte_pos + q_lower.len().max(1);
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
        (11, 15, 23),
        (239, 68, 68),
        (34, 197, 94),
        (234, 179, 8),
        (59, 130, 246),
        (168, 85, 247),
        (6, 182, 212),
        (229, 231, 235),
        (107, 114, 128),
        (248, 113, 113),
        (74, 222, 128),
        (250, 204, 21),
        (96, 165, 250),
        (192, 132, 252),
        (34, 211, 238),
        (255, 255, 255),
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
/// Supports macOS Option+Left/Right (word jump), Command+Left/Right (line start/end),
/// Option+Backspace / Command+Backspace in normal terminal mode while keeping
/// alternate-screen / full-screen TUI apps (like `nano`, `vim`, `htop`) unaffected.
fn encode_mouse_event(
    encoding: vt100::MouseProtocolEncoding,
    button: u8,
    col: u16,
    row: u16,
    press: bool,
) -> Vec<u8> {
    let col1 = col.saturating_add(1);
    let row1 = row.saturating_add(1);
    match encoding {
        vt100::MouseProtocolEncoding::Sgr => {
            let suffix = if press { 'M' } else { 'm' };
            format!("\x1b[<{button};{col1};{row1}{suffix}").into_bytes()
        }
        vt100::MouseProtocolEncoding::Utf8 => {
            let cb = if press { button } else { 3 };
            let mut s = String::from("\x1b[M");
            s.push((32 + cb) as char);
            s.push(char::from_u32(32 + (col1 as u32).min(2015)).unwrap_or(' '));
            s.push(char::from_u32(32 + (row1 as u32).min(2015)).unwrap_or(' '));
            s.into_bytes()
        }
        vt100::MouseProtocolEncoding::Default => {
            let cb = if press { button } else { 3 };
            vec![
                0x1b,
                b'[',
                b'M',
                32u8.saturating_add(cb),
                32u8.saturating_add(col1.min(223) as u8),
                32u8.saturating_add(row1.min(223) as u8),
            ]
        }
    }
}

pub fn key_event_to_bytes(
    text: &str,
    slint_ctrl: bool,
    alt: bool,
    slint_meta: bool,
    alt_screen: bool,
    app_cursor: bool,
) -> Option<Vec<u8>> {
    // Slint swaps Command <-> Control on macOS (`modifiers.control` = Cmd, `modifiers.meta` = Ctrl).
    #[cfg(target_os = "macos")]
    let (ctrl, meta) = (slint_meta, slint_ctrl);
    #[cfg(not(target_os = "macos"))]
    let (ctrl, meta) = (slint_ctrl, slint_meta);

    key_event_to_bytes_physical(text, ctrl, alt, meta, alt_screen, app_cursor)
}

pub fn key_event_to_bytes_physical(
    text: &str,
    ctrl: bool,
    alt: bool,
    meta: bool,
    alt_screen: bool,
    app_cursor: bool,
) -> Option<Vec<u8>> {
    use slint::platform::Key;

    if let Some(ch) = text.chars().next() {
        // Ignore bare modifier presses / CapsLock
        if ch == char::from(Key::Shift)
            || ch == char::from(Key::ShiftR)
            || ch == char::from(Key::Control)
            || ch == char::from(Key::ControlR)
            || ch == char::from(Key::Alt)
            || ch == char::from(Key::AltGr)
            || ch == char::from(Key::Meta)
            || ch == char::from(Key::MetaR)
            || ch == char::from(Key::CapsLock)
        {
            return None;
        }
        // Navigation keys with macOS Option / Command support
        if ch == char::from(Key::LeftArrow) {
            if !alt_screen {
                if meta {
                    return Some(b"\x01".to_vec()); // Ctrl+A (beginning of line)
                }
                if alt {
                    return Some(b"\x1bb".to_vec()); // Meta+b (word backward)
                }
            } else {
                if meta {
                    return Some(b"\x1b[H".to_vec()); // Home in TUIs/nano
                }
                if alt {
                    return Some(b"\x1b[1;3D".to_vec()); // Standard xterm Alt+Left
                }
            }
            if ctrl {
                return Some(b"\x1b[1;5D".to_vec());
            }
            return Some(if app_cursor { b"\x1bOD".to_vec() } else { b"\x1b[D".to_vec() });
        }

        if ch == char::from(Key::RightArrow) {
            if !alt_screen {
                if meta {
                    return Some(b"\x05".to_vec()); // Ctrl+E (end of line)
                }
                if alt {
                    return Some(b"\x1bf".to_vec()); // Meta+f (word forward)
                }
            } else {
                if meta {
                    return Some(b"\x1b[F".to_vec()); // End in TUIs/nano
                }
                if alt {
                    return Some(b"\x1b[1;3C".to_vec()); // Standard xterm Alt+Right
                }
            }
            if ctrl {
                return Some(b"\x1b[1;5C".to_vec());
            }
            return Some(if app_cursor { b"\x1bOC".to_vec() } else { b"\x1b[C".to_vec() });
        }

        if ch == char::from(Key::UpArrow) {
            if alt {
                return Some(b"\x1b[1;3A".to_vec());
            }
            if ctrl {
                return Some(b"\x1b[1;5A".to_vec());
            }
            return Some(if app_cursor { b"\x1bOA".to_vec() } else { b"\x1b[A".to_vec() });
        }

        if ch == char::from(Key::DownArrow) {
            if alt {
                return Some(b"\x1b[1;3B".to_vec());
            }
            if ctrl {
                return Some(b"\x1b[1;5B".to_vec());
            }
            return Some(if app_cursor { b"\x1bOB".to_vec() } else { b"\x1b[B".to_vec() });
        }

        if ch == char::from(Key::Backspace) {
            if !alt_screen {
                if meta {
                    return Some(b"\x15".to_vec()); // Ctrl+U (delete to line start)
                }
                if alt {
                    return Some(b"\x1b\x7f".to_vec()); // Delete word backward
                }
            }
            return Some(b"\x7f".to_vec());
        }

        let seq: Option<&[u8]> = if ch == char::from(Key::Return) {
            Some(b"\r")
        } else if ch == char::from(Key::Tab) {
            Some(b"\t")
        } else if ch == char::from(Key::Escape) {
            Some(b"\x1b")
        } else if ch == char::from(Key::Home) {
            Some(b"\x1b[H")
        } else if ch == char::from(Key::End) {
            Some(b"\x1b[F")
        } else if ch == char::from(Key::PageUp) {
            Some(b"\x1b[5~")
        } else if ch == char::from(Key::PageDown) {
            Some(b"\x1b[6~")
        } else if ch == char::from(Key::Delete) {
            Some(b"\x1b[3~")
        } else if ch == char::from(Key::Insert) {
            Some(b"\x1b[2~")
        } else if ch == char::from(Key::F1) {
            Some(b"\x1bOP")
        } else if ch == char::from(Key::F2) {
            Some(b"\x1bOQ")
        } else if ch == char::from(Key::F3) {
            Some(b"\x1bOR")
        } else if ch == char::from(Key::F4) {
            Some(b"\x1bOS")
        } else if ch == char::from(Key::F5) {
            Some(b"\x1b[15~")
        } else if ch == char::from(Key::F6) {
            Some(b"\x1b[17~")
        } else if ch == char::from(Key::F7) {
            Some(b"\x1b[18~")
        } else if ch == char::from(Key::F8) {
            Some(b"\x1b[19~")
        } else if ch == char::from(Key::F9) {
            Some(b"\x1b[20~")
        } else if ch == char::from(Key::F10) {
            Some(b"\x1b[21~")
        } else if ch == char::from(Key::F11) {
            Some(b"\x1b[23~")
        } else if ch == char::from(Key::F12) {
            Some(b"\x1b[24~")
        } else {
            None
        };
        if let Some(s) = seq {
            return Some(s.to_vec());
        }

        if ctrl {
            // macOS winit can report ASCII control bytes (0x01..=0x1a) directly in KeyEvent.text
            let raw = ch as u32;
            if (1..=26).contains(&raw) {
                return Some(vec![raw as u8]);
            }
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
            if lower == ' ' || lower == '2' || lower == '@' {
                return Some(vec![0x00]);
            }
            if lower == '^' || lower == '6' {
                return Some(vec![0x1e]);
            }
            if lower == '_' || lower == '-' {
                return Some(vec![0x1f]);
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

        for idx in 1..=500 {
            tab.process_bytes(format!("line-{idx:04} deployed ok\r\n").as_bytes());
        }
        tab.process_bytes(b"\x1b[H\x1b[2J\x1b[3Jafter-clear-line\r\n");

        assert!(tab.scrollback_len() >= 450);
        let full = tab.export_full_text();
        assert!(full.contains("line-0001 deployed ok"));
        assert!(full.contains("line-0500 deployed ok"));
        assert!(full.contains("after-clear-line"));

        tab.update_search("line-0005");
        assert_eq!(tab.search_matches.len(), 1);
        assert!(tab.scroll_offset > 0);

        // Incremental refinement search
        tab.update_search("line-0005 ");
        assert_eq!(tab.search_matches.len(), 1);

        tab.clear_viewport_preserving_history();
        assert!(tab.export_full_text().contains("line-0001 deployed ok"));

        let _img = tab.render_image(&mut font);
        assert!(!tab.dirty);
    }

    #[test]
    fn macos_cursor_jump_and_nano_keybindings() {
        use slint::platform::Key;
        let left: String = char::from(Key::LeftArrow).into();
        let right: String = char::from(Key::RightArrow).into();
        let shift: String = char::from(Key::Shift).into();

        // Bare modifier presses never send terminal garbage
        assert_eq!(key_event_to_bytes(&shift, false, false, false, false, false), None);

        // Normal terminal physical modifiers: Option+Left/Right jumps word, Cmd+Left/Right jumps line
        assert_eq!(
            key_event_to_bytes_physical(&left, false, true, false, false, false),
            Some(b"\x1bb".to_vec())
        );
        assert_eq!(
            key_event_to_bytes_physical(&right, false, true, false, false, false),
            Some(b"\x1bf".to_vec())
        );
        assert_eq!(
            key_event_to_bytes_physical(&left, false, false, true, false, false),
            Some(b"\x01".to_vec())
        );
        assert_eq!(
            key_event_to_bytes_physical(&right, false, false, true, false, false),
            Some(b"\x05".to_vec())
        );

        // Alternate screen (e.g. nano/vim): preserves standard TUI sequences & application cursor
        assert_eq!(
            key_event_to_bytes_physical(&left, false, false, false, true, true),
            Some(b"\x1bOD".to_vec())
        );
        assert_eq!(
            key_event_to_bytes_physical(&left, false, true, false, true, false),
            Some(b"\x1b[1;3D".to_vec())
        );

        // Physical Ctrl+C / Ctrl+Z emit 0x03 / 0x1a
        assert_eq!(key_event_to_bytes_physical("c", true, false, false, false, false), Some(vec![0x03]));
        assert_eq!(key_event_to_bytes_physical("C", true, false, false, false, false), Some(vec![0x03]));
        assert_eq!(key_event_to_bytes_physical("\u{0003}", true, false, false, false, false), Some(vec![0x03]));
        assert_eq!(key_event_to_bytes_physical("z", true, false, false, false, false), Some(vec![0x1a]));
        assert_eq!(key_event_to_bytes_physical("\u{001a}", true, false, false, false, false), Some(vec![0x1a]));

        // Slint macOS-swapped modifiers: slint_meta=true means physical Ctrl; slint_ctrl=true means physical Cmd
        #[cfg(target_os = "macos")]
        {
            assert_eq!(key_event_to_bytes("c", false, false, true, false, false), Some(vec![0x03]));
            assert_eq!(key_event_to_bytes(&left, true, false, false, false, false), Some(b"\x01".to_vec()));
            assert_eq!(key_event_to_bytes(&right, true, false, false, false, false), Some(b"\x05".to_vec()));
        }
    }

    #[test]
    fn nano_and_tui_scroll_wheel_routing() {
        let mut tab = TerminalTabState::new("srv-1".into(), "Test".into());

        // Normal shell: scroll returns None (uses scrollback instead)
        assert_eq!(tab.scroll_input_bytes(1, 5, 10), None);

        // Alternate screen (default nano): scroll up/down emits Up/Down arrows
        tab.process_bytes(b"\x1b[?1049h");
        assert!(tab.is_alternate_screen());
        assert_eq!(tab.scroll_input_bytes(1, 5, 10), Some(b"\x1b[A".to_vec()));
        assert_eq!(tab.scroll_input_bytes(-2, 5, 10), Some(b"\x1b[B\x1b[B".to_vec()));

        // Mouse reporting enabled (nano -m / vim / htop) with SGR encoding
        tab.process_bytes(b"\x1b[?1000h\x1b[?1006h");
        assert!(tab.mouse_reporting_active());
        assert_eq!(tab.scroll_input_bytes(1, 4, 9), Some(b"\x1b[<64;10;5M".to_vec()));
        assert_eq!(tab.scroll_input_bytes(-1, 4, 9), Some(b"\x1b[<65;10;5M".to_vec()));
        assert_eq!(tab.mouse_click_bytes(4, 9, true), Some(b"\x1b[<0;10;5M".to_vec()));
        assert_eq!(tab.mouse_click_bytes(4, 9, false), Some(b"\x1b[<0;10;5m".to_vec()));
    }

    #[test]
    fn selection_spans_scrollback_and_survives_scrolling() {
        let mut font = TerminalFont::load(24.0);
        let mut tab = TerminalTabState::new("srv-1".into(), "Test".into());

        for idx in 1..=200 {
            tab.process_bytes(format!("log-row-{idx:04} alpha-token-end\r\n").as_bytes());
        }

        // Scroll back near the top, start selection on row 10, then scroll down to bottom
        // and extend selection into the live viewport — full 190+ line span must be copied.
        let max_sb = tab.scrollback_len();
        tab.scroll_by(max_sb as isize);
        let start = tab.viewport_to_global(5, 0);

        tab.jump_to_bottom();
        let end = tab.viewport_to_global(20, 18);
        tab.selection = Some((start, end));

        // Scroll back up to middle: selection stays intact & copies lines far outside viewport
        tab.scroll_by(50);
        let copied = tab.selected_text().expect("expected multi-page copied text");
        assert!(copied.contains("log-row-0010"));
        assert!(copied.contains("log-row-0150"));
        assert!(copied.contains("log-row-019"));
        assert_eq!(tab.scroll_offset, 50);

        // Word & line helpers work across scrollback lines
        let word = tab.word_bounds_at(start.0, 14);
        tab.selection = Some(word);
        assert_eq!(tab.selected_text().as_deref(), Some("alpha-token-end"));

        let _img = tab.render_image(&mut font);
    }
}
