//! DOS-style rendering matching qualys gui: blue frame, cyan values,
//! yellow selected row, status line and key bar. Minimum 80x24.

use super::state::{App, Overlay, Screen, StatusKind};
use crate::config::setting_from_env;
use crate::docs::GUIDES;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::Frame;

pub const MIN_W: u16 = 80;
pub const MIN_H: u16 = 24;

#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub base: Style,
    pub label: Style,
    pub value: Style,
    pub selected: Style,
    pub key: Style,
    pub error: Style,
    pub loading: Style,
}

impl Theme {
    pub fn color() -> Self {
        let base = Style::new().fg(Color::White).bg(Color::Blue);
        Theme {
            base,
            label: base.add_modifier(Modifier::BOLD),
            value: base.fg(Color::Cyan),
            selected: Style::new().fg(Color::Black).bg(Color::Yellow),
            key: base.fg(Color::Yellow).add_modifier(Modifier::BOLD),
            error: base.fg(Color::LightRed).add_modifier(Modifier::BOLD),
            loading: base.fg(Color::Yellow),
        }
    }

    pub fn mono() -> Self {
        let base = Style::new();
        Theme {
            base,
            label: base.add_modifier(Modifier::BOLD),
            value: base,
            selected: base.add_modifier(Modifier::REVERSED),
            key: base.add_modifier(Modifier::BOLD),
            error: base.add_modifier(Modifier::BOLD),
            loading: base,
        }
    }

    pub fn from_env(no_color: Option<String>) -> Self {
        match no_color {
            Some(v) if !v.is_empty() => Theme::mono(),
            _ => Theme::color(),
        }
    }
}

pub fn short_version() -> String {
    let v = env!("CARGO_PKG_VERSION");
    let mut it = v.split('.');
    match (it.next(), it.next()) {
        (Some(a), Some(b)) => format!("v{a}.{b}"),
        _ => format!("v{v}"),
    }
}

fn put(buf: &mut Buffer, x: u16, y: u16, s: &str, style: Style, max: u16) -> u16 {
    let mut cx = x;
    for ch in s.chars() {
        if cx >= x + max {
            break;
        }
        let ch = if ch.is_control() { ' ' } else { ch };
        let mut tmp = [0u8; 4];
        if let Some(cell) = buf.cell_mut((cx, y)) {
            cell.set_symbol(ch.encode_utf8(&mut tmp)).set_style(style);
        }
        cx += 1;
    }
    cx
}

fn fill(buf: &mut Buffer, x: u16, y: u16, w: u16, style: Style) {
    for cx in x..x + w {
        if let Some(cell) = buf.cell_mut((cx, y)) {
            cell.set_symbol(" ").set_style(style);
        }
    }
}

struct Canvas<'a> {
    buf: &'a mut Buffer,
    w: u16,
    t: Theme,
    /// First row of the status divider. Content is drawn above this row.
    bottom: u16,
}

impl Canvas<'_> {
    fn hline(&mut self, y: u16, l: &str, m: &str, r: &str) {
        let s = self.t.base;
        put(self.buf, 0, y, l, s, 1);
        for x in 1..self.w - 1 {
            put(self.buf, x, y, m, s, 1);
        }
        put(self.buf, self.w - 1, y, r, s, 1);
    }

    fn sides(&mut self, y: u16) {
        put(self.buf, 0, y, "║", self.t.base, 1);
        put(self.buf, self.w - 1, y, "║", self.t.base, 1);
    }

    fn text(&mut self, y: u16, s: &str, style: Style) {
        self.sides(y);
        put(self.buf, 2, y, s, style, self.w.saturating_sub(3));
    }

    fn field(&mut self, y: u16, label: &str, value: &str) {
        self.field_mark(y, label, value, false);
    }

    fn field_mark(&mut self, y: u16, label: &str, value: &str, selected: bool) {
        self.sides(y);
        let style = if selected {
            fill(self.buf, 1, y, self.w.saturating_sub(2), self.t.selected);
            self.t.selected
        } else {
            self.t.value
        };
        let label_style = if selected {
            self.t.selected
        } else {
            self.t.label
        };
        let x = put(self.buf, 2, y, &format!("{label:<12}: "), label_style, 14);
        put(self.buf, x, y, value, style, self.w.saturating_sub(1 + x));
    }

    fn field_wide(&mut self, y: u16, label: &str, value: &str) {
        self.sides(y);
        let width = 28_u16.min(self.w.saturating_sub(6));
        let x = put(
            self.buf,
            2,
            y,
            &format!("{label:<width$}: ", width = width as usize),
            self.t.label,
            width + 2,
        );
        put(
            self.buf,
            x,
            y,
            value,
            self.t.value,
            self.w.saturating_sub(1 + x),
        );
    }
}

pub fn fit(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else if max == 0 {
        String::new()
    } else {
        let mut t: String = s.chars().take(max - 1).collect();
        t.push('~');
        t
    }
}

fn action_keys(app: &App) -> Vec<(&'static str, &'static str)> {
    if app.overlay == Overlay::Confirm {
        return vec![("Y", "Yes"), ("N/ESC", "No"), ("LEFT/RIGHT", "Choice")];
    }
    if app.overlay == Overlay::Export {
        return vec![("C", "CSV"), ("J", "JSON"), ("ESC", "Cancel")];
    }
    if app.overlay == Overlay::ExportCred {
        return vec![("Y", "Include credText"), ("N", "Omit"), ("ESC", "Cancel")];
    }
    if app.overlay == Overlay::Filter {
        return vec![("ENTER", "Apply"), ("ESC", "Cancel")];
    }
    if app.overlay == Overlay::SaveFiles {
        return vec![("ENTER", "Save"), ("ESC", "Cancel")];
    }
    if app.editing {
        return vec![("ENTER", "Done"), ("ESC", "Cancel edit")];
    }
    if app.overlay == Overlay::Help {
        return vec![("UP/DOWN", "Scroll"), ("ENTER", "Guides"), ("ESC", "Back")];
    }
    if app.overlay == Overlay::Guides {
        return vec![
            ("UP/DOWN", "Scroll"),
            ("ENTER", "Guides"),
            ("/", "Search"),
            ("ESC", "Back"),
        ];
    }
    if app.overlay == Overlay::GuideView {
        return vec![("UP/DOWN", "Scroll"), ("/", "Search"), ("ESC", "Back")];
    }
    match app.screen {
        Screen::Dashboard => vec![("R", "Refresh"), ("Q", "Quit")],
        Screen::Malurl => vec![
            ("ENTER", "Load"),
            ("TAB", "Field"),
            ("/", "Filter"),
            ("E", "Export"),
            ("C", "Copy"),
            ("Q", "Quit"),
        ],
        Screen::Msin => vec![
            ("S", "Search"),
            ("TAB", "Field"),
            ("N/P", "Page"),
            ("ENTER", "Detail"),
            ("E", "Export"),
            ("Q", "Quit"),
        ],
        Screen::Sia => vec![
            ("S", "List"),
            ("TAB", "Field"),
            ("A/U", "Actioned"),
            ("B", "Bulk"),
            ("ENTER", "Detail"),
            ("Q", "Quit"),
        ],
        Screen::Phishing => vec![
            ("ENTER", "Preview"),
            ("L", "Load"),
            ("TAB", "Field"),
            ("Q", "Quit"),
        ],
        Screen::Misp => vec![
            ("ENTER", "Detail"),
            ("R", "Read"),
            ("TAB", "Field"),
            ("E", "Export"),
            ("Q", "Quit"),
        ],
        Screen::Config => vec![("ENTER", "Edit"), ("TAB", "Field"), ("Q", "Quit")],
        Screen::Activity => vec![("UP/DOWN", "Move"), ("R", "Reload"), ("Q", "Quit")],
        Screen::SiaDetail => vec![
            ("ESC", "Back"),
            ("UP/DOWN", "Scroll"),
            ("E", "Export"),
            ("S", "Save files"),
            ("C", "Copy"),
            ("Q", "Quit"),
        ],
        Screen::MsinDetail | Screen::MispDetail => vec![
            ("ESC", "Back"),
            ("E", "Export"),
            ("C", "Copy"),
            ("Q", "Quit"),
        ],
        Screen::Help => vec![("ENTER", "Guides"), ("ESC", "Back"), ("Q", "Quit")],
    }
}

fn view_title(app: &App) -> &'static str {
    match app.overlay {
        Overlay::Help => "HELP",
        Overlay::Guides => "GUIDE LIBRARY",
        Overlay::GuideView => "GUIDE",
        Overlay::Confirm => "CONFIRM",
        Overlay::Export | Overlay::ExportCred => "EXPORT",
        Overlay::Filter => "FILTER",
        Overlay::SaveFiles => "SAVE FILES",
        Overlay::None => match app.screen {
            Screen::MsinDetail => "MSIN DETAIL",
            Screen::SiaDetail => "SIA DETAIL",
            Screen::MispDetail => "MISP DETAIL",
            other => other.title(),
        },
    }
}

fn function_key_rows(app: &App) -> [&'static [(&'static str, &'static str)]; 2] {
    let first: &'static [(&'static str, &'static str)] = &[
        ("F1", "Help"),
        ("F2", "Dashboard"),
        ("F3", "Malicious URLs"),
        ("F4", "MSINs"),
        ("F5", "SIAs"),
    ];
    let second_with_back: &'static [(&'static str, &'static str)] = &[
        ("F6", "Phishing"),
        ("F7", "MISP"),
        ("F8", "Configuration"),
        ("F9", "Activity"),
        ("ESC", "Back"),
    ];
    let second_dashboard: &'static [(&'static str, &'static str)] = &[
        ("F6", "Phishing"),
        ("F7", "MISP"),
        ("F8", "Configuration"),
        ("F9", "Activity"),
    ];
    if app.screen == Screen::Dashboard && app.overlay == Overlay::None {
        [first, second_dashboard]
    } else {
        [first, second_with_back]
    }
}

fn draw_key_row(c: &mut Canvas, y: u16, keys: &[(&str, &str)]) {
    c.sides(y);
    let mut x = 2;
    for (k, label) in keys {
        x = put(c.buf, x, y, k, c.t.key, c.w.saturating_sub(1 + x));
        x = put(
            c.buf,
            x,
            y,
            &format!(" {label}  "),
            c.t.base,
            c.w.saturating_sub(1 + x),
        );
    }
}

pub fn draw(f: &mut Frame, app: &mut App, theme: Theme) {
    let area = f.area();
    render(f.buffer_mut(), area, app, theme);
}

pub fn render(buf: &mut Buffer, area: Rect, app: &mut App, t: Theme) {
    for y in area.top()..area.bottom() {
        fill(buf, area.left(), y, area.width, t.base);
    }
    let (w, h) = (area.width, area.height);
    if w < MIN_W || h < MIN_H {
        let lines = [
            format!("Terminal too small: need at least {MIN_W}x{MIN_H}, now {w}x{h}."),
            "Resize the window, or press Q to quit.".to_string(),
        ];
        for (i, l) in lines.iter().enumerate() {
            if (i as u16) < h {
                put(buf, 0, i as u16, l, t.error, w);
            }
        }
        return;
    }
    let status_style = match app.status_kind {
        StatusKind::Info => t.value,
        StatusKind::Loading => t.loading,
        StatusKind::Error => t.error,
    };
    let status = match app.status_kind {
        StatusKind::Loading => format!("LOADING: {}  (ESC cancels)", app.status),
        StatusKind::Error => format!("ERROR: {}", app.status),
        StatusKind::Info => app.status.clone(),
    };
    let status_lines = wrap_lines(&status, panel_width(w));
    let max_status_rows = h.saturating_sub(10).max(1) as usize;
    let status_lines = if status_lines.len() > max_status_rows {
        status_lines.into_iter().take(max_status_rows).collect()
    } else {
        status_lines
    };
    let status_rows = status_lines.len().max(1) as u16;
    let extra = status_rows.saturating_sub(1);
    let mut c = Canvas {
        buf,
        w,
        t,
        bottom: h.saturating_sub(6 + extra),
    };
    c.hline(0, "╔", "═", "╗");
    c.sides(1);
    let left = format!("▓▓ SECOPS-CLI {}", short_version());
    put(c.buf, 2, 1, &left, t.label, w - 3);
    let right = view_title(app);
    put(
        c.buf,
        w.saturating_sub(2 + right.chars().count() as u16),
        1,
        right,
        t.label,
        20,
    );
    c.hline(2, "╠", "═", "╣");

    match app.overlay {
        Overlay::Help => draw_text_panel(&mut c, h, "HELP", &app.help_text(), app.help_scroll),
        Overlay::Guides => draw_guides(&mut c, h, app),
        Overlay::GuideView => {
            let body = GUIDES
                .get(app.guide_sel)
                .map(|g| g.body)
                .unwrap_or("not documented");
            let filtered = if app.guide_search.is_empty() {
                body.to_string()
            } else {
                body.lines()
                    .filter(|line| {
                        line.to_ascii_lowercase()
                            .contains(&app.guide_search.to_ascii_lowercase())
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            draw_text_panel(&mut c, h, "GUIDE", &filtered, app.guide_scroll);
        }
        Overlay::Confirm => draw_confirm(&mut c, h, app),
        Overlay::SaveFiles => draw_save_files(&mut c, h, app),
        _ => draw_screen(&mut c, h, app),
    }
    for y in 3..c.bottom {
        let left = c.buf[(0, y)].symbol().to_string();
        if left != "║" && left != "╠" && left != "╟" {
            c.sides(y);
        }
    }

    c.hline(c.bottom, "╠", "═", "╣");
    for (i, line) in status_lines.iter().enumerate() {
        c.text(c.bottom + 1 + i as u16, line, status_style);
    }
    draw_key_row(&mut c, h - 4, &action_keys(app));
    let rows = function_key_rows(app);
    draw_key_row(&mut c, h - 3, rows[0]);
    draw_key_row(&mut c, h - 2, rows[1]);
    c.hline(h - 1, "╚", "═", "╝");
    app.page_rows = h.saturating_sub(16 + extra) as usize;
}

fn panel_width(w: u16) -> usize {
    w.saturating_sub(4) as usize
}

/// Wrap `text` to `width` cells on word boundaries. A single word longer
/// than the panel is split so it cannot run into the frame.
pub fn wrap_lines(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut out = Vec::new();
    for paragraph in text.lines() {
        if paragraph.trim().is_empty() {
            out.push(String::new());
            continue;
        }
        let mut current = String::new();
        for word in paragraph.split_whitespace() {
            let word_len = word.chars().count();
            if word_len > width {
                if !current.is_empty() {
                    out.push(current);
                    current = String::new();
                }
                let chars: Vec<char> = word.chars().collect();
                for chunk in chars.chunks(width) {
                    out.push(chunk.iter().collect());
                }
                continue;
            }
            if current.is_empty() {
                current = word.to_string();
            } else if current.chars().count() + 1 + word_len <= width {
                current.push(' ');
                current.push_str(word);
            } else {
                out.push(current);
                current = word.to_string();
            }
        }
        if !current.is_empty() {
            out.push(current);
        }
    }
    if out.is_empty() {
        out.push(String::new());
    }
    out
}

fn draw_text_panel(c: &mut Canvas, _h: u16, title: &str, text: &str, scroll: usize) {
    c.text(3, title, c.t.label);
    let lines = wrap_lines(text, panel_width(c.w));
    let first = 4;
    let last = c.bottom.saturating_sub(1);
    for (i, y) in (first..=last).enumerate() {
        if let Some(line) = lines.get(scroll + i) {
            c.text(y, line, c.t.value);
        } else {
            c.sides(y);
        }
    }
}

fn draw_banner(c: &mut Canvas, y: u16, text: &str, style: Style) -> u16 {
    let lines = wrap_lines(text, panel_width(c.w));
    for (i, line) in lines.iter().enumerate() {
        c.text(y + i as u16, line, style);
    }
    y + lines.len() as u16
}

fn draw_guides(c: &mut Canvas, _h: u16, app: &App) {
    c.text(3, "GUIDE LIBRARY", c.t.label);
    for (i, guide) in GUIDES.iter().enumerate() {
        let y = 4 + i as u16;
        if y >= c.bottom {
            break;
        }
        let style = if i == app.guide_sel {
            c.t.selected
        } else {
            c.t.value
        };
        c.sides(y);
        if i == app.guide_sel {
            fill(c.buf, 1, y, c.w - 2, style);
        }
        put(c.buf, 2, y, guide.title, style, c.w - 4);
    }
    for y in (4 + GUIDES.len() as u16)..c.bottom {
        c.sides(y);
    }
}

fn draw_confirm(c: &mut Canvas, _h: u16, app: &App) {
    let Some(confirm) = &app.confirm else {
        return;
    };
    c.field(3, "SERVICE", &confirm.service);
    c.field(4, "TARGET", &confirm.target);
    let width = panel_width(c.w);
    let mut lines = wrap_lines(&confirm.extra, width);
    lines.push("REQUEST BODY".into());
    lines.extend(wrap_lines(&confirm.body, width));
    let start = app.confirm_scroll.min(lines.len().saturating_sub(1));
    let mut y = 5;
    for line in lines.iter().skip(start) {
        if y >= c.bottom.saturating_sub(3) {
            break;
        }
        c.text(y, line, c.t.value);
        y += 1;
    }
    while y < c.bottom.saturating_sub(2) {
        c.sides(y);
        y += 1;
    }
    let choice = if confirm.yes_selected {
        "No    [Yes]"
    } else {
        "[No]    Yes"
    };
    c.field(c.bottom.saturating_sub(2), "CONFIRM", choice);
    c.text(
        c.bottom.saturating_sub(1),
        "Default is No. Y or ENTER on Yes confirms. ESC cancels.",
        c.t.label,
    );
}

fn draw_screen(c: &mut Canvas, h: u16, app: &App) {
    match app.screen {
        Screen::Dashboard | Screen::Help => draw_dashboard(c, h, app),
        Screen::Malurl => draw_malurl(c, h, app),
        Screen::Msin => draw_msin(c, h, app),
        Screen::MsinDetail => draw_msin_detail(c, h, app),
        Screen::Sia => draw_sia(c, h, app),
        Screen::SiaDetail => draw_sia_detail(c, h, app),
        Screen::Phishing => draw_phishing(c, h, app),
        Screen::Misp => draw_misp(c, h, app),
        Screen::MispDetail => draw_json_detail(c, h, "MISP DETAIL", app.misp_detail.as_ref()),
        Screen::Config => draw_config(c, h, app),
        Screen::Activity => draw_activity(c, h, app),
    }
}

fn draw_dashboard(c: &mut Canvas, _h: u16, app: &App) {
    c.field(3, "MALURL", app.service_state("malurl"));
    c.field(4, "MSIN", app.service_state("msin"));
    c.field(5, "SIA", app.service_state("sia"));
    c.field(6, "PHISHING", app.service_state("phishing"));
    c.field(7, "MISP", app.service_state("misp"));
    c.text(8, "SESSION LOADS", c.t.label);
    c.field(9, "MALURL", &load_line(&app.dashboard_malurl));
    c.field(10, "MSIN", &load_line(&app.dashboard_msin));
    if !app.msin_sev_counts.is_empty() {
        let counts = app
            .msin_sev_counts
            .iter()
            .map(|(sev, n)| format!("{sev}:{n}"))
            .collect::<Vec<_>>()
            .join(" ");
        c.field(11, "MSIN SEV", &counts);
        let filter = format!("filter {}", app.msin_query.filter_label());
        for (i, line) in wrap_lines(&filter, panel_width(c.w)).iter().enumerate() {
            c.text(12 + i as u16, line, c.t.value);
        }
    } else {
        c.field(11, "MSIN SEV", "not loaded");
    }
    let mut row = 12;
    if !app.msin_sev_counts.is_empty() {
        row = 12
            + wrap_lines(
                &format!("filter {}", app.msin_query.filter_label()),
                panel_width(c.w),
            )
            .len() as u16;
    }
    c.field(row, "SIA", &load_line(&app.dashboard_sia));
    if let Some(n) = app.sia_not_actioned {
        c.field(
            row + 1,
            "SIA OPEN",
            &format!("{n} not actioned, filter {}", app.sia_query.filter_label()),
        );
    } else {
        c.field(row + 1, "SIA OPEN", "not loaded");
    }
    c.field(row + 2, "MISP", &load_line(&app.dashboard_misp));
    c.field(row + 3, "PHISHING", &load_line(&app.dashboard_phishing));
    for y in (row + 4)..c.bottom {
        c.sides(y);
    }
}

fn load_line(state: &super::state::LoadState) -> String {
    if state.failed {
        match state.status {
            Some(status) => format!("failed HTTP {status}: {}", state.message),
            None => format!("failed: {}", state.message),
        }
    } else if !state.loaded {
        "not loaded".into()
    } else {
        format!("{}  loaded {}", state.count.unwrap_or(0), state.when)
    }
}

fn draw_malurl(c: &mut Canvas, h: u16, app: &App) {
    let mut y = 3;
    if app.service_state("malurl") != "configured" {
        y = draw_banner(c, y, "Malicious URL is not configured. Open F8.", c.t.error);
    }
    if app.visible_malurl().is_empty() && !app.malurl_load.loaded && !app.malurl_load.failed {
        y = draw_banner(c, y, "No feed has been loaded.", c.t.base);
    } else if app.malurl_load.failed {
        y = draw_banner(
            c,
            y,
            &format!("Load failed: {}", app.malurl_load.message),
            c.t.error,
        );
    } else if app.visible_malurl().is_empty() && app.malurl_load.loaded {
        y = draw_banner(c, y, "The feed returned no URLs.", c.t.base);
    }
    let days = app.malurl_days.to_string();
    c.field_mark(y, "DAYS", &days, app.field == 0);
    let mut extra = draw_field_error(c, y, app, "DAYS", &days);
    c.field_mark(y + 1 + extra, "FILE TYPE", &app.malurl_type, app.field == 1);
    extra += draw_field_error(c, y + 1 + extra, app, "FILE TYPE", &app.malurl_type);
    c.field(
        y + 2 + extra,
        "FETCHED",
        if app.malurl_when.is_empty() {
            "not loaded"
        } else {
            &app.malurl_when
        },
    );
    c.field(
        y + 3 + extra,
        "FILTER",
        if app.filter.is_empty() {
            "(none)"
        } else {
            &app.filter
        },
    );
    let rows = app.visible_malurl();
    draw_list(c, h, y + 4 + extra, &rows, app.sel, "URLS");
}

fn draw_msin(c: &mut Canvas, h: u16, app: &App) {
    let mut y = 3;
    if app.service_state("msin") != "configured" {
        y = draw_banner(c, y, "MSIN is not configured. Open F8.", c.t.error);
    }
    let rows: Vec<String> = app
        .visible_msin()
        .iter()
        .map(|row| {
            format!(
                "{}  {}  {}  {}",
                crate::gui::api::field_or_missing(row, "severity"),
                crate::gui::api::field_or_missing(row, "id"),
                crate::gui::api::field_or_missing(row, "endpoint_hostname"),
                crate::gui::api::field_or_missing(row, "endpoint_ip")
            )
        })
        .collect();
    if rows.is_empty() && !app.msin_load.loaded && !app.msin_load.failed {
        y = draw_banner(
            c,
            y,
            "No MSIN search has been run. Press S to search.",
            c.t.base,
        );
    } else if rows.is_empty() && app.msin_load.failed {
        y = draw_banner(
            c,
            y,
            &format!("Load failed: {}", app.msin_load.message),
            c.t.error,
        );
    } else if rows.is_empty() {
        y = draw_banner(c, y, "The search returned no MSINs.", c.t.base);
    }
    let severity = app.msin_query.severity.join(",");
    c.field_mark(y, "SEVERITY", &severity, app.field == 0);
    let mut extra = draw_field_error(c, y, app, "SEVERITY", &severity);
    let search = format!(
        "{} {}",
        mark_subfield(&app.msin_query.search_field, app.field == 2),
        mark_subfield(
            if app.msin_query.search_string.is_empty() {
                "(empty)"
            } else {
                &app.msin_query.search_string
            },
            app.field == 3
        )
    );
    c.field_mark(y + 1 + extra, "SEARCH", &search, matches!(app.field, 2 | 3));
    extra += draw_field_error(c, y + 1 + extra, app, "SEARCH", &search);
    let filters = format!(
        "{}  age {}  {} {}  size {}",
        mark_subfield(&app.msin_query.include_exclude, app.field == 1),
        mark_subfield(&app.msin_query.age_filter.to_string(), app.field == 4),
        mark_subfield(&app.msin_query.sort_by, app.field == 5),
        mark_subfield(&app.msin_query.order, app.field == 6),
        mark_subfield(&app.msin_query.page_size.to_string(), app.field == 8)
    );
    c.field_mark(
        y + 2 + extra,
        "FILTERS",
        &filters,
        matches!(app.field, 1 | 4 | 5 | 6 | 8),
    );
    extra += draw_field_error(c, y + 2 + extra, app, "FILTERS", &filters);
    let page = format!(
        "{} of {}  total {}",
        app.msin_page, app.msin_total_pages, app.msin_total_count
    );
    c.field_mark(y + 3 + extra, "PAGE", &page, app.field == 7);
    extra += draw_field_error(c, y + 3 + extra, app, "PAGE", &page);
    draw_list(c, h, y + 4 + extra, &rows, app.sel, "MSINS");
}

fn draw_msin_detail(c: &mut Canvas, _h: u16, app: &App) {
    let Some(detail) = &app.msin_detail else {
        c.text(3, "No MSIN detail loaded.", c.t.base);
        return;
    };
    let fields = [
        "id",
        "severity",
        "endpoint_hostname",
        "endpoint_ip",
        "endpoint_port",
        "exposure_id",
        "exposure_taxonomy",
        "exposure_type",
        "exposure_name",
        "source",
        "source_documentation",
        "serverid_raw",
        "cves",
        "endpoint_country",
        "endpoint_region",
        "endpoint_city",
        "exfil_destination_country",
        "exfil_destination_region",
        "exfil_destination_city",
        "exfil_destination_ip",
        "exfil_destination_network",
        "exfil_destination_port",
        "detected_age",
        "observed_datetime",
    ];
    let start = app.detail_scroll.min(fields.len().saturating_sub(1));
    for (i, key) in fields.iter().enumerate().skip(start) {
        let y = 3 + (i - start) as u16;
        if y >= c.bottom {
            break;
        }
        c.field_wide(
            y,
            &key.to_ascii_uppercase(),
            &crate::gui::api::field_or_missing(detail, key),
        );
    }
}

fn draw_sia(c: &mut Canvas, h: u16, app: &App) {
    let mut y = 3;
    if let Some(message) = app.sia_setup_message() {
        y = draw_banner(c, y, &message, c.t.error);
    }
    if app.sia_partial.is_some() || !app.sia_missing_ids.is_empty() {
        y = draw_banner(c, y, "HTTP 207 partial success.", c.t.error);
        y = draw_banner(c, y, "missing_or_unauthorised_ids:", c.t.error);
        for id in &app.sia_missing_ids {
            y = draw_banner(c, y, id, c.t.error);
        }
    }
    let rows: Vec<String> = app
        .visible_sia()
        .iter()
        .map(|row| {
            format!(
                "actioned {}  ticket {}  {}  {}",
                crate::gui::api::field_or_missing(row, "actioned"),
                crate::gui::api::field_or_missing(row, "ticketNumber"),
                crate::gui::api::field_or_missing(row, "dateSent"),
                crate::gui::api::field_or_missing(row, "id")
            )
        })
        .collect();
    if rows.is_empty() && !app.sia_load.loaded && !app.sia_load.failed {
        y = draw_banner(c, y, "No SIA list has been loaded.", c.t.base);
    } else if app.sia_load.failed {
        y = draw_banner(
            c,
            y,
            &format!("Load failed: {}", app.sia_load.message),
            c.t.error,
        );
    } else if rows.is_empty() {
        y = draw_banner(c, y, "The list returned no alerts.", c.t.base);
    }
    let actioned = match app.sia_query.is_actioned {
        Some(true) => "true",
        Some(false) => "false",
        None => "any",
    };
    c.field_mark(y, "ISACTIONED", actioned, app.field == 0);
    let dates = format!(
        "{} {}",
        mark_subfield(&app.sia_query.start_date, app.field == 1),
        mark_subfield(&app.sia_query.end_date, app.field == 2)
    );
    c.field_mark(y + 1, "DATES", &dates, matches!(app.field, 1 | 2));
    let mut extra = draw_field_error(c, y + 1, app, "DATES", &dates);
    let sort = if app.sia_query.sort.is_empty() {
        "(default)".to_string()
    } else {
        app.sia_query.sort.clone()
    };
    c.field_mark(y + 2 + extra, "SORT", &sort, app.field == 3);
    let page = format!(
        "{}  size {}",
        mark_subfield(&app.sia_query.page.to_string(), app.field == 4),
        mark_subfield(&app.sia_query.page_size.to_string(), app.field == 5)
    );
    c.field_mark(y + 3 + extra, "PAGE", &page, matches!(app.field, 4 | 5));
    extra += draw_field_error(c, y + 3 + extra, app, "PAGE", &page);
    draw_list(c, h, y + 4 + extra, &rows, app.sel, "ALERTS");
}

fn draw_sia_detail(c: &mut Canvas, _h: u16, app: &App) {
    let Some(detail) = &app.sia_detail else {
        c.text(3, "No SIA detail loaded.", c.t.base);
        return;
    };
    let lines = crate::sia_format::sia_detail_lines(detail, panel_width(c.w));
    let start = app.detail_scroll.min(lines.len().saturating_sub(1));
    for (i, y) in (3..c.bottom).enumerate() {
        if let Some(line) = lines.get(start + i) {
            c.text(y, line, c.t.value);
        } else {
            c.sides(y);
        }
    }
}

fn draw_save_files(c: &mut Canvas, _h: u16, app: &App) {
    c.text(3, "SAVE PRESENTED FILES", c.t.label);
    let note = "This writes the file metadata returned for this alert. It does not download the original leak file. The saved file contains sensitive alert data.";
    let mut y = draw_banner(c, 4, note, c.t.base);
    y += 1;
    let path_lines = wrap_labelled_path(&app.sia_save_path, panel_width(c.w));
    for line in path_lines {
        if y >= c.bottom {
            break;
        }
        c.text(y, &line, c.t.value);
        y += 1;
    }
}

fn wrap_labelled_path(path: &str, width: usize) -> Vec<String> {
    crate::sia_format::wrap_labelled("PATH", path, width)
}

fn draw_phishing(c: &mut Canvas, h: u16, app: &App) {
    let mut y = 3;
    if let Some(message) = app.phishing_setup_message() {
        y = draw_banner(c, y, &message, c.t.error);
    }
    if app.takedowns.is_empty() {
        y = draw_banner(c, y, "No local submissions.", c.t.base);
    }
    c.field_mark(y, "CLASS", &app.phishing.classification, app.field == 0);
    let mut extra = draw_field_error(c, y, app, "CLASS", &app.phishing.classification);
    c.field_mark(
        y + 1 + extra,
        "RESPONSE",
        if app.phishing.response_required {
            "true"
        } else {
            "false"
        },
        app.field == 1,
    );
    c.field_mark(
        y + 2 + extra,
        "COMMENT",
        &app.phishing.comment,
        app.field == 2,
    );
    c.field_mark(
        y + 3 + extra,
        "PRIMARY",
        &app.phishing.primary_json,
        app.field == 3,
    );
    extra += draw_field_error(c, y + 3 + extra, app, "PRIMARY", &app.phishing.primary_json);
    c.field_mark(
        y + 4 + extra,
        "RELATED",
        &app.phishing.related_json,
        app.field == 4,
    );
    extra += draw_field_error(c, y + 4 + extra, app, "RELATED", &app.phishing.related_json);
    c.field_mark(
        y + 5 + extra,
        "PAYLOAD",
        &app.phishing_payload_path,
        app.field == 5,
    );
    c.text(
        y + 6 + extra,
        "LOCAL SUBMISSIONS (not an AusCert status)",
        c.t.label,
    );
    let rows = app.takedowns.clone();
    draw_list(c, h, y + 7 + extra, &rows, app.sel, "LOCAL");
    if !app.phishing_result.is_empty() {
        c.text(c.bottom.saturating_sub(1), &app.phishing_result, c.t.value);
    }
}

fn draw_misp(c: &mut Canvas, h: u16, app: &App) {
    let mut y = 3;
    if app.service_state("misp") != "configured" {
        y = draw_banner(
            c,
            y,
            "MISP URL is not configured. An AusCert MISP hostname is not assumed.",
            c.t.error,
        );
    }
    let rows: Vec<String> = app
        .visible_misp()
        .iter()
        .map(|row| {
            if crate::gui::api::misp_row_is_version(row) {
                crate::gui::api::misp_version_line(row)
            } else if crate::gui::api::misp_row_is_event(row) {
                format!(
                    "{}  {}  {}",
                    crate::gui::api::field_or_missing(row, "id"),
                    crate::gui::api::field_or_missing(row, "date"),
                    crate::gui::api::field_or_missing(row, "info")
                )
            } else {
                format!(
                    "{}  {}  {}  {}  {}  {}",
                    crate::gui::api::field_or_missing(row, "event_id"),
                    crate::gui::api::field_or_missing(row, "type"),
                    crate::gui::api::field_or_missing(row, "category"),
                    crate::gui::api::field_or_missing(row, "value"),
                    crate::gui::api::field_or_missing(row, "tags"),
                    crate::gui::api::field_or_missing(row, "timestamp")
                )
            }
        })
        .collect();
    if rows.is_empty() && !app.misp_load.loaded && !app.misp_load.failed {
        y = draw_banner(c, y, "No MISP request has been run.", c.t.base);
    } else if app.misp_load.failed {
        y = draw_banner(
            c,
            y,
            &format!("Load failed: {}", app.misp_load.message),
            c.t.error,
        );
    } else if rows.is_empty() {
        y = draw_banner(c, y, "The request returned no rows.", c.t.base);
    }
    let modes = [
        "version",
        "events",
        "event",
        "attribute",
        "attribute search",
        "event search",
    ];
    c.field_mark(
        y,
        "MODE",
        modes.get(app.misp_mode).copied().unwrap_or("version"),
        app.field == 0,
    );
    c.field_mark(y + 1, "ID", &app.misp_id, app.field == 1);
    let extra = draw_field_error(c, y + 1, app, "ID", &app.misp_id);
    c.field_mark(
        y + 2 + extra,
        "VALUE",
        &app.misp_search.value,
        app.field == 2,
    );
    c.field_mark(
        y + 3 + extra,
        "TYPE/CAT",
        &format!(
            "{} {}",
            mark_subfield(&app.misp_search.type_name, app.field == 3),
            mark_subfield(&app.misp_search.category, app.field == 4)
        ),
        matches!(app.field, 3 | 4),
    );
    c.field_mark(y + 4 + extra, "TAGS", &app.misp_search.tags, app.field == 5);
    c.field_mark(y + 5 + extra, "LAST", &app.misp_search.last, app.field == 6);
    c.field_mark(y + 6 + extra, "PAGE", &app.misp_search.page, app.field == 7);
    c.field_mark(
        y + 7 + extra,
        "LIMIT",
        &app.misp_search.limit,
        app.field == 8,
    );
    draw_list(c, h, y + 8 + extra, &rows, app.sel, "RESULTS");
}

fn draw_json_detail(c: &mut Canvas, _h: u16, title: &str, value: Option<&serde_json::Value>) {
    c.text(3, title, c.t.label);
    let text = value
        .map(crate::gui::api::json_text)
        .unwrap_or_else(|| "not loaded".into());
    let lines: Vec<&str> = text.lines().collect();
    for (i, y) in (4..c.bottom).enumerate() {
        if let Some(line) = lines.get(i) {
            c.text(y, line, c.t.value);
        } else {
            c.sides(y);
        }
    }
}

fn draw_config(c: &mut Canvas, _h: u16, app: &App) {
    let labels = [
        "PORTAL KEY",
        "MISP URL",
        "MISP KEY",
        "PHISHING URL",
        "SIA URL",
        "MALURL",
        "MSIN URL",
        "FILE",
    ];
    for (i, label) in labels.iter().enumerate() {
        let y = 3 + i as u16;
        let name = crate::gui::state::config_field_name(i);
        let mut value = app.config_values.get(i).cloned().unwrap_or_default();
        if app.editing && app.field == i && matches!(i, 0 | 2) {
            value = "*".repeat(app.config_values[i].chars().count());
        }
        if setting_from_env(name) {
            value = format!("{value}  (from environment variable)");
        }
        let style = if app.field == i {
            c.t.selected
        } else {
            c.t.value
        };
        c.sides(y);
        if app.field == i {
            fill(c.buf, 1, y, c.w - 2, style);
        }
        put(
            c.buf,
            2,
            y,
            &format!("{label:<12}: {value}"),
            style,
            c.w - 4,
        );
    }
    let mut config_value = app
        .config_values
        .get(app.field)
        .cloned()
        .unwrap_or_default();
    if app.editing && matches!(app.field, 0 | 2) {
        config_value = "*".repeat(config_value.chars().count());
    }
    if setting_from_env(crate::gui::state::config_field_name(app.field)) {
        config_value = format!("{config_value}  (from environment variable)");
    }
    let extra = draw_field_error_on(
        c,
        3 + app.field as u16,
        app,
        "CONFIG",
        &config_value,
        Some(11),
    );
    let start = if extra == 0 { 11 } else { 12 };
    for y in start..c.bottom {
        c.sides(y);
    }
}

fn draw_activity(c: &mut Canvas, h: u16, app: &App) {
    c.text(
        3,
        "Local record only. Not evidence that AusCert acted.",
        c.t.label,
    );
    draw_list(c, h, 4, &app.activity_lines, app.sel, "LOG");
}

fn mark_subfield(value: &str, selected: bool) -> String {
    if selected {
        format!("[{value}]")
    } else {
        value.to_string()
    }
}

fn draw_field_error(c: &mut Canvas, y: u16, app: &App, field: &str, value: &str) -> u16 {
    draw_field_error_on(c, y, app, field, value, None)
}

fn draw_field_error_on(
    c: &mut Canvas,
    y: u16,
    app: &App,
    field: &str,
    value: &str,
    overflow_y: Option<u16>,
) -> u16 {
    if app.field_error_on.as_deref() != Some(field) {
        return 0;
    }
    let Some(message) = app.field_error.as_deref() else {
        return 0;
    };
    let value_end = 16 + value.chars().count() as u16;
    let start = value_end.saturating_add(2);
    let room = c.w.saturating_sub(1).saturating_sub(start);
    if message.chars().count() as u16 <= room && start < c.w.saturating_sub(1) {
        put(c.buf, start, y, message, c.t.error, room);
        0
    } else {
        let next = overflow_y.unwrap_or(y + 1);
        if next < c.buf.area.height.saturating_sub(6) {
            c.text(next, message, c.t.error);
            1
        } else {
            0
        }
    }
}

fn draw_list(c: &mut Canvas, _h: u16, top: u16, rows: &[String], sel: usize, title: &str) {
    c.text(top, &format!("{title} ({})", rows.len()), c.t.label);
    let first = top + 1;
    let last = c.bottom.saturating_sub(1);
    if first > last {
        return;
    }
    let visible = (last - first + 1) as usize;
    let offset = if sel >= visible { sel + 1 - visible } else { 0 };
    for (i, y) in (first..=last).enumerate() {
        c.sides(y);
        let idx = offset + i;
        let selected = idx == sel && idx < rows.len();
        let style = if selected { c.t.selected } else { c.t.value };
        if selected {
            fill(c.buf, 1, y, c.w - 2, style);
        }
        if let Some(row) = rows.get(idx) {
            let lead = if selected { "►" } else { " " };
            put(
                c.buf,
                2,
                y,
                &format!("{lead}{}", fit(row, (c.w - 5) as usize)),
                style,
                c.w - 4,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, StoredConfig};
    use crate::gui::state::App;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;
    use std::path::PathBuf;

    fn app() -> App {
        App::new(Config {
            path: PathBuf::from("/tmp/secops-cli-gui-test.toml"),
            stored: StoredConfig::default(),
            portal_api_key: Some("placeholder-portal-key".into()),
            misp_url: Some("https://misp.example.test".into()),
            misp_auth_key: Some("placeholder-misp-key".into()),
            phishing_base_url: None,
            sias_base_url: None,
            malurl_base_url: "https://portal.auscert.org.au/api/v1/malurl".into(),
            msin_base_url: "https://portal.auscert.org.au/api/msins/v1".into(),
        })
    }

    fn empty_config_app() -> App {
        App::new(Config {
            path: PathBuf::from("/tmp/secops-cli-gui-empty.toml"),
            stored: StoredConfig::default(),
            portal_api_key: None,
            misp_url: None,
            misp_auth_key: None,
            phishing_base_url: None,
            sias_base_url: None,
            malurl_base_url: "https://portal.auscert.org.au/api/v1/malurl".into(),
            msin_base_url: "https://portal.auscert.org.au/api/msins/v1".into(),
        })
    }

    fn inner_text(b: &Buffer) -> String {
        (0..b.area.height)
            .map(|y| {
                (1..b.area.width.saturating_sub(1))
                    .map(|x| b[(x, y)].symbol().to_string())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn joined_words(b: &Buffer) -> String {
        inner_text(b)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn assert_intact(b: &Buffer, message: &str) {
        let text = joined_words(b);
        assert!(
            text.contains(message),
            "missing intact message {message:?} in:\n{}",
            all_text(b)
        );
    }

    fn visible_help_words(source: &str, w: u16, h: u16) -> Vec<String> {
        let rows = h.saturating_sub(7).saturating_sub(4) + 1;
        wrap_lines(source, panel_width(w))
            .into_iter()
            .take(rows as usize)
            .flat_map(|line| {
                line.split_whitespace()
                    .map(ToOwned::to_owned)
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    fn assert_help_not_cut_mid_word(b: &Buffer, source: &str) {
        let width = panel_width(b.area.width);
        for line in wrap_lines(source, width) {
            assert!(
                line.chars().count() <= width,
                "wrapped line wider than panel: {line}"
            );
        }
        let rendered_tokens: Vec<String> = inner_text(b)
            .split_whitespace()
            .map(ToOwned::to_owned)
            .collect();
        for word in visible_help_words(source, b.area.width, b.area.height) {
            if word.chars().count() <= width {
                assert!(
                    rendered_tokens.iter().any(|token| token == &word),
                    "help word {word:?} missing or cut mid-word in:\n{}",
                    all_text(b)
                );
            }
        }
    }

    fn render_to(app: &mut App, w: u16, h: u16) -> Buffer {
        let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
        term.draw(|f| draw(f, app, Theme::color())).unwrap();
        term.backend().buffer().clone()
    }

    fn row_text(b: &Buffer, y: u16) -> String {
        (0..b.area.width)
            .map(|x| b[(x, y)].symbol().to_string())
            .collect()
    }

    fn all_text(b: &Buffer) -> String {
        (0..b.area.height)
            .map(|y| row_text(b, y))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn dashboard_layout_matches_dos_frame() {
        let mut app = app();
        let b = render_to(&mut app, 80, 24);
        assert!(row_text(&b, 0).starts_with("╔═"));
        let title = row_text(&b, 1);
        assert!(title.contains("SECOPS-CLI"), "{title}");
        assert!(title.contains("DASHBOARD"), "{title}");
        assert_eq!(b[(5, 3)].bg, Color::Blue);
        assert_eq!(b[(20, 3)].fg, Color::Cyan);
        let text = all_text(&b);
        assert!(text.contains("not loaded"));
        assert!(!text.contains("placeholder-portal-key"));
        assert!(row_text(&b, 23).starts_with("╚═"));
    }

    #[test]
    fn too_small_terminal_message() {
        let mut app = app();
        let b = render_to(&mut app, 60, 20);
        assert!(row_text(&b, 0).contains("need at least 80x24, now 60x20"));
    }

    #[test]
    fn control_chars_are_stripped_from_display() {
        let mut app = app();
        app.screen = Screen::Malurl;
        app.malurl_lines = vec!["evil\u{1b}[2Jurl.example.test".into()];
        app.malurl_load.loaded = true;
        let b = render_to(&mut app, 80, 24);
        assert!(!all_text(&b).contains('\u{1b}'));
    }

    #[test]
    fn wrap_keeps_words_intact() {
        let lines = wrap_lines("configured, not configured, or base URL missing.", 20);
        assert!(lines.iter().all(|line| line.chars().count() <= 20));
        assert_eq!(
            lines
                .join(" ")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" "),
            "configured, not configured, or base URL missing."
        );
        assert!(!lines
            .iter()
            .any(|line| line.ends_with("ba") && !line.contains("base")));
    }

    fn check_not_configured_and_empty(w: u16, h: u16) {
        let cases = [
            (
                Screen::Malurl,
                "Malicious URL is not configured. Open F8.",
                "No feed has been loaded.",
            ),
            (
                Screen::Msin,
                "MSIN is not configured. Open F8.",
                "No MSIN search has been run. Press S to search.",
            ),
            (
                Screen::Sia,
                "SIA base URL is missing. Set SIA URL on F8 to https://sia.auscert.org.au/api/v1. The portal API key is also missing. Set it on F8 as PORTAL KEY.",
                "No SIA list has been loaded.",
            ),
            (
                Screen::Phishing,
                "Phishing base URL is missing. Set PHISHING URL on F8 to https://submit.auscert.org.au/api/v1. The portal API key is also missing. Set it on F8 as PORTAL KEY.",
                "No local submissions.",
            ),
            (
                Screen::Misp,
                "MISP URL is not configured. An AusCert MISP hostname is not assumed.",
                "No MISP request has been run.",
            ),
        ];
        for (screen, missing, empty) in cases {
            let mut app = empty_config_app();
            app.screen = screen;
            let b = render_to(&mut app, w, h);
            assert_intact(&b, missing);
            assert_intact(&b, empty);
            let text = all_text(&b);
            assert!(
                !text.contains("1s not configured"),
                "overlapping DAYS row:\n{text}"
            );
            assert!(
                !text.contains("(0)earch"),
                "overlapping MSIN empty state:\n{text}"
            );
            assert!(!text.contains("anyissing"), "overlapping SIA row:\n{text}");
            assert!(
                !text.contains("Email. The guide"),
                "overlapping phishing row:\n{text}"
            );
            assert!(
                !text.contains("versiongured"),
                "overlapping MISP row:\n{text}"
            );
        }

        let mut configured = app();
        configured.config.phishing_base_url = Some("https://takedown.example.test/api".into());
        configured.config.sias_base_url = Some("https://sias.example.test/api".into());
        for screen in [
            Screen::Malurl,
            Screen::Msin,
            Screen::Sia,
            Screen::Phishing,
            Screen::Misp,
        ] {
            configured.screen = screen;
            let b = render_to(&mut configured, w, h);
            let empty = match screen {
                Screen::Malurl => "No feed has been loaded.",
                Screen::Msin => "No MSIN search has been run. Press S to search.",
                Screen::Sia => "No SIA list has been loaded.",
                Screen::Phishing => "No local submissions.",
                Screen::Misp => "No MISP request has been run.",
                _ => "",
            };
            assert_intact(&b, empty);
        }
    }

    #[test]
    fn not_configured_and_empty_messages_are_intact_at_80x24() {
        check_not_configured_and_empty(80, 24);
    }

    #[test]
    fn not_configured_and_empty_messages_are_intact_at_100x30() {
        check_not_configured_and_empty(100, 30);
    }

    fn check_help_wrap(w: u16, h: u16) {
        let mut app = empty_config_app();
        app.screen = Screen::Dashboard;
        app.overlay = Overlay::Help;
        let source = app.help_text();
        let b = render_to(&mut app, w, h);
        assert_help_not_cut_mid_word(&b, &source);
        assert_intact(&b, "or base URL missing");
        assert_intact(&b, "Secrets are never shown.");

        app.overlay = Overlay::GuideView;
        app.guide_sel = 0;
        let guide = crate::docs::GUIDES[0].body;
        let b = render_to(&mut app, w, h);
        assert_help_not_cut_mid_word(&b, guide);
    }

    #[test]
    fn help_and_guide_wrap_at_80x24() {
        check_help_wrap(80, 24);
    }

    #[test]
    fn help_and_guide_wrap_at_100x30() {
        check_help_wrap(100, 30);
    }

    fn check_function_keys(w: u16, h: u16, screen: Screen) {
        let mut app = app();
        app.screen = screen;
        let b = render_to(&mut app, w, h);
        let text = joined_words(&b);
        for label in [
            "F1 Help",
            "F2 Dashboard",
            "F3 Malicious URLs",
            "F4 MSINs",
            "F5 SIAs",
            "F6 Phishing",
            "F7 MISP",
            "F8 Configuration",
            "F9 Activity",
        ] {
            assert!(
                text.contains(label),
                "missing {label} at {w}x{h} on {:?}:\n{}",
                screen,
                all_text(&b)
            );
        }
        let keys = format!("{}\n{}", row_text(&b, h - 3), row_text(&b, h - 2));
        assert!(!keys.contains('~'), "function key text clipped:\n{keys}");
        if screen == Screen::Dashboard {
            assert!(
                !row_text(&b, h - 2).contains("ESC Back"),
                "dashboard should not show ESC Back:\n{}",
                row_text(&b, h - 2)
            );
        } else {
            assert!(
                text.contains("ESC Back"),
                "missing ESC Back on {:?}:\n{}",
                screen,
                all_text(&b)
            );
        }
    }

    #[test]
    fn function_keys_listed_at_80x24() {
        check_function_keys(80, 24, Screen::Dashboard);
        check_function_keys(80, 24, Screen::Malurl);
        check_function_keys(80, 24, Screen::Phishing);
    }

    #[test]
    fn function_keys_listed_at_100x30() {
        check_function_keys(100, 30, Screen::Dashboard);
        check_function_keys(100, 30, Screen::Msin);
        check_function_keys(100, 30, Screen::Config);
    }

    #[test]
    fn phishing_and_sia_name_the_missing_portal_key() {
        let mut key_missing = app();
        key_missing.config.portal_api_key = None;
        key_missing.config.phishing_base_url = Some("https://takedown.example.test/api".into());
        key_missing.config.sias_base_url = Some("https://sias.example.test/api".into());
        key_missing.screen = Screen::Phishing;
        let b = render_to(&mut key_missing, 80, 24);
        assert_intact(
            &b,
            "The portal API key is missing. Set it on F8 as PORTAL KEY.",
        );
        assert!(!all_text(&b).contains("placeholder-portal-key"));

        key_missing.screen = Screen::Sia;
        let b = render_to(&mut key_missing, 100, 30);
        assert_intact(
            &b,
            "The portal API key is missing. Set it on F8 as PORTAL KEY.",
        );

        let mut both = empty_config_app();
        both.screen = Screen::Phishing;
        let b = render_to(&mut both, 80, 24);
        assert_intact(&b, "Phishing base URL is missing");
        assert_intact(&b, "portal API key is also missing");
        assert_intact(&b, "PHISHING URL");
        assert_intact(&b, "PORTAL KEY");

        both.screen = Screen::Sia;
        let b = render_to(&mut both, 80, 24);
        assert_intact(&b, "SIA base URL is missing");
        assert_intact(&b, "portal API key is also missing");

        let mut config = app();
        config.screen = Screen::Config;
        let b = render_to(&mut config, 80, 24);
        assert_intact(&b, "PHISHING URL");
        assert!(!all_text(&b).contains("placeholder-portal-key"));
    }

    fn check_titles_and_action_keys(w: u16, h: u16) {
        let mut app = app();
        app.screen = Screen::Dashboard;
        app.overlay = Overlay::Help;
        let b = render_to(&mut app, w, h);
        assert!(row_text(&b, 1).contains("HELP"), "{}", row_text(&b, 1));
        assert!(
            joined_words(&b).contains("ENTER Guides"),
            "{}",
            all_text(&b)
        );
        assert!(joined_words(&b).contains("F1 Help"), "{}", all_text(&b));

        app.overlay = Overlay::Guides;
        let b = render_to(&mut app, w, h);
        assert!(
            row_text(&b, 1).contains("GUIDE LIBRARY"),
            "{}",
            row_text(&b, 1)
        );
        let text = joined_words(&b);
        assert!(text.contains("UP/DOWN Scroll"), "{text}");
        assert!(text.contains("ENTER Guides"), "{text}");
        assert!(text.contains("/ Search"), "{text}");
        assert!(text.contains("ESC Back"), "{text}");
        assert!(text.contains("F3 Malicious URLs"), "{text}");

        app.overlay = Overlay::GuideView;
        app.guide_sel = 0;
        app.info("Guide: Malicious URL. UP/DOWN scroll, / search, ESC back to the library.");
        let b = render_to(&mut app, w, h);
        assert!(row_text(&b, 1).contains("GUIDE"), "{}", row_text(&b, 1));
        assert!(
            !row_text(&b, 1).contains("DASHBOARD"),
            "{}",
            row_text(&b, 1)
        );
        assert!(
            joined_words(&b).contains("Guide: Malicious URL"),
            "{}",
            all_text(&b)
        );
        assert!(joined_words(&b).contains("/ Search"), "{}", all_text(&b));

        app.overlay = Overlay::None;
        app.screen = Screen::Malurl;
        let b = render_to(&mut app, w, h);
        let text = joined_words(&b);
        assert!(text.contains("ENTER Load"), "{text}");
        assert!(text.contains("E Export"), "{text}");
        assert!(text.contains("F9 Activity"), "{text}");
        let action = row_text(&b, h - 4);
        assert!(!action.contains('~'), "action keys clipped: {action}");
    }

    #[test]
    fn titles_and_action_keys_at_80x24() {
        check_titles_and_action_keys(80, 24);
    }

    #[test]
    fn titles_and_action_keys_at_100x30() {
        check_titles_and_action_keys(100, 30);
    }

    fn render_every_screen(w: u16, h: u16) {
        let screens = [
            Screen::Dashboard,
            Screen::Malurl,
            Screen::Msin,
            Screen::MsinDetail,
            Screen::Sia,
            Screen::SiaDetail,
            Screen::Phishing,
            Screen::Misp,
            Screen::MispDetail,
            Screen::Config,
            Screen::Activity,
        ];
        for screen in screens {
            let mut app = empty_config_app();
            app.screen = screen;
            let b = render_to(&mut app, w, h);
            assert!(row_text(&b, 0).starts_with("╔═"), "{}", all_text(&b));
            assert!(row_text(&b, h - 1).starts_with("╚═"), "{}", all_text(&b));
            let text = joined_words(&b);
            assert!(text.contains("F1 Help"), "{}", all_text(&b));
            assert!(text.contains("F8 Configuration"), "{}", all_text(&b));
            if screen != Screen::Dashboard {
                assert!(text.contains("ESC Back"), "{}", all_text(&b));
            }
            assert!(!all_text(&b).contains("placeholder-portal-key"));
            for y in 3..h - 6 {
                let row = row_text(&b, y);
                let chars: Vec<char> = row.chars().collect();
                assert_eq!(
                    chars[0],
                    '║',
                    "missing left border row {y}:\n{}",
                    all_text(&b)
                );
                assert_eq!(
                    chars[chars.len() - 1],
                    '║',
                    "missing right border row {y}:\n{}",
                    all_text(&b)
                );
            }
        }
        for overlay in [
            Overlay::Help,
            Overlay::Guides,
            Overlay::GuideView,
            Overlay::Confirm,
            Overlay::Export,
            Overlay::Filter,
            Overlay::SaveFiles,
        ] {
            let mut app = empty_config_app();
            app.overlay = overlay.clone();
            if overlay == Overlay::Confirm {
                app.confirm = Some(crate::gui::state::ConfirmState {
                    service: "Phishing Takedown".into(),
                    target: "Phishing Email".into(),
                    body: "{}".into(),
                    extra: "POST /submit".into(),
                    yes_selected: false,
                    write: crate::gui::state::WriteKind::Phishing {
                        body: serde_json::json!({}),
                    },
                });
            }
            let b = render_to(&mut app, w, h);
            let title = row_text(&b, 1);
            match overlay {
                Overlay::Help => assert!(title.contains("HELP"), "{title}"),
                Overlay::Guides => assert!(title.contains("GUIDE LIBRARY"), "{title}"),
                Overlay::GuideView => assert!(title.contains("GUIDE"), "{title}"),
                Overlay::Confirm => assert!(title.contains("CONFIRM"), "{title}"),
                Overlay::Export => assert!(title.contains("EXPORT"), "{title}"),
                Overlay::Filter => assert!(title.contains("FILTER"), "{title}"),
                Overlay::SaveFiles => assert!(title.contains("SAVE FILES"), "{title}"),
                _ => {}
            }
            assert!(joined_words(&b).contains("F1 Help"), "{}", all_text(&b));
            for y in 3..h - 6 {
                let row = row_text(&b, y);
                let chars: Vec<char> = row.chars().collect();
                assert_eq!(
                    chars[0],
                    '║',
                    "missing left border row {y}:\n{}",
                    all_text(&b)
                );
                assert_eq!(
                    chars[chars.len() - 1],
                    '║',
                    "missing right border row {y}:\n{}",
                    all_text(&b)
                );
            }
        }
    }

    #[test]
    fn every_screen_renders_at_80x24() {
        render_every_screen(80, 24);
    }

    #[test]
    fn every_screen_renders_at_100x30() {
        render_every_screen(100, 30);
    }

    #[test]
    fn validation_error_appears_beside_the_field() {
        let mut app = app();
        app.screen = Screen::Msin;
        app.msin_query.page_size = 0;
        app.on_key(ratatui::crossterm::event::KeyEvent::from(
            ratatui::crossterm::event::KeyCode::Char('s'),
        ));
        assert_eq!(app.field_error_on.as_deref(), Some("FILTERS"));
        let b = render_to(&mut app, 80, 24);
        let text = all_text(&b);
        assert!(
            text.contains("page_size must be between 1 and 100"),
            "{text}"
        );
        let filters = (0..24)
            .map(|y| row_text(&b, y))
            .find(|row| row.contains("FILTERS"))
            .expect("FILTERS row");
        assert!(filters.contains("size 0"), "{filters}");
        assert!(!filters.contains("totainvalid"), "{text}");
        let page = (0..24)
            .map(|y| row_text(&b, y))
            .find(|row| row.contains("PAGE"))
            .expect("PAGE row");
        assert!(page.contains("1 of"), "{page}");
        assert!(!page.contains("page_size must"), "{page}");
    }

    #[test]
    fn selected_field_is_highlighted() {
        for screen in [
            Screen::Malurl,
            Screen::Msin,
            Screen::Sia,
            Screen::Phishing,
            Screen::Misp,
            Screen::Config,
        ] {
            let mut app = app();
            app.screen = screen;
            app.field = 0;
            let b = render_to(&mut app, 80, 24);
            let label = match screen {
                Screen::Malurl => "DAYS",
                Screen::Msin => "SEVERITY",
                Screen::Sia => "ISACTIONED",
                Screen::Phishing => "CLASS",
                Screen::Misp => "MODE",
                Screen::Config => "PORTAL KEY",
                _ => "",
            };
            let y = (0..24)
                .find(|row| row_text(&b, *row).contains(label))
                .unwrap_or_else(|| panic!("missing {label} on {screen:?}"));
            let cell = &b[(2, y)];
            assert_eq!(
                cell.bg,
                ratatui::style::Color::Yellow,
                "{screen:?} {label} row is not highlighted:\n{}",
                all_text(&b)
            );
        }
    }

    #[test]
    fn tab_is_listed_on_malurl_msin_and_sia() {
        for screen in [Screen::Malurl, Screen::Msin, Screen::Sia] {
            let mut app = app();
            app.screen = screen;
            let b = render_to(&mut app, 80, 24);
            let action = row_text(&b, 20);
            assert!(action.contains("TAB Field"), "{action}");
            assert!(joined_words(&b).contains("F1 Help"), "{}", all_text(&b));
        }
    }

    #[test]
    fn msin_detail_labels_and_scroll() {
        let mut app = app();
        app.screen = Screen::MsinDetail;
        app.msin_detail = Some(serde_json::json!({
            "id": "abcdEFGH1234_-xyz7890",
            "endpoint_hostname": "host01.example.test",
            "exposure_taxonomy": "tax",
            "source_documentation": "doc",
            "endpoint_country": "AU",
            "endpoint_region": "QLD",
            "observed_datetime": "2026-01-02 00:00:00+1000"
        }));
        let b = render_to(&mut app, 80, 24);
        let text = all_text(&b);
        assert!(text.contains("ENDPOINT_HOSTNAME"), "{text}");
        assert!(text.contains("host01.example.test"), "{text}");
        assert!(!text.contains("ENDPOINT_HOSTNhost"), "{text}");
        assert!(
            !text.contains("observed_datetime") && !text.contains("OBSERVED_DATETIME"),
            "{text}"
        );
        app.detail_scroll = 20;
        let b = render_to(&mut app, 80, 24);
        assert!(
            all_text(&b).contains("OBSERVED_DATETIME"),
            "{}",
            all_text(&b)
        );
    }

    #[test]
    fn sia_row_shows_actioned_at_80_columns() {
        let mut app = app();
        app.screen = Screen::Sia;
        app.sia_load.loaded = true;
        app.sia_rows = vec![serde_json::json!({
            "id": "546af863-1a22-4a68-a0ee-f96b05c776bf",
            "dateSent": "2026-01-02T00:00:00.000Z",
            "ticketNumber": 52047,
            "actioned": false
        })];
        let b = render_to(&mut app, 80, 24);
        let row = (0..24)
            .map(|y| row_text(&b, y))
            .find(|line| line.contains("52047"))
            .expect("sia row");
        assert!(row.contains("actioned false"), "{row}");
    }

    #[test]
    fn dashboard_shows_the_full_msin_severity_filter() {
        let mut app = app();
        app.msin_sev_counts = vec![("high".into(), 1)];
        let b = render_to(&mut app, 100, 30);
        let text = joined_words(&b);
        assert!(text.contains("severity=low,medium,high,critical"), "{text}");
    }

    #[test]
    fn bulk_confirm_shows_ids_and_closing_brackets() {
        let mut app = app();
        app.screen = Screen::Sia;
        app.overlay = Overlay::Confirm;
        app.confirm = Some(crate::gui::state::ConfirmState {
            service: "Sensitive Information Alerts".into(),
            target: "4 alerts".into(),
            body: "{\n  \"actioned\": [\n    {\"id\": \"1\"},\n    {\"id\": \"2\"},\n    {\"id\": \"3\"},\n    {\"id\": \"4\"}\n  ]\n}".into(),
            extra: "Bulk change of 4 alerts. The guide does not expand object fields. This tool uses id and actioned, the same assumption as the CLI. Ids: one, two, three, four".into(),
            yes_selected: false,
            write: crate::gui::state::WriteKind::SiaBulk {
                body: serde_json::json!({}),
            },
        });
        let b = render_to(&mut app, 100, 30);
        let text = all_text(&b);
        assert!(text.contains("Ids:"), "{text}");
        assert!(text.contains("four") || text.contains('}'), "{text}");
        app.confirm_scroll = 8;
        let b = render_to(&mut app, 100, 30);
        assert!(all_text(&b).contains('}'), "{}", all_text(&b));
    }

    #[test]
    fn bulk_207_missing_ids_are_fully_visible() {
        let ids = [
            "546af863-1a22-4a68-a0ee-f96b05c776b2",
            "11111111-2222-4333-8444-555555555555",
        ];
        for (w, h) in [(80, 24), (100, 30)] {
            let mut app = app();
            app.screen = Screen::Sia;
            app.sia_load.loaded = true;
            app.sia_partial = Some(format!(
                "HTTP 207 partial success. missing_or_unauthorised_ids: {}",
                ids.join(", ")
            ));
            app.sia_missing_ids = ids.iter().map(|id| (*id).to_string()).collect();
            app.error(app.sia_partial.clone().unwrap());
            let b = render_to(&mut app, w, h);
            let text = all_text(&b);
            assert!(text.contains("HTTP 207 partial success"), "{text}");
            for id in ids {
                assert!(
                    text.contains(id),
                    "missing id {id} not fully visible at {w}x{h}:\n{text}"
                );
            }
        }
    }

    #[test]
    fn misp_version_row_shows_version_fields() {
        let mut app = app();
        app.screen = Screen::Misp;
        app.misp_mode = 0;
        app.misp_load.loaded = true;
        app.misp_rows = vec![serde_json::json!({
            "filter_sightings": false,
            "perm_sync": true,
            "version": "2.4.222"
        })];
        let b = render_to(&mut app, 80, 24);
        let text = all_text(&b);
        assert!(text.contains("version 2.4.222"), "{text}");
        let row = (0..24)
            .map(|y| row_text(&b, y))
            .find(|line| line.contains("2.4.222"))
            .expect("version row");
        assert!(row.contains("version 2.4.222"), "{row}");
        let row = (0..24)
            .map(|y| row_text(&b, y))
            .find(|line| line.contains("2.4.222"))
            .expect("version row");
        assert!(!row.contains("not provided"), "{row}");
    }

    #[test]
    fn selected_subfield_is_marked() {
        let mut app = app();
        app.screen = Screen::Msin;
        app.field = 4;
        let b = render_to(&mut app, 80, 24);
        let filters = (0..24)
            .map(|y| row_text(&b, y))
            .find(|row| row.contains("FILTERS"))
            .expect("FILTERS row");
        assert!(filters.contains("age [2]"), "{filters}");
        assert!(!filters.contains("[include]"), "{filters}");
    }

    #[test]
    fn misp_event_rows_show_id_date_and_info() {
        for (w, h) in [(80, 24), (100, 30)] {
            let mut app = app();
            app.screen = Screen::Misp;
            app.misp_mode = 1;
            app.misp_load.loaded = true;
            app.misp_rows = vec![
                serde_json::json!({"id":"15313","date":"2026-01-15","info":"example event"}),
                serde_json::json!({"id":"15314","date":"2026-01-16","info":"second event"}),
            ];
            let b = render_to(&mut app, w, h);
            let text = all_text(&b);
            assert!(text.contains("15313"), "{text}");
            assert!(text.contains("2026-01-15"), "{text}");
            assert!(text.contains("example event"), "{text}");
            assert!(text.contains("15314"), "{text}");
            assert!(text.contains("second event"), "{text}");
            let event_row = (0..h)
                .map(|y| row_text(&b, y))
                .find(|row| row.contains("15313"))
                .expect("event row");
            assert!(
                !event_row.contains("not provided"),
                "event row used attribute fields: {event_row}"
            );
        }

        let mut search = app();
        search.screen = Screen::Misp;
        search.misp_mode = 5;
        search.misp_load.loaded = true;
        search.misp_rows = crate::gui::api::misp_event_rows(&serde_json::json!({
            "response": [
                {"Event": {"id":"15313","date":"2026-01-15","info":"example event"}},
                {"id":"15314","date":"2026-01-16","info":"second event"}
            ]
        }));
        let b = render_to(&mut search, 80, 24);
        let text = all_text(&b);
        assert!(text.contains("15313"), "{text}");
        assert!(text.contains("example event"), "{text}");
        assert!(text.contains("second event"), "{text}");
    }

    fn sia_detail_fixture() -> serde_json::Value {
        serde_json::json!({
            "id": "3261d8b7-70c6-43d4-9d6d-7665f15a1fe7",
            "dateSent": "2026-01-02T00:00:00.000Z",
            "ticketNumber": 2215309,
            "actioned": false,
            "actionedDate": null,
            "credText": "Example credential text for host.example.test that continues across many words so wrapping can be checked without dropping any of the original sentence.",
            "files": [
                {
                    "fileNameSanitised": "dump-one.txt-aaaa1111",
                    "source": "ExampleSource",
                    "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "size": 1594,
                    "downloaded": "2026-01-02T00:00:00.000Z"
                }
            ],
            "memberMatches": {
                "count": 1,
                "matches": [{
                    "raw": "alice@example.test:placeholder-secret-one",
                    "fileSha256": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
                    "parsed": {
                        "credType": "email",
                        "user": "alice@example.test",
                        "password": "placeholder-secret-one"
                    }
                }]
            }
        })
    }

    fn check_sia_detail_readable(w: u16, h: u16) {
        let mut app = app();
        app.screen = Screen::SiaDetail;
        app.sia_detail = Some(sia_detail_fixture());
        let b = render_to(&mut app, w, h);
        let text = joined_words(&b);
        assert!(
            row_text(&b, 1).contains("SECOPS-CLI"),
            "{}",
            row_text(&b, 1)
        );
        assert!(
            row_text(&b, 1).contains("SIA DETAIL"),
            "{}",
            row_text(&b, 1)
        );
        assert!(text.contains("ticketNumber"), "{text}");
        assert!(text.contains("2215309"), "{text}");
        assert!(text.contains("credText"), "{text}");
        assert!(
            !all_text(&b).contains("{\"fileNameSanitised\""),
            "{}",
            all_text(&b)
        );
        assert!(text.contains("Example"), "{text}");
        assert!(
            joined_words(&b).contains("S Save files"),
            "{}",
            all_text(&b)
        );
        app.detail_scroll = 6;
        let b = render_to(&mut app, w, h);
        let scrolled = joined_words(&b);
        assert!(
            scrolled.contains("fileNameSanitised")
                || scrolled.contains("dump-one.txt-aaaa1111")
                || scrolled.contains("memberMatches")
                || scrolled.contains("match"),
            "{}",
            all_text(&b)
        );
        let lines =
            crate::sia_format::sia_detail_lines(app.sia_detail.as_ref().unwrap(), panel_width(w));
        let full = lines.join("\n");
        for word in "Example credential text for host.example.test that continues across many words so wrapping can be checked without dropping any of the original sentence.".split_whitespace() {
            assert!(full.contains(word), "dropped credText word {word}");
        }
        assert!(full.contains("placeholder-secret-one"), "{full}");
        assert!(full.contains("fileNameSanitised"), "{full}");
    }

    #[test]
    fn sia_detail_is_readable_at_80x24() {
        check_sia_detail_readable(80, 24);
        let mut app = app();
        app.screen = Screen::SiaDetail;
        app.sia_detail = Some(sia_detail_fixture());
        app.detail_scroll = 8;
        let b = render_to(&mut app, 80, 24);
        let text = joined_words(&b);
        assert!(
            text.contains("fileNameSanitised")
                || text.contains("memberMatches")
                || text.contains("match"),
            "{}",
            all_text(&b)
        );
    }

    #[test]
    fn sia_detail_is_readable_at_120x30() {
        check_sia_detail_readable(120, 30);
    }

    fn compact_screen(b: &Buffer) -> String {
        all_text(b)
            .chars()
            .filter(|ch| {
                !ch.is_whitespace()
                    && *ch != '║'
                    && *ch != '═'
                    && *ch != '╔'
                    && *ch != '╗'
                    && *ch != '╚'
                    && *ch != '╝'
                    && *ch != '╠'
                    && *ch != '╣'
            })
            .collect()
    }

    #[test]
    fn save_files_prompt_and_confirmation_show_the_full_path() {
        let path = "/Users/analyst/Library/Application Support/secops-cli/sia-3261d8b7-70c6-43d4-9d6d-7665f15a1fe7-files.json";
        let mut app = app();
        app.screen = Screen::SiaDetail;
        app.sia_detail = Some(sia_detail_fixture());
        app.overlay = Overlay::SaveFiles;
        app.sia_save_path = path.into();
        app.info("Save the file metadata presented on this alert. This is not the original leak file. Edit the path, then ENTER. ESC cancels.");
        let b = render_to(&mut app, 80, 24);
        let compact = compact_screen(&b);
        assert!(
            compact.contains(
                &path
                    .chars()
                    .filter(|ch| !ch.is_whitespace())
                    .collect::<String>()
            ),
            "save prompt clipped the path:\n{}",
            all_text(&b)
        );
        assert!(
            joined_words(&b).contains("does not download the original leak file"),
            "{}",
            all_text(&b)
        );
        assert!(
            joined_words(&b).contains("sensitive alert data"),
            "{}",
            all_text(&b)
        );

        app.overlay = Overlay::None;
        app.info(format!(
            "Saved presented file metadata to {path}. This is not the original leak file. The saved file contains sensitive alert data."
        ));
        let b = render_to(&mut app, 80, 24);
        let compact = compact_screen(&b);
        assert!(
            compact.contains(
                &path
                    .chars()
                    .filter(|ch| !ch.is_whitespace())
                    .collect::<String>()
            ),
            "save confirmation clipped the path:\n{}",
            all_text(&b)
        );
        assert!(
            joined_words(&b).contains("not the original leak file"),
            "{}",
            all_text(&b)
        );
        assert!(
            joined_words(&b).contains("sensitive alert data"),
            "{}",
            all_text(&b)
        );

        let b = render_to(&mut app, 120, 30);
        let compact = compact_screen(&b);
        assert!(
            compact.contains(
                &path
                    .chars()
                    .filter(|ch| !ch.is_whitespace())
                    .collect::<String>()
            ),
            "wide confirmation clipped the path:\n{}",
            all_text(&b)
        );
    }

    #[test]
    fn file_type_error_stays_beside_the_value() {
        let mut app = app();
        app.screen = Screen::Malurl;
        app.malurl_type = "bad".into();
        let _ = app.on_key(ratatui::crossterm::event::KeyEvent::from(
            ratatui::crossterm::event::KeyCode::Enter,
        ));
        assert_eq!(app.field_error_on.as_deref(), Some("FILE TYPE"));
        let b = render_to(&mut app, 80, 24);
        let text = all_text(&b);
        let row = (0..24)
            .map(|y| row_text(&b, y))
            .find(|line| line.contains("FILE TYPE"))
            .expect("FILE TYPE row");
        assert!(row.contains("bad"), "{row}");
        assert!(text.contains("fileType must be txt, stix or xml"), "{text}");
        assert!(!row.contains("bafileType"), "{row}");
    }
}
