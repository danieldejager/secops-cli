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
        self.sides(y);
        let x = put(self.buf, 2, y, &format!("{label:<12}: "), self.t.label, 14);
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

fn key_bar(app: &App) -> Vec<(&'static str, &'static str)> {
    if app.overlay == Overlay::Confirm {
        return vec![("Y", "Yes"), ("N/ESC", "No"), ("LEFT/RIGHT", "Choice")];
    }
    if app.overlay == Overlay::Export {
        return vec![("C", "CSV"), ("J", "JSON"), ("ESC", "Cancel")];
    }
    if app.overlay == Overlay::Help
        || app.overlay == Overlay::Guides
        || app.overlay == Overlay::GuideView
    {
        return vec![
            ("UP/DOWN", "Scroll"),
            ("ENTER", "Guides"),
            ("/", "Search"),
            ("ESC", "Back"),
        ];
    }
    match app.screen {
        Screen::Dashboard => vec![("F1", "Help"), ("R", "Refresh"), ("Q", "Quit")],
        Screen::Malurl => vec![
            ("ENTER", "Load"),
            ("/", "Filter"),
            ("E", "Export"),
            ("C", "Copy"),
            ("R", "Refresh"),
            ("Q", "Quit"),
        ],
        Screen::Msin => vec![
            ("S", "Search"),
            ("N/P", "Page"),
            ("ENTER", "Detail"),
            ("E", "Export"),
            ("Q", "Quit"),
        ],
        Screen::Sia => vec![
            ("S", "List"),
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
            ("ENTER", "Read"),
            ("TAB", "Field"),
            ("E", "Export"),
            ("Q", "Quit"),
        ],
        Screen::Config => vec![("ENTER", "Edit"), ("TAB", "Field"), ("Q", "Quit")],
        Screen::Activity => vec![("UP/DOWN", "Move"), ("R", "Reload"), ("Q", "Quit")],
        Screen::MsinDetail | Screen::SiaDetail | Screen::MispDetail => {
            vec![
                ("ESC", "Back"),
                ("E", "Export"),
                ("C", "Copy"),
                ("Q", "Quit"),
            ]
        }
        Screen::Help => vec![("ENTER", "Guides"), ("ESC", "Back"), ("Q", "Quit")],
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
    let mut c = Canvas { buf, w, t };
    c.hline(0, "╔", "═", "╗");
    c.sides(1);
    let left = format!("▓▓ SECOPS-CLI {}", short_version());
    put(c.buf, 2, 1, &left, t.label, w - 3);
    let right = app.screen.title();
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
        _ => draw_screen(&mut c, h, app),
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
    c.hline(h - 4, "╠", "═", "╣");
    c.text(h - 3, &status, status_style);
    c.sides(h - 2);
    let mut x = 2;
    for (k, label) in key_bar(app) {
        x = put(c.buf, x, h - 2, k, t.key, w.saturating_sub(1 + x));
        x = put(
            c.buf,
            x,
            h - 2,
            &format!(" {label}   "),
            t.base,
            w.saturating_sub(1 + x),
        );
    }
    c.hline(h - 1, "╚", "═", "╝");
    app.page_rows = h.saturating_sub(16) as usize;
}

fn draw_text_panel(c: &mut Canvas, h: u16, title: &str, text: &str, scroll: usize) {
    c.text(3, title, c.t.label);
    let lines: Vec<&str> = text.lines().collect();
    let first = 4;
    let last = h.saturating_sub(5);
    for (i, y) in (first..=last).enumerate() {
        if let Some(line) = lines.get(scroll + i) {
            c.text(y, line, c.t.value);
        } else {
            c.sides(y);
        }
    }
}

fn draw_guides(c: &mut Canvas, h: u16, app: &App) {
    c.text(3, "GUIDE LIBRARY", c.t.label);
    for (i, guide) in GUIDES.iter().enumerate() {
        let y = 5 + i as u16;
        if y >= h - 4 {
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
    for y in (5 + GUIDES.len() as u16)..(h - 4) {
        c.sides(y);
    }
}

fn draw_confirm(c: &mut Canvas, h: u16, app: &App) {
    let Some(confirm) = &app.confirm else {
        return;
    };
    c.field(3, "SERVICE", &confirm.service);
    c.field(4, "TARGET", &confirm.target);
    c.text(5, &confirm.extra, c.t.label);
    c.text(6, "REQUEST BODY", c.t.label);
    let lines: Vec<&str> = confirm.body.lines().collect();
    let mut y = 7;
    for line in lines {
        if y >= h - 7 {
            break;
        }
        c.text(y, line, c.t.value);
        y += 1;
    }
    while y < h - 6 {
        c.sides(y);
        y += 1;
    }
    let choice = if confirm.yes_selected {
        "No    [Yes]"
    } else {
        "[No]    Yes"
    };
    c.field(h - 6, "CONFIRM", choice);
    c.text(
        h - 5,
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

fn draw_dashboard(c: &mut Canvas, h: u16, app: &App) {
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
        c.field(
            11,
            "MSIN SEV",
            &format!("{counts}  filter {}", app.msin_query.filter_label()),
        );
    } else {
        c.field(11, "MSIN SEV", "not loaded");
    }
    c.field(12, "SIA", &load_line(&app.dashboard_sia));
    if let Some(n) = app.sia_not_actioned {
        c.field(
            13,
            "SIA OPEN",
            &format!("{n} not actioned, filter {}", app.sia_query.filter_label()),
        );
    } else {
        c.field(13, "SIA OPEN", "not loaded");
    }
    c.field(14, "MISP", &load_line(&app.dashboard_misp));
    c.field(15, "PHISHING", &load_line(&app.dashboard_phishing));
    for y in 16..h - 4 {
        c.sides(y);
    }
}

fn load_line(state: &super::state::LoadState) -> String {
    if state.failed {
        let code = state
            .status
            .map(|s| format!("HTTP {s}"))
            .unwrap_or_else(|| "failed".into());
        format!("failed {code}: {}", state.message)
    } else if !state.loaded {
        "not loaded".into()
    } else {
        format!("{}  loaded {}", state.count.unwrap_or(0), state.when)
    }
}

fn draw_malurl(c: &mut Canvas, h: u16, app: &App) {
    if app.service_state("malurl") != "configured" {
        c.text(3, "Malicious URL is not configured. Open F8.", c.t.error);
    }
    c.field(3, "DAYS", &app.malurl_days.to_string());
    c.field(4, "FILE TYPE", &app.malurl_type);
    c.field(
        5,
        "FETCHED",
        if app.malurl_when.is_empty() {
            "not loaded"
        } else {
            &app.malurl_when
        },
    );
    c.field(
        6,
        "FILTER",
        if app.filter.is_empty() {
            "(none)"
        } else {
            &app.filter
        },
    );
    let rows = app.visible_malurl();
    draw_list(c, h, 8, &rows, app.sel, "URLS");
}

fn draw_msin(c: &mut Canvas, h: u16, app: &App) {
    if app.service_state("msin") != "configured" {
        c.text(3, "MSIN is not configured. Open F8.", c.t.error);
    }
    c.field(3, "SEVERITY", &app.msin_query.severity.join(","));
    c.field(
        4,
        "SEARCH",
        &format!(
            "{} {}",
            app.msin_query.search_field, app.msin_query.search_string
        ),
    );
    c.field(
        5,
        "PAGE",
        &format!(
            "{} of {}  total {}",
            app.msin_page, app.msin_total_pages, app.msin_total_count
        ),
    );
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
        c.text(
            7,
            "No MSIN search has been run. Press S to search.",
            c.t.base,
        );
    } else if rows.is_empty() && app.msin_load.failed {
        c.text(
            7,
            &format!("Load failed: {}", app.msin_load.message),
            c.t.error,
        );
    } else if rows.is_empty() {
        c.text(7, "The search returned no MSINs.", c.t.base);
    }
    draw_list(c, h, 7, &rows, app.sel, "MSINS");
}

fn draw_msin_detail(c: &mut Canvas, h: u16, app: &App) {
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
    for (i, key) in fields.iter().enumerate() {
        let y = 3 + i as u16;
        if y >= h - 4 {
            break;
        }
        c.field(
            y,
            &key.to_ascii_uppercase(),
            &crate::gui::api::field_or_missing(detail, key),
        );
    }
}

fn draw_sia(c: &mut Canvas, h: u16, app: &App) {
    if app.service_state("sia") == "base URL missing" {
        c.text(
            3,
            "SIA base URL is missing. The guide gives no host. Open F8.",
            c.t.error,
        );
    }
    let actioned = match app.sia_query.is_actioned {
        Some(true) => "true",
        Some(false) => "false",
        None => "any",
    };
    c.field(3, "ISACTIONED", actioned);
    c.field(
        4,
        "DATES",
        &format!("{} {}", app.sia_query.start_date, app.sia_query.end_date),
    );
    c.field(
        5,
        "SORT",
        if app.sia_query.sort.is_empty() {
            "(default)"
        } else {
            &app.sia_query.sort
        },
    );
    let rows: Vec<String> = app
        .visible_sia()
        .iter()
        .map(|row| {
            format!(
                "{}  {}  ticket {}  actioned {}",
                crate::gui::api::field_or_missing(row, "id"),
                crate::gui::api::field_or_missing(row, "dateSent"),
                crate::gui::api::field_or_missing(row, "ticketNumber"),
                crate::gui::api::field_or_missing(row, "actioned")
            )
        })
        .collect();
    draw_list(c, h, 7, &rows, app.sel, "ALERTS");
}

fn draw_sia_detail(c: &mut Canvas, h: u16, app: &App) {
    let Some(detail) = &app.sia_detail else {
        c.text(3, "No SIA detail loaded.", c.t.base);
        return;
    };
    let fields = [
        "id",
        "dateSent",
        "ticketNumber",
        "actioned",
        "actionedDate",
        "memberMatches",
        "files",
        "credText",
    ];
    for (i, key) in fields.iter().enumerate() {
        let y = 3 + i as u16;
        if y >= h - 4 {
            break;
        }
        c.field(
            y,
            &key.to_ascii_uppercase(),
            &crate::gui::api::field_or_missing(detail, key),
        );
    }
}

fn draw_phishing(c: &mut Canvas, h: u16, app: &App) {
    if app.service_state("phishing") == "base URL missing" {
        c.text(
            3,
            "Phishing base URL is missing. The guide gives no host. Open F8.",
            c.t.error,
        );
    }
    c.field(3, "CLASS", &app.phishing.classification);
    c.field(
        4,
        "RESPONSE",
        if app.phishing.response_required {
            "true"
        } else {
            "false"
        },
    );
    c.field(5, "COMMENT", &app.phishing.comment);
    c.field(6, "PRIMARY", &app.phishing.primary_json);
    c.field(7, "RELATED", &app.phishing.related_json);
    c.field(8, "PAYLOAD", &app.phishing_payload_path);
    c.text(9, "LOCAL SUBMISSIONS (not an AusCert status)", c.t.label);
    let rows = app.takedowns.clone();
    draw_list(c, h, 10, &rows, app.sel, "LOCAL");
    if !app.phishing_result.is_empty() {
        c.text(h - 5, &app.phishing_result, c.t.value);
    }
}

fn draw_misp(c: &mut Canvas, h: u16, app: &App) {
    if app.service_state("misp") != "configured" {
        c.text(
            3,
            "MISP URL is not configured. An AusCert MISP hostname is not assumed.",
            c.t.error,
        );
    }
    let modes = [
        "version",
        "events",
        "event",
        "attribute",
        "attribute search",
        "event search",
    ];
    c.field(
        3,
        "MODE",
        modes.get(app.misp_mode).copied().unwrap_or("version"),
    );
    c.field(4, "ID", &app.misp_id);
    c.field(5, "VALUE", &app.misp_search.value);
    c.field(
        6,
        "TYPE/CAT",
        &format!("{} {}", app.misp_search.type_name, app.misp_search.category),
    );
    let rows: Vec<String> = app
        .visible_misp()
        .iter()
        .map(|row| {
            format!(
                "{}  {}  {}  {}  {}  {}",
                crate::gui::api::field_or_missing(row, "event_id"),
                crate::gui::api::field_or_missing(row, "type"),
                crate::gui::api::field_or_missing(row, "category"),
                crate::gui::api::field_or_missing(row, "value"),
                crate::gui::api::field_or_missing(row, "tags"),
                crate::gui::api::field_or_missing(row, "timestamp")
            )
        })
        .collect();
    draw_list(c, h, 8, &rows, app.sel, "RESULTS");
}

fn draw_json_detail(c: &mut Canvas, h: u16, title: &str, value: Option<&serde_json::Value>) {
    c.text(3, title, c.t.label);
    let text = value
        .map(crate::gui::api::json_text)
        .unwrap_or_else(|| "not loaded".into());
    let lines: Vec<&str> = text.lines().collect();
    for (i, y) in (4..h - 4).enumerate() {
        if let Some(line) = lines.get(i) {
            c.text(y, line, c.t.value);
        } else {
            c.sides(y);
        }
    }
}

fn draw_config(c: &mut Canvas, h: u16, app: &App) {
    let labels = [
        "PORTAL KEY",
        "MISP URL",
        "MISP KEY",
        "PHISHING",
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
    for y in 12..h - 4 {
        c.sides(y);
    }
}

fn draw_activity(c: &mut Canvas, h: u16, app: &App) {
    c.text(
        3,
        "Local record only. Not evidence that AusCert acted.",
        c.t.label,
    );
    draw_list(c, h, 5, &app.activity_lines, app.sel, "LOG");
}

fn draw_list(c: &mut Canvas, h: u16, top: u16, rows: &[String], sel: usize, title: &str) {
    c.text(top, &format!("{title} ({})", rows.len()), c.t.label);
    let first = top + 1;
    let last = h.saturating_sub(5);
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
}
