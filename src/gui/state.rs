//! Pure UI state for `secops gui`. Key events go in, state comes out.
//! Network work is returned as an Action so tests can run without a terminal.

use super::api::{MispSearch, MsinQuery, PhishingDraft, SiaQuery};
use crate::config::{mask_secret, present_or_missing, setting_from_env, Config};
use crate::docs::{screen_help, GUIDES};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use serde_json::Value;

pub const MIN_W: u16 = 80;
pub const MIN_H: u16 = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Help,
    Dashboard,
    Malurl,
    Msin,
    MsinDetail,
    Sia,
    SiaDetail,
    Phishing,
    Misp,
    MispDetail,
    Config,
    Activity,
}

impl Screen {
    pub fn title(self) -> &'static str {
        match self {
            Screen::Help => "HELP",
            Screen::Dashboard => "DASHBOARD",
            Screen::Malurl => "MALICIOUS URLS",
            Screen::Msin | Screen::MsinDetail => "MSINS",
            Screen::Sia | Screen::SiaDetail => "SIA",
            Screen::Phishing => "PHISHING",
            Screen::Misp | Screen::MispDetail => "MISP",
            Screen::Config => "CONFIGURATION",
            Screen::Activity => "ACTIVITY",
        }
    }

    pub fn from_fkey(n: u8) -> Option<Self> {
        match n {
            1 => Some(Screen::Help),
            2 => Some(Screen::Dashboard),
            3 => Some(Screen::Malurl),
            4 => Some(Screen::Msin),
            5 => Some(Screen::Sia),
            6 => Some(Screen::Phishing),
            7 => Some(Screen::Misp),
            8 => Some(Screen::Config),
            9 => Some(Screen::Activity),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusKind {
    Info,
    Loading,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Overlay {
    None,
    Help,
    Guides,
    GuideView,
    Confirm,
    Export,
    ExportCred,
    Filter,
    SaveFiles,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    None,
    Quit,
    Fetch(FetchKind),
    Write(WriteKind),
    Copy(String),
    Export { json: bool, include_cred: bool },
    SaveConfig,
    SaveSiaFiles { path: String },
}

#[derive(Debug, Clone, PartialEq)]
pub enum FetchKind {
    Malurl {
        days: u8,
        file_type: String,
        refresh: bool,
    },
    MsinSearch,
    MsinGet {
        id: String,
    },
    SiaList,
    SiaGet {
        id: String,
    },
    MispVersion,
    MispEvents,
    MispEvent {
        id: String,
    },
    MispAttribute {
        id: String,
    },
    MispAttrSearch,
    MispEventSearch,
}

#[derive(Debug, Clone, PartialEq)]
pub enum WriteKind {
    SiaAction { id: String, actioned: bool },
    SiaBulk { body: Value },
    Phishing { body: Value },
}

#[derive(Debug, Clone)]
pub struct LoadState {
    pub loaded: bool,
    pub failed: bool,
    pub status: Option<u16>,
    pub message: String,
    pub when: String,
    pub count: Option<usize>,
}

impl Default for LoadState {
    fn default() -> Self {
        Self {
            loaded: false,
            failed: false,
            status: None,
            message: "not loaded".into(),
            when: String::new(),
            count: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConfirmState {
    pub service: String,
    pub target: String,
    pub body: String,
    pub extra: String,
    pub yes_selected: bool,
    pub write: WriteKind,
}

pub struct App {
    pub screen: Screen,
    pub previous: Screen,
    pub nav_stack: Vec<Screen>,
    pub overlay: Overlay,
    pub field_error: Option<String>,
    pub field_error_on: Option<String>,
    pub status: String,
    pub status_kind: StatusKind,
    pub page_rows: usize,
    pub config: Config,
    pub loading: bool,
    pub request_id: u64,
    pub write_in_flight: bool,
    pub confirm: Option<ConfirmState>,
    pub filter: String,
    pub filter_mode: bool,
    pub help_scroll: usize,
    pub guide_sel: usize,
    pub guide_scroll: usize,
    pub guide_search: String,
    pub field: usize,
    pub editing: bool,
    pub sel: usize,
    pub detail_scroll: usize,
    pub confirm_scroll: usize,

    pub malurl_days: u8,
    pub malurl_type: String,
    pub malurl_lines: Vec<String>,
    pub malurl_raw: String,
    pub malurl_when: String,
    pub malurl_cache_key: String,
    pub malurl_load: LoadState,

    pub msin_query: MsinQuery,
    pub msin_rows: Vec<Value>,
    pub msin_pages: Vec<(u32, Vec<Value>)>,
    pub msin_page: u32,
    pub msin_total_pages: u32,
    pub msin_total_count: u32,
    pub msin_detail: Option<Value>,
    pub msin_load: LoadState,
    pub msin_sev_counts: Vec<(String, usize)>,

    pub sia_query: SiaQuery,
    pub sia_rows: Vec<Value>,
    pub sia_detail: Option<Value>,
    pub sia_load: LoadState,
    pub sia_not_actioned: Option<usize>,
    pub sia_bulk_raw: String,
    pub sia_bulk_mode: bool,
    pub sia_save_path: String,

    pub phishing: PhishingDraft,
    pub phishing_preview: String,
    pub phishing_result: String,
    pub phishing_load: LoadState,
    pub phishing_payload_path: String,
    pub takedowns: Vec<String>,

    pub misp_mode: usize,
    pub misp_id: String,
    pub misp_search: MispSearch,
    pub misp_rows: Vec<Value>,
    pub misp_detail: Option<Value>,
    pub misp_load: LoadState,

    pub config_values: Vec<String>,
    pub activity_lines: Vec<String>,

    pub dashboard_malurl: LoadState,
    pub dashboard_msin: LoadState,
    pub dashboard_sia: LoadState,
    pub dashboard_misp: LoadState,
    pub dashboard_phishing: LoadState,
    pub sia_partial: Option<String>,
    pub sia_missing_ids: Vec<String>,
}

impl App {
    pub fn new(config: Config) -> Self {
        let mut app = Self {
            screen: Screen::Dashboard,
            previous: Screen::Dashboard,
            nav_stack: Vec::new(),
            overlay: Overlay::None,
            field_error: None,
            field_error_on: None,
            status: "Q quits. ESC goes back from other screens.".into(),
            status_kind: StatusKind::Info,
            page_rows: 8,
            config,
            loading: false,
            request_id: 0,
            write_in_flight: false,
            confirm: None,
            filter: String::new(),
            filter_mode: false,
            help_scroll: 0,
            guide_sel: 0,
            guide_scroll: 0,
            guide_search: String::new(),
            field: 0,
            editing: false,
            sel: 0,
            detail_scroll: 0,
            confirm_scroll: 0,
            malurl_days: 1,
            malurl_type: "txt".into(),
            malurl_lines: Vec::new(),
            malurl_raw: String::new(),
            malurl_when: String::new(),
            malurl_cache_key: String::new(),
            malurl_load: LoadState::default(),
            msin_query: MsinQuery::documented_default(),
            msin_rows: Vec::new(),
            msin_pages: Vec::new(),
            msin_page: 1,
            msin_total_pages: 0,
            msin_total_count: 0,
            msin_detail: None,
            msin_load: LoadState::default(),
            msin_sev_counts: Vec::new(),
            sia_query: SiaQuery::documented_default(),
            sia_rows: Vec::new(),
            sia_detail: None,
            sia_load: LoadState::default(),
            sia_not_actioned: None,
            sia_bulk_raw: String::new(),
            sia_bulk_mode: false,
            sia_save_path: String::new(),
            phishing: PhishingDraft::new(),
            phishing_preview: String::new(),
            phishing_result: String::new(),
            phishing_load: LoadState::default(),
            phishing_payload_path: String::new(),
            takedowns: crate::activity::read_takedowns().unwrap_or_default(),
            misp_mode: 0,
            misp_id: String::new(),
            misp_search: MispSearch::default(),
            misp_rows: Vec::new(),
            misp_detail: None,
            misp_load: LoadState::default(),
            config_values: vec![String::new(); 8],
            activity_lines: crate::activity::read_lines().unwrap_or_default(),
            dashboard_malurl: LoadState::default(),
            dashboard_msin: LoadState::default(),
            dashboard_sia: LoadState::default(),
            dashboard_misp: LoadState::default(),
            dashboard_phishing: LoadState::default(),
            sia_partial: None,
            sia_missing_ids: Vec::new(),
        };
        app.refresh_config_labels();
        app
    }

    pub fn secrets(&self) -> Vec<String> {
        super::api::secrets_of(&self.config)
    }

    pub fn info(&mut self, text: impl Into<String>) {
        self.status = text.into();
        self.status_kind = StatusKind::Info;
    }

    pub fn error(&mut self, text: impl Into<String>) {
        self.status = text.into();
        self.status_kind = StatusKind::Error;
    }

    pub fn field_invalid(&mut self, field: &str, text: impl Into<String>) {
        let text = text.into();
        self.field_error = Some(text.clone());
        self.field_error_on = Some(field.to_string());
        self.error(text);
    }

    pub fn clear_field_error(&mut self) {
        self.field_error = None;
        self.field_error_on = None;
    }

    pub fn screen_status(&self) -> String {
        match self.overlay {
            Overlay::Help => "Help for this screen. ENTER opens the guide library.".into(),
            Overlay::Guides => "Guide library. ENTER opens a guide.".into(),
            Overlay::GuideView => {
                let title = crate::docs::GUIDES
                    .get(self.guide_sel)
                    .map(|guide| guide.title)
                    .unwrap_or("guide");
                format!("Guide: {title}. UP/DOWN scroll, / search, ESC back to the library.")
            }
            _ => match self.screen {
                Screen::Dashboard => "Q quits. ESC goes back from other screens.".into(),
                other => format!("{}  F1 help", other.title()),
            },
        }
    }

    pub fn loading_msg(&mut self, text: impl Into<String>) {
        self.status = text.into();
        self.status_kind = StatusKind::Loading;
        self.loading = true;
    }

    pub fn help_text(&self) -> String {
        let mut text = String::new();
        text.push_str(&crate::docs::with_key_steps(screen_help(
            self.screen.title(),
        )));
        text
    }

    pub fn refresh_config_labels(&mut self) {
        self.config_values = vec![
            mask_secret(self.config.portal_api_key.as_deref()),
            present_or_missing(self.config.misp_url.as_deref()),
            mask_secret(self.config.misp_auth_key.as_deref()),
            present_or_missing(self.config.phishing_base_url.as_deref()),
            present_or_missing(self.config.sias_base_url.as_deref()),
            self.config.malurl_base_url.clone(),
            self.config.msin_base_url.clone(),
            self.config.path.display().to_string(),
        ];
    }

    pub fn service_state(&self, service: &str) -> &'static str {
        match service {
            "malurl" => {
                if self
                    .config
                    .portal_api_key
                    .as_deref()
                    .unwrap_or("")
                    .is_empty()
                {
                    "not configured"
                } else if self.config.malurl_base_url.is_empty() {
                    "base URL missing"
                } else {
                    "configured"
                }
            }
            "msin" => {
                if self
                    .config
                    .portal_api_key
                    .as_deref()
                    .unwrap_or("")
                    .is_empty()
                {
                    "not configured"
                } else if self.config.msin_base_url.is_empty() {
                    "base URL missing"
                } else {
                    "configured"
                }
            }
            "sia" => {
                if self
                    .config
                    .sias_base_url
                    .as_deref()
                    .unwrap_or("")
                    .is_empty()
                {
                    "base URL missing"
                } else if self
                    .config
                    .portal_api_key
                    .as_deref()
                    .unwrap_or("")
                    .is_empty()
                {
                    "not configured"
                } else {
                    "configured"
                }
            }
            "phishing" => {
                if self
                    .config
                    .phishing_base_url
                    .as_deref()
                    .unwrap_or("")
                    .is_empty()
                {
                    "base URL missing"
                } else if self
                    .config
                    .portal_api_key
                    .as_deref()
                    .unwrap_or("")
                    .is_empty()
                {
                    "not configured"
                } else {
                    "configured"
                }
            }
            "misp" => {
                if self.config.misp_url.as_deref().unwrap_or("").is_empty() {
                    "base URL missing"
                } else if self
                    .config
                    .misp_auth_key
                    .as_deref()
                    .unwrap_or("")
                    .is_empty()
                {
                    "not configured"
                } else {
                    "configured"
                }
            }
            _ => "not configured",
        }
    }

    pub fn on_key(&mut self, k: KeyEvent) -> Action {
        if k.kind == KeyEventKind::Release {
            return Action::None;
        }
        if k.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(k.code, KeyCode::Char('c') | KeyCode::Char('C'))
        {
            return Action::Quit;
        }
        if let KeyCode::F(n) = k.code {
            if let Some(screen) = Screen::from_fkey(n) {
                return self.open_screen(screen);
            }
        }
        match self.overlay {
            Overlay::Confirm => return self.key_confirm(k.code),
            Overlay::Export => return self.key_export(k.code),
            Overlay::ExportCred => return self.key_export_cred(k.code),
            Overlay::Help => return self.key_help(k.code),
            Overlay::Guides => return self.key_guides(k.code),
            Overlay::GuideView => return self.key_guide_view(k.code),
            Overlay::Filter => return self.key_filter(k),
            Overlay::SaveFiles => return self.key_save_files(k),
            Overlay::None => {}
        }
        if k.code == KeyCode::Esc {
            return self.on_esc();
        }
        if !self.editing && matches!(k.code, KeyCode::Char('q') | KeyCode::Char('Q')) {
            return Action::Quit;
        }
        match self.screen {
            Screen::Help => self.key_help_screen(k),
            Screen::Dashboard => self.key_dashboard(k.code),
            Screen::Malurl => self.key_malurl(k),
            Screen::Msin => self.key_msin(k),
            Screen::MsinDetail => self.key_detail_common(k.code),
            Screen::Sia => self.key_sia(k),
            Screen::SiaDetail => self.key_sia_detail(k.code),
            Screen::Phishing => self.key_phishing(k),
            Screen::Misp => self.key_misp(k),
            Screen::MispDetail => self.key_detail_common(k.code),
            Screen::Config => self.key_config(k),
            Screen::Activity => self.key_activity(k.code),
        }
    }

    fn open_screen(&mut self, screen: Screen) -> Action {
        if self.loading {
            self.error("A request is running. ESC cancels it.");
            return Action::None;
        }
        if screen == Screen::Help {
            self.previous = if self.screen == Screen::Help {
                self.previous
            } else {
                self.screen
            };
            self.overlay = Overlay::Help;
            self.help_scroll = 0;
            self.info("Help for this screen. ENTER opens the guide library.");
            return Action::None;
        }
        if self.screen != screen {
            self.nav_stack.push(self.screen);
        }
        self.screen = screen;
        self.overlay = Overlay::None;
        self.editing = false;
        self.field = 0;
        self.sel = 0;
        self.filter_mode = false;
        if screen == Screen::Activity {
            self.activity_lines = crate::activity::read_lines().unwrap_or_default();
        }
        if screen == Screen::Config {
            if let Ok(cfg) = Config::load() {
                self.config = cfg;
            }
            self.refresh_config_labels();
        }
        self.info(format!("{}  F1 help", screen.title()));
        Action::None
    }

    fn finish_edit_for_tab(&mut self, code: KeyCode) -> bool {
        if matches!(code, KeyCode::Tab | KeyCode::BackTab) {
            self.editing = false;
            true
        } else {
            false
        }
    }

    fn on_esc(&mut self) -> Action {
        if self.loading {
            self.request_id = self.request_id.wrapping_add(1);
            self.loading = false;
            self.write_in_flight = false;
            self.info("Request cancelled.");
            return Action::None;
        }
        if self.editing {
            self.editing = false;
            if self.screen == Screen::Config {
                crate::sanitize::clear_secret(&mut self.config_values[self.field]);
                self.refresh_config_labels();
            }
            self.info("Edit cancelled.");
            return Action::None;
        }
        match self.screen {
            Screen::MsinDetail => {
                self.screen = Screen::Msin;
                self.info("Back to MSIN list.");
            }
            Screen::SiaDetail => {
                self.screen = Screen::Sia;
                self.info("Back to SIA list.");
            }
            Screen::MispDetail => {
                self.screen = Screen::Misp;
                self.info("Back to MISP.");
            }
            Screen::Help => {
                self.screen = self.previous;
            }
            Screen::Dashboard => {
                self.info("Dashboard");
            }
            _ => {
                let back = self.nav_stack.pop().unwrap_or(Screen::Dashboard);
                self.screen = back;
                self.info(format!("Back to {}.", back.title()));
            }
        }
        Action::None
    }

    pub fn portal_key_missing(&self) -> bool {
        self.config
            .portal_api_key
            .as_deref()
            .unwrap_or("")
            .is_empty()
    }

    pub fn phishing_setup_message(&self) -> Option<String> {
        let url_missing = self
            .config
            .phishing_base_url
            .as_deref()
            .unwrap_or("")
            .is_empty();
        let key_missing = self.portal_key_missing();
        match (url_missing, key_missing) {
            (true, true) => Some(
                "Phishing base URL is missing. Set PHISHING URL on F8 to https://submit.auscert.org.au/api/v1. The portal API key is also missing. Set it on F8 as PORTAL KEY."
                    .into(),
            ),
            (true, false) => Some(
                "Phishing base URL is missing. Set PHISHING URL on F8 to https://submit.auscert.org.au/api/v1."
                    .into(),
            ),
            (false, true) => Some(
                "The portal API key is missing. Set it on F8 as PORTAL KEY.".into(),
            ),
            (false, false) => None,
        }
    }

    pub fn sia_setup_message(&self) -> Option<String> {
        let url_missing = self
            .config
            .sias_base_url
            .as_deref()
            .unwrap_or("")
            .is_empty();
        let key_missing = self.portal_key_missing();
        match (url_missing, key_missing) {
            (true, true) => Some(
                "SIA base URL is missing. Set SIA URL on F8 to https://sia.auscert.org.au/api/v1. The portal API key is also missing. Set it on F8 as PORTAL KEY."
                    .into(),
            ),
            (true, false) => Some(
                "SIA base URL is missing. Set SIA URL on F8 to https://sia.auscert.org.au/api/v1."
                    .into(),
            ),
            (false, true) => Some(
                "The portal API key is missing. Set it on F8 as PORTAL KEY.".into(),
            ),
            (false, false) => None,
        }
    }

    fn key_help(&mut self, code: KeyCode) -> Action {
        match code {
            KeyCode::Esc => {
                self.overlay = Overlay::None;
                let status = self.screen_status();
                self.info(status);
            }
            KeyCode::Enter => {
                self.overlay = Overlay::Guides;
                self.guide_sel = 0;
                self.info("Guide library. ENTER opens a guide.");
            }
            KeyCode::Up => self.help_scroll = self.help_scroll.saturating_sub(1),
            KeyCode::Down => self.help_scroll = self.help_scroll.saturating_add(1),
            KeyCode::PageUp => self.help_scroll = self.help_scroll.saturating_sub(self.page_rows),
            KeyCode::PageDown => self.help_scroll = self.help_scroll.saturating_add(self.page_rows),
            KeyCode::Home => self.help_scroll = 0,
            _ => {}
        }
        Action::None
    }

    fn key_help_screen(&mut self, k: KeyEvent) -> Action {
        self.overlay = Overlay::Help;
        self.key_help(k.code)
    }

    fn key_guides(&mut self, code: KeyCode) -> Action {
        match code {
            KeyCode::Esc => {
                self.overlay = Overlay::Help;
                self.info("Help for this screen. ENTER opens the guide library.");
            }
            KeyCode::Enter => {
                self.overlay = Overlay::GuideView;
                self.guide_scroll = 0;
                self.guide_search.clear();
                let title = GUIDES
                    .get(self.guide_sel)
                    .map(|guide| guide.title)
                    .unwrap_or("guide");
                self.info(format!(
                    "Guide: {title}. UP/DOWN scroll, / search, ESC back to the library."
                ));
            }
            other => {
                self.guide_sel = move_sel(self.guide_sel, GUIDES.len(), self.page_rows, other);
            }
        }
        Action::None
    }

    fn key_guide_view(&mut self, code: KeyCode) -> Action {
        match code {
            KeyCode::Esc => {
                self.overlay = Overlay::Guides;
                self.info("Guide library. ENTER opens a guide.");
            }
            KeyCode::Char('/') => {
                self.filter_mode = true;
                self.overlay = Overlay::Filter;
                self.info("Search this guide. ENTER applies, ESC cancels.");
            }
            KeyCode::Up => self.guide_scroll = self.guide_scroll.saturating_sub(1),
            KeyCode::Down => self.guide_scroll = self.guide_scroll.saturating_add(1),
            KeyCode::PageUp => self.guide_scroll = self.guide_scroll.saturating_sub(self.page_rows),
            KeyCode::PageDown => {
                self.guide_scroll = self.guide_scroll.saturating_add(self.page_rows)
            }
            KeyCode::Home => self.guide_scroll = 0,
            _ => {}
        }
        Action::None
    }

    fn key_filter(&mut self, k: KeyEvent) -> Action {
        match k.code {
            KeyCode::Esc => {
                self.overlay = Overlay::None;
                self.filter_mode = false;
            }
            KeyCode::Enter => {
                self.overlay = Overlay::None;
                self.filter_mode = false;
                if !self.guide_search.is_empty() && self.screen == Screen::Help {
                    self.overlay = Overlay::GuideView;
                }
                self.info(format!("Filter: {}", self.filter));
            }
            KeyCode::Backspace => {
                if self.overlay == Overlay::Filter && !self.guide_search.is_empty()
                    || self.screen == Screen::Help
                {
                    self.guide_search.pop();
                    self.filter.pop();
                } else {
                    self.filter.pop();
                }
            }
            KeyCode::Char(ch) if !ch.is_control() => {
                self.filter.push(ch);
                if self.screen == Screen::Help || self.overlay == Overlay::Filter {
                    self.guide_search.push(ch);
                }
            }
            _ => {}
        }
        Action::None
    }

    fn key_confirm(&mut self, code: KeyCode) -> Action {
        if self.write_in_flight {
            self.info("Write in progress.");
            return Action::None;
        }
        match code {
            KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                self.overlay = Overlay::None;
                self.confirm = None;
                self.info("Write cancelled.");
                Action::None
            }
            KeyCode::Left | KeyCode::Right | KeyCode::Tab => {
                if let Some(confirm) = &mut self.confirm {
                    confirm.yes_selected = !confirm.yes_selected;
                }
                Action::None
            }
            KeyCode::Down => {
                self.confirm_scroll = self.confirm_scroll.saturating_add(1);
                Action::None
            }
            KeyCode::Up => {
                self.confirm_scroll = self.confirm_scroll.saturating_sub(1);
                Action::None
            }
            KeyCode::Char('y') | KeyCode::Char('Y') => self.accept_confirm(),
            KeyCode::Enter => {
                if self.confirm.as_ref().is_some_and(|c| c.yes_selected) {
                    self.accept_confirm()
                } else {
                    self.overlay = Overlay::None;
                    self.confirm = None;
                    self.info("Write cancelled.");
                    Action::None
                }
            }
            _ => Action::None,
        }
    }

    fn accept_confirm(&mut self) -> Action {
        let Some(confirm) = self.confirm.clone() else {
            return Action::None;
        };
        self.write_in_flight = true;
        self.loading_msg("Write in progress. Confirmation is disabled.");
        Action::Write(confirm.write)
    }

    fn begin_confirm(
        &mut self,
        service: &str,
        target: &str,
        body: &str,
        extra: &str,
        write: WriteKind,
    ) {
        self.confirm_scroll = 0;
        self.confirm = Some(ConfirmState {
            service: service.into(),
            target: target.into(),
            body: body.into(),
            extra: extra.into(),
            yes_selected: false,
            write,
        });
        self.overlay = Overlay::Confirm;
        self.info("Confirm write. Default is No. Y or ENTER on Yes confirms. ESC cancels.");
    }

    fn key_export(&mut self, code: KeyCode) -> Action {
        match code {
            KeyCode::Char('c') | KeyCode::Char('C') => {
                self.overlay = Overlay::None;
                if matches!(self.screen, Screen::Sia | Screen::SiaDetail) {
                    self.overlay = Overlay::ExportCred;
                    self.info("Include credText in the export? Default No. Y includes sensitive alert text.");
                    Action::None
                } else {
                    Action::Export {
                        json: false,
                        include_cred: false,
                    }
                }
            }
            KeyCode::Char('j') | KeyCode::Char('J') => {
                self.overlay = Overlay::None;
                if matches!(self.screen, Screen::Sia | Screen::SiaDetail) {
                    self.overlay = Overlay::ExportCred;
                    self.phishing_preview = "json".into();
                    self.info("Include credText in the export? Default No. Y includes sensitive alert text.");
                    Action::None
                } else {
                    Action::Export {
                        json: true,
                        include_cred: false,
                    }
                }
            }
            KeyCode::Esc => {
                self.overlay = Overlay::None;
                self.info("Export cancelled.");
                Action::None
            }
            _ => {
                self.info("Export: C writes CSV, J writes JSON, ESC cancels");
                Action::None
            }
        }
    }

    fn key_export_cred(&mut self, code: KeyCode) -> Action {
        let json = self.phishing_preview == "json";
        match code {
            KeyCode::Char('y') | KeyCode::Char('Y') => {
                self.overlay = Overlay::None;
                self.info("Export includes sensitive alert text.");
                Action::Export {
                    json,
                    include_cred: true,
                }
            }
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Enter | KeyCode::Esc => {
                self.overlay = Overlay::None;
                Action::Export {
                    json,
                    include_cred: false,
                }
            }
            _ => Action::None,
        }
    }

    fn begin_export(&mut self) -> Action {
        if self.screen == Screen::Malurl && !self.malurl_load.loaded {
            self.error("No feed has been loaded.");
            return Action::None;
        }
        self.overlay = Overlay::Export;
        self.phishing_preview.clear();
        self.info("Export: C writes CSV, J writes JSON, ESC cancels");
        Action::None
    }

    fn key_dashboard(&mut self, code: KeyCode) -> Action {
        match code {
            KeyCode::Char('r') | KeyCode::Char('R') => {
                if let Ok(cfg) = Config::load() {
                    self.config = cfg;
                }
                self.refresh_config_labels();
                self.info("Configuration status refreshed. Counts stay from this session.");
            }
            KeyCode::Char('/') => {
                self.overlay = Overlay::Filter;
                self.info("Filter is not used on the dashboard.");
            }
            _ => {}
        }
        Action::None
    }

    fn key_malurl(&mut self, k: KeyEvent) -> Action {
        if self.editing && !self.finish_edit_for_tab(k.code) {
            return self.edit_malurl(k);
        }
        match k.code {
            KeyCode::Tab => self.field = (self.field + 1) % 2,
            KeyCode::BackTab => {
                self.field = if self.field == 0 { 1 } else { self.field - 1 };
            }
            KeyCode::Down
            | KeyCode::Up
            | KeyCode::PageDown
            | KeyCode::PageUp
            | KeyCode::Home
            | KeyCode::End
                if !self.visible_malurl().is_empty() =>
            {
                let n = self.visible_malurl().len();
                self.sel = move_sel(self.sel, n, self.page_rows, k.code);
            }
            KeyCode::Down => self.field = (self.field + 1) % 2,
            KeyCode::Up => {
                self.field = if self.field == 0 { 1 } else { self.field - 1 };
            }
            KeyCode::Left | KeyCode::Right | KeyCode::Enter
                if self.field == 0 && k.code != KeyCode::Enter =>
            {
                self.malurl_days = if self.malurl_days == 1 { 7 } else { 1 };
            }
            KeyCode::Left | KeyCode::Right if self.field == 1 => {
                self.malurl_type = match self.malurl_type.as_str() {
                    "txt" => {
                        if k.code == KeyCode::Left {
                            "xml".into()
                        } else {
                            "stix".into()
                        }
                    }
                    "stix" => {
                        if k.code == KeyCode::Left {
                            "txt".into()
                        } else {
                            "xml".into()
                        }
                    }
                    _ => {
                        if k.code == KeyCode::Left {
                            "stix".into()
                        } else {
                            "txt".into()
                        }
                    }
                };
            }
            KeyCode::Enter => return self.start_malurl(false),
            KeyCode::Char('r') | KeyCode::Char('R') => return self.start_malurl(true),
            KeyCode::Char('/') => {
                self.overlay = Overlay::Filter;
                self.info("Local filter. This does not call the API.");
            }
            KeyCode::Char('e') | KeyCode::Char('E') => return self.begin_export(),
            KeyCode::Char('c') | KeyCode::Char('C') => return self.copy_selected_malurl(),
            other => {
                let n = self.visible_malurl().len();
                self.sel = move_sel(self.sel, n, self.page_rows, other);
            }
        }
        Action::None
    }

    fn edit_malurl(&mut self, _k: KeyEvent) -> Action {
        Action::None
    }

    fn start_malurl(&mut self, refresh: bool) -> Action {
        if crate::validate::validate_days(self.malurl_days).is_err() {
            self.field_invalid("DAYS", "days must be 1 or 7");
            return Action::None;
        }
        if crate::validate::validate_file_type(&self.malurl_type).is_err() {
            self.field_invalid("FILE TYPE", "fileType must be txt, stix or xml");
            return Action::None;
        }
        self.clear_field_error();
        if self.service_state("malurl") != "configured" {
            self.error("Malicious URL is not configured. Open F8 Configuration.");
            return Action::None;
        }
        self.loading_msg("Loading malicious URL feed...");
        Action::Fetch(FetchKind::Malurl {
            days: self.malurl_days,
            file_type: self.malurl_type.clone(),
            refresh,
        })
    }

    pub fn visible_malurl(&self) -> Vec<String> {
        self.malurl_lines
            .iter()
            .filter(|line| {
                self.filter.is_empty()
                    || line
                        .to_ascii_lowercase()
                        .contains(&self.filter.to_ascii_lowercase())
            })
            .cloned()
            .collect()
    }

    fn copy_selected_malurl(&mut self) -> Action {
        let rows = self.visible_malurl();
        if let Some(value) = rows.get(self.sel) {
            Action::Copy(value.clone())
        } else {
            self.error("Nothing to copy");
            Action::None
        }
    }

    fn key_msin(&mut self, k: KeyEvent) -> Action {
        if self.editing && !self.finish_edit_for_tab(k.code) {
            return self.type_into_msin(k);
        }
        match k.code {
            KeyCode::Tab => self.field = step_msin_field(self.field, true),
            KeyCode::BackTab => self.field = step_msin_field(self.field, false),
            KeyCode::Enter
                if self.msin_rows.is_empty()
                    || self.field < 9 && self.sel == 0 && self.msin_rows.is_empty() =>
            {
                return self.start_msin_search();
            }
            KeyCode::Enter => {
                if let Some(row) = self.visible_msin().get(self.sel) {
                    let id = super::api::field_or_missing(row, "id");
                    if id == "not provided" {
                        self.error("Selected row has no id");
                        return Action::None;
                    }
                    self.loading_msg("Loading MSIN detail...");
                    return Action::Fetch(FetchKind::MsinGet { id });
                }
                return self.start_msin_search();
            }
            KeyCode::Char('s') | KeyCode::Char('S') => return self.start_msin_search(),
            KeyCode::Char('r') | KeyCode::Char('R') => return self.start_msin_search(),
            KeyCode::Char('n') | KeyCode::Char('N') => {
                if self.msin_page < self.msin_total_pages.max(1) {
                    self.msin_query.page = self.msin_page + 1;
                    return self.start_msin_search();
                }
            }
            KeyCode::Char('p') | KeyCode::Char('P') => {
                if self.msin_page > 1 {
                    self.msin_query.page = self.msin_page - 1;
                    return self.start_msin_search();
                }
            }
            KeyCode::Char('/') => {
                self.overlay = Overlay::Filter;
            }
            KeyCode::Char('e') | KeyCode::Char('E') => return self.begin_export(),
            KeyCode::Char('c') | KeyCode::Char('C') => {
                if let Some(row) = self.visible_msin().get(self.sel) {
                    return Action::Copy(super::api::field_or_missing(row, "id"));
                }
            }
            KeyCode::Char(ch) if self.field_is_text_msin() => {
                self.editing = true;
                return self.type_into_msin(KeyEvent::from(KeyCode::Char(ch)));
            }
            KeyCode::Left | KeyCode::Right => self.cycle_msin_field(k.code),
            other => {
                let n = self.visible_msin().len();
                if n > 0 {
                    self.sel = move_sel(self.sel, n, self.page_rows, other);
                }
            }
        }
        Action::None
    }

    fn field_is_text_msin(&self) -> bool {
        matches!(self.field, 3 | 4 | 7 | 8)
    }

    fn cycle_msin_field(&mut self, code: KeyCode) {
        match self.field {
            0 => {
                let all = ["info", "low", "medium", "high", "critical"];
                if self.msin_query.severity.len() == 4
                    && !self.msin_query.severity.iter().any(|s| s == "info")
                {
                    self.msin_query.severity = all.iter().map(|s| (*s).to_string()).collect();
                } else {
                    self.msin_query.severity = vec![
                        "low".into(),
                        "medium".into(),
                        "high".into(),
                        "critical".into(),
                    ];
                }
            }
            1 => {
                self.msin_query.include_exclude = if self.msin_query.include_exclude == "include" {
                    "exclude".into()
                } else {
                    "include".into()
                };
            }
            2 => {
                let fields = ["any", "ip", "hostname", "match_attribute", "vulnerability"];
                let idx = fields
                    .iter()
                    .position(|f| *f == self.msin_query.search_field)
                    .unwrap_or(0);
                let next = if code == KeyCode::Left {
                    if idx == 0 {
                        fields.len() - 1
                    } else {
                        idx - 1
                    }
                } else {
                    (idx + 1) % fields.len()
                };
                self.msin_query.search_field = fields[next].into();
            }
            5 => self.msin_query.sort_by = "age".into(),
            6 => {
                self.msin_query.order = if self.msin_query.order == "desc" {
                    "asc".into()
                } else {
                    "desc".into()
                };
            }
            _ => {}
        }
    }

    fn type_into_msin(&mut self, k: KeyEvent) -> Action {
        let target = match self.field {
            3 => &mut self.msin_query.search_string,
            4 => {
                return edit_u32(&mut self.msin_query.age_filter, k, &mut self.editing);
            }
            7 => return edit_u32(&mut self.msin_query.page, k, &mut self.editing),
            8 => return edit_u32(&mut self.msin_query.page_size, k, &mut self.editing),
            _ => {
                self.editing = false;
                return Action::None;
            }
        };
        edit_string(target, k, &mut self.editing);
        Action::None
    }

    fn start_msin_search(&mut self) -> Action {
        if let Err(err) = self.msin_query.validate() {
            let text = err.to_string();
            let field = if text.contains("page_size") {
                "FILTERS"
            } else if text.contains("page minimum") {
                "PAGE"
            } else if text.contains("severity") {
                "SEVERITY"
            } else if text.contains("search_field") {
                "SEARCH"
            } else {
                "FILTERS"
            };
            self.field_invalid(field, text);
            return Action::None;
        }
        self.clear_field_error();
        if self.service_state("msin") != "configured" {
            self.error("MSIN is not configured. Open F8 Configuration.");
            return Action::None;
        }
        self.loading_msg("Searching MSINs...");
        Action::Fetch(FetchKind::MsinSearch)
    }

    pub fn visible_msin(&self) -> Vec<Value> {
        let mut rows: Vec<Value> = self
            .msin_rows
            .iter()
            .filter(|row| row_matches(row, &self.filter))
            .cloned()
            .collect();
        rows.sort_by_key(|row| severity_rank(&super::api::field_or_missing(row, "severity")));
        rows
    }

    fn key_sia(&mut self, k: KeyEvent) -> Action {
        if self.sia_bulk_mode && self.editing {
            if matches!(k.code, KeyCode::Tab | KeyCode::BackTab) {
                self.editing = false;
                self.sia_bulk_mode = false;
            } else {
                edit_string(&mut self.sia_bulk_raw, k, &mut self.editing);
                if !self.editing && k.code == KeyCode::Enter {
                    return self.preview_bulk_raw();
                }
                return Action::None;
            }
        }
        if self.editing && !self.finish_edit_for_tab(k.code) {
            return self.type_into_sia(k);
        }
        match k.code {
            KeyCode::Tab => self.field = (self.field + 1) % 6,
            KeyCode::BackTab => self.field = if self.field == 0 { 5 } else { self.field - 1 },
            KeyCode::Enter => {
                if let Some(row) = self.visible_sia().get(self.sel) {
                    let id = super::api::field_or_missing(row, "id");
                    if crate::validate::validate_uuid(&id, "alertId").is_err() {
                        return self.start_sia_list();
                    }
                    self.loading_msg("Loading SIA detail...");
                    return Action::Fetch(FetchKind::SiaGet { id });
                }
                return self.start_sia_list();
            }
            KeyCode::Char('s') | KeyCode::Char('S') | KeyCode::Char('r') | KeyCode::Char('R') => {
                return self.start_sia_list();
            }
            KeyCode::Char('a') | KeyCode::Char('A') => return self.preview_sia_action(true),
            KeyCode::Char('u') | KeyCode::Char('U') => return self.preview_sia_action(false),
            KeyCode::Char('b') | KeyCode::Char('B') => return self.preview_sia_bulk(true),
            KeyCode::Char('j') | KeyCode::Char('J') => {
                self.sia_bulk_mode = true;
                self.editing = true;
                self.info("Paste raw JSON bulk body, then ENTER. The guide does not expand object fields.");
            }
            KeyCode::Char('/') => self.overlay = Overlay::Filter,
            KeyCode::Char('e') | KeyCode::Char('E') => return self.begin_export(),
            KeyCode::Char('c') | KeyCode::Char('C') => {
                if let Some(row) = self.visible_sia().get(self.sel) {
                    return Action::Copy(super::api::field_or_missing(row, "id"));
                }
            }
            KeyCode::Char(ch) if matches!(self.field, 1 | 2 | 4 | 5) => {
                self.editing = true;
                return self.type_into_sia(KeyEvent::from(KeyCode::Char(ch)));
            }
            KeyCode::Left | KeyCode::Right => self.cycle_sia_field(),
            other => {
                let n = self.visible_sia().len();
                if n > 0 {
                    self.sel = move_sel(self.sel, n, self.page_rows, other);
                }
            }
        }
        Action::None
    }

    fn cycle_sia_field(&mut self) {
        match self.field {
            0 => {
                self.sia_query.is_actioned = match self.sia_query.is_actioned {
                    None => Some(false),
                    Some(false) => Some(true),
                    Some(true) => None,
                };
            }
            3 => {
                let sorts = ["", "dateSent", "-dateSent", "actionedDate", "-actionedDate"];
                let idx = sorts
                    .iter()
                    .position(|s| *s == self.sia_query.sort)
                    .unwrap_or(0);
                self.sia_query.sort = sorts[(idx + 1) % sorts.len()].into();
            }
            _ => {}
        }
    }

    fn type_into_sia(&mut self, k: KeyEvent) -> Action {
        match self.field {
            1 => edit_string(&mut self.sia_query.start_date, k, &mut self.editing),
            2 => edit_string(&mut self.sia_query.end_date, k, &mut self.editing),
            4 => return edit_u32(&mut self.sia_query.page, k, &mut self.editing),
            5 => return edit_u32(&mut self.sia_query.page_size, k, &mut self.editing),
            _ => self.editing = false,
        }
        Action::None
    }

    fn start_sia_list(&mut self) -> Action {
        if self
            .config
            .sias_base_url
            .as_deref()
            .unwrap_or("")
            .is_empty()
        {
            self.error(
                "SIA base URL is missing. Set SIA URL on F8 to https://sia.auscert.org.au/api/v1.",
            );
            return Action::None;
        }
        if let Err(err) = self.sia_query.validate() {
            let text = err.to_string();
            let field = if text.contains("page") || text.contains("pageSize") {
                "PAGE"
            } else {
                "DATES"
            };
            self.field_invalid(field, text);
            return Action::None;
        }
        self.clear_field_error();
        self.sia_partial = None;
        self.sia_missing_ids.clear();
        self.loading_msg("Loading Sensitive Information Alerts...");
        Action::Fetch(FetchKind::SiaList)
    }

    pub fn visible_sia(&self) -> Vec<Value> {
        self.sia_rows
            .iter()
            .filter(|row| {
                let mut copy = (*row).clone();
                if let Some(obj) = copy.as_object_mut() {
                    obj.remove("credText");
                }
                row_matches(&copy, &self.filter)
            })
            .cloned()
            .collect()
    }

    fn preview_sia_action(&mut self, actioned: bool) -> Action {
        let id = if self.screen == Screen::SiaDetail {
            self.sia_detail
                .as_ref()
                .map(|v| super::api::field_or_missing(v, "id"))
                .unwrap_or_default()
        } else {
            self.visible_sia()
                .get(self.sel)
                .map(|row| super::api::field_or_missing(row, "id"))
                .unwrap_or_default()
        };
        if crate::validate::validate_uuid(&id, "alertId").is_err() {
            self.error("alertId must be a UUID");
            return Action::None;
        }
        let body = format!("{{\"actioned\": {actioned}}}");
        self.begin_confirm(
            "Sensitive Information Alerts",
            &id,
            &body,
            "POST /sias/{alertId}",
            WriteKind::SiaAction {
                id: id.clone(),
                actioned,
            },
        );
        Action::None
    }

    fn preview_sia_bulk(&mut self, actioned: bool) -> Action {
        let ids: Vec<String> = self
            .visible_sia()
            .iter()
            .map(|row| super::api::field_or_missing(row, "id"))
            .filter(|id| crate::validate::validate_uuid(id, "alertId").is_ok())
            .collect();
        match super::api::build_bulk_body(&ids, actioned) {
            Ok(body) => {
                let extra = format!(
                    "Bulk change of {} alerts. The guide does not expand object fields. This tool uses id and actioned, the same assumption as the CLI. Ids: {}",
                    ids.len(),
                    ids.join(", ")
                );
                self.begin_confirm(
                    "Sensitive Information Alerts",
                    &format!("{} alerts", ids.len()),
                    &super::api::json_text(&body),
                    &extra,
                    WriteKind::SiaBulk { body },
                );
            }
            Err(err) => self.error(err.to_string()),
        }
        Action::None
    }

    fn preview_bulk_raw(&mut self) -> Action {
        match super::api::parse_bulk_json(&self.sia_bulk_raw) {
            Ok(body) => {
                self.sia_bulk_mode = false;
                self.begin_confirm(
                    "Sensitive Information Alerts",
                    "raw JSON body",
                    &super::api::json_text(&body),
                    "Raw JSON body. The guide does not expand bulk object fields.",
                    WriteKind::SiaBulk { body },
                );
            }
            Err(err) => self.error(err.to_string()),
        }
        Action::None
    }

    fn key_sia_detail(&mut self, code: KeyCode) -> Action {
        match code {
            KeyCode::Down => {
                self.detail_scroll = self.detail_scroll.saturating_add(1);
                Action::None
            }
            KeyCode::Up => {
                self.detail_scroll = self.detail_scroll.saturating_sub(1);
                Action::None
            }
            KeyCode::PageDown => {
                self.detail_scroll = self.detail_scroll.saturating_add(self.page_rows.max(1));
                Action::None
            }
            KeyCode::PageUp => {
                self.detail_scroll = self.detail_scroll.saturating_sub(self.page_rows.max(1));
                Action::None
            }
            KeyCode::Home => {
                self.detail_scroll = 0;
                Action::None
            }
            KeyCode::Char('a') | KeyCode::Char('A') => self.preview_sia_action(true),
            KeyCode::Char('u') | KeyCode::Char('U') => self.preview_sia_action(false),
            KeyCode::Char('e') | KeyCode::Char('E') => self.begin_export(),
            KeyCode::Char('s') | KeyCode::Char('S') => self.begin_save_files(),
            KeyCode::Char('c') | KeyCode::Char('C') => {
                if let Some(detail) = &self.sia_detail {
                    Action::Copy(super::api::field_or_missing(detail, "id"))
                } else {
                    Action::None
                }
            }
            KeyCode::Char('r') | KeyCode::Char('R') => {
                if let Some(detail) = &self.sia_detail {
                    let id = super::api::field_or_missing(detail, "id");
                    self.loading_msg("Reloading SIA...");
                    Action::Fetch(FetchKind::SiaGet { id })
                } else {
                    Action::None
                }
            }
            _ => Action::None,
        }
    }

    fn begin_save_files(&mut self) -> Action {
        let Some(detail) = &self.sia_detail else {
            self.error("No SIA detail loaded.");
            return Action::None;
        };
        if detail.get("files").and_then(Value::as_array).is_none() {
            self.error("This alert did not include a files list.");
            return Action::None;
        }
        let id = super::api::field_or_missing(detail, "id");
        match crate::sia_format::default_files_path(&id) {
            Ok(path) => self.sia_save_path = path.display().to_string(),
            Err(_) => self.sia_save_path = format!("sia-{id}-files.json"),
        }
        self.overlay = Overlay::SaveFiles;
        self.info("Save the file metadata presented on this alert. This is not the original leak file. Edit the path, then ENTER. ESC cancels.");
        Action::None
    }

    fn key_save_files(&mut self, k: KeyEvent) -> Action {
        match k.code {
            KeyCode::Esc => {
                self.overlay = Overlay::None;
                self.info("Save cancelled.");
                Action::None
            }
            KeyCode::Enter => {
                let path = self.sia_save_path.clone();
                self.overlay = Overlay::None;
                Action::SaveSiaFiles { path }
            }
            KeyCode::Backspace => {
                self.sia_save_path.pop();
                Action::None
            }
            KeyCode::Char(ch) if !ch.is_control() => {
                self.sia_save_path.push(ch);
                Action::None
            }
            _ => Action::None,
        }
    }

    fn key_phishing(&mut self, k: KeyEvent) -> Action {
        if self.editing && !self.finish_edit_for_tab(k.code) {
            return self.type_into_phishing(k);
        }
        match k.code {
            KeyCode::Tab => self.field = (self.field + 1) % 6,
            KeyCode::BackTab => self.field = if self.field == 0 { 5 } else { self.field - 1 },
            KeyCode::Left | KeyCode::Right if self.field == 0 => {
                let values = ["Phishing Email", "Phishing Text", "Malware", "New Domain"];
                let idx = values
                    .iter()
                    .position(|v| *v == self.phishing.classification)
                    .unwrap_or(0);
                let next = if k.code == KeyCode::Left {
                    if idx == 0 {
                        values.len() - 1
                    } else {
                        idx - 1
                    }
                } else {
                    (idx + 1) % values.len()
                };
                self.phishing.classification = values[next].into();
            }
            KeyCode::Left | KeyCode::Right | KeyCode::Char(' ') if self.field == 1 => {
                self.phishing.response_required = !self.phishing.response_required;
            }
            KeyCode::Char('l') | KeyCode::Char('L') => {
                self.field = 5;
                self.editing = true;
                self.info("Payload path. The file must be a regular file.");
            }
            KeyCode::Enter => return self.preview_phishing(),
            KeyCode::Char(ch) if (2..=5).contains(&self.field) => {
                self.editing = true;
                return self.type_into_phishing(KeyEvent::from(KeyCode::Char(ch)));
            }
            _ => {}
        }
        Action::None
    }

    fn type_into_phishing(&mut self, k: KeyEvent) -> Action {
        match self.field {
            2 => edit_string(&mut self.phishing.comment, k, &mut self.editing),
            3 => edit_string(&mut self.phishing.primary_json, k, &mut self.editing),
            4 => edit_string(&mut self.phishing.related_json, k, &mut self.editing),
            5 => {
                edit_string(&mut self.phishing_payload_path, k, &mut self.editing);
                if !self.editing && k.code == KeyCode::Enter {
                    return self.load_phishing_payload();
                }
            }
            _ => self.editing = false,
        }
        Action::None
    }

    fn load_phishing_payload(&mut self) -> Action {
        match crate::files::read_regular_file(&self.phishing_payload_path) {
            Ok(raw) => match super::api::parse_phishing_payload(&raw) {
                Ok(value) => {
                    self.phishing_preview = super::api::json_text(&value);
                    if let Some(c) = value.get("classification").and_then(Value::as_str) {
                        self.phishing.classification = c.to_string();
                    }
                    self.info("Payload loaded. ENTER shows the preview.");
                }
                Err(err) => self.error(err.to_string()),
            },
            Err(err) => self.error(err.to_string()),
        }
        Action::None
    }

    fn preview_phishing(&mut self) -> Action {
        if self
            .config
            .phishing_base_url
            .as_deref()
            .unwrap_or("")
            .is_empty()
        {
            self.error(
                "Phishing base URL is missing. Set PHISHING URL on F8 to https://submit.auscert.org.au/api/v1.",
            );
            return Action::None;
        }
        let body = if !self.phishing_payload_path.is_empty() && !self.phishing_preview.is_empty() {
            match serde_json::from_str::<Value>(&self.phishing_preview) {
                Ok(value) => value,
                Err(_) => match self.phishing.to_body() {
                    Ok(value) => value,
                    Err(err) => {
                        self.field_invalid("PRIMARY", err.to_string());
                        return Action::None;
                    }
                },
            }
        } else {
            match self.phishing.to_body() {
                Ok(value) => value,
                Err(err) => {
                    let text = err.to_string();
                    let field = if text.contains("related") {
                        "RELATED"
                    } else if text.contains("primary") {
                        "PRIMARY"
                    } else {
                        "CLASS"
                    };
                    self.field_invalid(field, text);
                    return Action::None;
                }
            }
        };
        self.phishing_preview = super::api::json_text(&body);
        let classification = self.phishing.classification.clone();
        let preview = self.phishing_preview.clone();
        self.begin_confirm(
            "Phishing Takedown",
            &classification,
            &preview,
            "POST /submit. A failure is never shown as submitted.",
            WriteKind::Phishing { body },
        );
        Action::None
    }

    fn key_misp(&mut self, k: KeyEvent) -> Action {
        if self.editing && !self.finish_edit_for_tab(k.code) {
            return self.type_into_misp(k);
        }
        match k.code {
            KeyCode::Tab => self.field = (self.field + 1) % 9,
            KeyCode::BackTab => self.field = if self.field == 0 { 8 } else { self.field - 1 },
            KeyCode::Left | KeyCode::Right if self.field == 0 => {
                self.misp_mode = if k.code == KeyCode::Left {
                    if self.misp_mode == 0 {
                        5
                    } else {
                        self.misp_mode - 1
                    }
                } else {
                    (self.misp_mode + 1) % 6
                };
            }
            KeyCode::Enter => {
                if let Some(row) = self.visible_misp().get(self.sel) {
                    self.misp_detail = Some(row.clone());
                    self.screen = Screen::MispDetail;
                    self.info("MISP detail. ESC returns to the list.");
                    return Action::None;
                }
                return self.start_misp();
            }
            KeyCode::Char('r') | KeyCode::Char('R') => return self.start_misp(),
            KeyCode::Char('/') => self.overlay = Overlay::Filter,
            KeyCode::Char('e') | KeyCode::Char('E') => return self.begin_export(),
            KeyCode::Char('c') | KeyCode::Char('C') => {
                if let Some(row) = self.visible_misp().get(self.sel) {
                    let key = if super::api::misp_row_is_event(row) {
                        "id"
                    } else {
                        "value"
                    };
                    return Action::Copy(super::api::field_or_missing(row, key));
                }
            }
            KeyCode::Char(ch) if self.field > 0 => {
                self.editing = true;
                return self.type_into_misp(KeyEvent::from(KeyCode::Char(ch)));
            }
            other => {
                let n = self.visible_misp().len();
                if n > 0 {
                    self.sel = move_sel(self.sel, n, self.page_rows, other);
                }
            }
        }
        Action::None
    }

    fn type_into_misp(&mut self, k: KeyEvent) -> Action {
        match self.field {
            1 => edit_string(&mut self.misp_id, k, &mut self.editing),
            2 => edit_string(&mut self.misp_search.value, k, &mut self.editing),
            3 => edit_string(&mut self.misp_search.type_name, k, &mut self.editing),
            4 => edit_string(&mut self.misp_search.category, k, &mut self.editing),
            5 => edit_string(&mut self.misp_search.tags, k, &mut self.editing),
            6 => edit_string(&mut self.misp_search.last, k, &mut self.editing),
            7 => edit_string(&mut self.misp_search.page, k, &mut self.editing),
            8 => edit_string(&mut self.misp_search.limit, k, &mut self.editing),
            _ => self.editing = false,
        }
        Action::None
    }

    fn start_misp(&mut self) -> Action {
        if self.service_state("misp") != "configured" {
            self.error("MISP URL is not configured. An AusCert MISP hostname is not assumed.");
            return Action::None;
        }
        let kind = match self.misp_mode {
            0 => FetchKind::MispVersion,
            1 => {
                if let Err(err) = self.misp_search.to_body() {
                    self.field_invalid("PAGE", err.to_string());
                    return Action::None;
                }
                if !self.misp_search.limit.is_empty()
                    && self.misp_search.limit.parse::<u32>().unwrap_or(0) < 1
                {
                    self.field_invalid("PAGE", "limit must be at least 1 for the event list");
                    return Action::None;
                }
                FetchKind::MispEvents
            }
            2 => {
                if let Err(err) = crate::validate::validate_misp_id(&self.misp_id, "eventId") {
                    self.field_invalid("ID", err.to_string());
                    return Action::None;
                }
                FetchKind::MispEvent {
                    id: self.misp_id.clone(),
                }
            }
            3 => {
                if let Err(err) = crate::validate::validate_misp_id(&self.misp_id, "attributeId") {
                    self.field_invalid("ID", err.to_string());
                    return Action::None;
                }
                FetchKind::MispAttribute {
                    id: self.misp_id.clone(),
                }
            }
            4 => {
                if let Err(err) = self.misp_search.to_body() {
                    self.field_invalid("ID", err.to_string());
                    return Action::None;
                }
                FetchKind::MispAttrSearch
            }
            _ => {
                if let Err(err) = self.misp_search.to_body() {
                    self.field_invalid("ID", err.to_string());
                    return Action::None;
                }
                FetchKind::MispEventSearch
            }
        };
        self.loading_msg("Loading MISP...");
        Action::Fetch(kind)
    }

    pub fn visible_misp(&self) -> Vec<Value> {
        self.misp_rows
            .iter()
            .filter(|row| row_matches(row, &self.filter))
            .cloned()
            .collect()
    }

    fn key_config(&mut self, k: KeyEvent) -> Action {
        if self.editing {
            if matches!(k.code, KeyCode::Tab | KeyCode::BackTab) {
                self.editing = false;
                crate::sanitize::clear_secret(&mut self.config_values[self.field]);
                self.refresh_config_labels();
            } else {
                return self.type_into_config(k);
            }
        }
        match k.code {
            KeyCode::Tab | KeyCode::Down => self.field = (self.field + 1) % 8,
            KeyCode::BackTab | KeyCode::Up => {
                self.field = if self.field == 0 { 7 } else { self.field - 1 };
            }
            KeyCode::Enter => {
                if self.field == 7 {
                    return Action::None;
                }
                let name = config_field_name(self.field);
                if setting_from_env(name) {
                    self.error(
                        "This value comes from an environment variable and is not edited here.",
                    );
                    return Action::None;
                }
                self.editing = true;
                self.config_values[self.field].clear();
                self.info("Type the new value. Secrets are not echoed. ENTER saves.");
            }
            KeyCode::Char('r') | KeyCode::Char('R') => {
                if let Ok(cfg) = Config::load() {
                    self.config = cfg;
                }
                self.refresh_config_labels();
            }
            _ => {}
        }
        Action::None
    }

    fn type_into_config(&mut self, k: KeyEvent) -> Action {
        match k.code {
            KeyCode::Esc => {
                self.editing = false;
                crate::sanitize::clear_secret(&mut self.config_values[self.field]);
                self.refresh_config_labels();
            }
            KeyCode::Enter => {
                self.editing = false;
                return Action::SaveConfig;
            }
            KeyCode::Backspace => {
                self.config_values[self.field].pop();
            }
            KeyCode::Char(ch) if !ch.is_control() => {
                self.config_values[self.field].push(ch);
            }
            _ => {}
        }
        Action::None
    }

    fn key_activity(&mut self, code: KeyCode) -> Action {
        let n = self.activity_lines.len();
        self.sel = move_sel(self.sel, n, self.page_rows, code);
        if matches!(code, KeyCode::Char('r') | KeyCode::Char('R')) {
            self.activity_lines = crate::activity::read_lines().unwrap_or_default();
        }
        Action::None
    }

    fn key_detail_common(&mut self, code: KeyCode) -> Action {
        match code {
            KeyCode::Down => {
                self.detail_scroll = self.detail_scroll.saturating_add(1);
                Action::None
            }
            KeyCode::Up => {
                self.detail_scroll = self.detail_scroll.saturating_sub(1);
                Action::None
            }
            KeyCode::PageDown => {
                self.detail_scroll = self.detail_scroll.saturating_add(self.page_rows.max(1));
                Action::None
            }
            KeyCode::PageUp => {
                self.detail_scroll = self.detail_scroll.saturating_sub(self.page_rows.max(1));
                Action::None
            }
            KeyCode::Home => {
                self.detail_scroll = 0;
                Action::None
            }
            KeyCode::Char('e') | KeyCode::Char('E') => self.begin_export(),
            KeyCode::Char('c') | KeyCode::Char('C') => {
                let value = if self.screen == Screen::MsinDetail {
                    self.msin_detail
                        .as_ref()
                        .map(|v| super::api::field_or_missing(v, "id"))
                        .unwrap_or_default()
                } else {
                    self.misp_detail
                        .as_ref()
                        .map(super::api::json_text)
                        .unwrap_or_default()
                };
                if value.is_empty() {
                    Action::None
                } else {
                    Action::Copy(value)
                }
            }
            _ => Action::None,
        }
    }

    pub fn apply_config_edit(&mut self) -> Result<(), String> {
        let field = self.field;
        let value = self.config_values[field].clone();
        match field {
            0 => {
                if value.trim().is_empty() {
                    return Err("secret value must not be empty".into());
                }
                self.config.stored.portal_api_key = Some(value.trim().to_string());
            }
            1 => {
                let url = crate::validate::validate_gui_url(&value).map_err(|e| e.to_string())?;
                self.config.stored.misp_url = Some(url);
            }
            2 => {
                if value.trim().is_empty() {
                    return Err("secret value must not be empty".into());
                }
                self.config.stored.misp_auth_key = Some(value.trim().to_string());
            }
            3 => {
                let url = crate::validate::validate_gui_url(&value).map_err(|e| e.to_string())?;
                self.config.stored.phishing_base_url = Some(url);
            }
            4 => {
                let url = crate::validate::validate_gui_url(&value).map_err(|e| e.to_string())?;
                self.config.stored.sias_base_url = Some(url);
            }
            5 => {
                let url = crate::validate::validate_gui_url(&value).map_err(|e| e.to_string())?;
                self.config.stored.malurl_base_url = Some(url);
            }
            6 => {
                let url = crate::validate::validate_gui_url(&value).map_err(|e| e.to_string())?;
                self.config.stored.msin_base_url = Some(url);
            }
            _ => {}
        }
        self.config.save().map_err(|e| e.to_string())?;
        crate::sanitize::clear_secret(&mut self.config_values[field]);
        if let Ok(cfg) = Config::load() {
            self.config = cfg;
        }
        self.refresh_config_labels();
        self.info("Configuration saved.");
        Ok(())
    }
}

pub fn config_field_name(field: usize) -> &'static str {
    match field {
        0 => "portal_api_key",
        1 => "misp_url",
        2 => "misp_auth_key",
        3 => "phishing_base_url",
        4 => "sias_base_url",
        5 => "malurl_base_url",
        6 => "msin_base_url",
        _ => "path",
    }
}

fn step_msin_field(field: usize, forward: bool) -> usize {
    // Visual order: SEVERITY, SEARCH, FILTERS, PAGE.
    const ORDER: [usize; 9] = [0, 2, 3, 1, 4, 5, 6, 8, 7];
    let index = ORDER.iter().position(|item| *item == field).unwrap_or(0);
    let next = if forward {
        (index + 1) % ORDER.len()
    } else if index == 0 {
        ORDER.len() - 1
    } else {
        index - 1
    };
    ORDER[next]
}

pub fn move_sel(sel: usize, n: usize, page: usize, code: KeyCode) -> usize {
    if n == 0 {
        return 0;
    }
    let page = page.max(1);
    let last = n - 1;
    let sel = sel.min(last);
    match code {
        KeyCode::Up => sel.saturating_sub(1),
        KeyCode::Down => (sel + 1).min(last),
        KeyCode::PageUp => sel.saturating_sub(page),
        KeyCode::PageDown => (sel + page).min(last),
        KeyCode::Home => 0,
        KeyCode::End => last,
        _ => sel,
    }
}

fn edit_string(target: &mut String, k: KeyEvent, editing: &mut bool) {
    match k.code {
        KeyCode::Esc => *editing = false,
        KeyCode::Enter => *editing = false,
        KeyCode::Backspace => {
            target.pop();
        }
        KeyCode::Char(ch) if !ch.is_control() => target.push(ch),
        _ => {}
    }
}

fn edit_u32(target: &mut u32, k: KeyEvent, editing: &mut bool) -> Action {
    match k.code {
        KeyCode::Esc | KeyCode::Enter => *editing = false,
        KeyCode::Backspace => {
            let mut text = target.to_string();
            text.pop();
            *target = text.parse().unwrap_or(0);
        }
        KeyCode::Char(ch) if ch.is_ascii_digit() => {
            let mut text = target.to_string();
            if text == "0" {
                text.clear();
            }
            text.push(ch);
            if let Ok(value) = text.parse() {
                *target = value;
            }
        }
        _ => {}
    }
    Action::None
}

fn row_matches(row: &Value, filter: &str) -> bool {
    if filter.is_empty() {
        return true;
    }
    row.to_string()
        .to_ascii_lowercase()
        .contains(&filter.to_ascii_lowercase())
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        "info" => 4,
        _ => 5,
    }
}

pub fn msin_severity_counts(rows: &[Value]) -> Vec<(String, usize)> {
    let order = ["critical", "high", "medium", "low", "info"];
    order
        .iter()
        .map(|sev| {
            let count = rows
                .iter()
                .filter(|row| super::api::field_or_missing(row, "severity") == *sev)
                .count();
            ((*sev).to_string(), count)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, StoredConfig};
    use std::path::PathBuf;

    fn test_config() -> Config {
        Config {
            path: PathBuf::from("/tmp/secops-cli-gui-test.toml"),
            stored: StoredConfig::default(),
            portal_api_key: Some("placeholder-portal-key".into()),
            misp_url: Some("https://misp.example.test".into()),
            misp_auth_key: Some("placeholder-misp-key".into()),
            phishing_base_url: Some("https://takedown.example.test/api".into()),
            sias_base_url: Some("https://sias.example.test/api".into()),
            malurl_base_url: "https://portal.auscert.org.au/api/v1/malurl".into(),
            msin_base_url: "https://portal.auscert.org.au/api/msins/v1".into(),
        }
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn confirmation_defaults_to_no_and_esc_cancels() {
        let mut app = App::new(test_config());
        app.screen = Screen::Sia;
        app.sia_rows = vec![serde_json::json!({"id":"546af863-1a22-4a68-a0ee-f96b05c776bf"})];
        app.on_key(key(KeyCode::Char('a')));
        assert_eq!(app.overlay, Overlay::Confirm);
        assert!(!app.confirm.as_ref().unwrap().yes_selected);
        assert_eq!(app.on_key(key(KeyCode::Enter)), Action::None);
        assert!(app.confirm.is_none());
        app.on_key(key(KeyCode::Char('a')));
        app.on_key(key(KeyCode::Esc));
        assert!(app.confirm.is_none());
        app.on_key(key(KeyCode::Char('a')));
        app.on_key(key(KeyCode::Right));
        match app.on_key(key(KeyCode::Enter)) {
            Action::Write(WriteKind::SiaAction { actioned, .. }) => assert!(actioned),
            other => panic!("expected write, got {other:?}"),
        }
    }

    #[test]
    fn reads_do_not_write() {
        let mut app = App::new(test_config());
        app.screen = Screen::Malurl;
        match app.on_key(key(KeyCode::Enter)) {
            Action::Fetch(FetchKind::Malurl { .. }) => {}
            other => panic!("read path wrote: {other:?}"),
        }
        app.loading = false;
        app.screen = Screen::Msin;
        match app.on_key(key(KeyCode::Char('s'))) {
            Action::Fetch(FetchKind::MsinSearch) => {}
            other => panic!("read path wrote: {other:?}"),
        }
        app.loading = false;
        app.screen = Screen::Sia;
        match app.on_key(key(KeyCode::Char('s'))) {
            Action::Fetch(FetchKind::SiaList) => {}
            other => panic!("read path wrote: {other:?}"),
        }
        app.loading = false;
        app.screen = Screen::Misp;
        match app.on_key(key(KeyCode::Enter)) {
            Action::Fetch(_) => {}
            other => panic!("read path wrote: {other:?}"),
        }
    }

    #[test]
    fn help_available_on_every_screen() {
        let mut app = App::new(test_config());
        for n in 1..=9 {
            app.loading = false;
            app.on_key(key(KeyCode::F(n)));
            if n != 1 {
                app.on_key(key(KeyCode::F(1)));
            }
            assert_eq!(app.overlay, Overlay::Help);
            let text = app.help_text();
            assert!(!text.is_empty());
            app.on_key(key(KeyCode::Esc));
        }
    }

    #[test]
    fn esc_goes_back_one_level_and_does_not_quit() {
        let mut app = App::new(test_config());
        assert_eq!(app.screen, Screen::Dashboard);
        assert_eq!(app.on_key(key(KeyCode::Esc)), Action::None);
        assert_eq!(app.screen, Screen::Dashboard);

        app.on_key(key(KeyCode::F(3)));
        assert_eq!(app.screen, Screen::Malurl);
        app.on_key(key(KeyCode::Esc));
        assert_eq!(app.screen, Screen::Dashboard);

        app.on_key(key(KeyCode::F(3)));
        app.on_key(key(KeyCode::F(4)));
        assert_eq!(app.screen, Screen::Msin);
        app.on_key(key(KeyCode::Esc));
        assert_eq!(app.screen, Screen::Malurl);
        app.on_key(key(KeyCode::Esc));
        assert_eq!(app.screen, Screen::Dashboard);

        app.on_key(key(KeyCode::F(4)));
        app.screen = Screen::MsinDetail;
        app.on_key(key(KeyCode::Esc));
        assert_eq!(app.screen, Screen::Msin);

        app.screen = Screen::Dashboard;
        app.nav_stack.clear();
        app.on_key(key(KeyCode::F(3)));
        app.on_key(key(KeyCode::F(4)));
        app.on_key(key(KeyCode::F(5)));
        assert_eq!(app.screen, Screen::Sia);
        app.on_key(key(KeyCode::Esc));
        assert_eq!(app.screen, Screen::Msin);
        app.on_key(key(KeyCode::Esc));
        assert_eq!(app.screen, Screen::Malurl);
        app.on_key(key(KeyCode::Esc));
        assert_eq!(app.screen, Screen::Dashboard);
        app.on_key(key(KeyCode::Esc));
        assert_eq!(app.screen, Screen::Dashboard);

        app.on_key(key(KeyCode::F(4)));
        app.on_key(key(KeyCode::F(1)));
        assert_eq!(app.overlay, Overlay::Help);
        app.on_key(key(KeyCode::Enter));
        assert_eq!(app.overlay, Overlay::Guides);
        app.on_key(key(KeyCode::Esc));
        assert_eq!(app.overlay, Overlay::Help);
        assert!(
            app.status.contains("Help for this screen"),
            "{}",
            app.status
        );
        app.on_key(key(KeyCode::Esc));
        assert_eq!(app.overlay, Overlay::None);
        assert_eq!(app.screen, Screen::Msin);
        assert!(!app.status.is_empty());
        assert!(app.status.contains("MSINS"), "{}", app.status);

        app.editing = true;
        app.on_key(key(KeyCode::Esc));
        assert!(!app.editing);
        assert_eq!(app.screen, Screen::Msin);

        app.loading = true;
        app.on_key(key(KeyCode::Esc));
        assert!(!app.loading);
        assert_eq!(app.screen, Screen::Msin);
        assert_ne!(app.on_key(key(KeyCode::Esc)), Action::Quit);
    }

    #[test]
    fn tab_and_shift_tab_move_fields_including_while_editing() {
        let mut app = App::new(test_config());

        app.screen = Screen::Malurl;
        app.field = 0;
        app.on_key(key(KeyCode::Tab));
        assert_eq!(app.field, 1);
        app.on_key(key(KeyCode::BackTab));
        assert_eq!(app.field, 0);

        app.screen = Screen::Msin;
        app.field = 0;
        app.on_key(key(KeyCode::Tab));
        assert_eq!(app.field, 2, "SEVERITY then SEARCH");
        app.on_key(key(KeyCode::Tab));
        assert_eq!(app.field, 3);
        app.on_key(key(KeyCode::Tab));
        assert_eq!(app.field, 1, "SEARCH then FILTERS");
        app.on_key(key(KeyCode::BackTab));
        assert_eq!(app.field, 3);

        app.screen = Screen::Sia;
        app.field = 0;
        app.on_key(key(KeyCode::Tab));
        assert_eq!(app.field, 1);
        app.on_key(key(KeyCode::BackTab));
        assert_eq!(app.field, 0);

        app.screen = Screen::Phishing;
        app.field = 2;
        app.editing = true;
        app.phishing.comment = "keep".into();
        assert_eq!(app.on_key(key(KeyCode::Tab)), Action::None);
        assert!(!app.editing);
        assert_eq!(app.field, 3);
        assert_eq!(app.phishing.comment, "keep");
        app.editing = true;
        app.on_key(key(KeyCode::BackTab));
        assert!(!app.editing);
        assert_eq!(app.field, 2);

        app.screen = Screen::Misp;
        app.field = 0;
        app.on_key(key(KeyCode::BackTab));
        assert_eq!(app.field, 8);
        app.on_key(key(KeyCode::Tab));
        assert_eq!(app.field, 0);

        app.screen = Screen::Config;
        app.field = 0;
        app.on_key(key(KeyCode::Tab));
        assert_eq!(app.field, 1);
        app.on_key(key(KeyCode::BackTab));
        assert_eq!(app.field, 0);
        app.editing = true;
        app.config_values[0] = "placeholder-portal-key".into();
        app.on_key(key(KeyCode::Tab));
        assert!(!app.editing);
        assert_eq!(app.field, 1);
        assert!(!app.config_values[0].contains("placeholder-portal-key"));
    }

    #[test]
    fn enter_opens_a_misp_event_row() {
        let mut app = App::new(test_config());
        app.screen = Screen::Misp;
        app.misp_mode = 1;
        app.misp_rows = vec![serde_json::json!({
            "id": "15313",
            "date": "2026-01-15",
            "info": "example event"
        })];
        assert_eq!(app.on_key(key(KeyCode::Enter)), Action::None);
        assert_eq!(app.screen, Screen::MispDetail);
        assert_eq!(
            app.misp_detail.as_ref().and_then(|row| row.get("id")),
            Some(&serde_json::json!("15313"))
        );
    }

    #[test]
    fn cancelling_a_secret_edit_keeps_the_secret_masked() {
        let mut app = App::new(test_config());
        app.screen = Screen::Config;
        app.field = 0;
        app.refresh_config_labels();
        app.on_key(key(KeyCode::Enter));
        for ch in "dummy".chars() {
            app.on_key(key(KeyCode::Char(ch)));
        }
        app.on_key(key(KeyCode::Esc));
        assert!(!app.editing);
        assert!(!app.config_values[0].contains("dummy"));
        assert!(
            app.config_values[0].contains("hidden") || app.config_values[0].contains("missing")
        );
    }

    #[test]
    fn down_moves_the_malurl_list_after_a_feed_is_loaded() {
        let mut app = App::new(test_config());
        app.screen = Screen::Malurl;
        app.malurl_load.loaded = true;
        app.malurl_lines = vec![
            "https://one.example.test/a".into(),
            "https://two.example.test/b".into(),
        ];
        app.field = 0;
        app.sel = 0;
        app.on_key(key(KeyCode::Down));
        assert_eq!(app.sel, 1);
        assert_eq!(app.field, 0);
    }

    #[test]
    fn sia_detail_save_files_asks_for_a_path() {
        let mut app = App::new(test_config());
        app.screen = Screen::SiaDetail;
        app.sia_detail = Some(serde_json::json!({
            "id": "3261d8b7-70c6-43d4-9d6d-7665f15a1fe7",
            "files": [{"fileNameSanitised": "dump-one.txt-aaaa1111", "source": "ExampleSource"}]
        }));
        assert_eq!(app.on_key(key(KeyCode::Char('s'))), Action::None);
        assert_eq!(app.overlay, Overlay::SaveFiles);
        assert!(app
            .sia_save_path
            .contains("sia-3261d8b7-70c6-43d4-9d6d-7665f15a1fe7-files"));
        match app.on_key(key(KeyCode::Enter)) {
            Action::SaveSiaFiles { path } => {
                assert!(path.contains("sia-3261d8b7-70c6-43d4-9d6d-7665f15a1fe7-files"));
            }
            other => panic!("expected save action, got {other:?}"),
        }
        assert_eq!(app.overlay, Overlay::None);
    }

    #[test]
    fn rejects_invalid_malurl_and_msin_and_sia_inputs() {
        let mut app = App::new(test_config());
        app.malurl_days = 3;
        app.screen = Screen::Malurl;
        assert_eq!(app.on_key(key(KeyCode::Enter)), Action::None);
        app.msin_query.page_size = 0;
        assert!(app.msin_query.validate().is_err());
        app.sia_query.start_date = "2026-02-02".into();
        app.sia_query.end_date = "2026-01-01".into();
        assert!(app.sia_query.validate().is_err());
        app.sia_query.start_date = "2026-13-01".into();
        app.sia_query.end_date.clear();
        assert!(app.sia_query.validate().is_err());
        assert!(crate::validate::validate_uuid("not-a-uuid", "alertId").is_err());
        assert!(crate::validate::validate_msin_id("short").is_err());
    }
}
