//! `secops gui`: full-screen DOS-style analyst console.

pub mod api;
pub mod state;
pub mod view;

use crate::activity::{self, now_stamp};
use crate::config::Config;
use crate::error::Result;
use crate::export::{csv_from_rows, json_bytes, strip_cred_text, write_export};
use crate::ratelimit::RateLimit;
use crate::sanitize::display_text;
use api::{
    action_sia, action_sia_bulk, fetch_malurl, get_msin, get_sia, list_sia, misp_attr_search,
    misp_attribute, misp_event, misp_event_search, misp_version, search_msin, submit_phishing,
    ApiFailure, MsinQuery,
};
use ratatui::crossterm::event::{self, Event};
use serde_json::Value;
use state::{Action, App, FetchKind, LoadState, Screen, WriteKind};
use std::collections::HashMap;
use std::io::IsTerminal;
use std::sync::mpsc;
use std::time::Duration;

struct Restore;
impl Drop for Restore {
    fn drop(&mut self) {
        ratatui::restore();
    }
}

enum WorkResult {
    Malurl {
        id: u64,
        days: u8,
        file_type: String,
        result: std::result::Result<(String, String), ApiFailure>,
    },
    Json {
        id: u64,
        kind: FetchKind,
        result: std::result::Result<Value, ApiFailure>,
    },
    Write {
        id: u64,
        kind: WriteKind,
        result: std::result::Result<WriteOutcome, ApiFailure>,
    },
}

enum WriteOutcome {
    Sia204,
    Sia207 { missing: Vec<String> },
    Phishing { message: String, ticket: String },
}

pub fn run() -> Result<()> {
    if !std::io::stdout().is_terminal() || !std::io::stdin().is_terminal() {
        return Err(crate::error::Error::message(
            "secops gui needs an interactive terminal. Use the text commands for plain output.",
        ));
    }
    let config = Config::load()?;
    let theme = view::Theme::from_env(std::env::var("NO_COLOR").ok());
    let mut terminal = ratatui::try_init().map_err(|e| {
        crate::error::Error::message(format!("could not start the terminal UI: {e}"))
    })?;
    let _restore = Restore;
    let mut app = App::new(config);
    let (tx, rx) = mpsc::channel::<WorkResult>();
    let mut malurl_cache: HashMap<String, (String, String)> = HashMap::new();
    let mut malurl_limit = RateLimit::malurl();
    let mut msin_limit = RateLimit::msin();
    let mut app_cancel: Option<crate::http::CancelSlot> = None;

    loop {
        terminal
            .draw(|f| view::draw(f, &mut app, theme))
            .map_err(|e| crate::error::Error::message(format!("terminal error: {e}")))?;
        let mut action = Action::None;
        if event::poll(Duration::from_millis(100))
            .map_err(|e| crate::error::Error::message(format!("terminal error: {e}")))?
        {
            if let Event::Key(k) = event::read()
                .map_err(|e| crate::error::Error::message(format!("terminal error: {e}")))?
            {
                let was_loading = app.loading;
                action = app.on_key(k);
                if was_loading && !app.loading {
                    crate::http::cancel_active_request();
                    if let Some(slot) = &app_cancel {
                        slot.cancel();
                    }
                }
            }
        }
        if action == Action::None {
            if let Ok(result) = rx.try_recv() {
                apply_result(&mut app, result, &mut malurl_cache, &tx);
            }
        }
        match action {
            Action::None => {}
            Action::Quit => return Ok(()),
            Action::Copy(text) => {
                let secrets = app.secrets();
                let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
                let clean = display_text(&text, &refs);
                match crate::osc52::write(&clean) {
                    Ok(()) => app.info("Copied."),
                    Err(e) => app.error(format!("Copy failed: {e}")),
                }
            }
            Action::SaveConfig => {
                if let Err(err) = app.apply_config_edit() {
                    app.field_invalid("CONFIG", err);
                }
            }
            Action::Export { json, include_cred } => match do_export(&app, json, include_cred) {
                Ok(path) => app.info(format!("Exported to {}", path.display())),
                Err(err) => app.error(err.to_string()),
            },
            Action::SaveSiaFiles { path } => match do_save_sia_files(&app, &path) {
                Ok(saved) => {
                    let id = app
                        .sia_detail
                        .as_ref()
                        .map(|detail| api::field_or_missing(detail, "id"))
                        .unwrap_or_else(|| "sia".into());
                    let _ = activity::record("sia", "save-files", &id, "ok", None, &[]);
                    app.info(format!(
                        "Saved presented file metadata to {}. This is not the original leak file. The saved file contains sensitive alert data.",
                        saved.display()
                    ));
                }
                Err(err) => app.error(err.to_string()),
            },
            Action::Fetch(kind) => {
                if let FetchKind::Malurl {
                    days,
                    file_type,
                    refresh,
                } = &kind
                {
                    let key = format!("{days}-{file_type}");
                    if !refresh {
                        if let Some((raw, when)) = malurl_cache.get(&key) {
                            apply_malurl(&mut app, raw, when, *days, file_type);
                            continue;
                        }
                    }
                }
                if let Err(msg) = check_limit(&kind, &mut malurl_limit, &mut msin_limit) {
                    app.loading = false;
                    app.error(msg);
                    continue;
                }
                record_limit(&kind, &mut malurl_limit, &mut msin_limit);
                app.request_id = app.request_id.wrapping_add(1);
                let id = app.request_id;
                let config = app.config.clone();
                let tx = tx.clone();
                let query_msin = app.msin_query.clone();
                let query_sia = app.sia_query.clone();
                let search = app.misp_search.clone();
                let cancel = crate::http::CancelSlot::new();
                app_cancel = Some(cancel.clone());
                std::thread::spawn(move || {
                    crate::http::set_gui_cancel(Some(cancel));
                    let secrets = api::secrets_of(&config);
                    let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
                    let result = run_fetch(&config, &kind, &query_msin, &query_sia, &search, &refs);
                    crate::http::set_gui_cancel(None);
                    let _ = tx.send(result_for(id, kind, result));
                });
            }
            Action::Write(kind) => {
                app.request_id = app.request_id.wrapping_add(1);
                let id = app.request_id;
                let config = app.config.clone();
                let tx = tx.clone();
                let cancel = crate::http::CancelSlot::new();
                app_cancel = Some(cancel.clone());
                std::thread::spawn(move || {
                    crate::http::set_gui_cancel(Some(cancel));
                    let secrets = api::secrets_of(&config);
                    let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
                    let result = run_write(&config, &kind, &refs);
                    crate::http::set_gui_cancel(None);
                    let _ = tx.send(WorkResult::Write { id, kind, result });
                });
            }
        }
    }
}

fn result_for(
    id: u64,
    kind: FetchKind,
    result: std::result::Result<FetchPayload, ApiFailure>,
) -> WorkResult {
    match (kind, result) {
        (
            FetchKind::Malurl {
                days, file_type, ..
            },
            Ok(FetchPayload::Malurl { raw, when }),
        ) => WorkResult::Malurl {
            id,
            days,
            file_type,
            result: Ok((raw, when)),
        },
        (
            FetchKind::Malurl {
                days, file_type, ..
            },
            Err(err),
        ) => WorkResult::Malurl {
            id,
            days,
            file_type,
            result: Err(err),
        },
        (kind, Ok(FetchPayload::Json(value))) => WorkResult::Json {
            id,
            kind,
            result: Ok(value),
        },
        (kind, Err(err)) => WorkResult::Json {
            id,
            kind,
            result: Err(err),
        },
        (kind, Ok(FetchPayload::Malurl { raw, .. })) => WorkResult::Json {
            id,
            kind,
            result: Ok(Value::String(raw)),
        },
    }
}

enum FetchPayload {
    Malurl { raw: String, when: String },
    Json(Value),
}

fn run_fetch(
    config: &Config,
    kind: &FetchKind,
    msin: &MsinQuery,
    sia: &api::SiaQuery,
    search: &api::MispSearch,
    secrets: &[&str],
) -> std::result::Result<FetchPayload, ApiFailure> {
    let map = |err| ApiFailure::from_error(err, secrets);
    match kind {
        FetchKind::Malurl {
            days, file_type, ..
        } => {
            let (_response, body) = fetch_malurl(config, *days, file_type).map_err(map)?;
            Ok(FetchPayload::Malurl {
                raw: body,
                when: now_stamp(),
            })
        }
        FetchKind::MsinSearch => search_msin(config, msin)
            .map(FetchPayload::Json)
            .map_err(map),
        FetchKind::MsinGet { id } => get_msin(config, id).map(FetchPayload::Json).map_err(map),
        FetchKind::SiaList => list_sia(config, sia).map(FetchPayload::Json).map_err(map),
        FetchKind::SiaGet { id } => get_sia(config, id).map(FetchPayload::Json).map_err(map),
        FetchKind::MispVersion => misp_version(config).map(FetchPayload::Json).map_err(map),
        FetchKind::MispEvents => {
            let page = search.page.parse::<u32>().unwrap_or(1);
            let limit = if search.limit.is_empty() {
                api::MISP_EVENT_LIST_LIMIT
            } else {
                search.limit.parse::<u32>().unwrap_or(0)
            };
            api::misp_events_page(config, page, limit)
                .map(FetchPayload::Json)
                .map_err(map)
        }
        FetchKind::MispEvent { id } => misp_event(config, id).map(FetchPayload::Json).map_err(map),
        FetchKind::MispAttribute { id } => misp_attribute(config, id)
            .map(FetchPayload::Json)
            .map_err(map),
        FetchKind::MispAttrSearch => misp_attr_search(config, search)
            .map(FetchPayload::Json)
            .map_err(map),
        FetchKind::MispEventSearch => misp_event_search(config, search)
            .map(FetchPayload::Json)
            .map_err(map),
    }
}

fn run_write(
    config: &Config,
    kind: &WriteKind,
    secrets: &[&str],
) -> std::result::Result<WriteOutcome, ApiFailure> {
    let map = |err| ApiFailure::from_error(err, secrets);
    match kind {
        WriteKind::SiaAction { id, actioned } => {
            action_sia(config, id, *actioned).map_err(map)?;
            Ok(WriteOutcome::Sia204)
        }
        WriteKind::SiaBulk { body } => {
            let result = action_sia_bulk(config, body).map_err(map)?;
            if result.complete {
                Ok(WriteOutcome::Sia204)
            } else {
                Ok(WriteOutcome::Sia207 {
                    missing: result.missing,
                })
            }
        }
        WriteKind::Phishing { body } => {
            let value = submit_phishing(config, body).map_err(map)?;
            Ok(WriteOutcome::Phishing {
                message: api::field_or_missing(&value, "message"),
                ticket: api::phishing_ticket(&value),
            })
        }
    }
}

fn check_limit(
    kind: &FetchKind,
    malurl: &mut RateLimit,
    msin: &mut RateLimit,
) -> std::result::Result<(), String> {
    match kind {
        FetchKind::Malurl {
            refresh,
            days,
            file_type,
        } => {
            if !*refresh {
                let _ = (days, file_type);
            }
            malurl.check()
        }
        FetchKind::MsinSearch | FetchKind::MsinGet { .. } => msin.check(),
        _ => Ok(()),
    }
}

fn record_limit(kind: &FetchKind, malurl: &mut RateLimit, msin: &mut RateLimit) {
    match kind {
        FetchKind::Malurl { .. } => malurl.record(),
        FetchKind::MsinSearch | FetchKind::MsinGet { .. } => msin.record(),
        _ => {}
    }
}

fn apply_result(
    app: &mut App,
    result: WorkResult,
    cache: &mut HashMap<String, (String, String)>,
    tx: &mpsc::Sender<WorkResult>,
) {
    match result {
        WorkResult::Malurl {
            id,
            days,
            file_type,
            result,
        } => {
            if id != app.request_id {
                return;
            }
            app.loading = false;
            match result {
                Ok((raw, when)) => {
                    cache.insert(format!("{days}-{file_type}"), (raw.clone(), when.clone()));
                    apply_malurl(app, &raw, &when, days, &file_type);
                    let _ = activity::record(
                        "malurl",
                        "download",
                        &format!("{days}-{file_type}"),
                        "ok",
                        None,
                        &[],
                    );
                }
                Err(err) => fail_load(app, "malurl", err),
            }
        }
        WorkResult::Json { id, kind, result } => {
            if id != app.request_id {
                return;
            }
            app.loading = false;
            match result {
                Ok(value) => apply_json(app, kind, value),
                Err(err) => fail_json(app, kind, err),
            }
        }
        WorkResult::Write { id, kind, result } => {
            if id != app.request_id {
                return;
            }
            app.loading = false;
            app.write_in_flight = false;
            app.overlay = state::Overlay::None;
            app.confirm = None;
            match result {
                Ok(WriteOutcome::Sia204) => {
                    app.info("HTTP 204. Reloading from the server.");
                    let alert = match &kind {
                        WriteKind::SiaAction { id, .. } => id.as_str(),
                        _ => "write",
                    };
                    let _ = activity::record("sia", "actioned", alert, "204", None, &[]);
                    start_sia_reload(app, tx);
                }
                Ok(WriteOutcome::Sia207 { missing }) => {
                    let message = format!(
                        "HTTP 207 partial success. missing_or_unauthorised_ids: {}",
                        missing.join(", ")
                    );
                    app.sia_partial = Some(message.clone());
                    app.sia_missing_ids = missing.clone();
                    let _ = activity::record("sia", "bulk", "write", "207", None, &[]);
                    start_sia_reload(app, tx);
                    app.error(message);
                }
                Ok(WriteOutcome::Phishing { message, ticket }) => {
                    app.phishing_result = format!("HTTP 202 {message} ticket {ticket}");
                    app.dashboard_phishing = LoadState {
                        loaded: true,
                        failed: false,
                        status: Some(202),
                        message: app.phishing_result.clone(),
                        when: now_stamp(),
                        count: Some(1),
                    };
                    app.info(app.phishing_result.clone());
                    let _ = activity::record(
                        "phishing",
                        "submit",
                        &app.phishing.classification,
                        "202",
                        Some(&ticket),
                        &[],
                    );
                    let _ = activity::record_takedown(&app.phishing.classification, &ticket, &[]);
                    app.takedowns = activity::read_takedowns().unwrap_or_default();
                }
                Err(err) => {
                    if matches!(kind, WriteKind::Phishing { .. }) {
                        app.phishing_result = format!("not submitted: {}", err.message);
                    }
                    app.error(err.message);
                }
            }
        }
    }
}

fn apply_malurl(app: &mut App, raw: &str, when: &str, days: u8, file_type: &str) {
    app.malurl_raw = raw.to_string();
    app.malurl_when = when.to_string();
    app.malurl_cache_key = format!("{days}-{file_type}");
    app.malurl_lines = parse_malurl_lines(raw, file_type);
    app.malurl_load = LoadState {
        loaded: true,
        failed: false,
        status: Some(200),
        message: "ok".into(),
        when: when.to_string(),
        count: Some(app.malurl_lines.len()),
    };
    app.dashboard_malurl = app.malurl_load.clone();
    app.loading = false;
    app.info(format!(
        "Loaded {} entries at {when}",
        app.malurl_lines.len()
    ));
}

fn parse_malurl_lines(raw: &str, file_type: &str) -> Vec<String> {
    let clean = |text: String| crate::sanitize::strip_controls(&text);
    if file_type == "txt" {
        return raw
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(|line| clean(line.to_string()))
            .collect();
    }
    if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(raw) {
        return items
            .iter()
            .map(|item| match item {
                Value::String(text) => clean(text.clone()),
                other => clean(other.to_string()),
            })
            .collect();
    }
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|line| clean(line.to_string()))
        .collect()
}

fn apply_json(app: &mut App, kind: FetchKind, value: Value) {
    match kind {
        FetchKind::MsinSearch => {
            let rows = value
                .get("msins")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            app.msin_page = value.get("page").and_then(Value::as_u64).unwrap_or(1) as u32;
            app.msin_total_pages = value
                .get("total_pages")
                .and_then(Value::as_u64)
                .unwrap_or(0) as u32;
            app.msin_total_count = value
                .get("total_count")
                .and_then(Value::as_u64)
                .unwrap_or(rows.len() as u64) as u32;
            app.msin_rows = rows.clone();
            app.msin_pages.retain(|(page, _)| *page != app.msin_page);
            app.msin_pages.push((app.msin_page, rows.clone()));
            app.msin_sev_counts = state::msin_severity_counts(&rows);
            app.msin_load = LoadState {
                loaded: true,
                failed: false,
                status: Some(200),
                message: "ok".into(),
                when: now_stamp(),
                count: Some(rows.len()),
            };
            app.dashboard_msin = app.msin_load.clone();
            app.screen = Screen::Msin;
            app.info(format!(
                "Page {} of {}  total {}",
                app.msin_page, app.msin_total_pages, app.msin_total_count
            ));
            let _ = activity::record("msin", "search", "search", "ok", None, &[]);
        }
        FetchKind::MsinGet { id } => {
            app.msin_detail = Some(value);
            app.detail_scroll = 0;
            app.screen = Screen::MsinDetail;
            app.info(format!("MSIN {id}"));
            let _ = activity::record("msin", "get", &id, "ok", None, &[]);
        }
        FetchKind::SiaList => {
            let rows = value
                .get("results")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let not_actioned = rows
                .iter()
                .filter(|row| row.get("actioned") == Some(&Value::Bool(false)))
                .count();
            app.sia_not_actioned = Some(not_actioned);
            app.sia_rows = rows.clone();
            app.sia_load = LoadState {
                loaded: true,
                failed: false,
                status: Some(200),
                message: "ok".into(),
                when: now_stamp(),
                count: Some(rows.len()),
            };
            app.dashboard_sia = app.sia_load.clone();
            if let Some(message) = app.sia_partial.clone() {
                app.error(message);
            } else {
                app.info(format!("Loaded {} alerts", rows.len()));
            }
            let _ = activity::record("sia", "list", "sias", "ok", None, &[]);
        }
        FetchKind::SiaGet { id } => {
            app.sia_detail = Some(value);
            app.screen = Screen::SiaDetail;
            app.detail_scroll = 0;
            app.info(format!("SIA {id}"));
            let _ = activity::record("sia", "get", &id, "ok", None, &[]);
        }
        FetchKind::MispVersion
        | FetchKind::MispEvents
        | FetchKind::MispEvent { .. }
        | FetchKind::MispAttribute { .. }
        | FetchKind::MispAttrSearch
        | FetchKind::MispEventSearch => {
            app.misp_rows = flatten_misp(&value);
            app.misp_detail = Some(value);
            app.misp_load = LoadState {
                loaded: true,
                failed: false,
                status: Some(200),
                message: "ok".into(),
                when: now_stamp(),
                count: Some(app.misp_rows.len()),
            };
            app.dashboard_misp = app.misp_load.clone();
            app.info(format!("Loaded {} MISP rows", app.misp_rows.len()));
            let _ = activity::record("misp", "read", "misp", "ok", None, &[]);
        }
        FetchKind::Malurl { .. } => {}
    }
}

fn flatten_misp(value: &Value) -> Vec<Value> {
    if let Some(items) = value.as_array() {
        return items.clone();
    }
    if value.get("response").and_then(Value::as_array).is_some() {
        return api::misp_event_rows(value);
    }
    if let Some(items) = value
        .pointer("/response/Attribute")
        .and_then(Value::as_array)
    {
        return items.clone();
    }
    if let Some(items) = value.get("Attribute").and_then(Value::as_array) {
        return items.clone();
    }
    if let Some(event) = value.get("Event") {
        if let Some(attrs) = event.get("Attribute").and_then(Value::as_array) {
            return attrs.clone();
        }
        return vec![event.clone()];
    }
    if let Some(attr) = value.get("Attribute") {
        return vec![attr.clone()];
    }
    vec![value.clone()]
}

fn fail_load(app: &mut App, service: &str, err: ApiFailure) {
    let state = LoadState {
        loaded: false,
        failed: true,
        status: err.status,
        message: err.message.clone(),
        when: now_stamp(),
        count: None,
    };
    if service == "malurl" {
        app.malurl_load = state.clone();
        app.dashboard_malurl = state;
    }
    app.error(err.message);
}

fn fail_json(app: &mut App, kind: FetchKind, err: ApiFailure) {
    let state = LoadState {
        loaded: false,
        failed: true,
        status: err.status,
        message: err.message.clone(),
        when: now_stamp(),
        count: None,
    };
    match kind {
        FetchKind::MsinSearch => {
            app.msin_load = state.clone();
            app.dashboard_msin = state;
        }
        FetchKind::MsinGet { .. } => {}
        FetchKind::SiaList | FetchKind::SiaGet { .. } => {
            app.sia_load = state.clone();
            app.dashboard_sia = state;
        }
        FetchKind::MispVersion
        | FetchKind::MispEvents
        | FetchKind::MispEvent { .. }
        | FetchKind::MispAttribute { .. }
        | FetchKind::MispAttrSearch
        | FetchKind::MispEventSearch => {
            app.misp_load = state.clone();
            app.dashboard_misp = state;
        }
        FetchKind::Malurl { .. } => {}
    }
    app.error(err.message);
}

fn start_sia_reload(app: &mut App, tx: &mpsc::Sender<WorkResult>) {
    let kind = if app.screen == Screen::SiaDetail {
        app.sia_detail
            .as_ref()
            .map(|detail| FetchKind::SiaGet {
                id: api::field_or_missing(detail, "id"),
            })
            .unwrap_or(FetchKind::SiaList)
    } else {
        FetchKind::SiaList
    };
    app.request_id = app.request_id.wrapping_add(1);
    let id = app.request_id;
    let config = app.config.clone();
    let tx = tx.clone();
    let query_sia = app.sia_query.clone();
    app.loading_msg("Reloading from the server...");
    std::thread::spawn(move || {
        crate::http::set_gui_cancel(Some(crate::http::CancelSlot::new()));
        let secrets = api::secrets_of(&config);
        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
        let result = run_fetch(
            &config,
            &kind,
            &MsinQuery::documented_default(),
            &query_sia,
            &api::MispSearch::default(),
            &refs,
        );
        let _ = tx.send(result_for(id, kind, result));
    });
}

fn do_save_sia_files(app: &App, path: &str) -> Result<std::path::PathBuf> {
    let detail = app
        .sia_detail
        .as_ref()
        .ok_or_else(|| crate::error::Error::Invalid("No SIA detail loaded.".into()))?;
    crate::sia_format::save_presented_files(detail, path)
}

fn do_export(app: &App, json: bool, include_cred: bool) -> Result<std::path::PathBuf> {
    match app.screen {
        Screen::Malurl => {
            if !app.malurl_load.loaded {
                return Err(crate::error::Error::Invalid(
                    "No feed has been loaded.".into(),
                ));
            }
            if json {
                let value = if app.malurl_type == "txt" {
                    Value::Array(
                        app.visible_malurl()
                            .into_iter()
                            .map(Value::String)
                            .collect(),
                    )
                } else {
                    serde_json::from_str(&app.malurl_raw)
                        .unwrap_or(Value::String(app.malurl_raw.clone()))
                };
                write_export("malurl", "json", &json_bytes(&value)?)
            } else if app.malurl_type == "txt" {
                let rows: Vec<Vec<String>> = app
                    .visible_malurl()
                    .into_iter()
                    .map(|line| vec![line])
                    .collect();
                write_export("malurl", "csv", csv_from_rows(&["url"], &rows).as_bytes())
            } else {
                write_export(
                    &format!("malurl-{}", app.malurl_type),
                    &app.malurl_type,
                    app.malurl_raw.as_bytes(),
                )
            }
        }
        Screen::Msin | Screen::MsinDetail => {
            let pages: Vec<u32> = app.msin_pages.iter().map(|(p, _)| *p).collect();
            let label = if pages.is_empty() {
                format!("page-{}", app.msin_page)
            } else {
                format!(
                    "pages-{}",
                    pages
                        .iter()
                        .map(|p| p.to_string())
                        .collect::<Vec<_>>()
                        .join("-")
                )
            };
            let rows: Vec<Value> = if app.screen == Screen::MsinDetail {
                app.msin_detail.clone().into_iter().collect()
            } else {
                app.msin_pages
                    .iter()
                    .flat_map(|(_, rows)| rows.clone())
                    .collect()
            };
            if json {
                let value = serde_json::json!({
                    "exported_pages": pages,
                    "msins": rows
                });
                write_export(&format!("msin-{label}"), "json", &json_bytes(&value)?)
            } else {
                let table: Vec<Vec<String>> = rows
                    .iter()
                    .map(|row| {
                        vec![
                            api::field_or_missing(row, "id"),
                            api::field_or_missing(row, "severity"),
                            api::field_or_missing(row, "endpoint_hostname"),
                            api::field_or_missing(row, "endpoint_ip"),
                        ]
                    })
                    .collect();
                write_export(
                    &format!("msin-{label}"),
                    "csv",
                    csv_from_rows(&["id", "severity", "hostname", "ip"], &table).as_bytes(),
                )
            }
        }
        Screen::Sia | Screen::SiaDetail => {
            let mut rows = if app.screen == Screen::SiaDetail {
                app.sia_detail.clone().into_iter().collect::<Vec<_>>()
            } else {
                app.sia_rows.clone()
            };
            if !include_cred {
                for row in &mut rows {
                    strip_cred_text(row);
                }
            }
            if json {
                write_export("sia", "json", &json_bytes(&Value::Array(rows))?)
            } else {
                let table: Vec<Vec<String>> = rows
                    .iter()
                    .map(|row| {
                        vec![
                            api::field_or_missing(row, "id"),
                            api::field_or_missing(row, "dateSent"),
                            api::field_or_missing(row, "ticketNumber"),
                            api::field_or_missing(row, "actioned"),
                        ]
                    })
                    .collect();
                write_export(
                    "sia",
                    "csv",
                    csv_from_rows(&["id", "dateSent", "ticketNumber", "actioned"], &table)
                        .as_bytes(),
                )
            }
        }
        Screen::Misp | Screen::MispDetail => {
            if json {
                write_export(
                    "misp",
                    "json",
                    &json_bytes(&Value::Array(app.misp_rows.clone()))?,
                )
            } else {
                let events = app.misp_rows.iter().any(api::misp_row_is_event);
                let table: Vec<Vec<String>> = app
                    .misp_rows
                    .iter()
                    .map(|row| {
                        if events {
                            vec![
                                api::field_or_missing(row, "id"),
                                api::field_or_missing(row, "date"),
                                api::field_or_missing(row, "info"),
                            ]
                        } else {
                            vec![
                                api::field_or_missing(row, "event_id"),
                                api::field_or_missing(row, "type"),
                                api::field_or_missing(row, "category"),
                                api::field_or_missing(row, "value"),
                            ]
                        }
                    })
                    .collect();
                let headers: &[&str] = if events {
                    &["id", "date", "info"]
                } else {
                    &["event_id", "type", "category", "value"]
                };
                write_export("misp", "csv", csv_from_rows(headers, &table).as_bytes())
            }
        }
        _ => Err(crate::error::Error::Invalid(
            "nothing to export on this screen".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, StoredConfig};
    use std::path::PathBuf;
    use std::sync::mpsc;

    fn test_app() -> App {
        App::new(Config {
            path: PathBuf::from("/tmp/secops-cli-gui-test.toml"),
            stored: StoredConfig::default(),
            portal_api_key: Some("placeholder-portal-key".into()),
            misp_url: Some("https://misp.example.test".into()),
            misp_auth_key: Some("placeholder-misp-key".into()),
            phishing_base_url: Some("https://takedown.example.test/api".into()),
            sias_base_url: Some("https://sias.example.test/api".into()),
            malurl_base_url: "https://portal.auscert.org.au/api/v1/malurl".into(),
            msin_base_url: "https://portal.auscert.org.au/api/msins/v1".into(),
        })
    }

    #[test]
    fn bulk_207_stays_visible_after_list_reload() {
        let mut app = test_app();
        app.screen = Screen::Sia;
        app.request_id = 1;
        let (tx, _rx) = mpsc::channel();
        apply_result(
            &mut app,
            WorkResult::Write {
                id: 1,
                kind: WriteKind::SiaBulk {
                    body: serde_json::json!({"actioned": []}),
                },
                result: Ok(WriteOutcome::Sia207 {
                    missing: vec!["546af863-1a22-4a68-a0ee-f96b05c776b2".into()],
                }),
            },
            &mut HashMap::new(),
            &tx,
        );
        assert!(
            app.status.contains("HTTP 207 partial success"),
            "{}",
            app.status
        );
        assert!(
            app.status.contains("546af863-1a22-4a68-a0ee-f96b05c776b2"),
            "{}",
            app.status
        );
        let reload_id = app.request_id;
        apply_result(
            &mut app,
            WorkResult::Json {
                id: reload_id,
                kind: FetchKind::SiaList,
                result: Ok(serde_json::json!({
                    "results": [
                        {"id": "546af863-1a22-4a68-a0ee-f96b05c776bf", "actioned": true}
                    ]
                })),
            },
            &mut HashMap::new(),
            &tx,
        );
        assert!(
            app.status.contains("HTTP 207 partial success"),
            "{}",
            app.status
        );
        assert!(
            app.status.contains("546af863-1a22-4a68-a0ee-f96b05c776b2"),
            "{}",
            app.status
        );
        assert!(!app.status.contains("Loaded 1 alerts"), "{}", app.status);
        assert_eq!(app.sia_rows.len(), 1);
    }

    #[test]
    fn failed_msin_detail_does_not_fail_the_search() {
        let mut app = test_app();
        app.msin_load = LoadState {
            loaded: true,
            failed: false,
            status: Some(200),
            message: "ok".into(),
            when: "now".into(),
            count: Some(6),
        };
        app.dashboard_msin = app.msin_load.clone();
        fail_json(
            &mut app,
            FetchKind::MsinGet {
                id: "short-01".into(),
            },
            ApiFailure {
                status: None,
                message: "invalid input: msin_id must be 20 to 22 characters long".into(),
                unknown_outcome: false,
            },
        );
        assert!(app.msin_load.loaded);
        assert!(!app.msin_load.failed);
        assert!(!app.dashboard_msin.failed);
        assert_eq!(app.dashboard_msin.count, Some(6));
        assert!(app.status.contains("msin_id must be 20 to 22"));
        app.screen = Screen::Dashboard;
        let backend = ratatui::backend::TestBackend::new(100, 30);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();
        terminal
            .draw(|frame| view::draw(frame, &mut app, view::Theme::mono()))
            .unwrap();
        let buffer = terminal.backend().buffer().clone();
        let mut text = String::new();
        for y in 0..30 {
            for x in 0..100 {
                text.push_str(buffer[(x, y)].symbol());
            }
            text.push('\n');
        }
        assert!(!text.contains("failed failed"), "{text}");
        assert!(text.contains("6  loaded"), "{text}");
    }
}
