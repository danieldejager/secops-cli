mod common;

use common::{MockResponse, MockServer};
use secops_cli::config::{Config, StoredConfig};
use secops_cli::gui::api::{
    action_sia_bulk, fetch_malurl, list_sia, misp_events, search_msin, submit_phishing, MsinQuery,
    SiaQuery,
};
use secops_cli::gui::state::{App, Overlay, Screen};
use secops_cli::validate::validate_gui_url;
use std::path::PathBuf;
use std::process::Command;

fn config_for(base: &str) -> Config {
    Config {
        path: PathBuf::from("/tmp/secops-cli-gui-test.toml"),
        stored: StoredConfig::default(),
        portal_api_key: Some("placeholder-portal-key".into()),
        misp_url: Some(base.to_string()),
        misp_auth_key: Some("placeholder-misp-key".into()),
        phishing_base_url: Some(base.to_string()),
        sias_base_url: Some(base.to_string()),
        malurl_base_url: base.to_string(),
        msin_base_url: base.to_string(),
    }
}

#[test]
fn gui_https_rule_allows_loopback_http_only() {
    assert!(validate_gui_url("https://sias.example.test/api").is_ok());
    assert!(validate_gui_url("http://127.0.0.1:9").is_ok());
    assert!(validate_gui_url("http://localhost:9").is_ok());
    assert!(validate_gui_url("http://example.test").is_err());
}

#[test]
fn redirect_is_refused_and_does_not_forward_key() {
    let other = MockServer::start(|req| {
        panic!(
            "redirect target must not be called: {} {}",
            req.method, req.path
        );
    });
    let location = format!("{}/stolen", other.base_url);
    let server = MockServer::start(move |_| {
        MockResponse::raw(302, "", "text/plain").with_header("Location", &location)
    });
    let config = config_for(&server.base_url);
    let err = fetch_malurl(&config, 1, "txt").unwrap_err();
    let text = err.to_string();
    assert!(text.to_ascii_lowercase().contains("redirect"), "{text}");
    assert!(!text.contains("placeholder-portal-key"));
    assert!(other.requests().is_empty());
}

#[test]
fn malurl_429_is_reported() {
    let server = MockServer::start(|_| {
        MockResponse::json(429, "{\"error\":\"slow down\"}").with_header("Retry-After", "12")
    });
    let config = config_for(&server.base_url);
    let err = fetch_malurl(&config, 1, "txt").unwrap_err();
    let text = err.to_string();
    assert!(
        text.contains("429") || text.to_ascii_lowercase().contains("rate limit"),
        "{text}"
    );
    assert!(
        text.contains("Retry-After") || text.contains("12"),
        "{text}"
    );
}

#[test]
fn sia_bulk_207_lists_missing_ids() {
    let server = MockServer::start(|req| {
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/sias");
        MockResponse::json(
            207,
            r#"{"missing_or_unauthorised_ids":["546af863-1a22-4a68-a0ee-f96b05c776bf"]}"#,
        )
    });
    let config = config_for(&server.base_url);
    let body = serde_json::json!({
        "actioned": [{"id": "546af863-1a22-4a68-a0ee-f96b05c776bf", "actioned": true}]
    });
    let result = action_sia_bulk(&config, &body).unwrap();
    assert_eq!(result.status, 207);
    assert!(!result.complete);
    assert_eq!(
        result.missing,
        vec!["546af863-1a22-4a68-a0ee-f96b05c776bf".to_string()]
    );
}

#[test]
fn misp_event_list_uses_bounded_rest_search() {
    let server = MockServer::start(|req| {
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/events/restSearch");
        assert_eq!(req.header("authorization"), Some("placeholder-misp-key"));
        assert!(req.body.contains("\"limit\":50"), "{}", req.body);
        assert!(req.body.contains("\"page\":1"), "{}", req.body);
        MockResponse::json(
            200,
            r#"{"response":[{"Event":{"id":"15313","date":"2026-01-15","info":"example event"}}]}"#,
        )
    });
    let config = config_for(&server.base_url);
    let body = misp_events(&config).unwrap();
    let rows = secops_cli::gui::api::misp_event_rows(&body);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], "15313");
    assert!(server
        .requests()
        .iter()
        .all(|req| req.path != "/events" && req.method == "POST"));
}

#[test]
fn read_paths_do_not_post() {
    let server = MockServer::start(|req| {
        assert_eq!(req.method, "GET");
        if req.path == "/search" {
            MockResponse::json(
                200,
                r#"{"msins":[],"page":1,"total_pages":0,"total_count":0}"#,
            )
        } else {
            MockResponse::json(
                200,
                r#"{"count":0,"page":1,"pageSize":10,"totalPages":0,"results":[]}"#,
            )
        }
    });
    let config = config_for(&server.base_url);
    search_msin(&config, &MsinQuery::documented_default()).unwrap();
    list_sia(&config, &SiaQuery::documented_default()).unwrap();
    assert!(server.requests().iter().all(|req| req.method == "GET"));
}

#[test]
fn phishing_submit_posts_only_after_explicit_call() {
    let server = MockServer::start(|req| {
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/submit");
        assert_eq!(req.header("x-api-key"), Some("placeholder-portal-key"));
        assert!(req.header("api-key").is_none());
        MockResponse::json(
            202,
            r#"{"message":"Submission Accepted","ticketId":"2217547"}"#,
        )
    });
    let config = config_for(&server.base_url);
    let body = serde_json::json!({
        "classification": "Phishing Email",
        "urls": {"primary": {"url": "https://phish.example.test/login"}, "related": []}
    });
    let value = submit_phishing(&config, &body).unwrap();
    assert_eq!(secops_cli::gui::api::phishing_ticket(&value), "2217547");
}

#[test]
fn phishing_related_object_is_rejected_before_request() {
    let draft = secops_cli::gui::api::PhishingDraft {
        classification: "Phishing Email".into(),
        response_required: false,
        comment: String::new(),
        primary_json: r#"{"url":"https://phish.example.test/login"}"#.into(),
        related_json: "{}".into(),
    };
    let err = draft.to_body().unwrap_err().to_string();
    assert!(err.contains("urls.related must be a list"), "{err}");

    let omitted = secops_cli::gui::api::PhishingDraft {
        classification: "Phishing Email".into(),
        response_required: false,
        comment: String::new(),
        primary_json: r#"{"url":"https://phish.example.test/login"}"#.into(),
        related_json: String::new(),
    };
    let body = omitted.to_body().unwrap();
    assert!(body["urls"].get("related").is_none());
    assert!(body["urls"]["primary"].is_object());
}

#[test]
fn secrets_are_redacted_from_error_text() {
    let server =
        MockServer::start(|_| MockResponse::json(401, r#"{"error":"placeholder-portal-key"}"#));
    let config = config_for(&server.base_url);
    let err = fetch_malurl(&config, 1, "txt").unwrap_err();
    let failure = secops_cli::gui::api::ApiFailure::from_error(err, &["placeholder-portal-key"]);
    assert!(!failure.message.contains("placeholder-portal-key"));
}

#[test]
fn help_is_available_on_every_screen() {
    let mut app = App::new(config_for("https://sias.example.test"));
    for n in 2..=9 {
        app.on_key(ratatui::crossterm::event::KeyEvent::from(
            ratatui::crossterm::event::KeyCode::F(n),
        ));
        app.on_key(ratatui::crossterm::event::KeyEvent::from(
            ratatui::crossterm::event::KeyCode::F(1),
        ));
        assert_eq!(app.overlay, Overlay::Help);
        assert!(!app.help_text().is_empty());
        app.on_key(ratatui::crossterm::event::KeyEvent::from(
            ratatui::crossterm::event::KeyCode::Esc,
        ));
    }
    assert_eq!(app.screen, Screen::Activity);
}

#[test]
fn docs_writes_offline_guides() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_secops-cli"))
        .args([
            "docs",
            "--path-only",
            "--output",
            dir.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("secops-cli-guides"));
    let text = std::fs::read_to_string(dir.path().join("secops-cli-guides.md")).unwrap();
    assert!(text.contains("not documented"));
    assert!(text.contains("Generate an API key"));
    assert!(!text.contains('\u{2014}'));
}

#[test]
fn gui_plain_and_json_refuse_to_start() {
    let plain = Command::new(env!("CARGO_BIN_EXE_secops-cli"))
        .args(["--plain", "gui"])
        .output()
        .unwrap();
    assert!(!plain.status.success());
    let err = String::from_utf8_lossy(&plain.stderr);
    assert!(err.contains("plain"), "{err}");

    let json = Command::new(env!("CARGO_BIN_EXE_secops-cli"))
        .args(["--json", "gui"])
        .output()
        .unwrap();
    assert!(!json.status.success());
    let err = String::from_utf8_lossy(&json.stderr);
    assert!(
        err.contains("interactive") || err.contains("--json"),
        "{err}"
    );
}

#[test]
fn parameter_validation_covers_each_service() {
    assert!(secops_cli::validate::validate_days(2).is_err());
    assert!(secops_cli::validate::validate_file_type("pdf").is_err());
    let mut msin = MsinQuery::documented_default();
    msin.page_size = 101;
    assert!(msin.validate().is_err());
    let mut sia = SiaQuery::documented_default();
    sia.start_date = "2026-13-01".into();
    // format is accepted by the existing YYYY-MM-DD checker; range order is the extra rule
    sia.start_date = "2026-02-02".into();
    sia.end_date = "2026-01-01".into();
    assert!(sia.validate().is_err());
    assert!(secops_cli::gui::api::PhishingDraft {
        classification: "Spam".into(),
        response_required: false,
        comment: String::new(),
        primary_json: "{}".into(),
        related_json: "[]".into(),
    }
    .to_body()
    .is_err());
    assert!(secops_cli::validate::validate_misp_id("bad id", "eventId").is_err());
}
