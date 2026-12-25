mod common;

use common::{query_map, MockResponse, MockServer};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use tempfile::TempDir;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_secops-cli"))
}

struct Harness {
    _dir: TempDir,
    config_path: PathBuf,
}

impl Harness {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let config_path = dir.path().join("config.toml");
        Self {
            _dir: dir,
            config_path,
        }
    }

    fn run(&self, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new(bin());
        cmd.args(args)
            .env("SECOPS_CONFIG", &self.config_path)
            .env_remove("SECOPS_PORTAL_API_KEY")
            .env_remove("SECOPS_MISP_URL")
            .env_remove("SECOPS_MISP_AUTH_KEY")
            .env_remove("SECOPS_PHISHING_BASE_URL")
            .env_remove("SECOPS_SIAS_BASE_URL")
            .env_remove("SECOPS_MALURL_BASE_URL")
            .env_remove("SECOPS_MSIN_BASE_URL")
            .stdin(std::process::Stdio::null());
        for (key, value) in extra_env {
            cmd.env(key, value);
        }
        cmd.output().expect("run secops-cli")
    }
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn help_lists_examples_and_commands() {
    let harness = Harness::new();
    let output = harness.run(&["--help"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("Examples:"));
    assert!(text.contains("malurl"));
    assert!(text.contains("phishing"));
    assert!(!text.contains('\u{2014}'));
    assert!(!text.contains('\u{2013}'));

    let output = harness.run(&["malurl", "help"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("combo-") || stdout(&output).contains("file-type"));

    let output = harness.run(&["configure", "status", "help"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));

    let output = harness.run(&["configure", "phishing-base-url", "--help"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.contains("https://submit.auscert.org.au/api/v1"),
        "{text}"
    );
    assert!(!text.contains("does not show a host"), "{text}");

    let output = harness.run(&["configure", "sias-base-url", "--help"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("https://sia.auscert.org.au/api/v1"), "{text}");
    assert!(!text.contains("does not show a host"), "{text}");
}

#[test]
fn configure_status_masks_secrets() {
    let harness = Harness::new();
    fs::write(
        &harness.config_path,
        "portal_api_key = \"placeholder-portal-key\"\nmisp_auth_key = \"placeholder-misp-key\"\nmisp_url = \"https://misp.example.test\"\n",
    )
    .unwrap();

    let output = harness.run(&["configure", "status"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("configured (hidden)"));
    assert!(!text.contains("placeholder-portal-key"));
    assert!(!text.contains("placeholder-misp-key"));
    assert!(text.contains("https://misp.example.test"));

    let output = harness.run(&["--json", "configure", "status"], &[]);
    let text = stdout(&output);
    assert!(!text.contains("placeholder-portal-key"));
    assert!(!text.contains("placeholder-misp-key"));
}

#[test]
fn malurl_downloads_feed_unchanged() {
    let feed = "https://phish.example.test/login\nhttps://malware.example.test/payload\n";
    let server = MockServer::start(|req| {
        assert_eq!(req.method, "GET");
        assert_eq!(req.path, "/combo-7-txt");
        assert_eq!(req.header("api-key"), Some("placeholder-portal-key"));
        MockResponse::raw(200, feed, "text/plain")
    });
    let harness = Harness::new();
    let output = harness.run(
        &["malurl", "--days", "7", "--file-type", "txt"],
        &[
            ("SECOPS_PORTAL_API_KEY", "placeholder-portal-key"),
            ("SECOPS_MALURL_BASE_URL", &server.base_url),
        ],
    );
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stdout(&output), feed);
}

#[test]
fn malurl_reports_429() {
    let server = MockServer::start(|_| MockResponse::json(429, "{\"error\":\"slow down\"}"));
    let harness = Harness::new();
    let output = harness.run(
        &["malurl", "--days", "1", "--file-type", "txt"],
        &[
            ("SECOPS_PORTAL_API_KEY", "placeholder-portal-key"),
            ("SECOPS_MALURL_BASE_URL", &server.base_url),
        ],
    );
    assert!(!output.status.success());
    let err = stderr(&output);
    assert!(err.contains("HTTP 429"), "{err}");
    assert!(
        err.contains("Too Many Requests") || err.contains("Rate limit"),
        "{err}"
    );
}

#[test]
fn msin_search_sends_documented_query() {
    let server = MockServer::start(|req| {
        assert_eq!(req.method, "GET");
        assert_eq!(req.path, "/search");
        assert_eq!(req.header("api-key"), Some("placeholder-portal-key"));
        let query = query_map(&req.query);
        assert_eq!(
            query.get("severity").cloned().unwrap_or_default(),
            vec!["low", "medium", "high", "critical"]
        );
        assert!(!query
            .get("severity")
            .cloned()
            .unwrap_or_default()
            .contains(&"info".to_string()));
        assert_eq!(query.get("sort_by").unwrap(), &vec!["age".to_string()]);
        assert!(!query.contains_key("sort"));
        assert_eq!(query.get("page").unwrap(), &vec!["1".to_string()]);
        assert_eq!(query.get("page_size").unwrap(), &vec!["20".to_string()]);
        MockResponse::json(
            200,
            r#"{"msins":[{"id":"abcdEFGH1234_-xyz7890","severity":"high","endpoint_hostname":"host.example.test","endpoint_ip":"192.0.2.10","exposure_name":"Accessible-SSH"}],"page":1,"total_pages":1,"total_count":1,"sort_by":"age","sort_order":"desc"}"#,
        )
    });
    let harness = Harness::new();
    let output = harness.run(
        &["msin", "search"],
        &[
            ("SECOPS_PORTAL_API_KEY", "placeholder-portal-key"),
            ("SECOPS_MSIN_BASE_URL", &server.base_url),
        ],
    );
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("host.example.test"));
}

#[test]
fn msin_get_sends_msin_id() {
    let server = MockServer::start(|req| {
        assert_eq!(req.path, "/get");
        let query = query_map(&req.query);
        assert_eq!(
            query.get("msin_id").unwrap(),
            &vec!["abcdEFGH1234_-xyz7890".to_string()]
        );
        MockResponse::json(
            200,
            r#"{"id":"abcdEFGH1234_-xyz7890","severity":"medium","endpoint_hostname":"host.example.test","endpoint_ip":"192.0.2.10"}"#,
        )
    });
    let harness = Harness::new();
    let output = harness.run(
        &[
            "--json",
            "msin",
            "get",
            "--msin-id",
            "abcdEFGH1234_-xyz7890",
        ],
        &[
            ("SECOPS_PORTAL_API_KEY", "placeholder-portal-key"),
            ("SECOPS_MSIN_BASE_URL", &server.base_url),
        ],
    );
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("abcdEFGH1234_-xyz7890"));
}

#[test]
fn sia_list_rejects_bad_dates_before_request() {
    let server = MockServer::start(|_| panic!("invalid dates must not call the server"));
    let harness = Harness::new();
    let env = [
        ("SECOPS_PORTAL_API_KEY", "placeholder-portal-key"),
        ("SECOPS_SIAS_BASE_URL", server.base_url.as_str()),
    ];
    let output = harness.run(
        &[
            "sia",
            "list",
            "--start-date",
            "2026-02-02",
            "--end-date",
            "2026-01-01",
        ],
        &env,
    );
    assert!(!output.status.success());
    assert!(stderr(&output).contains("startDate must not be after endDate"));
    let output = harness.run(&["sia", "list", "--start-date", "2026-13-01"], &env);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("real calendar date"));
    assert!(server.requests().is_empty());
}

#[test]
fn sia_list_and_get_use_configured_base() {
    let alert_id = "546af863-1a22-4a68-a0ee-f96b05c776bf";
    let server = MockServer::start(move |req| {
        assert_eq!(req.header("api-key"), Some("placeholder-portal-key"));
        if req.path == "/sias" {
            let query = query_map(&req.query);
            assert_eq!(query.get("isActioned").unwrap(), &vec!["false".to_string()]);
            assert_eq!(query.get("pageSize").unwrap(), &vec!["10".to_string()]);
            MockResponse::json(
                200,
                r#"{"count":1,"page":1,"pageSize":10,"totalPages":1,"results":[{"id":"546af863-1a22-4a68-a0ee-f96b05c776bf","dateSent":"2026-01-02T00:00:00.000Z","ticketNumber":52047,"actioned":false}]}"#,
            )
        } else {
            assert_eq!(req.path, format!("/sias/{alert_id}"));
            MockResponse::json(
                200,
                r#"{"id":"546af863-1a22-4a68-a0ee-f96b05c776bf","dateSent":"2026-01-02T00:00:00.000Z","credText":"Example text for host.example.test","ticketNumber":52047,"actioned":false,"actionedDate":null}"#,
            )
        }
    });
    let harness = Harness::new();
    let env = [
        ("SECOPS_PORTAL_API_KEY", "placeholder-portal-key"),
        ("SECOPS_SIAS_BASE_URL", server.base_url.as_str()),
    ];
    let output = harness.run(&["sia", "list", "--is-actioned", "false"], &env);
    assert!(output.status.success(), "{}", stderr(&output));
    let output = harness.run(&["sia", "get", alert_id], &env);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("Example text"));
}

#[test]
fn writes_refuse_noninteractive_without_yes() {
    let server = MockServer::start(|_| {
        MockResponse::json(202, r#"{"message":"Submission Accepted","id":"RT1234"}"#)
    });
    let harness = Harness::new();
    let payload = harness.config_path.parent().unwrap().join("takedown.json");
    fs::write(
        &payload,
        r#"{"classification":"Phishing Email","responseRequired":true,"urls":{"primary":{},"related":[]},"comment":"Example comment"}"#,
    )
    .unwrap();
    let output = harness.run(
        &["phishing", "submit", "--payload", payload.to_str().unwrap()],
        &[
            ("SECOPS_PORTAL_API_KEY", "placeholder-portal-key"),
            ("SECOPS_PHISHING_BASE_URL", &server.base_url),
        ],
    );
    assert!(!output.status.success());
    assert!(stderr(&output).contains("--yes"));
    assert!(server.requests().is_empty());

    let output = harness.run(
        &[
            "sia",
            "action",
            "546af863-1a22-4a68-a0ee-f96b05c776bf",
            "--actioned",
            "true",
        ],
        &[
            ("SECOPS_PORTAL_API_KEY", "placeholder-portal-key"),
            ("SECOPS_SIAS_BASE_URL", &server.base_url),
        ],
    );
    assert!(!output.status.success());
    assert!(stderr(&output).contains("--yes"));
    assert!(server.requests().is_empty());
}

#[test]
fn phishing_submit_with_yes_posts_submit() {
    let server = MockServer::start(|req| {
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/submit");
        assert_eq!(req.header("x-api-key"), Some("placeholder-portal-key"));
        assert!(req.header("api-key").is_none());
        assert!(req.body.contains("Phishing Email"));
        assert!(req.body.contains("primary"));
        MockResponse::json(
            202,
            r#"{"message":"Submission Accepted","ticketId":"2217547"}"#,
        )
    });
    let harness = Harness::new();
    let payload = harness.config_path.parent().unwrap().join("takedown.json");
    fs::write(
        &payload,
        r#"{"classification":"Phishing Email","urls":{"primary":{"url":"https://phish.example.test/login"},"related":[]},"comment":"Example comment for analysts"}"#,
    )
    .unwrap();
    let output = harness.run(
        &[
            "phishing",
            "submit",
            "--payload",
            payload.to_str().unwrap(),
            "--yes",
        ],
        &[
            ("SECOPS_PORTAL_API_KEY", "placeholder-portal-key"),
            ("SECOPS_PHISHING_BASE_URL", &server.base_url),
        ],
    );
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("ticketId: 2217547"));
    assert!(!stdout(&output).contains("placeholder-portal-key"));
}

#[test]
fn phishing_related_must_be_a_list_and_may_be_omitted() {
    let server = MockServer::start(|req| {
        assert_eq!(req.header("x-api-key"), Some("placeholder-portal-key"));
        assert!(!req.body.contains("\"related\":{"));
        MockResponse::json(202, r#"{"message":"Submission Accepted","id":"RT1234"}"#)
    });
    let harness = Harness::new();
    let env = [
        ("SECOPS_PORTAL_API_KEY", "placeholder-portal-key"),
        ("SECOPS_PHISHING_BASE_URL", server.base_url.as_str()),
    ];
    let output = harness.run(
        &[
            "phishing",
            "submit",
            "--classification",
            "Phishing Email",
            "--primary-json",
            r#"{"url":"https://phish.example.test/login"}"#,
            "--related-json",
            "{}",
            "--yes",
        ],
        &env,
    );
    assert!(!output.status.success());
    assert!(stderr(&output).contains("urls.related must be a list"));
    assert!(server.requests().is_empty());

    let output = harness.run(
        &[
            "phishing",
            "submit",
            "--classification",
            "Phishing Email",
            "--primary-json",
            r#"{"url":"https://phish.example.test/login"}"#,
            "--yes",
        ],
        &env,
    );
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("id: RT1234"));
}

#[test]
fn sia_action_with_yes_posts_actioned_state() {
    let alert_id = "546af863-1a22-4a68-a0ee-f96b05c776bf";
    let server = MockServer::start(move |req| {
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, format!("/sias/{alert_id}"));
        assert!(req.body.contains("\"actioned\":true") || req.body.contains("\"actioned\": true"));
        MockResponse::raw(204, "", "application/json")
    });
    let harness = Harness::new();
    let output = harness.run(
        &["sia", "action", alert_id, "--actioned", "true", "--yes"],
        &[
            ("SECOPS_PORTAL_API_KEY", "placeholder-portal-key"),
            ("SECOPS_SIAS_BASE_URL", &server.base_url),
        ],
    );
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("204"));
}

#[test]
fn sia_bulk_action_posts_actioned_array() {
    let server = MockServer::start(|req| {
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/sias");
        assert!(req.body.contains("actioned"));
        MockResponse::raw(204, "", "application/json")
    });
    let harness = Harness::new();
    let output = harness.run(
        &[
            "sia",
            "action-bulk",
            "--id",
            "546af863-1a22-4a68-a0ee-f96b05c776bf",
            "--actioned",
            "true",
            "--yes",
        ],
        &[
            ("SECOPS_PORTAL_API_KEY", "placeholder-portal-key"),
            ("SECOPS_SIAS_BASE_URL", &server.base_url),
        ],
    );
    assert!(output.status.success(), "{}", stderr(&output));
}

#[test]
fn misp_read_uses_authorization_header() {
    let server = MockServer::start(|req| {
        assert_eq!(req.header("authorization"), Some("placeholder-misp-key"));
        assert!(req.header("api-key").is_none());
        match req.path.as_str() {
            "/servers/getVersion" => MockResponse::json(200, r#"{"version":"2.4.142"}"#),
            "/events/restSearch" => {
                assert_eq!(req.method, "POST");
                assert!(req.body.contains("\"limit\":50"), "{}", req.body);
                assert!(req.body.contains("\"page\":1"), "{}", req.body);
                MockResponse::json(
                    200,
                    r#"{"response":[{"id":"12345","date":"2026-01-15","info":"logged source ip"}]}"#,
                )
            }
            "/events" => panic!("event list must not download GET /events"),
            "/events/view/12345" => MockResponse::json(
                200,
                r#"{"Event":{"id":"12345","uuid":"c99506a6-1255-4b71-afa5-7b8ba48c3b1b","date":"2026-01-15","info":"logged source ip"}}"#,
            ),
            other => panic!("unexpected path {other}"),
        }
    });
    let harness = Harness::new();
    let env = [
        ("SECOPS_MISP_URL", server.base_url.as_str()),
        ("SECOPS_MISP_AUTH_KEY", "placeholder-misp-key"),
    ];
    let output = harness.run(&["misp", "version"], &env);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("2.4.142"));
    let output = harness.run(&["misp", "events"], &env);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("12345"));
    assert!(stdout(&output).contains("limit 50"));
    let output = harness.run(&["misp", "event", "12345"], &env);
    assert!(output.status.success(), "{}", stderr(&output));
}

#[test]
fn oversized_response_is_reported_as_too_large() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0_u8; 1024];
            let _ = std::io::Read::read(&mut stream, &mut buf);
            let body = vec![b'x'; 32 * 1024 * 1024 + 1];
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = std::io::Write::write_all(&mut stream, header.as_bytes());
            let _ = std::io::Write::write_all(&mut stream, &body);
        }
    });
    let harness = Harness::new();
    let base = format!("http://{addr}");
    let output = harness.run(
        &["misp", "version"],
        &[
            ("SECOPS_MISP_URL", base.as_str()),
            ("SECOPS_MISP_AUTH_KEY", "placeholder-misp-key"),
        ],
    );
    assert!(!output.status.success());
    let err = stderr(&output);
    assert!(err.contains("response is too large"), "{err}");
    assert!(!err.contains("not valid JSON"), "{err}");
    assert!(!err.contains("placeholder-misp-key"), "{err}");
}

#[test]
fn csv_export_guards_formula_injection() {
    let server = MockServer::start(|_| {
        MockResponse::json(
            200,
            r#"{"msins":[{"id":"=CMD()","severity":"high","endpoint_hostname":"host.example.test","endpoint_ip":"192.0.2.10","exposure_name":"Accessible-SSH","observed_datetime":"2026-01-02 00:00:00+1000"}],"page":1,"total_pages":1,"total_count":1}"#,
        )
    });
    let harness = Harness::new();
    let output = harness.run(
        &["msin", "search", "--csv"],
        &[
            ("SECOPS_PORTAL_API_KEY", "placeholder-portal-key"),
            ("SECOPS_MSIN_BASE_URL", &server.base_url),
        ],
    );
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("'=CMD()"), "{text}");
}

#[test]
fn read_commands_do_not_post() {
    let server = MockServer::start(|req| {
        assert_eq!(req.method, "GET");
        MockResponse::json(
            200,
            r#"{"msins":[],"page":1,"total_pages":0,"total_count":0}"#,
        )
    });
    let harness = Harness::new();
    let output = harness.run(
        &["msin", "search"],
        &[
            ("SECOPS_PORTAL_API_KEY", "placeholder-portal-key"),
            ("SECOPS_MSIN_BASE_URL", &server.base_url),
        ],
    );
    assert!(output.status.success(), "{}", stderr(&output));
}

#[cfg(unix)]
#[test]
fn config_file_permissions_are_restrictive() {
    use std::os::unix::fs::PermissionsExt;
    let harness = Harness::new();
    let output = harness.run(
        &["configure", "portal-key", "--key", "placeholder-portal-key"],
        &[],
    );
    assert!(output.status.success(), "{}", stderr(&output));
    let mode = fs::metadata(&harness.config_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}
