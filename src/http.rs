use crate::error::{Error, Result};
use std::io::Read;
use std::time::Duration;

const USER_AGENT: &str = "secops-cli/0.1.0";
const TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: String,
    pub body: Vec<u8>,
    pub retry_after: Option<String>,
}

impl HttpResponse {
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

pub struct PortalClient {
    api_key: String,
}

impl PortalClient {
    pub fn new(api_key: impl Into<String>) -> Self {
        Self {
            api_key: api_key.into(),
        }
    }

    pub fn get(&self, url: &str) -> Result<HttpResponse> {
        let request = agent()
            .get(url)
            .set("API-Key", &self.api_key)
            .set("User-Agent", USER_AGENT);
        send(request)
    }

    pub fn post_json(&self, url: &str, body: &serde_json::Value) -> Result<HttpResponse> {
        let request = agent()
            .post(url)
            .set("API-Key", &self.api_key)
            .set("User-Agent", USER_AGENT)
            .set("Content-Type", "application/json")
            .set("Accept", "application/json");
        send_json(request, body)
    }
}

pub struct MispClient {
    auth_key: String,
}

impl MispClient {
    pub fn new(auth_key: impl Into<String>) -> Self {
        Self {
            auth_key: auth_key.into(),
        }
    }

    pub fn get(&self, url: &str) -> Result<HttpResponse> {
        let request = agent()
            .get(url)
            .set("Authorization", &self.auth_key)
            .set("Accept", "application/json")
            .set("Content-Type", "application/json")
            .set("User-Agent", USER_AGENT);
        send(request)
    }

    /// POST used only for documented MISP restSearch reads.
    pub fn post_json(&self, url: &str, body: &serde_json::Value) -> Result<HttpResponse> {
        let request = agent()
            .post(url)
            .set("Authorization", &self.auth_key)
            .set("Accept", "application/json")
            .set("Content-Type", "application/json")
            .set("User-Agent", USER_AGENT);
        send_json(request, body)
    }
}

fn agent() -> ureq::Agent {
    // Do not follow redirects. A redirect to another host must never receive
    // API-Key or Authorization.
    ureq::AgentBuilder::new()
        .timeout(TIMEOUT)
        .redirects(0)
        .build()
}

fn send(request: ureq::Request) -> Result<HttpResponse> {
    match request.call() {
        Ok(response) => refuse_redirect(read_response(response)?),
        Err(ureq::Error::Status(_, response)) => {
            let parsed = read_response(response)?;
            Err(http_error(&parsed))
        }
        Err(ureq::Error::Transport(transport)) => {
            Err(Error::message(format!("request failed: {transport}")))
        }
    }
}

fn send_json(request: ureq::Request, body: &serde_json::Value) -> Result<HttpResponse> {
    match request.send_json(body) {
        Ok(response) => refuse_redirect(read_response(response)?),
        Err(ureq::Error::Status(_, response)) => {
            let parsed = read_response(response)?;
            Err(http_error(&parsed))
        }
        Err(ureq::Error::Transport(transport)) => {
            Err(Error::message(format!("request failed: {transport}")))
        }
    }
}

fn refuse_redirect(response: HttpResponse) -> Result<HttpResponse> {
    if (300..400).contains(&response.status) {
        Err(http_error(&response))
    } else {
        Ok(response)
    }
}

fn read_response(response: ureq::Response) -> Result<HttpResponse> {
    let status = response.status();
    let reason = response.status_text().to_string();
    let retry_after = response.header("Retry-After").map(ToOwned::to_owned);
    let mut body = Vec::new();
    response
        .into_reader()
        .take(32 * 1024 * 1024)
        .read_to_end(&mut body)?;
    Ok(HttpResponse {
        status,
        reason,
        body,
        retry_after,
    })
}

fn http_error(response: &HttpResponse) -> Error {
    if (300..400).contains(&response.status) {
        return Error::message(format!(
            "HTTP {} {}: redirect refused so credentials are not sent to another host",
            response.status, response.reason
        ));
    }
    let mut body = response.body_text();
    if response.status == 429 {
        let mut extra = String::from("Rate limit exceeded.");
        if let Some(retry) = &response.retry_after {
            extra.push_str(&format!(" Retry-After: {retry}."));
        }
        if !body.trim().is_empty() {
            extra.push('\n');
            extra.push_str(body.trim());
        }
        body = extra;
    }
    Error::http(response.status, response.reason.clone(), &body)
}

pub fn plain_status_message(status: u16) -> &'static str {
    match status {
        400 => "bad request",
        401 => "unauthorised",
        403 => "forbidden",
        404 => "not found",
        422 => "validation error",
        429 => "rate limit exceeded",
        500 => "server error",
        503 => "service unavailable",
        _ => "request failed",
    }
}

pub fn join_url(base: &str, path: &str) -> String {
    format!(
        "{}/{}",
        base.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

pub fn with_query(url: &str, pairs: &[(String, String)]) -> String {
    if pairs.is_empty() {
        return url.to_string();
    }
    let query = pairs
        .iter()
        .map(|(key, value)| format!("{}={}", encode(key), encode(value)))
        .collect::<Vec<_>>()
        .join("&");
    format!("{url}?{query}")
}

pub fn encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.as_bytes() {
        match *byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

pub fn parse_json(response: &HttpResponse) -> Result<serde_json::Value> {
    if response.body.is_empty() {
        return Ok(serde_json::Value::Null);
    }
    serde_json::from_slice(&response.body).map_err(|err| {
        Error::message(format!(
            "HTTP {} {} returned a body that is not valid JSON: {err}",
            response.status, response.reason
        ))
    })
}

pub fn expect_success(response: HttpResponse, allowed: &[u16]) -> Result<HttpResponse> {
    if allowed.contains(&response.status) {
        Ok(response)
    } else {
        Err(http_error(&response))
    }
}
