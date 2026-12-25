use crate::error::{Error, Result};
use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const USER_AGENT: &str = "secops-cli/1.0.0";
const TIMEOUT: Duration = Duration::from_secs(60);
pub const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

fn too_large() -> Error {
    Error::message("response is too large")
}

fn read_limited(mut reader: impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    reader
        .by_ref()
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut body)?;
    if body.len() > limit {
        return Err(too_large());
    }
    Ok(body)
}

fn read_cancellable(mut reader: impl Read, cancel: Option<&CancelSlot>) -> Result<Vec<u8>> {
    // Headers are small. Allow a little extra so a body at the limit is not
    // rejected only because the status line and headers are included.
    let limit = MAX_RESPONSE_BYTES.saturating_add(64 * 1024);
    let mut raw = Vec::new();
    let mut buf = [0_u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > limit {
                    return Err(too_large());
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) if peer_closed(&err) => {
                if cancel.is_some_and(CancelSlot::was_cancelled) {
                    return Err(Error::message("request cancelled"));
                }
                // A TLS peer may close without close_notify after the HTTP
                // response is already complete. Keep the bytes received.
                break;
            }
            Err(err) => return Err(cancelled_or_io(err, cancel)),
        }
    }
    if cancel.is_some_and(CancelSlot::was_cancelled) {
        return Err(Error::message("request cancelled"));
    }
    Ok(raw)
}

fn peer_closed(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
    ) || err.to_string().contains("close_notify")
}

fn content_length_too_large(value: &str) -> bool {
    value
        .trim()
        .parse::<u64>()
        .map(|length| length > MAX_RESPONSE_BYTES as u64)
        .unwrap_or(false)
}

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

    /// Phishing takedown uses X-API-key. Other portal services keep API-Key.
    pub fn post_json_phishing(&self, url: &str, body: &serde_json::Value) -> Result<HttpResponse> {
        let request = agent()
            .post(url)
            .set("X-API-key", &self.api_key)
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

/// Socket handle for one GUI request. ESC shuts the socket down so the
/// in-flight call stops instead of waiting for the timeout.
#[derive(Clone, Default)]
pub struct CancelSlot {
    stream: Arc<Mutex<Option<TcpStream>>>,
    cancelled: Arc<AtomicBool>,
}

impl CancelSlot {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Ok(guard) = self.stream.lock() {
            if let Some(stream) = guard.as_ref() {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
    }

    fn was_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    fn remember(&self, stream: &TcpStream) {
        if let (Ok(clone), Ok(mut guard)) = (stream.try_clone(), self.stream.lock()) {
            *guard = Some(clone);
        }
    }

    fn clear(&self) {
        if let Ok(mut guard) = self.stream.lock() {
            *guard = None;
        }
    }
}

thread_local! {
    static GUI_CANCEL: RefCell<Option<CancelSlot>> = const { RefCell::new(None) };
}

pub fn set_gui_cancel(slot: Option<CancelSlot>) {
    if let Ok(mut active) = ACTIVE_CANCEL.lock() {
        *active = slot.clone();
    }
    GUI_CANCEL.with(|cell| *cell.borrow_mut() = slot);
}

pub fn cancel_active_request() {
    if let Ok(active) = ACTIVE_CANCEL.lock() {
        if let Some(slot) = active.as_ref() {
            slot.cancel();
        }
    }
}

static ACTIVE_CANCEL: Mutex<Option<CancelSlot>> = Mutex::new(None);

fn current_cancel() -> Option<CancelSlot> {
    GUI_CANCEL.with(|cell| cell.borrow().clone())
}

fn agent() -> ureq::Agent {
    // Do not follow redirects. A redirect to another host must never receive
    // API-Key, X-API-key or Authorization.
    ureq::AgentBuilder::new()
        .timeout(TIMEOUT)
        .redirects(0)
        .build()
}

fn send(request: ureq::Request) -> Result<HttpResponse> {
    if current_cancel().is_some() {
        return cancellable_exchange("GET", request.url(), request_headers(&request), None);
    }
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
    if current_cancel().is_some() {
        let payload = serde_json::to_vec(body)?;
        return cancellable_exchange(
            "POST",
            request.url(),
            request_headers(&request),
            Some(payload),
        );
    }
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

fn request_headers(request: &ureq::Request) -> Vec<(String, String)> {
    request
        .header_names()
        .into_iter()
        .filter_map(|name| request.header(&name).map(|value| (name, value.to_string())))
        .collect()
}

fn cancellable_exchange(
    method: &str,
    url: &str,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
) -> Result<HttpResponse> {
    let cancel = current_cancel();
    let result = cancellable_exchange_inner(method, url, headers, body, cancel.as_ref());
    if let Some(slot) = cancel {
        slot.clear();
    }
    result
}

fn cancellable_exchange_inner(
    method: &str,
    url: &str,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    cancel: Option<&CancelSlot>,
) -> Result<HttpResponse> {
    let (scheme, host, port, path) = split_request_url(url)?;
    let addr = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|err| Error::message(format!("request failed: {err}")))?
        .next()
        .ok_or_else(|| Error::message("request failed: host did not resolve"))?;
    let tcp = TcpStream::connect_timeout(&addr, TIMEOUT)
        .map_err(|err| Error::message(format!("request failed: {err}")))?;
    tcp.set_read_timeout(Some(TIMEOUT))?;
    tcp.set_write_timeout(Some(TIMEOUT))?;
    if let Some(slot) = cancel {
        slot.remember(&tcp);
    }

    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case("connection") {
            continue;
        }
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(payload) = &body {
        request.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    request.push_str("\r\n");

    let raw = if scheme == "https" {
        let mut tls = tls_stream(tcp, &host)?;
        tls.write_all(request.as_bytes())?;
        if let Some(payload) = &body {
            tls.write_all(payload)?;
        }
        tls.flush()?;
        read_cancellable(tls, cancel)?
    } else if scheme == "http" {
        let mut plain = tcp;
        plain.write_all(request.as_bytes())?;
        if let Some(payload) = &body {
            plain.write_all(payload)?;
        }
        plain.flush()?;
        read_cancellable(plain, cancel)?
    } else {
        return Err(Error::message(
            "URL must start with https://, or http:// for loopback addresses",
        ));
    };

    if !http_response_complete(&raw) {
        return Err(Error::message(
            "connection closed before the response finished",
        ));
    }
    let response = parse_http_response(&raw)?;
    if response.body.len() > MAX_RESPONSE_BYTES {
        return Err(too_large());
    }
    if response.status >= 400 {
        return Err(http_error(&response));
    }
    refuse_redirect(response)
}

fn split_request_url(url: &str) -> Result<(String, String, u16, String)> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| Error::message("invalid URL"))?;
    let (hostport, path) = match rest.split_once('/') {
        Some((hostport, path)) => (hostport, format!("/{path}")),
        None => (rest, "/".to_string()),
    };
    let (host, port) = if let Some(inner) = hostport.strip_prefix('[') {
        let (host, tail) = inner
            .split_once(']')
            .ok_or_else(|| Error::message("invalid URL host"))?;
        let port = tail
            .strip_prefix(':')
            .and_then(|value| value.parse().ok())
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        (host.to_string(), port)
    } else if let Some((host, port)) = hostport.rsplit_once(':') {
        let port = port
            .parse()
            .map_err(|_| Error::message("invalid URL port"))?;
        (host.to_string(), port)
    } else {
        (
            hostport.to_string(),
            if scheme == "https" { 443 } else { 80 },
        )
    };
    Ok((scheme.to_string(), host, port, path))
}

fn cancelled_or_io(err: std::io::Error, cancel: Option<&CancelSlot>) -> Error {
    if cancel.is_some_and(CancelSlot::was_cancelled) {
        Error::message("request cancelled")
    } else if peer_closed(&err) {
        Error::message("connection closed before the response finished")
    } else {
        Error::message(format!("request failed: {err}"))
    }
}

#[allow(deprecated)]
fn tls_stream(
    tcp: TcpStream,
    host: &str,
) -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::ring::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .map_err(|err| Error::message(format!("request failed: {err}")))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| Error::message("invalid TLS server name"))?;
    let conn = rustls::ClientConnection::new(Arc::new(config), name)
        .map_err(|err| Error::message(format!("request failed: {err}")))?;
    Ok(rustls::StreamOwned::new(conn, tcp))
}

fn http_response_complete(raw: &[u8]) -> bool {
    let Some(header_end) = raw.windows(4).position(|window| window == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&raw[..header_end]);
    let body = &raw[header_end + 4..];
    let mut chunked = false;
    let mut content_length = None;
    for line in head.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            let value = value.trim();
            if name.eq_ignore_ascii_case("transfer-encoding") {
                chunked = value
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("chunked"));
            } else if name.eq_ignore_ascii_case("content-length") {
                content_length = value.parse::<usize>().ok();
            }
        }
    }
    if chunked {
        decode_chunked(body).is_ok()
    } else if let Some(length) = content_length {
        body.len() >= length
    } else {
        true
    }
}

fn parse_http_response(raw: &[u8]) -> Result<HttpResponse> {
    let header_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| Error::message("connection closed before the response finished"))?;
    let (head, rest) = raw.split_at(header_end + 4);
    let head = String::from_utf8_lossy(head);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.splitn(3, ' ');
    let _http = parts.next();
    let status = parts
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| Error::message("request failed: bad status line"))?;
    let reason = parts.next().unwrap_or("").to_string();
    let mut retry_after = None;
    let mut chunked = false;
    let mut content_length = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let value = value.trim();
            if name.eq_ignore_ascii_case("retry-after") {
                retry_after = Some(value.to_string());
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                chunked = value
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("chunked"));
            } else if name.eq_ignore_ascii_case("content-length") {
                if content_length_too_large(value) {
                    return Err(too_large());
                }
                content_length = value.parse::<usize>().ok();
            }
        }
    }
    let body = if chunked {
        decode_chunked(rest)?
    } else if let Some(length) = content_length {
        if rest.len() < length {
            return Err(Error::message(
                "connection closed before the response finished",
            ));
        }
        rest[..length].to_vec()
    } else {
        rest.to_vec()
    };
    Ok(HttpResponse {
        status,
        reason,
        body,
        retry_after,
    })
}

fn decode_chunked(raw: &[u8]) -> Result<Vec<u8>> {
    let mut index = 0;
    let mut body = Vec::new();
    loop {
        let line_end = raw[index..]
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or_else(|| Error::message("request failed: incomplete chunked body"))?;
        let line = &raw[index..index + line_end];
        let size_text = line.split(|byte| *byte == b';').next().unwrap_or(line);
        let size_text = std::str::from_utf8(size_text)
            .map_err(|_| Error::message("request failed: bad chunk size"))?
            .trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| Error::message("request failed: bad chunk size"))?;
        index += line_end + 2;
        if size == 0 {
            return Ok(body);
        }
        let end = index
            .checked_add(size)
            .ok_or_else(|| Error::message("request failed: chunked body is too large"))?;
        if end + 2 > raw.len() || &raw[end..end + 2] != b"\r\n" {
            return Err(Error::message("request failed: incomplete chunked body"));
        }
        if body.len().saturating_add(size) > MAX_RESPONSE_BYTES {
            return Err(too_large());
        }
        body.extend_from_slice(&raw[index..end]);
        index = end + 2;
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
    if response
        .header("Content-Length")
        .is_some_and(content_length_too_large)
    {
        return Err(too_large());
    }
    let body = read_limited(response.into_reader(), MAX_RESPONSE_BYTES)?;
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

#[cfg(test)]
mod cancel_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use std::time::{Duration, Instant};

    #[test]
    fn cancel_stops_a_waiting_request() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0_u8; 1024];
                let _ = stream.read(&mut buf);
                thread::sleep(Duration::from_secs(8));
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        });
        let slot = CancelSlot::new();
        let slot_cancel = slot.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(150));
            slot_cancel.cancel();
        });
        set_gui_cancel(Some(slot));
        let started = Instant::now();
        let client = PortalClient::new("placeholder-portal-key");
        let result = client.get(&format!("http://{addr}/slow"));
        set_gui_cancel(None);
        assert!(result.is_err(), "cancelled request should not succeed");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "cancel waited too long: {:?}",
            started.elapsed()
        );
        let text = result.unwrap_err().to_string();
        assert!(!text.contains("placeholder-portal-key"));
    }

    fn serve_once(response: &'static [u8]) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0_u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(response);
            }
        });
        addr
    }

    fn gui_get(addr: std::net::SocketAddr) -> HttpResponse {
        set_gui_cancel(Some(CancelSlot::new()));
        let client = PortalClient::new("placeholder-portal-key");
        let result = client.get(&format!("http://{addr}/combo-1-txt"));
        set_gui_cancel(None);
        result.expect("loopback response")
    }

    #[test]
    fn chunked_body_is_decoded_before_use() {
        let addr = serve_once(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n16\r\nhttp://evil.example/a\n\r\n0\r\n\r\n",
        );
        let response = gui_get(addr);
        assert_eq!(response.body_text(), "http://evil.example/a\n");
        assert!(!response.body_text().contains("\n16\n"));
        assert_ne!(response.body_text().lines().count(), 3);
    }

    #[test]
    fn chunked_body_ignores_chunk_extensions() {
        let addr = serve_once(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n16;foo=bar\r\nhttp://evil.example/a\n\r\n0;end\r\n\r\n",
        );
        let response = gui_get(addr);
        assert_eq!(response.body_text(), "http://evil.example/a\n");
    }

    #[test]
    fn content_length_body_is_unchanged() {
        let addr =
            serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 22\r\n\r\nhttp://evil.example/a\n");
        let response = gui_get(addr);
        assert_eq!(response.body_text(), "http://evil.example/a\n");
    }

    #[test]
    fn body_without_length_or_chunked_reads_until_close() {
        let addr = serve_once(b"HTTP/1.1 200 OK\r\n\r\nhttp://evil.example/a\n");
        let response = gui_get(addr);
        assert_eq!(response.body_text(), "http://evil.example/a\n");
    }

    struct CloseWithoutNotify {
        data: Vec<u8>,
        pos: usize,
    }

    impl Read for CloseWithoutNotify {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.pos >= self.data.len() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "peer closed connection without sending TLS close_notify",
                ));
            }
            let n = (self.data.len() - self.pos).min(buf.len());
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[test]
    fn complete_response_survives_close_without_notify() {
        let raw = read_cancellable(
            CloseWithoutNotify {
                data: b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".to_vec(),
                pos: 0,
            },
            None,
        )
        .unwrap();
        assert!(http_response_complete(&raw));
        let response = parse_http_response(&raw).unwrap();
        assert_eq!(response.status, 204);
        assert!(response.body.is_empty());
    }

    #[test]
    fn incomplete_close_is_not_called_cancelled() {
        let raw = read_cancellable(
            CloseWithoutNotify {
                data: b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nshort".to_vec(),
                pos: 0,
            },
            None,
        )
        .unwrap();
        assert!(!http_response_complete(&raw));
        let err = parse_http_response(&raw).unwrap_err().to_string();
        assert!(
            err.contains("connection closed before the response finished"),
            "{err}"
        );
        assert!(!err.contains("request cancelled"), "{err}");
    }

    #[test]
    fn gui_oversized_response_is_too_large() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0_u8; 1024];
                let _ = stream.read(&mut buf);
                let body = vec![b'x'; MAX_RESPONSE_BYTES + 1];
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&body);
            }
        });
        set_gui_cancel(Some(CancelSlot::new()));
        let client = PortalClient::new("placeholder-portal-key");
        let result = client.get(&format!("http://{addr}/large"));
        set_gui_cancel(None);
        let text = result.unwrap_err().to_string();
        assert!(text.contains("response is too large"), "{text}");
        assert!(!text.contains("not valid JSON"), "{text}");
        assert!(!text.contains("placeholder-portal-key"));
    }
}
