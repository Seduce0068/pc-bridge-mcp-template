use crate::mcp::{
    HttpMcpHeaders, McpOutcome, ProtocolEra, handle_http_payload, is_modern_protocol_version,
};
use crate::security::{Config, constant_time_eq, is_origin_allowed};
use serde_json::json;
use std::collections::{BTreeSet, HashMap};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 4 * 1024;
const MAX_CONCURRENT_CONNECTIONS: usize = 64;
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(30);

static ACTIVE_CONNECTIONS: AtomicUsize = AtomicUsize::new(0);
static AUTH_FAILURE_COUNT: AtomicU64 = AtomicU64::new(0);
static SERVER_STARTED_AT: OnceLock<Instant> = OnceLock::new();

pub fn active_connection_count() -> usize {
    ACTIVE_CONNECTIONS.load(Ordering::Relaxed)
}

pub fn auth_failure_count() -> u64 {
    AUTH_FAILURE_COUNT.load(Ordering::Relaxed)
}

pub fn server_uptime_secs() -> u64 {
    SERVER_STARTED_AT
        .get()
        .map(|started| started.elapsed().as_secs())
        .unwrap_or(0)
}

struct ConnectionGuard;

impl ConnectionGuard {
    fn try_acquire(limit: usize) -> Option<Self> {
        let mut current = ACTIVE_CONNECTIONS.load(Ordering::Relaxed);
        loop {
            if current >= limit {
                return None;
            }
            match ACTIVE_CONNECTIONS.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(Self),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        ACTIVE_CONNECTIONS.fetch_sub(1, Ordering::AcqRel);
    }
}

pub fn serve(config: Arc<Config>) -> Result<(), String> {
    let _ = SERVER_STARTED_AT.set(Instant::now());
    let listener = TcpListener::bind(&config.bind)
        .map_err(|e| format!("failed to bind {}: {e}", config.bind))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("failed to set listener nonblocking: {e}"))?;

    // INVARIANT (unix): signal-hook flips `shutdown` on SIGTERM/SIGINT (safe
    // wrapper; this crate forbids unsafe). The accept loop polls the flag,
    // stops accepting, then cancels and reaps all running dsh jobs.
    let shutdown = Arc::new(AtomicBool::new(false));
    #[cfg(unix)]
    {
        for signal in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
            signal_hook::flag::register(signal, Arc::clone(&shutdown))
                .map_err(|e| format!("failed to register shutdown signal: {e}"))?;
        }
    }

    eprintln!("{}", config.startup_banner());
    if config.is_non_loopback_bind() {
        eprintln!(
            "WARN: pc-bridge-mcp is bound to non-loopback address ({}) over plain HTTP without TLS (PC_BRIDGE_ALLOW_NON_LOOPBACK_BIND=true); ensure TLS termination and network access controls are enforced",
            config.bind
        );
    }
    if config.has_short_ntfy_topic() {
        eprintln!(
            "WARN: pc-bridge-mcp NTFY_TOPIC is shorter than 8 chars; URL redaction remains active but bare-string redaction is skipped (use >= 8 chars)"
        );
    }

    loop {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                let Some(guard) = ConnectionGuard::try_acquire(MAX_CONCURRENT_CONNECTIONS) else {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    send_response(
                        &mut stream,
                        503,
                        "Service Unavailable",
                        &[
                            ("Retry-After", "1"),
                            ("Cache-Control", "no-store"),
                            ("X-Content-Type-Options", "nosniff"),
                        ],
                        Some("application/json"),
                        br#"{"error":"too many concurrent connections"}"#,
                    );
                    continue;
                };
                let cfg = Arc::clone(&config);
                let stop = Arc::clone(&shutdown);
                if let Err(e) =
                    thread::Builder::new()
                        .name("http-conn".to_string())
                        .spawn(move || {
                            let _guard = guard;
                            let _ = stream.set_nonblocking(false);
                            handle_connection(stream, &cfg, &stop);
                        })
                {
                    eprintln!("WARN: pc-bridge-mcp failed to spawn connection thread: {e}");
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => {
                eprintln!("accept error: {e}");
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    let report = crate::dsh_jobs::shutdown_all_running_jobs(crate::dsh_jobs::SHUTDOWN_GRACE);
    if !report.still_running.is_empty() || report.remaining_in_flight_spawns > 0 {
        eprintln!(
            "WARN: pc-bridge-mcp shutdown grace elapsed: stopped={}/{}, still_running={:?}, in_flight_spawns={}",
            report.stopped,
            report.requested,
            report.still_running,
            report.remaining_in_flight_spawns
        );
    } else if report.requested > 0 {
        eprintln!(
            "pc-bridge-mcp stopped {}/{} running dsh job(s) on shutdown",
            report.stopped, report.requested
        );
    }
    Ok(())
}

struct HttpRequest {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    duplicate_headers: BTreeSet<String>,
    body: String,
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn sanitize_log_field(input: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_chars));
    for (idx, ch) in input.chars().enumerate() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        if ch.is_control() {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    out
}

fn read_line_limited<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    deadline: Instant,
    too_large_err: (u16, &'static str),
    io_err: (u16, &'static str),
) -> Result<Option<String>, (u16, &'static str)> {
    let mut buf = Vec::new();
    loop {
        if Instant::now() > deadline {
            return Err((408, "request timeout"));
        }
        let available = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                return Err((408, "request timeout"));
            }
            Err(_) => return Err(io_err),
        };
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > max_bytes {
                return Err(too_large_err);
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let take = available.len();
        if buf.len().saturating_add(take) > max_bytes {
            return Err(too_large_err);
        }
        buf.extend_from_slice(available);
        reader.consume(take);
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| (400, "invalid utf-8 in headers"))
}

fn read_exact_deadline<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<(), (u16, &'static str)> {
    let mut filled = 0;
    while filled < buf.len() {
        if Instant::now() > deadline {
            return Err((408, "request timeout"));
        }
        match reader.read(&mut buf[filled..]) {
            Ok(0) => return Err((400, "incomplete body")),
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                return Err((408, "request timeout"));
            }
            Err(_) => return Err((400, "incomplete body")),
        }
    }
    Ok(())
}

fn read_request(stream: &mut TcpStream) -> Result<HttpRequest, (u16, &'static str)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    let deadline = Instant::now() + REQUEST_READ_TIMEOUT;

    let mut reader = BufReader::new(stream);
    let Some(request_line) = read_line_limited(
        &mut reader,
        MAX_HEADER_BYTES,
        deadline,
        (431, "headers too large"),
        (400, "bad request"),
    )?
    else {
        return Err((400, "empty request"));
    };

    let mut parts = request_line
        .trim_end_matches(['\r', '\n'])
        .split_whitespace();
    let method = parts.next().ok_or((400, "missing method"))?.to_string();
    let raw_target = parts.next().ok_or((400, "missing target"))?;
    let (path, query) = match raw_target.split_once('?') {
        Some((path, query)) => (path.to_string(), query.to_string()),
        None => (raw_target.to_string(), String::new()),
    };

    let mut headers = HashMap::new();
    let mut duplicate_headers = BTreeSet::new();
    let mut total_header_bytes = request_line.len();
    loop {
        let remaining = MAX_HEADER_BYTES.saturating_sub(total_header_bytes);
        if remaining == 0 {
            return Err((431, "headers too large"));
        }
        let Some(line) = read_line_limited(
            &mut reader,
            remaining,
            deadline,
            (431, "headers too large"),
            (400, "header read error"),
        )?
        else {
            break;
        };
        total_header_bytes += line.len();
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            return Err((400, "malformed header"));
        };
        let key = k.trim().to_ascii_lowercase();
        if key.is_empty() {
            return Err((400, "malformed header"));
        }
        let val = v.trim_matches([' ', '\t']).to_string();
        if key == "content-length"
            && let Some(prev) = headers.get(&key)
            && prev != &val
        {
            return Err((400, "conflicting content-length headers"));
        }
        if key == "transfer-encoding" && headers.contains_key(&key) {
            return Err((400, "duplicate transfer-encoding header"));
        }
        if matches!(
            key.as_str(),
            "x-bridge-token" | "x-jobs-token" | "x-agy-consult-token"
        ) && headers.contains_key(&key)
        {
            return Err((400, "duplicate auth header"));
        }
        if headers.insert(key.clone(), val).is_some() {
            duplicate_headers.insert(key);
        }
    }

    let has_te = headers.contains_key("transfer-encoding");
    let has_cl = headers.contains_key("content-length");
    if has_te && has_cl {
        return Err((400, "conflicting transfer-encoding and content-length"));
    }

    let body_bytes = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("chunked"))
    {
        read_chunked(&mut reader, deadline)?
    } else if has_te {
        return Err((400, "unsupported transfer-encoding"));
    } else if let Some(len_str) = headers.get("content-length") {
        if len_str.is_empty() || !len_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err((400, "invalid content-length"));
        }
        let len = len_str
            .parse::<usize>()
            .map_err(|_| (400, "invalid content-length"))?;
        if len > MAX_BODY_BYTES {
            return Err((413, "payload too large"));
        }
        let mut buf = vec![0u8; len];
        read_exact_deadline(&mut reader, &mut buf, deadline)?;
        buf
    } else {
        Vec::new()
    };

    let body = String::from_utf8(body_bytes).map_err(|_| (400, "body must be utf-8"))?;
    Ok(HttpRequest {
        method,
        path,
        query,
        headers,
        duplicate_headers,
        body,
    })
}

fn is_request_origin_allowed(req: &HttpRequest, config: &Config) -> bool {
    if req.duplicate_headers.contains("origin") {
        return false;
    }
    match req.headers.get("origin") {
        None => true,
        Some(origin) => is_origin_allowed(origin, config.allowed_origins.as_deref()),
    }
}

fn is_mcp_routing_header(name: &str) -> bool {
    matches!(name, "mcp-protocol-version" | "mcp-method" | "mcp-name")
        || name.starts_with("mcp-param-")
}

fn extract_mcp_headers(req: &HttpRequest) -> HttpMcpHeaders<'_> {
    let mut param_headers: Vec<(&str, &str)> = req
        .headers
        .iter()
        .filter_map(|(k, v)| {
            k.strip_prefix("mcp-param-")
                .map(|suffix| (suffix, v.as_str()))
        })
        .collect();
    param_headers.sort_unstable_by_key(|(suffix, _)| *suffix);

    let duplicate_routing_header = req
        .duplicate_headers
        .iter()
        .find(|k| is_mcp_routing_header(k))
        .map(String::as_str);

    HttpMcpHeaders {
        protocol_version: req.headers.get("mcp-protocol-version").map(String::as_str),
        method: req.headers.get("mcp-method").map(String::as_str),
        name: req.headers.get("mcp-name").map(String::as_str),
        param_headers,
        duplicate_routing_header,
    }
}

fn read_chunked<R: BufRead>(
    reader: &mut R,
    deadline: Instant,
) -> Result<Vec<u8>, (u16, &'static str)> {
    let mut out = Vec::new();
    loop {
        if Instant::now() > deadline {
            return Err((408, "request timeout"));
        }
        let Some(size_line) = read_line_limited(
            reader,
            MAX_CHUNK_LINE_BYTES,
            deadline,
            (400, "chunk header too large"),
            (400, "invalid chunk"),
        )?
        else {
            return Err((400, "unexpected eof in chunked body"));
        };
        let hex = size_line.trim().split(';').next().unwrap_or("").trim();
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err((400, "invalid chunk size"));
        }
        let size = usize::from_str_radix(hex, 16).map_err(|_| (400, "invalid chunk size"))?;
        if size == 0 {
            // Drain optional trailing headers up to MAX_HEADER_BYTES until blank line.
            let mut trailer_bytes = 0usize;
            loop {
                let remaining = MAX_HEADER_BYTES.saturating_sub(trailer_bytes);
                if remaining == 0 {
                    return Err((431, "headers too large"));
                }
                let Some(tail) = read_line_limited(
                    reader,
                    remaining,
                    deadline,
                    (431, "headers too large"),
                    (400, "invalid chunk trailer"),
                )?
                else {
                    break;
                };
                trailer_bytes += tail.len();
                if tail.trim_end_matches(['\r', '\n']).is_empty() {
                    break;
                }
            }
            break;
        }
        if out.len().saturating_add(size) > MAX_BODY_BYTES {
            return Err((413, "payload too large"));
        }
        let mut buf = vec![0u8; size];
        reader.read_exact(&mut buf).map_err(|e| {
            if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) {
                (408, "request timeout")
            } else {
                (400, "incomplete chunk")
            }
        })?;
        out.extend_from_slice(&buf);
        let Some(crlf) = read_line_limited(
            reader,
            16,
            deadline,
            (400, "invalid chunk terminator"),
            (400, "invalid chunk terminator"),
        )?
        else {
            return Err((400, "unexpected eof after chunk"));
        };
        if crlf != "\r\n" && crlf != "\n" {
            return Err((400, "invalid chunk terminator"));
        }
    }
    Ok(out)
}

fn peer_disconnected(stream: &TcpStream) -> bool {
    let mut buf = [0u8; 1];
    match stream.peek(&mut buf) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => false,
        Err(_) => true,
    }
}

fn send_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    content_type: Option<&str>,
    body: &[u8],
) {
    let mut head = format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\n");
    if let Some(ct) = content_type {
        head.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let _ = stream.write_all(head.as_bytes());
    if !body.is_empty() {
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();
}

fn handle_connection(mut stream: TcpStream, config: &Config, shutdown: &AtomicBool) {
    let req = match read_request(&mut stream) {
        Ok(r) => r,
        Err((code, msg)) => {
            let body = json!({ "error": msg }).to_string();
            send_response(
                &mut stream,
                code,
                reason_phrase(code),
                &[
                    ("Cache-Control", "no-store"),
                    ("X-Content-Type-Options", "nosniff"),
                ],
                Some("application/json"),
                body.as_bytes(),
            );
            return;
        }
    };

    if req.path == "/healthz" && req.method == "GET" {
        send_response(
            &mut stream,
            200,
            "OK",
            &[
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
            ],
            Some("application/json"),
            br#"{"ok":true}"#,
        );
        return;
    }

    if req.path == "/readyz" && req.method == "GET" {
        let shutting_down = shutdown.load(Ordering::Relaxed) || crate::dsh_jobs::is_shutting_down();
        let roots_ok = config.allowed_roots.iter().all(|p| p.is_dir());
        let audit_log_failures = crate::security::audit_log_failure_count();
        let running_jobs = crate::dsh_jobs::running_all_jobs_count();
        let active_connections = active_connection_count();
        let uptime_secs = server_uptime_secs();
        let version = env!("CARGO_PKG_VERSION");
        let git_sha = env!("PC_BRIDGE_GIT_SHA");

        let (status, payload) = if shutting_down {
            (
                503,
                json!({
                    "ready": false,
                    "version": version,
                    "git_sha": git_sha,
                    "reason": "shutting_down",
                    "audit_log_failures": audit_log_failures,
                    "running_jobs": running_jobs,
                    "active_connections": active_connections,
                    "uptime_secs": uptime_secs,
                }),
            )
        } else if !roots_ok {
            (
                503,
                json!({
                    "ready": false,
                    "version": version,
                    "git_sha": git_sha,
                    "reason": "allowed_roots_unavailable",
                    "audit_log_failures": audit_log_failures,
                    "running_jobs": running_jobs,
                    "active_connections": active_connections,
                    "uptime_secs": uptime_secs,
                }),
            )
        } else {
            (
                200,
                json!({
                    "ready": true,
                    "version": version,
                    "git_sha": git_sha,
                    "audit_log_failures": audit_log_failures,
                    "running_jobs": running_jobs,
                    "active_connections": active_connections,
                    "uptime_secs": uptime_secs,
                }),
            )
        };
        let body = payload.to_string();
        send_response(
            &mut stream,
            status,
            reason_phrase(status),
            &[
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
            ],
            Some("application/json"),
            body.as_bytes(),
        );
        return;
    }

    if req.path == "/internal/agy-consult" {
        if !is_request_origin_allowed(&req, config) {
            eprintln!(
                "WARN: pc-bridge-mcp rejected disallowed Origin ({} {})",
                sanitize_log_field(&req.method, 16),
                sanitize_log_field(&req.path, 128)
            );
            send_response(
                &mut stream,
                403,
                "Forbidden",
                &[
                    ("Cache-Control", "no-store"),
                    ("X-Content-Type-Options", "nosniff"),
                ],
                Some("application/json"),
                br#"{"error":"origin not allowed"}"#,
            );
            return;
        }
        if req.method != "POST" {
            send_response(
                &mut stream,
                405,
                "Method Not Allowed",
                &[
                    ("Allow", "POST"),
                    ("Cache-Control", "no-store"),
                    ("X-Content-Type-Options", "nosniff"),
                ],
                Some("application/json"),
                br#"{"error":"method not allowed"}"#,
            );
            return;
        }
        let consult_token = req
            .headers
            .get("x-agy-consult-token")
            .map(String::as_str)
            .unwrap_or("");
        let args: serde_json::Value = match serde_json::from_str(&req.body) {
            Ok(v) => v,
            Err(_) => {
                send_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    &[
                        ("Cache-Control", "no-store"),
                        ("X-Content-Type-Options", "nosniff"),
                    ],
                    Some("application/json"),
                    br#"{"error":"invalid json body"}"#,
                );
                return;
            }
        };
        struct RestoreBlockingGuard<'a> {
            stream: &'a TcpStream,
            restore: bool,
        }
        impl Drop for RestoreBlockingGuard<'_> {
            fn drop(&mut self) {
                if self.restore {
                    let _ = self.stream.set_nonblocking(false);
                }
            }
        }
        let nonblocking_ok = stream.set_nonblocking(true).is_ok();
        let (status, body) = {
            let _restore_guard = RestoreBlockingGuard {
                stream: &stream,
                restore: nonblocking_ok,
            };
            let check_disconnected = || nonblocking_ok && peer_disconnected(&stream);
            crate::dsh_jobs::agy_consult_sync(consult_token, &args, config, &check_disconnected)
        };
        send_response(
            &mut stream,
            status,
            reason_phrase(status),
            &[
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
            ],
            Some("application/json"),
            body.as_bytes(),
        );
        return;
    }

    let is_jobs_ui = req.path == "/jobs" || req.path == "/jobs/";
    let is_jobs_api = req.path == "/jobs/api";
    let is_jobs_ci = req.path == "/jobs/ci";
    let is_jobs_log = req.path == "/jobs/log";
    let is_jobs_manifest = req.path == "/jobs/manifest.webmanifest";
    let is_jobs_sw = req.path == "/jobs/sw.js";
    let is_jobs_icon_192 = req.path == "/jobs/icon-192.png";
    let is_jobs_icon_512 = req.path == "/jobs/icon-512.png";
    let is_jobs_route = is_jobs_ui
        || is_jobs_api
        || is_jobs_ci
        || is_jobs_log
        || is_jobs_manifest
        || is_jobs_sw
        || is_jobs_icon_192
        || is_jobs_icon_512;
    if req.path != "/mcp" && !is_jobs_route {
        send_response(
            &mut stream,
            404,
            "Not Found",
            &[
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
            ],
            Some("application/json"),
            br#"{"error":"not found"}"#,
        );
        return;
    }

    if req.path == "/mcp" && !is_request_origin_allowed(&req, config) {
        eprintln!(
            "WARN: pc-bridge-mcp rejected disallowed Origin ({} {})",
            sanitize_log_field(&req.method, 16),
            sanitize_log_field(&req.path, 128)
        );
        send_response(
            &mut stream,
            403,
            "Forbidden",
            &[
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
            ],
            Some("application/json"),
            br#"{"error":"origin not allowed"}"#,
        );
        return;
    }

    let provided_bridge = req
        .headers
        .get("x-bridge-token")
        .map(String::as_str)
        .unwrap_or("");
    let bridge_authorized = constant_time_eq(provided_bridge.as_bytes(), config.token.as_bytes());
    let jobs_authorized = is_jobs_route
        && config.jobs_token.as_deref().is_some_and(|expected| {
            req.headers
                .get("x-jobs-token")
                .map(String::as_str)
                .is_some_and(|provided| constant_time_eq(provided.as_bytes(), expected.as_bytes()))
        });
    if !bridge_authorized && !jobs_authorized {
        AUTH_FAILURE_COUNT.fetch_add(1, Ordering::Relaxed);
        eprintln!(
            "WARN: pc-bridge-mcp unauthorized request ({} {})",
            sanitize_log_field(&req.method, 16),
            sanitize_log_field(&req.path, 128)
        );
        send_response(
            &mut stream,
            401,
            "Unauthorized",
            &[
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
            ],
            Some("application/json"),
            br#"{"error":"unauthorized"}"#,
        );
        return;
    }

    if is_jobs_ui {
        if req.method != "GET" {
            send_response(
                &mut stream,
                405,
                "Method Not Allowed",
                &[("Allow", "GET")],
                Some("application/json"),
                br#"{"error":"method not allowed"}"#,
            );
            return;
        }
        send_response(
            &mut stream,
            200,
            "OK",
            &[
                ("Cache-Control", "no-store"),
                ("Content-Security-Policy", crate::jobs_ui::JOBS_UI_CSP),
                ("Referrer-Policy", "no-referrer"),
                ("X-Content-Type-Options", "nosniff"),
                ("X-Frame-Options", "DENY"),
            ],
            Some("text/html; charset=utf-8"),
            crate::jobs_ui::JOBS_UI_HTML.as_bytes(),
        );
        return;
    }

    if is_jobs_api {
        if req.method != "GET" {
            send_response(
                &mut stream,
                405,
                "Method Not Allowed",
                &[("Allow", "GET")],
                Some("application/json"),
                br#"{"error":"method not allowed"}"#,
            );
            return;
        }
        let body = crate::jobs_ui::jobs_api_json(config);
        send_response(
            &mut stream,
            200,
            "OK",
            &[
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
            ],
            Some("application/json"),
            body.as_bytes(),
        );
        return;
    }

    if is_jobs_ci {
        if req.method != "GET" {
            send_response(
                &mut stream,
                405,
                "Method Not Allowed",
                &[("Allow", "GET")],
                Some("application/json"),
                br#"{"error":"method not allowed"}"#,
            );
            return;
        }
        let body = crate::ci_status::ci_status_json(config);
        send_response(
            &mut stream,
            200,
            "OK",
            &[
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
            ],
            Some("application/json"),
            body.as_bytes(),
        );
        return;
    }

    if is_jobs_log {
        if req.method != "GET" {
            send_response(
                &mut stream,
                405,
                "Method Not Allowed",
                &[
                    ("Allow", "GET"),
                    ("Cache-Control", "no-store"),
                    ("X-Content-Type-Options", "nosniff"),
                ],
                Some("application/json"),
                br#"{"error":"method not allowed"}"#,
            );
            return;
        }
        match crate::dsh_jobs::jobs_log_json(config, &req.query) {
            Ok(body) => send_response(
                &mut stream,
                200,
                "OK",
                &[
                    ("Cache-Control", "no-store"),
                    ("X-Content-Type-Options", "nosniff"),
                ],
                Some("application/json"),
                body.as_bytes(),
            ),
            Err(crate::dsh_jobs::JobLogError::InvalidId) => send_response(
                &mut stream,
                400,
                "Bad Request",
                &[
                    ("Cache-Control", "no-store"),
                    ("X-Content-Type-Options", "nosniff"),
                ],
                Some("application/json"),
                br#"{"error":"invalid job_id"}"#,
            ),
            Err(crate::dsh_jobs::JobLogError::NotFound) => send_response(
                &mut stream,
                404,
                "Not Found",
                &[
                    ("Cache-Control", "no-store"),
                    ("X-Content-Type-Options", "nosniff"),
                ],
                Some("application/json"),
                br#"{"error":"job not found"}"#,
            ),
            Err(crate::dsh_jobs::JobLogError::Unavailable) => send_response(
                &mut stream,
                503,
                "Service Unavailable",
                &[
                    ("Cache-Control", "no-store"),
                    ("X-Content-Type-Options", "nosniff"),
                ],
                Some("application/json"),
                br#"{"error":"job log unavailable"}"#,
            ),
        }
        return;
    }

    if is_jobs_manifest || is_jobs_sw || is_jobs_icon_192 || is_jobs_icon_512 {
        if req.method != "GET" {
            send_response(
                &mut stream,
                405,
                "Method Not Allowed",
                &[("Allow", "GET")],
                Some("application/json"),
                br#"{"error":"method not allowed"}"#,
            );
            return;
        }
        if is_jobs_manifest {
            send_response(
                &mut stream,
                200,
                "OK",
                &[
                    ("Cache-Control", "no-cache"),
                    ("X-Content-Type-Options", "nosniff"),
                ],
                Some("application/manifest+json; charset=utf-8"),
                crate::jobs_ui::JOBS_MANIFEST_JSON.as_bytes(),
            );
        } else if is_jobs_sw {
            send_response(
                &mut stream,
                200,
                "OK",
                &[
                    ("Cache-Control", "no-store"),
                    ("Service-Worker-Allowed", "/jobs/"),
                    ("X-Content-Type-Options", "nosniff"),
                ],
                Some("application/javascript; charset=utf-8"),
                crate::jobs_ui::JOBS_SW_JS.as_bytes(),
            );
        } else {
            let bytes = if is_jobs_icon_192 {
                crate::jobs_ui::JOBS_ICON_192_PNG
            } else {
                crate::jobs_ui::JOBS_ICON_512_PNG
            };
            send_response(
                &mut stream,
                200,
                "OK",
                &[
                    ("Cache-Control", "public, max-age=86400"),
                    ("X-Content-Type-Options", "nosniff"),
                ],
                Some("image/png"),
                bytes,
            );
        }
        return;
    }

    let session_id = req
        .headers
        .get("mcp-session-id")
        .map(String::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
        .unwrap_or("pc-bridge-session-1");
    let modern_header = req
        .headers
        .get("mcp-protocol-version")
        .is_some_and(|v| is_modern_protocol_version(v));

    match req.method.as_str() {
        "POST" => {
            let mcp_headers = extract_mcp_headers(&req);
            let resp = handle_http_payload(&req.body, &mcp_headers, config);
            let include_session_id =
                resp.era == ProtocolEra::Legacy && matches!(resp.status, 200 | 202);
            match resp.outcome {
                McpOutcome::Json(val) => {
                    let text = serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_string());
                    if include_session_id {
                        send_response(
                            &mut stream,
                            resp.status,
                            reason_phrase(resp.status),
                            &[
                                ("Mcp-Session-Id", session_id),
                                ("Cache-Control", "no-store"),
                                ("X-Content-Type-Options", "nosniff"),
                            ],
                            Some("application/json"),
                            text.as_bytes(),
                        );
                    } else {
                        send_response(
                            &mut stream,
                            resp.status,
                            reason_phrase(resp.status),
                            &[
                                ("Cache-Control", "no-store"),
                                ("X-Content-Type-Options", "nosniff"),
                            ],
                            Some("application/json"),
                            text.as_bytes(),
                        );
                    }
                }
                McpOutcome::AcceptedEmpty => {
                    if include_session_id {
                        send_response(
                            &mut stream,
                            202,
                            "Accepted",
                            &[
                                ("Mcp-Session-Id", session_id),
                                ("Cache-Control", "no-store"),
                                ("X-Content-Type-Options", "nosniff"),
                            ],
                            None,
                            &[],
                        );
                    } else {
                        send_response(
                            &mut stream,
                            202,
                            "Accepted",
                            &[
                                ("Cache-Control", "no-store"),
                                ("X-Content-Type-Options", "nosniff"),
                            ],
                            None,
                            &[],
                        );
                    }
                }
            }
        }
        "DELETE" => {
            if modern_header {
                send_response(
                    &mut stream,
                    405,
                    "Method Not Allowed",
                    &[
                        ("Allow", "POST"),
                        ("Cache-Control", "no-store"),
                        ("X-Content-Type-Options", "nosniff"),
                    ],
                    Some("application/json"),
                    br#"{"error":"method not allowed"}"#,
                );
            } else {
                send_response(
                    &mut stream,
                    204,
                    "No Content",
                    &[
                        ("Cache-Control", "no-store"),
                        ("X-Content-Type-Options", "nosniff"),
                    ],
                    None,
                    &[],
                );
            }
        }
        "GET" => {
            let allow = if modern_header {
                "POST"
            } else {
                "POST, DELETE"
            };
            send_response(
                &mut stream,
                405,
                "Method Not Allowed",
                &[
                    ("Allow", allow),
                    ("Cache-Control", "no-store"),
                    ("X-Content-Type-Options", "nosniff"),
                ],
                Some("application/json"),
                br#"{"error":"method not allowed"}"#,
            );
        }
        _ => {
            let allow = if modern_header {
                "POST"
            } else {
                "POST, DELETE"
            };
            send_response(
                &mut stream,
                405,
                "Method Not Allowed",
                &[
                    ("Allow", allow),
                    ("Cache-Control", "no-store"),
                    ("X-Content-Type-Options", "nosniff"),
                ],
                Some("application/json"),
                br#"{"error":"method not allowed"}"#,
            );
        }
    }
}

#[cfg(test)]
#[path = "http_tests.rs"]
mod tests;
