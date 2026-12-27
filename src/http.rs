use crate::mcp::{McpOutcome, handle_payload};
use crate::security::{Config, constant_time_eq};
use serde_json::json;
use std::collections::HashMap;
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
    headers: HashMap<String, String>,
    body: String,
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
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
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_string();

    let mut headers = HashMap::new();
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
        let val = v.trim().to_string();
        if key == "content-length"
            && let Some(prev) = headers.get(&key)
            && prev != &val
        {
            return Err((400, "conflicting content-length headers"));
        }
        if key == "transfer-encoding" && headers.contains_key(&key) {
            return Err((400, "duplicate transfer-encoding header"));
        }
        if key == "x-bridge-token" && headers.contains_key(&key) {
            return Err((400, "duplicate auth header"));
        }
        headers.insert(key, val);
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
        headers,
        body,
    })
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
        let (status, body) = crate::dsh_jobs::agy_consult_sync(consult_token, &args, config);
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
    let is_jobs_manifest = req.path == "/jobs/manifest.webmanifest";
    let is_jobs_sw = req.path == "/jobs/sw.js";
    let is_jobs_icon_192 = req.path == "/jobs/icon-192.png";
    let is_jobs_icon_512 = req.path == "/jobs/icon-512.png";
    if req.path != "/mcp"
        && !is_jobs_ui
        && !is_jobs_api
        && !is_jobs_ci
        && !is_jobs_manifest
        && !is_jobs_sw
        && !is_jobs_icon_192
        && !is_jobs_icon_512
    {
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

    let provided = req
        .headers
        .get("x-bridge-token")
        .map(String::as_str)
        .unwrap_or("");
    if !constant_time_eq(provided.as_bytes(), config.token.as_bytes()) {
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

    match req.method.as_str() {
        "POST" => match handle_payload(&req.body, config) {
            McpOutcome::Json(val) => {
                let text = serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_string());
                send_response(
                    &mut stream,
                    200,
                    "OK",
                    &[
                        ("Mcp-Session-Id", session_id),
                        ("Cache-Control", "no-store"),
                        ("X-Content-Type-Options", "nosniff"),
                    ],
                    Some("application/json"),
                    text.as_bytes(),
                );
            }
            McpOutcome::AcceptedEmpty => {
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
            }
        },
        "DELETE" => {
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
        "GET" => {
            send_response(
                &mut stream,
                405,
                "Method Not Allowed",
                &[("Allow", "POST, DELETE")],
                Some("application/json"),
                br#"{"error":"method not allowed"}"#,
            );
        }
        _ => {
            send_response(
                &mut stream,
                405,
                "Method Not Allowed",
                &[("Allow", "POST, DELETE")],
                Some("application/json"),
                br#"{"error":"method not allowed"}"#,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::path::PathBuf;

    fn test_cfg() -> Config {
        Config {
            bind: "127.0.0.1:0".to_string(),
            token: "test-http-token-12345".to_string(),
            audit_log_path: PathBuf::from("/tmp/pc-bridge-http-test-audit.jsonl"),
            hub_root: PathBuf::from("/tmp/pc-bridge-http-test-hub"),
            dsh_models_file: PathBuf::from("/tmp/pc-bridge-http-test-dsh-models.json"),
            dsh_model_health_file: PathBuf::from("/tmp/pc-bridge-http-test-dsh-model-health.json"),
            ..Config::test_default()
        }
    }

    fn send_raw_http_with_shutdown(cfg: &Config, raw_req: &str, shutting_down: bool) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg_clone = cfg.clone();
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let stop = AtomicBool::new(shutting_down);
            handle_connection(stream, &cfg_clone, &stop);
        });

        let mut client = TcpStream::connect(addr).unwrap();
        client.write_all(raw_req.as_bytes()).unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        handle.join().unwrap();
        resp
    }

    fn send_raw_http(cfg: &Config, raw_req: &str) -> String {
        send_raw_http_with_shutdown(cfg, raw_req, false)
    }

    #[test]
    fn test_read_chunked_valid_and_errors() {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut cur = Cursor::new(b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".as_slice());
        assert_eq!(read_chunked(&mut cur, deadline).unwrap(), b"hello world");

        let mut bad_hex = Cursor::new(b"zz\r\n".as_slice());
        assert_eq!(read_chunked(&mut bad_hex, deadline).unwrap_err().0, 400);

        // Leading '+' sign in chunk size must be rejected per RFC 9112.
        let mut signed_hex = Cursor::new(b"+5\r\nhello\r\n0\r\n\r\n".as_slice());
        assert_eq!(read_chunked(&mut signed_hex, deadline).unwrap_err().0, 400);

        let mut eof = Cursor::new(b"".as_slice());
        assert_eq!(read_chunked(&mut eof, deadline).unwrap_err().0, 400);

        // Huge hex chunk size must return 413 without overflowing out.len() + size.
        let mut overflow = Cursor::new(b"ffffffffffffffff\r\n".as_slice());
        assert_eq!(read_chunked(&mut overflow, deadline).unwrap_err().0, 413);

        // Oversized chunk-size line without newline must be rejected before unbounded allocation.
        let oversized_line = vec![b'a'; MAX_CHUNK_LINE_BYTES + 128];
        let mut oversized_cur = Cursor::new(oversized_line.as_slice());
        assert_eq!(
            read_chunked(&mut oversized_cur, deadline).unwrap_err().0,
            400
        );

        // Non-empty chunk terminator must be rejected.
        let mut bad_term = Cursor::new(b"5\r\nhelloEXTRA\r\n0\r\n\r\n".as_slice());
        assert_eq!(read_chunked(&mut bad_term, deadline).unwrap_err().0, 400);

        // Multi-line trailers after 0-chunk are drained cleanly.
        let mut with_trailers = Cursor::new(b"2\r\nhi\r\n0\r\nX-Trailer: one\r\n\r\n".as_slice());
        assert_eq!(read_chunked(&mut with_trailers, deadline).unwrap(), b"hi");

        // Expired deadline returns 408 Request Timeout.
        let expired = Instant::now() - Duration::from_secs(1);
        let mut cur_expired = Cursor::new(b"2\r\nhi\r\n0\r\n\r\n".as_slice());
        assert_eq!(read_chunked(&mut cur_expired, expired).unwrap_err().0, 408);
    }

    struct TrickleReader {
        remaining: usize,
        delay: Duration,
    }

    impl Read for TrickleReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.remaining == 0 || buf.is_empty() {
                return Ok(0);
            }
            thread::sleep(self.delay);
            self.remaining -= 1;
            buf[0] = b'x';
            Ok(1)
        }
    }

    #[test]
    fn test_read_exact_deadline_aborts_slow_trickle() {
        // A client that keeps sending one byte at a time must not be able to
        // extend a Content-Length body read past the request deadline.
        let mut reader = TrickleReader {
            remaining: 1024,
            delay: Duration::from_millis(5),
        };
        let mut buf = vec![0u8; 1024];
        let deadline = Instant::now() + Duration::from_millis(20);
        assert_eq!(
            read_exact_deadline(&mut reader, &mut buf, deadline)
                .unwrap_err()
                .0,
            408
        );
        assert!(reader.remaining > 0, "read continued past the deadline");
    }

    #[test]
    fn test_read_exact_deadline_complete_short_and_expired() {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut cur = Cursor::new(b"hello".as_slice());
        let mut buf = [0u8; 5];
        read_exact_deadline(&mut cur, &mut buf, deadline).unwrap();
        assert_eq!(&buf, b"hello");

        // EOF before the advertised length is an incomplete body (400).
        let mut short = Cursor::new(b"hi".as_slice());
        let mut buf = [0u8; 5];
        assert_eq!(
            read_exact_deadline(&mut short, &mut buf, deadline)
                .unwrap_err()
                .0,
            400
        );

        // An already expired deadline returns 408 without reading.
        let mut pending = TrickleReader {
            remaining: 1,
            delay: Duration::ZERO,
        };
        let mut buf = [0u8; 1];
        let expired = Instant::now() - Duration::from_secs(1);
        assert_eq!(
            read_exact_deadline(&mut pending, &mut buf, expired)
                .unwrap_err()
                .0,
            408
        );
        assert_eq!(pending.remaining, 1);
    }

    #[test]
    fn test_read_request_bounds_unterminated_lines() {
        let cfg = test_cfg();
        let oversized = format!("GET /{} HTTP/1.1\r\n", "a".repeat(MAX_HEADER_BYTES + 64));
        let resp = send_raw_http(&cfg, &oversized);
        assert!(
            resp.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
            "resp={resp}"
        );
    }

    #[test]
    fn test_request_smuggling_headers_rejected() {
        let cfg = test_cfg();
        let te_and_cl = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: {}\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n0\r\n\r\n",
            cfg.token
        );
        let resp = send_raw_http(&cfg, &te_and_cl);
        assert!(
            resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "resp={resp}"
        );

        let dup_cl = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: {}\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\n{{}}",
            cfg.token
        );
        let resp2 = send_raw_http(&cfg, &dup_cl);
        assert!(
            resp2.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "resp={resp2}"
        );

        let dup_te = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: {}\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            cfg.token
        );
        let resp3 = send_raw_http(&cfg, &dup_te);
        assert!(
            resp3.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "resp={resp3}"
        );

        let composite_te = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: {}\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
            cfg.token
        );
        let resp4 = send_raw_http(&cfg, &composite_te);
        assert!(
            resp4.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "resp={resp4}"
        );

        let signed_cl = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: {}\r\nContent-Length: +2\r\n\r\n{{}}",
            cfg.token
        );
        let resp5 = send_raw_http(&cfg, &signed_cl);
        assert!(
            resp5.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "resp={resp5}"
        );

        let dup_auth = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: bad\r\nX-Bridge-Token: {}\r\nContent-Length: 2\r\n\r\n{{}}",
            cfg.token
        );
        let resp6 = send_raw_http(&cfg, &dup_auth);
        assert!(
            resp6.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "resp={resp6}"
        );

        let bad_hdr =
            "GET /healthz HTTP/1.1\r\nHost: localhost\r\nMalformedHeaderWithoutColon\r\n\r\n";
        let resp7 = send_raw_http(&cfg, bad_hdr);
        assert!(
            resp7.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "resp={resp7}"
        );
    }

    #[test]
    fn test_sanitize_log_field_strips_control_chars_and_truncates() {
        assert_eq!(sanitize_log_field("GET", 16), "GET");
        assert_eq!(sanitize_log_field("/mcp\x1b[31m\0", 32), "/mcp?[31m?");
        assert_eq!(sanitize_log_field("abcdefghij", 4), "abcd...");
    }

    #[test]
    fn test_http_endpoints_and_auth() {
        let cfg = test_cfg();

        let health = send_raw_http(&cfg, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(health.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(health.contains("Cache-Control: no-store"));
        assert!(health.ends_with(r#"{"ok":true}"#));

        let ready = send_raw_http(&cfg, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(ready.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(ready.contains("Cache-Control: no-store"));
        assert!(ready.contains(r#""ready":true"#));
        assert!(ready.contains(env!("CARGO_PKG_VERSION")));
        assert!(ready.contains(env!("PC_BRIDGE_GIT_SHA")));
        assert!(ready.contains(r#""audit_log_failures":"#));
        assert!(ready.contains(r#""running_jobs":"#));
        assert!(ready.contains(r#""active_connections":"#));
        assert!(ready.contains(r#""uptime_secs":"#));

        let draining = send_raw_http_with_shutdown(
            &cfg,
            "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n",
            true,
        );
        assert!(draining.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        assert!(draining.contains(r#""ready":false"#));
        assert!(draining.contains(env!("CARGO_PKG_VERSION")));
        assert!(draining.contains(env!("PC_BRIDGE_GIT_SHA")));
        assert!(draining.contains(r#""reason":"shutting_down""#));

        let mut bad_roots_cfg = test_cfg();
        bad_roots_cfg.allowed_roots = vec![PathBuf::from("/nonexistent-pc-bridge-readyz-dir")];
        let not_ready = send_raw_http(
            &bad_roots_cfg,
            "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert!(not_ready.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        assert!(not_ready.contains(r#""ready":false"#));
        assert!(not_ready.contains(env!("CARGO_PKG_VERSION")));
        assert!(not_ready.contains(env!("PC_BRIDGE_GIT_SHA")));
        assert!(not_ready.contains(r#""reason":"allowed_roots_unavailable""#));

        let not_found = send_raw_http(&cfg, "GET /other HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(not_found.starts_with("HTTP/1.1 404 Not Found\r\n"));

        let auth_before = auth_failure_count();
        let unauth = send_raw_http(
            &cfg,
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: wrong\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
        assert!(auth_failure_count() > auth_before);

        let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let ok = send_raw_http(
            &cfg,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: {}\r\nContent-Length: {}\r\n\r\n{}",
                cfg.token,
                body.len(),
                body
            ),
        );
        assert!(ok.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(ok.contains("Cache-Control: no-store"));
        assert!(ok.contains("\"result\":{}"));

        let del = send_raw_http(
            &cfg,
            &format!(
                "DELETE /mcp HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: {}\r\n\r\n",
                cfg.token
            ),
        );
        assert!(del.starts_with("HTTP/1.1 204 No Content\r\n"));

        let get_mcp = send_raw_http(
            &cfg,
            &format!(
                "GET /mcp HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: {}\r\n\r\n",
                cfg.token
            ),
        );
        assert!(get_mcp.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));

        let too_large = send_raw_http(
            &cfg,
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9999999\r\n\r\n",
        );
        assert!(too_large.starts_with("HTTP/1.1 413 Payload Too Large\r\n"));
    }

    #[test]
    fn test_jobs_ui_and_api_require_auth_and_serve_headers() {
        let cfg = test_cfg();

        let unauth_ui = send_raw_http(&cfg, "GET /jobs/ HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(unauth_ui.starts_with("HTTP/1.1 401 Unauthorized\r\n"));

        let unauth_api = send_raw_http(&cfg, "GET /jobs/api HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(unauth_api.starts_with("HTTP/1.1 401 Unauthorized\r\n"));

        let ui = send_raw_http(
            &cfg,
            &format!(
                "GET /jobs/ HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: {}\r\n\r\n",
                cfg.token
            ),
        );
        assert!(ui.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(ui.contains("Content-Type: text/html; charset=utf-8"));
        assert!(ui.contains("Cache-Control: no-store"));
        assert!(ui.contains("Content-Security-Policy:"));
        assert!(ui.contains("Referrer-Policy: no-referrer"));
        assert!(ui.contains("X-Frame-Options: DENY"));
        assert!(ui.contains("DSH / Agy Jobs"));
        assert!(ui.contains(r#"fetch("/jobs/api""#));

        let api = send_raw_http(
            &cfg,
            &format!(
                "GET /jobs/api HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: {}\r\n\r\n",
                cfg.token
            ),
        );
        assert!(api.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(api.contains("Content-Type: application/json"));
        assert!(api.contains("Cache-Control: no-store"));
        assert!(api.contains("\"jobs\""));
        assert!(api.contains("\"claims\""));

        let post_jobs = send_raw_http(
            &cfg,
            &format!(
                "POST /jobs/api HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: {}\r\n\r\n",
                cfg.token
            ),
        );
        assert!(post_jobs.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
    }

    #[test]
    fn test_jobs_pwa_assets_require_auth_and_serve_headers() {
        let cfg = test_cfg();

        for path in [
            "/jobs/manifest.webmanifest",
            "/jobs/sw.js",
            "/jobs/icon-192.png",
            "/jobs/icon-512.png",
        ] {
            let unauth = send_raw_http(
                &cfg,
                &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
            );
            assert!(
                unauth.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
                "{path} unauth"
            );
        }

        let manifest = send_raw_http(
            &cfg,
            &format!(
                "GET /jobs/manifest.webmanifest HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: {}\r\n\r\n",
                cfg.token
            ),
        );
        assert!(manifest.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(manifest.contains("Content-Type: application/manifest+json; charset=utf-8"));
        assert!(manifest.contains("\"id\": \"/jobs/\""));
        assert!(manifest.contains("\"start_url\": \"/jobs/\""));

        let sw = send_raw_http(
            &cfg,
            &format!(
                "GET /jobs/sw.js HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: {}\r\n\r\n",
                cfg.token
            ),
        );
        assert!(sw.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(sw.contains("Content-Type: application/javascript; charset=utf-8"));
        assert!(sw.contains("Service-Worker-Allowed: /jobs/"));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg_icon = Arc::new(cfg);
        let cfg_srv = Arc::clone(&cfg_icon);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            handle_connection(stream, &cfg_srv, &stop_srv);
        });
        let mut client = TcpStream::connect(addr).unwrap();
        write!(
            client,
            "GET /jobs/icon-192.png HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: {}\r\n\r\n",
            cfg_icon.token
        )
        .unwrap();
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).unwrap();
        handle.join().unwrap();
        let split_pos = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header separator");
        let headers = String::from_utf8_lossy(&raw[..split_pos]);
        let body = &raw[split_pos + 4..];
        assert!(headers.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(headers.contains("Content-Type: image/png"));
        assert!(body.starts_with(b"\x89PNG\r\n\x1a\n"));
    }
}
