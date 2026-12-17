use crate::mcp::{McpOutcome, handle_payload};
use crate::security::{Config, constant_time_eq};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;

pub fn serve(config: Arc<Config>) -> Result<(), String> {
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
            Ok((stream, _)) => {
                let cfg = Arc::clone(&config);
                let stop = Arc::clone(&shutdown);
                thread::spawn(move || {
                    let _ = stream.set_nonblocking(false);
                    handle_connection(stream, &cfg, &stop);
                });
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
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn read_request(stream: &mut TcpStream) -> Result<HttpRequest, (u16, &'static str)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let n = reader
        .read_line(&mut request_line)
        .map_err(|_| (400, "bad request"))?;
    if n == 0 {
        return Err((400, "empty request"));
    }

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
        let mut line = String::new();
        let read = reader
            .read_line(&mut line)
            .map_err(|_| (400, "header read error"))?;
        if read == 0 {
            break;
        }
        total_header_bytes += read;
        if total_header_bytes > MAX_HEADER_BYTES {
            return Err((431, "headers too large"));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let body_bytes = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        read_chunked(&mut reader)?
    } else if let Some(len_str) = headers.get("content-length") {
        let len = len_str
            .parse::<usize>()
            .map_err(|_| (400, "invalid content-length"))?;
        if len > MAX_BODY_BYTES {
            return Err((413, "payload too large"));
        }
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|_| (400, "incomplete body"))?;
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

fn read_chunked<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, (u16, &'static str)> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader
            .read_line(&mut size_line)
            .map_err(|_| (400, "invalid chunk"))?;
        if n == 0 {
            return Err((400, "unexpected eof in chunked body"));
        }
        let hex = size_line.trim().split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex, 16).map_err(|_| (400, "invalid chunk size"))?;
        if size == 0 {
            // Drain trailing headers/CRLF
            let mut tail = String::new();
            let _ = reader.read_line(&mut tail);
            break;
        }
        if out.len().saturating_add(size) > MAX_BODY_BYTES {
            return Err((413, "payload too large"));
        }
        let mut buf = vec![0u8; size];
        reader
            .read_exact(&mut buf)
            .map_err(|_| (400, "incomplete chunk"))?;
        out.extend_from_slice(&buf);
        let mut crlf = String::new();
        let _ = reader.read_line(&mut crlf);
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
            let body = format!("{{\"error\":\"{msg}\"}}");
            send_response(
                &mut stream,
                code,
                reason_phrase(code),
                &[],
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
            &[],
            Some("application/json"),
            br#"{"ok":true}"#,
        );
        return;
    }

    if req.path == "/readyz" && req.method == "GET" {
        let shutting_down = shutdown.load(Ordering::Relaxed) || crate::dsh_jobs::is_shutting_down();
        let roots_ok = config.allowed_roots.iter().all(|p| p.is_dir());
        let audit_log_failures = crate::security::audit_log_failure_count();
        let version = env!("CARGO_PKG_VERSION");
        let git_sha = env!("PC_BRIDGE_GIT_SHA");

        let (status, body) = if shutting_down {
            (
                503,
                format!(
                    r#"{{"ready":false,"version":"{version}","git_sha":"{git_sha}","reason":"shutting_down","audit_log_failures":{audit_log_failures}}}"#
                ),
            )
        } else if !roots_ok {
            (
                503,
                format!(
                    r#"{{"ready":false,"version":"{version}","git_sha":"{git_sha}","reason":"allowed_roots_unavailable","audit_log_failures":{audit_log_failures}}}"#
                ),
            )
        } else {
            (
                200,
                format!(
                    r#"{{"ready":true,"version":"{version}","git_sha":"{git_sha}","audit_log_failures":{audit_log_failures}}}"#
                ),
            )
        };
        send_response(
            &mut stream,
            status,
            reason_phrase(status),
            &[],
            Some("application/json"),
            body.as_bytes(),
        );
        return;
    }

    let is_jobs_ui = req.path == "/jobs" || req.path == "/jobs/";
    let is_jobs_api = req.path == "/jobs/api";
    let is_jobs_manifest = req.path == "/jobs/manifest.webmanifest";
    let is_jobs_sw = req.path == "/jobs/sw.js";
    let is_jobs_icon_192 = req.path == "/jobs/icon-192.png";
    let is_jobs_icon_512 = req.path == "/jobs/icon-512.png";
    if req.path != "/mcp"
        && !is_jobs_ui
        && !is_jobs_api
        && !is_jobs_manifest
        && !is_jobs_sw
        && !is_jobs_icon_192
        && !is_jobs_icon_512
    {
        send_response(
            &mut stream,
            404,
            "Not Found",
            &[],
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
        send_response(
            &mut stream,
            401,
            "Unauthorized",
            &[],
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
                ("X-Content-Type-Options", "nosniff"),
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
                    &[("Mcp-Session-Id", session_id)],
                    Some("application/json"),
                    text.as_bytes(),
                );
            }
            McpOutcome::AcceptedEmpty => {
                send_response(
                    &mut stream,
                    202,
                    "Accepted",
                    &[("Mcp-Session-Id", session_id)],
                    None,
                    &[],
                );
            }
        },
        "DELETE" => {
            send_response(&mut stream, 204, "No Content", &[], None, &[]);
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
        let mut cur = Cursor::new(b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".as_slice());
        assert_eq!(read_chunked(&mut cur).unwrap(), b"hello world");

        let mut bad_hex = Cursor::new(b"zz\r\n".as_slice());
        assert_eq!(read_chunked(&mut bad_hex).unwrap_err().0, 400);

        let mut eof = Cursor::new(b"".as_slice());
        assert_eq!(read_chunked(&mut eof).unwrap_err().0, 400);

        // Huge hex chunk size must return 413 without overflowing out.len() + size.
        let mut overflow = Cursor::new(b"ffffffffffffffff\r\n".as_slice());
        assert_eq!(read_chunked(&mut overflow).unwrap_err().0, 413);
    }

    #[test]
    fn test_http_endpoints_and_auth() {
        let cfg = test_cfg();

        let health = send_raw_http(&cfg, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(health.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(health.ends_with(r#"{"ok":true}"#));

        let ready = send_raw_http(&cfg, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(ready.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(ready.contains(r#""ready":true"#));
        assert!(ready.contains(env!("CARGO_PKG_VERSION")));
        assert!(ready.contains(env!("PC_BRIDGE_GIT_SHA")));
        assert!(ready.contains(r#""audit_log_failures":"#));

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

        let unauth = send_raw_http(
            &cfg,
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: wrong\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized\r\n"));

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
        assert!(ui.contains("DSH Jobs"));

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
