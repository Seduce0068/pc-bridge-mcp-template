use super::*;
use crate::security::TestTempDir;
use std::io::Cursor;
use std::path::PathBuf;

fn test_cfg() -> (Config, TestTempDir) {
    let (mut cfg, tmp) = Config::test_with_temp_dir("pc-bridge-http-test");
    cfg.bind = "127.0.0.1:0".to_string();
    cfg.token = "test-http-token-12345".to_string();
    (cfg, tmp)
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
    let (cfg, _tmp) = test_cfg();
    let oversized = format!("GET /{} HTTP/1.1\r\n", "a".repeat(MAX_HEADER_BYTES + 64));
    let resp = send_raw_http(&cfg, &oversized);
    assert!(
        resp.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
        "resp={resp}"
    );
}

#[test]
fn test_request_smuggling_headers_rejected() {
    let (cfg, _tmp) = test_cfg();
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

    let bad_hdr = "GET /healthz HTTP/1.1\r\nHost: localhost\r\nMalformedHeaderWithoutColon\r\n\r\n";
    let resp7 = send_raw_http(&cfg, bad_hdr);
    assert!(
        resp7.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "resp={resp7}"
    );

    let dup_consult_auth = "POST /internal/agy-consult HTTP/1.1\r\nHost: localhost\r\nX-Agy-Consult-Token: first\r\nX-Agy-Consult-Token: second\r\nContent-Length: 2\r\n\r\n{}";
    let resp8 = send_raw_http(&cfg, dup_consult_auth);
    assert!(
        resp8.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "resp={resp8}"
    );
}

#[test]
fn test_peer_disconnected_detects_close_and_keeps_live_open() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).unwrap();
    let (server, _) = listener.accept().unwrap();
    server.set_nonblocking(true).unwrap();

    assert!(
        !peer_disconnected(&server),
        "live peer must not look disconnected"
    );
    drop(client);

    let deadline = Instant::now() + Duration::from_secs(2);
    while !peer_disconnected(&server) {
        assert!(
            Instant::now() < deadline,
            "peer_disconnected did not observe client close"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn test_sanitize_log_field_strips_control_chars_and_truncates() {
    assert_eq!(sanitize_log_field("GET", 16), "GET");
    assert_eq!(sanitize_log_field("/mcp\x1b[31m\0", 32), "/mcp?[31m?");
    assert_eq!(sanitize_log_field("abcdefghij", 4), "abcd...");
}

#[test]
fn test_http_endpoints_and_auth() {
    let (cfg, _tmp) = test_cfg();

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

    let (mut bad_roots_cfg, _bad_roots_tmp) = test_cfg();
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
    let (cfg, _tmp) = test_cfg();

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
    assert!(ui.contains(r#"fetchJsonWithTimeout("/jobs/api", FETCH_TIMEOUT_MS)"#));
    assert!(ui.contains(r#"fetchJsonWithTimeout("/jobs/ci", CI_FETCH_TIMEOUT_MS)"#));
    assert!(ui.contains(
        r#"fetchJsonWithTimeout("/jobs/log?id=" + encodeURIComponent(jobId), FETCH_TIMEOUT_MS)"#
    ));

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
    assert!(api.contains("\"dsbot\""));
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
    let (cfg, _tmp) = test_cfg();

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

#[test]
fn test_jobs_readonly_token_auth_boundary() {
    let (mut cfg, _tmp) = test_cfg();
    cfg.jobs_token = Some("jobs-readonly-token-1234".to_string());

    // (a) Unauthenticated GET /jobs/ and /jobs/api remain 401.
    for path in [
        "/jobs/",
        "/jobs/api",
        "/jobs/ci",
        "/jobs/log?id=dsh-1",
        "/jobs/manifest.webmanifest",
        "/jobs/sw.js",
        "/jobs/icon-192.png",
    ] {
        let unauth = send_raw_http(
            &cfg,
            &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        );
        assert!(
            unauth.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
            "unauth {path}: {unauth}"
        );
    }

    // (b) Valid X-Jobs-Token grants read-only access to /jobs* endpoints.
    for path in [
        "/jobs/",
        "/jobs/api",
        "/jobs/ci",
        "/jobs/manifest.webmanifest",
        "/jobs/sw.js",
    ] {
        let ok = send_raw_http(
            &cfg,
            &format!(
                "GET {path} HTTP/1.1\r\nHost: localhost\r\nX-Jobs-Token: jobs-readonly-token-1234\r\n\r\n"
            ),
        );
        assert!(
            ok.starts_with("HTTP/1.1 200 OK\r\n"),
            "jobs token GET {path}: {ok}"
        );
    }
    let post_jobs = send_raw_http(
        &cfg,
        "POST /jobs/api HTTP/1.1\r\nHost: localhost\r\nX-Jobs-Token: jobs-readonly-token-1234\r\n\r\n",
    );
    assert!(post_jobs.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));

    let post_log = send_raw_http(
        &cfg,
        "POST /jobs/log?id=dsh-1 HTTP/1.1\r\nHost: localhost\r\nX-Jobs-Token: jobs-readonly-token-1234\r\n\r\n",
    );
    assert!(post_log.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));

    let invalid_log_id = send_raw_http(
        &cfg,
        "GET /jobs/log?id=bad%2Fid HTTP/1.1\r\nHost: localhost\r\nX-Jobs-Token: jobs-readonly-token-1234\r\n\r\n",
    );
    assert!(invalid_log_id.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    assert!(invalid_log_id.contains("Cache-Control: no-store"));

    let missing_log_id = send_raw_http(
        &cfg,
        "GET /jobs/log HTTP/1.1\r\nHost: localhost\r\nX-Jobs-Token: jobs-readonly-token-1234\r\n\r\n",
    );
    assert!(missing_log_id.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    assert!(missing_log_id.contains("Cache-Control: no-store"));

    let unknown_log_id = send_raw_http(
        &cfg,
        "GET /jobs/log?id=dsh-999999-999 HTTP/1.1\r\nHost: localhost\r\nX-Jobs-Token: jobs-readonly-token-1234\r\n\r\n",
    );
    assert!(unknown_log_id.starts_with("HTTP/1.1 404 Not Found\r\n"));
    assert!(unknown_log_id.contains("Cache-Control: no-store"));
    assert!(unknown_log_id.contains(r#"{"error":"job not found"}"#));

    // (c) X-Jobs-Token must never grant access to /mcp (nor work as X-Bridge-Token).
    let mcp_with_jobs_header = send_raw_http(
        &cfg,
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Jobs-Token: jobs-readonly-token-1234\r\nContent-Length: 2\r\n\r\n{}",
    );
    assert!(mcp_with_jobs_header.starts_with("HTTP/1.1 401 Unauthorized\r\n"));

    let mcp_with_jobs_as_bridge = send_raw_http(
        &cfg,
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: jobs-readonly-token-1234\r\nContent-Length: 2\r\n\r\n{}",
    );
    assert!(mcp_with_jobs_as_bridge.starts_with("HTTP/1.1 401 Unauthorized\r\n"));

    // Duplicate X-Jobs-Token header is rejected with 400.
    let dup = send_raw_http(
        &cfg,
        "GET /jobs/api HTTP/1.1\r\nHost: localhost\r\nX-Jobs-Token: jobs-readonly-token-1234\r\nX-Jobs-Token: jobs-readonly-token-1234\r\n\r\n",
    );
    assert!(dup.starts_with("HTTP/1.1 400 Bad Request\r\n"));

    // When jobs_token is unset, X-Jobs-Token fails closed with 401.
    let (cfg_unset, _tmp_unset) = test_cfg();
    let unset_resp = send_raw_http(
        &cfg_unset,
        "GET /jobs/api HTTP/1.1\r\nHost: localhost\r\nX-Jobs-Token: jobs-readonly-token-1234\r\n\r\n",
    );
    assert!(unset_resp.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
}

fn send_mcp_post_raw(cfg: &Config, headers: &[(&str, &str)], body: &str) -> String {
    let mut req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: {}\r\n",
        cfg.token
    );
    for (key, value) in headers {
        req.push_str(&format!("{key}: {value}\r\n"));
    }
    req.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    send_raw_http(cfg, &req)
}

fn split_http_response(resp: &str) -> (&str, &str) {
    resp.split_once("\r\n\r\n")
        .expect("HTTP response header separator")
}

fn modern_mcp_body(id: u64, method: &str, extra_params: serde_json::Value) -> String {
    let mut params = match extra_params {
        serde_json::Value::Object(map) => map,
        serde_json::Value::Null => serde_json::Map::new(),
        _ => panic!("modern_mcp_body params must be an object"),
    };
    params.insert(
        "_meta".to_string(),
        serde_json::json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": {
                "name": "http-test-client",
                "version": "1.0"
            }
        }),
    );
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": serde_json::Value::Object(params)
    })
    .to_string()
}

#[test]
fn test_http_legacy_mcp_initialize_notification_tools_flow() {
    let (mut cfg, _tmp) = test_cfg();
    cfg.allow_actions = true;

    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"legacy-client","version":"1.0"}}}"#;
    let resp = send_mcp_post_raw(&cfg, &[], init_body);
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "resp={resp}");
    assert!(resp.contains("Mcp-Session-Id: pc-bridge-session-1\r\n"));
    assert!(resp.contains("Cache-Control: no-store\r\n"));
    let (_, body) = split_http_response(&resp);
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(v["result"]["serverInfo"]["name"], "pc-bridge-mcp");
    assert!(v["result"].get("resultType").is_none());

    let default_init = r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{}}"#;
    let resp = send_mcp_post_raw(&cfg, &[], default_init);
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "resp={resp}");
    let (_, body) = split_http_response(&resp);
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["result"]["protocolVersion"], "2025-03-26");

    let notification = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let resp = send_mcp_post_raw(&cfg, &[], notification);
    assert!(resp.starts_with("HTTP/1.1 202 Accepted\r\n"), "resp={resp}");
    assert!(resp.contains("Mcp-Session-Id: pc-bridge-session-1\r\n"));

    let resp = send_mcp_post_raw(
        &cfg,
        &[],
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
    );
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "resp={resp}");
    assert!(resp.contains("Mcp-Session-Id: pc-bridge-session-1\r\n"));
    let (_, body) = split_http_response(&resp);
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert!(v["result"].get("resultType").is_none());
    assert!(v["result"].get("ttlMs").is_none());
    assert!(v["result"].get("cacheScope").is_none());
    let tools = v["result"]["tools"].as_array().unwrap();
    assert!(tools.iter().any(|tool| tool["name"] == "pc.dsh_run_status"));

    let call_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {"name": "pc.dsh_run_status", "arguments": {}}
    })
    .to_string();
    let resp = send_mcp_post_raw(&cfg, &[], &call_body);
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "resp={resp}");
    assert!(resp.contains("Mcp-Session-Id: pc-bridge-session-1\r\n"));
    let (_, body) = split_http_response(&resp);
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert!(v["result"].get("resultType").is_none());
    assert_eq!(v["result"]["isError"], false);
    let text = v["result"]["content"][0]["text"].as_str().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(text).unwrap();
    assert!(parsed["jobs"].is_array());

    let resp = send_mcp_post_raw(
        &cfg,
        &[("MCP-Protocol-Version", "2025-06-18")],
        r#"{"jsonrpc":"2.0","id":5,"method":"ping"}"#,
    );
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "resp={resp}");
    assert!(resp.contains("Mcp-Session-Id: pc-bridge-session-1\r\n"));
    let (_, body) = split_http_response(&resp);
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["result"], serde_json::json!({}));
}

#[test]
fn test_http_modern_2026_07_28_discovery_and_tools_flow() {
    let (mut cfg, _tmp) = test_cfg();
    cfg.allow_actions = true;

    let discover_body = modern_mcp_body(1, "server/discover", serde_json::json!({}));
    let resp = send_mcp_post_raw(
        &cfg,
        &[
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "server/discover"),
        ],
        &discover_body,
    );
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "resp={resp}");
    assert!(!resp.contains("Mcp-Session-Id"));
    let (_, body) = split_http_response(&resp);
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    let result = &v["result"];
    assert_eq!(result["resultType"], "complete");
    assert_eq!(result["protocolVersion"], "2026-07-28");
    assert_eq!(result["capabilities"]["tools"]["listChanged"], false);
    assert_eq!(result["ttlMs"], crate::mcp::DISCOVER_TTL_MS);
    assert_eq!(result["cacheScope"], "private");
    assert_eq!(
        result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "pc-bridge-mcp"
    );

    let tools_list_body = modern_mcp_body(2, "tools/list", serde_json::json!({}));
    let resp = send_mcp_post_raw(
        &cfg,
        &[
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/list"),
        ],
        &tools_list_body,
    );
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "resp={resp}");
    assert!(!resp.contains("Mcp-Session-Id"));
    let (_, body) = split_http_response(&resp);
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["result"]["resultType"], "complete");
    assert_eq!(v["result"]["ttlMs"], crate::mcp::TOOLS_LIST_TTL_MS);
    assert_eq!(v["result"]["cacheScope"], "private");
    assert!(
        v["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "pc.dsh_run_status")
    );

    let tools_call_body = modern_mcp_body(
        3,
        "tools/call",
        serde_json::json!({"name": "pc.dsh_run_status", "arguments": {}}),
    );
    let resp = send_mcp_post_raw(
        &cfg,
        &[
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "pc.dsh_run_status"),
        ],
        &tools_call_body,
    );
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "resp={resp}");
    assert!(!resp.contains("Mcp-Session-Id"));
    let (_, body) = split_http_response(&resp);
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["result"]["resultType"], "complete");
    assert_eq!(v["result"]["isError"], false);
    assert_eq!(
        v["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "pc-bridge-mcp"
    );

    let notification_body = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
        "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {}
            }
        }
    })
    .to_string();
    let resp = send_mcp_post_raw(
        &cfg,
        &[
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "notifications/initialized"),
        ],
        &notification_body,
    );
    assert!(resp.starts_with("HTTP/1.1 202 Accepted\r\n"), "resp={resp}");
    assert!(!resp.contains("Mcp-Session-Id"));
}

#[test]
fn test_http_modern_header_validation_and_error_statuses() {
    let (mut cfg, _tmp) = test_cfg();
    cfg.allow_actions = true;

    let tools_list_body = modern_mcp_body(1, "tools/list", serde_json::json!({}));
    let resp = send_mcp_post_raw(
        &cfg,
        &[("MCP-Protocol-Version", "2026-07-28")],
        &tools_list_body,
    );
    assert!(
        resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "resp={resp}"
    );
    assert!(!resp.contains("Mcp-Session-Id"));
    let (_, body) = split_http_response(&resp);
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["error"]["code"], -32020);

    let resp = send_mcp_post_raw(
        &cfg,
        &[
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/call"),
        ],
        &tools_list_body,
    );
    assert!(
        resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "resp={resp}"
    );
    let (_, body) = split_http_response(&resp);
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["error"]["code"], -32020);

    let resp = send_mcp_post_raw(
        &cfg,
        &[
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/list"),
            ("Mcp-Method", "tools/list"),
        ],
        &tools_list_body,
    );
    assert!(
        resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "resp={resp}"
    );
    let (_, body) = split_http_response(&resp);
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["error"]["code"], -32020);

    let tools_call_body = modern_mcp_body(
        2,
        "tools/call",
        serde_json::json!({"name": "pc.dsh_run_status", "arguments": {}}),
    );
    let resp = send_mcp_post_raw(
        &cfg,
        &[
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/call"),
        ],
        &tools_call_body,
    );
    assert!(
        resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "resp={resp}"
    );
    let (_, body) = split_http_response(&resp);
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["error"]["code"], -32020);

    let resp = send_mcp_post_raw(
        &cfg,
        &[
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "pc.other_tool"),
        ],
        &tools_call_body,
    );
    assert!(
        resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "resp={resp}"
    );
    let (_, body) = split_http_response(&resp);
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["error"]["code"], -32020);

    let param_body = modern_mcp_body(
        3,
        "tools/call",
        serde_json::json!({
            "name": "pc.read_file",
            "arguments": {"path": "/tmp/pc-bridge-mcp-http-param-a.txt"}
        }),
    );
    let resp = send_mcp_post_raw(
        &cfg,
        &[
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "pc.read_file"),
            ("Mcp-Param-path", "/tmp/pc-bridge-mcp-http-param-b.txt"),
        ],
        &param_body,
    );
    assert!(
        resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "resp={resp}"
    );
    let (_, body) = split_http_response(&resp);
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["error"]["code"], -32020);

    let unknown_body = modern_mcp_body(4, "unknown/method", serde_json::json!({}));
    let resp = send_mcp_post_raw(
        &cfg,
        &[
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "unknown/method"),
        ],
        &unknown_body,
    );
    assert!(
        resp.starts_with("HTTP/1.1 404 Not Found\r\n"),
        "resp={resp}"
    );
    assert!(!resp.contains("Mcp-Session-Id"));
    let (_, body) = split_http_response(&resp);
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["error"]["code"], -32601);

    let legacy_unknown = r#"{"jsonrpc":"2.0","id":5,"method":"unknown/method"}"#;
    let resp = send_mcp_post_raw(&cfg, &[], legacy_unknown);
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "resp={resp}");
    assert!(resp.contains("Mcp-Session-Id: pc-bridge-session-1\r\n"));
    let (_, body) = split_http_response(&resp);
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["error"]["code"], -32601);

    let resp = send_mcp_post_raw(
        &cfg,
        &[
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "initialize"),
        ],
        &modern_mcp_body(
            6,
            "initialize",
            serde_json::json!({"protocolVersion": "2025-06-18"}),
        ),
    );
    assert!(
        resp.starts_with("HTTP/1.1 404 Not Found\r\n"),
        "resp={resp}"
    );
    let (_, body) = split_http_response(&resp);
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["error"]["code"], -32601);

    let resp = send_mcp_post_raw(
        &cfg,
        &[
            ("MCP-Protocol-Version", "2026-07-29"),
            ("Mcp-Method", "tools/list"),
        ],
        &tools_list_body,
    );
    assert!(
        resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "resp={resp}"
    );
    let (_, body) = split_http_response(&resp);
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["error"]["code"], -32022);
    assert_eq!(v["error"]["data"]["requested"], "2026-07-29");
    assert_eq!(v["error"]["data"]["supported"][0], "2026-07-28");

    let get_legacy = send_raw_http(
        &cfg,
        &format!(
            "GET /mcp HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: {}\r\n\r\n",
            cfg.token
        ),
    );
    assert!(get_legacy.contains("Allow: POST, DELETE\r\n"));
    let get_modern = send_raw_http(
        &cfg,
        &format!(
            "GET /mcp HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: {}\r\nMCP-Protocol-Version: 2026-07-28\r\n\r\n",
            cfg.token
        ),
    );
    assert!(get_modern.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
    assert!(get_modern.contains("Allow: POST\r\n"));
    let delete_modern = send_raw_http(
        &cfg,
        &format!(
            "DELETE /mcp HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: {}\r\nMCP-Protocol-Version: 2026-07-28\r\n\r\n",
            cfg.token
        ),
    );
    assert!(
        delete_modern.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
        "resp={delete_modern}"
    );
    assert!(delete_modern.contains("Allow: POST\r\n"));
}

#[test]
fn test_http_origin_validation_rejects_disallowed_browser_origins() {
    let (cfg, _tmp) = test_cfg();
    let ping_body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;

    let no_origin = send_mcp_post_raw(&cfg, &[], ping_body);
    assert!(
        no_origin.starts_with("HTTP/1.1 200 OK\r\n"),
        "resp={no_origin}"
    );

    for origin in [
        "http://localhost:8088",
        "http://127.0.0.1:8088",
        "https://[::1]:8443",
    ] {
        let resp = send_mcp_post_raw(&cfg, &[("Origin", origin)], ping_body);
        assert!(
            resp.starts_with("HTTP/1.1 200 OK\r\n"),
            "allowed loopback origin {origin}: {resp}"
        );
    }

    for origin in [
        "https://evil.example",
        "http://localhost.evil.example",
        "http://192.0.2.10:8088",
        "null",
        "file://",
        "http://127.0.0.1:8088/path",
    ] {
        let resp = send_mcp_post_raw(&cfg, &[("Origin", origin)], ping_body);
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "disallowed origin {origin}: {resp}"
        );
        assert!(resp.contains(r#"{"error":"origin not allowed"}"#));
        assert!(!resp.contains("Mcp-Session-Id"));
    }

    let duplicate_origin = send_mcp_post_raw(
        &cfg,
        &[
            ("Origin", "http://localhost:8088"),
            ("Origin", "http://localhost:8088"),
        ],
        ping_body,
    );
    assert!(
        duplicate_origin.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "resp={duplicate_origin}"
    );

    let mut custom_cfg = cfg.clone();
    custom_cfg.allowed_origins = crate::security::parse_allowed_origins(Some(
        "https://app.example.com, http://localhost:3000",
    ));
    for origin in ["https://app.example.com", "http://localhost:3000"] {
        let resp = send_mcp_post_raw(&custom_cfg, &[("Origin", origin)], ping_body);
        assert!(
            resp.starts_with("HTTP/1.1 200 OK\r\n"),
            "allowed custom origin {origin}: {resp}"
        );
    }
    for origin in ["http://localhost:8088", "https://evil.example"] {
        let resp = send_mcp_post_raw(&custom_cfg, &[("Origin", origin)], ping_body);
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "disallowed custom origin {origin}: {resp}"
        );
    }
    let custom_no_origin = send_mcp_post_raw(&custom_cfg, &[], ping_body);
    assert!(custom_no_origin.starts_with("HTTP/1.1 200 OK\r\n"));

    let mut empty_cfg = cfg.clone();
    empty_cfg.allowed_origins = crate::security::parse_allowed_origins(Some(""));
    let empty_no_origin = send_mcp_post_raw(&empty_cfg, &[], ping_body);
    assert!(empty_no_origin.starts_with("HTTP/1.1 200 OK\r\n"));
    let empty_with_origin = send_mcp_post_raw(
        &empty_cfg,
        &[("Origin", "http://localhost:8088")],
        ping_body,
    );
    assert!(
        empty_with_origin.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "resp={empty_with_origin}"
    );

    let consult = send_raw_http(
        &cfg,
        "POST /internal/agy-consult HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nContent-Length: 2\r\n\r\n{}",
    );
    assert!(
        consult.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "resp={consult}"
    );
}
