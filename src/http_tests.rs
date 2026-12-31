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
