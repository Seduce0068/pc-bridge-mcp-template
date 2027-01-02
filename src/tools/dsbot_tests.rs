use super::dsbot_summary::{
    DsbotSummaryFailure, DsbotSummaryLimits, decode_chunked_body, fetch_dsbot_runs_summary,
    parse_http_response,
};
use super::*;
use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::rc::Rc;
use std::sync::atomic::AtomicUsize;
use std::thread;

fn dsbot_test_config(port: u16) -> Config {
    let mut cfg = Config::test_default();
    cfg.allow_actions = true;
    cfg.allow_dsbot_auto = true;
    cfg.dsbot_api_port = port;
    cfg.dsbot_api_token = Some("dsb_live_test_secret_token_123456".to_string());
    cfg.dsbot_bot_allowlist = default_dsbot_bot_allowlist();
    cfg.dsbot_group_allowlist = default_dsbot_group_allowlist();
    cfg
}

fn spawn_mock_server_owned(response: Vec<u8>) -> (u16, thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        let mut req_bytes = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    req_bytes.extend_from_slice(&buf[..n]);
                    if let Some(pos) = req_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdr = String::from_utf8_lossy(&req_bytes[..pos]);
                        let cl = hdr
                            .lines()
                            .find_map(|l| {
                                let low = l.to_ascii_lowercase();
                                low.strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if req_bytes.len() >= pos + 4 + cl {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        let req = String::from_utf8_lossy(&req_bytes).into_owned();
        stream.write_all(&response).expect("write resp");
        let _ = stream.shutdown(std::net::Shutdown::Write);
        req
    });
    (port, handle)
}

fn spawn_mock_server(response: &'static str) -> (u16, thread::JoinHandle<String>) {
    spawn_mock_server_owned(response.as_bytes().to_vec())
}

fn encode_chunked(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in body.chunks(4096) {
        out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

type DsbotQueuedTasks = Rc<RefCell<Vec<DsbotRefreshTask>>>;

fn dsbot_queued_spawner() -> (DsbotQueuedTasks, impl Fn(DsbotRefreshTask) -> bool) {
    let tasks = Rc::new(RefCell::new(Vec::new()));
    let tasks_for_spawner = Rc::clone(&tasks);
    let spawner = move |task: DsbotRefreshTask| {
        tasks_for_spawner.borrow_mut().push(task);
        true
    };
    (tasks, spawner)
}

fn run_next_dsbot_task(tasks: &DsbotQueuedTasks) {
    let task = tasks.borrow_mut().remove(0);
    task();
}

fn dsbot_shared_now(now: &Arc<Mutex<Instant>>) -> impl Fn() -> Instant + Send + Sync + 'static {
    let now = Arc::clone(now);
    move || *now.lock().unwrap()
}

#[test]
fn test_vault_keeper_always_forbidden_even_in_allowlist() {
    let parsed = parse_dsbot_allowlist(
        Some("local-builder,vault-keeper,VAULT-KEEPER,hub-librarian"),
        default_dsbot_bot_allowlist(),
        "PC_BRIDGE_DSBOT_BOT_ALLOWLIST",
    );
    assert_eq!(parsed, vec!["local-builder", "hub-librarian"]);

    let mut cfg = dsbot_test_config(17830);
    cfg.dsbot_bot_allowlist.push("vault-keeper".to_string());
    let err = pc_dsbot_run_start(
        &json!({"target_type": "bot", "target": "vault-keeper", "text": "hello"}),
        &cfg,
    )
    .unwrap_err();
    assert!(err.contains("forbidden dsbot target"), "got: {err}");
}

#[test]
fn test_gates_and_token_validation() {
    let mut cfg = dsbot_test_config(17830);
    cfg.allow_actions = false;
    assert!(
        pc_dsbot_run_start(
            &json!({"target_type": "bot", "target": "local-builder", "text": "hi"}),
            &cfg
        )
        .unwrap_err()
        .contains("action disabled")
    );

    cfg.allow_actions = true;
    cfg.allow_dsbot_auto = false;
    assert!(
        pc_dsbot_run_start(
            &json!({"target_type": "bot", "target": "local-builder", "text": "hi"}),
            &cfg
        )
        .unwrap_err()
        .contains("PC_BRIDGE_ALLOW_DSBOT_AUTO")
    );

    cfg.allow_dsbot_auto = true;
    cfg.dsbot_api_token = None;
    assert!(
        pc_dsbot_run_start(
            &json!({"target_type": "bot", "target": "local-builder", "text": "hi"}),
            &cfg
        )
        .unwrap_err()
        .contains("PC_BRIDGE_DSBOT_API_TOKEN")
    );
}

#[test]
fn test_unlisted_target_and_path_traversal_rejected() {
    let cfg = dsbot_test_config(17830);
    let err = pc_dsbot_run_start(
        &json!({"target_type": "bot", "target": "Chief", "text": "hi"}),
        &cfg,
    )
    .unwrap_err();
    assert!(err.contains("not in allowlist"), "got: {err}");

    let err2 = pc_dsbot_run_status(&json!({"run_id": "../bots"}), &cfg).unwrap_err();
    assert!(err2.contains("invalid run_id"), "got: {err2}");

    let err3 = pc_dsbot_run_cancel(&json!({"run_id": "abc/../../x"}), &cfg).unwrap_err();
    assert!(err3.contains("invalid run_id"), "got: {err3}");
}

#[test]
fn test_dsbot_run_start_bot_loopback_roundtrip() {
    let (port, handle) = spawn_mock_server(
        "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: 39\r\n\r\n{\"runId\":\"run_abc123\",\"status\":\"queued\"}",
    );
    let cfg = dsbot_test_config(port);
    let out_str = pc_dsbot_run_start(
        &json!({
            "target_type": "bot",
            "target": "local-builder",
            "text": "check localhost:3000",
            "title": "UI check",
            "idempotency_key": "idem-001",
            "notify_route": "ui-check"
        }),
        &cfg,
    )
    .expect("dsbot_run_start should succeed");

    let req = handle.join().unwrap();
    assert!(req.starts_with("POST /v1/bots/local-builder/messages HTTP/1.1\r\n"));
    assert!(req.contains("Authorization: Bearer dsb_live_test_secret_token_123456\r\n"));
    assert!(req.contains("Idempotency-Key: idem-001\r\n"));
    assert!(req.contains("UI-CHECK"));
    assert!(req.contains("\"mode\":\"chat\""));

    let out: Value = serde_json::from_str(&out_str).unwrap();
    assert_eq!(out["status_code"], 202);
    assert_eq!(out["target"], "local-builder");
    assert_eq!(out["notify_route"], "UI-CHECK");
    assert_eq!(out["response"]["runId"], "run_abc123");
}

#[test]
fn test_dsbot_run_start_group_with_mentions() {
    let (port, handle) = spawn_mock_server(
        "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: 21\r\n\r\n{\"runId\":\"run_grp_1\"}",
    );
    let cfg = dsbot_test_config(port);
    let out_str = pc_dsbot_run_start(
        &json!({
            "target_type": "group",
            "target": "dev-office",
            "text": "review design",
            "mentions": ["hub-librarian", "local-builder"]
        }),
        &cfg,
    )
    .expect("group send should succeed");

    let req = handle.join().unwrap();
    assert!(req.starts_with("POST /v1/groups/dev-office/messages HTTP/1.1\r\n"));
    assert!(req.contains("\"mentions\":[\"hub-librarian\",\"local-builder\"]"));
    let out: Value = serde_json::from_str(&out_str).unwrap();
    assert_eq!(out["response"]["runId"], "run_grp_1");
}

#[test]
fn test_dsbot_run_status_chunked_and_cancel() {
    let (port, handle) = spawn_mock_server(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n1d\r\n{\"id\":\"run_1\",\"state\":\"done\"}\r\n0\r\n\r\n",
    );
    let cfg = dsbot_test_config(port);
    let out_str = pc_dsbot_run_status(&json!({"run_id": "run_1"}), &cfg).unwrap();
    let req = handle.join().unwrap();
    assert!(req.starts_with("GET /v1/runs/run_1 HTTP/1.1\r\n"));
    let out: Value = serde_json::from_str(&out_str).unwrap();
    assert_eq!(out["status_code"], 200);
    assert_eq!(out["response"]["state"], "done");

    let (port2, handle2) = spawn_mock_server(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 17\r\n\r\n{\"canceled\":true}",
    );
    let cfg2 = dsbot_test_config(port2);
    let out2_str = pc_dsbot_run_cancel(&json!({"run_id": "run_1"}), &cfg2).unwrap();
    let req2 = handle2.join().unwrap();
    assert!(req2.starts_with("POST /v1/runs/run_1/cancel HTTP/1.1\r\n"));
    let out2: Value = serde_json::from_str(&out2_str).unwrap();
    assert_eq!(out2["response"]["canceled"], true);
}

#[test]
fn test_error_response_redacts_token() {
    let (port, _handle) = spawn_mock_server(
        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: 55\r\n\r\n{\"error\":\"bad token dsb_live_test_secret_token_123456\"}",
    );
    let cfg = dsbot_test_config(port);
    let err = pc_dsbot_run_status(&json!({}), &cfg).unwrap_err();
    assert!(err.contains("HTTP 401"), "got: {err}");
    assert!(
        !err.contains("dsb_live_test_secret_token_123456"),
        "token leaked in error: {err}"
    );
    assert!(err.contains("[REDACTED]"), "got: {err}");
}

#[test]
fn test_short_dsbot_token_is_rejected_without_leaking() {
    let mut cfg = dsbot_test_config(17830);
    cfg.dsbot_api_token = Some("short77".to_string());
    let err = pc_dsbot_run_status(&json!({}), &cfg).unwrap_err();
    assert!(err.contains("at least 8"), "got: {err}");
    assert!(!err.contains("short77"), "short token leaked: {err}");
}

#[test]
fn test_parse_http_response_errors_are_redacted() {
    let cfg = dsbot_test_config(17830);
    let token = cfg.dsbot_api_token.clone().unwrap();
    let raw = format!("HTTP/1.1 {token} OK\r\n\r\n");
    let err = parse_http_response(raw.as_bytes(), &cfg).unwrap_err();
    assert!(err.contains("invalid HTTP status line"), "got: {err}");
    assert!(!err.contains(&token), "token leaked in parse error: {err}");
    assert!(err.contains("[REDACTED]"), "got: {err}");
}

#[test]
fn test_decode_chunked_body_errors_are_redacted() {
    let cfg = dsbot_test_config(17830);
    let token = cfg.dsbot_api_token.clone().unwrap();
    let raw = format!("{token}\r\n");
    let err = decode_chunked_body(raw.as_bytes(), &cfg).unwrap_err();
    assert!(err.contains("invalid chunked HTTP size"), "got: {err}");
    assert!(
        !err.contains(&token),
        "token leaked in chunked error: {err}"
    );
    assert!(err.contains("[REDACTED]"), "got: {err}");
}

#[test]
fn test_decode_chunked_body_huge_hex_size_returns_error_without_panic() {
    let cfg = dsbot_test_config(17830);
    for hex in [
        format!("{:x}", usize::MAX),
        format!("{:x}", usize::MAX - 2),
        "ffffffffffffffffffffffff".to_string(),
    ] {
        let raw = format!("{hex}\r\n");
        let err = decode_chunked_body(raw.as_bytes(), &cfg).unwrap_err();
        assert!(
            err.contains("overflow") || err.contains("truncated") || err.contains("invalid"),
            "unexpected error for {hex}: {err}"
        );
    }
}

#[test]
fn test_dsbot_summary_streams_large_chunked_response_and_drops_conversation_body() {
    let conversation = "CONVERSATION_SECRET_BODY ".repeat(9_000);
    let mut response_body = json!({
        "runs": [
            {
                "runId": "run_1",
                "target": {"kind": "bot", "id": "session-local-builder", "name": "local-builder"},
                "mode": "task",
                "status": "completed",
                "createdAt": "2026-01-01T00:00:00.000Z",
                "startedAt": "2026-01-01T00:00:01.000Z",
                "finishedAt": "2026-01-01T00:01:01.000Z",
                "output": {
                    "text": conversation,
                    "messages": [{"text": "private conversation message"}]
                },
                "error": Value::Null
            },
            {
                "runId": "run_vault",
                "target": {
                    "kind": "bot",
                    "id": "session-vault-test",
                    "name": "vault-keeper"
                },
                "mode": "chat",
                "status": "completed",
                "createdAt": "2026-01-01T00:00:10.000Z",
                "startedAt": "2026-01-01T00:00:11.000Z",
                "finishedAt": "2026-01-01T00:00:12.000Z",
                "output": {"text": "vault-keeper hidden"},
                "error": Value::Null
            },
            {
                "runId": "run_2",
                "target": {"kind": "group", "id": "session-room", "name": "dev-office"},
                "mode": "chat",
                "status": "failed",
                "createdAt": "2026-01-01T00:02:00.000Z",
                "startedAt": "2026-01-01T00:02:01.000Z",
                "finishedAt": "2026-01-01T00:02:31.000Z",
                "output": {"text": "CONVERSATION_SECRET_BODY ".repeat(9_000)},
                "error": {
                    "code": "bot/turn-failed",
                    "message": "failed with dsb_live_test_secret_token_123456"
                }
            }
        ]
    })
    .to_string();
    assert!(response_body.len() > 131_072);
    let mut wire = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    wire.extend_from_slice(&encode_chunked(response_body.as_bytes()));
    let (port, handle) = spawn_mock_server_owned(wire);
    let cfg = dsbot_test_config(port);

    let out = dsbot_runs_summary_json(&cfg);
    let request = handle.join().unwrap();
    assert!(request.starts_with("GET /v1/runs?limit=20 HTTP/1.1\r\n"));
    assert!(request.contains("Connection: close\r\n"));
    assert!(!out.contains("CONVERSATION_SECRET_BODY"));
    assert!(!out.contains("private conversation message"));
    assert!(!out.contains("vault-keeper"));
    assert!(!out.contains("session-vault-test"));
    assert!(!out.contains("dsb_live_test_secret_token_123456"));
    assert!(!out.contains("\"output\""));
    assert!(!out.contains("\"messages\""));

    let summary: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(summary["status"], "ok");
    assert_eq!(summary["reason"], Value::Null);
    assert_eq!(summary["running_count"], 0);
    let runs = summary["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0]["run_id"], "run_1");
    assert_eq!(runs[0]["target_kind"], "bot");
    assert_eq!(runs[0]["target_name"], "local-builder");
    assert_eq!(runs[0]["status"], "completed");
    assert_eq!(runs[0]["mode"], "task");
    assert_eq!(runs[0]["elapsed_secs"], 60);
    assert_eq!(runs[0]["error"], Value::Null);
    assert_eq!(runs[1]["run_id"], "run_2");
    assert_eq!(runs[1]["target_kind"], "group");
    assert_eq!(runs[1]["target_name"], "dev-office");
    assert_eq!(runs[1]["status"], "failed");
    assert_eq!(runs[1]["elapsed_secs"], 30);
    assert_eq!(runs[1]["error"], "bot/turn-failed: failed with [REDACTED]");
    response_body.clear();
}

#[test]
fn test_dsbot_summary_caps_recent_runs_and_filters_vault_keeper_escaped_name() {
    let mut runs = Vec::new();
    for index in 0..25 {
        let name = if index == 2 {
            "\\u0076ault-keeper"
        } else {
            "local-builder"
        };
        runs.push(format!(
            r#"{{"runId":"run_{index}","target":{{"kind":"bot","id":"session-{index}","name":"{name}"}},"mode":"chat","status":"completed","createdAt":"2026-01-01T00:00:00.000Z","startedAt":"2026-01-01T00:00:00.000Z","finishedAt":"2026-01-01T00:00:10.000Z","output":{{"text":"private"}},"error":null}}"#
        ));
    }
    let body = format!("{{\"runs\":[{}]}}", runs.join(","));
    let cfg = dsbot_test_config(17830);
    let out = dsbot_summary_json_from_api_body(&cfg, &body, 1_700_000_000);
    let summary: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(summary["status"], "ok");
    let summaries = summary["runs"].as_array().unwrap();
    assert_eq!(summaries.len(), 20);
    assert_eq!(summaries[0]["run_id"], "run_0");
    assert_eq!(summaries[1]["run_id"], "run_1");
    assert_eq!(summaries[2]["run_id"], "run_3");
    assert_eq!(summaries[19]["run_id"], "run_20");
    assert!(
        summaries
            .iter()
            .all(|run| run["run_id"].as_str() != Some("run_2"))
    );
    assert!(!out.contains("vault-keeper"));
}

#[test]
fn test_dsbot_summary_unavailable_fallbacks_are_short_and_safe() {
    let mut cfg = dsbot_test_config(17830);
    cfg.dsbot_api_token = None;
    let out = dsbot_runs_summary_json(&cfg);
    let summary: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(summary["status"], "unavailable");
    assert_eq!(summary["reason"], "not_configured");
    assert_eq!(summary["running_count"], 0);
    assert_eq!(summary["runs"].as_array().unwrap().len(), 0);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let unused_port = listener.local_addr().unwrap().port();
    drop(listener);
    let cfg = dsbot_test_config(unused_port);
    let out = dsbot_runs_summary_json(&cfg);
    let summary: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(summary["status"], "unavailable");
    assert_eq!(summary["reason"], "unreachable");

    let hanging_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let hanging_port = hanging_listener.local_addr().unwrap().port();
    let hanging = thread::spawn(move || {
        let (mut stream, _) = hanging_listener.accept().unwrap();
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf);
        thread::sleep(Duration::from_millis(250));
    });
    let cfg = dsbot_test_config(hanging_port);
    let failure = fetch_dsbot_runs_summary(
        hanging_port,
        cfg.dsbot_api_token.as_deref().unwrap(),
        DsbotSummaryLimits {
            connect_timeout: Duration::from_millis(100),
            io_timeout: Duration::from_millis(50),
            total_timeout: Duration::from_millis(120),
            max_response_bytes: 1024 * 1024,
        },
    )
    .unwrap_err();
    assert_eq!(failure, DsbotSummaryFailure::Timeout);
    hanging.join().unwrap();

    let (port, _handle) = spawn_mock_server(
        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"err\":1}",
    );
    let cfg = dsbot_test_config(port);
    let out = dsbot_runs_summary_json(&cfg);
    let summary: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(summary["status"], "unavailable");
    assert_eq!(summary["reason"], "error");
    assert!(!out.contains("dsb_live_test_secret_token_123456"));
}

#[test]
fn test_dsbot_summary_marks_oversized_response_unavailable() {
    let body = format!(
        "{{\"runs\":[{{\"runId\":\"run_big\",\"target\":{{\"kind\":\"bot\",\"name\":\"local-builder\"}},\"mode\":\"chat\",\"status\":\"running\",\"output\":{{\"text\":\"{}\"}}}}]}}",
        "x".repeat(256)
    );
    let response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
    let mut wire = response.as_bytes().to_vec();
    wire.extend_from_slice(&encode_chunked(body.as_bytes()));
    let (port, _handle) = spawn_mock_server_owned(wire);
    let cfg = dsbot_test_config(port);
    let failure = fetch_dsbot_runs_summary(
        port,
        cfg.dsbot_api_token.as_deref().unwrap(),
        DsbotSummaryLimits {
            connect_timeout: Duration::from_millis(100),
            io_timeout: Duration::from_millis(200),
            total_timeout: Duration::from_millis(500),
            max_response_bytes: 64,
        },
    )
    .unwrap_err();
    assert_eq!(failure, DsbotSummaryFailure::ResponseTooLarge);
}

#[test]
fn test_dsbot_summary_cache_ttl_and_swr_single_flight() {
    let state = Arc::new(DsbotSummaryCacheState::new());
    let key = DsbotSummaryCacheKey {
        port: 17830,
        token_fingerprint: fnv1a64("dsb_live_test_token"),
    };
    let start = Instant::now();
    let now = Arc::new(Mutex::new(start));
    let calls = Arc::new(AtomicUsize::new(0));
    let fail = Arc::new(AtomicBool::new(false));
    let (tasks, spawner) = dsbot_queued_spawner();
    let make_fetch = || {
        let calls = Arc::clone(&calls);
        let fail = Arc::clone(&fail);
        move || {
            let call = calls.fetch_add(1, Ordering::SeqCst) + 1;
            if fail.load(Ordering::SeqCst) {
                Err("timeout".to_string())
            } else {
                Ok(format!("payload-v{call}"))
            }
        }
    };

    let first =
        read_cached_dsbot_summary(&state, key, dsbot_shared_now(&now), make_fetch(), &spawner);
    assert_eq!(first, "payload-v1");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(tasks.borrow().is_empty());

    // Within the 5s TTL: returned from cache without a fetch.
    *now.lock().unwrap() = start + Duration::from_secs(DSBOT_SUMMARY_CACHE_TTL_SECS - 1);
    let cached =
        read_cached_dsbot_summary(&state, key, dsbot_shared_now(&now), make_fetch(), &spawner);
    assert_eq!(cached, "payload-v1");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(tasks.borrow().is_empty());

    // Expired + min refresh interval elapsed: stale returned immediately and one refresh queued.
    *now.lock().unwrap() = start + Duration::from_secs(DSBOT_SUMMARY_CACHE_TTL_SECS + 1);
    let stale =
        read_cached_dsbot_summary(&state, key, dsbot_shared_now(&now), make_fetch(), &spawner);
    assert_eq!(stale, "payload-v1");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(tasks.borrow().len(), 1);

    // Concurrent requests do not spawn duplicate background refreshes.
    let duplicate =
        read_cached_dsbot_summary(&state, key, dsbot_shared_now(&now), make_fetch(), &spawner);
    assert_eq!(duplicate, "payload-v1");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(tasks.borrow().len(), 1);

    run_next_dsbot_task(&tasks);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(tasks.borrow().is_empty());

    let refreshed =
        read_cached_dsbot_summary(&state, key, dsbot_shared_now(&now), make_fetch(), &spawner);
    assert_eq!(refreshed, "payload-v2");
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // A failed background refresh keeps serving the last successful snapshot.
    fail.store(true, Ordering::SeqCst);
    *now.lock().unwrap() = start + Duration::from_secs(DSBOT_SUMMARY_CACHE_TTL_SECS + 7);
    let stale_during_failure =
        read_cached_dsbot_summary(&state, key, dsbot_shared_now(&now), make_fetch(), &spawner);
    assert_eq!(stale_during_failure, "payload-v2");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(tasks.borrow().len(), 1);
    run_next_dsbot_task(&tasks);
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    // Within the 3s min refresh interval after failure: still cache, no new refresh.
    *now.lock().unwrap() = start + Duration::from_secs(DSBOT_SUMMARY_CACHE_TTL_SECS + 8);
    let throttled =
        read_cached_dsbot_summary(&state, key, dsbot_shared_now(&now), make_fetch(), &spawner);
    assert_eq!(throttled, "payload-v2");
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert!(tasks.borrow().is_empty());
}

#[test]
fn test_dsbot_summary_cold_start_failure_is_unavailable_and_safe() {
    let state = Arc::new(DsbotSummaryCacheState::new());
    let key = DsbotSummaryCacheKey {
        port: 17830,
        token_fingerprint: fnv1a64("dsb_live_test_token"),
    };
    let start = Instant::now();
    let now = Arc::new(Mutex::new(start));
    let calls = Arc::new(AtomicUsize::new(0));
    let (tasks, spawner) = dsbot_queued_spawner();
    let make_fetch = || {
        let calls = Arc::clone(&calls);
        move || {
            calls.fetch_add(1, Ordering::SeqCst);
            Err("unreachable".to_string())
        }
    };

    let first =
        read_cached_dsbot_summary(&state, key, dsbot_shared_now(&now), make_fetch(), &spawner);
    let first_json: Value = serde_json::from_str(&first).unwrap();
    assert_eq!(first_json["status"], "unavailable");
    assert_eq!(first_json["reason"], "unreachable");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(tasks.borrow().is_empty());

    *now.lock().unwrap() = start + Duration::from_secs(1);
    let throttled =
        read_cached_dsbot_summary(&state, key, dsbot_shared_now(&now), make_fetch(), &spawner);
    let throttled_json: Value = serde_json::from_str(&throttled).unwrap();
    assert_eq!(throttled_json["status"], "unavailable");
    assert_eq!(throttled_json["reason"], "unreachable");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(tasks.borrow().is_empty());

    *now.lock().unwrap() = start + Duration::from_secs(DSBOT_SUMMARY_MIN_REFRESH_INTERVAL_SECS + 1);
    let retried =
        read_cached_dsbot_summary(&state, key, dsbot_shared_now(&now), make_fetch(), &spawner);
    let retried_json: Value = serde_json::from_str(&retried).unwrap();
    assert_eq!(retried_json["status"], "unavailable");
    assert_eq!(retried_json["reason"], "unreachable");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(tasks.borrow().is_empty());
}

#[test]
fn test_dsbot_run_status_handles_oversized_runs_response_and_summarizes_sessions() {
    let huge_text = "CONVERSATION_SECRET_BODY ".repeat(9_000);
    let old_messages: Vec<Value> = (0..12)
        .map(|index| {
            json!({
                "role": "user",
                "text": "OLD_CONVERSATION_MESSAGE ".repeat(1_000),
                "index": index
            })
        })
        .collect();
    let mut messages = old_messages;
    messages.push(json!({"role": "assistant", "text": "tail one"}));
    messages.push(json!({"role": "user", "text": "tail two"}));
    messages.push(json!({"role": "assistant", "text": "tail three"}));
    let response_body = json!({
        "runs": [
            {
                "runId": "run_1",
                "target": {
                    "kind": "group",
                    "id": "session-room",
                    "name": "dev-office"
                },
                "mode": "chat",
                "status": "running",
                "createdAt": "2026-01-01T00:00:03.000Z",
                "startedAt": "2026-01-01T00:00:04.000Z",
                "output": {
                    "text": huge_text,
                    "messages": messages
                },
                "error": Value::Null
            },
            {
                "runId": "run_2",
                "target": {
                    "kind": "group",
                    "id": "session-room",
                    "name": "dev-office"
                },
                "mode": "chat",
                "status": "queued",
                "createdAt": "2026-01-01T00:00:05.000Z",
                "output": {
                    "text": huge_text,
                    "messages": [{"role": "user", "text": "queued tail"}]
                },
                "error": Value::Null
            },
            {
                "runId": "run_3",
                "target": {
                    "kind": "bot",
                    "id": "session-local-builder",
                    "name": "local-builder"
                },
                "mode": "task",
                "status": "completed",
                "createdAt": "2026-01-01T00:00:02.000Z",
                "startedAt": "2026-01-01T00:00:02.000Z",
                "finishedAt": "2026-01-01T00:00:12.000Z",
                "output": {"text": huge_text},
                "error": {
                    "code": "bot/turn-failed",
                    "message": "failed with dsb_live_test_secret_token_123456"
                }
            },
            {
                "runId": "run_vault",
                "target": {
                    "kind": "bot",
                    "id": "session-vault-test",
                    "name": "vault-keeper"
                },
                "mode": "chat",
                "status": "completed",
                "output": {"text": huge_text},
                "error": Value::Null
            }
        ]
    })
    .to_string();
    assert!(response_body.len() > 131_072);
    let mut wire = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    wire.extend_from_slice(&encode_chunked(response_body.as_bytes()));
    let (port, handle) = spawn_mock_server_owned(wire);
    let cfg = dsbot_test_config(port);

    let out_str = pc_dsbot_run_status(&json!({}), &cfg).expect("oversized status must succeed");
    let request = handle.join().unwrap();
    assert!(request.starts_with("GET /v1/runs HTTP/1.1\r\n"));
    assert!(
        out_str.len() < 131_072,
        "summarized status output was too large: {} bytes",
        out_str.len()
    );
    assert!(!out_str.contains("CONVERSATION_SECRET_BODY"));
    assert!(!out_str.contains("OLD_CONVERSATION_MESSAGE"));
    assert!(!out_str.contains("vault-keeper"));
    assert!(!out_str.contains("session-vault-test"));
    assert!(!out_str.contains("dsb_live_test_secret_token_123456"));
    assert!(!out_str.contains("\"output\""));

    let out: Value = serde_json::from_str(&out_str).unwrap();
    assert_eq!(out["status_code"], 200);
    let summary = &out["response"];
    assert_eq!(summary["summary"], true);
    assert_eq!(summary["state"], "running");
    assert_eq!(summary["running_count"], 1);
    assert_eq!(summary["queued_count"], 1);
    assert_eq!(summary["run_count"], 3);
    assert_eq!(summary["status_counts"]["running"], 1);
    assert_eq!(summary["status_counts"]["queued"], 1);
    assert_eq!(summary["status_counts"]["completed"], 1);

    let active_runs = summary["active_runs"].as_array().unwrap();
    assert_eq!(active_runs.len(), 2);
    assert!(
        active_runs
            .iter()
            .any(|run| run["run_id"] == "run_1" && run["status"] == "running")
    );
    assert!(
        active_runs
            .iter()
            .any(|run| run["run_id"] == "run_2" && run["status"] == "queued")
    );

    let sessions = summary["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 2);
    let dev_office = sessions
        .iter()
        .find(|session| session["target_name"] == "dev-office")
        .unwrap();
    assert_eq!(dev_office["target_kind"], "group");
    assert_eq!(dev_office["state"], "running");
    assert_eq!(dev_office["run_count"], 2);
    assert_eq!(dev_office["running_count"], 1);
    assert_eq!(dev_office["queued_count"], 1);
    assert_eq!(dev_office["latest_run_id"], "run_2");
    assert_eq!(dev_office["latest_status"], "queued");
    let recent = dev_office["recent_messages"].as_array().unwrap();
    assert_eq!(recent.len(), 1);
    assert_eq!(recent[0]["text"], "queued tail");

    let local_builder = sessions
        .iter()
        .find(|session| session["target_name"] == "local-builder")
        .unwrap();
    assert_eq!(local_builder["state"], "idle");
    assert_eq!(local_builder["latest_status"], "completed");
    assert_eq!(
        local_builder["recent_messages"].as_array().unwrap().len(),
        0
    );

    let runs = summary["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 3);
    assert_eq!(runs[0]["run_id"], "run_1");
    assert_eq!(runs[0]["runId"], "run_1");
    assert_eq!(runs[0]["message_count"], 15);
    assert_eq!(runs[2]["error"], "bot/turn-failed: failed with [REDACTED]");
    assert!(runs.iter().all(|run| run.get("output").is_none()));
}

#[test]
fn test_dsbot_run_status_handles_oversized_single_run_and_keeps_tail_messages() {
    let huge_text = "CONVERSATION_SECRET_BODY ".repeat(9_000);
    let messages = vec![
        json!({"role": "user", "text": "OLD_CONVERSATION_MESSAGE ".repeat(500)}),
        json!({"role": "assistant", "text": "OLD_CONVERSATION_MESSAGE ".repeat(500)}),
        json!({"role": "user", "text": "recent tail one"}),
        json!({"role": "assistant", "text": "recent tail two"}),
        json!({"role": "user", "text": "recent tail three"}),
    ];
    let response_body = json!({
        "runId": "run_big",
        "target": {
            "kind": "group",
            "id": "session-room",
            "name": "dev-office"
        },
        "mode": "chat",
        "status": "running",
        "createdAt": "2026-01-01T00:00:00.000Z",
        "startedAt": "2026-01-01T00:00:01.000Z",
        "output": {
            "text": huge_text,
            "messages": messages
        },
        "error": Value::Null
    })
    .to_string();
    assert!(response_body.len() > 131_072);
    let wire = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        response_body.len(),
        response_body
    );
    let (port, handle) = spawn_mock_server_owned(wire.into_bytes());
    let cfg = dsbot_test_config(port);

    let out_str =
        pc_dsbot_run_status(&json!({"run_id": "run_big"}), &cfg).expect("single run must succeed");
    let request = handle.join().unwrap();
    assert!(request.starts_with("GET /v1/runs/run_big HTTP/1.1\r\n"));
    assert!(
        out_str.len() < 32_768,
        "summarized single run output was too large: {} bytes",
        out_str.len()
    );
    assert!(!out_str.contains("CONVERSATION_SECRET_BODY"));
    assert!(!out_str.contains("OLD_CONVERSATION_MESSAGE"));
    assert!(!out_str.contains("\"output\""));

    let out: Value = serde_json::from_str(&out_str).unwrap();
    assert_eq!(out["status_code"], 200);
    let summary = &out["response"];
    assert_eq!(summary["summary"], true);
    assert_eq!(summary["run_id"], "run_big");
    assert_eq!(summary["runId"], "run_big");
    assert_eq!(summary["status"], "running");
    assert_eq!(summary["state"], "running");
    assert_eq!(summary["target_kind"], "group");
    assert_eq!(summary["target_name"], "dev-office");
    assert_eq!(summary["message_count"], 5);
    let recent = summary["recent_messages"].as_array().unwrap();
    assert_eq!(recent.len(), 3);
    assert_eq!(recent[0]["role"], "user");
    assert_eq!(recent[0]["text"], "recent tail one");
    assert_eq!(recent[2]["text"], "recent tail three");
}

#[test]
fn test_dsbot_run_status_classifies_queued_and_idle_lists() {
    let (queued_port, queued_handle) = spawn_mock_server(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 106\r\nConnection: close\r\n\r\n{\"runs\":[{\"runId\":\"run_q\",\"target\":{\"kind\":\"group\",\"name\":\"dev-office\"},\"mode\":\"chat\",\"status\":\"queued\"}]}",
    );
    let queued_cfg = dsbot_test_config(queued_port);
    let queued_out = pc_dsbot_run_status(&json!({}), &queued_cfg).unwrap();
    queued_handle.join().unwrap();
    let queued: Value = serde_json::from_str(&queued_out).unwrap();
    assert_eq!(queued["response"]["state"], "queued");
    assert_eq!(queued["response"]["queued_count"], 1);
    assert_eq!(queued["response"]["sessions"][0]["state"], "queued");

    let (idle_port, idle_handle) = spawn_mock_server(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 109\r\nConnection: close\r\n\r\n{\"runs\":[{\"runId\":\"run_i\",\"target\":{\"kind\":\"group\",\"name\":\"dev-office\"},\"mode\":\"chat\",\"status\":\"completed\"}]}",
    );
    let idle_cfg = dsbot_test_config(idle_port);
    let idle_out = pc_dsbot_run_status(&json!({}), &idle_cfg).unwrap();
    idle_handle.join().unwrap();
    let idle: Value = serde_json::from_str(&idle_out).unwrap();
    assert_eq!(idle["response"]["state"], "idle");
    assert_eq!(idle["response"]["running_count"], 0);
    assert_eq!(idle["response"]["queued_count"], 0);
    assert_eq!(idle["response"]["sessions"][0]["state"], "idle");
}

#[test]
fn test_dsbot_run_status_handles_multibyte_text_after_session_prefix() {
    let synthetic_text = format!("session-{}照", "a".repeat(34));
    let run = json!({
        "runId": "run_5d028480c76a",
        "target": {
            "kind": "bot",
            "id": "session-local-builder",
            "name": "local-builder"
        },
        "mode": "chat",
        "status": "running",
        "createdAt": "2026-01-01T00:00:00.000Z",
        "startedAt": "2026-01-01T00:00:01.000Z",
        "output": {
            "text": "synthetic output",
            "messages": [{"role": "assistant", "text": synthetic_text}]
        },
        "error": Value::Null
    });
    let cfg = Config::test_default();

    let single = summarize_dsbot_run_status_body(&cfg, &run, 1_767_225_600);
    assert_eq!(single["run_id"], "run_5d028480c76a");
    assert_eq!(single["recent_messages"][0]["text"], synthetic_text);

    let list = summarize_dsbot_run_status_body(&cfg, &json!({"runs": [run]}), 1_767_225_600);
    assert_eq!(list["runs"][0]["run_id"], "run_5d028480c76a");
    assert_eq!(
        list["sessions"][0]["recent_messages"][0]["text"],
        synthetic_text
    );
}

#[test]
fn test_dsbot_run_status_include_output_preserves_messages_usage_and_redacts() {
    let synthetic_secret = format!("{}{}", "ghp_", "123456".repeat(6));
    let long_report = format!(
        "調査結果:\n1. 50 ファイル / 36,732 行\n2. token={synthetic_secret}\n3. 詳細: {}",
        "あ".repeat(100)
    );
    let run = json!({
        "runId": "run_f0a413a09020",
        "target": {
            "kind": "bot",
            "id": "session-local-builder",
            "name": "local-builder"
        },
        "mode": "chat",
        "status": "completed",
        "createdAt": "2027-01-01T08:36:02.740Z",
        "startedAt": "2027-01-01T08:36:02.956Z",
        "finishedAt": "2027-01-01T08:39:22.283Z",
        "usage": {
            "inputTokens": 1200,
            "outputTokens": 450,
            "cacheReadTokens": 800,
            "calls": 5
        },
        "output": {
            "text": "final summary line",
            "truncated": false,
            "messages": [
                {"role": "assistant", "text": "step 1"},
                {"role": "assistant", "text": "vault-keeper secret note"},
                {"role": "assistant", "text": long_report}
            ],
            "deliverables": [{"title": "report.md"}]
        },
        "error": Value::Null
    });
    let cfg = Config::test_default();

    let summary = summarize_dsbot_run_status_body(&cfg, &run, 1_798_792_800);
    assert_eq!(summary["summary"], true);
    assert_eq!(summary["output_truncated"], true);
    assert!(summary["output_total_bytes"].as_u64().unwrap() > 120);
    assert_eq!(summary["usage"]["calls"], 5);

    let full =
        dsbot_summary::summarize_dsbot_single_run_with_output(&cfg, &run, 1_798_792_800, 16_384);
    assert_eq!(full["summary"], false);
    assert_eq!(full["include_output"], true);
    assert_eq!(full["tail_bytes_applied"], 16_384);
    assert_eq!(full["output_truncated"], false);
    assert_eq!(full["output_text"], "final summary line");
    assert_eq!(full["usage"]["inputTokens"], 1200);
    assert_eq!(full["usage"]["outputTokens"], 450);

    let msgs = full["output_messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 2, "forbidden marker message must be excluded");
    assert_eq!(msgs[0]["text"], "step 1");
    let final_text = msgs[1]["text"].as_str().unwrap();
    assert!(final_text.contains("50 ファイル / 36,732 行"));
    assert!(final_text.contains('\n'));
    assert!(!final_text.contains(&synthetic_secret));
    assert_eq!(full["output_deliverables"][0]["title"], "report.md");

    let tight =
        dsbot_summary::summarize_dsbot_single_run_with_output(&cfg, &run, 1_798_792_800, 60);
    assert_eq!(tight["output_truncated"], true);
    assert!(tight["output_messages"].as_array().unwrap().len() <= 1);
}

#[test]
fn test_dsbot_run_status_rejects_include_output_without_run_id() {
    let mut cfg = Config::test_default();
    cfg.allow_actions = true;
    cfg.allow_dsbot_auto = true;
    cfg.dsbot_api_token = Some("a".repeat(32));
    let err = pc_dsbot_run_status(&json!({"include_output": true}), &cfg).unwrap_err();
    assert!(err.contains("include_output requires run_id"));
}

#[test]
fn test_dsbot_run_status_blocks_control_char_split_and_role_leaks() {
    let synthetic_role_secret = format!("{}{}", "ghp_", "abcdef".repeat(6));
    let run = json!({
        "runId": "run_sec_01",
        "target": { "kind": "bot", "id": "session-local-builder", "name": "local-builder" },
        "mode": "chat",
        "status": "completed",
        "output": {
            "text": "vault-\u{0000}keeper",
            "messages": [
                {"role": "assistant", "text": "vault-\u{0000}keeper"},
                {"role": "vault-keeper", "text": "benign"},
                {"role": synthetic_role_secret, "text": "hello"}
            ]
        }
    });
    let cfg = Config::test_default();
    let full =
        dsbot_summary::summarize_dsbot_single_run_with_output(&cfg, &run, 1_798_792_800, 16_384);
    assert_ne!(
        full.get("output_text").and_then(Value::as_str),
        Some("vault-keeper")
    );
    let msgs = full["output_messages"].as_array().unwrap();
    for msg in msgs {
        let text = msg["text"].as_str().unwrap_or("");
        assert!(!text.contains("vault-keeper"));
        let role = msg.get("role").and_then(Value::as_str).unwrap_or("");
        assert!(!role.contains("vault-keeper"));
        assert!(!role.contains(&synthetic_role_secret));
    }
}

#[test]
fn test_dsbot_run_status_tight_budget_multibyte_and_deliverables() {
    let messages: Vec<Value> = (0..50)
        .map(|_| json!({"role": "assistant", "text": "あ"}))
        .collect();
    let run = json!({
        "runId": "run_tight_01",
        "target": { "kind": "bot", "id": "session-local-builder", "name": "local-builder" },
        "mode": "chat",
        "status": "completed",
        "output": {
            "messages": messages,
            "deliverables": [{"title": "very-long-deliverable-name.md", "bytes": 12345}]
        }
    });
    let cfg = Config::test_default();
    let tight = dsbot_summary::summarize_dsbot_single_run_with_output(&cfg, &run, 1_798_792_800, 1);
    assert_eq!(tight["output_truncated"], true);
    assert_eq!(tight["output_messages"].as_array().unwrap().len(), 0);
    assert_eq!(tight["output_deliverables"].as_array().unwrap().len(), 0);
    assert!(tight["output_total_bytes"].as_u64().unwrap() > 0);
}

#[test]
fn test_dsbot_run_status_filtered_state_and_arg_validation() {
    let cfg = Config::test_default();
    let bad_state_run = json!({
        "runId": "run_state_01",
        "target": { "kind": "bot", "id": "session-local-builder", "name": "local-builder" },
        "status": "completed",
        "state": "vault-keeper"
    });
    let filtered = dsbot_summary::summarize_dsbot_single_run_with_output(
        &cfg,
        &bad_state_run,
        1_798_792_800,
        512,
    );
    assert_eq!(filtered["summary"], false);
    assert_eq!(filtered["include_output"], true);
    assert_eq!(filtered["tail_bytes_applied"], 512);
    assert_eq!(filtered["filtered"], true);
    assert_eq!(filtered["output_messages"].as_array().unwrap().len(), 0);

    let mut enabled = Config::test_default();
    enabled.allow_actions = true;
    enabled.allow_dsbot_auto = true;
    enabled.dsbot_api_token = Some("a".repeat(32));
    assert!(
        pc_dsbot_run_status(
            &json!({"run_id": "run_1", "include_output": "yes"}),
            &enabled
        )
        .is_err()
    );
    assert!(pc_dsbot_run_status(&json!({"run_id": "run_1", "tail_bytes": 0}), &enabled).is_err());
    assert!(
        pc_dsbot_run_status(&json!({"run_id": "run_1", "tail_bytes": 65537}), &enabled).is_err()
    );
    assert!(
        pc_dsbot_run_status(&json!({"run_id": "run_1", "tail_bytes": "12"}), &enabled).is_err()
    );
}
