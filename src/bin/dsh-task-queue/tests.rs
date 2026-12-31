use super::*;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::net::TcpListener;

#[test]
fn extracts_only_open_prefixed_unassigned_tasks_and_next_page_token() {
    let sample = r#"{
        "tasks": [
            {"id": "t1", "taskListId": "list-a", "title": "[DSH-QUEUE] review PR", "description": "{\"cwd\":\"/tmp/a\",\"prompt\":\"hi\"}", "completed": false},
            {"id": "t2", "taskListId": "list-a", "title": "[DSH-QUEUE] already done", "description": "{}", "completed": true},
            {"id": "t3", "taskListId": "list-b", "title": "[DSH-QUEUE] wrong list", "description": "{}", "completed": false},
            {"id": "t4", "taskListId": "list-a", "title": "Buy milk", "description": "", "completed": false},
            {"id": "t5", "taskListId": "list-a", "title": "[DSH-QUEUE] assigned task", "description": "{}", "completed": false, "assignmentInfo": {"surfaceType": "DOCUMENT"}},
            {"id": "t6", "title": "[DSH-QUEUE] implicit list ok", "description": "{\"cwd\":\"/tmp/b\",\"prompt\":\"ok\"}", "completed": false}
        ],
        "nextPageToken": "tok-2"
    }"#;
    let (tasks, next) = parse_tasks_page(sample, "list-a").unwrap();
    assert_eq!(tasks.len(), 2);
    assert_eq!(tasks[0].id, "t1");
    assert_eq!(tasks[1].id, "t6");
    assert_eq!(next.as_deref(), Some("tok-2"));
}

#[test]
fn parses_valid_dispatch_spec_defaults_to_read_only_and_gates_write() {
    let body =
        "```json\n{\"cwd\":\"/home/user/work\",\"prompt\":\"check\",\"timeout_secs\":300}\n```";
    let spec = parse_dispatch_spec(body, false).unwrap();
    assert_eq!(spec.permission_mode, "read-only");
    assert_eq!(spec.timeout_secs, Some(300));

    let write_body =
        r#"{"cwd":"/home/user/work","permission_mode":"workspace-write","prompt":"edit"}"#;
    assert!(parse_dispatch_spec(write_body, false).is_err());
    assert_eq!(
        parse_dispatch_spec(write_body, true)
            .unwrap()
            .permission_mode,
        "workspace-write"
    );
}

#[test]
fn normalizes_timeout_secs_to_bridge_30s_clamp() {
    for raw in [1, 29, 30, 60] {
        let body = format!(r#"{{"cwd":"/tmp","prompt":"x","timeout_secs":{raw}}}"#);
        let spec = parse_dispatch_spec(&body, false).unwrap();
        assert_eq!(spec.timeout_secs, Some(raw.max(30)), "raw={raw}");
    }
    let zero =
        parse_dispatch_spec(r#"{"cwd":"/tmp","prompt":"x","timeout_secs":0}"#, false).unwrap();
    assert_eq!(zero.timeout_secs, Some(0));
    let omitted = parse_dispatch_spec(r#"{"cwd":"/tmp","prompt":"x"}"#, false).unwrap();
    assert_eq!(omitted.timeout_secs, None);
    for bad in ["-1", "1.5", "\"30\""] {
        let body = format!(r#"{{"cwd":"/tmp","prompt":"x","timeout_secs":{bad}}}"#);
        assert!(parse_dispatch_spec(&body, false).is_err(), "bad={bad}");
    }
}

#[test]
fn rejects_danger_full_access_and_traversal() {
    let danger = r#"{"cwd":"/home/user/work","permission_mode":"danger-full-access","prompt":"x"}"#;
    assert!(parse_dispatch_spec(danger, true).is_err());

    let traversal = r#"{"cwd":"/home/user/../etc","prompt":"x"}"#;
    assert!(parse_dispatch_spec(traversal, true).is_err());
}

#[test]
fn extracts_job_id_and_rejects_is_error_and_malformed_mcp_results() {
    let ok = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [{"type": "text", "text": "{\"job_id\":\"dsh-123\",\"status\":\"running\"}"}],
            "isError": false
        }
    });
    assert_eq!(extract_job_id_from_mcp_response(&ok).unwrap(), "dsh-123");

    let tool_err = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [{"type": "text", "text": "PC_BRIDGE_ALLOW_ACTIONS is disabled"}],
            "isError": true
        }
    });
    assert!(extract_job_id_from_mcp_response(&tool_err).is_err());

    let malformed = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {"structuredContent": {"job_id": "dsh-999"}}
    });
    assert!(extract_job_id_from_mcp_response(&malformed).is_err());
}

fn read_full_http_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return buf,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let content_length = String::from_utf8_lossy(&buf[..header_end])
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    let total = header_end.saturating_add(content_length);
    while buf.len() < total {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    buf
}

#[test]
fn loopback_server_contract_verifies_x_bridge_token_200_and_401_and_localhost() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let expected_token = "secret-bridge-token";

    let handle = thread::spawn(move || {
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let buf = read_full_http_request(&mut stream);
            let req = String::from_utf8_lossy(&buf).to_lowercase();
            assert!(req.contains("\"allow_default_route\":true"), "req={req}");
            let resp = if req.contains(&format!("x-bridge-token: {expected_token}")) {
                let body = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"job_id\":\"dsh-ok-1\"}"}],"isError":false}}"#;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
            } else {
                let body = r#"{"error":"unauthorized"}"#;
                format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
            };
            stream.write_all(resp.as_bytes()).unwrap();
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 64];
            while matches!(stream.read(&mut drain), Ok(n) if n > 0) {}
        }
    });

    let spec = DispatchSpec {
        cwd: "/home/user/work".into(),
        permission_mode: "read-only".into(),
        prompt: "hi".into(),
        add_dirs: None,
        timeout_secs: None,
    };

    let ok = post_dsh_run_start(&addr.to_string(), expected_token, &spec).unwrap();
    assert_eq!(ok, "dsh-ok-1");

    let localhost_bind = format!("localhost:{}", addr.port());
    let ok_localhost = post_dsh_run_start(&localhost_bind, expected_token, &spec).unwrap();
    assert_eq!(ok_localhost, "dsh-ok-1");

    let unauth = post_dsh_run_start(&addr.to_string(), "wrong-token", &spec);
    assert!(unauth.is_err());

    handle.join().unwrap();
}

#[test]
fn rejects_non_loopback_bind_and_crlf_token() {
    let spec = DispatchSpec {
        cwd: "/home/user/work".into(),
        permission_mode: "read-only".into(),
        prompt: "hi".into(),
        add_dirs: None,
        timeout_secs: None,
    };
    assert!(post_dsh_run_start("192.168.1.10:8088", "tok", &spec).is_err());
    assert!(post_dsh_run_start("127.0.0.1:8088", "bad\r\ntoken", &spec).is_err());
    assert!(resolve_loopback_addrs("localhost:8088").is_ok());
}

#[test]
fn scrubs_bridge_secrets_from_child_process_env() {
    assert!(is_bridge_secret_env_key(OsStr::new("PC_BRIDGE_TOKEN")));
    assert!(is_bridge_secret_env_key(OsStr::new("NTFY_TOPIC")));
    assert!(is_bridge_secret_env_key(OsStr::new(
        "PC_BRIDGE_CUSTOM_SECRET"
    )));
    assert!(is_bridge_secret_env_key(OsStr::new("PC_BRIDGE_API_KEY")));
    assert!(is_bridge_secret_env_key(OsStr::new(
        "PC_BRIDGE_DB_PASSWORD"
    )));
    assert!(!is_bridge_secret_env_key(OsStr::new("PC_BRIDGE_BIND")));
    assert!(!is_bridge_secret_env_key(OsStr::new("DSH_SAFE_TEST_VAR")));

    let mut cmd = Command::new("/bin/sh");
    cmd.args([
        "-c",
        "printf '%s|%s|%s|%s' \"${PC_BRIDGE_TOKEN:-}\" \"${NTFY_TOPIC:-}\" \"${PC_BRIDGE_CUSTOM_SECRET:-}\" \"${DSH_SAFE_TEST_VAR:-}\"",
    ]);
    cmd.env("PC_BRIDGE_TOKEN", "secret-tok")
        .env("NTFY_TOPIC", "secret-topic")
        .env("PC_BRIDGE_CUSTOM_SECRET", "secret-val")
        .env("DSH_SAFE_TEST_VAR", "keep");
    scrub_command_env_keys(
        &mut cmd,
        [
            "PC_BRIDGE_TOKEN",
            "NTFY_TOPIC",
            "PC_BRIDGE_CUSTOM_SECRET",
            "DSH_SAFE_TEST_VAR",
        ],
    );
    let out = run_command_bounded(cmd, Duration::from_secs(5), 4096, 4096).unwrap();
    assert_eq!(String::from_utf8(out).unwrap(), "|||keep");
}

#[test]
fn prunes_only_inactive_seen_entries_never_evicts_active_and_fails_closed() {
    let dir = env::temp_dir().join(format!("dsh-task-queue-test-{}", std::process::id()));
    let path = dir.join("seen.json");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        &path,
        r#"{"t1":{"job_id":"dsh-1","dispatched_at":10,"title":"secret title"}}"#,
    )
    .unwrap();

    let mut loaded = load_seen(&path).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded["t1"].job_id, "dsh-1");

    for i in 2..=505u64 {
        loaded.insert(
            format!("t{i}"),
            SeenEntry {
                job_id: format!("dsh-{i}"),
                dispatched_at: i * 10,
            },
        );
    }

    // t1 is still active (uncompleted) despite being the oldest entry -> MUST NOT be evicted.
    // t2..t6 are inactive (completed/deleted) -> pruned first.
    let mut active = HashSet::new();
    active.insert("t1".to_string());
    active.insert("t505".to_string());

    save_seen(&path, &mut loaded, &active).unwrap();
    assert_eq!(loaded.len(), MAX_SEEN_ENTRIES);
    assert!(loaded.contains_key("t1"));
    assert!(!loaded.contains_key("t2"));
    assert!(loaded.contains_key("t505"));

    let saved_text = fs::read_to_string(&path).unwrap();
    assert!(!saved_text.contains("secret title"));

    // If active uncompleted entries themselves exceed MAX_SEEN_ENTRIES, fail-closed without evicting.
    let all_active: HashSet<String> = (1..=501u64).map(|i| format!("a{i}")).collect();
    let mut overflow = BTreeMap::new();
    for i in 1..=501u64 {
        overflow.insert(
            format!("a{i}"),
            SeenEntry {
                job_id: format!("dsh-a{i}"),
                dispatched_at: i,
            },
        );
    }
    assert!(prune_seen(&mut overflow, &all_active, MAX_SEEN_ENTRIES).is_err());
    assert_eq!(overflow.len(), 501);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn keeps_dispatching_marker_when_final_save_fails_so_task_is_not_redispatched() {
    use std::os::unix::fs::PermissionsExt;

    let dir = env::temp_dir().join(format!("dsh-task-queue-redispatch-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let state_path = dir.join("seen.json");
    let tasks = vec![QueueTask {
        id: "t-redispatch".to_string(),
        body: r#"{"cwd":"/tmp","prompt":"hi"}"#.to_string(),
    }];

    let mut seen = BTreeMap::new();
    let mut dispatch_count = 0usize;
    let dir_for_mock = dir.clone();
    let outcome = dispatch_pending_tasks(
        tasks.clone(),
        &mut seen,
        &state_path,
        Some("tok"),
        false,
        false,
        DEFAULT_MAX_DISPATCHES_PER_RUN,
        |_spec| {
            dispatch_count += 1;
            // Emulate ENOSPC/EPERM on every state write after the dispatch happened.
            fs::set_permissions(&dir_for_mock, fs::Permissions::from_mode(0o500)).unwrap();
            Ok("dsh-mock-1".to_string())
        },
    )
    .unwrap();
    assert_eq!(dispatch_count, 1);
    assert_eq!(outcome.dispatched, 0);
    assert_eq!(outcome.failures, 1);

    // The pre-dispatch marker survived the failed final write and suppresses a retry.
    let mut persisted = load_seen(&state_path).unwrap();
    assert_eq!(persisted["t-redispatch"].job_id, DISPATCHING_JOB_ID);

    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let outcome = dispatch_pending_tasks(
        tasks,
        &mut persisted,
        &state_path,
        Some("tok"),
        false,
        false,
        DEFAULT_MAX_DISPATCHES_PER_RUN,
        |_spec| {
            dispatch_count += 1;
            Ok("dsh-mock-2".to_string())
        },
    )
    .unwrap();
    assert_eq!(dispatch_count, 1, "task must not be dispatched twice");
    assert_eq!(outcome.skipped, 1);
    assert_eq!(outcome.dispatched, 0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sanitizes_control_chars_and_redacts_token_in_logs() {
    let cleaned = sanitize_log("err\r\nfor secret-tok\x1b[31m!", Some("secret-tok"));
    assert!(!cleaned.contains("secret-tok"));
    assert!(!cleaned.contains('\r'));
    assert!(!cleaned.contains('\n'));
    assert!(!cleaned.contains('\x1b'));
    assert!(cleaned.contains("[REDACTED]"));
}

#[test]
fn parse_dispatch_spec_allows_double_dot_filename_and_rejects_nul() {
    let ok = r#"{"cwd":"/tmp/release-v1..v2","prompt":"check","add_dirs":["/tmp/a..b"]}"#;
    let spec = parse_dispatch_spec(ok, false).unwrap();
    assert_eq!(spec.cwd, "/tmp/release-v1..v2");
    assert_eq!(
        spec.add_dirs.as_deref(),
        Some(&["/tmp/a..b".to_string()][..])
    );

    let with_nul = r#"{"cwd":"/tmp/bad\u0000dir","prompt":"check"}"#;
    assert!(parse_dispatch_spec(with_nul, false).is_err());
}

#[test]
fn post_dsh_run_start_rejects_oversized_http_response() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = read_full_http_request(&mut stream);
        let big = vec![b'a'; MAX_HTTP_RESPONSE_BYTES + 128];
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            big.len()
        );
        let _ = stream.write_all(header.as_bytes());
        let _ = stream.write_all(&big);
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let mut drain = [0u8; 64];
        while matches!(stream.read(&mut drain), Ok(n) if n > 0) {}
    });

    let spec = DispatchSpec {
        cwd: "/tmp".into(),
        permission_mode: "read-only".into(),
        prompt: "hi".into(),
        add_dirs: None,
        timeout_secs: None,
    };
    let err = post_dsh_run_start(&format!(" {} ", addr), "tok-secret-1234", &spec).unwrap_err();
    assert!(err.contains("exceeded"), "err={err}");
    handle.join().unwrap();
}

#[cfg(unix)]
#[test]
fn load_and_save_seen_reject_symlinks_and_oversized_state() {
    use std::os::unix::fs::symlink;

    let dir = env::temp_dir().join(format!(
        "dsh-task-queue-symlink-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let target = dir.join("target.json");
    fs::write(&target, "{}").unwrap();
    let link = dir.join("seen.json");
    symlink(&target, &link).unwrap();

    let err_load = load_seen(&link).unwrap_err();
    assert!(err_load.contains("symlink"), "err_load={err_load}");

    let mut map = BTreeMap::new();
    let err_save = save_seen(&link, &mut map, &HashSet::new()).unwrap_err();
    assert!(err_save.contains("symlink"), "err_save={err_save}");

    let oversized = dir.join("oversized.json");
    let big = vec![b' '; (MAX_SEEN_FILE_BYTES as usize) + 64];
    fs::write(&oversized, &big).unwrap();
    let err_big = load_seen(&oversized).unwrap_err();
    assert!(err_big.contains("exceeds"), "err_big={err_big}");

    let oversized_tok = dir.join("oversized-token");
    fs::write(
        &oversized_tok,
        vec![b'a'; (MAX_TOKEN_FILE_BYTES as usize) + 16],
    )
    .unwrap();
    let err_tok = read_text_bounded(&oversized_tok, MAX_TOKEN_FILE_BYTES, "token").unwrap_err();
    assert!(err_tok.contains("exceeds"), "err_tok={err_tok}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sanitize_log_redacts_generic_credentials_without_token_arg() {
    let raw = "gwscli failed: Authorization: Bearer ya29.secret-oauth Basic dXNlcjpwYXNz X-API-Key: sk-live-999 token=abc api_key=def password=pw secret=xyz";
    let cleaned = sanitize_log(raw, None);
    for leaked in [
        "ya29.secret-oauth",
        "dXNlcjpwYXNz",
        "sk-live-999",
        "abc",
        "def",
        "pw",
        "xyz",
    ] {
        assert!(!cleaned.contains(leaked), "leaked {leaked} in {cleaned}");
    }
    assert!(cleaned.contains("[REDACTED]"));
}

#[cfg(unix)]
#[test]
fn try_lock_seen_skips_when_already_locked_and_rejects_symlink_lock() {
    use std::os::unix::fs::symlink;

    let dir = env::temp_dir().join(format!("dsh-task-queue-lock-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let state_path = dir.join("seen.json");

    let guard = try_lock_seen(&state_path)
        .unwrap()
        .expect("initial lock must succeed");
    assert!(
        try_lock_seen(&state_path).unwrap().is_none(),
        "second concurrent poller must skip cleanly when lock is held"
    );
    drop(guard);

    let guard2 = try_lock_seen(&state_path)
        .unwrap()
        .expect("lock must succeed after previous holder drops");
    drop(guard2);

    // Symlink at .seen.lock must be rejected.
    let lock_path = dir.join(".seen.lock");
    let _ = fs::remove_file(&lock_path);
    let target = dir.join("other");
    fs::write(&target, "").unwrap();
    symlink(&target, &lock_path).unwrap();
    let err = try_lock_seen(&state_path)
        .err()
        .expect("symlink lock file must be rejected");
    assert!(err.contains("symlink"), "err={err}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn reconcile_stale_dispatching_finalizes_matched_clears_unstarted_and_fails_closed_after_restart() {
    let dir = env::temp_dir().join(format!(
        "dsh-task-queue-reconcile-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let state_path = dir.join("seen.json");

    let t_matched = QueueTask {
        id: "t-matched".to_string(),
        body: r#"{"cwd":"/tmp","prompt":"first line prompt\nsecond line"}"#.to_string(),
    };
    let t_unstarted = QueueTask {
        id: "t-unstarted".to_string(),
        body: r#"{"cwd":"/tmp","prompt":"never started job"}"#.to_string(),
    };
    let t_fresh = QueueTask {
        id: "t-fresh".to_string(),
        body: r#"{"cwd":"/tmp","prompt":"still fresh"}"#.to_string(),
    };
    let tasks = vec![t_matched, t_unstarted, t_fresh];

    let now = 10_000u64;
    let mut seen = BTreeMap::new();
    seen.insert(
        "t-matched".to_string(),
        SeenEntry {
            job_id: DISPATCHING_JOB_ID.to_string(),
            dispatched_at: now - 400,
        },
    );
    seen.insert(
        "t-unstarted".to_string(),
        SeenEntry {
            job_id: DISPATCHING_JOB_ID.to_string(),
            dispatched_at: now - 400,
        },
    );
    seen.insert(
        "t-fresh".to_string(),
        SeenEntry {
            job_id: DISPATCHING_JOB_ID.to_string(),
            dispatched_at: now - 30,
        },
    );

    // Bridge has been up for 1000s (> 400s + 10s) and retained_count < 32:
    // t-matched matches an active/completed job -> finalized to real job_id;
    // t-unstarted has no match and bridge never restarted/evicted -> cleared for retry;
    // t-fresh is below staleness threshold -> untouched.
    let count = reconcile_stale_dispatching(
        &tasks,
        &mut seen,
        &state_path,
        None,
        false,
        false,
        now,
        STALE_DISPATCHING_SECS,
        || {
            Ok(BridgeStatusSnapshot {
                jobs: vec![BridgeJobSummary {
                    job_id: "dsh-reconciled-42".to_string(),
                    cwd: "/tmp".to_string(),
                    permission_mode: "read-only".to_string(),
                    started_at_unix_secs: now - 398,
                    prompt_summary: "first line prompt".to_string(),
                }],
                retained_count: 1,
                uptime_secs: Some(1000),
            })
        },
    );
    assert_eq!(count, 2);
    assert_eq!(seen["t-matched"].job_id, "dsh-reconciled-42");
    assert!(!seen.contains_key("t-unstarted"));
    assert_eq!(seen["t-fresh"].job_id, DISPATCHING_JOB_ID);

    // If bridge restarted recently (uptime < age), stay fail-closed and keep dispatching marker.
    seen.insert(
        "t-unstarted".to_string(),
        SeenEntry {
            job_id: DISPATCHING_JOB_ID.to_string(),
            dispatched_at: now - 400,
        },
    );
    let count_restarted = reconcile_stale_dispatching(
        &tasks,
        &mut seen,
        &state_path,
        None,
        false,
        false,
        now,
        STALE_DISPATCHING_SECS,
        || {
            Ok(BridgeStatusSnapshot {
                jobs: Vec::new(),
                retained_count: 0,
                uptime_secs: Some(60),
            })
        },
    );
    assert_eq!(count_restarted, 0);
    assert_eq!(seen["t-unstarted"].job_id, DISPATCHING_JOB_ID);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn clear_dispatching_entry_removes_only_dispatching_entries() {
    let dir = env::temp_dir().join(format!("dsh-task-queue-clear-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let state_path = dir.join("seen.json");

    let mut seen = BTreeMap::new();
    seen.insert(
        "t-stuck".to_string(),
        SeenEntry {
            job_id: DISPATCHING_JOB_ID.to_string(),
            dispatched_at: 100,
        },
    );
    seen.insert(
        "t-done".to_string(),
        SeenEntry {
            job_id: "dsh-123".to_string(),
            dispatched_at: 200,
        },
    );
    save_seen(&state_path, &mut seen, &HashSet::new()).unwrap();

    // Refuses to clear confirmed dispatched job or unknown task.
    assert!(clear_dispatching_entry(&state_path, "t-done").is_err());
    assert!(clear_dispatching_entry(&state_path, "t-missing").is_err());

    // Clears stuck dispatching marker while preserving confirmed entries.
    clear_dispatching_entry(&state_path, "t-stuck").unwrap();
    let reloaded = load_seen(&state_path).unwrap();
    assert!(!reloaded.contains_key("t-stuck"));
    assert_eq!(reloaded["t-done"].job_id, "dsh-123");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn dispatch_pending_tasks_enforces_per_run_dispatch_cap() {
    let dir = env::temp_dir().join(format!("dsh-task-queue-cap-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let state_path = dir.join("seen.json");

    let tasks: Vec<QueueTask> = (1..=5)
        .map(|i| QueueTask {
            id: format!("t-{i}"),
            body: format!(r#"{{"cwd":"/tmp","prompt":"task {i}"}}"#),
        })
        .collect();
    let mut seen = BTreeMap::new();
    let mut seq = 0usize;
    let outcome = dispatch_pending_tasks(
        tasks,
        &mut seen,
        &state_path,
        None,
        false,
        false,
        2,
        |_spec| {
            seq += 1;
            Ok(format!("dsh-cap-{seq}"))
        },
    )
    .unwrap();
    assert_eq!(outcome.dispatched, 2);
    assert_eq!(outcome.deferred, 3);
    assert_eq!(outcome.failures, 0);
    assert_eq!(seen.len(), 2);
    assert!(seen.contains_key("t-1"));
    assert!(seen.contains_key("t-2"));
    assert!(!seen.contains_key("t-3"));

    assert_eq!(
        parse_max_dispatches_per_run(None).unwrap(),
        DEFAULT_MAX_DISPATCHES_PER_RUN
    );
    assert_eq!(parse_max_dispatches_per_run(Some("10")).unwrap(), 10);
    assert!(parse_max_dispatches_per_run(Some("0")).is_err());
    assert!(parse_max_dispatches_per_run(Some("999")).is_err());
    assert!(parse_max_dispatches_per_run(Some("abc")).is_err());

    let _ = fs::remove_dir_all(&dir);
}
