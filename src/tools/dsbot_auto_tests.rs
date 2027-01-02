use super::*;
use serde_json::{Value, json};
use std::net::TcpListener;
use std::thread;

#[test]
fn test_local_builder_pool_candidates_filtering_and_ordering() {
    let mut cfg = Config::test_default();
    cfg.dsbot_bot_allowlist = vec![
        "hub-librarian".to_string(),
        "local-builder".to_string(),
        "local-builder-2".to_string(),
        "local-builder-vault-keeper".to_string(),
        DSBOT_LOCAL_BUILDER_AUTO_TARGET.to_string(),
        "local-builder-3".to_string(),
        "local-builder-2".to_string(),
    ];
    let candidates = local_builder_pool_candidates(&cfg);
    assert_eq!(
        candidates,
        vec![
            "local-builder".to_string(),
            "local-builder-2".to_string(),
            "local-builder-3".to_string(),
        ]
    );
}

#[test]
fn test_select_idle_local_builder_from_runs_states_and_busy_error() {
    let mut cfg = Config::test_default();
    cfg.dsbot_bot_allowlist = vec![
        "local-builder".to_string(),
        "local-builder-2".to_string(),
        "local-builder-3".to_string(),
    ];
    let runs_body = json!({
        "runs": [
            {
                "runId": "run_1",
                "status": "running",
                "target": { "kind": "bot", "name": "local-builder", "id": "session-1" }
            },
            {
                "runId": "run_2",
                "status": "queued",
                "target": { "kind": "bot", "name": "local-builder-2", "id": "session-2" }
            },
            {
                "runId": "run_3",
                "status": "completed",
                "target": { "kind": "bot", "name": "local-builder-3", "id": "session-3" }
            }
        ]
    });
    assert_eq!(
        select_idle_local_builder_from_runs(&cfg, &runs_body).unwrap(),
        "local-builder-3"
    );

    let all_busy = json!({
        "runs": [
            { "runId": "run_1", "status": "running", "target": { "kind": "bot", "name": "local-builder" } },
            { "runId": "run_2", "status": "queued", "target": { "kind": "bot", "name": "local-builder-2" } },
            { "runId": "run_3", "status": "waiting_human", "target": { "kind": "bot", "name": "local-builder-3" } }
        ]
    });
    let err = select_idle_local_builder_from_runs(&cfg, &all_busy).unwrap_err();
    assert!(err.contains("all allowlisted local-builder workers are busy"));

    let malformed = json!({ "status": "ok" });
    assert!(select_idle_local_builder_from_runs(&cfg, &malformed).is_err());

    cfg.dsbot_bot_allowlist = vec!["hub-librarian".to_string()];
    assert!(select_idle_local_builder_from_runs(&cfg, &runs_body).is_err());
}

#[test]
fn test_dsbot_run_start_local_builder_auto_end_to_end_and_group_reject() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        use std::io::{Read, Write};
        let mut captured = Vec::new();
        for idx in 0..2 {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            captured.push(req);
            let body = if idx == 0 {
                r#"{"runs":[{"runId":"run_busy","status":"running","target":{"kind":"bot","name":"local-builder"}}]}"#
            } else {
                r#"{"runId":"run_auto_01","status":"running"}"#
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).expect("write response");
        }
        captured
    });

    let mut cfg = Config::test_default();
    cfg.allow_actions = true;
    cfg.allow_dsbot_auto = true;
    cfg.dsbot_api_port = port;
    cfg.dsbot_api_token = Some("a".repeat(32));
    cfg.dsbot_bot_allowlist = vec!["local-builder".to_string(), "local-builder-2".to_string()];

    let group_err = pc_dsbot_run_start(
        &json!({
            "target_type": "group",
            "target": DSBOT_LOCAL_BUILDER_AUTO_TARGET,
            "text": "hello"
        }),
        &cfg,
    )
    .unwrap_err();
    assert!(group_err.contains("only supported for target_type 'bot'"));

    let out_raw = pc_dsbot_run_start(
        &json!({
            "target_type": "bot",
            "target": DSBOT_LOCAL_BUILDER_AUTO_TARGET,
            "mode": "chat",
            "text": "run task"
        }),
        &cfg,
    )
    .expect("auto start");
    let out: Value = serde_json::from_str(&out_raw).unwrap();
    assert_eq!(out["target"], "local-builder-2");
    assert_eq!(out["requested_target"], DSBOT_LOCAL_BUILDER_AUTO_TARGET);
    assert_eq!(out["response"]["runId"], "run_auto_01");

    let reqs = handle.join().unwrap();
    assert!(reqs[0].starts_with("GET /v1/runs HTTP/1.1"));
    assert!(reqs[1].starts_with("POST /v1/bots/local-builder-2/messages HTTP/1.1"));
}

#[test]
fn test_dsbot_stale_queued_detection_boundaries() {
    let cfg = Config::test_default();
    // 2027-01-02T05:00:00Z
    let now_unix_secs = 1_798_866_000u64;
    let body = json!({
        "runs": [
            {
                "runId": "run_fresh_queued",
                "target": { "kind": "bot", "name": "local-builder" },
                "mode": "chat",
                "status": "queued",
                "createdAt": "2027-01-02T04:30:01Z",
                "startedAt": null
            },
            {
                "runId": "run_stale_queued",
                "target": { "kind": "bot", "name": "local-builder" },
                "mode": "chat",
                "status": "queued",
                "createdAt": "2027-01-02T04:30:00Z",
                "startedAt": null
            },
            {
                "runId": "run_running_old",
                "target": { "kind": "bot", "name": "local-builder-2" },
                "mode": "chat",
                "status": "running",
                "createdAt": "2027-01-02T04:00:00Z",
                "startedAt": "2027-01-02T04:01:00Z"
            }
        ]
    });

    let summary = dsbot_summary::summarize_dsbot_run_status_body(&cfg, &body, now_unix_secs);
    assert_eq!(summary["queued_count"], 2);
    assert_eq!(summary["stale_queued_count"], 1);
    assert_eq!(summary["running_count"], 1);

    let active_runs = summary["active_runs"].as_array().unwrap();
    let fresh = active_runs
        .iter()
        .find(|r| r["run_id"] == "run_fresh_queued")
        .unwrap();
    assert_eq!(fresh["stale_queued"], false);
    let stale = active_runs
        .iter()
        .find(|r| r["run_id"] == "run_stale_queued")
        .unwrap();
    assert_eq!(stale["stale_queued"], true);
    let running = active_runs
        .iter()
        .find(|r| r["run_id"] == "run_running_old")
        .unwrap();
    assert_eq!(running["stale_queued"], false);

    let sessions = summary["sessions"].as_array().unwrap();
    let lb1 = sessions
        .iter()
        .find(|s| s["target_name"] == "local-builder")
        .unwrap();
    assert_eq!(lb1["stale_queued_count"], 1);
    let lb2 = sessions
        .iter()
        .find(|s| s["target_name"] == "local-builder-2")
        .unwrap();
    assert_eq!(lb2["stale_queued_count"], 0);
}
