use super::*;
use crate::security::DangerFullAccessPolicy;
use std::env;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::thread;
use std::time::{Duration, Instant};

pub(super) fn wait_until_terminal(registry: &Mutex<JobRegistry>, job_id: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let cfg = dummy_dsh_config(DangerFullAccessPolicy::Disabled);
        let text =
            dsh_run_status_in_registry(registry, &json!({ "job_id": job_id }), &cfg).unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        if v["status"].as_str() != Some("running") || Instant::now() >= deadline {
            return v;
        }
        thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn test_validate_permission_mode() {
    assert_eq!(
        validate_permission_mode("read-only", DangerFullAccessPolicy::Disabled).unwrap(),
        "read-only"
    );
    assert_eq!(
        validate_permission_mode("read-only", DangerFullAccessPolicy::Allowed).unwrap(),
        "read-only"
    );
    assert_eq!(
        validate_permission_mode("workspace-write", DangerFullAccessPolicy::Disabled).unwrap(),
        "workspace-write"
    );
    assert_eq!(
        validate_permission_mode("workspace-write", DangerFullAccessPolicy::Allowed).unwrap(),
        "workspace-write"
    );
    assert_eq!(
        validate_permission_mode("danger-full-access", DangerFullAccessPolicy::Allowed).unwrap(),
        "danger-full-access"
    );
    let invalid =
        validate_permission_mode("full-access", DangerFullAccessPolicy::Allowed).unwrap_err();
    assert_eq!(invalid, PermissionMode::invalid_mode_error());
    assert!(validate_permission_mode("auto", DangerFullAccessPolicy::Allowed).is_err());
    assert!(validate_permission_mode("full-access", DangerFullAccessPolicy::Disabled).is_err());
}

pub(super) fn dummy_dsh_config(danger_policy: DangerFullAccessPolicy) -> Config {
    Config {
        token: "secret".to_string(),
        allow_actions: true,
        allow_danger_full_access: danger_policy.is_allowed(),
        audit_log_path: PathBuf::from("/tmp/pc-bridge-dsh-test-audit.jsonl"),
        hub_root: PathBuf::from("/tmp/pc-bridge-dsh-test-hub"),
        dsh_models_file: PathBuf::from("/tmp/pc-bridge-dsh_jobs-test-dsh-models.json"),
        dsh_model_health_file: PathBuf::from("/tmp/pc-bridge-dsh_jobs-test-dsh-model-health.json"),
        ..Config::test_default()
    }
}

#[test]
fn test_danger_full_access_rejected_when_not_allowed() {
    let err = validate_permission_mode("danger-full-access", DangerFullAccessPolicy::Disabled)
        .unwrap_err();
    assert_eq!(err, DANGER_FULL_ACCESS_DISABLED_ERROR);

    assert_eq!(
        validate_permission_mode("danger-full-access", DangerFullAccessPolicy::Allowed).unwrap(),
        "danger-full-access"
    );
}

#[test]
fn test_dsh_run_start_rejects_danger_full_access_when_disabled() {
    let cfg = dummy_dsh_config(DangerFullAccessPolicy::Disabled);
    let err = dsh_run_start(
        &json!({ "prompt": "hello", "permission_mode": "danger-full-access" }),
        &cfg,
    )
    .unwrap_err();
    assert!(err.contains("permission_mode 'danger-full-access' is disabled"));
    assert!(err.contains("PC_BRIDGE_ALLOW_DANGER_FULL_ACCESS=true"));
}

#[test]
fn test_parse_timeout_secs_clamping() {
    assert_eq!(
        parse_timeout_secs(&json!({})).unwrap(),
        DEFAULT_TIMEOUT_SECS
    );
    assert_eq!(
        parse_timeout_secs(&json!({ "timeout_secs": null })).unwrap(),
        DEFAULT_TIMEOUT_SECS
    );
    assert_eq!(
        parse_timeout_secs(&json!({ "timeout_secs": 0 })).unwrap(),
        MIN_TIMEOUT_SECS
    );
    assert_eq!(
        parse_timeout_secs(&json!({ "timeout_secs": -10 })).unwrap(),
        MIN_TIMEOUT_SECS
    );
    assert_eq!(
        parse_timeout_secs(&json!({ "timeout_secs": 15 })).unwrap(),
        MIN_TIMEOUT_SECS
    );
    assert_eq!(
        parse_timeout_secs(&json!({ "timeout_secs": 120 })).unwrap(),
        120
    );
    assert_eq!(
        parse_timeout_secs(&json!({ "timeout_secs": 99999 })).unwrap(),
        MAX_TIMEOUT_SECS
    );
    assert!(parse_timeout_secs(&json!({ "timeout_secs": "60" })).is_err());
    assert!(parse_timeout_secs(&json!({ "timeout_secs": 60.5 })).is_err());
}

#[test]
fn test_parse_tail_bytes_clamping() {
    assert_eq!(parse_tail_bytes(&json!({})).unwrap(), DEFAULT_TAIL_BYTES);
    assert_eq!(
        parse_tail_bytes(&json!({ "tail_bytes": 10 })).unwrap(),
        MIN_TAIL_BYTES
    );
    assert_eq!(
        parse_tail_bytes(&json!({ "tail_bytes": -1 })).unwrap(),
        MIN_TAIL_BYTES
    );
    assert_eq!(
        parse_tail_bytes(&json!({ "tail_bytes": 1_000_000 })).unwrap(),
        MAX_TAIL_BYTES
    );
    assert!(parse_tail_bytes(&json!({ "tail_bytes": "big" })).is_err());
}

#[test]
fn test_stream_buf_tail_utf8_boundary() {
    let mut buf = StreamBuf::new();
    buf.append_capped("あいうえお".as_bytes(), 1024);
    // Each hiragana char is 3 bytes (15 bytes total). Tail 4 bytes must not split UTF-8.
    let (tail, truncated) = buf.tail_utf8(4);
    assert!(truncated);
    assert_eq!(tail, "お");

    // Cap mid-character at the end (10 bytes of 15-byte "あいうえお" cuts 'え' in half).
    let mut capped = StreamBuf::new();
    capped.append_capped("あいうえお".as_bytes(), 10);
    let (out, truncated) = capped.tail_utf8(1024);
    assert!(truncated);
    assert_eq!(out, "あいう");
    assert!(!out.contains('\u{FFFD}'));
}

#[test]
fn test_stream_buf_counts_total_and_dropped_bytes() {
    let mut buf = StreamBuf::new();
    buf.append_capped(b"0123456789", 4);
    assert_eq!(buf.bytes.len(), 4);
    assert_eq!(buf.total_bytes, 10);
    assert_eq!(buf.dropped_bytes, 6);
    assert!(buf.truncated);
    buf.append_capped(b"abcde", 4);
    assert_eq!(buf.total_bytes, 15);
    assert_eq!(buf.dropped_bytes, 11);
    let mut whole = StreamBuf::new();
    whole.append_capped(b"short", 1024);
    assert_eq!(whole.total_bytes, 5);
    assert_eq!(whole.dropped_bytes, 0);
    assert!(!whole.truncated);
}

#[test]
fn test_format_job_status_reports_total_dropped_and_lease() {
    let record = JobRecord {
        id: next_job_id(),
        cwd: PathBuf::from("/tmp"),
        permission_mode: "read-only".to_string(),
        timeout_secs: 30,
        lease_resource_key: Some("cwd:pc-bridge-mcp".to_string()),
        add_dirs: vec![PathBuf::from("/tmp")],
        prompt_summary: "hello prompt".to_string(),
        started_at: Instant::now(),
        started_at_unix_secs: 0,
        state: Arc::new(Mutex::new(JobState {
            status: JobStatus::Running,
            exit_code: None,
            finished_elapsed_secs: None,
            error: None,
        })),
        stdout: Arc::new(Mutex::new({
            let mut b = StreamBuf::new();
            b.append_capped(b"0123456789", 4);
            b
        })),
        stderr: Arc::new(Mutex::new(StreamBuf::new())),
        cancel_requested: Arc::new(AtomicBool::new(false)),
    };
    let status = format_job_status(&record, 1024, &Config::test_default()).unwrap();
    assert_eq!(status["stdout_bytes"], 4);
    assert_eq!(status["stdout_total_bytes"], 10);
    assert_eq!(status["stdout_dropped_bytes"], 6);
    assert_eq!(status["stderr_total_bytes"], 0);
    assert_eq!(status["tail_bytes_applied"], 1024);
    assert_eq!(status["lease_resource_key"], "cwd:pc-bridge-mcp");
    assert_eq!(status["add_dirs"][0], "/tmp");
    assert_eq!(status["prompt_summary"], "hello prompt");
}

#[test]
fn test_prompt_summary_and_add_dirs_derivation() {
    assert_eq!(
        prompt_summary_from_stdin(b"\n\n  hello world  \nsecond"),
        "hello world"
    );
    assert_eq!(prompt_summary_from_stdin(b""), "");
    assert_eq!(
        prompt_summary_from_stdin(&vec![b'x'; 300]).chars().count(),
        120
    );
    let args = vec![
        "--profile".to_string(),
        "headless".into(),
        "--add-dir".into(),
        "/tmp/a".into(),
        "--add-dir".into(),
        "/tmp/b".into(),
        "-".into(),
    ];
    assert_eq!(
        add_dirs_from_args(&args),
        vec![PathBuf::from("/tmp/a"), PathBuf::from("/tmp/b")]
    );
    assert!(add_dirs_from_args(&[]).is_empty());
}

#[test]
fn test_async_job_completes_with_stdin_and_output() {
    let registry = Mutex::new(JobRegistry::new());
    let record = spawn_job_in_registry(
        &registry,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "cat; echo err-line >&2".to_string()],
            cwd: PathBuf::from("/tmp"),
            stdin_data: b"hello from stdin".to_vec(),
            permission_mode: "workspace-write".to_string(),
            timeout_secs: 5,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
        },
        2,
    )
    .unwrap();

    let status = wait_until_terminal(&registry, &record.id);
    assert_eq!(status["status"], "completed");
    assert_eq!(status["exit_code"], 0);
    assert_eq!(status["stdout"], "hello from stdin");
    assert!(status["stderr"].as_str().unwrap().contains("err-line"));
}

#[test]
fn test_async_job_cancel() {
    let registry = Mutex::new(JobRegistry::new());
    let record = spawn_job_in_registry(
        &registry,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "exec sleep 30".to_string()],
            cwd: PathBuf::from("/tmp"),
            stdin_data: Vec::new(),
            permission_mode: "workspace-write".to_string(),
            timeout_secs: 30,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
        },
        2,
    )
    .unwrap();

    let cancel_resp: Value = serde_json::from_str(
        &dsh_run_cancel_in_registry(&registry, &json!({ "job_id": record.id })).unwrap(),
    )
    .unwrap();
    assert_eq!(cancel_resp["cancel_requested"], true);

    let status = wait_until_terminal(&registry, &record.id);
    assert_eq!(status["status"], "cancelled");
}

#[test]
fn test_async_job_timeout() {
    let registry = Mutex::new(JobRegistry::new());
    let record = spawn_job_in_registry(
        &registry,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "exec sleep 10".to_string()],
            cwd: PathBuf::from("/tmp"),
            stdin_data: Vec::new(),
            permission_mode: "read-only".to_string(),
            timeout_secs: 1,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
        },
        2,
    )
    .unwrap();

    let status = wait_until_terminal(&registry, &record.id);
    assert_eq!(status["status"], "timed_out");
    assert!(status["error"].as_str().unwrap().contains("timed out"));
}

#[test]
fn test_concurrency_limit_enforced() {
    let registry = Mutex::new(JobRegistry::new());
    let j1 = spawn_job_in_registry(
        &registry,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "exec sleep 10".to_string()],
            cwd: PathBuf::from("/tmp"),
            stdin_data: Vec::new(),
            permission_mode: "read-only".to_string(),
            timeout_secs: 10,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
        },
        2,
    )
    .unwrap();
    let j2 = spawn_job_in_registry(
        &registry,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "exec sleep 10".to_string()],
            cwd: PathBuf::from("/tmp"),
            stdin_data: Vec::new(),
            permission_mode: "read-only".to_string(),
            timeout_secs: 10,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
        },
        2,
    )
    .unwrap();

    let err = spawn_job_in_registry(
        &registry,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "echo third".to_string()],
            cwd: PathBuf::from("/tmp"),
            stdin_data: Vec::new(),
            permission_mode: "read-only".to_string(),
            timeout_secs: 10,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
        },
        2,
    )
    .err()
    .expect("3rd concurrent job must fail");
    assert!(err.contains("too many concurrent dsh jobs"));

    let _ = dsh_run_cancel_in_registry(&registry, &json!({ "job_id": j1.id }));
    let _ = dsh_run_cancel_in_registry(&registry, &json!({ "job_id": j2.id }));
    let _ = wait_until_terminal(&registry, &j1.id);
    let _ = wait_until_terminal(&registry, &j2.id);
}

#[cfg(target_os = "linux")]
fn pid_alive(pid: u32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some(after_comm) = stat.rfind(')').and_then(|idx| stat.get(idx + 1..)) else {
        return false;
    };
    let Some(state) = after_comm.split_whitespace().next() else {
        return false;
    };
    !matches!(state, "Z" | "X" | "x")
}

#[cfg(target_os = "linux")]
fn wait_pid_dead(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if !pid_alive(pid) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(25));
    }
}

#[cfg(target_os = "linux")]
fn grandchild_test_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!("pc-bridge-{tag}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(target_os = "linux")]
fn wait_for_grandchild_pid(pidfile: &Path) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(text) = std::fs::read_to_string(pidfile)
            && let Ok(pid) = text.trim().parse::<u32>()
        {
            return pid;
        }
        assert!(Instant::now() < deadline, "grandchild pid file not written");
        thread::sleep(Duration::from_millis(25));
    }
}

// The leader and its grandchild both ignore SIGTERM (ignored dispositions
// are inherited across exec), so only the TERM-to-KILL group escalation
// can stop them.
#[cfg(target_os = "linux")]
fn spawn_job_with_term_ignoring_grandchild(
    registry: &Mutex<JobRegistry>,
    timeout_secs: u64,
) -> (Arc<JobRecord>, u32, PathBuf) {
    let dir = grandchild_test_dir("grandchild");
    let pidfile = dir.join("grandchild.pid");
    let script = format!(
        "trap '' TERM; sleep 30 & echo $! > {}; wait",
        pidfile.display()
    );
    let record = spawn_job_in_registry(
        registry,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), script],
            cwd: dir.clone(),
            stdin_data: Vec::new(),
            permission_mode: "read-only".to_string(),
            timeout_secs,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
        },
        10,
    )
    .unwrap();
    let grandchild_pid = wait_for_grandchild_pid(&pidfile);
    (record, grandchild_pid, dir)
}

#[cfg(target_os = "linux")]
#[test]
fn test_cancel_kills_grandchild_ignoring_term() {
    let registry = Mutex::new(JobRegistry::new());
    let (record, grandchild_pid, dir) = spawn_job_with_term_ignoring_grandchild(&registry, 30);
    assert!(pid_alive(grandchild_pid));

    let _ = dsh_run_cancel_in_registry(&registry, &json!({ "job_id": record.id }));
    let status = wait_until_terminal(&registry, &record.id);
    assert_eq!(status["status"], "cancelled");

    let dead = wait_pid_dead(grandchild_pid, Duration::from_secs(5));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(dead, "grandchild {grandchild_pid} survived cancel");
}

#[cfg(target_os = "linux")]
#[test]
fn test_timeout_kills_grandchild_ignoring_term() {
    let registry = Mutex::new(JobRegistry::new());
    let (record, grandchild_pid, dir) = spawn_job_with_term_ignoring_grandchild(&registry, 1);
    assert!(pid_alive(grandchild_pid));

    let status = wait_until_terminal(&registry, &record.id);
    assert_eq!(status["status"], "timed_out");

    let dead = wait_pid_dead(grandchild_pid, Duration::from_secs(5));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(dead, "grandchild {grandchild_pid} survived timeout");
}

#[cfg(target_os = "linux")]
#[test]
fn test_shutdown_stops_all_running_jobs_and_grandchildren() {
    let registry = Mutex::new(JobRegistry::new());
    let (record, grandchild_pid, dir) = spawn_job_with_term_ignoring_grandchild(&registry, 30);
    let plain = spawn_job_in_registry(
        &registry,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "exec sleep 30".to_string()],
            cwd: PathBuf::from("/tmp"),
            stdin_data: Vec::new(),
            permission_mode: "read-only".to_string(),
            timeout_secs: 30,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
        },
        10,
    )
    .unwrap();

    let report = shutdown_jobs_in_registry(&registry, Duration::from_secs(5));
    assert_eq!(report.requested, 2);
    assert_eq!(report.stopped, 2);
    assert!(report.still_running.is_empty());
    assert_eq!(report.remaining_in_flight_spawns, 0);

    assert_eq!(
        wait_until_terminal(&registry, &record.id)["status"],
        "cancelled"
    );
    assert_eq!(
        wait_until_terminal(&registry, &plain.id)["status"],
        "cancelled"
    );

    let dead = wait_pid_dead(grandchild_pid, Duration::from_secs(5));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(dead, "grandchild {grandchild_pid} survived shutdown");
}

// A normal child exit must not wait forever on stdout/stderr held open by a
// grandchild: the job has to become terminal (and free its slot) right after
// the reap, while the readers drain with a bounded deadline.
#[cfg(target_os = "linux")]
#[test]
fn test_normal_exit_releases_slot_when_grandchild_holds_pipe() {
    let registry = Mutex::new(JobRegistry::new());
    let dir = grandchild_test_dir("drain");
    let pidfile = dir.join("grandchild.pid");
    let script = format!("sleep 30 & echo $! > {}; exit 0", pidfile.display());

    let started = Instant::now();
    let record = spawn_job_in_registry(
        &registry,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), script],
            cwd: dir.clone(),
            stdin_data: Vec::new(),
            permission_mode: "read-only".to_string(),
            timeout_secs: 30,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
        },
        10,
    )
    .unwrap();
    let grandchild_pid = wait_for_grandchild_pid(&pidfile);

    let status = wait_until_terminal(&registry, &record.id);
    let elapsed = started.elapsed();
    let running = registry.lock().unwrap().running_count();

    let _ = std::process::Command::new("/bin/kill")
        .args(["-9", "--", &grandchild_pid.to_string()])
        .status();
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(status["status"], "completed", "status={status}");
    assert!(
        elapsed < Duration::from_secs(2),
        "normal exit stalled on grandchild pipe: {elapsed:?}"
    );
    assert_eq!(running, 0, "concurrency slot was not released");
}

#[test]
fn test_spawn_failure_releases_reserved_slot() {
    let registry = Mutex::new(JobRegistry::new());
    for _ in 0..3 {
        let err = spawn_job_in_registry(
            &registry,
            SpawnSpec {
                program: "/nonexistent/pc-bridge-no-such-program".to_string(),
                args: Vec::new(),
                cwd: PathBuf::from("/tmp"),
                stdin_data: Vec::new(),
                permission_mode: "read-only".to_string(),
                timeout_secs: 5,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            1,
        )
        .err()
        .expect("spawn of a nonexistent program must fail");
        assert!(err.contains("failed to spawn"), "unexpected error: {err}");
        assert!(
            !err.contains("too many concurrent"),
            "slot leaked after spawn failure: {err}"
        );
    }
    assert_eq!(registry.lock().unwrap().reserved_slots, 0);
    assert_eq!(registry.lock().unwrap().occupied_slots(), 0);

    let record = spawn_job_in_registry(
        &registry,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "echo ok".to_string()],
            cwd: PathBuf::from("/tmp"),
            stdin_data: Vec::new(),
            permission_mode: "read-only".to_string(),
            timeout_secs: 5,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
        },
        1,
    )
    .unwrap();
    let status = wait_until_terminal(&registry, &record.id);
    assert_eq!(status["status"], "completed");
}

#[test]
fn test_concurrent_spawn_respects_limit() {
    let registry = Arc::new(Mutex::new(JobRegistry::new()));
    let mut handles = Vec::new();
    for _ in 0..6 {
        let reg = Arc::clone(&registry);
        handles.push(thread::spawn(move || {
            spawn_job_in_registry(
                &reg,
                SpawnSpec {
                    program: "/bin/sh".to_string(),
                    args: vec!["-c".to_string(), "exec sleep 10".to_string()],
                    cwd: PathBuf::from("/tmp"),
                    stdin_data: Vec::new(),
                    permission_mode: "read-only".to_string(),
                    timeout_secs: 10,
                    set_node_options: false,
                    notify_config: None,
                    lease_config: None,
                },
                2,
            )
            .map(|record| record.id.clone())
        }));
    }
    let results: Vec<Result<String, String>> =
        handles.into_iter().map(|h| h.join().unwrap()).collect();
    let spawned: Vec<&String> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
    let rejected: Vec<&String> = results.iter().filter_map(|r| r.as_ref().err()).collect();
    assert_eq!(spawned.len(), 2, "results: {results:?}");
    assert_eq!(rejected.len(), 4, "results: {results:?}");
    assert!(
        rejected
            .iter()
            .all(|e| e.contains("too many concurrent dsh jobs")),
        "results: {results:?}"
    );

    for job_id in &spawned {
        let _ = dsh_run_cancel_in_registry(&registry, &json!({ "job_id": *job_id }));
    }
    for job_id in &spawned {
        assert_eq!(
            wait_until_terminal(&registry, job_id)["status"],
            "cancelled"
        );
    }
}

#[test]
fn test_shutdown_rejects_new_spawns() {
    let registry = Mutex::new(JobRegistry::new());
    let report = shutdown_jobs_in_registry(&registry, Duration::from_secs(1));
    assert_eq!(report.requested, 0);
    assert_eq!(report.stopped, 0);
    assert!(report.still_running.is_empty());
    assert_eq!(report.remaining_in_flight_spawns, 0);

    let err = spawn_job_in_registry(
        &registry,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "echo should-not-run".to_string()],
            cwd: PathBuf::from("/tmp"),
            stdin_data: Vec::new(),
            permission_mode: "read-only".to_string(),
            timeout_secs: 5,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
        },
        4,
    )
    .err()
    .expect("spawn after shutdown must be rejected");
    assert!(err.contains("shutting down"), "unexpected error: {err}");
    assert_eq!(registry.lock().unwrap().reserved_slots, 0);
    assert!(registry.lock().unwrap().jobs.is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn test_shutdown_aborts_and_waits_for_in_flight_spawn() {
    let registry = Arc::new(Mutex::new(JobRegistry::new()));
    let (tx_ready, rx_ready) = std::sync::mpsc::channel::<u32>();
    let (tx_proceed, rx_proceed) = std::sync::mpsc::channel::<()>();

    let reg_spawn = Arc::clone(&registry);
    let spawn_thread = thread::spawn(move || {
        let mut reservation = reserve_slot(&reg_spawn, 2, &[]).unwrap();
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.args(["-c", "exec sleep 30"])
            .current_dir("/tmp")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        let mut child = cmd.spawn().unwrap();
        let pid = child.id();
        tx_ready.send(pid).unwrap();
        rx_proceed.recv().unwrap();

        let record = Arc::new(JobRecord {
            id: next_job_id(),
            cwd: PathBuf::from("/tmp"),
            permission_mode: "read-only".to_string(),
            timeout_secs: 30,
            lease_resource_key: None,
            add_dirs: Vec::new(),
            prompt_summary: String::new(),
            started_at: Instant::now(),
            started_at_unix_secs: 0,
            state: Arc::new(Mutex::new(JobState {
                status: JobStatus::Running,
                exit_code: None,
                finished_elapsed_secs: None,
                error: None,
            })),
            stdout: Arc::new(Mutex::new(StreamBuf::new())),
            stderr: Arc::new(Mutex::new(StreamBuf::new())),
            cancel_requested: Arc::new(AtomicBool::new(false)),
        });
        publish_job_in_registry(&reg_spawn, &record, &mut reservation, &mut child)
    });

    let child_pid = rx_ready.recv().unwrap();
    assert!(pid_alive(child_pid));

    let reg_shutdown = Arc::clone(&registry);
    let shutdown_thread =
        thread::spawn(move || shutdown_jobs_in_registry(&reg_shutdown, Duration::from_secs(5)));

    // Wait until shutdown has flipped `shutting_down = true` while the
    // reservation is still held.
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if registry.lock().unwrap().shutting_down {
            break;
        }
        assert!(Instant::now() < deadline, "shutdown flag was not set");
        thread::sleep(Duration::from_millis(10));
    }

    tx_proceed.send(()).unwrap();
    let publish_res = spawn_thread.join().unwrap();
    let err = publish_res.expect_err("in-flight publish during shutdown must abort");
    assert!(err.contains("shutting down"), "unexpected error: {err}");

    let report = shutdown_thread.join().unwrap();
    assert_eq!(report.requested, 0);
    assert_eq!(report.stopped, 0);
    assert!(report.still_running.is_empty());
    assert_eq!(report.remaining_in_flight_spawns, 0);
    assert!(registry.lock().unwrap().jobs.is_empty());
    assert_eq!(registry.lock().unwrap().reserved_slots, 0);
    assert!(
        wait_pid_dead(child_pid, Duration::from_secs(2)),
        "in-flight child {child_pid} survived shutdown abort"
    );
}

#[test]
fn test_shutdown_report_tracks_still_running_on_zero_grace() {
    let registry = Mutex::new(JobRegistry::new());
    let job = spawn_job_in_registry(
        &registry,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "exec sleep 30".to_string()],
            cwd: PathBuf::from("/tmp"),
            stdin_data: Vec::new(),
            permission_mode: "read-only".to_string(),
            timeout_secs: 30,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
        },
        4,
    )
    .unwrap();

    let report = shutdown_jobs_in_registry(&registry, Duration::ZERO);
    assert_eq!(report.requested, 1);
    assert_eq!(report.stopped + report.still_running.len(), 1);
    assert_eq!(report.remaining_in_flight_spawns, 0);

    let status = wait_until_terminal(&registry, &job.id);
    assert_eq!(status["status"], "cancelled");
}
