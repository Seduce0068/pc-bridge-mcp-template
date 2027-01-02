use super::*;
use crate::security::{DangerFullAccessPolicy, TestTempDir};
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
    let (cfg, _tmp) = dummy_dsh_config(DangerFullAccessPolicy::Disabled);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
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

pub(super) fn dummy_dsh_config(danger_policy: DangerFullAccessPolicy) -> (Config, TestTempDir) {
    let (mut cfg, tmp) = Config::test_with_temp_dir("pc-bridge-dsh-test");
    cfg.token = "secret".to_string();
    cfg.allow_actions = true;
    cfg.allow_danger_full_access = danger_policy.is_allowed();
    (cfg, tmp)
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
    let (cfg, _tmp) = dummy_dsh_config(DangerFullAccessPolicy::Disabled);
    let err = dsh_run_start(
        &json!({ "prompt": "hello", "permission_mode": "danger-full-access" }),
        &cfg,
    )
    .unwrap_err();
    assert!(err.contains("permission_mode 'danger-full-access' is disabled"));
    assert!(err.contains("PC_BRIDGE_ALLOW_DANGER_FULL_ACCESS=true"));
}

#[test]
fn test_parse_dsh_timeout_secs_unlimited_and_cap() {
    assert_eq!(parse_dsh_timeout_secs(&json!({}), 0).unwrap(), 0);
    assert_eq!(
        parse_dsh_timeout_secs(&json!({ "timeout_secs": null }), 0).unwrap(),
        0
    );
    assert_eq!(
        parse_dsh_timeout_secs(&json!({ "timeout_secs": 0 }), 0).unwrap(),
        0
    );
    assert_eq!(
        parse_dsh_timeout_secs(&json!({ "timeout_secs": 0 }), 1800).unwrap(),
        0
    );
    assert_eq!(
        parse_dsh_timeout_secs(&json!({ "timeout_secs": 15 }), 0).unwrap(),
        MIN_TIMEOUT_SECS
    );
    assert_eq!(
        parse_dsh_timeout_secs(&json!({ "timeout_secs": 120 }), 0).unwrap(),
        120
    );
    assert_eq!(
        parse_dsh_timeout_secs(&json!({ "timeout_secs": 99999 }), 0).unwrap(),
        99999
    );
    assert_eq!(
        parse_dsh_timeout_secs(&json!({ "timeout_secs": 99999 }), 7200).unwrap(),
        7200
    );
    assert_eq!(parse_dsh_timeout_secs(&json!({}), 300).unwrap(), 300);
    assert_eq!(
        parse_dsh_timeout_secs(&json!({ "timeout_secs": null }), 300).unwrap(),
        300
    );
    assert!(parse_dsh_timeout_secs(&json!({ "timeout_secs": "0" }), 0).is_err());
    assert!(parse_dsh_timeout_secs(&json!({ "timeout_secs": 60.5 }), 0).is_err());
    assert!(parse_dsh_timeout_secs(&json!({ "timeout_secs": -1 }), 1800).is_err());
    assert!(parse_dsh_timeout_secs(&json!({ "timeout_secs": -10 }), 0).is_err());
}

#[test]
fn test_renew_auto_lease_holder_scoped() {
    let home = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = TestTempDir::new_in(&home, ".pc-bridge-mcp-renew-test");
    let (mut cfg, _tmp) = Config::test_with_temp_dir("pc-bridge-renew-test");
    cfg.hub_root = dir.path().to_path_buf();

    let key = "cwd:test#0123456789abcdef";
    assert!(crate::claims::acquire_auto_lease(&cfg, key, "dsh:job-1", 60, "test").unwrap());
    assert_eq!(
        crate::claims::renew_auto_lease(&cfg, key, "dsh:other", crate::claims::MAX_TTL_SECS),
        Ok(false)
    );
    assert_eq!(
        crate::claims::renew_auto_lease(&cfg, key, "dsh:job-1", crate::claims::MAX_TTL_SECS),
        Ok(true)
    );
    crate::claims::release_auto_lease(&cfg, key, "dsh:job-1");
    assert_eq!(
        crate::claims::renew_auto_lease(&cfg, key, "dsh:job-1", crate::claims::MAX_TTL_SECS),
        Ok(false)
    );
}

#[test]
fn test_auto_lease_renew_failure_warn_continues_and_recovers() {
    let home = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = TestTempDir::new_in(&home, ".pc-bridge-mcp-renew-fail-test");
    let bad_root = TestTempDir::new_in(&home, ".pc-bridge-mcp-renew-bad-test");
    std::fs::write(bad_root.join("state"), b"not-a-directory").unwrap();

    let (mut cfg, _tmp) = Config::test_with_temp_dir("pc-bridge-renew-fail-test");
    cfg.hub_root = dir.path().to_path_buf();
    let key = "cwd:test#0123456789abcdef";
    assert!(crate::claims::acquire_auto_lease(&cfg, key, "dsh:job-9", 60, "test").unwrap());
    let mut leases = vec![AutoLeaseGuard {
        config: cfg.clone(),
        resource_key: key.to_string(),
        holder: "dsh:job-9".to_string(),
        active: true,
        renew_failures: 0,
    }];
    assert_eq!(renew_auto_leases_once(&mut leases, "dsh-job-9"), 0);
    assert_eq!(leases[0].renew_failures, 0);

    crate::claims::release_auto_lease(&cfg, key, "dsh:job-9");
    assert_eq!(renew_auto_leases_once(&mut leases, "dsh-job-9"), 1);
    assert_eq!(leases[0].renew_failures, 1);
    assert_eq!(renew_auto_leases_once(&mut leases, "dsh-job-9"), 1);
    assert_eq!(leases[0].renew_failures, 2);
    assert!(
        leases[0].active,
        "WARN continuation must keep the guard active"
    );

    assert!(crate::claims::acquire_auto_lease(&cfg, key, "dsh:job-9", 60, "test").unwrap());
    assert_eq!(renew_auto_leases_once(&mut leases, "dsh-job-9"), 0);
    assert_eq!(leases[0].renew_failures, 0);

    leases[0].config.hub_root = bad_root.path().to_path_buf();
    assert_eq!(renew_auto_leases_once(&mut leases, "dsh-job-9"), 1);
    assert_eq!(leases[0].renew_failures, 1);

    leases[0].config.hub_root = dir.path().to_path_buf();
    leases[0].release();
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
        harness: "dsh",
        scope_unit: None,
        cwd: PathBuf::from("/tmp"),
        permission_mode: "read-only".to_string(),
        timeout_secs: 30,
        hop_count: 0,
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
            failure_category: None,
            failure_detail: None,
            lease_warning: None,
            salvage: None,
        })),
        stdout: Arc::new(Mutex::new({
            let mut b = StreamBuf::new();
            b.append_capped(b"0123456789", 4);
            b
        })),
        stderr: Arc::new(Mutex::new(StreamBuf::new())),
        cancel_requested: Arc::new(AtomicBool::new(false)),
        cleanup_done: Arc::new(AtomicBool::new(true)),
        agy_consult: Arc::new(Mutex::new(super::agy_consult::AgyConsultState::disabled())),
    };
    let (cfg, _tmp) = Config::test_with_temp_dir("pc-bridge-dsh-status-test");
    let status = format_job_status(&record, 1024, &cfg).unwrap();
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
            email_notify: None,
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
            email_notify: None,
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
            email_notify: None,
        },
        2,
    )
    .unwrap();

    let status = wait_until_terminal(&registry, &record.id);
    assert_eq!(status["status"], "timed_out");
    assert_eq!(status["cancel_requested"], true);
    assert!(status["error"].as_str().unwrap().contains("timed out"));
}

#[test]
fn test_read_only_spawn_does_not_inject_consult_token() {
    let registry = Mutex::new(JobRegistry::new());
    let record = super::spawn::spawn_job_in_registry_full(
        &registry,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec![
                "-c".to_string(),
                "printf '%s:%s:%s' \"${PC_BRIDGE_AGY_CONSULT_TOKEN:-none}\" \"${PC_BRIDGE_AGY_CONSULT_URL:-none}\" \"${PC_BRIDGE_AGY_CONSULT_AUTH_FILE:-none}\"".to_string(),
            ],
            cwd: PathBuf::from("/tmp"),
            stdin_data: Vec::new(),
            permission_mode: "read-only".to_string(),
            timeout_secs: 5,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
            email_notify: None,
        },
        2,
        "dsh",
        None,
        None,
        None,
        None,
        Some((
            "http://127.0.0.1:1/internal/agy-consult".to_string(),
            "read-only-token-must-not-be-injected".to_string(),
        )),
        None,
    )
    .unwrap();
    assert!(
        record.agy_consult.lock().unwrap().token.is_none(),
        "read-only job must not receive a consult token"
    );
    let _ = wait_until_terminal(&registry, &record.id);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !record.cleanup_done.load(Ordering::Acquire) {
        assert!(Instant::now() < deadline, "spawn cleanup did not finish");
        thread::sleep(Duration::from_millis(10));
    }
    let stdout = record
        .stdout
        .lock()
        .map(|b| b.tail_utf8(1024).0)
        .unwrap_or_default();
    assert_eq!(stdout, "none:none:none");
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
            email_notify: None,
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
            email_notify: None,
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
            email_notify: None,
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
pub(super) fn wait_pid_dead(pid: u32, timeout: Duration) -> bool {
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
            email_notify: None,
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

// A grandchild that outlives the leader while holding the stdout/stderr pipe
// must not pin the job in Running (and its concurrency slot) after the leader
// exits successfully.
#[cfg(target_os = "linux")]
#[test]
fn test_completed_job_with_pipe_holding_grandchild_settles_and_reaps() {
    let registry = Mutex::new(JobRegistry::new());
    let dir = grandchild_test_dir("pipe-holder");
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
            email_notify: None,
        },
        10,
    )
    .unwrap();
    let grandchild_pid = wait_for_grandchild_pid(&pidfile);

    let status = wait_until_terminal(&registry, &record.id);
    assert_eq!(status["status"], "completed");
    assert_eq!(status["exit_code"], 0);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "job did not settle promptly: {:?}",
        started.elapsed()
    );
    let running = registry.lock().unwrap().running_count();
    let dead = wait_pid_dead(grandchild_pid, Duration::from_secs(5));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(running, 0, "concurrency slot was not released");
    assert!(dead, "grandchild {grandchild_pid} survived job completion");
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
            email_notify: None,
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
                email_notify: None,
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
            email_notify: None,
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
                    email_notify: None,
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
            email_notify: None,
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
            harness: "dsh",
            scope_unit: None,
            cwd: PathBuf::from("/tmp"),
            permission_mode: "read-only".to_string(),
            timeout_secs: 30,
            hop_count: 0,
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
                failure_category: None,
                failure_detail: None,
                lease_warning: None,
                salvage: None,
            })),
            stdout: Arc::new(Mutex::new(StreamBuf::new())),
            stderr: Arc::new(Mutex::new(StreamBuf::new())),
            cancel_requested: Arc::new(AtomicBool::new(false)),
            cleanup_done: Arc::new(AtomicBool::new(false)),
            agy_consult: Arc::new(Mutex::new(super::agy_consult::AgyConsultState::disabled())),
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
            email_notify: None,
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

#[test]
fn test_write_mode_job_receives_and_cleans_consult_auth_file() {
    let registry = Mutex::new(JobRegistry::new());
    let record = super::spawn::spawn_job_in_registry_full(
        &registry,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec![
                "-c".to_string(),
                "printf '%s\n%s' \"${PC_BRIDGE_AGY_CONSULT_AUTH_FILE:-none}\" \"$(cat \"${PC_BRIDGE_AGY_CONSULT_AUTH_FILE}\")\"".to_string(),
            ],
            cwd: PathBuf::from("/tmp"),
            stdin_data: Vec::new(),
            permission_mode: "workspace-write".to_string(),
            timeout_secs: 5,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
            email_notify: None,
        },
        2,
        "dsh",
        None,
        None,
        None,
        None,
        Some((
            "http://127.0.0.1:1/internal/agy-consult".to_string(),
            "write-mode-ephemeral-consult-val".to_string(),
        )),
        None,
    )
    .unwrap();
    let _ = wait_until_terminal(&registry, &record.id);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !record.cleanup_done.load(Ordering::Acquire) {
        assert!(Instant::now() < deadline, "spawn cleanup did not finish");
        thread::sleep(Duration::from_millis(10));
    }
    let stdout = record
        .stdout
        .lock()
        .map(|b| b.tail_utf8(1024).0)
        .unwrap_or_default();
    let mut lines = stdout.lines();
    let auth_path = lines.next().unwrap_or("");
    let auth_content = lines.next().unwrap_or("");
    assert_ne!(auth_path, "none");
    assert_eq!(auth_content, "write-mode-ephemeral-consult-val");
    assert!(
        !std::path::Path::new(auth_path).exists(),
        "ephemeral consult auth file must be removed on job completion"
    );
}

#[test]
fn test_phone_finish_notification_truncates_title_and_appends_failure_fields() {
    let long_cwd = "very-long-workspace-name-".repeat(12);
    let cls = crate::dsh_models::FailureClassification {
        category: crate::dsh_models::FailureCategory::BillingRequired,
        http_status: Some(402),
        code: Some("insufficient_balance"),
    };
    let (title, body) = super::spawn::format_finish_phone_notification(
        "DSH",
        "failed",
        &long_cwd,
        "dsh-123-1",
        42,
        Some(1),
        Some((Some("opendesign-go/deepseek-v4.1-flash-eco-1214"), cls)),
    );
    assert!(title.chars().count() <= 100, "title={title}");
    assert!(title.starts_with("DSH failed [BILLING] ("), "title={title}");
    assert!(title.ends_with("...)"), "title={title}");
    assert_eq!(
        body,
        "dsh-123-1 | 42s exit=1 | model=opendesign-go/deepseek-v4.1-flash-eco-1214 detail=http=402 code=insufficient_balance"
    );

    let (title, body) = super::spawn::format_finish_phone_notification(
        "DSH",
        "completed",
        "pc-bridge-mcp",
        "dsh-123-2",
        7,
        Some(0),
        None,
    );
    assert_eq!(title, "DSH completed (pc-bridge-mcp)");
    assert_eq!(body, "dsh-123-2 | 7s exit=0");
}

#[test]
fn test_fail_fast_line_scanner_triggers_on_billing_required() {
    let mut sc = super::spawn::FailFastLineScanner::new();
    assert!(!sc.push(b"normal startup log\n"));
    assert!(!sc.push(b"{\"status\":402,"));
    assert!(sc.push(b"\"error\":\"insufficient_balance\"}\n"));

    let mut sc2 = super::spawn::FailFastLineScanner::new();
    assert!(sc2.push(b"dsh: HTTP 402 Payment Required\n"));

    let mut sc3 = super::spawn::FailFastLineScanner::new();
    assert!(sc3.push(b"insufficient_balance: first_recharge_required\n"));
}

#[test]
fn test_fail_fast_line_scanner_ignores_non_billing_and_oversized() {
    let mut sc = super::spawn::FailFastLineScanner::new();
    assert!(!sc.push(b"running cargo test...\n"));
    assert!(!sc.push(b"HTTP 429 Too Many Requests\n"));
    assert!(!sc.push(b"HTTP 401 Unauthorized\n"));
    assert!(!sc.push(b"echo HTTP 402 Payment Required\n"));
    assert!(!sc.finish());

    // Oversized line exceeding 8 KiB must be skipped rather than triggering on a suffix.
    let mut sc_big = super::spawn::FailFastLineScanner::new();
    let mut line = vec![b'x'; 9 * 1024];
    line.extend_from_slice(b"HTTP 402 Payment Required\n");
    assert!(!sc_big.push(&line));
    assert!(!sc_big.finish());
}

#[test]
fn test_read_stderr_into_with_fail_fast_flushes_eof_line() {
    let cursor = std::io::Cursor::new(b"HTTP 402 Payment Required");
    let buf = Arc::new(Mutex::new(super::registry::StreamBuf::new()));
    let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    super::spawn::read_stderr_into_with_fail_fast(
        cursor,
        Arc::clone(&buf),
        Some(Arc::clone(&flag)),
    );
    assert!(flag.load(std::sync::atomic::Ordering::Acquire));
    let saved = String::from_utf8_lossy(&buf.lock().unwrap().bytes).into_owned();
    assert_eq!(saved, "HTTP 402 Payment Required");
}

#[test]
fn test_read_stderr_into_with_fail_fast_disabled_without_flag() {
    let cursor = std::io::Cursor::new(b"HTTP 402 Payment Required\n");
    let buf = Arc::new(Mutex::new(super::registry::StreamBuf::new()));
    super::spawn::read_stderr_into_with_fail_fast(cursor, Arc::clone(&buf), None);
    let saved = String::from_utf8_lossy(&buf.lock().unwrap().bytes).into_owned();
    assert_eq!(saved, "HTTP 402 Payment Required\n");
}

#[test]
fn test_email_target_stdout_fallback_prefers_prompt_and_fills_missing_pr() {
    let stdout = "created https://github.com/Seduce0068/pc-bridge-mcp/pull/147\n";
    assert_eq!(
        super::spawn::email_target_with_stdout_fallback(None, None, stdout),
        (
            Some("pc-bridge-mcp".to_string()),
            Some("https://github.com/Seduce0068/pc-bridge-mcp/pull/147".to_string())
        )
    );
    assert_eq!(
        super::spawn::email_target_with_stdout_fallback(
            Some("prompt-repo".to_string()),
            Some("https://github.com/Seduce0068/other/pull/12".to_string()),
            stdout
        ),
        (
            Some("prompt-repo".to_string()),
            Some("https://github.com/Seduce0068/other/pull/12".to_string())
        )
    );
    assert_eq!(
        super::spawn::email_target_with_stdout_fallback(
            Some("prompt-repo".to_string()),
            None,
            stdout
        ),
        (
            Some("prompt-repo".to_string()),
            Some("https://github.com/Seduce0068/pc-bridge-mcp/pull/147".to_string())
        )
    );
    assert_eq!(
        super::spawn::email_target_with_stdout_fallback(None, None, "no pr reference here"),
        (None, None)
    );
}

#[test]
fn test_parse_notify_route_config_accepts_single_or_lanes_and_rejects_both() {
    let (r, l) = parse_notify_route_config(&json!({})).unwrap();
    assert_eq!(r, None);
    assert!(l.is_empty());

    let (r, l) = parse_notify_route_config(&json!({"notify_route": "opt-1"})).unwrap();
    assert_eq!(r.as_deref(), Some("OPT-1"));
    assert!(l.is_empty());

    let (r, l) =
        parse_notify_route_config(&json!({"notify_route_lanes": ["opt-1", "opt-2", "OPT-1"]}))
            .unwrap();
    assert_eq!(r, None);
    assert_eq!(l, vec!["OPT-1".to_string(), "OPT-2".to_string()]);

    let err = parse_notify_route_config(
        &json!({"notify_route": "opt-1", "notify_route_lanes": ["opt-1", "opt-2"]}),
    )
    .unwrap_err();
    assert!(err.contains("not both"));

    assert!(parse_notify_route_config(&json!({"notify_route_lanes": []})).is_err());
    assert!(parse_notify_route_config(&json!({"notify_route_lanes": "opt-1"})).is_err());
    assert!(parse_notify_route_config(&json!({"notify_route_lanes": [123]})).is_err());
}
