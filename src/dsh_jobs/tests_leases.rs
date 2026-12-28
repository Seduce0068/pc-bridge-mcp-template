use super::tests::{dummy_dsh_config, wait_pid_dead, wait_until_terminal};
use super::*;
use crate::security::DangerFullAccessPolicy;
use std::env;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

#[test]
fn test_resolve_dsh_cwd_contract() {
    let tmp_canon = std::fs::canonicalize("/tmp").unwrap();
    let allowed_with_tmp = vec![tmp_canon.clone()];
    assert_eq!(
        resolve_dsh_cwd(&json!({}), &allowed_with_tmp).unwrap(),
        tmp_canon
    );
    assert_eq!(
        resolve_dsh_cwd(&json!({ "cwd": "   " }), &allowed_with_tmp).unwrap(),
        tmp_canon
    );

    let isolated = env::temp_dir().join(format!("pc-bridge-cwd-test-{}", current_unix_secs()));
    std::fs::create_dir_all(&isolated).unwrap();
    let isolated_canon = std::fs::canonicalize(&isolated).unwrap();
    let allowed_no_tmp = vec![isolated_canon.clone()];

    let err = resolve_dsh_cwd(&json!({}), &allowed_no_tmp).unwrap_err();
    assert!(err.contains("default cwd '/tmp' is outside allowed roots"));
    assert!(err.contains(&isolated_canon.display().to_string()));
    let explicit_err = resolve_dsh_cwd(&json!({ "cwd": "/tmp" }), &allowed_no_tmp).unwrap_err();
    assert!(explicit_err.contains("access denied: path outside allowed roots"));
    assert!(explicit_err.contains(&isolated_canon.display().to_string()));
    assert_eq!(
        resolve_dsh_cwd(
            &json!({ "cwd": isolated_canon.display().to_string() }),
            &allowed_no_tmp
        )
        .unwrap(),
        isolated_canon
    );
    let _ = std::fs::remove_dir_all(&isolated);
}

#[test]
fn test_allow_actions_false_blocks_all_dsh_run_tools() {
    let cfg = Config {
        bind: "127.0.0.1:8088".to_string(),
        token: "tok".to_string(),
        jobs_token: None,
        allowed_roots: vec![PathBuf::from("/tmp")],
        allow_actions: false,
        allow_danger_full_access: false,
        allow_agy_auto: false,
        allow_dsbot_auto: false,
        dsbot_api_port: crate::tools::dsbot::DEFAULT_DSBOT_API_PORT,
        dsbot_api_token: None,
        dsbot_bot_allowlist: crate::tools::dsbot::default_dsbot_bot_allowlist(),
        dsbot_group_allowlist: crate::tools::dsbot::default_dsbot_group_allowlist(),
        allow_wide_read: false,
        atomic_install_allowlist: crate::security::default_atomic_install_allowlist(),
        sync_unit_allowlist: crate::security::default_sync_unit_allowlist(),
        max_concurrent_dsh_jobs: 4,
        max_dsh_timeout_secs: 1800,
        max_concurrent_agy_jobs: 10,
        notify_on_job_finish: false,
        adb_model: "TEST".to_string(),
        ha_url: "http://127.0.0.1:8123".to_string(),
        ha_token_file: PathBuf::from("/nonexistent"),
        ntfy_topic: None,
        audit_log_path: PathBuf::from("/tmp/pc-bridge-test-audit.jsonl"),
        hub_root: PathBuf::from("/tmp/pc-bridge-test-hub"),
        dsh_models_file: PathBuf::from("/tmp/pc-bridge-dsh_jobs-test-dsh-models.json"),
        dsh_model_health_file: PathBuf::from("/tmp/pc-bridge-dsh_jobs-test-dsh-model-health.json"),
    };
    for err in [
        dsh_run_start(&json!({ "prompt": "hi" }), &cfg).unwrap_err(),
        dsh_run_status(&json!({}), &cfg).unwrap_err(),
        dsh_run_cancel(&json!({ "job_id": "dsh-1-1" }), &cfg).unwrap_err(),
    ] {
        assert!(err.contains("action disabled (Phase 1)"));
        assert!(err.contains("PC_BRIDGE_ALLOW_ACTIONS=true"));
    }
}

#[test]
fn test_status_observability_fields() {
    let registry = Mutex::new(JobRegistry::new());
    let job = spawn_job_in_registry(
        &registry,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "printf hello; printf err >&2".to_string()],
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

    let single = wait_until_terminal(&registry, &job.id);
    assert_eq!(single["status"], "completed");
    assert!(single["started_at_unix_secs"].as_u64().unwrap() > 0);
    assert_eq!(single["cancel_requested"], false);
    assert_eq!(single["stdout_bytes"], 5);
    assert_eq!(single["stderr_bytes"], 3);

    let cfg = dummy_dsh_config(DangerFullAccessPolicy::Disabled);
    let list_text = dsh_run_status_in_registry(&registry, &json!({}), &cfg).unwrap();
    let list: Value = serde_json::from_str(&list_text).unwrap();
    assert_eq!(list["running_count"], 0);
    assert_eq!(list["reserved_slots"], 0);
    assert_eq!(list["occupied_slots"], 0);
    assert_eq!(list["retained_count"], 1);
    assert_eq!(list["shutting_down"], false);
    let item = &list["jobs"][0];
    assert_eq!(item["job_id"], job.id);
    assert_eq!(item["timeout_secs"], 30);
    assert_eq!(item["cancel_requested"], false);
    assert_eq!(item["stdout_bytes"], 5);
    assert_eq!(item["stderr_bytes"], 3);
    assert_eq!(item["stdout_truncated"], false);
    assert_eq!(item["stderr_truncated"], false);
}

#[test]
fn test_format_job_status_redacts_known_secrets_without_corrupting_code_examples() {
    let registry = Mutex::new(JobRegistry::new());
    let mut cfg = dummy_dsh_config(DangerFullAccessPolicy::Disabled);
    cfg.token = "bridge-super-secret-token-value".to_string();
    cfg.ntfy_topic = Some("bridge-ntfy-topic-secret".to_string());
    let cmd_script = format!(
        "printf 'tok={} api_key=example_doc_value'; printf 'topic={}' >&2",
        cfg.token,
        cfg.ntfy_topic.as_deref().unwrap()
    );
    let job = spawn_job_in_registry(
        &registry,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), cmd_script],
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

    let _ = wait_until_terminal(&registry, &job.id);
    let raw = dsh_run_status_in_registry(&registry, &json!({ "job_id": job.id }), &cfg).unwrap();
    let status: Value = serde_json::from_str(&raw).unwrap();
    let stdout = status["stdout"].as_str().unwrap();
    let stderr = status["stderr"].as_str().unwrap();
    assert!(!stdout.contains(&cfg.token), "stdout leaked bridge token");
    assert!(
        stdout.contains("api_key=example_doc_value"),
        "stdout code example was unexpectedly corrupted: {stdout}"
    );
    assert!(
        !stderr.contains("bridge-ntfy-topic-secret"),
        "stderr leaked ntfy topic"
    );
    assert!(stdout.contains("[REDACTED]"));
    assert!(stderr.contains("[REDACTED]"));
}

#[test]
fn test_workspace_write_conflict_blocks_overlapping_cwd_and_allows_distinct_worktrees() {
    let registry = Mutex::new(JobRegistry::new());
    let base = env::temp_dir().join(format!("pc-bridge-cwd-guard-{}", current_unix_secs()));
    let sub = base.join("sub");
    let other = env::temp_dir().join(format!("pc-bridge-cwd-other-{}", current_unix_secs()));
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::create_dir_all(&other).unwrap();

    let j1 = spawn_job_in_registry(
        &registry,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "exec sleep 10".to_string()],
            cwd: base.clone(),
            stdin_data: Vec::new(),
            permission_mode: "workspace-write".to_string(),
            timeout_secs: 10,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
            email_notify: None,
        },
        4,
    )
    .unwrap();

    let err_same = spawn_job_in_registry(
        &registry,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "echo same".to_string()],
            cwd: base.clone(),
            stdin_data: Vec::new(),
            permission_mode: "workspace-write".to_string(),
            timeout_secs: 10,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
            email_notify: None,
        },
        4,
    )
    .err()
    .expect("same cwd workspace-write must conflict");
    assert!(err_same.contains("workspace write conflict"));
    assert!(err_same.contains(&j1.id));

    let err_sub = spawn_job_in_registry(
        &registry,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "echo sub".to_string()],
            cwd: sub.clone(),
            stdin_data: Vec::new(),
            permission_mode: "workspace-write".to_string(),
            timeout_secs: 10,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
            email_notify: None,
        },
        4,
    )
    .err()
    .expect("nested cwd workspace-write must conflict");
    assert!(err_sub.contains("workspace write conflict"));

    let ro = spawn_job_in_registry(
        &registry,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "echo ro".to_string()],
            cwd: base.clone(),
            stdin_data: Vec::new(),
            permission_mode: "read-only".to_string(),
            timeout_secs: 10,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
            email_notify: None,
        },
        4,
    )
    .expect("read-only on same cwd must be allowed");

    let wt = spawn_job_in_registry(
        &registry,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "echo wt".to_string()],
            cwd: other.clone(),
            stdin_data: Vec::new(),
            permission_mode: "workspace-write".to_string(),
            timeout_secs: 10,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
            email_notify: None,
        },
        4,
    )
    .expect("distinct worktree cwd must be allowed");

    let _ = wait_until_terminal(&registry, &ro.id);
    let _ = wait_until_terminal(&registry, &wt.id);
    j1.cancel_requested.store(true, Ordering::Relaxed);
    let _ = wait_until_terminal(&registry, &j1.id);

    let j_after = spawn_job_in_registry(
        &registry,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "echo after".to_string()],
            cwd: base.clone(),
            stdin_data: Vec::new(),
            permission_mode: "workspace-write".to_string(),
            timeout_secs: 10,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
            email_notify: None,
        },
        4,
    )
    .expect("workspace-write after prior job completes must succeed");
    let _ = wait_until_terminal(&registry, &j_after.id);

    let _ = std::fs::remove_dir_all(base);
    let _ = std::fs::remove_dir_all(other);
}

fn temp_hub_config() -> (Config, PathBuf) {
    static LEASE_TEST_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = LEASE_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = crate::security::home_dir()
        .unwrap()
        .join(".cache")
        .join(format!(
            "pc-bridge-dsh-lease-test-{}-{}-{}",
            std::process::id(),
            current_unix_secs(),
            seq
        ));
    let hub = dir.join("hub");
    let work = dir.join("my-repo");
    std::fs::create_dir_all(&hub).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    let mut cfg = dummy_dsh_config(DangerFullAccessPolicy::Disabled);
    cfg.allow_actions = true;
    cfg.allowed_roots = vec![dir.clone(), PathBuf::from("/tmp")];
    cfg.hub_root = hub;
    (cfg, work)
}

#[test]
fn write_job_auto_acquires_and_releases_workspace_lease() {
    let (cfg, work) = temp_hub_config();
    let reg = Mutex::new(JobRegistry::new());
    let expected_key = crate::claims::workspace_resource_key(&work);

    let rec = spawn_job_in_registry(
        &reg,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "exec sleep 10".to_string()],
            cwd: work.clone(),
            stdin_data: Vec::new(),
            permission_mode: "workspace-write".to_string(),
            timeout_secs: 10,
            set_node_options: false,
            notify_config: None,
            lease_config: Some(cfg.clone()),
            email_notify: None,
        },
        2,
    )
    .expect("write job should acquire auto-lease");

    assert_eq!(
        rec.lease_resource_key.as_deref(),
        Some(expected_key.as_str())
    );
    let list_raw = crate::claims::claim_list(&cfg, &json!({})).unwrap();
    let list: Value = serde_json::from_str(&list_raw).unwrap();
    assert_eq!(list["active_count"], 1);
    assert_eq!(list["active"][0]["resource_key"], expected_key);
    assert_eq!(list["active"][0]["holder"], format!("dsh:{}", rec.id));

    rec.cancel_requested.store(true, Ordering::Relaxed);
    wait_until_terminal(&reg, &rec.id);
    // Auto-leases are released BEFORE update_state(), so the lease must
    // already be gone with zero polling as soon as terminal status is observed.
    let after_raw = crate::claims::claim_list(&cfg, &json!({})).unwrap();
    let after: Value = serde_json::from_str(&after_raw).unwrap();
    assert_eq!(
        after["active_count"], 0,
        "auto-lease must already be released when terminal status is observed"
    );

    let _ = std::fs::remove_dir_all(work.parent().unwrap());
}

#[test]
fn write_job_rejects_when_another_harness_holds_workspace_lease() {
    let (cfg, work) = temp_hub_config();
    let reg = Mutex::new(JobRegistry::new());
    let key = crate::claims::workspace_resource_key(&work);

    crate::claims::claim_acquire(
        &cfg,
        &json!({
            "resource_key": key,
            "holder": "opencode:session-1",
            "ttl_secs": 300,
            "ref": "manual-edit"
        }),
    )
    .unwrap();

    let err = spawn_job_in_registry(
        &reg,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "echo blocked".to_string()],
            cwd: work.clone(),
            stdin_data: Vec::new(),
            permission_mode: "workspace-write".to_string(),
            timeout_secs: 10,
            set_node_options: false,
            notify_config: None,
            lease_config: Some(cfg.clone()),
            email_notify: None,
        },
        2,
    )
    .err()
    .expect("write job must be rejected when another harness holds lease");
    assert!(
        err.contains("workspace lease conflict"),
        "unexpected error: {err}"
    );
    assert!(
        err.contains("opencode:session-1"),
        "unexpected error: {err}"
    );

    // Read-only job on the same directory must still succeed.
    let ro = spawn_job_in_registry(
        &reg,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "echo ro-ok".to_string()],
            cwd: work.clone(),
            stdin_data: Vec::new(),
            permission_mode: "read-only".to_string(),
            timeout_secs: 10,
            set_node_options: false,
            notify_config: None,
            lease_config: Some(cfg.clone()),
            email_notify: None,
        },
        2,
    )
    .expect("read-only job should not be blocked by write lease");
    assert!(ro.lease_resource_key.is_none());
    wait_until_terminal(&reg, &ro.id);

    let _ = std::fs::remove_dir_all(work.parent().unwrap());
}

#[test]
fn spawn_failure_releases_auto_lease() {
    let (cfg, work) = temp_hub_config();
    let reg = Mutex::new(JobRegistry::new());

    let err = spawn_job_in_registry(
        &reg,
        SpawnSpec {
            program: "/nonexistent/pc-bridge-no-such-program".to_string(),
            args: Vec::new(),
            cwd: work.clone(),
            stdin_data: Vec::new(),
            permission_mode: "workspace-write".to_string(),
            timeout_secs: 10,
            set_node_options: false,
            notify_config: None,
            lease_config: Some(cfg.clone()),
            email_notify: None,
        },
        2,
    )
    .err()
    .expect("spawn must fail");
    assert!(err.contains("failed to spawn"), "unexpected error: {err}");

    let list_raw = crate::claims::claim_list(&cfg, &json!({})).unwrap();
    let list: Value = serde_json::from_str(&list_raw).unwrap();
    assert_eq!(
        list["active_count"], 0,
        "auto-lease must be released on spawn failure"
    );

    let _ = std::fs::remove_dir_all(work.parent().unwrap());
}

fn wait_cleanup_done(record: &JobRecord) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !record.cleanup_done.load(Ordering::Acquire) {
        assert!(
            std::time::Instant::now() < deadline,
            "job cleanup did not finish"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn agy_consult_borrows_parent_lease_and_respects_agy_registry_cap() {
    let (cfg, work) = temp_hub_config();
    let key = crate::claims::workspace_resource_key(&work);
    let parent_holder = "dsh:parent-consult-test";
    assert!(crate::claims::acquire_auto_lease(&cfg, &key, parent_holder, 300, "test").unwrap());
    let agy_reg = Mutex::new(JobRegistry::new());
    let make_spec = || SpawnSpec {
        program: "/bin/sh".to_string(),
        args: vec!["-c".to_string(), "exec sleep 10".to_string()],
        cwd: work.clone(),
        stdin_data: Vec::new(),
        permission_mode: "workspace-write".to_string(),
        timeout_secs: 30,
        set_node_options: false,
        notify_config: None,
        lease_config: Some(cfg.clone()),
        email_notify: None,
    };

    let err = spawn_agy_consult_job(
        &agy_reg,
        make_spec(),
        1,
        "dsh:missing-parent".to_string(),
        "agy_consult (test)".to_string(),
    )
    .err()
    .expect("missing parent lease must be rejected");
    assert!(
        err.contains("parent workspace lease is no longer held"),
        "unexpected error: {err}"
    );

    let rec = spawn_agy_consult_job(
        &agy_reg,
        make_spec(),
        1,
        parent_holder.to_string(),
        "agy_consult (test)".to_string(),
    )
    .expect("consult with parent lease should spawn");
    assert_eq!(rec.lease_resource_key.as_deref(), Some(key.as_str()));

    let cap_err = spawn_agy_consult_job(
        &agy_reg,
        make_spec(),
        1,
        parent_holder.to_string(),
        "agy_consult (test)".to_string(),
    )
    .err()
    .expect("agy concurrency cap must include consults");
    assert!(
        cap_err.contains("too many concurrent"),
        "unexpected error: {cap_err}"
    );

    let list: Value =
        serde_json::from_str(&crate::claims::claim_list(&cfg, &json!({})).unwrap()).unwrap();
    assert_eq!(list["active_count"], 1);
    assert_eq!(list["active"][0]["holder"], parent_holder);

    let _ = shutdown_jobs_in_registry(&agy_reg, Duration::from_secs(2));
    wait_cleanup_done(&rec);
    let list_after: Value =
        serde_json::from_str(&crate::claims::claim_list(&cfg, &json!({})).unwrap()).unwrap();
    assert_eq!(
        list_after["active"][0]["holder"], parent_holder,
        "consult must not release the borrowed parent lease"
    );

    crate::claims::release_auto_lease(&cfg, &key, parent_holder);
    let _ = std::fs::remove_dir_all(work.parent().unwrap());
}

#[cfg(target_os = "linux")]
#[test]
fn agy_consult_job_reaps_process_group_on_normal_exit() {
    let (cfg, work) = temp_hub_config();
    let key = crate::claims::workspace_resource_key(&work);
    let parent_holder = "dsh:parent-consult-reap";
    assert!(crate::claims::acquire_auto_lease(&cfg, &key, parent_holder, 300, "test").unwrap());
    let pidfile = work.join("consult-grandchild.pid");
    let script = format!(
        "trap '' TERM; sleep 30 & echo $! > {}; exit 0",
        pidfile.display()
    );
    let agy_reg = Mutex::new(JobRegistry::new());
    let rec = spawn_agy_consult_job(
        &agy_reg,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), script],
            cwd: work.clone(),
            stdin_data: Vec::new(),
            permission_mode: "workspace-write".to_string(),
            timeout_secs: 10,
            set_node_options: false,
            notify_config: None,
            lease_config: Some(cfg.clone()),
            email_notify: None,
        },
        2,
        parent_holder.to_string(),
        "agy_consult (test)".to_string(),
    )
    .expect("consult with parent lease should spawn");

    wait_cleanup_done(&rec);
    assert_eq!(rec.state.lock().unwrap().status, JobStatus::Completed);
    let pid: u32 = std::fs::read_to_string(&pidfile)
        .expect("grandchild pid file")
        .trim()
        .parse()
        .expect("grandchild pid");
    assert!(
        wait_pid_dead(pid, Duration::from_secs(2)),
        "consult grandchild {pid} survived normal leader exit"
    );

    crate::claims::release_auto_lease(&cfg, &key, parent_holder);
    let _ = std::fs::remove_dir_all(work.parent().unwrap());
}

#[test]
fn write_job_detects_conflict_and_acquires_lease_for_add_dirs() {
    let (cfg, work) = temp_hub_config();
    let extra = work.parent().unwrap().join("extra-repo");
    let other = work.parent().unwrap().join("other-repo");
    std::fs::create_dir_all(&extra).unwrap();
    std::fs::create_dir_all(&other).unwrap();

    let reg = Mutex::new(JobRegistry::new());
    let expected_work_key = crate::claims::workspace_resource_key(&work);
    let expected_extra_key = crate::claims::workspace_resource_key(&extra);
    assert_ne!(expected_work_key, expected_extra_key);

    let rec = spawn_job_in_registry(
        &reg,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec![
                "-c".to_string(),
                "exec sleep 10".to_string(),
                "--".to_string(),
                "--add-dir".to_string(),
                extra.display().to_string(),
            ],
            cwd: work.clone(),
            stdin_data: Vec::new(),
            permission_mode: "workspace-write".to_string(),
            timeout_secs: 10,
            set_node_options: false,
            notify_config: None,
            lease_config: Some(cfg.clone()),
            email_notify: None,
        },
        3,
    )
    .expect("write job with add_dirs should start");

    // Both cwd and add_dir should have active auto-leases.
    let list_raw = crate::claims::claim_list(&cfg, &json!({})).unwrap();
    let list: Value = serde_json::from_str(&list_raw).unwrap();
    assert_eq!(list["active_count"], 2);
    let keys: Vec<&str> = list["active"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["resource_key"].as_str())
        .collect();
    assert!(keys.contains(&expected_work_key.as_str()));
    assert!(keys.contains(&expected_extra_key.as_str()));

    // Another write job targeting `extra` as its cwd must conflict.
    let err1 = spawn_job_in_registry(
        &reg,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "echo blocked".to_string()],
            cwd: extra.clone(),
            stdin_data: Vec::new(),
            permission_mode: "workspace-write".to_string(),
            timeout_secs: 10,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
            email_notify: None,
        },
        3,
    )
    .err()
    .expect("write job whose cwd overlaps active job add_dir must fail");
    assert!(err1.contains("workspace write conflict"), "got {err1}");

    // Another write job targeting `other` with `--add-dir <work>` must conflict.
    let err2 = spawn_job_in_registry(
        &reg,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec![
                "-c".to_string(),
                "echo blocked".to_string(),
                "--".to_string(),
                "--add-dir".to_string(),
                work.display().to_string(),
            ],
            cwd: other.clone(),
            stdin_data: Vec::new(),
            permission_mode: "workspace-write".to_string(),
            timeout_secs: 10,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
            email_notify: None,
        },
        3,
    )
    .err()
    .expect("write job whose add_dir overlaps active job cwd must fail");
    assert!(err2.contains("workspace write conflict"), "got {err2}");

    rec.cancel_requested.store(true, Ordering::Relaxed);
    wait_until_terminal(&reg, &rec.id);
    let after_raw = crate::claims::claim_list(&cfg, &json!({})).unwrap();
    let after: Value = serde_json::from_str(&after_raw).unwrap();
    assert_eq!(
        after["active_count"], 0,
        "auto-leases for cwd and add_dir must already be released on terminal status"
    );

    let _ = std::fs::remove_dir_all(work.parent().unwrap());
}

#[test]
fn test_validate_agy_model_allowlist() {
    assert_eq!(
        validate_agy_model("gemini-4-neon-medium").unwrap(),
        "gemini-4-neon-medium"
    );
    assert_eq!(
        validate_agy_model("  claude-opus-5-5-high  ").unwrap(),
        "claude-opus-5-5-high"
    );
    assert_eq!(
        validate_agy_model("claude-sonnet-5-5-medium").unwrap(),
        "claude-sonnet-5-5-medium"
    );
    assert!(validate_agy_model("").is_err());
    assert!(validate_agy_model("claude-sonnet-5-5-").is_err());
    assert!(validate_agy_model("claude-sonnet-5-5-high;rm -rf /").is_err());
    assert!(validate_agy_model("gpt-4o").is_err());
    assert_eq!(
        validate_agy_model("gemini-4-neon-high").unwrap(),
        "gemini-4-neon-high"
    );
    assert_eq!(
        validate_agy_model("gemini-4-neon-xhigh").unwrap(),
        "gemini-4-neon-xhigh"
    );
    assert_eq!(
        validate_agy_model("gemini-4-neon-low").unwrap(),
        "gemini-4-neon-low"
    );
    assert_eq!(
        validate_agy_model("gemini-4-carbon-medium").unwrap(),
        "gemini-4-carbon-medium"
    );
    assert_eq!(
        validate_agy_model("gemini-4-carbon-high").unwrap(),
        "gemini-4-carbon-high"
    );
    assert_eq!(
        validate_agy_model("gemini-4-carbon-low").unwrap(),
        "gemini-4-carbon-low"
    );
    assert!(validate_agy_model("gemini-4-carbon-").is_err());
    assert!(validate_agy_model("gemini-4-carbon-ultra").is_err());
    assert!(validate_agy_model("gemini-4-neon-high;rm -rf /").is_err());
}

#[test]
fn test_agy_args_keep_prompt_out_of_argv_and_feed_stdin() {
    let prompt = "sensitive prompt with --add-dir token";
    let (args, stdin) = agy_args_and_stdin(prompt, "gemini-4-neon-medium");

    assert_eq!(args, vec!["--model", "gemini-4-neon-medium"]);
    assert!(!args.iter().any(|arg| arg.contains(prompt)));
    assert!(!args.iter().any(|arg| arg == "-p" || arg == "--print"));
    assert_eq!(stdin, prompt.as_bytes());
}

#[test]
fn test_agy_run_start_rejects_disabled_outside_cwd_and_bad_model() {
    let disabled_cfg = Config {
        allow_actions: true,
        allow_agy_auto: false,
        ..Config::test_default()
    };
    let err = agy_run_start(&json!({ "prompt": "hi" }), &disabled_cfg).unwrap_err();
    assert_eq!(err, AGY_AUTO_DISABLED_ERROR);

    let enabled_cfg = Config {
        allow_actions: true,
        allow_agy_auto: true,
        ..Config::test_default()
    };
    let bad_model = agy_run_start(
        &json!({ "prompt": "hi", "model": "not-allowed-model" }),
        &enabled_cfg,
    )
    .unwrap_err();
    assert!(bad_model.contains("allowlist"), "err={bad_model}");

    let outside_cwd =
        agy_run_start(&json!({ "prompt": "hi", "cwd": "/etc" }), &enabled_cfg).unwrap_err();
    assert!(
        outside_cwd.to_ascii_lowercase().contains("allowed")
            || outside_cwd.to_ascii_lowercase().contains("root")
            || outside_cwd.to_ascii_lowercase().contains("sensitive"),
        "err={outside_cwd}"
    );
}

#[test]
fn test_agy_registry_enforces_configurable_concurrency_cap() {
    assert_eq!(MAX_CONCURRENT_AGY_JOBS, 10);
    let registry = Mutex::new(JobRegistry::new());
    let base = std::env::temp_dir().join(format!("pc-bridge-agy-cap-{}", std::process::id()));
    let dir1 = base.join("repo1");
    let dir2 = base.join("repo2");
    let dir3 = base.join("repo3");
    let _ = std::fs::create_dir_all(&dir1);
    let _ = std::fs::create_dir_all(&dir2);
    let _ = std::fs::create_dir_all(&dir3);

    let first = spawn_job_in_registry_with_meta(
        &registry,
        SpawnSpec {
            program: "sh".to_string(),
            args: vec!["-c".to_string(), "sleep 5".to_string()],
            cwd: dir1,
            stdin_data: Vec::new(),
            permission_mode: PermissionMode::DEFAULT.as_str().to_string(),
            timeout_secs: 30,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
            email_notify: None,
        },
        2,
        "agy",
        Some("first agy job".to_string()),
        Some("agy_run_start (gemini-4-neon-medium)".to_string()),
    )
    .expect("first agy job should start");
    assert!(first.id.starts_with("agy-"), "id={}", first.id);

    let second = spawn_job_in_registry_with_meta(
        &registry,
        SpawnSpec {
            program: "sh".to_string(),
            args: vec!["-c".to_string(), "sleep 5".to_string()],
            cwd: dir2,
            stdin_data: Vec::new(),
            permission_mode: PermissionMode::DEFAULT.as_str().to_string(),
            timeout_secs: 30,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
            email_notify: None,
        },
        2,
        "agy",
        Some("second agy job".to_string()),
        Some("agy_run_start (gemini-4-neon-medium)".to_string()),
    )
    .expect("second agy job should start within cap 2");
    assert!(second.id.starts_with("agy-"), "id={}", second.id);

    let third_res = spawn_job_in_registry_with_meta(
        &registry,
        SpawnSpec {
            program: "sh".to_string(),
            args: vec!["-c".to_string(), "sleep 5".to_string()],
            cwd: dir3,
            stdin_data: Vec::new(),
            permission_mode: PermissionMode::DEFAULT.as_str().to_string(),
            timeout_secs: 30,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
            email_notify: None,
        },
        2,
        "agy",
        Some("third agy job".to_string()),
        Some("agy_run_start (gemini-4-neon-medium)".to_string()),
    );
    let third_err = match third_res {
        Ok(_) => panic!("expected third agy job to be rejected by concurrency cap 2"),
        Err(e) => e,
    };
    assert!(
        third_err.contains("max 2"),
        "expected concurrency cap error, got: {third_err}"
    );

    let _ = dsh_run_cancel_in_registry(&registry, &json!({ "job_id": first.id }));
    let _ = dsh_run_cancel_in_registry(&registry, &json!({ "job_id": second.id }));
    let _ = shutdown_jobs_in_registry(&registry, Duration::from_secs(2));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_agy_prompt_add_dir_token_is_not_parsed_as_add_dir() {
    let registry = Mutex::new(JobRegistry::new());
    let job = spawn_job_in_registry_with_meta(
        &registry,
        SpawnSpec {
            program: "sh".to_string(),
            args: vec![
                "-p".to_string(),
                "--add-dir".to_string(),
                "--model".to_string(),
                "gemini-4-neon-medium".to_string(),
            ],
            cwd: std::env::temp_dir(),
            stdin_data: Vec::new(),
            permission_mode: PermissionMode::ReadOnly.as_str().to_string(),
            timeout_secs: 30,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
            email_notify: None,
        },
        MAX_CONCURRENT_AGY_JOBS,
        "agy",
        Some("--add-dir".to_string()),
        Some("agy_run_start (gemini-4-neon-medium)".to_string()),
    )
    .expect("agy job should spawn");
    assert!(
        job.add_dirs.is_empty(),
        "agy prompt '--add-dir' must not be parsed as add_dir: {:?}",
        job.add_dirs
    );
    let _ = shutdown_jobs_in_registry(&registry, Duration::from_secs(2));
}

#[test]
fn test_validate_dsh_model_allowlist() {
    for allowed in ALLOWED_DSH_MODELS {
        let (provider, model) = validate_dsh_model(allowed).unwrap();
        assert!(!provider.is_empty() && !model.is_empty());
    }
    assert_eq!(
        validate_dsh_model("  opencode-go/beam-contributor  ").unwrap(),
        ("opencode-go", "beam-contributor")
    );
    assert_eq!(
        validate_dsh_model("opencode-go-responses/iceman-contributor-free").unwrap(),
        ("opencode-go-responses", "iceman-contributor-free")
    );
    assert!(validate_dsh_model("").is_err());
    assert!(validate_dsh_model("console-openrouter/google/gemma-4-31b-it:free").is_err());
    assert!(validate_dsh_model("opencode-go/hy4-flash").is_err());
    assert!(validate_dsh_model("opencode-go-responses/muse-ember-1.1-free").is_err());
    assert!(validate_dsh_model("opencode-go/deepseek-v4.1-flash;rm -rf /").is_err());
    assert!(validate_dsh_model("unknown/model").is_err());
}

#[test]
fn test_write_dsh_model_patch_format_and_cleanup() {
    let guard = write_dsh_model_patch("opencode-go-responses", "subq-savant-1.4-free").unwrap();
    let path = guard.path().to_path_buf();
    let content = std::fs::read_to_string(&path).unwrap();
    assert!(content.starts_with("- "));
    let parsed: Value = serde_json::from_str(content.trim_start_matches("- ").trim()).unwrap();
    assert_eq!(parsed["id"], "agent-default-model");
    assert_eq!(parsed["config"]["provider"], "opencode-go-responses");
    assert_eq!(parsed["config"]["model"], "subq-savant-1.4-free");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    drop(guard);
    assert!(!path.exists());
}

#[test]
fn test_dsh_run_start_rejects_disallowed_model() {
    let cfg = Config {
        allow_actions: true,
        ..Config::test_default()
    };
    // TMPDIR は環境依存（例: ~/.cache/tmp）で allowed root の外になり得るため、
    // cwd は検証対象の allowed root 自身から取る。
    let cwd = cfg.allowed_roots[0].display().to_string();
    let err = dsh_run_start(
        &json!({
            "prompt": "hi",
            "cwd": cwd,
            "model": "opencode-go/hy4-flash"
        }),
        &cfg,
    )
    .unwrap_err();
    assert!(err.contains("not in DSH catalog"), "got {err}");
}

#[test]
fn test_in_flight_spawn_reservation_blocks_overlapping_cwd_and_add_dirs() {
    let reg = Mutex::new(JobRegistry::new());
    let base = env::temp_dir().join(format!("pc-bridge-inflight-spawn-{}", std::process::id()));
    let sub = base.join("sub");
    let extra = env::temp_dir().join(format!("pc-bridge-inflight-extra-{}", std::process::id()));
    let unrelated =
        env::temp_dir().join(format!("pc-bridge-inflight-other-{}", std::process::id()));
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::create_dir_all(&extra).unwrap();
    std::fs::create_dir_all(&unrelated).unwrap();

    // Hold a Phase-1 reservation simulating an in-flight spawn with cwd + add_dir.
    let reservation = reserve_slot(&reg, 4, &[base.clone(), extra.clone()])
        .expect("initial reservation must succeed");

    let err_cwd = reserve_slot(&reg, 4, std::slice::from_ref(&sub))
        .err()
        .expect("overlapping sub-cwd must conflict with in-flight spawn");
    assert!(err_cwd.contains("in-flight-spawn"), "got {err_cwd}");

    let err_add_dir = reserve_slot(&reg, 4, &[unrelated.clone(), extra.clone()])
        .err()
        .expect("overlapping add_dir must conflict with in-flight spawn");
    assert!(err_add_dir.contains("in-flight-spawn"), "got {err_add_dir}");

    // Unrelated directory must still be reservable concurrently.
    let ok_other = reserve_slot(&reg, 4, std::slice::from_ref(&unrelated))
        .expect("non-overlapping directory must not conflict");
    drop(ok_other);

    // Once the in-flight reservation drops, the same paths can be reserved again.
    drop(reservation);
    let after = reserve_slot(&reg, 4, &[base.clone(), extra.clone()])
        .expect("reservation after drop must succeed");
    drop(after);

    let _ = std::fs::remove_dir_all(&base);
    let _ = std::fs::remove_dir_all(&extra);
    let _ = std::fs::remove_dir_all(&unrelated);
}
