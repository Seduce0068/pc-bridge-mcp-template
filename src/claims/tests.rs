use super::store::{
    ClaimRecord, ClaimStore, MAX_ACTIVE_CLAIMS, MAX_COMPLETED_HISTORY, MAX_STORE_BYTES, load_store,
    lock_file_path, save_store, sweep_stale_tmp,
};
use super::*;
use crate::security::home_dir;
use std::fs::OpenOptions;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_config(allow_actions: bool) -> (Config, PathBuf) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = home_dir()
        .expect("home")
        .join(".cache")
        .join(format!("pc-bridge-claims-test-{nanos}-{unique}"));
    fs::create_dir_all(root.join("state")).expect("mkdir state");
    let cfg = Config {
        allow_actions,
        hub_root: root.clone(),
        dsh_models_file: root.join("dsh-models.json"),
        dsh_model_health_file: root.join("dsh-model-health.json"),
        ..Config::test_default()
    };
    (cfg, root)
}

#[test]
fn test_acquire_conflict_reenter_and_expiry() {
    let (cfg, root) = temp_config(true);

    let r1: Value = serde_json::from_str(
        &claim_acquire_at(
            &cfg,
            &json!({
                "resource_key": "issue:agents#42",
                "holder": "gemini:s1",
                "ttl_secs": 300,
                "ref": "https://github.com/<owner>/agents-template/pull/42"
            }),
            1000,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(r1["status"], "acquired");
    assert_eq!(r1["reentered"], false);
    assert_eq!(r1["claim"]["expires_at_unix_secs"], 1300);

    let err = claim_acquire_at(
        &cfg,
        &json!({
            "resource_key": "issue:agents#42",
            "holder": "dsh:job-1",
            "ttl_secs": 300
        }),
        1100,
    )
    .unwrap_err();
    assert!(err.contains("claim conflict"));
    assert!(err.contains("gemini:s1"));
    let v: Value = serde_json::from_str(&err).unwrap();
    assert_eq!(v["error_code"], "conflict");
    assert_eq!(v["claim"]["holder"], "gemini:s1");
    assert_eq!(v["remaining_secs"], 200);

    let r2: Value = serde_json::from_str(
        &claim_acquire_at(
            &cfg,
            &json!({
                "resource_key": "issue:agents#42",
                "holder": "gemini:s1",
                "ttl_secs": 600
            }),
            1100,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(r2["status"], "acquired");
    assert_eq!(r2["reentered"], true);
    assert_eq!(r2["claim"]["expires_at_unix_secs"], 1700);

    let r3: Value = serde_json::from_str(
        &claim_acquire_at(
            &cfg,
            &json!({
                "resource_key": "issue:agents#42",
                "holder": "dsh:job-1",
                "ttl_secs": 300
            }),
            1701,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(r3["status"], "acquired");
    assert_eq!(r3["claim"]["holder"], "dsh:job-1");

    let _ = fs::remove_dir_all(root);
}

#[test]
fn test_reacquire_inherits_omitted_fields() {
    let (cfg, root) = temp_config(true);
    claim_acquire_at(
        &cfg,
        &json!({
            "resource_key": "issue:inherit#1",
            "holder": "dsh:job-1",
            "ttl_secs": 300,
            "idempotency_key": "inherit-v1",
            "base_sha": "abcdef0123456789",
            "ref": "https://github.com/<owner>/agents-template/pull/1"
        }),
        7000,
    )
    .unwrap();
    let again: Value = serde_json::from_str(
        &claim_acquire_at(
            &cfg,
            &json!({
                "resource_key": "issue:inherit#1",
                "holder": "dsh:job-1",
                "ttl_secs": 600
            }),
            7100,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(again["reentered"], true);
    assert_eq!(again["claim"]["idempotency_key"], "inherit-v1");
    assert_eq!(again["claim"]["base_sha"], "abcdef0123456789");
    assert_eq!(
        again["claim"]["ref"],
        "https://github.com/<owner>/agents-template/pull/1"
    );
    assert_eq!(again["claim"]["expires_at_unix_secs"], 7700);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn test_release_records_idempotency_and_prevents_rerun() {
    let (cfg, root) = temp_config(true);

    claim_acquire_at(
        &cfg,
        &json!({
            "resource_key": "prompt:lock-design",
            "holder": "dsh:job-9",
            "idempotency_key": "lock-design-v1"
        }),
        2000,
    )
    .unwrap();

    let rel: Value = serde_json::from_str(
        &claim_release_at(
            &cfg,
            &json!({
                "resource_key": "prompt:lock-design",
                "holder": "dsh:job-9",
                "outcome": "completed",
                "result_ref": "https://github.com/<owner>/agents-template/pull/33",
                "result_sha": "2025050"
            }),
            2100,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(rel["status"], "released");
    assert_eq!(rel["forced"], false);
    assert!(rel["released_by"].is_null());
    assert_eq!(rel["completed"]["idempotency_key"], "lock-design-v1");
    assert_eq!(rel["completed"]["outcome"], "completed");
    assert!(rel["tombstone"].is_null());

    let rerun: Value = serde_json::from_str(
        &claim_acquire_at(
            &cfg,
            &json!({
                "resource_key": "prompt:lock-design",
                "holder": "opencode",
                "idempotency_key": "lock-design-v1"
            }),
            2200,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(rerun["status"], "already_completed");
    assert_eq!(rerun["completed"]["result_sha"], "2025050");

    let listed: Value =
        serde_json::from_str(&claim_list_at(&cfg, &json!({ "prefix": "prompt:" }), 2200).unwrap())
            .unwrap();
    assert_eq!(listed["active_count"], 0);
    assert_eq!(listed["completed"].as_array().unwrap().len(), 1);

    let _ = fs::remove_dir_all(root);
}

#[test]
fn test_renew_force_release_tombstone_and_forbidden_rejection() {
    let (cfg, root) = temp_config(true);

    claim_acquire_at(
        &cfg,
        &json!({
            "resource_key": "pr-review:pc-bridge-mcp#23",
            "holder": "dsh:job-1",
            "ttl_secs": 300,
            "idempotency_key": "review-r1"
        }),
        3000,
    )
    .unwrap();

    let err = claim_renew_at(
        &cfg,
        &json!({
            "resource_key": "pr-review:pc-bridge-mcp#23",
            "holder": "opencode",
            "ttl_secs": 300
        }),
        3100,
    )
    .unwrap_err();
    assert!(err.contains("renew denied"));
    let v: Value = serde_json::from_str(&err).unwrap();
    assert_eq!(v["error_code"], "denied");
    assert!(v["claim"]["holder"].is_string());
    assert!(v["remaining_secs"].is_number());

    let renewed: Value = serde_json::from_str(
        &claim_renew_at(
            &cfg,
            &json!({
                "resource_key": "pr-review:pc-bridge-mcp#23",
                "holder": "dsh:job-1",
                "ttl_secs": 600
            }),
            3100,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(renewed["claim"]["expires_at_unix_secs"], 3700);

    let err = claim_release_at(
        &cfg,
        &json!({
            "resource_key": "pr-review:pc-bridge-mcp#23",
            "holder": "gemini:s2"
        }),
        3200,
    )
    .unwrap_err();
    assert!(err.contains("release denied"));
    let v: Value = serde_json::from_str(&err).unwrap();
    assert_eq!(v["error_code"], "denied");
    assert!(v["claim"]["holder"].is_string());

    let forced: Value = serde_json::from_str(
        &claim_release_at(
            &cfg,
            &json!({
                "resource_key": "pr-review:pc-bridge-mcp#23",
                "holder": "gemini:s2",
                "outcome": "aborted",
                "force": true
            }),
            3200,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(forced["status"], "released");
    assert_eq!(forced["forced"], true);
    assert_eq!(forced["released_by"], "gemini:s2");
    assert!(forced["completed"].is_null());
    assert_eq!(forced["tombstone"]["outcome"], "aborted");
    assert_eq!(forced["tombstone"]["holder"], "dsh:job-1");
    assert_eq!(forced["tombstone"]["forced"], true);
    assert_eq!(forced["tombstone"]["released_by"], "gemini:s2");

    // Aborted tombstone is persisted in history for audit, but must NOT trigger already_completed.
    let listed: Value =
        serde_json::from_str(&claim_list_at(&cfg, &json!({}), 3250).unwrap()).unwrap();
    assert_eq!(listed["completed_count"], 1);
    assert_eq!(listed["completed"][0]["outcome"], "aborted");
    assert_eq!(listed["completed"][0]["released_by"], "gemini:s2");

    let retried: Value = serde_json::from_str(
        &claim_acquire_at(
            &cfg,
            &json!({
                "resource_key": "pr-review:pc-bridge-mcp#23",
                "holder": "agy:s3",
                "idempotency_key": "review-r1"
            }),
            3260,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        retried["status"], "acquired",
        "aborted tombstone must allow re-acquire with same idempotency_key"
    );

    let err = claim_acquire_at(
        &cfg,
        &json!({
            "resource_key": "issue:agents#99",
            "holder": "dsh",
            "worktree": "/home/secretuser/work"
        }),
        3300,
    )
    .unwrap_err();
    assert!(err.contains("forbidden"));

    let _ = fs::remove_dir_all(root);
}

#[test]
fn test_read_only_mode_allows_list_and_blocks_mutations() {
    let (cfg, root) = temp_config(false);
    let listed: Value =
        serde_json::from_str(&claim_list_at(&cfg, &json!({}), 1000).unwrap()).unwrap();
    assert_eq!(listed["active_count"], 0);

    let err = claim_acquire_at(
        &cfg,
        &json!({ "resource_key": "issue:agents#1", "holder": "dsh" }),
        1000,
    )
    .unwrap_err();
    assert!(err.contains("action disabled"));

    let _ = fs::remove_dir_all(root);
}

#[test]
fn workspace_resource_key_normalizes_and_sanitizes() {
    let k1 = workspace_resource_key(Path::new("/home/user/work/pc-bridge-mcp"));
    assert!(k1.starts_with("cwd:pc-bridge-mcp#"), "got {k1}");
    assert!(validate_resource_key(&k1).is_ok());

    let k2 = workspace_resource_key(Path::new("/home/user/other/pc-bridge-mcp"));
    assert!(k2.starts_with("cwd:pc-bridge-mcp#"), "got {k2}");
    assert_ne!(k1, k2, "distinct paths with same basename must not collide");

    let k_space = workspace_resource_key(Path::new("/tmp/Policy_Discussion Casual"));
    assert!(
        k_space.starts_with("cwd:policy_discussion-casual#"),
        "got {k_space}"
    );
    assert!(validate_resource_key(&k_space).is_ok());

    let k_root = workspace_resource_key(Path::new("/"));
    assert!(k_root.starts_with("cwd:workspace#"), "got {k_root}");
    assert!(validate_resource_key(&k_root).is_ok());

    let k_weird = workspace_resource_key(Path::new("/tmp/..weird.."));
    assert!(validate_resource_key(&k_weird).is_ok());
    assert!(!contains_forbidden(&k1));
}

#[cfg(unix)]
#[test]
fn claims_store_writes_0600_leaves_no_tmp_and_rejects_symlink() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let (cfg, root) = temp_config(true);

    claim_acquire_at(
        &cfg,
        &json!({
            "resource_key": "issue:test#1",
            "holder": "gemini:s1",
            "ttl_secs": 300
        }),
        4000,
    )
    .unwrap();

    let state_dir = root.join("state");
    let store_path = state_dir.join("claims.json");
    let lock_path = lock_file_path(&store_path).unwrap();
    let mode = fs::metadata(&store_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "claims.json must have 0600 permissions");
    let lock_mode = fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(lock_mode, 0o600, ".claims.lock must have 0600 permissions");
    let leftovers: Vec<_> = fs::read_dir(&state_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "no temp files should remain");

    fs::remove_file(&store_path).unwrap();
    let target = root.join("outside.txt");
    fs::write(&target, "keep").unwrap();
    symlink(&target, &store_path).unwrap();

    let err = claim_list_at(&cfg, &json!({}), 4100).unwrap_err();
    assert!(err.contains("symlink"), "err={err}");
    let err = claim_acquire_at(
        &cfg,
        &json!({ "resource_key": "issue:test#2", "holder": "gemini:s1" }),
        4100,
    )
    .unwrap_err();
    assert!(err.contains("symlink"), "err={err}");
    assert_eq!(fs::read_to_string(&target).unwrap(), "keep");

    // Lock file symlink must also be rejected.
    fs::remove_file(&store_path).unwrap();
    fs::remove_file(&lock_path).unwrap();
    symlink(&target, &lock_path).unwrap();
    let err = claim_acquire_at(
        &cfg,
        &json!({ "resource_key": "issue:test#3", "holder": "gemini:s1" }),
        4100,
    )
    .unwrap_err();
    assert!(err.contains("symlink"), "err={err}");

    let _ = fs::remove_dir_all(root);
}

#[test]
fn load_store_rejects_oversized_and_non_regular_file() {
    let (_cfg, root) = temp_config(true);
    let state_dir = root.join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let oversized = state_dir.join("oversized.json");
    fs::write(&oversized, vec![b' '; (MAX_STORE_BYTES as usize) + 32]).unwrap();
    let err = load_store(&oversized).unwrap_err();
    assert!(err.contains("exceeds"), "err={err}");

    let err_dir = load_store(&state_dir).unwrap_err();
    assert!(err_dir.contains("not a regular file"), "err_dir={err_dir}");

    let _ = fs::remove_dir_all(root);
}

#[test]
fn save_store_rejects_oversized_payload() {
    let (_cfg, root) = temp_config(true);
    let path = root.join("state").join("claims.json");
    let mut store = ClaimStore::default();
    let big_ref = "x".repeat(4000);
    for i in 0..160 {
        let key = format!("issue:big#{i}");
        store.active.insert(
            key.clone(),
            ClaimRecord {
                resource_key: key,
                holder: "dsh".to_string(),
                acquired_at_unix_secs: 1000,
                expires_at_unix_secs: 9000,
                idempotency_key: None,
                base_sha: None,
                worktree: None,
                reference: Some(big_ref.clone()),
                ancestor_hashes: Vec::new(),
            },
        );
    }
    let err = save_store(&path, &store).unwrap_err();
    assert!(err.contains("exceeds"), "err={err}");
    assert!(!path.exists(), "oversized store must not be written");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn load_store_rejects_corrupt_and_version_mismatch() {
    let (_cfg, root) = temp_config(true);
    let state_dir = root.join("state");
    let path = state_dir.join("claims.json");

    fs::write(&path, "{not json").unwrap();
    assert!(
        load_store(&path)
            .unwrap_err()
            .contains("invalid claims store json")
    );

    fs::write(&path, r#"{"active":{},"completed":[]}"#).unwrap();
    assert!(load_store(&path).unwrap_err().contains("missing version"));

    fs::write(&path, r#"{"version":2,"active":{},"completed":[]}"#).unwrap();
    assert!(load_store(&path).unwrap_err().contains("unsupported"));

    fs::write(
        &path,
        r#"{"version":1,"active":{},"completed":[{"bad":true}]}"#,
    )
    .unwrap();
    assert!(load_store(&path).unwrap_err().contains("invalid completed"));

    // Wrong JSON type for optional field must fail closed.
    fs::write(
        &path,
        r#"{"version":1,"active":{},"completed":[{"resource_key":"issue:a#1","holder":"dsh","completed_at_unix_secs":1,"idempotency_key":123}]}"#,
    )
    .unwrap();
    assert!(
        load_store(&path)
            .unwrap_err()
            .contains("must be a string or null")
    );

    // Invalid outcome must fail closed.
    fs::write(
        &path,
        r#"{"version":1,"active":{},"completed":[{"resource_key":"issue:a#1","holder":"dsh","completed_at_unix_secs":1,"outcome":"unknown"}]}"#,
    )
    .unwrap();
    assert!(load_store(&path).unwrap_err().contains("invalid outcome"));

    // Legacy v1 completed record without outcome/forced/released_by must load cleanly.
    fs::write(
        &path,
        r#"{"version":1,"active":{},"completed":[{"resource_key":"issue:a#1","idempotency_key":"k1","holder":"dsh","completed_at_unix_secs":1,"result_ref":null,"result_sha":null}]}"#,
    )
    .unwrap();
    let legacy = load_store(&path).unwrap();
    assert_eq!(legacy.completed.len(), 1);
    assert_eq!(legacy.completed[0].outcome, "completed");
    assert!(!legacy.completed[0].forced);
    assert!(legacy.completed[0].released_by.is_none());

    let rec = json!({
        "resource_key": "issue:other#1",
        "holder": "dsh",
        "acquired_at_unix_secs": 1,
        "expires_at_unix_secs": 2,
        "idempotency_key": null,
        "base_sha": null,
        "worktree": null,
        "ref": null,
    });
    fs::write(
        &path,
        json!({"version":1,"active":{"issue:test#1":rec},"completed":[]}).to_string(),
    )
    .unwrap();
    assert!(load_store(&path).unwrap_err().contains("key mismatch"));

    fs::write(&path, r#"{"version":1,"active":{},"completed":[]}"#).unwrap();
    assert_eq!(load_store(&path).unwrap().active.len(), 0);

    let _ = fs::remove_dir_all(root);
}

#[test]
fn idempotency_is_scoped_per_resource() {
    let (cfg, root) = temp_config(true);
    claim_acquire_at(
        &cfg,
        &json!({"resource_key":"prompt:a","holder":"dsh","idempotency_key":"same"}),
        5000,
    )
    .unwrap();
    claim_release_at(
        &cfg,
        &json!({"resource_key":"prompt:a","holder":"dsh"}),
        5100,
    )
    .unwrap();
    let out: Value = serde_json::from_str(
        &claim_acquire_at(
            &cfg,
            &json!({"resource_key":"prompt:b","holder":"dsh","idempotency_key":"same"}),
            5200,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(out["status"], "acquired");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn active_claim_limit_and_history_cap_are_enforced() {
    let (cfg, root) = temp_config(true);
    let path = root.join("state").join("claims.json");
    let mut store = ClaimStore::default();
    for i in 0..MAX_ACTIVE_CLAIMS {
        let key = format!("issue:test#{i}");
        store.active.insert(
            key.clone(),
            ClaimRecord {
                resource_key: key,
                holder: "dsh".to_string(),
                acquired_at_unix_secs: 1000,
                expires_at_unix_secs: 9000,
                idempotency_key: None,
                base_sha: None,
                worktree: None,
                reference: None,
                ancestor_hashes: Vec::new(),
            },
        );
    }
    for i in 0..(MAX_COMPLETED_HISTORY + 15) {
        store.push_history(CompletedRecord {
            resource_key: format!("prompt:hist#{i}"),
            idempotency_key: Some(format!("idem-{i}")),
            holder: "dsh".to_string(),
            outcome: "completed".to_string(),
            forced: false,
            released_by: None,
            completed_at_unix_secs: 1000 + i as u64,
            result_ref: None,
            result_sha: None,
        });
    }
    assert_eq!(store.completed.len(), MAX_COMPLETED_HISTORY);
    assert_eq!(store.completed[0].resource_key, "prompt:hist#15");
    save_store(&path, &store).unwrap();

    let err = claim_acquire_at(
        &cfg,
        &json!({"resource_key":"issue:test#new","holder":"dsh"}),
        1500,
    )
    .unwrap_err();
    assert!(err.contains("too_many_active"), "err={err}");

    let _ = fs::remove_dir_all(root);
}

#[test]
fn claim_list_enforces_limit_and_reports_truncation() {
    let (cfg, root) = temp_config(true);
    for i in 0..5 {
        claim_acquire_at(
            &cfg,
            &json!({"resource_key": format!("issue:list#{i}"), "holder": "dsh"}),
            1000 + i,
        )
        .unwrap();
    }
    for i in 0..4 {
        let key = format!("prompt:done#{i}");
        claim_acquire_at(
            &cfg,
            &json!({"resource_key": key, "holder": "dsh"}),
            2000 + i,
        )
        .unwrap();
        claim_release_at(
            &cfg,
            &json!({"resource_key": key, "holder": "dsh"}),
            2100 + i,
        )
        .unwrap();
    }

    let limited: Value =
        serde_json::from_str(&claim_list_at(&cfg, &json!({"limit": 2}), 2200).unwrap()).unwrap();
    assert_eq!(limited["limit"], 2);
    assert_eq!(limited["active_count"], 2);
    assert_eq!(limited["active_total"], 5);
    assert_eq!(limited["active_truncated"], true);
    assert_eq!(limited["completed_count"], 2);
    assert_eq!(limited["completed_total"], 4);
    assert_eq!(limited["completed_truncated"], true);
    assert_eq!(limited["completed_history_limit"], MAX_COMPLETED_HISTORY);
    // Completed slice keeps the most recent items.
    assert_eq!(limited["completed"][0]["resource_key"], "prompt:done#2");
    assert_eq!(limited["completed"][1]["resource_key"], "prompt:done#3");

    let _ = fs::remove_dir_all(root);
}

#[test]
fn concurrent_acquire_has_single_winner() {
    let (cfg, root) = temp_config(true);
    let cfg = &cfg;
    let results = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|i| {
                scope.spawn(move || {
                    claim_acquire_at(
                        cfg,
                        &json!({"resource_key":"issue:race#1","holder":format!("dsh:{i}")}),
                        6000,
                    )
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    });
    let winners = results.iter().filter(|r| r.is_ok()).count();
    assert_eq!(winners, 1, "exactly one acquire must win");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn file_lock_blocks_until_external_exclusive_lock_is_released() {
    let (cfg, root) = temp_config(true);
    let store_path = root.join("state").join("claims.json");
    let lock_path = lock_file_path(&store_path).unwrap();
    let external_lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    external_lock.lock().unwrap();

    let cfg_clone = cfg.clone();
    let started = std::time::Instant::now();
    let handle = std::thread::spawn(move || {
        claim_acquire_at(
            &cfg_clone,
            &json!({"resource_key":"issue:flock#1","holder":"dsh:1"}),
            8000,
        )
    });

    std::thread::sleep(Duration::from_millis(80));
    assert!(
        !handle.is_finished(),
        "acquire must block while external process holds .claims.lock"
    );
    drop(external_lock);

    let res = handle.join().unwrap();
    assert!(
        res.is_ok(),
        "acquire should succeed after lock release: {res:?}"
    );
    assert!(started.elapsed() >= Duration::from_millis(70));

    let _ = fs::remove_dir_all(root);
}

#[test]
fn sweep_stale_tmp_removes_only_old_files_and_runs_on_startup() {
    let (cfg, root) = temp_config(true);
    let dir = root.join("state");
    let old = dir.join(".claims.json.tmp.1.1.1");
    let fresh = dir.join(".claims.json.tmp.2.2.2");
    fs::write(&old, b"x").unwrap();
    fs::write(&fresh, b"x").unwrap();
    let f = fs::File::options().write(true).open(&old).unwrap();
    f.set_modified(SystemTime::now() - Duration::from_secs(7200))
        .unwrap();
    drop(f);
    sweep_stale_tmp(&dir, SystemTime::now());
    assert!(!old.exists(), "old tmp should be swept");
    assert!(fresh.exists(), "fresh tmp must be kept");

    let old_startup = dir.join(".claims.json.tmp.3.3.3");
    fs::write(&old_startup, b"y").unwrap();
    let f2 = fs::File::options().write(true).open(&old_startup).unwrap();
    f2.set_modified(SystemTime::now() - Duration::from_secs(7200))
        .unwrap();
    drop(f2);
    sweep_stale_tmp_on_startup(&cfg);
    assert!(!old_startup.exists(), "startup sweep must remove old tmp");
    assert!(fresh.exists(), "startup sweep must keep fresh tmp");

    let _ = fs::remove_dir_all(root);
}
