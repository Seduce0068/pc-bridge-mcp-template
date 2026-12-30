use super::tests::wait_until_terminal;
use super::tests_leases::temp_hub_config;
use super::*;
use std::env;
use std::path::PathBuf;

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

#[test]
fn cross_registry_dsh_vs_agy_blocks_overlapping_cwd_and_add_dirs() {
    let dsh_reg = Mutex::new(JobRegistry::new());
    let agy_reg = Mutex::new(JobRegistry::new());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = env::temp_dir().join(format!(
        "pc-bridge-cross-reg-{}-{nanos}",
        std::process::id()
    ));
    let repo = root.join("repo");
    let sub = repo.join("src");
    let other = root.join("other");
    let other_sub = other.join("nested");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::create_dir_all(&other_sub).unwrap();

    let make_spec = |cwd: PathBuf, extra_args: Vec<String>| SpawnSpec {
        program: "/bin/sh".to_string(),
        args: extra_args,
        cwd,
        stdin_data: Vec::new(),
        permission_mode: "workspace-write".to_string(),
        timeout_secs: 10,
        set_node_options: false,
        notify_config: None,
        lease_config: None,
        email_notify: None,
    };

    let dsh_job = super::spawn::spawn_job_in_registry_with_peer(
        &dsh_reg,
        Some(&agy_reg),
        make_spec(repo.clone(), vec!["-c".into(), "exec sleep 10".into()]),
        4,
        "dsh",
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .expect("initial dsh write job should start");

    // Agy targeting a subdirectory of the active DSH write job must be blocked.
    let err_sub = super::spawn::spawn_job_in_registry_with_peer(
        &agy_reg,
        Some(&dsh_reg),
        make_spec(sub.clone(), vec!["-c".into(), "echo agy".into()]),
        4,
        "agy",
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .err()
    .expect("agy on overlapping subdirectory must conflict with active dsh job");
    assert!(
        err_sub.contains("workspace write conflict"),
        "unexpected error: {err_sub}"
    );
    assert!(
        err_sub.contains(&dsh_job.id),
        "error should cite conflicting job id: {err_sub}"
    );

    // Consult borrowing the exact parent DSH holder is still allowed.
    let parent_holder = format!("dsh:{}", dsh_job.id);
    let consult_ok = super::spawn::spawn_job_in_registry_with_peer(
        &agy_reg,
        Some(&dsh_reg),
        make_spec(repo.clone(), vec!["-c".into(), "echo consult".into()]),
        4,
        "agy",
        None,
        None,
        None,
        None,
        None,
        Some(parent_holder),
    )
    .expect("agy consult borrowing exact parent holder must be exempted");
    wait_until_terminal(&agy_reg, &consult_ok.id);

    // Agy on a distinct directory succeeds and blocks a DSH job overlapping via --add-dir.
    let agy_job = super::spawn::spawn_job_in_registry_with_peer(
        &agy_reg,
        Some(&dsh_reg),
        make_spec(other.clone(), vec!["-c".into(), "exec sleep 10".into()]),
        4,
        "agy",
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .expect("agy on distinct dir should start");

    let err_add_dir = super::spawn::spawn_job_in_registry_with_peer(
        &dsh_reg,
        Some(&agy_reg),
        make_spec(
            root.join("third"),
            vec![
                "--add-dir".into(),
                other_sub.display().to_string(),
                "-c".into(),
                "echo dsh".into(),
            ],
        ),
        4,
        "dsh",
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .err()
    .expect("dsh with --add-dir overlapping active agy job must conflict");
    assert!(
        err_add_dir.contains("workspace write conflict"),
        "unexpected error: {err_add_dir}"
    );

    dsh_job.cancel_requested.store(true, Ordering::Relaxed);
    agy_job.cancel_requested.store(true, Ordering::Relaxed);
    wait_until_terminal(&dsh_reg, &dsh_job.id);
    wait_until_terminal(&agy_reg, &agy_job.id);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn claims_hierarchy_and_git_worktree_root_block_overlapping_subdirs() {
    let (cfg, work) = temp_hub_config();
    let parent = work.join("parent");
    let child = parent.join("child").join("deep");
    let sibling = work.join("sibling");
    std::fs::create_dir_all(&child).unwrap();
    std::fs::create_dir_all(&sibling).unwrap();

    // Non-git: parent first blocks child, sibling allowed.
    let parent_targets = crate::claims::workspace_lease_targets(&parent);
    assert_eq!(parent_targets.len(), 1);
    assert!(
        crate::claims::acquire_auto_lease_with_ancestors(
            &cfg,
            &parent_targets[0].0,
            &parent_targets[0].1,
            "dsh:holder-a",
            120,
            "test",
        )
        .unwrap()
    );
    let child_targets = crate::claims::workspace_lease_targets(&child);
    let err_child = crate::claims::acquire_auto_lease_with_ancestors(
        &cfg,
        &child_targets[0].0,
        &child_targets[0].1,
        "agy:holder-b",
        120,
        "test",
    )
    .expect_err("child dir must conflict with active parent lease");
    assert!(
        err_child.contains("workspace lease conflict"),
        "{err_child}"
    );

    let sibling_targets = crate::claims::workspace_lease_targets(&sibling);
    assert!(
        crate::claims::acquire_auto_lease_with_ancestors(
            &cfg,
            &sibling_targets[0].0,
            &sibling_targets[0].1,
            "agy:holder-b",
            120,
            "test",
        )
        .unwrap()
    );
    crate::claims::release_auto_lease(&cfg, &parent_targets[0].0, "dsh:holder-a");
    crate::claims::release_auto_lease(&cfg, &sibling_targets[0].0, "agy:holder-b");

    // Reverse order: child first blocks parent.
    assert!(
        crate::claims::acquire_auto_lease_with_ancestors(
            &cfg,
            &child_targets[0].0,
            &child_targets[0].1,
            "dsh:holder-a",
            120,
            "test",
        )
        .unwrap()
    );
    let err_parent = crate::claims::acquire_auto_lease_with_ancestors(
        &cfg,
        &parent_targets[0].0,
        &parent_targets[0].1,
        "agy:holder-b",
        120,
        "test",
    )
    .expect_err("parent dir must conflict with active child lease");
    assert!(
        err_parent.contains("workspace lease conflict"),
        "{err_parent}"
    );
    // Ensure serialized claims.json leaks no raw home directory path.
    let raw_claims = std::fs::read_to_string(cfg.hub_root.join("state/claims.json")).unwrap();
    let home = crate::security::home_dir().unwrap();
    assert!(
        !raw_claims.contains(&home.display().to_string()),
        "claims.json must not leak raw home path"
    );
    crate::claims::release_auto_lease(&cfg, &child_targets[0].0, "dsh:holder-a");

    // Git working tree: sibling subdirs collide on shared git worktree root,
    // while a distinct linked git worktree does not collide.
    let git_repo = work.join("git-repo");
    let git_src = git_repo.join("src");
    let git_tests = git_repo.join("tests");
    let wt2 = work.join("git-wt2");
    std::fs::create_dir_all(git_repo.join(".git")).unwrap();
    std::fs::create_dir_all(&git_src).unwrap();
    std::fs::create_dir_all(&git_tests).unwrap();
    std::fs::create_dir_all(&wt2).unwrap();
    std::fs::write(wt2.join(".git"), "gitdir: /nonexistent\n").unwrap();

    let reg_a = Mutex::new(JobRegistry::new());
    let reg_b = Mutex::new(JobRegistry::new());
    let job_a = spawn_job_in_registry(
        &reg_a,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "exec sleep 10".to_string()],
            cwd: git_src.clone(),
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
    .expect("first git subdir write job should acquire subdir + git-root leases");

    // Independent registry (simulating another process) on sibling subdir in same git repo collides!
    let err_git_sibling = spawn_job_in_registry(
        &reg_b,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "echo conflict".to_string()],
            cwd: git_tests.clone(),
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
    .expect("sibling subdir in same git worktree must collide via git-root lease");
    assert!(
        err_git_sibling.contains("workspace lease conflict"),
        "{err_git_sibling}"
    );

    // Distinct linked worktree succeeds concurrently.
    let job_wt2 = spawn_job_in_registry(
        &reg_b,
        SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "echo ok".to_string()],
            cwd: wt2.clone(),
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
    .expect("distinct git worktree must not collide");
    wait_until_terminal(&reg_b, &job_wt2.id);

    job_a.cancel_requested.store(true, Ordering::Relaxed);
    wait_until_terminal(&reg_a, &job_a.id);
    let _ = std::fs::remove_dir_all(work.parent().unwrap());
}
