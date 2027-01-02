use super::*;
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(prefix: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = env::temp_dir().join(format!("pc-bridge-salvage-{prefix}-{ns}-{n}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn init_git_repo(dir: &Path) {
    assert_eq!(
        run_git(dir, &["init", "-b", "main"]).unwrap().status_code,
        0
    );
    fs::write(dir.join("README.md"), "hello\n").unwrap();
    assert_eq!(run_git(dir, &["add", "README.md"]).unwrap().status_code, 0);
    assert_eq!(
        run_git(
            dir,
            &[
                "-c",
                "user.name=tester",
                "-c",
                "user.email=tester@example.invalid",
                "commit",
                "-m",
                "init",
            ],
        )
        .unwrap()
        .status_code,
        0
    );
}

fn commit_file(dir: &Path, name: &str, content: &str, msg: &str) {
    fs::write(dir.join(name), content).unwrap();
    assert_eq!(run_git(dir, &["add", name]).unwrap().status_code, 0);
    assert_eq!(
        run_git(
            dir,
            &[
                "-c",
                "user.name=tester",
                "-c",
                "user.email=tester@example.invalid",
                "commit",
                "-m",
                msg,
            ],
        )
        .unwrap()
        .status_code,
        0
    );
}

#[test]
fn test_parse_hop_count_circuit_breaker() {
    assert_eq!(parse_hop_count(&json!({}), 1).unwrap(), 0);
    assert_eq!(parse_hop_count(&json!({"hop_count": 0}), 1).unwrap(), 0);
    assert_eq!(parse_hop_count(&json!({"hop_count": 1}), 1).unwrap(), 1);
    let err = parse_hop_count(&json!({"hop_count": 2}), 1).unwrap_err();
    assert!(err.contains("exceeds circuit-breaker limit 1"));
    assert!(parse_hop_count(&json!({"hop_count": -1}), 1).is_err());
    assert!(parse_hop_count(&json!({"hop_count": "1"}), 1).is_err());
}

#[test]
fn test_parse_salvage_mode_and_isolate_worktree() {
    assert_eq!(
        parse_salvage_mode(&json!({})).unwrap(),
        SalvageMode::Inspect
    );
    assert_eq!(
        parse_salvage_mode(&json!({"salvage_mode": "wip_branch"})).unwrap(),
        SalvageMode::WipBranch
    );
    assert_eq!(
        parse_salvage_mode(&json!({"salvage_mode": "clean"})).unwrap(),
        SalvageMode::Clean
    );
    assert!(parse_salvage_mode(&json!({"salvage_mode": "bogus"})).is_err());
    assert!(!parse_isolate_worktree(&json!({})).unwrap());
    assert!(parse_isolate_worktree(&json!({"isolate_worktree": true})).unwrap());
    assert!(parse_isolate_worktree(&json!({"isolate_worktree": "yes"})).is_err());
}

#[test]
fn test_salvage_inspect_and_wip_branch_on_main_checkout() {
    let root = temp_dir("main");
    let repo = root.join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);
    let cfg = Config::test_default();

    fs::write(repo.join("README.md"), "hello\nworld\n").unwrap();
    fs::write(repo.join("wip.rs"), "fn wip() {}\n").unwrap();

    let inspected = collect_and_apply_salvage(&repo, "agy-100-1", SalvageMode::Inspect, None, &cfg);
    assert!(inspected.git_repo);
    assert_eq!(inspected.branch.as_deref(), Some("main"));
    assert_eq!(inspected.changed_files, 2);
    assert!(inspected.salvage_branch.is_none());
    assert!(
        inspected
            .diff_stat
            .as_deref()
            .unwrap_or("")
            .contains("1 file changed")
    );

    let salvaged =
        collect_and_apply_salvage(&repo, "agy-100-1", SalvageMode::WipBranch, None, &cfg);
    assert_eq!(
        salvaged.salvage_branch.as_deref(),
        Some("salvage/agy-100-1")
    );
    assert_eq!(collect_current_branch(&repo).as_deref(), Some("main"));
    let (remaining, _) = collect_git_status_files(&repo, &cfg).unwrap();
    assert_eq!(
        remaining, 0,
        "main checkout must be clean after wip_branch salvage"
    );

    let show = run_git(&repo, &["show", "salvage/agy-100-1:wip.rs"]).unwrap();
    assert_eq!(show.status_code, 0);
    assert!(show.stdout.contains("fn wip()"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_committed_wip_in_isolated_worktree_is_preserved_not_deleted() {
    let root = temp_dir("committed-wip");
    let repo = root.join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);
    let cfg = Config::test_default();
    let allowed = vec![root.clone()];

    // Create isolated worktree and make a clean commit (0 dirty files, 1 commit ahead of base_sha)
    let wt = create_isolated_worktree(&repo, "agy-210-1", &allowed).unwrap();
    commit_file(
        &wt.worktree_path,
        "committed.rs",
        "pub fn ok() {}\n",
        "wip: commit",
    );

    // Inspect mode MUST detect unpushed_commits == 1 and MUST NOT delete the worktree or wip branch
    let inspected = collect_and_apply_salvage(
        &wt.worktree_path,
        "agy-210-1",
        SalvageMode::Inspect,
        Some(&wt),
        &cfg,
    );
    assert_eq!(inspected.changed_files, 0);
    assert_eq!(inspected.unpushed_commits, 1);
    assert!(!inspected.worktree_cleaned);
    assert!(wt.worktree_path.exists());

    // WipBranch mode MUST preserve the committed work on salvage/agy-210-1 before cleaning worktree
    let salvaged = collect_and_apply_salvage(
        &wt.worktree_path,
        "agy-210-1",
        SalvageMode::WipBranch,
        Some(&wt),
        &cfg,
    );
    assert_eq!(
        salvaged.salvage_branch.as_deref(),
        Some("salvage/agy-210-1")
    );
    assert!(salvaged.worktree_cleaned);
    assert!(!wt.worktree_path.exists());
    let show = run_git(&repo, &["show", "salvage/agy-210-1:committed.rs"]).unwrap();
    assert_eq!(show.status_code, 0);
    assert!(show.stdout.contains("pub fn ok()"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_sibling_repo_gc_isolation_and_dirty_worktree_protection() {
    let root = temp_dir("gc-iso");
    let repo_a = root.join("repo-a");
    let repo_b = root.join("repo-b");
    fs::create_dir_all(&repo_a).unwrap();
    fs::create_dir_all(&repo_b).unwrap();
    init_git_repo(&repo_a);
    init_git_repo(&repo_b);
    let allowed = vec![root.clone()];

    let wt_a_clean = create_isolated_worktree(&repo_a, "agy-301-1", &allowed).unwrap();
    let wt_a_dirty = create_isolated_worktree(&repo_a, "agy-301-2", &allowed).unwrap();
    fs::write(wt_a_dirty.worktree_path.join("dirty.txt"), "unsaved\n").unwrap();

    let wt_b_clean = create_isolated_worktree(&repo_b, "agy-302-1", &allowed).unwrap();

    // GC on repo_a with max_age_days=0 must prune ONLY wt_a_clean, NOT wt_a_dirty and NOT wt_b_clean
    let gc_a = prune_stale_salvage_artifacts(&repo_a, 0);
    assert!(gc_a.pruned_worktrees.contains(&"agy-301-1".to_string()));
    assert!(!wt_a_clean.worktree_path.exists());
    assert!(
        wt_a_dirty.worktree_path.exists(),
        "dirty worktree must never be removed by GC"
    );
    assert!(
        wt_b_clean.worktree_path.exists(),
        "sibling repo worktree must never be removed by repo_a GC"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_allowed_roots_and_symlink_boundary_enforcement() {
    let root = temp_dir("bounds");
    let repo = root.join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);

    // 1. Disallowed root (only repo itself allowed, not parent where .worktrees lives)
    let err =
        create_isolated_worktree(&repo, "agy-401-1", std::slice::from_ref(&repo)).unwrap_err();
    assert!(err.contains("PC_BRIDGE_ALLOWED_ROOTS"));

    // 2. Empty allowed_roots fails closed
    let err_empty = create_isolated_worktree(&repo, "agy-401-2", &[]).unwrap_err();
    assert!(err_empty.contains("PC_BRIDGE_ALLOWED_ROOTS"));

    // 3. Symlinked .worktrees directory is rejected
    #[cfg(unix)]
    {
        let target = temp_dir("symlink-target");
        std::os::unix::fs::symlink(&target, root.join(".worktrees")).unwrap();
        let err_sym =
            create_isolated_worktree(&repo, "agy-401-3", std::slice::from_ref(&root)).unwrap_err();
        assert!(err_sym.contains("symlink"));
        let _ = fs::remove_dir_all(&target);
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_salvage_branch_gc_requires_provenance() {
    let root = temp_dir("gc-prov");
    let repo = root.join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);

    // User-created salvage/manual branch (different author & subject) must NOT be pruned
    assert_eq!(
        run_git(&repo, &["checkout", "-b", "salvage/manual"])
            .unwrap()
            .status_code,
        0
    );
    commit_file(&repo, "note.txt", "user work\n", "user commit");
    assert_eq!(
        run_git(&repo, &["checkout", "main"]).unwrap().status_code,
        0
    );

    // Real salvage branch created by collect_and_apply_salvage MUST be pruned
    let cfg = Config::test_default();
    fs::write(repo.join("wip.txt"), "auto\n").unwrap();
    let s = collect_and_apply_salvage(&repo, "agy-501-1", SalvageMode::WipBranch, None, &cfg);
    assert_eq!(s.salvage_branch.as_deref(), Some("salvage/agy-501-1"));

    let gc = prune_stale_salvage_artifacts(&repo, 0);
    assert!(
        gc.pruned_branches
            .contains(&"salvage/agy-501-1".to_string())
    );
    assert!(!gc.pruned_branches.contains(&"salvage/manual".to_string()));
    assert_eq!(
        run_git(
            &repo,
            &["show-ref", "--verify", "refs/heads/salvage/manual"]
        )
        .unwrap()
        .status_code,
        0
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_detached_head_restore_and_commit_failure_rollback() {
    let root = temp_dir("detached");
    let repo = root.join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);
    let cfg = Config::test_default();

    let head_sha = git_head_sha(&repo).unwrap();
    assert_eq!(
        run_git(&repo, &["checkout", "--detach", &head_sha])
            .unwrap()
            .status_code,
        0
    );
    fs::write(repo.join("wip.rs"), "fn detached() {}\n").unwrap();

    // 1. Successful WipBranch salvage restores detached HEAD at orig_head_sha
    let s = collect_and_apply_salvage(&repo, "agy-601-1", SalvageMode::WipBranch, None, &cfg);
    assert_eq!(s.salvage_branch.as_deref(), Some("salvage/agy-601-1"));
    assert_eq!(collect_current_branch(&repo).as_deref(), Some("HEAD"));
    assert_eq!(git_head_sha(&repo).unwrap(), head_sha);

    // 2. Failing pre-commit hook rolls back to original detached HEAD and keeps WIP in place
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let hooks_dir = repo.join(".git/hooks");
        fs::create_dir_all(&hooks_dir).unwrap();
        let hook_path = hooks_dir.join("pre-commit");
        fs::write(&hook_path, "#!/bin/sh\nexit 1\n").unwrap();
        let mut perms = fs::metadata(&hook_path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&hook_path, perms).unwrap();
        assert_eq!(
            run_git(
                &repo,
                &["config", "core.hooksPath", &hooks_dir.display().to_string()]
            )
            .unwrap()
            .status_code,
            0
        );

        fs::write(repo.join("blocked.rs"), "fn blocked() {}\n").unwrap();
        let failed =
            collect_and_apply_salvage(&repo, "agy-601-2", SalvageMode::WipBranch, None, &cfg);
        assert!(failed.salvage_branch.is_none());
        assert!(
            failed
                .note
                .as_deref()
                .unwrap_or("")
                .contains("failed to create salvage commit")
        );
        assert_eq!(collect_current_branch(&repo).as_deref(), Some("HEAD"));
        assert_eq!(git_head_sha(&repo).unwrap(), head_sha);
        assert!(repo.join("blocked.rs").exists());
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_completed_isolated_job_lifecycle_via_finalize() {
    let root = temp_dir("completed-wt");
    let repo = root.join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);
    let mut cfg = Config::test_default();
    cfg.allowed_roots = vec![root.clone()];

    let plan = JobSalvagePlan {
        hop_count: 0,
        mode: SalvageMode::WipBranch,
        isolate_worktree: true,
        redact_config: cfg.clone(),
    };

    // Clean completed isolated worktree -> auto-cleaned
    let wt_clean = create_isolated_worktree(&repo, "agy-701-1", &cfg.allowed_roots).unwrap();
    let (summary, meta) = finalize_job_salvage(
        JobStatus::Completed,
        true,
        &wt_clean.worktree_path,
        "agy-701-1",
        Some(&plan),
        Some(&wt_clean),
        true,
    );
    let summary = summary.expect("completed isolated job must record salvage summary");
    assert!(summary.worktree_cleaned);
    assert!(!wt_clean.worktree_path.exists());
    assert!(meta.is_none());

    // Dirty completed isolated worktree -> preserved with summary
    let wt_dirty = create_isolated_worktree(&repo, "agy-701-2", &cfg.allowed_roots).unwrap();
    fs::write(wt_dirty.worktree_path.join("leftover.rs"), "fn left() {}\n").unwrap();
    let (summary2, meta2) = finalize_job_salvage(
        JobStatus::Completed,
        true,
        &wt_dirty.worktree_path,
        "agy-701-2",
        Some(&plan),
        Some(&wt_dirty),
        true,
    );
    let summary2 = summary2.expect("dirty completed isolated job must record summary");
    assert!(!summary2.worktree_cleaned);
    assert_eq!(summary2.changed_files, 1);
    assert!(wt_dirty.worktree_path.exists());
    assert!(meta2.is_some());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_detached_worktree_head_preserves_committed_wip_branch() {
    let root = temp_dir("wip-detached");
    let repo = root.join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);
    let cfg = Config::test_default();
    let allowed = vec![root.clone()];

    let wt = create_isolated_worktree(&repo, "agy-999-1", &allowed).unwrap();
    let base_sha = wt.base_sha.clone();
    commit_file(
        &wt.worktree_path,
        "secret_wip.rs",
        "pub fn wip() {}\n",
        "wip commit",
    );

    // Child detaches HEAD back to base_sha while wip/agy-999-1 still holds the commit
    assert_eq!(
        run_git(&wt.worktree_path, &["checkout", "--detach", &base_sha])
            .unwrap()
            .status_code,
        0
    );

    // Inspect mode MUST detect wip/agy-999-1 commit ahead and keep both worktree and branch
    let inspected = collect_and_apply_salvage(
        &wt.worktree_path,
        "agy-999-1",
        SalvageMode::Inspect,
        Some(&wt),
        &cfg,
    );
    assert_eq!(inspected.changed_files, 0);
    assert_eq!(inspected.unpushed_commits, 1);
    assert!(!inspected.worktree_cleaned);
    assert!(wt.worktree_path.exists());
    assert_eq!(
        run_git(&repo, &["show-ref", "--verify", "refs/heads/wip/agy-999-1"])
            .unwrap()
            .status_code,
        0
    );

    // WipBranch mode from detached base_sha creates salvage/agy-999-1 WITHOUT deleting wip/agy-999-1
    // because wip/agy-999-1 is NOT an ancestor of detached HEAD (salvage/agy-999-1)
    let salvaged = collect_and_apply_salvage(
        &wt.worktree_path,
        "agy-999-1",
        SalvageMode::WipBranch,
        Some(&wt),
        &cfg,
    );
    assert!(salvaged.worktree_cleaned);
    assert_eq!(
        run_git(&repo, &["show-ref", "--verify", "refs/heads/wip/agy-999-1"])
            .unwrap()
            .status_code,
        0,
        "wip branch with unmerged commits must NOT be deleted when not ancestor of salvage branch"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_git_inspection_error_fails_closed_and_preserves_worktree() {
    let root = temp_dir("fail-closed");
    let repo = root.join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);
    let cfg = Config::test_default();
    let allowed = vec![root.clone()];

    let mut wt = create_isolated_worktree(&repo, "agy-801-1", &allowed).unwrap();
    // Simulate invalid/corrupted base_sha so git rev-list fails
    wt.base_sha = "0000000000000000000000000000000000000000".to_string();

    let summary = collect_and_apply_salvage(
        &wt.worktree_path,
        "agy-801-1",
        SalvageMode::Inspect,
        Some(&wt),
        &cfg,
    );
    assert!(!summary.worktree_cleaned);
    assert!(wt.worktree_path.exists());
    assert!(
        summary
            .note
            .as_deref()
            .unwrap_or("")
            .contains("fail-closed")
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_salvage_non_git_dir_is_safe() {
    let dir = temp_dir("nongit");
    let cfg = Config::test_default();
    let summary = collect_and_apply_salvage(&dir, "agy-300-1", SalvageMode::WipBranch, None, &cfg);
    assert!(!summary.git_repo);
    assert_eq!(summary.changed_files, 0);
    assert!(summary.salvage_branch.is_none());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_gc_skips_protected_active_worktrees_and_job_ids() {
    let root = temp_dir("gc-active-guard");
    let repo = root.join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);
    let allowed = vec![root.clone()];

    let wt_by_path = create_isolated_worktree(&repo, "agy-910-1", &allowed).unwrap();
    let wt_by_id = create_isolated_worktree(&repo, "dsh-910-2", &allowed).unwrap();
    let wt_unprotected = create_isolated_worktree(&repo, "agy-910-3", &allowed).unwrap();

    let mut protected_paths = std::collections::HashSet::new();
    protected_paths.insert(fs::canonicalize(&wt_by_path.worktree_path).unwrap());
    let mut protected_ids = std::collections::HashSet::new();
    protected_ids.insert("dsh-910-2".to_string());

    let gc = prune_stale_salvage_artifacts_with_active(&repo, 0, &protected_paths, &protected_ids);
    assert_eq!(gc.pruned_worktrees, vec!["agy-910-3".to_string()]);
    assert!(
        wt_by_path.worktree_path.exists(),
        "active worktree matched by path must not be pruned"
    );
    assert!(
        wt_by_id.worktree_path.exists(),
        "active worktree matched by job id must not be pruned"
    );
    assert!(!wt_unprotected.worktree_path.exists());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_gc_skips_protected_active_salvage_branch() {
    let root = temp_dir("gc-active-branch");
    let repo = root.join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);
    let cfg = Config::test_default();

    fs::write(repo.join("wip1.txt"), "protected\n").unwrap();
    let s1 = collect_and_apply_salvage(&repo, "agy-920-1", SalvageMode::WipBranch, None, &cfg);
    assert_eq!(s1.salvage_branch.as_deref(), Some("salvage/agy-920-1"));

    fs::write(repo.join("wip2.txt"), "unprotected\n").unwrap();
    let s2 = collect_and_apply_salvage(&repo, "agy-920-2", SalvageMode::WipBranch, None, &cfg);
    assert_eq!(s2.salvage_branch.as_deref(), Some("salvage/agy-920-2"));

    let protected_paths = std::collections::HashSet::new();
    let mut protected_ids = std::collections::HashSet::new();
    protected_ids.insert("agy-920-1".to_string());

    let gc = prune_stale_salvage_artifacts_with_active(&repo, 0, &protected_paths, &protected_ids);
    assert!(
        gc.pruned_branches
            .contains(&"salvage/agy-920-2".to_string()),
        "unprotected salvage branch must be pruned"
    );
    assert!(
        !gc.pruned_branches
            .contains(&"salvage/agy-920-1".to_string()),
        "protected salvage branch must not be pruned"
    );
    assert!(
        run_git(
            &repo,
            &["show-ref", "--verify", "refs/heads/salvage/agy-920-1"]
        )
        .is_ok_and(|o| o.status_code == 0),
        "protected salvage branch ref must still exist"
    );
    let _ = fs::remove_dir_all(&root);
}
