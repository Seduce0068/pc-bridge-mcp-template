use super::email_notify::DoneSalvageMeta;
use super::registry::JobStatus;
use crate::proc::run_command_with_timeout_env;
use crate::security::{Config, redact_secrets};
use serde_json::{Value, json};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) const DEFAULT_MAX_HOP_COUNT: u32 = 1;
pub(crate) const MAX_ALLOWED_HOP_COUNT: u32 = 3;
pub(crate) const DEFAULT_SALVAGE_GC_DAYS: u64 = 7;

const GIT_TIMEOUT: Duration = Duration::from_secs(10);
const GIT_MAX_OUTPUT_BYTES: usize = 32 * 1024;
const MAX_DIRTY_FILES: usize = 32;
const MAX_DIFF_STAT_CHARS: usize = 200;
const MAX_NOTE_CHARS: usize = 200;
const SALVAGE_AUTHOR_NAME: &str = "pc-bridge-salvage";
const SALVAGE_AUTHOR_EMAIL: &str = "salvage@localhost";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SalvageMode {
    #[default]
    Inspect,
    WipBranch,
    Clean,
}

impl SalvageMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inspect => "inspect",
            Self::WipBranch => "wip_branch",
            Self::Clean => "clean",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SalvageSummary {
    pub mode: String,
    pub git_repo: bool,
    pub branch: Option<String>,
    pub salvage_branch: Option<String>,
    pub changed_files: usize,
    pub dirty_files: Vec<String>,
    pub diff_stat: Option<String>,
    pub unpushed_commits: usize,
    pub worktree_path: Option<String>,
    pub worktree_cleaned: bool,
    pub note: Option<String>,
}

impl SalvageSummary {
    pub fn to_json(&self) -> Value {
        json!({
            "mode": self.mode,
            "git_repo": self.git_repo,
            "branch": self.branch,
            "salvage_branch": self.salvage_branch,
            "changed_files": self.changed_files,
            "dirty_files": self.dirty_files,
            "diff_stat": self.diff_stat,
            "unpushed_commits": self.unpushed_commits,
            "worktree_path": self.worktree_path,
            "worktree_cleaned": self.worktree_cleaned,
            "note": self.note,
        })
    }
}

#[derive(Debug, Clone)]
pub(super) struct IsolatedWorktree {
    pub(super) repo_root: PathBuf,
    pub(super) worktree_path: PathBuf,
    pub(super) wip_branch: String,
    pub(super) base_sha: String,
}

pub(super) struct IsolatedWorktreeGuard {
    inner: Option<IsolatedWorktree>,
}

impl IsolatedWorktreeGuard {
    pub(super) fn new(wt: IsolatedWorktree) -> Self {
        Self { inner: Some(wt) }
    }

    pub(super) fn worktree_path(&self) -> Option<&Path> {
        self.inner.as_ref().map(|w| w.worktree_path.as_path())
    }

    pub(super) fn into_inner(mut self) -> Option<IsolatedWorktree> {
        self.inner.take()
    }
}

impl Drop for IsolatedWorktreeGuard {
    fn drop(&mut self) {
        if let Some(wt) = self.inner.take() {
            let _ = cleanup_worktree_and_branch(&wt, true);
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct JobSalvagePlan {
    pub(super) hop_count: u32,
    pub(super) mode: SalvageMode,
    pub(super) isolate_worktree: bool,
    pub(super) redact_config: Config,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SalvageGcReport {
    pub pruned_branches: Vec<String>,
    pub pruned_worktrees: Vec<String>,
}

pub(super) fn resolve_max_hop_count() -> u32 {
    env::var("PC_BRIDGE_MAX_HOP_COUNT")
        .ok()
        .and_then(|raw| raw.trim().parse::<u32>().ok())
        .map(|val| val.clamp(1, MAX_ALLOWED_HOP_COUNT))
        .unwrap_or(DEFAULT_MAX_HOP_COUNT)
}

pub(super) fn parse_hop_count(args: &Value, max_hop_count: u32) -> Result<u32, String> {
    let Some(raw) = args.get("hop_count") else {
        return Ok(0);
    };
    if raw.is_null() {
        return Ok(0);
    }
    let Some(val) = raw.as_u64() else {
        return Err("hop_count must be a non-negative integer".to_string());
    };
    let hop = u32::try_from(val)
        .map_err(|_| format!("hop_count exceeds circuit-breaker limit {max_hop_count}"))?;
    if hop > max_hop_count {
        return Err(format!(
            "hop_count {hop} exceeds circuit-breaker limit {max_hop_count} (preventing runaway async relay chains)"
        ));
    }
    Ok(hop)
}

pub(super) fn parse_salvage_mode(args: &Value) -> Result<SalvageMode, String> {
    let Some(raw) = args.get("salvage_mode") else {
        return Ok(SalvageMode::Inspect);
    };
    if raw.is_null() {
        return Ok(SalvageMode::Inspect);
    }
    let Some(text) = raw.as_str() else {
        return Err("salvage_mode must be a string (inspect, wip_branch, or clean)".to_string());
    };
    match text.trim() {
        "inspect" => Ok(SalvageMode::Inspect),
        "wip_branch" => Ok(SalvageMode::WipBranch),
        "clean" => Ok(SalvageMode::Clean),
        other => Err(format!(
            "invalid salvage_mode '{other}' (allowed: inspect, wip_branch, clean)"
        )),
    }
}

pub(super) fn parse_isolate_worktree(args: &Value) -> Result<bool, String> {
    let Some(raw) = args.get("isolate_worktree") else {
        return Ok(false);
    };
    if raw.is_null() {
        return Ok(false);
    }
    raw.as_bool()
        .ok_or_else(|| "isolate_worktree must be a boolean".to_string())
}

pub(super) fn sanitize_job_ref_component(job_id: &str) -> String {
    let cleaned: String = job_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "unknown".to_string()
    } else {
        cleaned
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn is_path_within_allowed_roots(canon: &Path, allowed_roots: &[PathBuf]) -> bool {
    if allowed_roots.is_empty() {
        return false;
    }
    allowed_roots.iter().any(|root| {
        let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        canon.starts_with(&canon_root)
    })
}

fn reject_if_symlink(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                Err(format!(
                    "refusing to use symlinked worktree path: {}",
                    path.display()
                ))
            } else {
                Ok(())
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "failed to inspect worktree path {}: {e}",
            path.display()
        )),
    }
}

fn run_git(cwd: &Path, args: &[&str]) -> Result<crate::proc::CmdOutput, String> {
    run_command_with_timeout_env(
        "git",
        args,
        Some(cwd),
        None,
        GIT_TIMEOUT,
        GIT_MAX_OUTPUT_BYTES,
        &[("GIT_TERMINAL_PROMPT", "0")],
    )
}

fn git_toplevel(dir: &Path) -> Option<PathBuf> {
    let out = run_git(dir, &["rev-parse", "--show-toplevel"]).ok()?;
    if out.status_code != 0 {
        return None;
    }
    let trimmed = out.stdout.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

fn git_head_sha(cwd: &Path) -> Result<String, String> {
    let out = run_git(cwd, &["rev-parse", "--verify", "HEAD"])?;
    if out.status_code != 0 {
        return Err(format!(
            "git rev-parse HEAD failed (exit {}): {}",
            out.status_code,
            out.stderr.trim()
        ));
    }
    let sha = out.stdout.trim();
    if sha.is_empty() {
        return Err("git rev-parse HEAD returned empty output".to_string());
    }
    Ok(sha.to_string())
}

fn worktrees_namespace_for(canon_repo_root: &Path) -> Result<(PathBuf, PathBuf), String> {
    let parent = canon_repo_root
        .parent()
        .ok_or_else(|| "cannot determine parent directory for isolated worktree".to_string())?;
    let shared_root = parent.join(".worktrees");
    let repo_name = canon_repo_root
        .file_name()
        .and_then(|n| n.to_str())
        .map(sanitize_job_ref_component)
        .unwrap_or_else(|| "repo".to_string());
    let hash = fnv1a_64(canon_repo_root.to_string_lossy().as_bytes());
    let repo_ns = shared_root.join(format!("{repo_name}-{hash:016x}"));
    Ok((shared_root, repo_ns))
}

#[cfg(test)]
pub(super) fn create_isolated_worktree(
    repo_dir: &Path,
    job_id: &str,
    allowed_roots: &[PathBuf],
) -> Result<IsolatedWorktree, String> {
    let empty_paths = std::collections::HashSet::new();
    let empty_ids = std::collections::HashSet::new();
    create_isolated_worktree_with_active(repo_dir, job_id, allowed_roots, &empty_paths, &empty_ids)
}

pub(super) fn create_isolated_worktree_with_active(
    repo_dir: &Path,
    job_id: &str,
    allowed_roots: &[PathBuf],
    protected_worktrees: &std::collections::HashSet<PathBuf>,
    protected_job_ids: &std::collections::HashSet<String>,
) -> Result<IsolatedWorktree, String> {
    let raw_repo_root = git_toplevel(repo_dir)
        .ok_or_else(|| "isolate_worktree requires cwd to be inside a git repository".to_string())?;
    let repo_root = fs::canonicalize(&raw_repo_root)
        .map_err(|e| format!("failed to canonicalize repository root: {e}"))?;
    if !is_path_within_allowed_roots(&repo_root, allowed_roots) {
        return Err(
            "isolate_worktree denied: repository root is outside PC_BRIDGE_ALLOWED_ROOTS"
                .to_string(),
        );
    }

    let parent = repo_root
        .parent()
        .ok_or_else(|| "cannot determine parent directory for isolated worktree".to_string())?;
    if !is_path_within_allowed_roots(parent, allowed_roots) {
        return Err(
            "isolate_worktree denied: .worktrees parent directory is outside PC_BRIDGE_ALLOWED_ROOTS"
                .to_string(),
        );
    }

    let (shared_root, wt_root) = worktrees_namespace_for(&repo_root)?;
    reject_if_symlink(&shared_root)?;
    reject_if_symlink(&wt_root)?;

    let _ = prune_stale_salvage_artifacts_with_active(
        &repo_root,
        DEFAULT_SALVAGE_GC_DAYS,
        protected_worktrees,
        protected_job_ids,
    );

    fs::create_dir_all(&wt_root)
        .map_err(|e| format!("failed to create .worktrees directory: {e}"))?;
    let canon_wt_root = fs::canonicalize(&wt_root)
        .map_err(|e| format!("failed to canonicalize .worktrees directory: {e}"))?;
    if !is_path_within_allowed_roots(&canon_wt_root, allowed_roots) {
        return Err(
            "isolate_worktree denied: resolved worktree root escapes PC_BRIDGE_ALLOWED_ROOTS"
                .to_string(),
        );
    }

    let base_sha = git_head_sha(&repo_root)?;
    let safe_id = sanitize_job_ref_component(job_id);
    let wt_path = canon_wt_root.join(&safe_id);
    reject_if_symlink(&wt_path)?;
    let wip_branch = format!("wip/{safe_id}");
    let wt_str = wt_path.display().to_string();

    let out = run_git(
        &repo_root,
        &["worktree", "add", "-b", &wip_branch, &wt_str, &base_sha],
    )?;
    if out.status_code != 0 {
        return Err(format!(
            "git worktree add failed (exit {}): {}",
            out.status_code,
            out.stderr.trim()
        ));
    }

    Ok(IsolatedWorktree {
        repo_root,
        worktree_path: wt_path,
        wip_branch,
        base_sha,
    })
}

fn collect_git_status_files(cwd: &Path, config: &Config) -> Result<(usize, Vec<String>), String> {
    let out = run_git(cwd, &["status", "--porcelain"])?;
    if out.status_code != 0 {
        return Err(format!(
            "git status failed (exit {}): {}",
            out.status_code,
            out.stderr.trim()
        ));
    }
    let lines: Vec<String> = out
        .stdout
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.trim().is_empty())
        .map(|l| redact_secrets(l, config))
        .collect();
    let total = lines.len();
    let capped = lines.into_iter().take(MAX_DIRTY_FILES).collect();
    Ok((total, capped))
}

fn collect_diff_stat(cwd: &Path, config: &Config) -> Option<String> {
    let out = run_git(cwd, &["diff", "--shortstat"]).ok()?;
    if out.status_code != 0 {
        return None;
    }
    let trimmed = out.stdout.trim();
    if trimmed.is_empty() {
        return None;
    }
    let safe = redact_secrets(trimmed, config);
    Some(safe.chars().take(MAX_DIFF_STAT_CHARS).collect())
}

fn collect_current_branch(cwd: &Path) -> Option<String> {
    let out = run_git(cwd, &["rev-parse", "--abbrev-ref", "HEAD"]).ok()?;
    if out.status_code != 0 {
        return None;
    }
    let trimmed = out.stdout.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn collect_commits_ahead(cwd: &Path, base_sha: Option<&str>) -> Result<usize, String> {
    if let Some(base) = base_sha {
        let range = format!("{base}..HEAD");
        let out = run_git(cwd, &["rev-list", "--count", &range])?;
        if out.status_code != 0 {
            return Err(format!(
                "git rev-list {range} failed (exit {}): {}",
                out.status_code,
                out.stderr.trim()
            ));
        }
        return out
            .stdout
            .trim()
            .parse::<usize>()
            .map_err(|e| format!("failed to parse commit count: {e}"));
    }

    let upstream = run_git(
        cwd,
        &["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"],
    )?;
    if upstream.status_code != 0 {
        let stderr = upstream.stderr.to_ascii_lowercase();
        if stderr.contains("no upstream")
            || stderr.contains("does not point to a branch")
            || stderr.contains("not a symbolic ref")
        {
            return Ok(0);
        }
        return Err(format!(
            "git upstream lookup failed (exit {}): {}",
            upstream.status_code,
            upstream.stderr.trim()
        ));
    }

    let out = run_git(cwd, &["rev-list", "--count", "@{u}..HEAD"])?;
    if out.status_code != 0 {
        return Err(format!(
            "git rev-list @{{u}}..HEAD failed (exit {}): {}",
            out.status_code,
            out.stderr.trim()
        ));
    }
    out.stdout
        .trim()
        .parse::<usize>()
        .map_err(|e| format!("failed to parse unpushed commit count: {e}"))
}

fn collect_wip_branch_commits_ahead(wt: &IsolatedWorktree) -> Result<usize, String> {
    let branch_ref = format!("refs/heads/{}", wt.wip_branch);
    let exists = run_git(
        &wt.repo_root,
        &["show-ref", "--verify", "--quiet", &branch_ref],
    )?;
    if exists.status_code != 0 {
        return Ok(0);
    }
    let range = format!("{}..{}", wt.base_sha, branch_ref);
    let out = run_git(&wt.repo_root, &["rev-list", "--count", &range])?;
    if out.status_code != 0 {
        return Err(format!(
            "git rev-list {range} failed (exit {}): {}",
            out.status_code,
            out.stderr.trim()
        ));
    }
    out.stdout
        .trim()
        .parse::<usize>()
        .map_err(|e| format!("failed to parse wip branch commit count: {e}"))
}

fn is_branch_ancestor_of(repo_root: &Path, branch: &str, target_branch: &str) -> bool {
    let src = format!("refs/heads/{branch}");
    let dst = format!("refs/heads/{target_branch}");
    run_git(repo_root, &["merge-base", "--is-ancestor", &src, &dst])
        .is_ok_and(|o| o.status_code == 0)
}

fn restore_head(cwd: &Path, orig_branch: Option<&str>, orig_head_sha: &str) -> Result<(), String> {
    let out = match orig_branch {
        Some(branch) if branch != "HEAD" => run_git(cwd, &["checkout", branch])?,
        _ => run_git(cwd, &["checkout", "--detach", orig_head_sha])?,
    };
    if out.status_code != 0 {
        return Err(format!(
            "git checkout restore failed (exit {}): {}",
            out.status_code,
            out.stderr.trim()
        ));
    }
    Ok(())
}

pub(super) fn cleanup_worktree_and_branch(wt: &IsolatedWorktree, delete_wip_branch: bool) -> bool {
    let wt_str = wt.worktree_path.display().to_string();
    let removed = if wt.worktree_path.exists() {
        let ok = run_git(&wt.repo_root, &["worktree", "remove", "--force", &wt_str])
            .is_ok_and(|o| o.status_code == 0);
        let _ = run_git(&wt.repo_root, &["worktree", "prune"]);
        ok && !wt.worktree_path.exists()
    } else {
        let _ = run_git(&wt.repo_root, &["worktree", "prune"]);
        true
    };
    if !removed {
        return false;
    }
    if delete_wip_branch {
        let branch_ref = format!("refs/heads/{}", wt.wip_branch);
        let exists = run_git(
            &wt.repo_root,
            &["show-ref", "--verify", "--quiet", &branch_ref],
        )
        .is_ok_and(|o| o.status_code == 0);
        if exists {
            let deleted = run_git(&wt.repo_root, &["branch", "-D", &wt.wip_branch])
                .is_ok_and(|o| o.status_code == 0);
            if !deleted {
                return false;
            }
        }
    }
    true
}

fn truncate_redacted_note(raw: &str, config: &Config) -> String {
    redact_secrets(raw, config)
        .chars()
        .take(MAX_NOTE_CHARS)
        .collect()
}

pub(super) fn finalize_job_salvage(
    final_status: JobStatus,
    is_write_job: bool,
    salvage_cwd: &Path,
    job_id: &str,
    plan: Option<&JobSalvagePlan>,
    isolated_wt: Option<&IsolatedWorktree>,
    cleanup_complete: bool,
) -> (Option<SalvageSummary>, Option<DoneSalvageMeta>) {
    let Some(plan) = plan else {
        return (None, None);
    };
    let effective_mode = if final_status == JobStatus::Completed {
        if isolated_wt.is_none() {
            return (None, None);
        }
        SalvageMode::Inspect
    } else if is_write_job {
        plan.mode
    } else {
        return (None, None);
    };

    if !cleanup_complete {
        let summary = SalvageSummary {
            mode: effective_mode.as_str().to_string(),
            git_repo: true,
            branch: None,
            salvage_branch: None,
            changed_files: 0,
            dirty_files: Vec::new(),
            diff_stat: None,
            unpushed_commits: 0,
            worktree_path: isolated_wt.map(|w| w.worktree_path.display().to_string()),
            worktree_cleaned: false,
            note: Some(
                "skipped salvage: child process cleanup incomplete; workspace preserved".into(),
            ),
        };
        return (Some(summary), None);
    }

    let summary = collect_and_apply_salvage(
        salvage_cwd,
        job_id,
        effective_mode,
        isolated_wt,
        &plan.redact_config,
    );
    let email_meta = (summary.git_repo
        && (summary.changed_files > 0
            || summary.unpushed_commits > 0
            || summary.salvage_branch.is_some()))
    .then(|| DoneSalvageMeta {
        branch: summary.branch.clone(),
        salvage_branch: summary.salvage_branch.clone(),
        changed_files: summary.changed_files,
        unpushed_commits: summary.unpushed_commits,
        diff_stat: summary.diff_stat.clone(),
        worktree_path: summary.worktree_path.clone(),
        worktree_cleaned: summary.worktree_cleaned,
        note: summary.note.clone(),
    });
    (Some(summary), email_meta)
}

pub(super) fn collect_and_apply_salvage(
    cwd: &Path,
    job_id: &str,
    mode: SalvageMode,
    worktree: Option<&IsolatedWorktree>,
    config: &Config,
) -> SalvageSummary {
    let wt_display = worktree.map(|w| w.worktree_path.display().to_string());
    if git_toplevel(cwd).is_none() {
        return SalvageSummary {
            mode: mode.as_str().to_string(),
            git_repo: false,
            branch: None,
            salvage_branch: None,
            changed_files: 0,
            dirty_files: Vec::new(),
            diff_stat: None,
            unpushed_commits: 0,
            worktree_path: wt_display,
            worktree_cleaned: false,
            note: None,
        };
    }

    let original_branch = collect_current_branch(cwd);
    let redacted_branch = original_branch
        .as_deref()
        .map(|b| redact_secrets(b, config));
    let diff_stat = collect_diff_stat(cwd, config);

    let status_res = collect_git_status_files(cwd, config);
    let commits_res = collect_commits_ahead(cwd, worktree.map(|w| w.base_sha.as_str()));
    let wip_ahead_res = match worktree {
        Some(wt) => collect_wip_branch_commits_ahead(wt),
        None => Ok(0),
    };

    let (changed_files, dirty_files, unpushed_commits, wip_commits_ahead) =
        match (status_res, commits_res, wip_ahead_res) {
            (Ok((changed, dirty)), Ok(commits), Ok(wip_ahead)) => {
                (changed, dirty, commits.max(wip_ahead), wip_ahead)
            }
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                return SalvageSummary {
                    mode: mode.as_str().to_string(),
                    git_repo: true,
                    branch: redacted_branch,
                    salvage_branch: None,
                    changed_files: 0,
                    dirty_files: Vec::new(),
                    diff_stat,
                    unpushed_commits: 0,
                    worktree_path: wt_display,
                    worktree_cleaned: false,
                    note: Some(truncate_redacted_note(
                        &format!("git inspection failed (fail-closed, workspace preserved): {e}"),
                        config,
                    )),
                };
            }
        };

    let has_remnants = changed_files > 0 || unpushed_commits > 0;
    let mut salvage_branch = None;
    let mut worktree_cleaned = false;
    let mut note: Option<String> = None;

    match mode {
        SalvageMode::Inspect => {
            if let Some(wt) = worktree
                && !has_remnants
            {
                worktree_cleaned = cleanup_worktree_and_branch(wt, true);
            }
        }
        SalvageMode::Clean => {
            if let Some(wt) = worktree {
                worktree_cleaned = cleanup_worktree_and_branch(wt, true);
            }
        }
        SalvageMode::WipBranch => {
            if has_remnants {
                let safe_id = sanitize_job_ref_component(job_id);
                let target_branch = format!("salvage/{safe_id}");
                let orig_head_sha = match git_head_sha(cwd) {
                    Ok(sha) => sha,
                    Err(e) => {
                        note = Some(format!(
                            "failed to resolve HEAD before salvage; WIP left in place: {e}"
                        ));
                        return SalvageSummary {
                            mode: mode.as_str().to_string(),
                            git_repo: true,
                            branch: redacted_branch,
                            salvage_branch: None,
                            changed_files,
                            dirty_files,
                            diff_stat,
                            unpushed_commits,
                            worktree_path: wt_display,
                            worktree_cleaned: false,
                            note: note.map(|n| truncate_redacted_note(&n, config)),
                        };
                    }
                };
                let checkout_ok = run_git(cwd, &["checkout", "-B", &target_branch])
                    .is_ok_and(|o| o.status_code == 0);
                if checkout_ok {
                    let mut commit_ok = true;
                    if changed_files > 0 {
                        let add_ok = run_git(cwd, &["add", "-A"]).is_ok_and(|o| o.status_code == 0);
                        let msg = format!("salvage: {safe_id}");
                        let committed = add_ok
                            && run_git(
                                cwd,
                                &[
                                    "-c",
                                    &format!("user.name={SALVAGE_AUTHOR_NAME}"),
                                    "-c",
                                    &format!("user.email={SALVAGE_AUTHOR_EMAIL}"),
                                    "commit",
                                    "-m",
                                    &msg,
                                ],
                            )
                            .is_ok_and(|o| o.status_code == 0);
                        commit_ok = committed;
                    }
                    if commit_ok {
                        let ref_verified = run_git(
                            cwd,
                            &[
                                "show-ref",
                                "--verify",
                                "--quiet",
                                &format!("refs/heads/{target_branch}"),
                            ],
                        )
                        .is_ok_and(|o| o.status_code == 0);
                        if ref_verified {
                            salvage_branch = Some(redact_secrets(&target_branch, config));
                            if let Some(wt) = worktree {
                                let delete_wip = wip_commits_ahead == 0
                                    || is_branch_ancestor_of(
                                        &wt.repo_root,
                                        &wt.wip_branch,
                                        &target_branch,
                                    );
                                worktree_cleaned = cleanup_worktree_and_branch(wt, delete_wip);
                                if !delete_wip {
                                    note = Some(format!(
                                        "salvage created, but kept {} because it is not an ancestor of {target_branch}",
                                        wt.wip_branch
                                    ));
                                }
                            } else if let Err(e) =
                                restore_head(cwd, original_branch.as_deref(), &orig_head_sha)
                            {
                                note = Some(format!(
                                    "salvage created, but failed to restore original HEAD: {e}"
                                ));
                            }
                        } else {
                            // Do NOT delete target_branch when commit succeeded; preserve it and report.
                            note = Some(format!(
                                "salvage commit succeeded but ref verification failed; preserved {target_branch}"
                            ));
                        }
                    } else {
                        let _ = run_git(cwd, &["reset"]);
                        let restore_res = if let Some(wt) = worktree {
                            if original_branch.as_deref() == Some(wt.wip_branch.as_str()) {
                                restore_head(cwd, Some(&wt.wip_branch), &orig_head_sha)
                            } else {
                                restore_head(cwd, original_branch.as_deref(), &orig_head_sha)
                            }
                        } else {
                            restore_head(cwd, original_branch.as_deref(), &orig_head_sha)
                        };
                        match restore_res {
                            Ok(()) => {
                                let _ = run_git(cwd, &["branch", "-D", &target_branch]);
                                note = Some(
                                    "failed to create salvage commit; WIP left in place".into(),
                                );
                            }
                            Err(e) => {
                                note = Some(format!(
                                    "failed to create salvage commit and restore HEAD: {e}"
                                ));
                            }
                        }
                    }
                } else {
                    note = Some("failed to switch to salvage branch; WIP left in place".into());
                }
            } else if let Some(wt) = worktree {
                worktree_cleaned = cleanup_worktree_and_branch(wt, true);
            }
        }
    }

    SalvageSummary {
        mode: mode.as_str().to_string(),
        git_repo: true,
        branch: redacted_branch,
        salvage_branch,
        changed_files,
        dirty_files,
        diff_stat,
        unpushed_commits,
        worktree_path: wt_display,
        worktree_cleaned,
        note: note.map(|n| truncate_redacted_note(&n, config)),
    }
}

#[derive(Debug)]
struct RegisteredWorktree {
    path: PathBuf,
    head: Option<String>,
    branch: Option<String>,
    locked: bool,
}

fn list_registered_worktrees(repo_root: &Path) -> Vec<RegisteredWorktree> {
    let Ok(out) = run_git(repo_root, &["worktree", "list", "--porcelain"]) else {
        return Vec::new();
    };
    if out.status_code != 0 {
        return Vec::new();
    }
    let mut result = Vec::new();
    let mut current: Option<RegisteredWorktree> = None;
    for line in out.stdout.lines() {
        if line.trim().is_empty() {
            if let Some(wt) = current.take() {
                result.push(wt);
            }
            continue;
        }
        if let Some(raw_path) = line.strip_prefix("worktree ") {
            if let Some(wt) = current.take() {
                result.push(wt);
            }
            let p = PathBuf::from(raw_path.trim());
            let canon = fs::canonicalize(&p).unwrap_or(p);
            current = Some(RegisteredWorktree {
                path: canon,
                head: None,
                branch: None,
                locked: false,
            });
        } else if let Some(wt) = current.as_mut() {
            if let Some(head) = line.strip_prefix("HEAD ") {
                wt.head = Some(head.trim().to_string());
            } else if let Some(branch) = line.strip_prefix("branch ") {
                wt.branch = Some(branch.trim().to_string());
            } else if line == "locked" || line.starts_with("locked ") {
                wt.locked = true;
            }
        }
    }
    if let Some(wt) = current {
        result.push(wt);
    }
    result
}

fn mtime_secs(path: &Path) -> Option<u64> {
    fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

fn latest_worktree_activity_secs(wt_path: &Path, fallback: u64) -> u64 {
    let mut latest = mtime_secs(wt_path).unwrap_or(fallback);
    if let Some(git_file_ts) = mtime_secs(&wt_path.join(".git")) {
        latest = latest.max(git_file_ts);
    }
    if let Ok(entries) = fs::read_dir(wt_path) {
        for entry in entries.flatten().take(64) {
            if let Some(ts) = mtime_secs(&entry.path()) {
                latest = latest.max(ts);
            }
        }
    }
    latest
}

#[cfg(test)]
pub fn prune_stale_salvage_artifacts(repo_dir: &Path, max_age_days: u64) -> SalvageGcReport {
    let empty_paths = std::collections::HashSet::new();
    let empty_ids = std::collections::HashSet::new();
    prune_stale_salvage_artifacts_with_active(repo_dir, max_age_days, &empty_paths, &empty_ids)
}

pub fn prune_stale_salvage_artifacts_with_active(
    repo_dir: &Path,
    max_age_days: u64,
    protected_worktrees: &std::collections::HashSet<PathBuf>,
    protected_job_ids: &std::collections::HashSet<String>,
) -> SalvageGcReport {
    let mut report = SalvageGcReport::default();
    let Some(raw_repo_root) = git_toplevel(repo_dir) else {
        return report;
    };
    let Ok(repo_root) = fs::canonicalize(&raw_repo_root) else {
        return report;
    };

    let _ = run_git(&repo_root, &["worktree", "prune"]);

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let max_age_secs = max_age_days.saturating_mul(86_400);
    let cutoff = now_secs.saturating_sub(max_age_secs);

    // 1. Prune stale, clean, merged worktrees registered to THIS repo inside its namespaced root.
    if let Ok((shared_root, wt_root)) = worktrees_namespace_for(&repo_root)
        && reject_if_symlink(&shared_root).is_ok()
        && reject_if_symlink(&wt_root).is_ok()
        && let Ok(canon_wt_root) = fs::canonicalize(&wt_root)
    {
        let registered = list_registered_worktrees(&repo_root);
        for wt in registered {
            if wt.path == repo_root || wt.locked || !wt.path.starts_with(&canon_wt_root) {
                continue;
            }
            let Some(name) = wt.path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !(name.starts_with("agy-") || name.starts_with("dsh-")) {
                continue;
            }
            if protected_worktrees.contains(&wt.path) || protected_job_ids.contains(name) {
                continue;
            }
            if reject_if_symlink(&wt.path).is_err() || !wt.path.is_dir() {
                continue;
            }
            let activity = latest_worktree_activity_secs(&wt.path, now_secs);
            if activity > cutoff {
                continue;
            }
            // Never GC a dirty or unreadable worktree.
            let is_clean = run_git(&wt.path, &["status", "--porcelain"])
                .is_ok_and(|o| o.status_code == 0 && o.stdout.trim().is_empty());
            if !is_clean {
                continue;
            }
            // Never GC a worktree whose HEAD has unmerged commits relative to main repo HEAD.
            let Some(wt_head) = wt.head.as_deref() else {
                continue;
            };
            let is_merged = run_git(
                &repo_root,
                &["merge-base", "--is-ancestor", wt_head, "HEAD"],
            )
            .is_ok_and(|o| o.status_code == 0);
            if !is_merged {
                continue;
            }
            let wt_str = wt.path.display().to_string();
            let removed = run_git(&repo_root, &["worktree", "remove", &wt_str])
                .is_ok_and(|o| o.status_code == 0);
            if removed && !wt.path.exists() {
                if let Some(branch_ref) = wt.branch.as_deref()
                    && let Some(short) = branch_ref.strip_prefix("refs/heads/wip/")
                {
                    let wip_name = format!("wip/{short}");
                    let _ = run_git(&repo_root, &["branch", "-d", &wip_name]);
                }
                report.pruned_worktrees.push(name.to_string());
            }
        }
    }

    // 2. Prune stale local salvage/* branches older than cutoff with verified salvage provenance.
    if let Ok(out) = run_git(
        &repo_root,
        &[
            "for-each-ref",
            "--format=%(refname:short)\t%(committerdate:unix)\t%(authoremail)\t%(committeremail)\t%(subject)",
            "refs/heads/salvage",
        ],
    ) && out.status_code == 0
    {
        let current = collect_current_branch(&repo_root);
        let expected_email = format!("<{SALVAGE_AUTHOR_EMAIL}>");
        for line in out.stdout.lines() {
            let mut parts = line.splitn(5, '\t');
            let (
                Some(branch),
                Some(ts_raw),
                Some(author_email),
                Some(committer_email),
                Some(subject),
            ) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            )
            else {
                continue;
            };
            if current.as_deref() == Some(branch) {
                continue;
            }
            if let Some(branch_id) = branch.strip_prefix("salvage/")
                && protected_job_ids.contains(branch_id)
            {
                continue;
            }
            if author_email.trim() != expected_email
                || committer_email.trim() != expected_email
                || !subject.starts_with("salvage: ")
            {
                continue;
            }
            let Ok(ts) = ts_raw.trim().parse::<u64>() else {
                continue;
            };
            if ts <= cutoff
                && run_git(&repo_root, &["branch", "-D", branch]).is_ok_and(|o| o.status_code == 0)
            {
                report.pruned_branches.push(branch.to_string());
            }
        }
    }

    report
}

#[cfg(test)]
mod tests;
