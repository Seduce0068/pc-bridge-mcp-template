//! Lightweight Push-notification sender for `[PC-DONE]` (manual PC binary swap /
//! service restart completion), `[CI-DONE]` (long-running GitHub Actions CI
//! completion), and `[MERGE-DONE]` (PR merge completion) emails delivered via
//! local `gwscli`.
//!
//! Security & hygiene invariants:
//! - Strict recipient email validation and single-line/Bidi/control sanitization.
//! - Secret-like tokens in summary text are redacted fail-closed before sending.
//! - Bridge/NTFY secret env vars are scrubbed before spawning `gh` or `gwscli`.
//! - Bounded pipe draining prevents pipe deadlocks and grandchild FD hangs.
//! - Zero external crates beyond `std`.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_EMAIL_TIMEOUT_SECS: u64 = 15;
const DEFAULT_CI_INTERVAL_SECS: u64 = 20;
const DEFAULT_CI_TIMEOUT_SECS: u64 = 1800;
const DEFAULT_CHECK_APPEAR_GRACE_SECS: u64 = 60;
const PIPE_REAP_GRACE_MS: u64 = 500;
const MAX_REPO_CHARS: usize = 80;
const MAX_PR_CHARS: usize = 64;
const MAX_SUMMARY_CHARS: usize = 200;
const MAX_SUBJECT_CHARS: usize = 300;
const MAX_OUTPUT_BYTES: usize = 16 * 1024;
const MAX_PR_BODY_BYTES: usize = 64 * 1024;
const MAX_ROUTE_CHARS: usize = 24;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Subcommand {
    PcDone {
        repo: String,
        summary: String,
        pr: String,
        status: String,
        exit_code: i32,
        route: Option<String>,
        to: Option<String>,
        dry_run: bool,
    },
    CiWatch {
        repo: String,
        pr: String,
        interval_secs: u64,
        timeout_secs: u64,
        route: Option<String>,
        to: Option<String>,
        dry_run: bool,
    },
    MergeWatch {
        repo: String,
        pr: String,
        interval_secs: u64,
        timeout_secs: u64,
        route: Option<String>,
        to: Option<String>,
        dry_run: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NotificationEmail {
    to: String,
    subject: String,
    body: String,
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let cmd = match parse_args(&args) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            print_usage();
            return ExitCode::from(2);
        }
    };

    let res = match cmd {
        Subcommand::PcDone {
            repo,
            summary,
            pr,
            status,
            exit_code,
            route,
            to,
            dry_run,
        } => run_pc_done(
            &repo,
            &summary,
            &pr,
            &status,
            exit_code,
            route.as_deref(),
            to.as_deref(),
            dry_run,
        ),
        Subcommand::CiWatch {
            repo,
            pr,
            interval_secs,
            timeout_secs,
            route,
            to,
            dry_run,
        } => run_ci_watch(
            &repo,
            &pr,
            interval_secs,
            timeout_secs,
            route.as_deref(),
            to.as_deref(),
            dry_run,
        ),
        Subcommand::MergeWatch {
            repo,
            pr,
            interval_secs,
            timeout_secs,
            route,
            to,
            dry_run,
        } => run_merge_watch(
            &repo,
            &pr,
            interval_secs,
            timeout_secs,
            route.as_deref(),
            to.as_deref(),
            dry_run,
        ),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    eprintln!(
        "Usage:\n  \
         pc-done-notify pc-done --repo <name> [--summary <text>] [--pr <ref>] [--status completed|failed] [--route <tag>] [--to <email>] [--dry-run]\n  \
         pc-done-notify ci-watch --repo <owner/repo> --pr <number> [--interval <secs>] [--timeout <secs>] [--route <tag>] [--to <email>] [--dry-run]\n  \
         pc-done-notify merge-watch --repo <owner/repo> --pr <number> [--interval <secs>] [--timeout <secs>] [--route <tag>] [--to <email>] [--dry-run]"
    );
}

fn parse_args(args: &[String]) -> Result<Subcommand, String> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    let rest = &args[1..];
    match sub {
        "pc-done" => {
            let mut repo = None;
            let mut summary = String::from("PC operation completed");
            let mut pr = String::from("none");
            let mut status = String::from("completed");
            let mut route = None;
            let mut to = None;
            let mut dry_run = false;

            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--repo" => {
                        repo = Some(next_value(rest, &mut i, "--repo")?);
                    }
                    "--summary" => {
                        summary = next_value(rest, &mut i, "--summary")?;
                    }
                    "--pr" => {
                        pr = next_value(rest, &mut i, "--pr")?;
                    }
                    "--status" => {
                        status = next_value(rest, &mut i, "--status")?;
                    }
                    "--route" => {
                        let raw = next_value(rest, &mut i, "--route")?;
                        route = Some(validate_route(&raw)?);
                    }
                    "--to" => {
                        to = Some(next_value(rest, &mut i, "--to")?);
                    }
                    "--dry-run" => {
                        dry_run = true;
                        i += 1;
                    }
                    other => return Err(format!("unknown flag for pc-done: {other}")),
                }
            }
            let repo = repo.ok_or_else(|| "pc-done requires --repo <name>".to_string())?;
            let (norm_status, exit_code) = match status.trim().to_ascii_lowercase().as_str() {
                "completed" | "ok" => ("completed".to_string(), 0),
                "failed" | "error" => ("failed".to_string(), 1),
                other => {
                    return Err(format!(
                        "invalid --status '{other}' (expected completed or failed)"
                    ));
                }
            };
            Ok(Subcommand::PcDone {
                repo,
                summary,
                pr,
                status: norm_status,
                exit_code,
                route,
                to,
                dry_run,
            })
        }
        "ci-watch" | "merge-watch" => {
            let mut repo = None;
            let mut pr = None;
            let mut interval_secs = DEFAULT_CI_INTERVAL_SECS;
            let mut timeout_secs = DEFAULT_CI_TIMEOUT_SECS;
            let mut route = None;
            let mut to = None;
            let mut dry_run = false;

            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--repo" => {
                        repo = Some(next_value(rest, &mut i, "--repo")?);
                    }
                    "--pr" => {
                        pr = Some(next_value(rest, &mut i, "--pr")?);
                    }
                    "--interval" => {
                        let raw = next_value(rest, &mut i, "--interval")?;
                        interval_secs = raw
                            .parse::<u64>()
                            .map_err(|_| format!("invalid --interval '{raw}'"))?
                            .clamp(5, 300);
                    }
                    "--timeout" => {
                        let raw = next_value(rest, &mut i, "--timeout")?;
                        timeout_secs = raw
                            .parse::<u64>()
                            .map_err(|_| format!("invalid --timeout '{raw}'"))?
                            .clamp(10, 7200);
                    }
                    "--route" => {
                        let raw = next_value(rest, &mut i, "--route")?;
                        route = Some(validate_route(&raw)?);
                    }
                    "--to" => {
                        to = Some(next_value(rest, &mut i, "--to")?);
                    }
                    "--dry-run" => {
                        dry_run = true;
                        i += 1;
                    }
                    other => return Err(format!("unknown flag for {sub}: {other}")),
                }
            }
            let repo = repo.ok_or_else(|| format!("{sub} requires --repo <owner/repo>"))?;
            if !is_valid_owner_repo(&repo) {
                return Err(format!("invalid --repo '{repo}' (expected owner/repo)"));
            }
            let pr_raw = pr.ok_or_else(|| format!("{sub} requires --pr <number>"))?;
            let pr_num = pr_raw.trim().trim_start_matches('#');
            let pr_parsed = pr_num
                .parse::<u64>()
                .ok()
                .filter(|&n| n > 0 && pr_num.chars().all(|c| c.is_ascii_digit()))
                .ok_or_else(|| format!("invalid --pr '{pr_raw}' (expected positive integer)"))?;
            if sub == "ci-watch" {
                Ok(Subcommand::CiWatch {
                    repo,
                    pr: pr_parsed.to_string(),
                    interval_secs,
                    timeout_secs,
                    route,
                    to,
                    dry_run,
                })
            } else {
                Ok(Subcommand::MergeWatch {
                    repo,
                    pr: pr_parsed.to_string(),
                    interval_secs,
                    timeout_secs,
                    route,
                    to,
                    dry_run,
                })
            }
        }
        other => Err(format!("unknown subcommand '{other}'")),
    }
}

fn next_value(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    let val = args
        .get(*idx + 1)
        .ok_or_else(|| format!("missing value for {flag}"))?
        .clone();
    *idx += 2;
    Ok(val)
}

fn validate_route(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_ROUTE_CHARS {
        return Err(format!(
            "invalid --route '{raw}' (expected 1..={MAX_ROUTE_CHARS} ASCII [A-Z0-9_-])"
        ));
    }
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return Err("invalid --route (empty)".to_string());
    };
    if !first.is_ascii_alphanumeric()
        || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(format!(
            "invalid --route '{raw}' (must start with ASCII alphanumeric and use only [A-Z0-9_-])"
        ));
    }
    Ok(trimmed.to_ascii_uppercase())
}

fn parse_notify_route_trailer(body: &str) -> Option<String> {
    let mut active_fence: Option<(char, usize)> = None;
    for line in body.lines() {
        let indented = line.starts_with("    ") || line.starts_with('\t');
        let trimmed = line.trim_start();
        if let Some((fence_ch, fence_len)) = active_fence {
            if !indented {
                let run = trimmed.chars().take_while(|&c| c == fence_ch).count();
                if run >= fence_len && trimmed[run..].trim().is_empty() {
                    active_fence = None;
                }
            }
            continue;
        }
        if indented {
            continue;
        }
        if let Some(first) = trimmed.chars().next().filter(|&c| c == '`' || c == '~') {
            let run = trimmed.chars().take_while(|&c| c == first).count();
            if run >= 3 {
                active_fence = Some((first, run));
                continue;
            }
        }
        let Some((key, val)) = trimmed.trim().split_once(':') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("Notify-Route")
            && let Ok(tag) = validate_route(val)
        {
            return Some(tag);
        }
    }
    None
}

fn normalize_head_oid(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if (7..=64).contains(&trimmed.len()) && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

fn should_rewatch_for_new_head(prev_sha: Option<&str>, current_sha: Option<&str>) -> bool {
    match (prev_sha, current_sha) {
        (Some(prev), Some(curr)) if !prev.is_empty() && !curr.is_empty() => prev != curr,
        _ => false,
    }
}

fn is_no_checks_reported(out: &[u8], err: &[u8]) -> bool {
    let out_s = String::from_utf8_lossy(out).to_ascii_lowercase();
    let err_s = String::from_utf8_lossy(err).to_ascii_lowercase();
    out_s.contains("no checks reported") || err_s.contains("no checks reported")
}

fn is_valid_owner_repo(raw: &str) -> bool {
    let Some((owner, name)) = raw.split_once('/') else {
        return false;
    };
    !owner.is_empty()
        && !name.is_empty()
        && !name.contains('/')
        && owner
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn resolve_recipient(cli_to: Option<&str>) -> Result<String, String> {
    if let Some(raw) = cli_to {
        return normalize_email(raw)
            .ok_or_else(|| "invalid recipient email passed via --to".to_string());
    }
    if let Ok(env_to) = env::var("PC_BRIDGE_DSH_DONE_EMAIL_TO")
        && let Some(valid) = normalize_email(&env_to)
    {
        return Ok(valid);
    }
    if let Some(home) = env::var_os("HOME").map(PathBuf::from)
        && let Some(found) = read_email_from_systemd_dropin(
            &home.join(".config/systemd/user/pc-bridge-mcp.service.d/done-email.conf"),
        )
    {
        return Ok(found);
    }
    Err(
        "recipient email not configured (pass --to, set PC_BRIDGE_DSH_DONE_EMAIL_TO, or configure done-email.conf)"
            .to_string(),
    )
}

fn read_email_from_systemd_dropin(path: &Path) -> Option<String> {
    let content = fs::read_to_string(path).ok()?;
    for line in content.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("Environment=") else {
            continue;
        };
        let unquoted = rest.trim_matches('"');
        if let Some(val) = unquoted.strip_prefix("PC_BRIDGE_DSH_DONE_EMAIL_TO=")
            && let Some(valid) = normalize_email(val)
        {
            return Some(valid);
        }
    }
    None
}

fn resolve_gwscli_program() -> String {
    if let Ok(custom) = env::var("PC_BRIDGE_DSH_DONE_GWSCLI_PATH") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Some(home) = env::var_os("HOME").map(PathBuf::from) {
        let candidate = home.join(".local/bin/gwscli");
        if candidate.is_file() {
            return candidate.display().to_string();
        }
    }
    "gwscli".to_string()
}

fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("PC_BRIDGE_")
        || upper.starts_with("PC_CLI_")
        || upper.starts_with("NTFY_")
        || upper.starts_with("HA_TOKEN")
        || upper.ends_with("_BRIDGE_TOKEN")
}

fn scrub_child_env(cmd: &mut Command) {
    for (k, _) in env::vars_os() {
        if let Some(key) = k.to_str()
            && is_sensitive_env_key(key)
        {
            cmd.env_remove(key);
        }
    }
}

fn spawn_pipe_drain<R: Read + Send + 'static>(
    mut reader: R,
    max_keep_bytes: usize,
    keep_tail: bool,
) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut kept = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if max_keep_bytes == 0 {
                        continue;
                    }
                    if keep_tail {
                        kept.extend_from_slice(&chunk[..n]);
                        if kept.len() > max_keep_bytes {
                            let drop = kept.len() - max_keep_bytes;
                            kept.drain(..drop);
                        }
                    } else if kept.len() < max_keep_bytes {
                        let remaining = max_keep_bytes - kept.len();
                        kept.extend_from_slice(&chunk[..n.min(remaining)]);
                    }
                }
            }
        }
        let _ = tx.send(kept);
    });
    rx
}

fn collect_pipe_bounded(rx: Option<mpsc::Receiver<Vec<u8>>>, grace: Duration) -> Vec<u8> {
    rx.and_then(|r| r.recv_timeout(grace).ok())
        .unwrap_or_default()
}

fn last_non_empty_line(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .map(str::trim)
        .unwrap_or("")
        .to_string()
}

type CmdOutput = (std::process::ExitStatus, Vec<u8>, Vec<u8>);

/// Runs `gh` with scrubbed env and bounded stdout/stderr draining.
/// Returns `Ok(None)` when the invocation timed out.
fn run_gh_bounded(
    args: &[&str],
    timeout: Duration,
    max_keep_bytes: usize,
    keep_tail: bool,
    poll_sleep: Duration,
) -> Result<Option<CmdOutput>, String> {
    let mut cmd = Command::new("gh");
    scrub_child_env(&mut cmd);
    let mut child = cmd
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn gh: {e}"))?;

    let stdout_rx = child
        .stdout
        .take()
        .map(|r| spawn_pipe_drain(r, max_keep_bytes, keep_tail));
    let stderr_rx = child
        .stderr
        .take()
        .map(|r| spawn_pipe_drain(r, MAX_OUTPUT_BYTES, false));

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(poll_sleep);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed waiting on gh: {e}"));
            }
        }
    };

    let grace = Duration::from_millis(PIPE_REAP_GRACE_MS);
    let out_buf = collect_pipe_bounded(stdout_rx, grace);
    let err_buf = collect_pipe_bounded(stderr_rx, grace);
    Ok(status.map(|st| (st, out_buf, err_buf)))
}

fn fetch_pr_head_oid(repo: &str, pr: &str, timeout: Duration) -> Option<String> {
    let args = [
        "pr",
        "view",
        pr,
        "--repo",
        repo,
        "--json",
        "headRefOid",
        "--jq",
        ".headRefOid",
    ];
    let (status, out_buf, _) =
        run_gh_bounded(&args, timeout, 1024, false, Duration::from_millis(100)).ok()??;
    if !status.success() {
        return None;
    }
    normalize_head_oid(&last_non_empty_line(&out_buf))
}

fn fetch_pr_notify_route(repo: &str, pr: &str, timeout: Duration) -> Option<String> {
    let args = [
        "pr", "view", pr, "--repo", repo, "--json", "body", "--jq", ".body",
    ];
    let (status, out_buf, _) = run_gh_bounded(
        &args,
        timeout,
        MAX_PR_BODY_BYTES,
        true,
        Duration::from_millis(100),
    )
    .ok()??;
    if !status.success() {
        return None;
    }
    let slice = if out_buf.len() >= MAX_PR_BODY_BYTES {
        out_buf
            .iter()
            .position(|&b| b == b'\n')
            .map_or(&out_buf[..], |i| &out_buf[i + 1..])
    } else {
        &out_buf[..]
    };
    let body = String::from_utf8_lossy(slice);
    parse_notify_route_trailer(&body)
}

#[allow(clippy::too_many_arguments)]
fn run_pc_done(
    repo: &str,
    summary: &str,
    pr: &str,
    status: &str,
    exit_code: i32,
    route: Option<&str>,
    cli_to: Option<&str>,
    dry_run: bool,
) -> Result<(), String> {
    let to = resolve_recipient(cli_to)?;
    let job_id = format!("pc-{}", unix_now_secs());
    let msg = build_notification_email(
        "[PC-DONE]",
        "PC",
        &job_id,
        status,
        Some(exit_code),
        repo,
        pr,
        summary,
        route,
        &to,
    )?;
    deliver_email(&msg, dry_run)
}

fn resolve_effective_route(
    cli_route: Option<&str>,
    repo: &str,
    pr: &str,
    dry_run: bool,
) -> Option<String> {
    if let Some(r) = cli_route {
        return Some(r.to_string());
    }
    if dry_run {
        return None;
    }
    fetch_pr_notify_route(repo, pr, Duration::from_secs(DEFAULT_EMAIL_TIMEOUT_SECS))
}

fn run_ci_watch(
    repo: &str,
    pr: &str,
    interval_secs: u64,
    timeout_secs: u64,
    route: Option<&str>,
    cli_to: Option<&str>,
    dry_run: bool,
) -> Result<(), String> {
    let to = resolve_recipient(cli_to)?;
    let (status, exit_code, summary) = if dry_run {
        (
            "passed".to_string(),
            Some(0),
            format!("dry-run CI watch for {repo}#{pr}"),
        )
    } else {
        watch_gh_pr_checks(repo, pr, interval_secs, Duration::from_secs(timeout_secs))?
    };
    let effective_route = resolve_effective_route(route, repo, pr, dry_run);
    let job_id = format!("ci-{pr}-{}", unix_now_secs());
    let pr_label = format!("#{pr}");
    let msg = build_notification_email(
        "[CI-DONE]",
        "CI",
        &job_id,
        &status,
        exit_code,
        repo,
        &pr_label,
        &summary,
        effective_route.as_deref(),
        &to,
    )?;
    deliver_email(&msg, dry_run)
}

fn run_merge_watch(
    repo: &str,
    pr: &str,
    interval_secs: u64,
    timeout_secs: u64,
    route: Option<&str>,
    cli_to: Option<&str>,
    dry_run: bool,
) -> Result<(), String> {
    let to = resolve_recipient(cli_to)?;
    let (status, exit_code, summary) = if dry_run {
        (
            "merged".to_string(),
            Some(0),
            format!("dry-run merge watch for {repo}#{pr}"),
        )
    } else {
        watch_gh_pr_merge(repo, pr, interval_secs, Duration::from_secs(timeout_secs))?
    };
    let effective_route = resolve_effective_route(route, repo, pr, dry_run);
    let job_id = format!("merge-{pr}-{}", unix_now_secs());
    let pr_label = format!("#{pr}");
    let msg = build_notification_email(
        "[MERGE-DONE]",
        "MERGE",
        &job_id,
        &status,
        exit_code,
        repo,
        &pr_label,
        &summary,
        effective_route.as_deref(),
        &to,
    )?;
    deliver_email(&msg, dry_run)
}

fn watch_gh_pr_merge(
    repo: &str,
    pr: &str,
    interval_secs: u64,
    timeout: Duration,
) -> Result<(String, Option<i32>, String), String> {
    let start = Instant::now();
    let interval = Duration::from_secs(interval_secs);
    let query_timeout = Duration::from_secs(DEFAULT_EMAIL_TIMEOUT_SECS);
    let args = [
        "pr",
        "view",
        pr,
        "--repo",
        repo,
        "--json",
        "state,mergeCommit",
        "--jq",
        "[.state, (.mergeCommit.oid // \"none\")] | join(\"\t\")",
    ];
    loop {
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Ok((
                "timed_out".to_string(),
                None,
                format!(
                    "Merge watch timed out after {}s for {repo}#{pr}",
                    timeout.as_secs()
                ),
            ));
        }
        if let Some((status, out_buf, _)) = run_gh_bounded(
            &args,
            query_timeout.min(remaining),
            MAX_OUTPUT_BYTES,
            false,
            Duration::from_millis(100),
        )? && status.success()
        {
            let line = last_non_empty_line(&out_buf);
            let mut parts = line.split('\t');
            let pr_state = parts.next().unwrap_or("").trim();
            let merge_oid = parts.next().unwrap_or("none").trim();
            if pr_state.eq_ignore_ascii_case("MERGED") {
                return Ok((
                    "merged".to_string(),
                    Some(0),
                    format!("PR {repo}#{pr} merged (commit {merge_oid})"),
                ));
            }
            if pr_state.eq_ignore_ascii_case("CLOSED") {
                return Ok((
                    "closed".to_string(),
                    Some(1),
                    format!("PR {repo}#{pr} closed without merge"),
                ));
            }
        }

        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Ok((
                "timed_out".to_string(),
                None,
                format!(
                    "Merge watch timed out after {}s for {repo}#{pr}",
                    timeout.as_secs()
                ),
            ));
        }
        thread::sleep(interval.min(remaining));
    }
}

fn watch_gh_pr_checks(
    repo: &str,
    pr: &str,
    interval_secs: u64,
    timeout: Duration,
) -> Result<(String, Option<i32>, String), String> {
    let start = Instant::now();
    let interval = Duration::from_secs(interval_secs);
    let query_timeout = Duration::from_secs(DEFAULT_EMAIL_TIMEOUT_SECS);
    let check_appear_grace = Duration::from_secs(DEFAULT_CHECK_APPEAR_GRACE_SECS);
    let mut no_checks_deadline = start + check_appear_grace;
    let mut watched_sha = fetch_pr_head_oid(repo, pr, query_timeout.min(timeout));
    let mut retried_missing_head = false;

    let interval_str = interval_secs.to_string();
    let args = [
        "pr",
        "checks",
        pr,
        "--repo",
        repo,
        "--watch",
        "--interval",
        interval_str.as_str(),
    ];

    loop {
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Ok((
                "timed_out".to_string(),
                None,
                format!(
                    "CI watch timed out after {}s for {repo}#{pr}",
                    timeout.as_secs()
                ),
            ));
        }

        let Some((status, out_buf, err_buf)) = run_gh_bounded(
            &args,
            remaining,
            MAX_OUTPUT_BYTES,
            false,
            Duration::from_millis(250),
        )?
        else {
            return Ok((
                "timed_out".to_string(),
                None,
                format!(
                    "CI watch timed out after {}s for {repo}#{pr}",
                    timeout.as_secs()
                ),
            ));
        };

        let code = status.code().unwrap_or(1);
        let now = Instant::now();
        let remaining_after = timeout.saturating_sub(start.elapsed());

        // Right after push, GitHub may report "no checks reported" before workflows register.
        if code != 0
            && is_no_checks_reported(&out_buf, &err_buf)
            && now < no_checks_deadline
            && !remaining_after.is_zero()
        {
            let grace_left = no_checks_deadline.saturating_duration_since(now);
            thread::sleep(interval.min(grace_left).min(remaining_after));
            let rem_after_sleep = timeout.saturating_sub(start.elapsed());
            if !rem_after_sleep.is_zero()
                && let Some(sha) = fetch_pr_head_oid(repo, pr, query_timeout.min(rem_after_sleep))
            {
                if should_rewatch_for_new_head(watched_sha.as_deref(), Some(&sha)) {
                    no_checks_deadline = Instant::now() + check_appear_grace;
                }
                watched_sha = Some(sha);
            }
            continue;
        }

        // Guard against follow-up pushes that arrived while we were watching an older commit.
        if !remaining_after.is_zero() {
            let current_sha = fetch_pr_head_oid(repo, pr, query_timeout.min(remaining_after));
            if should_rewatch_for_new_head(watched_sha.as_deref(), current_sha.as_deref()) {
                watched_sha = current_sha;
                no_checks_deadline = Instant::now() + check_appear_grace;
                continue;
            }
            if watched_sha.is_none()
                && current_sha.is_some()
                && !retried_missing_head
                && remaining_after > query_timeout
            {
                retried_missing_head = true;
                watched_sha = current_sha;
                continue;
            }
        }

        let last_line = {
            let out_line = last_non_empty_line(&out_buf);
            if out_line.is_empty() {
                last_non_empty_line(&err_buf)
            } else {
                out_line
            }
        };

        if code == 0 {
            let summary = if last_line.is_empty() {
                format!("All CI checks passed for {repo}#{pr}")
            } else {
                format!("CI passed for {repo}#{pr}: {last_line}")
            };
            return Ok(("passed".to_string(), Some(0), summary));
        } else {
            let summary = if last_line.is_empty() {
                format!("CI checks failed (exit {code}) for {repo}#{pr}")
            } else {
                format!("CI failed for {repo}#{pr}: {last_line}")
            };
            return Ok(("failed".to_string(), Some(code), summary));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_notification_email(
    tag: &str,
    label: &str,
    job_id: &str,
    status: &str,
    exit_code: Option<i32>,
    repo: &str,
    pr: &str,
    summary: &str,
    route: Option<&str>,
    to: &str,
) -> Result<NotificationEmail, String> {
    let to_norm = normalize_email(to).ok_or_else(|| "invalid recipient email".to_string())?;
    let clean_repo = sanitize_repo(repo);
    let clean_pr = sanitize_pr(pr);
    let clean_summary = sanitize_summary(summary);
    let exit_str = exit_code
        .map(|c| c.to_string())
        .unwrap_or_else(|| "none".to_string());
    let norm_route = match route {
        Some(raw) => Some(validate_route(raw)?),
        None => None,
    };

    let base_subject = if clean_pr != "none" {
        format!("{tag} {label} {status} {clean_repo}{clean_pr}")
    } else {
        format!("{tag} {label} {status} {job_id} ({clean_repo})")
    };
    let subject = match norm_route {
        Some(r) => format!("{base_subject} [ROUTE:{r}]"),
        None => base_subject,
    };
    let subject = truncate_chars(&clean_text(&subject), MAX_SUBJECT_CHARS);
    if subject.is_empty() || !is_safe_line(&subject) {
        return Err("invalid subject".to_string());
    }
    let body = format!(
        "job_id: {job_id}\nstatus: {status}\nexit_code: {exit_str}\nrepo: {clean_repo}\npr: {clean_pr}\nsummary: {clean_summary}"
    );
    if body.split('\n').count() != 6 || !body.chars().all(|c| c == '\n' || is_safe_line_char(c)) {
        return Err("invalid body".to_string());
    }
    Ok(NotificationEmail {
        to: to_norm,
        subject,
        body,
    })
}

fn deliver_email(msg: &NotificationEmail, dry_run: bool) -> Result<(), String> {
    if dry_run {
        println!(
            "DRY-RUN\nto: {}\nsubject: {}\n---\n{}",
            msg.to, msg.subject, msg.body
        );
        return Ok(());
    }
    let gwscli = resolve_gwscli_program();
    let mut cmd = Command::new(&gwscli);
    scrub_child_env(&mut cmd);
    let mut child = cmd
        .args([
            "gmail",
            "send_message",
            "--to",
            msg.to.as_str(),
            "--subject",
            msg.subject.as_str(),
            "--body",
            msg.body.as_str(),
        ])
        .env("GOOGLE_LOGTOSTDERR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn {gwscli}: {e}"))?;

    let stdout_rx = child
        .stdout
        .take()
        .map(|r| spawn_pipe_drain(r, 4096, false));
    let stderr_rx = child
        .stderr
        .take()
        .map(|r| spawn_pipe_drain(r, 4096, false));

    let timeout = Duration::from_secs(DEFAULT_EMAIL_TIMEOUT_SECS);
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("gwscli timed out after {}s", timeout.as_secs()));
                }
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed waiting on gwscli: {e}"));
            }
        }
    };

    let grace = Duration::from_millis(PIPE_REAP_GRACE_MS);
    let _ = collect_pipe_bounded(stdout_rx, grace);
    let err_buf = collect_pipe_bounded(stderr_rx, grace);

    if status.success() {
        println!("sent: {}", msg.subject);
        return Ok(());
    }
    let detail = sanitize_summary(&String::from_utf8_lossy(&err_buf));
    Err(format!(
        "gwscli exited with status {:?}: {detail}",
        status.code()
    ))
}

fn normalize_email(raw: &str) -> Option<String> {
    let email = raw.trim();
    if email.is_empty()
        || email.len() > 254
        || email
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_bidi_control(c))
    {
        return None;
    }
    let (local, domain) = email.split_once('@')?;
    if domain.contains('@')
        || local.is_empty()
        || local.len() > 64
        || domain.is_empty()
        || domain.len() > 253
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
    {
        return None;
    }
    if !local
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-'))
    {
        return None;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return None;
        }
    }
    let tld = labels.last()?;
    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    Some(email.to_string())
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

fn is_safe_line_char(c: char) -> bool {
    !c.is_control() && !is_bidi_control(c) && c != '\u{2028}' && c != '\u{2029}'
}

fn is_safe_line(value: &str) -> bool {
    value.chars().all(is_safe_line_char)
}

fn clean_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if is_bidi_control(c) {
            continue;
        }
        if c.is_control() || c.is_whitespace() || matches!(c, '\u{2028}' | '\u{2029}') {
            if !out.is_empty() && !out.ends_with(' ') {
                out.push(' ');
            }
        } else {
            out.push(c);
        }
    }
    out.trim().to_string()
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_string();
    }
    value
        .chars()
        .take(max_chars)
        .collect::<String>()
        .trim_end()
        .to_string()
}

fn redact_secret_tokens(raw: &str) -> String {
    let mut out = Vec::new();
    let mut redact_next = false;
    for word in raw.split_whitespace() {
        let lower = word.to_ascii_lowercase();
        let trimmed_lower = lower.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';'));
        if redact_next {
            out.push("[REDACTED]");
            // Keep redacting if this word is an auth scheme (e.g. `Authorization: Bearer <token>`)
            redact_next = matches!(trimmed_lower, "bearer" | "basic" | "token");
            continue;
        }
        if matches!(
            trimmed_lower,
            "bearer" | "basic" | "authorization:" | "x-api-key:" | "x-bridge-token:"
        ) {
            out.push("[REDACTED]");
            redact_next = true;
            continue;
        }
        if trimmed_lower.starts_with("gho_")
            || trimmed_lower.starts_with("ghp_")
            || trimmed_lower.starts_with("ghs_")
            || trimmed_lower.starts_with("github_pat_")
            || trimmed_lower.starts_with("sk-")
            || trimmed_lower.starts_with("ya29.")
            || trimmed_lower.starts_with("bearer:")
            || trimmed_lower.starts_with("authorization:")
            || trimmed_lower.contains("token=")
            || trimmed_lower.contains("password=")
            || trimmed_lower.contains("secret=")
            || trimmed_lower.contains("api_key=")
        {
            out.push("[REDACTED]");
        } else {
            out.push(word);
        }
    }
    out.join(" ")
}

fn sanitize_repo(raw: &str) -> String {
    let cleaned = clean_text(raw);
    let filtered: String = cleaned
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = truncate_chars(&filtered, MAX_REPO_CHARS)
        .trim_matches(|c: char| matches!(c, '_' | '.' | '/'))
        .to_string();
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed
    }
}

fn sanitize_pr(raw: &str) -> String {
    let cleaned = clean_text(raw);
    if cleaned.is_empty() || cleaned.eq_ignore_ascii_case("none") {
        return "none".to_string();
    }
    let filtered: String = cleaned
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '#' | '-' | '_' | '/' | '.'))
        .collect();
    let truncated = truncate_chars(&filtered, MAX_PR_CHARS);
    if truncated.is_empty() {
        "none".to_string()
    } else {
        truncated
    }
}

fn sanitize_summary(raw: &str) -> String {
    let cleaned = clean_text(raw);
    let redacted = redact_secret_tokens(&cleaned);
    let truncated = truncate_chars(&redacted, MAX_SUMMARY_CHARS);
    if truncated.is_empty() {
        "none".to_string()
    } else {
        truncated
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_pc_done_and_ci_watch_args() {
        let pc = parse_args(&[
            "pc-done".into(),
            "--repo".into(),
            "policy-guard".into(),
            "--summary".into(),
            "rebuilt hook".into(),
            "--dry-run".into(),
        ])
        .expect("parse pc-done");
        assert_eq!(
            pc,
            Subcommand::PcDone {
                repo: "policy-guard".into(),
                summary: "rebuilt hook".into(),
                pr: "none".into(),
                status: "completed".into(),
                exit_code: 0,
                route: None,
                to: None,
                dry_run: true,
            }
        );

        let ci = parse_args(&[
            "ci-watch".into(),
            "--repo".into(),
            "Seduce0068/policy-guard".into(),
            "--pr".into(),
            "#52".into(),
            "--interval".into(),
            "15".into(),
        ])
        .expect("parse ci-watch");
        assert_eq!(
            ci,
            Subcommand::CiWatch {
                repo: "Seduce0068/policy-guard".into(),
                pr: "52".into(),
                interval_secs: 15,
                timeout_secs: DEFAULT_CI_TIMEOUT_SECS,
                route: None,
                to: None,
                dry_run: false,
            }
        );

        let mg = parse_args(&[
            "merge-watch".into(),
            "--repo".into(),
            "<owner>/agent-hub".into(),
            "--pr".into(),
            "72".into(),
            "--route".into(),
            "audit-1".into(),
            "--dry-run".into(),
        ])
        .expect("parse merge-watch");
        assert_eq!(
            mg,
            Subcommand::MergeWatch {
                repo: "<owner>/agent-hub".into(),
                pr: "72".into(),
                interval_secs: DEFAULT_CI_INTERVAL_SECS,
                timeout_secs: DEFAULT_CI_TIMEOUT_SECS,
                route: Some("AUDIT-1".into()),
                to: None,
                dry_run: true,
            }
        );
    }

    #[test]
    fn rejects_invalid_ci_watch_repo_or_pr() {
        assert!(
            parse_args(&[
                "ci-watch".into(),
                "--repo".into(),
                "not-owner-repo".into(),
                "--pr".into(),
                "12".into(),
            ])
            .is_err()
        );
        assert!(
            parse_args(&[
                "ci-watch".into(),
                "--repo".into(),
                "Seduce0068/policy-guard".into(),
                "--pr".into(),
                "abc".into(),
            ])
            .is_err()
        );
        assert!(
            parse_args(&[
                "ci-watch".into(),
                "--repo".into(),
                "Seduce0068/policy-guard".into(),
                "--pr".into(),
                "0".into(),
            ])
            .is_err()
        );
    }

    #[test]
    fn builds_sanitized_structured_notification_email() {
        let msg = build_notification_email(
            "[PC-DONE]",
            "PC",
            "pc-123",
            "completed",
            Some(0),
            "policy-guard",
            "none",
            "rebuilt Authorization: Bearer eyJauthSecret Basic dXNlcjpwYXNz token=secret123 gho_abcdef\n\u{202e}line2",
            None,
            "user@example.com",
        )
        .expect("build email");
        assert_eq!(msg.to, "user@example.com");
        assert_eq!(msg.subject, "[PC-DONE] PC completed pc-123 (policy-guard)");
        assert_eq!(msg.body.lines().count(), 6);
        assert!(!msg.body.contains("eyJauthSecret"));
        assert!(!msg.body.contains("dXNlcjpwYXNz"));
        assert!(!msg.body.contains("secret123"));
        assert!(!msg.body.contains("gho_abcdef"));
        assert!(!msg.body.contains('\u{202e}'));
        assert!(msg.body.contains("[REDACTED]"));

        let routed = build_notification_email(
            "[MERGE-DONE]",
            "MERGE",
            "merge-72-1",
            "merged",
            Some(0),
            "<owner>/agent-hub",
            "#72",
            "PR <owner>/agent-hub#72 merged",
            Some("audit"),
            "user@example.com",
        )
        .expect("build routed merge email");
        assert_eq!(
            routed.subject,
            "[MERGE-DONE] MERGE merged <owner>/agent-hub#72 [ROUTE:AUDIT]"
        );
        assert_eq!(routed.body.lines().count(), 6);
    }

    #[test]
    fn sensitive_env_keys_are_identified_for_scrubbing() {
        assert!(is_sensitive_env_key("PC_BRIDGE_TOKEN"));
        assert!(is_sensitive_env_key("PC_CLI_TOKEN"));
        assert!(is_sensitive_env_key("NTFY_TOPIC"));
        assert!(is_sensitive_env_key("HA_TOKEN"));
        assert!(!is_sensitive_env_key("PATH"));
        assert!(!is_sensitive_env_key("HOME"));
    }

    #[test]
    fn bounded_pipe_collection_does_not_hang_on_open_channel() {
        let (_tx, rx) = mpsc::channel::<Vec<u8>>();
        let start = Instant::now();
        let data = collect_pipe_bounded(Some(rx), Duration::from_millis(50));
        assert!(data.is_empty());
        assert!(start.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn reads_recipient_from_systemd_dropin() {
        let tmp = env::temp_dir().join(format!("pc-done-dropin-{}.conf", std::process::id()));
        fs::write(
            &tmp,
            "[Service]\nEnvironment=PC_BRIDGE_DSH_DONE_EMAIL_ENABLED=true\nEnvironment=PC_BRIDGE_DSH_DONE_EMAIL_TO=user@example.com\n",
        )
        .expect("write dropin");
        assert_eq!(
            read_email_from_systemd_dropin(&tmp),
            Some("user@example.com".to_string())
        );
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn parses_notify_route_trailer_ignoring_fences_and_invalid_values() {
        let body = "Summary text\n```text\nNotify-Route: IGNORED-TAG\n```\nNotify-Route: invalid tag!\n~~~yaml\nNotify-Route: ALSO-IGNORED\n~~~\nnotify-route: gui-stage2\nAuthor-Harness: gemini\n";
        assert_eq!(
            parse_notify_route_trailer(body),
            Some("GUI-STAGE2".to_string())
        );
        assert_eq!(parse_notify_route_trailer("No trailer here"), None);
        assert_eq!(
            parse_notify_route_trailer("Notify-Route: -bad-start\n"),
            None
        );
        let mixed = "````\n~~~\nNotify-Route: FAKE1\n```\nNotify-Route: FAKE2\n````\n    Notify-Route: FAKE3\n\tNotify-Route: FAKE4\nNotify-Route: real-tag\n";
        assert_eq!(
            parse_notify_route_trailer(mixed).as_deref(),
            Some("REAL-TAG")
        );
        assert_eq!(
            parse_notify_route_trailer("    ```\nNotify-Route: indented-ok\n").as_deref(),
            Some("INDENTED-OK")
        );
        assert_eq!(
            parse_notify_route_trailer("```\nNotify-Route: unclosed-ignored\n"),
            None
        );
    }

    #[test]
    fn spawn_pipe_drain_tail_preserves_trailing_bytes() {
        let input = format!("{}\nNotify-Route: TAIL-TAG\n", "x".repeat(6000));
        let rx = spawn_pipe_drain(std::io::Cursor::new(input.into_bytes()), 128, true);
        let kept = collect_pipe_bounded(Some(rx), Duration::from_secs(1));
        assert_eq!(kept.len(), 128);
        assert_eq!(
            parse_notify_route_trailer(&String::from_utf8_lossy(&kept)).as_deref(),
            Some("TAIL-TAG")
        );
        let head = collect_pipe_bounded(
            Some(spawn_pipe_drain(
                std::io::Cursor::new(b"abcdef".to_vec()),
                3,
                false,
            )),
            Duration::from_secs(1),
        );
        assert_eq!(head, b"abc");
        let zero = collect_pipe_bounded(
            Some(spawn_pipe_drain(
                std::io::Cursor::new(b"abcdef".to_vec()),
                0,
                true,
            )),
            Duration::from_secs(1),
        );
        assert!(zero.is_empty());
    }

    #[test]
    fn normalizes_head_oid_and_detects_push_race() {
        assert_eq!(
            normalize_head_oid("79B9065d60c3df0f5e01d3cff52fa443940d1d0e\n"),
            Some("79b9065d60c3df0f5e01d3cff52fa443940d1d0e".to_string())
        );
        assert_eq!(normalize_head_oid(""), None);
        assert_eq!(normalize_head_oid("not-a-sha!"), None);
        assert!(should_rewatch_for_new_head(
            Some("aaa1111"),
            Some("bbb2222")
        ));
        assert!(!should_rewatch_for_new_head(
            Some("aaa1111"),
            Some("aaa1111")
        ));
        assert!(!should_rewatch_for_new_head(None, Some("bbb2222")));
        assert!(!should_rewatch_for_new_head(Some("aaa1111"), None));
    }

    #[test]
    fn detects_no_checks_reported_message() {
        assert!(is_no_checks_reported(
            b"",
            b"no checks reported on the 'feat/x' branch\n"
        ));
        assert!(is_no_checks_reported(b"No Checks Reported", b""));
        assert!(!is_no_checks_reported(b"all checks passed", b""));
    }
}
