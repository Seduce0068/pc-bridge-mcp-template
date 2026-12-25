//! 読み取り専用の GitHub Actions / オープン PR CI 進捗フェッチャ（`GET /jobs/ci`）。
//!
//! レート制限・安定性・セキュリティの不変条件:
//! - `gh api graphql` を固定引数・シェル非経由（`run_command_with_timeout`）で実行する。
//! - 単調増加時計（`Instant`）ベースの TTL キャッシュ（既定 45s）と最小再取得間隔（15s）を
//!   single-flight ロックで制御し、複数タブやリロードによる API 過剰呼び出しを防ぐ。
//! - `gh` 失敗・タイムアウト・未認証時は直近キャッシュ（`stale: true`）またはインバンドエラーを返し、
//!   既存の DSH / Agy ジョブ一覧（`/jobs/api`）には一切影響させない。
//! - 返却するエラー・文字列・ログは既知シークレットおよび一般シークレットをマスクする。
//! - 再試行は生 stderr から型付き分類した一過性 transport エラーに限定し、ローカルタイムアウトや
//!   恒久エラーでは実行しない（`fetch_lock` の長時間保持を防ぐ）。
//! - WORKAROUND(go-http2-unexpected-eof): HTTP/1.1 フォールバック時のみ、継承済み `GODEBUG` に
//!   `http2client=0` をマージして 1 回だけ再試行する。再検討トリガー: `gh` / Go ランタイムが
//!   HTTP/2 の `unexpected EOF` を修正した、または再発が長期観測されない場合。

use crate::dsh_models::current_unix_secs;
use crate::proc::{run_command_with_timeout, run_command_with_timeout_env};
use crate::security::{Config, redact_known_secrets, redact_secrets};
use serde_json::{Value, json};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const CI_OWNER: &str = "Seduce0068";
pub const CI_CACHE_TTL_SECS: u64 = 45;
pub const CI_MIN_REFRESH_INTERVAL_SECS: u64 = 15;
const CI_FETCH_TIMEOUT: Duration = Duration::from_secs(15);
const CI_MAX_OUTPUT_BYTES: usize = 256 * 1024;
const CI_MAX_CHECKS_PER_PR: usize = 20;

const GRAPHQL_QUERY: &str = r#"query={ search(query: "user:Seduce0068 is:pr is:open", type: ISSUE, first: 20) { nodes { ... on PullRequest { repository { nameWithOwner } number title url updatedAt headRefName isDraft commits(last: 1) { nodes { commit { statusCheckRollup { state contexts(first: 20) { nodes { __typename ... on CheckRun { name status conclusion detailsUrl startedAt completedAt } ... on StatusContext { context state targetUrl createdAt } } } } } } } } } } }"#;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CiCheckItem {
    pub name: String,
    pub status: &'static str,
    pub raw_status: String,
    pub conclusion: String,
    pub url: String,
    pub timestamp: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CiPrItem {
    pub repo: String,
    pub number: u64,
    pub title: String,
    pub branch: String,
    pub url: String,
    pub is_draft: bool,
    pub updated_at: String,
    pub status: &'static str,
    pub rollup_state: String,
    pub total_checks: usize,
    pub passed_checks: usize,
    pub failed_checks: usize,
    pub running_checks: usize,
    pub checks: Vec<CiCheckItem>,
}

#[derive(Clone, Debug)]
struct CachedCiSnapshot {
    fetched_at: Instant,
    fetched_at_unix_secs: u64,
    items: Vec<CiPrItem>,
}

#[derive(Clone, Debug, Default)]
struct CiCacheData {
    last_success: Option<CachedCiSnapshot>,
    last_attempt_at: Option<Instant>,
    last_error: Option<String>,
}

struct CiCacheState {
    fetch_lock: Mutex<()>,
    cache: Mutex<CiCacheData>,
}

impl CiCacheState {
    fn new() -> Self {
        Self {
            fetch_lock: Mutex::new(()),
            cache: Mutex::new(CiCacheData::default()),
        }
    }
}

fn global_ci_cache() -> &'static CiCacheState {
    static STATE: OnceLock<CiCacheState> = OnceLock::new();
    STATE.get_or_init(CiCacheState::new)
}

fn is_safe_github_url(url: &str) -> bool {
    url.starts_with("https://github.com/")
}

fn sanitize_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if is_safe_github_url(trimmed) {
        trimmed.to_string()
    } else {
        String::new()
    }
}

fn classify_check_run(status: &str, conclusion: &str) -> &'static str {
    let st = status.to_ascii_uppercase();
    let con = conclusion.to_ascii_uppercase();
    match st.as_str() {
        "IN_PROGRESS" => "in_progress",
        "QUEUED" | "WAITING" | "PENDING" | "REQUESTED" => "queued",
        "COMPLETED" => match con.as_str() {
            "SUCCESS" | "NEUTRAL" => "success",
            "SKIPPED" => "skipped",
            "FAILURE" | "TIMED_OUT" | "CANCELLED" | "ACTION_REQUIRED" | "STARTUP_FAILURE"
            | "STALE" => "failure",
            _ => "unknown",
        },
        _ => "unknown",
    }
}

fn classify_status_context(state: &str) -> &'static str {
    match state.to_ascii_uppercase().as_str() {
        "SUCCESS" => "success",
        "PENDING" | "EXPECTED" => "in_progress",
        "FAILURE" | "ERROR" => "failure",
        _ => "unknown",
    }
}

fn classify_pr_status(
    rollup_state: &str,
    checks: &[CiCheckItem],
) -> (&'static str, usize, usize, usize) {
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut running = 0usize;
    let mut queued = 0usize;
    for ch in checks {
        match ch.status {
            "success" => passed += 1,
            "failure" => failed += 1,
            "in_progress" => running += 1,
            "queued" => queued += 1,
            _ => {}
        }
    }

    let overall = if failed > 0 {
        "failure"
    } else if running > 0 {
        "in_progress"
    } else if queued > 0 {
        "queued"
    } else {
        match rollup_state.to_ascii_uppercase().as_str() {
            "FAILURE" | "ERROR" => "failure",
            "PENDING" | "EXPECTED" => "in_progress",
            "SUCCESS" => "success",
            _ if passed > 0 => "success",
            _ => "unknown",
        }
    };
    (overall, passed, failed, running + queued)
}

fn status_sort_rank(status: &str) -> u8 {
    match status {
        "in_progress" => 0,
        "queued" => 1,
        "failure" => 2,
        "unknown" => 3,
        "success" => 4,
        _ => 5,
    }
}

pub fn parse_ci_graphql_response(stdout: &str) -> Result<Vec<CiPrItem>, String> {
    let root: Value = serde_json::from_str(stdout)
        .map_err(|e| format!("failed to parse gh graphql JSON: {e}"))?;
    if let Some(errs) = root.get("errors").and_then(Value::as_array)
        && !errs.is_empty()
    {
        let msg = errs[0]
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("graphql error");
        return Err(format!("github graphql error: {msg}"));
    }

    let nodes = root
        .pointer("/data/search/nodes")
        .and_then(Value::as_array)
        .ok_or_else(|| "github graphql response missing data.search.nodes".to_string())?;

    let mut items = Vec::new();
    for node in nodes {
        let Some(repo) = node
            .pointer("/repository/nameWithOwner")
            .and_then(Value::as_str)
        else {
            continue;
        };
        let number = node.get("number").and_then(Value::as_u64).unwrap_or(0);
        let title = node
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let url = sanitize_url(node.get("url").and_then(Value::as_str).unwrap_or(""));
        let updated_at = node
            .get("updatedAt")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let branch = node
            .get("headRefName")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let is_draft = node
            .get("isDraft")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let rollup = node.pointer("/commits/nodes/0/commit/statusCheckRollup");
        let rollup_state = rollup
            .and_then(|r| r.get("state"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let mut checks = Vec::new();
        if let Some(ctx_nodes) = rollup
            .and_then(|r| r.pointer("/contexts/nodes"))
            .and_then(Value::as_array)
        {
            for ctx in ctx_nodes.iter().take(CI_MAX_CHECKS_PER_PR) {
                let typename = ctx.get("__typename").and_then(Value::as_str).unwrap_or("");
                if typename == "CheckRun" {
                    let name = ctx
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let raw_status = ctx
                        .get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let conclusion = ctx
                        .get("conclusion")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let check_url =
                        sanitize_url(ctx.get("detailsUrl").and_then(Value::as_str).unwrap_or(""));
                    let timestamp = ctx
                        .get("completedAt")
                        .and_then(Value::as_str)
                        .or_else(|| ctx.get("startedAt").and_then(Value::as_str))
                        .unwrap_or("")
                        .to_string();
                    let status = classify_check_run(&raw_status, &conclusion);
                    checks.push(CiCheckItem {
                        name,
                        status,
                        raw_status,
                        conclusion,
                        url: check_url,
                        timestamp,
                    });
                } else if typename == "StatusContext" {
                    let name = ctx
                        .get("context")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let state = ctx
                        .get("state")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let check_url =
                        sanitize_url(ctx.get("targetUrl").and_then(Value::as_str).unwrap_or(""));
                    let timestamp = ctx
                        .get("createdAt")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let status = classify_status_context(&state);
                    checks.push(CiCheckItem {
                        name,
                        status,
                        raw_status: state.clone(),
                        conclusion: state,
                        url: check_url,
                        timestamp,
                    });
                }
            }
        }

        let (status, passed_checks, failed_checks, running_checks) =
            classify_pr_status(&rollup_state, &checks);
        let total_checks = checks.len();

        items.push(CiPrItem {
            repo: repo.to_string(),
            number,
            title,
            branch,
            url,
            is_draft,
            updated_at,
            status,
            rollup_state,
            total_checks,
            passed_checks,
            failed_checks,
            running_checks,
            checks,
        });
    }

    items.sort_by(|a, b| {
        status_sort_rank(a.status)
            .cmp(&status_sort_rank(b.status))
            .then_with(|| b.updated_at.cmp(&a.updated_at))
            .then_with(|| a.repo.cmp(&b.repo))
            .then_with(|| b.number.cmp(&a.number))
    });

    Ok(items)
}

const CI_RETRY_BACKOFF: Duration = Duration::from_millis(300);
const GODEBUG_HTTP2CLIENT0: &str = "http2client=0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GhTransientTransport {
    UnexpectedEof,
    ConnectionReset,
    IoTimeout,
    TlsHandshake,
    BrokenPipe,
}

impl GhTransientTransport {
    fn label(self) -> &'static str {
        match self {
            Self::UnexpectedEof => "unexpected EOF",
            Self::ConnectionReset => "connection reset",
            Self::IoTimeout => "i/o timeout",
            Self::TlsHandshake => "TLS handshake error",
            Self::BrokenPipe => "broken pipe",
        }
    }
}

#[derive(Debug)]
enum GhFetchError {
    Local(String),
    TransientTransport {
        kind: GhTransientTransport,
        detail: String,
    },
    CommandFailed(String),
    OutputTruncated,
    InvalidResponse(String),
}

impl GhFetchError {
    fn transient_kind(&self) -> Option<GhTransientTransport> {
        match self {
            Self::TransientTransport { kind, .. } => Some(*kind),
            Self::Local(_)
            | Self::CommandFailed(_)
            | Self::OutputTruncated
            | Self::InvalidResponse(_) => None,
        }
    }

    fn message(&self) -> &str {
        match self {
            Self::Local(msg)
            | Self::TransientTransport { detail: msg, .. }
            | Self::CommandFailed(msg)
            | Self::InvalidResponse(msg) => msg,
            Self::OutputTruncated => "gh graphql output exceeded byte cap",
        }
    }
}

impl std::fmt::Display for GhFetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

fn classify_transient_transport(raw_stderr: &str) -> Option<GhTransientTransport> {
    let lower = raw_stderr.to_ascii_lowercase();
    if lower.contains("unexpected eof") {
        Some(GhTransientTransport::UnexpectedEof)
    } else if lower.contains("connection reset") {
        Some(GhTransientTransport::ConnectionReset)
    } else if lower.contains("i/o timeout") || lower.contains("connection timed out") {
        Some(GhTransientTransport::IoTimeout)
    } else if lower.contains("tls handshake") {
        Some(GhTransientTransport::TlsHandshake)
    } else if lower.contains("broken pipe") {
        Some(GhTransientTransport::BrokenPipe)
    } else {
        None
    }
}

fn is_http2client_entry(entry: &str) -> bool {
    let key = entry.split_once('=').map_or(entry, |(key, _)| key);
    key.trim() == "http2client"
}

fn merge_godebug_http2client0(inherited: Option<&str>) -> String {
    let mut entries: Vec<&str> = inherited
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty() && !is_http2client_entry(entry))
        .collect();
    entries.push(GODEBUG_HTTP2CLIENT0);
    entries.join(",")
}

fn run_gh_ci_once(config: &Config, force_http1: bool) -> Result<Vec<CiPrItem>, GhFetchError> {
    let inherited_godebug = std::env::var("GODEBUG").ok();
    run_gh_ci_with_program("gh", config, force_http1, inherited_godebug.as_deref())
}

fn run_gh_ci_with_program(
    program: &str,
    config: &Config,
    force_http1: bool,
    inherited_godebug: Option<&str>,
) -> Result<Vec<CiPrItem>, GhFetchError> {
    let args = ["api", "graphql", "-f", GRAPHQL_QUERY];
    let out = if force_http1 {
        let godebug = merge_godebug_http2client0(inherited_godebug);
        run_command_with_timeout_env(
            program,
            &args,
            None,
            None,
            CI_FETCH_TIMEOUT,
            CI_MAX_OUTPUT_BYTES,
            &[("GODEBUG", godebug.as_str())],
        )
        .map_err(GhFetchError::Local)?
    } else {
        run_command_with_timeout(
            program,
            &args,
            None,
            None,
            CI_FETCH_TIMEOUT,
            CI_MAX_OUTPUT_BYTES,
        )
        .map_err(GhFetchError::Local)?
    };
    if out.status_code != 0 {
        let detail = format_gh_exit_error(out.status_code, &out.stderr, config);
        return Err(match classify_transient_transport(&out.stderr) {
            Some(kind) => GhFetchError::TransientTransport { kind, detail },
            None => GhFetchError::CommandFailed(detail),
        });
    }
    if out.stdout_truncated {
        return Err(GhFetchError::OutputTruncated);
    }
    parse_ci_graphql_response(&out.stdout)
        .map_err(|e| GhFetchError::InvalidResponse(redact_secrets(&e, config)))
}

fn format_gh_exit_error(status_code: i32, raw_stderr: &str, config: &Config) -> String {
    let stderr_summary = redact_secrets(raw_stderr.trim(), config);
    let first_line = stderr_summary.lines().next().unwrap_or("").trim();
    if first_line.is_empty() {
        format!("gh exited with status code {status_code}")
    } else {
        let truncated: String = first_line.chars().take(160).collect();
        format!("gh exited with status {status_code}: {truncated}")
    }
}

fn fetch_ci_with_http1_retry<F, S>(
    retry_delay: Duration,
    mut sleep: S,
    mut run_once: F,
) -> Result<Vec<CiPrItem>, String>
where
    F: FnMut(bool) -> Result<Vec<CiPrItem>, GhFetchError>,
    S: FnMut(Duration),
{
    match run_once(false) {
        Ok(items) => Ok(items),
        Err(first_err) => {
            let Some(kind) = first_err.transient_kind() else {
                return Err(first_err.to_string());
            };
            eprintln!(
                "INFO: ci-status retrying gh api graphql over HTTP/1.1 (GODEBUG={GODEBUG_HTTP2CLIENT0}) after transient {} error: {}",
                kind.label(),
                first_err
            );
            if !retry_delay.is_zero() {
                sleep(retry_delay);
            }
            match run_once(true) {
                Ok(items) => {
                    eprintln!(
                        "INFO: ci-status gh api graphql HTTP/1.1 retry succeeded after transient {} error",
                        kind.label()
                    );
                    Ok(items)
                }
                Err(retry_err) => {
                    eprintln!(
                        "WARN: ci-status gh api graphql HTTP/1.1 retry failed after transient {} error: first={}; retry={}",
                        kind.label(),
                        first_err,
                        retry_err
                    );
                    Err(retry_err.to_string())
                }
            }
        }
    }
}

fn fetch_ci_live(config: &Config) -> Result<Vec<CiPrItem>, String> {
    fetch_ci_with_http1_retry(CI_RETRY_BACKOFF, std::thread::sleep, |force_http1| {
        run_gh_ci_once(config, force_http1)
    })
}

struct CiPayloadMeta<'a> {
    ok: bool,
    source: &'static str,
    cached: bool,
    stale: bool,
    cache_age_secs: Option<u64>,
    fetched_at_unix_secs: Option<u64>,
    throttled: bool,
    error: Option<&'a str>,
}

fn build_ci_payload(meta: CiPayloadMeta<'_>, items: &[CiPrItem]) -> Value {
    let mut in_progress = 0usize;
    let mut queued = 0usize;
    let mut failure = 0usize;
    let mut success = 0usize;
    let mut other = 0usize;

    let item_values: Vec<Value> = items
        .iter()
        .map(|it| {
            match it.status {
                "in_progress" => in_progress += 1,
                "queued" => queued += 1,
                "failure" => failure += 1,
                "success" => success += 1,
                _ => other += 1,
            }
            let check_values: Vec<Value> = it
                .checks
                .iter()
                .map(|c| {
                    json!({
                        "name": c.name,
                        "status": c.status,
                        "raw_status": c.raw_status,
                        "conclusion": c.conclusion,
                        "url": c.url,
                        "timestamp": c.timestamp,
                    })
                })
                .collect();
            json!({
                "repo": it.repo,
                "number": it.number,
                "title": it.title,
                "branch": it.branch,
                "url": it.url,
                "is_draft": it.is_draft,
                "updated_at": it.updated_at,
                "status": it.status,
                "rollup_state": it.rollup_state,
                "total_checks": it.total_checks,
                "passed_checks": it.passed_checks,
                "failed_checks": it.failed_checks,
                "running_checks": it.running_checks,
                "checks": check_values,
            })
        })
        .collect();

    json!({
        "ok": meta.ok,
        "source": meta.source,
        "owner": CI_OWNER,
        "cached": meta.cached,
        "stale": meta.stale,
        "cache_age_secs": meta.cache_age_secs,
        "fetched_at_unix_secs": meta.fetched_at_unix_secs,
        "throttled": meta.throttled,
        "error": meta.error,
        "summary": {
            "total": items.len(),
            "in_progress": in_progress,
            "queued": queued,
            "failure": failure,
            "success": success,
            "other": other,
        },
        "items": item_values,
    })
}

fn try_serve_from_snapshot(snap: &CiCacheData, now: Instant) -> Option<Value> {
    if let Some(ref ok) = snap.last_success {
        let age = now.saturating_duration_since(ok.fetched_at).as_secs();
        if age < CI_CACHE_TTL_SECS {
            return Some(build_ci_payload(
                CiPayloadMeta {
                    ok: true,
                    source: "cache",
                    cached: true,
                    stale: false,
                    cache_age_secs: Some(age),
                    fetched_at_unix_secs: Some(ok.fetched_at_unix_secs),
                    throttled: false,
                    error: None,
                },
                &ok.items,
            ));
        }
    }

    if let Some(last_attempt) = snap.last_attempt_at {
        let attempt_age = now.saturating_duration_since(last_attempt).as_secs();
        if attempt_age < CI_MIN_REFRESH_INTERVAL_SECS {
            if let Some(ref ok) = snap.last_success {
                let age = now.saturating_duration_since(ok.fetched_at).as_secs();
                let is_stale = snap.last_error.is_some() || age >= CI_CACHE_TTL_SECS;
                let source = if is_stale { "stale_cache" } else { "cache" };
                return Some(build_ci_payload(
                    CiPayloadMeta {
                        ok: true,
                        source,
                        cached: true,
                        stale: is_stale,
                        cache_age_secs: Some(age),
                        fetched_at_unix_secs: Some(ok.fetched_at_unix_secs),
                        throttled: true,
                        error: snap.last_error.as_deref(),
                    },
                    &ok.items,
                ));
            }
            return Some(build_ci_payload(
                CiPayloadMeta {
                    ok: false,
                    source: "unavailable",
                    cached: false,
                    stale: false,
                    cache_age_secs: None,
                    fetched_at_unix_secs: None,
                    throttled: true,
                    error: snap.last_error.as_deref(),
                },
                &[],
            ));
        }
    }
    None
}

fn read_cached_ci(
    state: &CiCacheState,
    now_fn: impl Fn() -> Instant,
    unix_fn: impl Fn() -> u64,
    fetcher: impl FnOnce() -> Result<Vec<CiPrItem>, String>,
) -> Value {
    let initial = {
        let guard = state.cache.lock().unwrap_or_else(|p| p.into_inner());
        guard.clone()
    };
    if let Some(resp) = try_serve_from_snapshot(&initial, now_fn()) {
        return resp;
    }

    let _fetch_guard = state.fetch_lock.lock().unwrap_or_else(|p| p.into_inner());
    let rechecked = {
        let guard = state.cache.lock().unwrap_or_else(|p| p.into_inner());
        guard.clone()
    };
    if let Some(resp) = try_serve_from_snapshot(&rechecked, now_fn()) {
        return resp;
    }

    let result = fetcher();
    let finished_at = now_fn();
    let mut guard = state.cache.lock().unwrap_or_else(|p| p.into_inner());
    guard.last_attempt_at = Some(finished_at);

    match result {
        Ok(items) => {
            let unix_secs = unix_fn();
            guard.last_success = Some(CachedCiSnapshot {
                fetched_at: finished_at,
                fetched_at_unix_secs: unix_secs,
                items: items.clone(),
            });
            guard.last_error = None;
            build_ci_payload(
                CiPayloadMeta {
                    ok: true,
                    source: "live",
                    cached: false,
                    stale: false,
                    cache_age_secs: Some(0),
                    fetched_at_unix_secs: Some(unix_secs),
                    throttled: false,
                    error: None,
                },
                &items,
            )
        }
        Err(err) => {
            guard.last_error = Some(err.clone());
            if let Some(ref ok) = guard.last_success {
                let age = finished_at
                    .saturating_duration_since(ok.fetched_at)
                    .as_secs();
                build_ci_payload(
                    CiPayloadMeta {
                        ok: true,
                        source: "stale_cache",
                        cached: true,
                        stale: true,
                        cache_age_secs: Some(age),
                        fetched_at_unix_secs: Some(ok.fetched_at_unix_secs),
                        throttled: false,
                        error: Some(&err),
                    },
                    &ok.items,
                )
            } else {
                build_ci_payload(
                    CiPayloadMeta {
                        ok: false,
                        source: "unavailable",
                        cached: false,
                        stale: false,
                        cache_age_secs: None,
                        fetched_at_unix_secs: None,
                        throttled: false,
                        error: Some(&err),
                    },
                    &[],
                )
            }
        }
    }
}

fn redact_json_value(val: &mut Value, config: &Config) {
    match val {
        Value::String(s) => {
            *s = redact_known_secrets(s, config);
        }
        Value::Array(items) => {
            for item in items {
                redact_json_value(item, config);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                redact_json_value(v, config);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

pub fn ci_status_json(config: &Config) -> String {
    let mut payload = read_cached_ci(global_ci_cache(), Instant::now, current_unix_secs, || {
        fetch_ci_live(config)
    });
    redact_json_value(&mut payload, config);
    serde_json::to_string(&payload).unwrap_or_else(|_| r#"{"ok":false,"items":[]}"#.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn sample_graphql_json() -> &'static str {
        r#"{
          "data": {
            "search": {
              "nodes": [
                {
                  "repository": { "nameWithOwner": "Seduce0068/userscript" },
                  "number": 39,
                  "title": "feat: quota monitor",
                  "url": "https://github.com/Seduce0068/userscript/pull/39",
                  "updatedAt": "2026-12-23T06:28:00Z",
                  "headRefName": "feat/gemini-quota-monitor",
                  "isDraft": false,
                  "commits": {
                    "nodes": [{
                      "commit": {
                        "statusCheckRollup": {
                          "state": "SUCCESS",
                          "contexts": {
                            "nodes": [{
                              "__typename": "CheckRun",
                              "name": "test",
                              "status": "COMPLETED",
                              "conclusion": "SUCCESS",
                              "detailsUrl": "https://github.com/Seduce0068/userscript/actions/runs/1",
                              "startedAt": "2026-12-23T06:26:00Z",
                              "completedAt": "2026-12-23T06:28:00Z"
                            }]
                          }
                        }
                      }
                    }]
                  }
                },
                {
                  "repository": { "nameWithOwner": "Seduce0068/rag-poc" },
                  "number": 33,
                  "title": "fix: skip blank chunks",
                  "url": "https://github.com/Seduce0068/rag-poc/pull/33",
                  "updatedAt": "2026-12-23T06:37:00Z",
                  "headRefName": "fix/recreate",
                  "isDraft": false,
                  "commits": {
                    "nodes": [{
                      "commit": {
                        "statusCheckRollup": {
                          "state": "FAILURE",
                          "contexts": {
                            "nodes": [
                              {
                                "__typename": "CheckRun",
                                "name": "gates / gates",
                                "status": "COMPLETED",
                                "conclusion": "FAILURE",
                                "detailsUrl": "javascript:alert(1)",
                                "startedAt": "2026-12-23T06:37:00Z",
                                "completedAt": "2026-12-23T06:39:00Z"
                              },
                              {
                                "__typename": "CheckRun",
                                "name": "lint",
                                "status": "COMPLETED",
                                "conclusion": "SKIPPED",
                                "detailsUrl": "https://github.com/Seduce0068/rag-poc/actions/runs/2",
                                "startedAt": "2026-12-23T06:37:00Z",
                                "completedAt": "2026-12-23T06:37:05Z"
                              }
                            ]
                          }
                        }
                      }
                    }]
                  }
                },
                {
                  "repository": { "nameWithOwner": "Seduce0068/pc-bridge-mcp" },
                  "number": 99,
                  "title": "feat: ci view",
                  "url": "https://github.com/Seduce0068/pc-bridge-mcp/pull/99",
                  "updatedAt": "2026-12-23T06:40:00Z",
                  "headRefName": "feat/jobs-ci-status",
                  "isDraft": false,
                  "commits": {
                    "nodes": [{
                      "commit": {
                        "statusCheckRollup": {
                          "state": "PENDING",
                          "contexts": {
                            "nodes": [{
                              "__typename": "CheckRun",
                              "name": "rust-gates",
                              "status": "IN_PROGRESS",
                              "conclusion": null,
                              "detailsUrl": "https://github.com/Seduce0068/pc-bridge-mcp/actions/runs/3",
                              "startedAt": "2026-12-23T06:40:00Z",
                              "completedAt": null
                            }]
                          }
                        }
                      }
                    }]
                  }
                }
              ]
            }
          }
        }"#
    }

    #[test]
    fn test_parse_ci_graphql_response_sorts_and_sanitizes() {
        let items = parse_ci_graphql_response(sample_graphql_json()).expect("parse ok");
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].repo, "Seduce0068/pc-bridge-mcp");
        assert_eq!(items[0].status, "in_progress");
        assert_eq!(items[1].repo, "Seduce0068/rag-poc");
        assert_eq!(items[1].status, "failure");
        assert_eq!(items[1].failed_checks, 1);
        assert_eq!(items[1].checks[0].url, "");
        assert_eq!(items[2].repo, "Seduce0068/userscript");
        assert_eq!(items[2].status, "success");
    }

    #[test]
    fn test_read_cached_ci_ttl_and_stale_fallback() {
        let state = CiCacheState::new();
        let start = Instant::now();
        let now = Cell::new(start);
        let calls = Cell::new(0usize);

        let first = read_cached_ci(
            &state,
            || now.get(),
            || 1_700_000_000,
            || {
                calls.set(calls.get() + 1);
                parse_ci_graphql_response(sample_graphql_json())
            },
        );
        assert_eq!(first["source"], "live");
        assert_eq!(calls.get(), 1);
        assert_eq!(first["summary"]["total"], 3);
        assert_eq!(first["summary"]["in_progress"], 1);
        assert_eq!(first["summary"]["failure"], 1);
        assert_eq!(first["summary"]["success"], 1);

        // Within TTL: served from cache without calling fetcher again
        now.set(start + Duration::from_secs(CI_CACHE_TTL_SECS - 1));
        let cached = read_cached_ci(
            &state,
            || now.get(),
            || 1_700_000_010,
            || {
                calls.set(calls.get() + 1);
                Err("should not be called".to_string())
            },
        );
        assert_eq!(cached["source"], "cache");
        assert_eq!(cached["cached"], true);
        assert_eq!(calls.get(), 1);

        // Past TTL + fetcher error: returns stale_cache with error
        now.set(start + Duration::from_secs(CI_CACHE_TTL_SECS + 5));
        let stale = read_cached_ci(
            &state,
            || now.get(),
            || 1_700_000_050,
            || {
                calls.set(calls.get() + 1);
                Err("gh auth required".to_string())
            },
        );
        assert_eq!(stale["source"], "stale_cache");
        assert_eq!(stale["stale"], true);
        assert_eq!(stale["error"], "gh auth required");
        assert_eq!(stale["items"].as_array().unwrap().len(), 3);
        assert_eq!(calls.get(), 2);

        // Immediately after failure (within min refresh interval): throttled
        now.set(start + Duration::from_secs(CI_CACHE_TTL_SECS + 10));
        let throttled = read_cached_ci(
            &state,
            || now.get(),
            || 1_700_000_055,
            || {
                calls.set(calls.get() + 1);
                Err("should be throttled".to_string())
            },
        );
        assert_eq!(throttled["throttled"], true);
        assert_eq!(throttled["source"], "stale_cache");
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn test_read_cached_ci_initial_failure_is_unavailable() {
        let state = CiCacheState::new();
        let now = Instant::now();
        let res = read_cached_ci(
            &state,
            || now,
            || 1_700_000_000,
            || Err("gh not authenticated".to_string()),
        );
        assert_eq!(res["ok"], false);
        assert_eq!(res["source"], "unavailable");
        assert_eq!(res["error"], "gh not authenticated");
        assert_eq!(res["items"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn test_classify_transient_transport_from_raw_stderr() {
        let cases = [
            (
                "Post \"https://api.github.com/graphql\": unexpected EOF",
                Some(GhTransientTransport::UnexpectedEof),
            ),
            (
                "read tcp 127.0.0.1:1->2: connection reset by peer",
                Some(GhTransientTransport::ConnectionReset),
            ),
            (
                "dial tcp: i/o timeout",
                Some(GhTransientTransport::IoTimeout),
            ),
            (
                "net/http: TLS handshake timeout",
                Some(GhTransientTransport::TlsHandshake),
            ),
            ("write: broken pipe", Some(GhTransientTransport::BrokenPipe)),
            (
                "warning: proxy notice\nPost ...: unexpected EOF",
                Some(GhTransientTransport::UnexpectedEof),
            ),
            ("gh exited with status 1: HTTP 401 Bad credentials", None),
            ("gh timed out after 15s", None),
            ("gh auth required", None),
        ];
        for (raw, expected) in cases {
            assert_eq!(classify_transient_transport(raw), expected, "raw={raw}");
        }
        let long_prefix = format!("{}unexpected EOF", "x".repeat(200));
        assert_eq!(
            classify_transient_transport(&long_prefix),
            Some(GhTransientTransport::UnexpectedEof)
        );
    }

    #[test]
    fn test_merge_godebug_http2client0_preserves_inherited_settings() {
        assert_eq!(merge_godebug_http2client0(None), "http2client=0");
        assert_eq!(merge_godebug_http2client0(Some("")), "http2client=0");
        assert_eq!(
            merge_godebug_http2client0(Some("tlsmaxrsasize=32768")),
            "tlsmaxrsasize=32768,http2client=0"
        );
        assert_eq!(
            merge_godebug_http2client0(Some("x=a,http2client=1,y=b")),
            "x=a,y=b,http2client=0"
        );
        assert_eq!(
            merge_godebug_http2client0(Some(" x=a ,, http2client=1 , y=b ")),
            "x=a,y=b,http2client=0"
        );
        assert_eq!(
            merge_godebug_http2client0(Some("x=1,y=2,x=3")),
            "x=1,y=2,x=3,http2client=0"
        );
        assert_eq!(
            merge_godebug_http2client0(Some("http2client")),
            "http2client=0"
        );
    }

    #[test]
    fn test_fetch_ci_retries_once_only_on_transient_transport_error() {
        let delay = Duration::from_millis(300);
        let mut calls = Vec::new();
        let mut sleeps = Vec::new();
        let res = fetch_ci_with_http1_retry(
            delay,
            |d| sleeps.push(d),
            |force_http1| {
                calls.push(force_http1);
                if !force_http1 {
                    Err(GhFetchError::TransientTransport {
                        kind: GhTransientTransport::UnexpectedEof,
                        detail: "gh exited with status 1: unexpected EOF".to_string(),
                    })
                } else {
                    Ok(Vec::new())
                }
            },
        );
        assert!(res.is_ok());
        assert_eq!(calls, vec![false, true]);
        assert_eq!(sleeps, vec![delay]);

        let mut calls = Vec::new();
        let mut sleeps = Vec::new();
        let err = fetch_ci_with_http1_retry(
            delay,
            |d| sleeps.push(d),
            |force_http1| {
                calls.push(force_http1);
                Err(GhFetchError::TransientTransport {
                    kind: GhTransientTransport::UnexpectedEof,
                    detail: if force_http1 {
                        "gh exited with status 1: HTTP 502 Bad Gateway".to_string()
                    } else {
                        "gh exited with status 1: unexpected EOF".to_string()
                    },
                })
            },
        )
        .unwrap_err();
        assert_eq!(calls, vec![false, true]);
        assert_eq!(sleeps, vec![delay]);
        assert!(err.contains("502"));

        for case in [
            "local_timeout",
            "command_failed",
            "output_truncated",
            "invalid_response",
        ] {
            let expected = match case {
                "local_timeout" => "gh timed out after 15s",
                "command_failed" => "gh exited with status 1: HTTP 401 Bad credentials",
                "output_truncated" => "gh graphql output exceeded byte cap",
                _ => "github graphql error: invalid response",
            };
            let mut calls = Vec::new();
            let mut sleeps = Vec::new();
            let err = fetch_ci_with_http1_retry(
                delay,
                |d| sleeps.push(d),
                |force_http1| {
                    calls.push(force_http1);
                    Err(match case {
                        "local_timeout" => GhFetchError::Local(expected.to_string()),
                        "command_failed" => GhFetchError::CommandFailed(expected.to_string()),
                        "output_truncated" => GhFetchError::OutputTruncated,
                        _ => GhFetchError::InvalidResponse(expected.to_string()),
                    })
                },
            )
            .unwrap_err();
            assert_eq!(err, expected, "case={case}");
            assert_eq!(calls, vec![false], "case={case}");
            assert!(sleeps.is_empty(), "case={case}");
        }
    }

    #[test]
    fn test_run_gh_ci_force_http1_merges_godebug_and_propagates_env() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "pc-bridge-mcp-ci-status-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let env_path = dir.join("env.txt");
        let script_path = dir.join("gh");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n%s\\n' \"$GODEBUG\" \"$PATH\" > '{}'\nprintf '{{\"data\":{{\"search\":{{\"nodes\":[]}}}}}}'\n",
            env_path.display()
        );
        std::fs::write(&script_path, script).expect("write fake gh");
        let mut perms = std::fs::metadata(&script_path)
            .expect("metadata")
            .permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script_path, perms).expect("chmod fake gh");

        let config = Config::test_default();
        let program = script_path.to_str().expect("utf8 temp path");
        let items = run_gh_ci_with_program(
            program,
            &config,
            true,
            Some("tlsmaxrsasize=32768,http2client=1"),
        )
        .expect("fake gh succeeds");
        assert!(items.is_empty());

        let recorded = std::fs::read_to_string(&env_path).expect("read env capture");
        let mut lines = recorded.lines();
        assert_eq!(lines.next(), Some("tlsmaxrsasize=32768,http2client=0"));
        let expected_path = std::env::var("PATH").unwrap_or_default();
        assert_eq!(lines.next(), Some(expected_path.as_str()));

        let err = run_gh_ci_with_program("/nonexistent/gh-for-ci-status-test", &config, true, None)
            .unwrap_err();
        assert!(matches!(err, GhFetchError::Local(_)));
        assert!(err.transient_kind().is_none());

        std::fs::remove_dir_all(&dir).expect("cleanup temp dir");
    }
}
