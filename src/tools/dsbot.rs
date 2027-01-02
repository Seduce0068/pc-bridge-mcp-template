//! Loopback-only DS Bot Local API (`127.0.0.1:<port>`) delegation tools.
//!
//! Security & hygiene invariants:
//! - Requires both `PC_BRIDGE_ALLOW_ACTIONS=true` and `PC_BRIDGE_ALLOW_DSBOT_AUTO=true`.
//! - Hard-wired to `127.0.0.1` (`Ipv4Addr::LOCALHOST`) to prevent SSRF.
//! - Target Bot/Group names are fail-closed allowlisted and `@vault-keeper` is
//!   unconditionally forbidden even if present in env configuration.
//! - Bearer tokens are never logged and are scrubbed from error responses via
//!   `redact_secrets`.
//! - `/jobs` summaries only expose whitelisted run metadata (never conversation
//!   bodies), filter out `@vault-keeper`/its session ID, and stream large
//!   `/v1/runs` responses with bounded memory and a short timeout; status
//!   responses are compactly summarized with bounded size.
//! - Zero external crates beyond `std` and `serde_json`.

#[path = "dsbot_summary.rs"]
mod dsbot_summary;
use crate::security::{Config, validate_dsbot_api_token};
#[cfg(test)]
pub(crate) use dsbot_summary::dsbot_summary_json_from_api_body;
use dsbot_summary::{
    DEFAULT_DSBOT_OUTPUT_TAIL_BYTES, DsbotSummaryLimits, MAX_DSBOT_OUTPUT_TAIL_BYTES,
    build_dsbot_summary_json, dsbot_summary_unavailable_json, fetch_dsbot_runs_summary,
    send_loopback_http, summarize_dsbot_run_status_body, summarize_dsbot_single_run_with_output,
};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const DSBOT_AUTO_DISABLED_ERROR: &str =
    "dsbot auto delegation disabled (set PC_BRIDGE_ALLOW_DSBOT_AUTO=true)";
pub const DEFAULT_DSBOT_API_PORT: u16 = 17830;
pub const DSBOT_LOCAL_BUILDER_AUTO_TARGET: &str = "local-builder-auto";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_TEXT_CHARS: usize = 16_000;
const MAX_TITLE_CHARS: usize = 120;
const MAX_IDEMPOTENCY_KEY_CHARS: usize = 128;
const MAX_RUN_ID_CHARS: usize = 128;
const MAX_ROUTE_CHARS: usize = 24;
const MAX_HTTP_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const FORBIDDEN_SESSION_ID_FNV1A64: u64 = 0x0820_3951_f3fe_fb30;
const DSBOT_SUMMARY_MAX_RUNS: usize = 20;
const DSBOT_SUMMARY_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const DSBOT_SUMMARY_MAX_HEADER_BYTES: usize = 16 * 1024;
const DSBOT_SUMMARY_CONNECT_TIMEOUT: Duration = Duration::from_millis(300);
const DSBOT_SUMMARY_IO_TIMEOUT: Duration = Duration::from_millis(800);
const DSBOT_SUMMARY_TOTAL_TIMEOUT: Duration = Duration::from_millis(1_500);
const DSBOT_SUMMARY_MAX_STRING_BYTES: usize = 512;
const DSBOT_SUMMARY_MAX_ERROR_CHARS: usize = 240;
const DSBOT_SUMMARY_MAX_DEPTH: usize = 32;
const DSBOT_SUMMARY_CACHE_TTL_SECS: u64 = 5;
const DSBOT_SUMMARY_MIN_REFRESH_INTERVAL_SECS: u64 = 3;

pub fn default_dsbot_bot_allowlist() -> Vec<String> {
    vec!["local-builder".to_string(), "hub-librarian".to_string()]
}

pub fn default_dsbot_group_allowlist() -> Vec<String> {
    vec!["dev-office".to_string()]
}

fn is_local_builder_pool_member(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed == DSBOT_LOCAL_BUILDER_AUTO_TARGET
        || is_forbidden_dsbot_target(trimmed)
        || !is_valid_dsbot_target_name(trimmed)
    {
        return false;
    }
    trimmed == "local-builder"
        || trimmed
            .strip_prefix("local-builder-")
            .is_some_and(|suffix| !suffix.is_empty())
}

pub fn local_builder_pool_candidates(config: &Config) -> Vec<String> {
    let mut out = Vec::new();
    for entry in &config.dsbot_bot_allowlist {
        let trimmed = entry.trim();
        if is_local_builder_pool_member(trimmed) && !out.iter().any(|v| v == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    out
}

pub(crate) fn select_idle_local_builder_from_runs(
    config: &Config,
    runs_body: &Value,
) -> Result<String, String> {
    let candidates = local_builder_pool_candidates(config);
    if candidates.is_empty() {
        return Err("no allowlisted local-builder pool workers configured".to_string());
    }
    let runs = runs_body
        .get("runs")
        .and_then(Value::as_array)
        .ok_or_else(|| "dsbot /v1/runs response missing 'runs' array".to_string())?;
    let mut busy = std::collections::BTreeSet::new();
    for run in runs {
        let status = run
            .get("status")
            .or_else(|| run.get("state"))
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if !matches!(status.as_str(), "running" | "queued" | "waiting_human") {
            continue;
        }
        match run.get("target") {
            Some(Value::Object(map)) => {
                for key in ["name", "id"] {
                    if let Some(val) = map.get(key).and_then(Value::as_str) {
                        let trimmed = val.trim();
                        if !trimmed.is_empty() {
                            busy.insert(trimmed.to_string());
                        }
                    }
                }
            }
            Some(Value::String(val)) => {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    busy.insert(trimmed.to_string());
                }
            }
            _ => {}
        }
    }
    candidates
        .iter()
        .find(|candidate| !busy.contains(candidate.as_str()))
        .cloned()
        .ok_or_else(|| {
            format!(
                "all allowlisted local-builder workers are busy: [{}]",
                candidates.join(", ")
            )
        })
}

pub fn is_forbidden_dsbot_target(name: &str) -> bool {
    contains_forbidden_dsbot_marker(name.trim())
}

fn contains_forbidden_dsbot_marker(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    lower.contains("vault-keeper")
        || lower.contains("vault_keeper")
        || contains_forbidden_session_token(&lower)
}

fn contains_forbidden_session_token(lower: &str) -> bool {
    let mut rest = lower;
    while let Some(pos) = rest.find("session-") {
        let candidate = &rest[pos..];
        if candidate.len() >= 44 && candidate.is_char_boundary(44) {
            let token = &candidate[..44];
            if token[8..]
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
                && fnv1a64(token) == FORBIDDEN_SESSION_ID_FNV1A64
            {
                return true;
            }
        }
        rest = &candidate["session-".len()..];
    }
    false
}

fn fnv1a64(value: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in value.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

pub fn is_valid_dsbot_target_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !is_forbidden_dsbot_target(name)
        && !name.starts_with('-')
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

pub fn parse_dsbot_allowlist(
    raw: Option<&str>,
    defaults: Vec<String>,
    env_name: &str,
) -> Vec<String> {
    let Some(raw) = raw else {
        return defaults;
    };
    let mut list = Vec::new();
    for item in raw.split([',', ':']) {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !is_valid_dsbot_target_name(trimmed) {
            eprintln!("WARN: ignoring invalid or forbidden {env_name} entry: {trimmed}");
            continue;
        }
        if !list.iter().any(|v| v == trimmed) {
            list.push(trimmed.to_string());
        }
    }
    list
}

fn is_valid_run_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_RUN_ID_CHARS
        && !id.starts_with('.')
        && !id.contains("..")
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn is_valid_idempotency_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_IDEMPOTENCY_KEY_CHARS
        && key
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'\r' | b'\n'))
}

fn normalize_notify_route(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_ROUTE_CHARS {
        return Err(format!(
            "invalid notify_route: must be 1..={MAX_ROUTE_CHARS} ASCII [A-Z0-9_-] characters"
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(
            "invalid notify_route: only ASCII [A-Z0-9_-] characters are allowed".to_string(),
        );
    }
    Ok(trimmed.to_ascii_uppercase())
}

fn require_dsbot_enabled(config: &Config) -> Result<&str, String> {
    if !config.allow_actions {
        return Err("action disabled (Phase 1)".to_string());
    }
    if !config.allow_dsbot_auto {
        return Err(DSBOT_AUTO_DISABLED_ERROR.to_string());
    }
    let token = config
        .dsbot_api_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            "DS Bot Local API token is not configured (set PC_BRIDGE_DSBOT_API_TOKEN)".to_string()
        })?;
    validate_dsbot_api_token(token)?;
    Ok(token)
}

pub fn pc_dsbot_run_start(args: &Value, config: &Config) -> Result<String, String> {
    let token = require_dsbot_enabled(config)?;

    let target_type = args
        .get("target_type")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required string argument: target_type".to_string())?;
    if !matches!(target_type, "bot" | "group") {
        return Err("invalid target_type: must be 'bot' or 'group'".to_string());
    }

    let target = args
        .get("target")
        .and_then(Value::as_str)
        .map(str::trim)
        .ok_or_else(|| "missing required string argument: target".to_string())?;
    if is_forbidden_dsbot_target(target) {
        return Err(format!("forbidden dsbot target: {target}"));
    }
    if !is_valid_dsbot_target_name(target) {
        return Err(format!("invalid dsbot target name: {target}"));
    }

    let mut auto_selected = false;
    let resolved_target = if target == DSBOT_LOCAL_BUILDER_AUTO_TARGET {
        if target_type != "bot" {
            return Err(format!(
                "target '{DSBOT_LOCAL_BUILDER_AUTO_TARGET}' is only supported for target_type 'bot'"
            ));
        }
        let runs_resp = send_loopback_http(
            config.dsbot_api_port,
            "GET",
            "/v1/runs",
            token,
            None,
            None,
            config,
        )?;
        if !(200..=299).contains(&runs_resp.status_code) {
            return Err(format!(
                "failed to query dsbot /v1/runs for auto worker selection: HTTP {}",
                runs_resp.status_code
            ));
        }
        let selected = select_idle_local_builder_from_runs(config, &runs_resp.body_json)?;
        if is_forbidden_dsbot_target(&selected)
            || !config
                .dsbot_bot_allowlist
                .iter()
                .any(|allowed| allowed == &selected)
        {
            return Err(format!(
                "selected dsbot bot '{selected}' is not permitted by allowlist"
            ));
        }
        auto_selected = true;
        selected
    } else {
        let allowlist = if target_type == "bot" {
            &config.dsbot_bot_allowlist
        } else {
            &config.dsbot_group_allowlist
        };
        if !allowlist.iter().any(|allowed| allowed == target) {
            return Err(format!(
                "dsbot {target_type} '{target}' is not in allowlist"
            ));
        }
        target.to_string()
    };

    let raw_text = args
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required string argument: text".to_string())?;
    if raw_text.trim().is_empty() || raw_text.chars().count() > MAX_TEXT_CHARS {
        return Err(format!(
            "invalid text: must be non-empty and <= {MAX_TEXT_CHARS} characters"
        ));
    }

    let notify_route = match args.get("notify_route") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(normalize_notify_route(s)?),
        _ => return Err("invalid notify_route: expected string".to_string()),
    };

    let final_text = if let Some(ref route) = notify_route {
        format!(
            "{raw_text}\n\n[Notification Route: {route} — 完了・失敗時は ~/.local/bin/pc-done-notify pc-done --route \"{route}\" を使用してください]"
        )
    } else {
        raw_text.to_string()
    };

    let idempotency_key = match args.get("idempotency_key") {
        None | Some(Value::Null) => None,
        Some(Value::String(k)) => {
            if !is_valid_idempotency_key(k) {
                return Err(format!(
                    "invalid idempotency_key: must be 1..={MAX_IDEMPOTENCY_KEY_CHARS} printable ASCII chars without whitespace"
                ));
            }
            Some(k.as_str())
        }
        _ => return Err("invalid idempotency_key: expected string".to_string()),
    };

    let mut payload = serde_json::Map::new();
    payload.insert("text".to_string(), Value::String(final_text));

    let path = if target_type == "bot" {
        let mode = match args.get("mode") {
            None | Some(Value::Null) => "chat",
            Some(Value::String(m)) if matches!(m.as_str(), "chat" | "task") => m.as_str(),
            _ => return Err("invalid mode: must be 'chat' or 'task'".to_string()),
        };
        payload.insert("mode".to_string(), Value::String(mode.to_string()));

        if let Some(title_val) = args.get("title")
            && !title_val.is_null()
        {
            let title = title_val
                .as_str()
                .ok_or_else(|| "invalid title: expected string".to_string())?;
            if title.trim().is_empty() || title.chars().count() > MAX_TITLE_CHARS {
                return Err(format!(
                    "invalid title: must be non-empty and <= {MAX_TITLE_CHARS} characters"
                ));
            }
            payload.insert("title".to_string(), Value::String(title.to_string()));
        }
        format!("/v1/bots/{resolved_target}/messages")
    } else {
        if let Some(mentions_val) = args.get("mentions")
            && !mentions_val.is_null()
        {
            let arr = mentions_val
                .as_array()
                .ok_or_else(|| "invalid mentions: expected array of strings".to_string())?;
            let mut validated = Vec::with_capacity(arr.len());
            for item in arr {
                let name = item
                    .as_str()
                    .map(str::trim)
                    .ok_or_else(|| "invalid mentions entry: expected string".to_string())?;
                if is_forbidden_dsbot_target(name)
                    || !is_valid_dsbot_target_name(name)
                    || !config.dsbot_bot_allowlist.iter().any(|b| b == name)
                {
                    return Err(format!("mention target '{name}' is not allowed"));
                }
                validated.push(Value::String(name.to_string()));
            }
            if !validated.is_empty() {
                payload.insert("mentions".to_string(), Value::Array(validated));
            }
        }
        format!("/v1/groups/{resolved_target}/messages")
    };

    let body_bytes = serde_json::to_vec(&Value::Object(payload))
        .map_err(|e| format!("failed to encode dsbot request payload: {e}"))?;

    let resp = send_loopback_http(
        config.dsbot_api_port,
        "POST",
        &path,
        token,
        idempotency_key,
        Some(&body_bytes),
        config,
    )?;

    let mut out = json!({
        "status_code": resp.status_code,
        "target_type": target_type,
        "target": resolved_target,
        "notify_route": notify_route,
        "response": resp.body_json,
    });
    if auto_selected && let Some(map) = out.as_object_mut() {
        map.insert(
            "requested_target".to_string(),
            Value::String(DSBOT_LOCAL_BUILDER_AUTO_TARGET.to_string()),
        );
    }
    serde_json::to_string(&out).map_err(|e| format!("failed to serialize output: {e}"))
}

pub fn pc_dsbot_run_status(args: &Value, config: &Config) -> Result<String, String> {
    let token = require_dsbot_enabled(config)?;

    let include_output = match args.get("include_output") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(v)) => *v,
        _ => return Err("invalid include_output: expected boolean".to_string()),
    };
    let tail_bytes = match args.get("tail_bytes") {
        None | Some(Value::Null) => DEFAULT_DSBOT_OUTPUT_TAIL_BYTES,
        Some(Value::Number(n)) => {
            let v = n
                .as_u64()
                .ok_or_else(|| "invalid tail_bytes: expected positive integer".to_string())?;
            if v == 0 || v > MAX_DSBOT_OUTPUT_TAIL_BYTES as u64 {
                return Err(format!(
                    "invalid tail_bytes: must be between 1 and {MAX_DSBOT_OUTPUT_TAIL_BYTES}"
                ));
            }
            v as usize
        }
        _ => return Err("invalid tail_bytes: expected integer".to_string()),
    };

    let (path, has_run_id) = match args.get("run_id") {
        None | Some(Value::Null) => ("/v1/runs".to_string(), false),
        Some(Value::String(id)) => {
            if !is_valid_run_id(id) {
                return Err(format!("invalid run_id: {id}"));
            }
            (format!("/v1/runs/{id}"), true)
        }
        _ => return Err("invalid run_id: expected string".to_string()),
    };

    if include_output && !has_run_id {
        return Err("include_output requires run_id".to_string());
    }

    let resp = send_loopback_http(
        config.dsbot_api_port,
        "GET",
        &path,
        token,
        None,
        None,
        config,
    )?;

    let now = crate::dsh_models::current_unix_secs();
    let response = if include_output && has_run_id {
        summarize_dsbot_single_run_with_output(config, &resp.body_json, now, tail_bytes)
    } else {
        summarize_dsbot_run_status_body(config, &resp.body_json, now)
    };
    let out = json!({
        "status_code": resp.status_code,
        "response": response,
    });
    serde_json::to_string(&out).map_err(|e| format!("failed to serialize output: {e}"))
}

pub fn pc_dsbot_run_cancel(args: &Value, config: &Config) -> Result<String, String> {
    let token = require_dsbot_enabled(config)?;

    let run_id = args
        .get("run_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required string argument: run_id".to_string())?;
    if !is_valid_run_id(run_id) {
        return Err(format!("invalid run_id: {run_id}"));
    }

    let path = format!("/v1/runs/{run_id}/cancel");
    let resp = send_loopback_http(
        config.dsbot_api_port,
        "POST",
        &path,
        token,
        None,
        Some(b"{}"),
        config,
    )?;

    let out = json!({
        "status_code": resp.status_code,
        "run_id": run_id,
        "response": resp.body_json,
    });
    serde_json::to_string(&out).map_err(|e| format!("failed to serialize output: {e}"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DsbotSummaryCacheKey {
    port: u16,
    token_fingerprint: u64,
}

#[derive(Clone, Debug)]
struct CachedDsbotSummarySnapshot {
    fetched_at: Instant,
    json: String,
}

#[derive(Clone, Debug, Default)]
struct DsbotSummaryCacheData {
    key: Option<DsbotSummaryCacheKey>,
    last_success: Option<CachedDsbotSummarySnapshot>,
    last_attempt_at: Option<Instant>,
    last_error: Option<String>,
}

struct DsbotSummaryCacheState {
    fetch_lock: Mutex<()>,
    refresh_in_flight: AtomicBool,
    cache: Mutex<DsbotSummaryCacheData>,
}

impl DsbotSummaryCacheState {
    fn new() -> Self {
        Self {
            fetch_lock: Mutex::new(()),
            refresh_in_flight: AtomicBool::new(false),
            cache: Mutex::new(DsbotSummaryCacheData::default()),
        }
    }
}

fn global_dsbot_summary_cache() -> Arc<DsbotSummaryCacheState> {
    static STATE: OnceLock<Arc<DsbotSummaryCacheState>> = OnceLock::new();
    Arc::clone(STATE.get_or_init(|| Arc::new(DsbotSummaryCacheState::new())))
}

type DsbotRefreshTask = Box<dyn FnOnce() + Send>;

struct DsbotRefreshGuard(Arc<DsbotSummaryCacheState>);

impl Drop for DsbotRefreshGuard {
    fn drop(&mut self) {
        self.0.refresh_in_flight.store(false, Ordering::Release);
    }
}

fn spawn_dsbot_refresh_thread(task: DsbotRefreshTask) -> bool {
    std::thread::Builder::new()
        .name("dsbot-summary-refresh".to_string())
        .spawn(task)
        .is_ok()
}

enum DsbotCacheDecision {
    Return(String),
    SpawnAndReturn(String),
    FetchSync,
}

fn decide_dsbot_cache(
    snapshot: &DsbotSummaryCacheData,
    key: DsbotSummaryCacheKey,
    now: Instant,
) -> DsbotCacheDecision {
    if snapshot.key != Some(key) {
        return DsbotCacheDecision::FetchSync;
    }
    if let Some(ok) = snapshot.last_success.as_ref() {
        let age = now.saturating_duration_since(ok.fetched_at).as_secs();
        if age < DSBOT_SUMMARY_CACHE_TTL_SECS {
            return DsbotCacheDecision::Return(ok.json.clone());
        }
        let attempt_due = snapshot.last_attempt_at.is_none_or(|last_attempt| {
            now.saturating_duration_since(last_attempt).as_secs()
                >= DSBOT_SUMMARY_MIN_REFRESH_INTERVAL_SECS
        });
        if attempt_due {
            return DsbotCacheDecision::SpawnAndReturn(ok.json.clone());
        }
        return DsbotCacheDecision::Return(ok.json.clone());
    }
    if let Some(last_attempt) = snapshot.last_attempt_at
        && now.saturating_duration_since(last_attempt).as_secs()
            < DSBOT_SUMMARY_MIN_REFRESH_INTERVAL_SECS
    {
        let reason = snapshot.last_error.as_deref().unwrap_or("error");
        return DsbotCacheDecision::Return(dsbot_summary_unavailable_json(reason));
    }
    DsbotCacheDecision::FetchSync
}

fn spawn_dsbot_background_refresh<N, F, S>(
    state: Arc<DsbotSummaryCacheState>,
    key: DsbotSummaryCacheKey,
    now_fn: Arc<N>,
    fetch: Arc<F>,
    spawner: &S,
) where
    N: Fn() -> Instant + Send + Sync + 'static,
    F: Fn() -> Result<String, String> + Send + Sync + 'static,
    S: Fn(DsbotRefreshTask) -> bool,
{
    if state.refresh_in_flight.swap(true, Ordering::AcqRel) {
        return;
    }
    let state_task = Arc::clone(&state);
    let task: DsbotRefreshTask = Box::new(move || {
        let _flight_guard = DsbotRefreshGuard(Arc::clone(&state_task));
        let result = {
            let _fetch_guard = state_task
                .fetch_lock
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            fetch()
        };
        let finished_at = now_fn();
        let mut cache = state_task.cache.lock().unwrap_or_else(|p| p.into_inner());
        if cache.key != Some(key) {
            return;
        }
        cache.last_attempt_at = Some(finished_at);
        match result {
            Ok(json) => {
                cache.last_success = Some(CachedDsbotSummarySnapshot {
                    fetched_at: finished_at,
                    json,
                });
                cache.last_error = None;
            }
            Err(reason) => {
                cache.last_error = Some(reason);
            }
        }
    });
    if !spawner(task) {
        state.refresh_in_flight.store(false, Ordering::Release);
    }
}

fn read_cached_dsbot_summary<N, F, S>(
    state: &Arc<DsbotSummaryCacheState>,
    key: DsbotSummaryCacheKey,
    now_fn: N,
    fetch: F,
    spawner: S,
) -> String
where
    N: Fn() -> Instant + Send + Sync + 'static,
    F: Fn() -> Result<String, String> + Send + Sync + 'static,
    S: Fn(DsbotRefreshTask) -> bool,
{
    let now_fn = Arc::new(now_fn);
    let fetch = Arc::new(fetch);
    let snapshot = {
        let cache = state.cache.lock().unwrap_or_else(|p| p.into_inner());
        cache.clone()
    };
    match decide_dsbot_cache(&snapshot, key, now_fn()) {
        DsbotCacheDecision::Return(json) => return json,
        DsbotCacheDecision::SpawnAndReturn(json) => {
            spawn_dsbot_background_refresh(
                Arc::clone(state),
                key,
                Arc::clone(&now_fn),
                Arc::clone(&fetch),
                &spawner,
            );
            return json;
        }
        DsbotCacheDecision::FetchSync => {}
    }

    let _fetch_guard = state.fetch_lock.lock().unwrap_or_else(|p| p.into_inner());
    let rechecked = {
        let cache = state.cache.lock().unwrap_or_else(|p| p.into_inner());
        cache.clone()
    };
    match decide_dsbot_cache(&rechecked, key, now_fn()) {
        DsbotCacheDecision::Return(json) => return json,
        DsbotCacheDecision::SpawnAndReturn(json) => {
            spawn_dsbot_background_refresh(
                Arc::clone(state),
                key,
                Arc::clone(&now_fn),
                Arc::clone(&fetch),
                &spawner,
            );
            return json;
        }
        DsbotCacheDecision::FetchSync => {}
    }

    let result = fetch();
    let finished_at = now_fn();
    let mut cache = state.cache.lock().unwrap_or_else(|p| p.into_inner());
    if cache.key != Some(key) {
        cache.last_success = None;
        cache.last_error = None;
    }
    cache.key = Some(key);
    cache.last_attempt_at = Some(finished_at);
    match result {
        Ok(json) => {
            cache.last_success = Some(CachedDsbotSummarySnapshot {
                fetched_at: finished_at,
                json: json.clone(),
            });
            cache.last_error = None;
            json
        }
        Err(reason) => {
            cache.last_error = Some(reason.clone());
            dsbot_summary_unavailable_json(&reason)
        }
    }
}

/// Returns a read-only, metadata-only summary of recent DS Bot runs for `/jobs`.
///
/// Never returns an error: DS Bot being unconfigured, stopped, slow, or broken is
/// represented as `{"status":"unavailable","reason":...}` so existing DSH/Agy
/// job visibility is unaffected. A short single-flight stale-while-revalidate
/// cache keeps `/jobs/api` from blocking on the DS Bot Local API timeout.
pub fn dsbot_runs_summary_json(config: &Config) -> String {
    let Some(token) = config
        .dsbot_api_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    else {
        return dsbot_summary_unavailable_json("not_configured");
    };
    if config.dsbot_api_port == 0 || validate_dsbot_api_token(token).is_err() {
        return dsbot_summary_unavailable_json("not_configured");
    }
    let port = config.dsbot_api_port;
    let token_owned = token.to_string();
    let key = DsbotSummaryCacheKey {
        port,
        token_fingerprint: fnv1a64(&token_owned),
    };
    let limits = DsbotSummaryLimits::default();
    let cfg = config.clone();
    let fetch = move || match fetch_dsbot_runs_summary(port, &token_owned, limits) {
        Ok(runs) => Ok(build_dsbot_summary_json(
            &cfg,
            runs,
            crate::dsh_models::current_unix_secs(),
        )),
        Err(failure) => Err(failure.reason().to_string()),
    };
    read_cached_dsbot_summary(
        &global_dsbot_summary_cache(),
        key,
        Instant::now,
        fetch,
        spawn_dsbot_refresh_thread,
    )
}

#[cfg(test)]
#[path = "dsbot_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "dsbot_auto_tests.rs"]
mod auto_tests;
