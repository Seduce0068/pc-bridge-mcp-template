//! Unified quota status tool (`pc.quota_status`) combining cached `agy usage` output
//! with live `pc.dsh_models` catalog and cooldown health state.
//!
//! Security & quota-protection invariants:
//! - Read-only subprocess execution (`agy usage`) is gated behind `PC_BRIDGE_ALLOW_AGY_AUTO`.
//! - Responses use monotonic `Instant` clocks for `QUOTA_CACHE_TTL_SECS` (120s) and
//!   `MIN_REFRESH_INTERVAL_SECS` (15s) throttling so wall-clock adjustments cannot bypass limits.
//! - Both successful and failed attempts update `last_attempt_at` inside a single-flight lock,
//!   so concurrent callers coalesce onto a single fetch and consecutive failures are throttled.
//! - `agy usage` stderr is intentionally discarded so account identifiers (e.g. email) logged
//!   to stderr are never returned to callers, and parse errors omit raw cell values.
//! - If a live refresh fails, the last valid cached snapshot is returned with `stale: true`.
//! - If `pc.dsh_models` fails, the error is surfaced in-band under `dsh` so `agy` quota data
//!   remains available.

use crate::dsh_jobs::{AGY_ALLOWED_MODELS_SUMMARY, resolve_agy_program};
use crate::dsh_models::{current_unix_secs, models_status_json};
use crate::proc::run_command_with_timeout;
use crate::security::{Config, redact_secrets};
use serde_json::{Value, json};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const QUOTA_CACHE_TTL_SECS: u64 = 120;
pub const MIN_REFRESH_INTERVAL_SECS: u64 = 15;
const AGY_USAGE_TIMEOUT: Duration = Duration::from_secs(15);
const AGY_USAGE_MAX_BYTES: usize = 32 * 1024;
const MAX_FIELD_CHARS: usize = 80;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgyQuotaEntry {
    pub group: String,
    pub group_key: String,
    pub window: String,
    pub window_key: String,
    pub status: &'static str,
    pub remaining_percent: Option<u8>,
    pub reset_at: Option<String>,
}

impl AgyQuotaEntry {
    fn to_json(&self) -> Value {
        json!({
            "group": self.group,
            "group_key": self.group_key,
            "window": self.window,
            "window_key": self.window_key,
            "status": self.status,
            "remaining_percent": self.remaining_percent,
            "reset_at": self.reset_at,
        })
    }
}

#[derive(Clone, Debug)]
struct CachedAgyQuota {
    fetched_at: Instant,
    entries: Vec<AgyQuotaEntry>,
}

#[derive(Clone, Debug, Default)]
struct CacheSnapshot {
    last_success: Option<CachedAgyQuota>,
    last_attempt_at: Option<Instant>,
    last_error: Option<String>,
}

struct QuotaCacheState {
    fetch_lock: Mutex<()>,
    cache: Mutex<CacheSnapshot>,
}

impl QuotaCacheState {
    fn new() -> Self {
        Self {
            fetch_lock: Mutex::new(()),
            cache: Mutex::new(CacheSnapshot::default()),
        }
    }
}

fn global_cache() -> &'static QuotaCacheState {
    static STATE: OnceLock<QuotaCacheState> = OnceLock::new();
    STATE.get_or_init(QuotaCacheState::new)
}

fn normalize_group_key(group: &str) -> String {
    let lower = group.to_ascii_lowercase();
    if lower.contains("gemini") {
        "gemini".to_string()
    } else if lower.contains("claude") || lower.contains("gpt") {
        "claude_gpt".to_string()
    } else {
        lower
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect::<String>()
            .trim_matches('_')
            .to_string()
    }
}

fn normalize_window_key(window: &str) -> String {
    let lower = window.to_ascii_lowercase();
    if lower.contains("five hour") || lower.contains("5 hour") || lower.contains("5h") {
        "five_hour".to_string()
    } else if lower.contains("weekly") || lower.contains("week") {
        "weekly".to_string()
    } else {
        lower
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect::<String>()
            .trim_matches('_')
            .to_string()
    }
}

fn validate_label_field(value: &str, field_name: &str, line_no: usize) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("agy usage line {line_no} has empty {field_name}"));
    }
    if value.chars().count() > MAX_FIELD_CHARS {
        return Err(format!(
            "agy usage line {line_no} {field_name} exceeds max length"
        ));
    }
    if value.chars().any(char::is_control) {
        return Err(format!(
            "agy usage line {line_no} {field_name} contains control characters"
        ));
    }
    Ok(())
}

/// Validates RFC3339 UTC timestamps emitted by `agy usage`, e.g. `2026-12-21T12:03:59Z`
/// (optional fractional seconds supported).
fn is_valid_rfc3339_utc(s: &str) -> bool {
    let Some(base) = s.strip_suffix('Z') else {
        return false;
    };
    let (main, frac) = match base.split_once('.') {
        Some((m, f)) => (m, Some(f)),
        None => (base, None),
    };
    if let Some(f) = frac
        && (f.is_empty() || f.len() > 9 || !f.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let bytes = main.as_bytes();
    if bytes.len() != 19 {
        return false;
    }
    let check_digits =
        |range: std::ops::Range<usize>| bytes[range].iter().all(|b| b.is_ascii_digit());
    if !(check_digits(0..4)
        && bytes[4] == b'-'
        && check_digits(5..7)
        && bytes[7] == b'-'
        && check_digits(8..10)
        && bytes[10] == b'T'
        && check_digits(11..13)
        && bytes[13] == b':'
        && check_digits(14..16)
        && bytes[16] == b':'
        && check_digits(17..19))
    {
        return false;
    }
    let month: u8 = main[5..7].parse().unwrap_or(0);
    let day: u8 = main[8..10].parse().unwrap_or(0);
    let hour: u8 = main[11..13].parse().unwrap_or(99);
    let minute: u8 = main[14..16].parse().unwrap_or(99);
    let second: u8 = main[17..19].parse().unwrap_or(99);
    (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour <= 23
        && minute <= 59
        && second <= 60
}

/// Parses the tab-separated output of `agy usage` (3 or 4 columns, no header):
/// `<group>\t<window>\t<NN% | disabled>[\t<RFC3339 UTC | empty>]`
pub fn parse_agy_usage_tsv(stdout: &str) -> Result<Vec<AgyQuotaEntry>, String> {
    let mut entries = Vec::new();
    for (idx, raw_line) in stdout.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if !(3..=4).contains(&cols.len()) {
            return Err(format!(
                "agy usage line {line_no} has {} column(s), expected 3 or 4",
                cols.len()
            ));
        }
        let group = cols[0].trim();
        let window = cols[1].trim();
        let raw_remaining = cols[2].trim();
        let reset_at = cols
            .get(3)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        validate_label_field(group, "group", line_no)?;
        validate_label_field(window, "window", line_no)?;

        if let Some(ref ts) = reset_at
            && !is_valid_rfc3339_utc(ts)
        {
            return Err(format!(
                "agy usage line {line_no} has invalid RFC3339 UTC reset_at timestamp"
            ));
        }

        let (status, remaining_percent) = if raw_remaining.eq_ignore_ascii_case("disabled") {
            ("disabled", None)
        } else if let Some(num) = raw_remaining.strip_suffix('%') {
            let pct = num
                .trim()
                .parse::<u8>()
                .map_err(|_| format!("agy usage line {line_no} has invalid percentage value"))?;
            if pct > 100 {
                return Err(format!(
                    "agy usage line {line_no} percentage out of range 0..=100"
                ));
            }
            ("active", Some(pct))
        } else {
            return Err(format!(
                "agy usage line {line_no} has unrecognized remaining value"
            ));
        };

        entries.push(AgyQuotaEntry {
            group: group.to_string(),
            group_key: normalize_group_key(group),
            window: window.to_string(),
            window_key: normalize_window_key(window),
            status,
            remaining_percent,
            reset_at,
        });
    }

    if entries.is_empty() {
        return Err("agy usage returned no quota rows".to_string());
    }
    Ok(entries)
}

fn fetch_agy_usage_live() -> Result<Vec<AgyQuotaEntry>, String> {
    let prog = resolve_agy_program();
    let out = run_command_with_timeout(
        &prog,
        &["usage"],
        None,
        None,
        AGY_USAGE_TIMEOUT,
        AGY_USAGE_MAX_BYTES,
    )?;
    if out.status_code != 0 {
        // Deliberately omit stderr (may contain account email address).
        return Err(format!(
            "agy usage exited with status code {}",
            out.status_code
        ));
    }
    if out.stdout_truncated {
        return Err("agy usage output exceeded byte cap".to_string());
    }
    parse_agy_usage_tsv(&out.stdout)
}

fn try_serve_from_snapshot(snap: &CacheSnapshot, refresh: bool, now: Instant) -> Option<Value> {
    // 1. Fresh successful cache (within TTL) when not forcing a refresh.
    if let Some(ref ok) = snap.last_success {
        let age = now.saturating_duration_since(ok.fetched_at).as_secs();
        if !refresh && age < QUOTA_CACHE_TTL_SECS {
            return Some(build_agy_json(
                true,
                "cache",
                true,
                false,
                Some(age),
                false,
                None,
                &ok.entries,
            ));
        }
    }

    // 2. Throttle both `refresh: true` and post-failure retries within MIN_REFRESH_INTERVAL_SECS
    //    based on the last attempt timestamp (covers success, failure, and concurrent coalescing).
    if let Some(last_attempt) = snap.last_attempt_at {
        let attempt_age = now.saturating_duration_since(last_attempt).as_secs();
        if attempt_age < MIN_REFRESH_INTERVAL_SECS {
            if let Some(ref ok) = snap.last_success {
                let age = now.saturating_duration_since(ok.fetched_at).as_secs();
                let is_stale = snap.last_error.is_some() || age >= QUOTA_CACHE_TTL_SECS;
                let source = if is_stale { "stale_cache" } else { "cache" };
                return Some(build_agy_json(
                    true,
                    source,
                    true,
                    is_stale,
                    Some(age),
                    true,
                    snap.last_error.as_deref(),
                    &ok.entries,
                ));
            }
            return Some(build_agy_json(
                false,
                "unavailable",
                false,
                false,
                None,
                true,
                snap.last_error.as_deref(),
                &[],
            ));
        }
    }

    None
}

fn read_cached_agy(
    state: &QuotaCacheState,
    refresh: bool,
    config: &Config,
    now_fn: impl Fn() -> Instant,
    fetcher: impl FnOnce() -> Result<Vec<AgyQuotaEntry>, String>,
) -> Value {
    let initial_snap = {
        let guard = state.cache.lock().unwrap_or_else(|p| p.into_inner());
        guard.clone()
    };
    if let Some(resp) = try_serve_from_snapshot(&initial_snap, refresh, now_fn()) {
        return resp;
    }

    // Single-flight: coalesce concurrent live `agy usage` executions.
    let _fetch_guard = state.fetch_lock.lock().unwrap_or_else(|p| p.into_inner());

    // Re-check snapshot after acquiring the lock using post-wait monotonic time so concurrent
    // callers share either a fresh success or a recent failure without spawning a second fetch.
    let after_lock_snap = {
        let guard = state.cache.lock().unwrap_or_else(|p| p.into_inner());
        guard.clone()
    };
    if let Some(resp) = try_serve_from_snapshot(&after_lock_snap, refresh, now_fn()) {
        return resp;
    }

    let result = fetcher();
    let completed_at = now_fn();

    match result {
        Ok(entries) => {
            let mut guard = state.cache.lock().unwrap_or_else(|p| p.into_inner());
            guard.last_success = Some(CachedAgyQuota {
                fetched_at: completed_at,
                entries: entries.clone(),
            });
            guard.last_attempt_at = Some(completed_at);
            guard.last_error = None;
            build_agy_json(true, "live", false, false, Some(0), false, None, &entries)
        }
        Err(err) => {
            let safe_err = redact_secrets(&err, config);
            eprintln!("WARN: pc.quota_status agy usage fetch failed: {safe_err}");
            let mut guard = state.cache.lock().unwrap_or_else(|p| p.into_inner());
            guard.last_attempt_at = Some(completed_at);
            guard.last_error = Some(safe_err.clone());
            if let Some(ref ok) = guard.last_success {
                let age = completed_at
                    .saturating_duration_since(ok.fetched_at)
                    .as_secs();
                build_agy_json(
                    true,
                    "stale_cache",
                    true,
                    true,
                    Some(age),
                    false,
                    Some(&safe_err),
                    &ok.entries,
                )
            } else {
                build_agy_json(
                    false,
                    "unavailable",
                    false,
                    false,
                    None,
                    false,
                    Some(&safe_err),
                    &[],
                )
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_agy_json(
    available: bool,
    source: &str,
    cached: bool,
    stale: bool,
    cache_age_secs: Option<u64>,
    refresh_throttled: bool,
    error: Option<&str>,
    entries: &[AgyQuotaEntry],
) -> Value {
    let entries_json: Vec<Value> = entries.iter().map(AgyQuotaEntry::to_json).collect();
    json!({
        "available": available,
        "source": source,
        "cached": cached,
        "stale": stale,
        "cache_age_secs": cache_age_secs,
        "cache_ttl_secs": QUOTA_CACHE_TTL_SECS,
        "refresh_throttled": refresh_throttled,
        "error": error,
        "allowed_models": AGY_ALLOWED_MODELS_SUMMARY,
        "entries": entries_json,
    })
}

pub fn quota_status(args: &Value, config: &Config) -> Result<String, String> {
    let refresh = match args.get("refresh") {
        None => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| "refresh must be a boolean".to_string())?,
    };

    let agy_json = if config.allow_agy_auto {
        read_cached_agy(
            global_cache(),
            refresh,
            config,
            Instant::now,
            fetch_agy_usage_live,
        )
    } else {
        build_agy_json(
            false,
            "disabled",
            false,
            false,
            None,
            false,
            Some("PC_BRIDGE_ALLOW_AGY_AUTO is disabled"),
            &[],
        )
    };

    let now_unix = current_unix_secs();
    let dsh_json = match models_status_json(
        &config.dsh_models_file,
        &config.dsh_model_health_file,
        now_unix,
    ) {
        Ok(v) => v,
        Err(err) => {
            let safe_err = redact_secrets(&err, config);
            eprintln!("WARN: pc.quota_status dsh_models lookup failed: {safe_err}");
            json!({
                "available": false,
                "error": safe_err,
            })
        }
    };

    let payload = json!({
        "fetched_at_unix_secs": now_unix,
        "agy": agy_json,
        "dsh": dsh_json,
    });
    serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};
    use std::thread;

    const SAMPLE_TSV: &str = "\
Gemini Models\tWeekly Limit Remaining\t17%\t2026-12-21T12:03:59Z
Gemini Models\tFive Hour Limit Remaining\t60%\t2026-12-20T17:46:59Z
Claude and GPT models\tWeekly Limit Remaining\t0%\t2026-12-22T02:29:05Z
Claude and GPT models\tFive Hour Limit Remaining\tdisabled\t
";

    #[test]
    fn test_parse_agy_usage_tsv_sample() {
        let entries = parse_agy_usage_tsv(SAMPLE_TSV).unwrap();
        assert_eq!(entries.len(), 4);

        assert_eq!(entries[0].group_key, "gemini");
        assert_eq!(entries[0].window_key, "weekly");
        assert_eq!(entries[0].status, "active");
        assert_eq!(entries[0].remaining_percent, Some(17));
        assert_eq!(entries[0].reset_at.as_deref(), Some("2026-12-21T12:03:59Z"));

        assert_eq!(entries[1].group_key, "gemini");
        assert_eq!(entries[1].window_key, "five_hour");
        assert_eq!(entries[1].remaining_percent, Some(60));

        assert_eq!(entries[2].group_key, "claude_gpt");
        assert_eq!(entries[2].remaining_percent, Some(0));

        assert_eq!(entries[3].group_key, "claude_gpt");
        assert_eq!(entries[3].window_key, "five_hour");
        assert_eq!(entries[3].status, "disabled");
        assert_eq!(entries[3].remaining_percent, None);
        assert_eq!(entries[3].reset_at, None);
    }

    #[test]
    fn test_parse_agy_usage_tsv_rejects_malformed_and_omits_raw_values() {
        assert!(parse_agy_usage_tsv("").is_err());
        assert!(parse_agy_usage_tsv("only\ttwo").is_err());
        // Reject 5+ columns
        assert!(parse_agy_usage_tsv("Gemini\tWeekly\t50%\t2026-12-21T00:00:00Z\textra").is_err());
        // Reject invalid RFC3339 reset_at
        assert!(parse_agy_usage_tsv("Gemini\tWeekly\t50%\tnot-a-timestamp").is_err());
        assert!(parse_agy_usage_tsv("Gemini\tWeekly\t101%\t2026-12-21T00:00:00Z").is_err());
        assert!(parse_agy_usage_tsv("\tWeekly\t50%\t").is_err());
        assert!(parse_agy_usage_tsv("Gemini\x07\tWeekly\t50%\t").is_err());

        // Error message must not echo unexpected raw values (e.g. accidental email leak).
        let err = parse_agy_usage_tsv("Gemini\tWeekly\tuser@example.com\t").unwrap_err();
        assert!(!err.contains("user@example.com"));
    }

    #[test]
    fn test_cache_ttl_throttle_and_stale_fallback() {
        let state = QuotaCacheState::new();
        let cfg = Config::test_default();
        let calls = Cell::new(0);
        let base = Instant::now();
        let parsed = parse_agy_usage_tsv(SAMPLE_TSV).unwrap();

        // First call fetches live.
        let v1 = read_cached_agy(
            &state,
            false,
            &cfg,
            || base,
            || {
                calls.set(calls.get() + 1);
                Ok(parsed.clone())
            },
        );
        assert_eq!(v1["source"], "live");
        assert_eq!(v1["cached"], false);
        assert_eq!(calls.get(), 1);

        // Within TTL returns cached without re-fetching.
        let v2 = read_cached_agy(
            &state,
            false,
            &cfg,
            || base + Duration::from_secs(60),
            || {
                calls.set(calls.get() + 1);
                Ok(parsed.clone())
            },
        );
        assert_eq!(v2["source"], "cache");
        assert_eq!(v2["cached"], true);
        assert_eq!(v2["cache_age_secs"], 60);
        assert_eq!(calls.get(), 1);

        // Forced refresh within MIN_REFRESH_INTERVAL_SECS is throttled.
        let v3 = read_cached_agy(
            &state,
            true,
            &cfg,
            || base + Duration::from_secs(10),
            || {
                calls.set(calls.get() + 1);
                Ok(parsed.clone())
            },
        );
        assert_eq!(v3["source"], "cache");
        assert_eq!(v3["refresh_throttled"], true);
        assert_eq!(calls.get(), 1);

        // After TTL expires, fetch failure returns stale_cache.
        let v4 = read_cached_agy(
            &state,
            false,
            &cfg,
            || base + Duration::from_secs(200),
            || {
                calls.set(calls.get() + 1);
                Err("temporary failure".to_string())
            },
        );
        assert_eq!(v4["source"], "stale_cache");
        assert_eq!(v4["stale"], true);
        assert_eq!(v4["entries"].as_array().unwrap().len(), 4);
        assert_eq!(calls.get(), 2);

        // Immediately after failure (within MIN_REFRESH_INTERVAL_SECS), both normal and
        // refresh=true calls are throttled without invoking fetcher again.
        let v5 = read_cached_agy(
            &state,
            true,
            &cfg,
            || base + Duration::from_secs(205),
            || {
                calls.set(calls.get() + 1);
                Ok(parsed.clone())
            },
        );
        assert_eq!(v5["source"], "stale_cache");
        assert_eq!(v5["stale"], true);
        assert_eq!(v5["refresh_throttled"], true);
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn test_failure_without_cache_throttles_and_coalesces_concurrent_callers() {
        let state = Arc::new(QuotaCacheState::new());
        let cfg = Arc::new(Config::test_default());
        let calls = Arc::new(AtomicUsize::new(0));
        let start_barrier = Arc::new(Barrier::new(2));

        let mut handles = Vec::new();
        for _ in 0..2 {
            let st = Arc::clone(&state);
            let c = Arc::clone(&cfg);
            let cnt = Arc::clone(&calls);
            let b = Arc::clone(&start_barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                read_cached_agy(&st, true, &c, Instant::now, || {
                    cnt.fetch_add(1, Ordering::SeqCst);
                    thread::sleep(Duration::from_millis(60));
                    Err("429 rate limited".to_string())
                })
            }));
        }

        let results: Vec<Value> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "concurrent callers must coalesce onto a single failed fetch"
        );
        assert!(results.iter().all(|v| v["source"] == "unavailable"));
        assert!(results.iter().any(|v| v["refresh_throttled"] == true));

        // Subsequent immediate retry with refresh=true is also throttled.
        let v_after = read_cached_agy(&state, true, &cfg, Instant::now, || {
            calls.fetch_add(1, Ordering::SeqCst);
            Err("should not run".to_string())
        });
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(v_after["source"], "unavailable");
        assert_eq!(v_after["refresh_throttled"], true);
    }

    #[test]
    fn test_quota_status_when_agy_disabled() {
        let cfg = Config {
            allow_agy_auto: false,
            ..Config::test_default()
        };
        let out = quota_status(&json!({}), &cfg).unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["agy"]["available"], false);
        assert_eq!(v["agy"]["source"], "disabled");
        assert!(v["dsh"]["models"].is_array());
    }
}
