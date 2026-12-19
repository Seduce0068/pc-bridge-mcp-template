//! Dynamic OpenCode Go model registry and quota cooldown/recovery state.
//!
//! Policy:
//! - Delegation is strictly limited to `opencode-go`, `opencode-go-responses`, and `opendesign-go` (fail-closed).
//! - Free models (`input_price == 0.0 && output_price == 0.0`) default to `enabled: true`
//!   (`tier: "free"`). Paid or unknown-pricing models default to `enabled: false`.
//! - Models are loaded from an external JSON catalog (`PC_BRIDGE_DSH_MODELS_FILE`, default
//!   `~/.config/pc-bridge-mcp/dsh-models.json`) so model churn does not require a rebuild.
//!   When the catalog file does not exist, the 4 built-in OpenCode Go free models are used.
//! - Quota / rate-limit failures (`429`, `quota exceeded`, `rate limit`, etc.) place a model
//!   into exponential-backoff cooldown in `dsh-model-health.json`. Once `cooldown_until` passes,
//!   the model enters `half_open` and allows a single probe attempt; success resets it to
//!   `healthy`, while another quota failure extends the backoff.

use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_DSH_MODEL: &str = "opencode-go/deepseek-v4.1-flash";
pub const ALLOWED_DSH_PROVIDERS: &[&str] =
    &["opencode-go", "opencode-go-responses", "opendesign-go"];

const COOLDOWN_BASE_SECS: u64 = 300; // 5 minutes
const COOLDOWN_MAX_SECS: u64 = 21_600; // 6 hours
const MAX_REASON_CHARS: usize = 240;
/// Maximum age of a persisted `half_open` probe before it is treated as stale
/// (e.g. after a server crash or restart) and reclaimed by the next caller.
pub const PROBE_STALE_SECS: u64 = 1_860;

fn health_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModelTier {
    Free,
    Quota,
    Unknown,
}

impl ModelTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::Quota => "quota",
            Self::Unknown => "unknown",
        }
    }

    fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "free" => Self::Free,
            "quota" | "paid" => Self::Quota,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DshModelEntry {
    pub id: String,
    pub provider: String,
    pub model: String,
    pub tier: ModelTier,
    pub input_price: Option<f64>,
    pub output_price: Option<f64>,
    pub enabled: bool,
    pub uses: Vec<String>,
    pub source: String,
}

#[derive(Clone, Debug)]
pub struct DshModelCatalog {
    pub default_model: String,
    pub models: Vec<DshModelEntry>,
    pub source_label: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModelHealthStatus {
    Healthy,
    Cooldown,
    HalfOpen,
}

impl ModelHealthStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Cooldown => "cooldown",
            Self::HalfOpen => "half_open",
        }
    }

    fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cooldown" => Self::Cooldown,
            "half_open" => Self::HalfOpen,
            _ => Self::Healthy,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModelHealthEntry {
    pub status: Option<ModelHealthStatus>,
    pub consecutive_quota_failures: u32,
    pub cooldown_until_unix_secs: Option<u64>,
    pub last_failure_reason: Option<String>,
    pub last_failure_at_unix_secs: Option<u64>,
    pub last_success_at_unix_secs: Option<u64>,
    pub half_open_probe_in_flight: bool,
    pub half_open_probe_started_at_unix_secs: Option<u64>,
}

impl ModelHealthEntry {
    pub fn effective_status(&self) -> ModelHealthStatus {
        self.status.unwrap_or(ModelHealthStatus::Healthy)
    }
}

#[derive(Clone, Debug, Default)]
struct HealthStore {
    models: BTreeMap<String, ModelHealthEntry>,
}

/// Infer tier and default enabled state from input/output pricing.
/// Free (`input == 0.0 && output == 0.0`) defaults to `enabled: true`; all others `false`.
pub fn classify_by_price(input_price: Option<f64>, output_price: Option<f64>) -> (ModelTier, bool) {
    match (input_price, output_price) {
        (Some(inp), Some(out)) if inp == 0.0 && out == 0.0 => (ModelTier::Free, true),
        (Some(inp), Some(out)) if inp >= 0.0 && out >= 0.0 => (ModelTier::Quota, false),
        _ => (ModelTier::Unknown, false),
    }
}

pub fn is_allowed_provider(provider: &str) -> bool {
    ALLOWED_DSH_PROVIDERS.contains(&provider)
}

fn is_valid_model_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

pub fn split_and_check_provider(raw: &str) -> Result<(String, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 120 {
        return Err("model must be 1..=120 characters".to_string());
    }
    let Some((provider, model)) = trimmed.split_once('/') else {
        return Err(format!(
            "model '{trimmed}' must be in '<provider>/<model>' format (allowed providers: {})",
            ALLOWED_DSH_PROVIDERS.join(", ")
        ));
    };
    if !is_allowed_provider(provider) {
        return Err(format!(
            "provider '{provider}' is not allowed for DSH delegation (allowed providers: {})",
            ALLOWED_DSH_PROVIDERS.join(", ")
        ));
    }
    if !is_valid_model_segment(model) {
        return Err(format!("model '{trimmed}' contains invalid characters"));
    }
    Ok((provider.to_string(), model.to_string()))
}

pub fn builtin_catalog() -> DshModelCatalog {
    let models = vec![
        DshModelEntry {
            id: "opencode-go/deepseek-v4.1-flash".to_string(),
            provider: "opencode-go".to_string(),
            model: "deepseek-v4.1-flash".to_string(),
            tier: ModelTier::Free,
            input_price: Some(0.0),
            output_price: Some(0.0),
            enabled: true,
            uses: vec![
                "default".to_string(),
                "general".to_string(),
                "review".to_string(),
            ],
            source: "builtin".to_string(),
        },
        DshModelEntry {
            id: "opencode-go/beam-contributor".to_string(),
            provider: "opencode-go".to_string(),
            model: "beam-contributor".to_string(),
            tier: ModelTier::Free,
            input_price: Some(0.0),
            output_price: Some(0.0),
            enabled: true,
            uses: vec!["coding".to_string(), "general".to_string()],
            source: "builtin".to_string(),
        },
        DshModelEntry {
            id: "opencode-go-responses/iceman-contributor-free".to_string(),
            provider: "opencode-go-responses".to_string(),
            model: "iceman-contributor-free".to_string(),
            tier: ModelTier::Free,
            input_price: Some(0.0),
            output_price: Some(0.0),
            enabled: true,
            uses: vec!["responses".to_string(), "general".to_string()],
            source: "builtin".to_string(),
        },
        DshModelEntry {
            id: "opencode-go-responses/subq-savant-1.4-free".to_string(),
            provider: "opencode-go-responses".to_string(),
            model: "subq-savant-1.4-free".to_string(),
            tier: ModelTier::Free,
            input_price: Some(0.0),
            output_price: Some(0.0),
            enabled: true,
            uses: vec!["responses".to_string(), "reasoning".to_string()],
            source: "builtin".to_string(),
        },
    ];
    DshModelCatalog {
        default_model: DEFAULT_DSH_MODEL.to_string(),
        models,
        source_label: "builtin".to_string(),
    }
}

pub fn load_catalog(path: &Path) -> Result<DshModelCatalog, String> {
    if !path.exists() {
        return Ok(builtin_catalog());
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read DSH model catalog ({}): {e}", path.display()))?;
    parse_catalog_json(&raw, &path.display().to_string())
}

pub fn parse_catalog_json(raw: &str, source_label: &str) -> Result<DshModelCatalog, String> {
    let root: Value = serde_json::from_str(raw)
        .map_err(|e| format!("invalid DSH model catalog JSON ({source_label}): {e}"))?;
    let obj = root
        .as_object()
        .ok_or_else(|| format!("DSH model catalog ({source_label}) must be a JSON object"))?;
    let arr = obj
        .get("models")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("DSH model catalog ({source_label}) missing 'models' array"))?;

    let mut models = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let entry = item.as_object().ok_or_else(|| {
            format!("DSH model catalog ({source_label}) models[{idx}] must be an object")
        })?;
        let id_raw = entry
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("DSH model catalog models[{idx}] missing string 'id'"))?;
        let (provider, model) = split_and_check_provider(id_raw)?;
        let id = format!("{provider}/{model}");

        if let Some(p) = entry.get("provider").and_then(Value::as_str)
            && p.trim() != provider
        {
            return Err(format!(
                "DSH model catalog models[{idx}] provider '{p}' does not match id '{id}'"
            ));
        }
        if let Some(m) = entry.get("model").and_then(Value::as_str)
            && m.trim() != model
        {
            return Err(format!(
                "DSH model catalog models[{idx}] model '{m}' does not match id '{id}'"
            ));
        }

        let input_price = entry.get("input_price").and_then(Value::as_f64);
        let output_price = entry.get("output_price").and_then(Value::as_f64);
        let (inferred_tier, inferred_enabled) = classify_by_price(input_price, output_price);

        let tier = entry
            .get("tier")
            .and_then(Value::as_str)
            .map(ModelTier::parse)
            .unwrap_or(inferred_tier);

        // Fail-closed: if `enabled` is omitted, only explicitly $0/$0 free entries default on.
        let enabled = entry
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(inferred_enabled);

        let uses = entry
            .get("uses")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        let source = entry
            .get("source")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "catalog".to_string());

        models.push(DshModelEntry {
            id,
            provider,
            model,
            tier,
            input_price,
            output_price,
            enabled,
            uses,
            source,
        });
    }

    let default_model = obj
        .get("default_model")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_DSH_MODEL.to_string());
    let (def_provider, def_model) = split_and_check_provider(&default_model)?;
    let default_model = format!("{def_provider}/{def_model}");

    Ok(DshModelCatalog {
        default_model,
        models,
        source_label: source_label.to_string(),
    })
}

pub fn validate_model_against_catalog(
    catalog: &DshModelCatalog,
    raw: &str,
) -> Result<DshModelEntry, String> {
    let (provider, model) = split_and_check_provider(raw)?;
    let canonical = format!("{provider}/{model}");
    let Some(entry) = catalog.models.iter().find(|m| m.id == canonical) else {
        let enabled_ids: Vec<&str> = catalog
            .models
            .iter()
            .filter(|m| m.enabled)
            .map(|m| m.id.as_str())
            .collect();
        return Err(format!(
            "model '{canonical}' is not in DSH catalog (enabled: {})",
            enabled_ids.join(", ")
        ));
    };
    if !entry.enabled {
        return Err(format!(
            "model '{canonical}' is disabled in DSH catalog (tier={})",
            entry.tier.as_str()
        ));
    }
    Ok(entry.clone())
}

pub fn backoff_secs(consecutive_quota_failures: u32) -> u64 {
    let exp = consecutive_quota_failures.saturating_sub(1).min(10);
    COOLDOWN_BASE_SECS
        .saturating_mul(1u64 << exp)
        .min(COOLDOWN_MAX_SECS)
}

pub fn is_quota_or_rate_limit_error(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    const PATTERNS: &[&str] = &[
        "insufficient_quota",
        "quota exceeded",
        "quota exhausted",
        "out of quota",
        "rate limit",
        "rate_limit",
        "too many requests",
        "http 429",
        "status 429",
        "status: 429",
        "code 429",
        "error 429",
        "429 too many",
        "usage limit",
        "credit balance",
    ];
    PATTERNS.iter().any(|p| lower.contains(p))
}

fn truncate_reason(raw: &str) -> String {
    let single_line = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::new();
    for ch in single_line.chars().take(MAX_REASON_CHARS) {
        out.push(ch);
    }
    out
}

fn reject_symlink(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to access DSH health file through symlink ({})",
            path.display()
        ));
    }
    Ok(())
}

fn load_health_store(path: &Path) -> HealthStore {
    if reject_symlink(path).is_err() {
        return HealthStore::default();
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return HealthStore::default();
    };
    let Ok(root) = serde_json::from_str::<Value>(&raw) else {
        return HealthStore::default();
    };
    let Some(map) = root.get("models").and_then(Value::as_object) else {
        return HealthStore::default();
    };
    let mut models = BTreeMap::new();
    for (id, v) in map {
        let Some(obj) = v.as_object() else {
            continue;
        };
        let entry = ModelHealthEntry {
            status: obj
                .get("status")
                .and_then(Value::as_str)
                .map(ModelHealthStatus::parse),
            consecutive_quota_failures: obj
                .get("consecutive_quota_failures")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(0),
            cooldown_until_unix_secs: obj.get("cooldown_until_unix_secs").and_then(Value::as_u64),
            last_failure_reason: obj
                .get("last_failure_reason")
                .and_then(Value::as_str)
                .map(str::to_string),
            last_failure_at_unix_secs: obj.get("last_failure_at_unix_secs").and_then(Value::as_u64),
            last_success_at_unix_secs: obj.get("last_success_at_unix_secs").and_then(Value::as_u64),
            half_open_probe_in_flight: obj
                .get("half_open_probe_in_flight")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            half_open_probe_started_at_unix_secs: obj
                .get("half_open_probe_started_at_unix_secs")
                .and_then(Value::as_u64),
        };
        models.insert(id.clone(), entry);
    }
    HealthStore { models }
}

fn write_atomic_private_health(dir: &Path, bytes: &[u8]) -> Result<PathBuf, String> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    for _ in 0..16 {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = dir.join(format!(".dsh-model-health.tmp.{pid}.{nanos}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(mut file) => {
                if let Err(e) = file
                    .write_all(bytes)
                    .and_then(|()| file.write_all(b"\n"))
                    .and_then(|()| file.sync_all())
                {
                    drop(file);
                    let _ = fs::remove_file(&tmp);
                    return Err(format!("failed to write temp DSH health file: {e}"));
                }
                return Ok(tmp);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("failed to create temp DSH health file: {e}")),
        }
    }
    Err("failed to allocate unique temp DSH health file".to_string())
}

fn save_health_store(path: &Path, store: &HealthStore) -> Result<(), String> {
    reject_symlink(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| {
                format!(
                    "failed to create DSH health dir ({}): {e}",
                    parent.display()
                )
            })?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "failed to create DSH health dir ({}): {e}",
                parent.display()
            )
        })?;
    }

    let mut models_obj = Map::new();
    for (id, entry) in &store.models {
        models_obj.insert(
            id.clone(),
            json!({
                "status": entry.effective_status().as_str(),
                "consecutive_quota_failures": entry.consecutive_quota_failures,
                "cooldown_until_unix_secs": entry.cooldown_until_unix_secs,
                "last_failure_reason": entry.last_failure_reason,
                "last_failure_at_unix_secs": entry.last_failure_at_unix_secs,
                "last_success_at_unix_secs": entry.last_success_at_unix_secs,
                "half_open_probe_in_flight": entry.half_open_probe_in_flight,
                "half_open_probe_started_at_unix_secs": entry.half_open_probe_started_at_unix_secs,
            }),
        );
    }
    let body = serde_json::to_string_pretty(&json!({
        "version": 1,
        "models": models_obj,
    }))
    .map_err(|e| format!("failed to serialize DSH health JSON: {e}"))?;

    let tmp_path = write_atomic_private_health(parent, body.as_bytes())?;
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "failed to atomically replace DSH health file ({}): {e}",
            path.display()
        )
    })?;
    Ok(())
}

/// RAII guard for a `half_open` recovery probe reservation.
/// If dropped without calling [`Self::disarm`] (e.g., patch write failure,
/// spawn failure, concurrency rejection, or watcher panic), releases the probe
/// flag so the model cannot get stuck permanently in `half_open`.
#[derive(Debug)]
pub struct ProbeReservationGuard {
    health_path: PathBuf,
    model_id: String,
    active: bool,
}

impl ProbeReservationGuard {
    pub fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for ProbeReservationGuard {
    fn drop(&mut self) {
        if self.active {
            release_probe(&self.health_path, &self.model_id);
        }
    }
}

pub fn release_probe(health_path: &Path, model_id: &str) {
    let _guard = health_lock().lock().unwrap_or_else(|e| e.into_inner());
    let mut store = load_health_store(health_path);
    if release_half_open_probe(&mut store, model_id)
        && let Err(e) = save_health_store(health_path, &store)
    {
        eprintln!("WARN: pc-bridge-mcp failed to release half_open probe: {e}");
    }
}

/// Validates a model against the catalog and checks/reserves circuit-breaker state.
/// Returns `Ok((entry, Some(guard)))` when this caller acquired the single `half_open` probe.
pub fn resolve_and_reserve_model(
    catalog_path: &Path,
    health_path: &Path,
    requested: Option<&str>,
    now_unix_secs: u64,
) -> Result<(DshModelEntry, Option<ProbeReservationGuard>), String> {
    let catalog = load_catalog(catalog_path)?;
    let target = requested.unwrap_or(&catalog.default_model);
    let entry = validate_model_against_catalog(&catalog, target)?;

    let _guard = health_lock().lock().unwrap_or_else(|e| e.into_inner());
    let mut store = load_health_store(health_path);
    let is_probe = check_and_reserve_entry(&mut store, &entry.id, now_unix_secs)?;
    if is_probe {
        save_health_store(health_path, &store)?;
    }
    let guard = is_probe.then(|| ProbeReservationGuard {
        health_path: health_path.to_path_buf(),
        model_id: entry.id.clone(),
        active: true,
    });
    Ok((entry, guard))
}

fn check_and_reserve_entry(
    store: &mut HealthStore,
    model_id: &str,
    now_unix_secs: u64,
) -> Result<bool, String> {
    let entry = store.models.entry(model_id.to_string()).or_default();
    match entry.effective_status() {
        ModelHealthStatus::Healthy => Ok(false),
        ModelHealthStatus::Cooldown => {
            let until = entry.cooldown_until_unix_secs.unwrap_or(now_unix_secs);
            if now_unix_secs < until {
                let remaining = until - now_unix_secs;
                return Err(format!(
                    "model '{model_id}' is in quota cooldown for {remaining}s (until unix {until})"
                ));
            }
            entry.status = Some(ModelHealthStatus::HalfOpen);
            entry.half_open_probe_in_flight = true;
            entry.half_open_probe_started_at_unix_secs = Some(now_unix_secs);
            Ok(true)
        }
        ModelHealthStatus::HalfOpen => {
            if entry.half_open_probe_in_flight {
                let stale = entry
                    .half_open_probe_started_at_unix_secs
                    .is_none_or(|started| {
                        now_unix_secs.saturating_sub(started) >= PROBE_STALE_SECS
                    });
                if !stale {
                    return Err(format!(
                        "model '{model_id}' is currently running a half_open recovery probe; retry shortly or pick another enabled model"
                    ));
                }
            }
            entry.half_open_probe_in_flight = true;
            entry.half_open_probe_started_at_unix_secs = Some(now_unix_secs);
            Ok(true)
        }
    }
}

pub fn record_outcome(
    health_path: &Path,
    model_id: &str,
    succeeded: bool,
    error_text: &str,
    was_half_open_probe: bool,
    now_unix_secs: u64,
) {
    let _guard = health_lock().lock().unwrap_or_else(|e| e.into_inner());
    let mut store = load_health_store(health_path);
    let changed = if succeeded {
        apply_success(&mut store, model_id, now_unix_secs)
    } else if is_quota_or_rate_limit_error(error_text) {
        apply_quota_failure(&mut store, model_id, error_text, now_unix_secs);
        true
    } else if was_half_open_probe {
        release_half_open_probe(&mut store, model_id)
    } else {
        false
    };
    if changed && let Err(e) = save_health_store(health_path, &store) {
        eprintln!("WARN: pc-bridge-mcp failed to persist DSH model health: {e}");
    }
}

fn apply_success(store: &mut HealthStore, model_id: &str, now_unix_secs: u64) -> bool {
    let entry = store.models.entry(model_id.to_string()).or_default();
    entry.status = Some(ModelHealthStatus::Healthy);
    entry.consecutive_quota_failures = 0;
    entry.cooldown_until_unix_secs = None;
    entry.half_open_probe_in_flight = false;
    entry.half_open_probe_started_at_unix_secs = None;
    entry.last_success_at_unix_secs = Some(now_unix_secs);
    true
}

fn apply_quota_failure(store: &mut HealthStore, model_id: &str, reason: &str, now_unix_secs: u64) {
    let entry = store.models.entry(model_id.to_string()).or_default();
    entry.consecutive_quota_failures = entry.consecutive_quota_failures.saturating_add(1);
    let wait = backoff_secs(entry.consecutive_quota_failures);
    entry.status = Some(ModelHealthStatus::Cooldown);
    entry.cooldown_until_unix_secs = Some(now_unix_secs.saturating_add(wait));
    entry.half_open_probe_in_flight = false;
    entry.half_open_probe_started_at_unix_secs = None;
    entry.last_failure_at_unix_secs = Some(now_unix_secs);
    entry.last_failure_reason = Some(truncate_reason(reason));
}

fn release_half_open_probe(store: &mut HealthStore, model_id: &str) -> bool {
    let Some(entry) = store.models.get_mut(model_id) else {
        return false;
    };
    if entry.half_open_probe_in_flight || entry.half_open_probe_started_at_unix_secs.is_some() {
        entry.half_open_probe_in_flight = false;
        entry.half_open_probe_started_at_unix_secs = None;
        return true;
    }
    false
}

pub fn models_status_json(
    catalog_path: &Path,
    health_path: &Path,
    now_unix_secs: u64,
) -> Result<Value, String> {
    let catalog = load_catalog(catalog_path)?;
    let _guard = health_lock().lock().unwrap_or_else(|e| e.into_inner());
    let store = load_health_store(health_path);

    let items: Vec<Value> = catalog
        .models
        .iter()
        .map(|m| {
            let h = store.models.get(&m.id).cloned().unwrap_or_default();
            let raw_status = h.effective_status();
            let (display_status, remaining_secs) = match raw_status {
                ModelHealthStatus::Cooldown => {
                    let until = h.cooldown_until_unix_secs.unwrap_or(now_unix_secs);
                    if now_unix_secs >= until {
                        ("half_open", 0)
                    } else {
                        ("cooldown", until - now_unix_secs)
                    }
                }
                other => (other.as_str(), 0),
            };
            json!({
                "id": m.id,
                "provider": m.provider,
                "model": m.model,
                "tier": m.tier.as_str(),
                "input_price": m.input_price,
                "output_price": m.output_price,
                "enabled": m.enabled,
                "uses": m.uses,
                "source": m.source,
                "health": {
                    "status": display_status,
                    "cooldown_remaining_secs": remaining_secs,
                    "cooldown_until_unix_secs": h.cooldown_until_unix_secs,
                    "consecutive_quota_failures": h.consecutive_quota_failures,
                    "half_open_probe_in_flight": h.half_open_probe_in_flight,
                    "half_open_probe_started_at_unix_secs": h.half_open_probe_started_at_unix_secs,
                    "last_failure_reason": h.last_failure_reason,
                    "last_failure_at_unix_secs": h.last_failure_at_unix_secs,
                    "last_success_at_unix_secs": h.last_success_at_unix_secs,
                }
            })
        })
        .collect();

    Ok(json!({
        "allowed_providers": ALLOWED_DSH_PROVIDERS,
        "default_model": catalog.default_model,
        "catalog_source": catalog.source_label,
        "models": items,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "pc-bridge-dsh-models-{label}-{}-{nanos}.json",
            std::process::id()
        ))
    }

    #[test]
    fn test_classify_by_price_policy() {
        assert_eq!(
            classify_by_price(Some(0.0), Some(0.0)),
            (ModelTier::Free, true)
        );
        assert_eq!(
            classify_by_price(Some(0.5), Some(1.0)),
            (ModelTier::Quota, false)
        );
        assert_eq!(
            classify_by_price(Some(0.0), Some(0.2)),
            (ModelTier::Quota, false)
        );
        assert_eq!(classify_by_price(None, None), (ModelTier::Unknown, false));
    }

    #[test]
    fn test_builtin_fallback_and_provider_guard() {
        let missing = temp_path("missing-catalog");
        let catalog = load_catalog(&missing).unwrap();
        assert_eq!(catalog.source_label, "builtin");
        assert_eq!(catalog.models.len(), 4);
        assert!(
            validate_model_against_catalog(&catalog, "opencode-go/deepseek-v4.1-flash").is_ok()
        );
        assert!(validate_model_against_catalog(&catalog, "opencode-go/beam-contributor").is_ok());
        assert!(
            validate_model_against_catalog(
                &catalog,
                "opencode-go-responses/iceman-contributor-free"
            )
            .is_ok()
        );
        assert!(
            validate_model_against_catalog(&catalog, "opencode-go-responses/subq-savant-1.4-free")
                .is_ok()
        );
        assert!(validate_model_against_catalog(&catalog, "opencode-go/hy4-flash").is_err());
        assert!(
            validate_model_against_catalog(
                &catalog,
                "console-openrouter/google/gemma-4-31b-it:free"
            )
            .is_err()
        );
        assert!(validate_model_against_catalog(&catalog, "opencode-go/a;rm -rf /").is_err());
    }

    #[test]
    fn test_parse_external_catalog_defaults_and_rejects_bad_provider() {
        let raw = r#"{
            "default_model": "opencode-go/deepseek-v4.1-flash",
            "models": [
                {"id": "opencode-go/deepseek-v4.1-flash", "input_price": 0, "output_price": 0},
                {"id": "opencode-go/paid-model", "input_price": 1.0, "output_price": 2.0},
                {"id": "opencode-go/unknown-model"}
            ]
        }"#;
        let catalog = parse_catalog_json(raw, "test").unwrap();
        assert!(catalog.models[0].enabled);
        assert_eq!(catalog.models[0].tier, ModelTier::Free);
        assert!(!catalog.models[1].enabled);
        assert_eq!(catalog.models[1].tier, ModelTier::Quota);
        assert!(!catalog.models[2].enabled);
        assert_eq!(catalog.models[2].tier, ModelTier::Unknown);

        assert!(validate_model_against_catalog(&catalog, "opencode-go/paid-model").is_err());

        let bad_provider = r#"{"models":[{"id":"console-openrouter/foo"}]}"#;
        assert!(parse_catalog_json(bad_provider, "bad").is_err());

        let opendesign_raw = r#"{
            "default_model": "opencode-go/deepseek-v4.1-flash",
            "models": [
                {"id": "opendesign-go/deepseek-v4.1-flash-eco-1214", "enabled": true},
                {"id": "opendesign-go/deepseek-v4.1-flash-1214"}
            ]
        }"#;
        let od_catalog = parse_catalog_json(opendesign_raw, "opendesign-test").unwrap();
        assert!(od_catalog.models[0].enabled);
        assert!(!od_catalog.models[1].enabled);
        assert!(
            validate_model_against_catalog(
                &od_catalog,
                "opendesign-go/deepseek-v4.1-flash-eco-1214"
            )
            .is_ok()
        );
        assert!(
            validate_model_against_catalog(&od_catalog, "opendesign-go/deepseek-v4.1-flash-1214")
                .is_err()
        );
    }

    #[test]
    fn test_quota_circuit_breaker_backoff_and_recovery() {
        let catalog_path = temp_path("cb-catalog-missing");
        let health_path = temp_path("cb-health");

        // 1. Healthy initially.
        let (_, probe) =
            resolve_and_reserve_model(&catalog_path, &health_path, None, 1_000).unwrap();
        assert!(probe.is_none());

        // 2. First quota failure -> cooldown for 300s.
        record_outcome(
            &health_path,
            DEFAULT_DSH_MODEL,
            false,
            "HTTP 429 Too Many Requests: quota exceeded",
            false,
            1_000,
        );
        let err = resolve_and_reserve_model(&catalog_path, &health_path, None, 1_100).unwrap_err();
        assert!(err.contains("cooldown"));

        // 3. After 300s -> half_open allows exactly 1 probe.
        let (_, mut probe) =
            resolve_and_reserve_model(&catalog_path, &health_path, None, 1_300).unwrap();
        assert!(probe.is_some());
        let err = resolve_and_reserve_model(&catalog_path, &health_path, None, 1_301).unwrap_err();
        assert!(err.contains("half_open"));

        // 4. Non-quota error during probe releases probe without extending backoff.
        if let Some(ref mut g) = probe {
            g.disarm();
        }
        record_outcome(
            &health_path,
            DEFAULT_DSH_MODEL,
            false,
            "syntax error",
            true,
            1_302,
        );
        let (_, probe) =
            resolve_and_reserve_model(&catalog_path, &health_path, None, 1_303).unwrap();
        assert!(probe.is_some());
        // Dropping guard without disarm simulates spawn/patch failure and releases probe!
        drop(probe);
        let (_, mut probe) =
            resolve_and_reserve_model(&catalog_path, &health_path, None, 1_304).unwrap();
        assert!(probe.is_some());

        // 5. Quota failure during probe doubles cooldown to 600s.
        if let Some(ref mut g) = probe {
            g.disarm();
        }
        record_outcome(
            &health_path,
            DEFAULT_DSH_MODEL,
            false,
            "insufficient_quota",
            true,
            1_310,
        );
        assert!(resolve_and_reserve_model(&catalog_path, &health_path, None, 1_909).is_err());

        // 6. Probe after 600s succeeds -> back to healthy with persisted timestamp.
        let (_, mut probe) =
            resolve_and_reserve_model(&catalog_path, &health_path, None, 1_910).unwrap();
        assert!(probe.is_some());
        if let Some(ref mut g) = probe {
            g.disarm();
        }
        record_outcome(&health_path, DEFAULT_DSH_MODEL, true, "", true, 1_920);
        let status = models_status_json(&catalog_path, &health_path, 1_921).unwrap();
        assert_eq!(status["models"][0]["health"]["status"], "healthy");
        assert_eq!(
            status["models"][0]["health"]["consecutive_quota_failures"],
            0
        );
        assert_eq!(
            status["models"][0]["health"]["last_success_at_unix_secs"],
            1_920
        );

        // 7. Subsequent success while already healthy still updates last_success_at_unix_secs.
        record_outcome(&health_path, DEFAULT_DSH_MODEL, true, "", false, 2_000);
        let status = models_status_json(&catalog_path, &health_path, 2_001).unwrap();
        assert_eq!(
            status["models"][0]["health"]["last_success_at_unix_secs"],
            2_000
        );

        let _ = fs::remove_file(&health_path);
    }

    #[test]
    fn test_quota_error_classifier() {
        assert!(is_quota_or_rate_limit_error(
            "Error: HTTP 429 Too Many Requests"
        ));
        assert!(is_quota_or_rate_limit_error("insufficient_quota"));
        assert!(is_quota_or_rate_limit_error("rate_limit reached"));
        assert!(!is_quota_or_rate_limit_error("unknown option '--patch'"));
        assert!(!is_quota_or_rate_limit_error("syntax error on line 4290"));
    }

    #[test]
    fn test_stale_half_open_probe_is_reclaimed_after_restart() {
        let catalog_path = temp_path("stale-probe-catalog");
        let health_path = temp_path("stale-probe-health");

        // Trigger cooldown at t=1000 -> until t=1300.
        record_outcome(
            &health_path,
            DEFAULT_DSH_MODEL,
            false,
            "HTTP 429 quota exceeded",
            false,
            1_000,
        );
        // Acquire probe at t=1300 and simulate process crash by disarming guard without recording outcome.
        let (_, mut probe) =
            resolve_and_reserve_model(&catalog_path, &health_path, None, 1_300).unwrap();
        probe.as_mut().unwrap().disarm();
        drop(probe);

        // Fresh probe still blocks concurrent callers before PROBE_STALE_SECS.
        let err = resolve_and_reserve_model(
            &catalog_path,
            &health_path,
            None,
            1_300 + PROBE_STALE_SECS - 1,
        )
        .unwrap_err();
        assert!(err.contains("half_open"));

        // Once PROBE_STALE_SECS elapses, the stale probe is reclaimed cleanly.
        let (_, probe2) =
            resolve_and_reserve_model(&catalog_path, &health_path, None, 1_300 + PROBE_STALE_SECS)
                .unwrap();
        assert!(probe2.is_some());
        drop(probe2);

        // Legacy persisted entry with half_open_probe_in_flight=true and no timestamp is also reclaimed.
        fs::write(
            &health_path,
            format!(
                r#"{{"version":1,"models":{{"{DEFAULT_DSH_MODEL}":{{"status":"half_open","consecutive_quota_failures":1,"half_open_probe_in_flight":true}}}}}}"#
            ),
        )
        .unwrap();
        let (_, probe3) =
            resolve_and_reserve_model(&catalog_path, &health_path, None, 5_000).unwrap();
        assert!(probe3.is_some());
        drop(probe3);

        let _ = fs::remove_file(&health_path);
    }

    #[cfg(unix)]
    #[test]
    fn test_save_health_store_rejects_symlink() {
        use std::os::unix::fs::symlink;
        let target = temp_path("symlink-target");
        let link = temp_path("symlink-health");
        fs::write(&target, "keep").unwrap();
        symlink(&target, &link).unwrap();

        let err = save_health_store(&link, &HealthStore::default()).unwrap_err();
        assert!(err.contains("symlink"), "err={err}");
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");

        let _ = fs::remove_file(&link);
        let _ = fs::remove_file(&target);
    }

    #[test]
    fn test_quota_failure_reason_redacts_secrets_before_persisting() {
        let catalog_path = temp_path("redact-catalog");
        let health_path = temp_path("redact-health");
        let cfg = crate::security::Config {
            token: "super-secret-bridge-token".to_string(),
            ..crate::security::Config::test_default()
        };
        let raw_err = "HTTP 429 quota exceeded: Bearer topsecret123 api_key=mykey999 token=super-secret-bridge-token";
        let safe_err = crate::security::redact_secrets(raw_err, &cfg);
        record_outcome(
            &health_path,
            DEFAULT_DSH_MODEL,
            false,
            &safe_err,
            false,
            1_000,
        );

        let persisted = fs::read_to_string(&health_path).unwrap();
        assert!(
            !persisted.contains("topsecret123"),
            "leaked bearer: {persisted}"
        );
        assert!(
            !persisted.contains("mykey999"),
            "leaked api_key: {persisted}"
        );
        assert!(
            !persisted.contains("super-secret-bridge-token"),
            "leaked bridge token: {persisted}"
        );
        let status = models_status_json(&catalog_path, &health_path, 1_001).unwrap();
        let reason = status["models"][0]["health"]["last_failure_reason"]
            .as_str()
            .unwrap();
        assert!(reason.contains("[REDACTED]"));
        assert!(!reason.contains("topsecret123"));

        let _ = fs::remove_file(&health_path);
    }
}
