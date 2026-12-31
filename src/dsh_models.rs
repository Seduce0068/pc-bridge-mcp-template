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
//! - Non-transient provider failures (`402` billing, `401`/`403` auth, `410`/missing model)
//!   place the model into terminal `blocked` state. `blocked` is only cleared by the explicit
//!   manual reset path (`reset_blocked_models` / `pc-bridge-mcp --reset-blocked-models`);
//!   later successes and transient failures never overwrite it.

#[path = "dsh_models_classify.rs"]
mod classify;
pub use classify::classify_dsh_failure;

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
const HEALTH_SCHEMA_VERSION: u64 = 2;
/// Maximum age of a persisted `half_open` probe before it is treated as stale
/// (e.g. after a server crash or restart) and reclaimed by the next caller.
pub const PROBE_STALE_SECS: u64 = 1_860;

fn health_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

const HEALTH_LOCK_FILE: &str = ".dsh-model-health.lock";

struct HealthFileLockGuard {
    _file: Option<std::fs::File>,
}

fn health_lock_path(health_path: &Path) -> PathBuf {
    health_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join(HEALTH_LOCK_FILE)
}

fn ensure_health_dir(parent: &Path) -> Result<(), String> {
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
    Ok(())
}

fn lock_health_store_exclusive(health_path: &Path) -> Result<HealthFileLockGuard, String> {
    reject_symlink(health_path)?;
    let parent = health_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_health_dir(parent)?;
    let lock_path = health_lock_path(health_path);
    reject_symlink(&lock_path)?;
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&lock_path).map_err(|e| {
        format!(
            "failed to open DSH health lock file ({}): {e}",
            lock_path.display()
        )
    })?;
    file.lock().map_err(|e| {
        format!(
            "failed to acquire exclusive DSH health lock ({}): {e}",
            lock_path.display()
        )
    })?;
    Ok(HealthFileLockGuard { _file: Some(file) })
}

fn lock_health_store_shared(health_path: &Path) -> Result<HealthFileLockGuard, String> {
    reject_symlink(health_path)?;
    let lock_path = health_lock_path(health_path);
    reject_symlink(&lock_path)?;
    let file = match OpenOptions::new().read(true).open(&lock_path) {
        Ok(f) => {
            f.lock_shared().map_err(|e| {
                format!(
                    "failed to acquire shared DSH health lock ({}): {e}",
                    lock_path.display()
                )
            })?;
            Some(f)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(format!(
                "failed to open DSH health lock file ({}): {e}",
                lock_path.display()
            ));
        }
    };
    Ok(HealthFileLockGuard { _file: file })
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
    Blocked,
}

impl ModelHealthStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Cooldown => "cooldown",
            Self::HalfOpen => "half_open",
            Self::Blocked => "blocked",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "healthy" => Some(Self::Healthy),
            "cooldown" => Some(Self::Cooldown),
            "half_open" => Some(Self::HalfOpen),
            "blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureCategory {
    BillingRequired,
    RateLimited,
    QuotaExhausted,
    AuthError,
    ModelUnavailable,
}

impl FailureCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BillingRequired => "billing_required",
            Self::RateLimited => "rate_limited",
            Self::QuotaExhausted => "quota_exhausted",
            Self::AuthError => "auth_error",
            Self::ModelUnavailable => "model_unavailable",
        }
    }

    pub fn tag(self) -> &'static str {
        match self {
            Self::BillingRequired => "BILLING",
            Self::RateLimited => "RATE_LIMIT",
            Self::QuotaExhausted => "QUOTA",
            Self::AuthError => "AUTH",
            Self::ModelUnavailable => "UNAVAILABLE",
        }
    }

    pub fn requires_manual_reset(self) -> bool {
        matches!(
            self,
            Self::BillingRequired | Self::AuthError | Self::ModelUnavailable
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FailureClassification {
    pub category: FailureCategory,
    pub http_status: Option<u16>,
    pub code: Option<&'static str>,
}

impl FailureClassification {
    /// Fixed-vocabulary summary safe for emails and push notifications.
    pub fn safe_detail(self) -> String {
        match (self.http_status, self.code) {
            (Some(status), Some(code)) => format!("http={status} code={code}"),
            (Some(status), None) => format!("http={status}"),
            (None, Some(code)) => format!("code={code}"),
            (None, None) => self.category.as_str().to_string(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModelHealthEntry {
    pub status: Option<ModelHealthStatus>,
    pub consecutive_quota_failures: u32,
    pub cooldown_until_unix_secs: Option<u64>,
    pub last_failure_reason: Option<String>,
    pub last_failure_category: Option<String>,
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

#[cfg(test)]
pub fn is_quota_or_rate_limit_error(text: &str) -> bool {
    classify_dsh_failure(text).is_some()
}

fn redact_urls(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut offset = 0usize;
    while offset < text.len() {
        let slice_lower = &lower[offset..];
        let next_http = slice_lower.find("http://");
        let next_https = slice_lower.find("https://");
        let rel_idx = match (next_http, next_https) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let Some(rel_idx) = rel_idx else {
            out.push_str(&text[offset..]);
            break;
        };
        let idx = offset + rel_idx;
        out.push_str(&text[offset..idx]);
        let after = &text[idx..];
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ')' | ']' | '}'))
            .unwrap_or(after.len());
        out.push_str("[REDACTED_URL]");
        offset = idx + end;
    }
    out
}

fn truncate_reason(raw: &str) -> String {
    let redacted = redact_urls(raw);
    let redacted = crate::security::redact_bare_provider_keys(&redacted);
    let single_line = redacted.split_whitespace().collect::<Vec<_>>().join(" ");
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

fn load_health_store(path: &Path) -> Result<HealthStore, String> {
    reject_symlink(path)?;
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(HealthStore::default());
        }
        Err(e) => {
            return Err(format!(
                "failed to read DSH health file ({}): {e}",
                path.display()
            ));
        }
    };
    let root: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse DSH health JSON ({}): {e}", path.display()))?;
    let version = root.get("version").and_then(Value::as_u64).unwrap_or(1);
    if version == 0 || version > HEALTH_SCHEMA_VERSION {
        return Err(format!(
            "unsupported DSH health schema version {version} (supported 1..={HEALTH_SCHEMA_VERSION})"
        ));
    }
    let Some(map) = root.get("models").and_then(Value::as_object) else {
        return Err("DSH health file is missing a 'models' object".to_string());
    };
    let mut models = BTreeMap::new();
    for (id, v) in map {
        let Some(obj) = v.as_object() else {
            continue;
        };
        let mut unknown_status = false;
        let status = match obj.get("status") {
            None | Some(Value::Null) => None,
            Some(Value::String(raw_status)) => match ModelHealthStatus::parse(raw_status) {
                Some(status) => Some(status),
                None => {
                    eprintln!(
                        "WARN: pc-bridge-mcp unknown DSH model health status '{raw_status}' for '{id}'; treating as blocked (fail-closed)"
                    );
                    unknown_status = true;
                    Some(ModelHealthStatus::Blocked)
                }
            },
            Some(_) => {
                eprintln!(
                    "WARN: pc-bridge-mcp non-string DSH model health status for '{id}'; treating as blocked (fail-closed)"
                );
                unknown_status = true;
                Some(ModelHealthStatus::Blocked)
            }
        };
        let mut entry = ModelHealthEntry {
            status,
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
            last_failure_category: obj
                .get("last_failure_category")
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
        if unknown_status && entry.last_failure_category.is_none() {
            entry.last_failure_category = Some("unknown_status".to_string());
        }
        models.insert(id.clone(), entry);
    }
    Ok(HealthStore { models })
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
                "last_failure_category": entry.last_failure_category,
                "last_failure_at_unix_secs": entry.last_failure_at_unix_secs,
                "last_success_at_unix_secs": entry.last_success_at_unix_secs,
                "half_open_probe_in_flight": entry.half_open_probe_in_flight,
                "half_open_probe_started_at_unix_secs": entry.half_open_probe_started_at_unix_secs,
            }),
        );
    }
    let body = serde_json::to_string_pretty(&json!({
        "version": HEALTH_SCHEMA_VERSION,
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
    let _file_lock = match lock_health_store_exclusive(health_path) {
        Ok(lock) => lock,
        Err(e) => {
            eprintln!("WARN: pc-bridge-mcp failed to lock DSH health before releasing probe: {e}");
            return;
        }
    };
    let mut store = match load_health_store(health_path) {
        Ok(store) => store,
        Err(e) => {
            eprintln!("WARN: pc-bridge-mcp failed to load DSH health before releasing probe: {e}");
            return;
        }
    };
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
    let requested_explicit = requested.is_some();
    let target = requested.unwrap_or(&catalog.default_model);
    let default_entry = validate_model_against_catalog(&catalog, target)?;

    let _guard = health_lock().lock().unwrap_or_else(|e| e.into_inner());
    let _file_lock = lock_health_store_exclusive(health_path)?;
    let mut store = load_health_store(health_path)?;

    // Try default/requested target first.
    let mut selected: Option<(DshModelEntry, bool)> = None;
    let mut default_err: Option<String> = None;
    match check_and_reserve_entry(&mut store, &default_entry.id, now_unix_secs) {
        Ok(is_probe) => selected = Some((default_entry.clone(), is_probe)),
        Err(e) => default_err = Some(e),
    }

    // Auto mode only: when default is unavailable, fallback to other enabled free models
    // in catalog order that are currently healthy or can claim a recovery probe.
    if selected.is_none() && !requested_explicit {
        for candidate in &catalog.models {
            if !candidate.enabled
                || candidate.tier != ModelTier::Free
                || candidate.id == default_entry.id
            {
                continue;
            }
            if let Ok(is_probe) = check_and_reserve_entry(&mut store, &candidate.id, now_unix_secs)
            {
                selected = Some((candidate.clone(), is_probe));
                break;
            }
        }
    }

    let Some((entry, is_probe)) = selected else {
        return Err(default_err.unwrap_or_else(|| {
            format!("model '{target}' is unavailable and no healthy enabled free fallback model was found")
        }));
    };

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
        ModelHealthStatus::Blocked => {
            let cat = entry
                .last_failure_category
                .as_deref()
                .unwrap_or("unavailable");
            Err(format!(
                "model '{model_id}' is blocked ({cat}) and requires manual reset before retrying"
            ))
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
) -> Option<FailureClassification> {
    let classification = if succeeded {
        None
    } else {
        classify_dsh_failure(error_text)
    };
    let _guard = health_lock().lock().unwrap_or_else(|e| e.into_inner());
    let _file_lock = match lock_health_store_exclusive(health_path) {
        Ok(lock) => lock,
        Err(e) => {
            eprintln!("WARN: pc-bridge-mcp failed to lock DSH model health: {e}");
            return classification;
        }
    };
    let mut store = match load_health_store(health_path) {
        Ok(store) => store,
        Err(e) => {
            eprintln!("WARN: pc-bridge-mcp failed to load DSH model health: {e}");
            return classification;
        }
    };
    let changed = if succeeded {
        let changed = apply_success(&mut store, model_id, now_unix_secs);
        if !changed
            && store
                .models
                .get(model_id)
                .is_some_and(|entry| entry.effective_status() == ModelHealthStatus::Blocked)
        {
            eprintln!(
                "INFO: pc-bridge-mcp dsh model outcome ignored (model={model_id}, reason=blocked, outcome=success)"
            );
        }
        changed
    } else if let Some(cls) = classification {
        let detail = cls.safe_detail();
        if cls.category.requires_manual_reset() {
            let changed = apply_blocked_failure(
                &mut store,
                model_id,
                cls.category,
                error_text,
                now_unix_secs,
            );
            if changed {
                eprintln!(
                    "WARN: pc-bridge-mcp dsh model blocked (model={model_id}, category={}, detail={detail}, requires_manual_reset=true)",
                    cls.category.as_str()
                );
            } else {
                eprintln!(
                    "INFO: pc-bridge-mcp dsh model outcome ignored (model={model_id}, reason=blocked, outcome=failure, category={}, detail={detail})",
                    cls.category.as_str()
                );
            }
            changed
        } else {
            let changed = apply_quota_failure(
                &mut store,
                model_id,
                cls.category,
                error_text,
                now_unix_secs,
            );
            if changed {
                eprintln!(
                    "INFO: pc-bridge-mcp dsh model cooldown (model={model_id}, category={}, detail={detail})",
                    cls.category.as_str()
                );
            } else {
                eprintln!(
                    "INFO: pc-bridge-mcp dsh model outcome ignored (model={model_id}, reason=blocked, outcome=transient_failure, category={}, detail={detail})",
                    cls.category.as_str()
                );
            }
            changed
        }
    } else if was_half_open_probe {
        release_half_open_probe(&mut store, model_id)
    } else {
        false
    };
    if changed && let Err(e) = save_health_store(health_path, &store) {
        eprintln!("WARN: pc-bridge-mcp failed to persist DSH model health: {e}");
    }
    classification
}

fn apply_success(store: &mut HealthStore, model_id: &str, now_unix_secs: u64) -> bool {
    let entry = store.models.entry(model_id.to_string()).or_default();
    if entry.effective_status() == ModelHealthStatus::Blocked {
        return false;
    }
    entry.status = Some(ModelHealthStatus::Healthy);
    entry.consecutive_quota_failures = 0;
    entry.cooldown_until_unix_secs = None;
    entry.last_failure_reason = None;
    entry.last_failure_category = None;
    entry.last_failure_at_unix_secs = None;
    entry.half_open_probe_in_flight = false;
    entry.half_open_probe_started_at_unix_secs = None;
    entry.last_success_at_unix_secs = Some(now_unix_secs);
    true
}

fn apply_quota_failure(
    store: &mut HealthStore,
    model_id: &str,
    category: FailureCategory,
    reason: &str,
    now_unix_secs: u64,
) -> bool {
    let entry = store.models.entry(model_id.to_string()).or_default();
    if entry.effective_status() == ModelHealthStatus::Blocked {
        return false;
    }
    entry.consecutive_quota_failures = entry.consecutive_quota_failures.saturating_add(1);
    let wait = backoff_secs(entry.consecutive_quota_failures);
    entry.status = Some(ModelHealthStatus::Cooldown);
    entry.cooldown_until_unix_secs = Some(now_unix_secs.saturating_add(wait));
    entry.last_failure_category = Some(category.as_str().to_string());
    entry.half_open_probe_in_flight = false;
    entry.half_open_probe_started_at_unix_secs = None;
    entry.last_failure_at_unix_secs = Some(now_unix_secs);
    entry.last_failure_reason = Some(truncate_reason(reason));
    true
}

fn apply_blocked_failure(
    store: &mut HealthStore,
    model_id: &str,
    category: FailureCategory,
    reason: &str,
    now_unix_secs: u64,
) -> bool {
    let entry = store.models.entry(model_id.to_string()).or_default();
    if entry.effective_status() == ModelHealthStatus::Blocked {
        return false;
    }
    entry.consecutive_quota_failures = 0;
    entry.status = Some(ModelHealthStatus::Blocked);
    entry.cooldown_until_unix_secs = None;
    entry.last_failure_category = Some(category.as_str().to_string());
    entry.half_open_probe_in_flight = false;
    entry.half_open_probe_started_at_unix_secs = None;
    entry.last_failure_at_unix_secs = Some(now_unix_secs);
    entry.last_failure_reason = Some(truncate_reason(reason));
    true
}

fn clear_blocked_entry(entry: &mut ModelHealthEntry) {
    entry.status = Some(ModelHealthStatus::Healthy);
    entry.consecutive_quota_failures = 0;
    entry.cooldown_until_unix_secs = None;
    entry.last_failure_reason = None;
    entry.last_failure_category = None;
    entry.last_failure_at_unix_secs = None;
    entry.half_open_probe_in_flight = false;
    entry.half_open_probe_started_at_unix_secs = None;
}

/// Explicit manual reset path for terminal `blocked` model health entries.
/// With `model_id == None`, every blocked model is reset to `healthy`.
pub fn reset_blocked_models(
    health_path: &Path,
    model_id: Option<&str>,
    now_unix_secs: u64,
) -> Result<Vec<String>, String> {
    let _guard = health_lock().lock().unwrap_or_else(|e| e.into_inner());
    let _file_lock = lock_health_store_exclusive(health_path)?;
    let mut store = load_health_store(health_path)?;
    let mut reset = Vec::new();
    match model_id {
        Some(target) => {
            let Some(entry) = store.models.get_mut(target) else {
                return Err(format!("model '{target}' not found in DSH health store"));
            };
            if entry.effective_status() == ModelHealthStatus::Blocked {
                clear_blocked_entry(entry);
                reset.push(target.to_string());
            }
        }
        None => {
            for (id, entry) in &mut store.models {
                if entry.effective_status() == ModelHealthStatus::Blocked {
                    clear_blocked_entry(entry);
                    reset.push(id.clone());
                }
            }
        }
    }
    if !reset.is_empty() {
        save_health_store(health_path, &store)?;
        for id in &reset {
            eprintln!(
                "INFO: pc-bridge-mcp dsh model manual reset (model={id}, at_unix_secs={now_unix_secs})"
            );
        }
    }
    Ok(reset)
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
    let _file_lock = lock_health_store_shared(health_path)?;
    let store = load_health_store(health_path)?;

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
                    "last_failure_category": h.last_failure_category,
                    "requires_manual_reset": raw_status == ModelHealthStatus::Blocked,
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
        "health_file": health_path.display().to_string(),
        "models": items,
    }))
}

#[cfg(test)]
#[path = "dsh_models_tests.rs"]
mod tests;
