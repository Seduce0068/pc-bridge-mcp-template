use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::allowed_roots::canonicalize_allowed_roots;

mod origin;
pub use origin::{NormalizedOrigin, is_origin_allowed, parse_allowed_origins};

pub const DEFAULT_MAX_CONCURRENT_DSH_JOBS: usize = 10;
pub const DEFAULT_MAX_CONCURRENT_AGY_JOBS: usize = 10;
pub const MIN_MAX_CONCURRENT_DSH_JOBS: usize = 1;
pub const MAX_MAX_CONCURRENT_DSH_JOBS: usize = 32;
pub const MIN_MAX_DSH_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_MAX_DSH_TIMEOUT_SECS: u64 = 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DangerFullAccessPolicy {
    Disabled,
    Allowed,
}

impl DangerFullAccessPolicy {
    pub fn from_allowed(allowed: bool) -> Self {
        if allowed {
            Self::Allowed
        } else {
            Self::Disabled
        }
    }

    pub fn is_allowed(self) -> bool {
        matches!(self, Self::Allowed)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToolPolicy {
    pub allow_actions: bool,
    pub danger_full_access: DangerFullAccessPolicy,
    pub allow_agy_auto: bool,
    pub allow_dsbot_auto: bool,
}

impl ToolPolicy {
    pub fn with_actions_enabled(self) -> Self {
        Self {
            allow_actions: true,
            ..self
        }
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub bind: String,
    pub token: String,
    pub jobs_token: Option<String>,
    pub allowed_roots: Vec<PathBuf>,
    pub allowed_origins: Option<Vec<NormalizedOrigin>>,
    pub allow_actions: bool,
    pub allow_danger_full_access: bool,
    pub allow_agy_auto: bool,
    pub allow_dsbot_auto: bool,
    pub dsbot_api_port: u16,
    pub dsbot_api_token: Option<String>,
    pub dsbot_bot_allowlist: Vec<String>,
    pub dsbot_group_allowlist: Vec<String>,
    pub allow_wide_read: bool,
    pub atomic_install_allowlist: Vec<String>,
    pub sync_unit_allowlist: Vec<String>,
    pub readonly_curl_allowlist: Vec<ReadonlyCurlEndpoint>,
    pub max_concurrent_dsh_jobs: usize,
    pub max_dsh_timeout_secs: u64,
    pub max_concurrent_agy_jobs: usize,
    pub notify_on_job_finish: bool,
    pub require_notify_route: crate::dsh_jobs::RequireNotifyRouteMode,
    pub adb_model: String,
    pub ha_url: String,
    pub ha_token_file: PathBuf,
    pub ntfy_topic: Option<String>,
    pub audit_log_path: PathBuf,
    pub hub_root: PathBuf,
    pub dsh_models_file: PathBuf,
    pub dsh_model_health_file: PathBuf,
}

fn parse_bool_env(key: &str) -> bool {
    matches!(env::var(key).ok().as_deref(), Some("true") | Some("1"))
}

pub fn parse_max_concurrent_dsh_jobs(raw: Option<&str>) -> Result<usize, String> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(DEFAULT_MAX_CONCURRENT_DSH_JOBS);
    };
    if raw.eq_ignore_ascii_case("unlimited") {
        return Ok(0);
    }
    let parsed = raw.parse::<usize>().map_err(|_| {
        format!(
            "PC_BRIDGE_MAX_CONCURRENT_DSH_JOBS must be 0/unlimited or an integer between {MIN_MAX_CONCURRENT_DSH_JOBS} and {MAX_MAX_CONCURRENT_DSH_JOBS}"
        )
    })?;
    if parsed != 0 && !(MIN_MAX_CONCURRENT_DSH_JOBS..=MAX_MAX_CONCURRENT_DSH_JOBS).contains(&parsed)
    {
        return Err(format!(
            "PC_BRIDGE_MAX_CONCURRENT_DSH_JOBS must be 0 (unlimited) or between {MIN_MAX_CONCURRENT_DSH_JOBS} and {MAX_MAX_CONCURRENT_DSH_JOBS}"
        ));
    }
    Ok(parsed)
}

pub fn parse_max_dsh_timeout_secs(raw: Option<&str>) -> Result<u64, String> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(DEFAULT_MAX_DSH_TIMEOUT_SECS);
    };
    if raw.eq_ignore_ascii_case("unlimited") {
        return Ok(0);
    }
    let parsed = raw.parse::<u64>().map_err(|_| {
        format!(
            "PC_BRIDGE_MAX_DSH_TIMEOUT_SECS must be 0/unlimited or an integer >= {MIN_MAX_DSH_TIMEOUT_SECS}"
        )
    })?;
    if parsed != 0 && parsed < MIN_MAX_DSH_TIMEOUT_SECS {
        return Err(format!(
            "PC_BRIDGE_MAX_DSH_TIMEOUT_SECS must be 0 (unlimited) or >= {MIN_MAX_DSH_TIMEOUT_SECS}"
        ));
    }
    Ok(parsed)
}

pub fn parse_max_concurrent_agy_jobs(raw: Option<&str>) -> Result<usize, String> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(DEFAULT_MAX_CONCURRENT_AGY_JOBS);
    };
    let parsed = raw.parse::<usize>().map_err(|_| {
        format!(
            "invalid PC_BRIDGE_MAX_CONCURRENT_AGY_JOBS '{raw}': expected integer in {MIN_MAX_CONCURRENT_DSH_JOBS}..={MAX_MAX_CONCURRENT_DSH_JOBS}"
        )
    })?;
    if !(MIN_MAX_CONCURRENT_DSH_JOBS..=MAX_MAX_CONCURRENT_DSH_JOBS).contains(&parsed) {
        return Err(format!(
            "invalid PC_BRIDGE_MAX_CONCURRENT_AGY_JOBS '{raw}': must be between {MIN_MAX_CONCURRENT_DSH_JOBS} and {MAX_MAX_CONCURRENT_DSH_JOBS}"
        ));
    }
    Ok(parsed)
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let home = home_dir()?;
        let bind = env::var("PC_BRIDGE_BIND")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "127.0.0.1:8088".to_string());
        let allow_non_loopback_bind = parse_bool_env("PC_BRIDGE_ALLOW_NON_LOOPBACK_BIND");
        validate_bind_addr(&bind, allow_non_loopback_bind)?;

        let token = if let Ok(path) = env::var("PC_BRIDGE_TOKEN_FILE")
            && !path.trim().is_empty()
        {
            let resolved = resolve_token_file_path(&path, &home);
            fs::read_to_string(&resolved)
                .map_err(|e| {
                    format!(
                        "failed to read PC_BRIDGE_TOKEN_FILE ({}): {e}",
                        resolved.display()
                    )
                })?
                .trim()
                .to_string()
        } else if let Ok(val) = env::var("PC_BRIDGE_TOKEN") {
            val.trim().to_string()
        } else {
            let default_path = home.join(".config/cloudflare/pc-bridge-token");
            fs::read_to_string(&default_path)
                .map_err(|e| {
                    format!(
                        "failed to read default token file ({}): {e}",
                        default_path.display()
                    )
                })?
                .trim()
                .to_string()
        };

        validate_bridge_token(&token)?;

        let jobs_token = if let Ok(path) = env::var("PC_BRIDGE_JOBS_TOKEN_FILE")
            && !path.trim().is_empty()
        {
            let resolved = resolve_token_file_path(&path, &home);
            let raw = fs::read_to_string(&resolved)
                .map_err(|e| {
                    format!(
                        "failed to read PC_BRIDGE_JOBS_TOKEN_FILE ({}): {e}",
                        resolved.display()
                    )
                })?
                .trim()
                .to_string();
            validate_jobs_token(&raw, &token)?;
            Some(raw)
        } else if let Ok(val) = env::var("PC_BRIDGE_JOBS_TOKEN")
            && !val.trim().is_empty()
        {
            let raw = val.trim().to_string();
            validate_jobs_token(&raw, &token)?;
            Some(raw)
        } else {
            None
        };

        let raw_roots: Vec<PathBuf> = match env::var("PC_BRIDGE_ALLOWED_ROOTS") {
            Ok(val) if !val.trim().is_empty() => val
                .split(':')
                .filter(|s| !s.trim().is_empty())
                .map(|s| expand_tilde(s.trim(), &home))
                .collect(),
            _ => {
                return Err(
                    "PC_BRIDGE_ALLOWED_ROOTS must be set (colon-separated directory paths)"
                        .to_string(),
                );
            }
        };

        let allowed_roots = canonicalize_allowed_roots(&raw_roots, |msg| eprintln!("WARN: {msg}"))?;
        let allowed_origins =
            parse_allowed_origins(env::var("PC_BRIDGE_ALLOWED_ORIGINS").ok().as_deref());

        let allow_actions = parse_bool_env("PC_BRIDGE_ALLOW_ACTIONS");
        let allow_danger_full_access = parse_bool_env("PC_BRIDGE_ALLOW_DANGER_FULL_ACCESS");
        let allow_agy_auto = parse_bool_env("PC_BRIDGE_ALLOW_AGY_AUTO");
        let allow_dsbot_auto = parse_bool_env("PC_BRIDGE_ALLOW_DSBOT_AUTO");
        let dsbot_api_port = match env::var("PC_BRIDGE_DSBOT_API_PORT") {
            Ok(raw) if !raw.trim().is_empty() => {
                let p = raw
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| format!("invalid PC_BRIDGE_DSBOT_API_PORT: {raw}"))?;
                if p == 0 {
                    return Err("PC_BRIDGE_DSBOT_API_PORT must be >= 1".to_string());
                }
                p
            }
            _ => crate::tools::dsbot::DEFAULT_DSBOT_API_PORT,
        };
        let dsbot_api_token = env::var("PC_BRIDGE_DSBOT_API_TOKEN")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        if let Some(token) = dsbot_api_token.as_deref() {
            validate_dsbot_api_token(token)?;
        }
        let dsbot_bot_allowlist = crate::tools::dsbot::parse_dsbot_allowlist(
            env::var("PC_BRIDGE_DSBOT_BOT_ALLOWLIST").ok().as_deref(),
            crate::tools::dsbot::default_dsbot_bot_allowlist(),
            "PC_BRIDGE_DSBOT_BOT_ALLOWLIST",
        );
        let dsbot_group_allowlist = crate::tools::dsbot::parse_dsbot_allowlist(
            env::var("PC_BRIDGE_DSBOT_GROUP_ALLOWLIST").ok().as_deref(),
            crate::tools::dsbot::default_dsbot_group_allowlist(),
            "PC_BRIDGE_DSBOT_GROUP_ALLOWLIST",
        );
        let allow_wide_read = parse_bool_env("PC_BRIDGE_ALLOW_WIDE_READ");
        let atomic_install_allowlist = parse_atomic_install_allowlist(
            env::var("PC_BRIDGE_ATOMIC_INSTALL_ALLOWLIST")
                .ok()
                .as_deref(),
        );
        let sync_unit_allowlist =
            parse_sync_unit_allowlist(env::var("PC_BRIDGE_SYNC_UNIT_ALLOWLIST").ok().as_deref());
        let readonly_curl_allowlist = parse_readonly_curl_allowlist(
            env::var("PC_BRIDGE_READONLY_CURL_ALLOWLIST")
                .ok()
                .as_deref(),
        );
        let notify_on_job_finish = env::var("PC_BRIDGE_NOTIFY_ON_JOB_FINISH")
            .ok()
            .map(|v| {
                !matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "0" | "false" | "no" | "off"
                )
            })
            .unwrap_or(true);
        let max_concurrent_dsh_jobs = parse_max_concurrent_dsh_jobs(
            env::var("PC_BRIDGE_MAX_CONCURRENT_DSH_JOBS")
                .ok()
                .as_deref(),
        )?;
        let max_dsh_timeout_secs =
            parse_max_dsh_timeout_secs(env::var("PC_BRIDGE_MAX_DSH_TIMEOUT_SECS").ok().as_deref())?;
        let max_concurrent_agy_jobs = parse_max_concurrent_agy_jobs(
            env::var("PC_BRIDGE_MAX_CONCURRENT_AGY_JOBS")
                .ok()
                .as_deref(),
        )?;
        let require_notify_route = crate::dsh_jobs::RequireNotifyRouteMode::from_env_result(
            env::var("PC_BRIDGE_REQUIRE_NOTIFY_ROUTE"),
        )?;
        let adb_model = env::var("PC_BRIDGE_ADB_MODEL")
            .unwrap_or_default()
            .trim()
            .to_string();
        let ha_url = env::var("PC_BRIDGE_HA_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "http://127.0.0.1:8123".to_string());
        let ha_token_file = match env::var("PC_BRIDGE_HA_TOKEN_FILE") {
            Ok(p) if !p.trim().is_empty() => expand_tilde(p.trim(), &home),
            _ => home.join(".config/homeassistant/muse-token"),
        };
        let ntfy_topic = env::var("NTFY_TOPIC")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                env::var("PC_BRIDGE_NTFY_TOPIC_FILE")
                    .ok()
                    .and_then(|p| fs::read_to_string(expand_tilde(p.trim(), &home)).ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });
        let audit_log_path = match env::var("PC_BRIDGE_AUDIT_LOG") {
            Ok(p) if !p.trim().is_empty() => expand_tilde(p.trim(), &home),
            _ => home.join(".local/share/pc-bridge-mcp/audit.jsonl"),
        };
        let hub_root = env::var("PC_BRIDGE_HUB_ROOT")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .map(|value| expand_tilde(&value, &home))
            .unwrap_or_else(|| home.join("agent-hub"));
        let dsh_models_file = match env::var("PC_BRIDGE_DSH_MODELS_FILE") {
            Ok(p) if !p.trim().is_empty() => expand_tilde(p.trim(), &home),
            _ => home.join(".config/pc-bridge-mcp/dsh-models.json"),
        };
        let dsh_model_health_file = dsh_model_health_file_with_home(&home);

        Ok(Self {
            bind,
            token,
            jobs_token,
            allowed_roots,
            allowed_origins,
            allow_actions,
            allow_danger_full_access,
            allow_agy_auto,
            allow_dsbot_auto,
            dsbot_api_port,
            dsbot_api_token,
            dsbot_bot_allowlist,
            dsbot_group_allowlist,
            allow_wide_read,
            atomic_install_allowlist,
            sync_unit_allowlist,
            readonly_curl_allowlist,
            max_concurrent_dsh_jobs,
            max_dsh_timeout_secs,
            max_concurrent_agy_jobs,
            notify_on_job_finish,
            require_notify_route,
            adb_model,
            ha_url,
            ha_token_file,
            ntfy_topic,
            audit_log_path,
            hub_root,
            dsh_models_file,
            dsh_model_health_file,
        })
    }

    pub fn danger_full_access_policy(&self) -> DangerFullAccessPolicy {
        DangerFullAccessPolicy::from_allowed(self.allow_danger_full_access)
    }

    pub fn tool_policy(&self) -> ToolPolicy {
        ToolPolicy {
            allow_actions: self.allow_actions,
            danger_full_access: self.danger_full_access_policy(),
            allow_agy_auto: self.allow_agy_auto,
            allow_dsbot_auto: self.allow_dsbot_auto,
        }
    }

    /// Non-secret single-line startup summary for operational logs.
    pub fn startup_banner(&self) -> String {
        let readonly_curl_summary: Vec<String> = self
            .readonly_curl_allowlist
            .iter()
            .map(ToString::to_string)
            .collect();
        format!(
            "pc-bridge-mcp v{} (sha={}) listening on http://{} (allowed_roots={}, jobs_token_configured={}, allow_actions={}, allow_danger_full_access={}, allow_agy_auto={}, allow_dsbot_auto={}, dsbot_port={}, dsbot_token_configured={}, dsbot_bot_allowlist=[{}], dsbot_group_allowlist=[{}], allow_wide_read={}, atomic_install_allowlist=[{}], sync_unit_allowlist=[{}], readonly_curl_allowlist=[{}], max_concurrent_dsh_jobs={}, max_concurrent_agy_jobs={}, require_notify_route={}, ntfy_configured={})",
            env!("CARGO_PKG_VERSION"),
            env!("PC_BRIDGE_GIT_SHA"),
            self.bind,
            self.allowed_roots.len(),
            self.jobs_token.is_some(),
            self.allow_actions,
            self.allow_danger_full_access,
            self.allow_agy_auto,
            self.allow_dsbot_auto,
            self.dsbot_api_port,
            self.dsbot_api_token.is_some(),
            self.dsbot_bot_allowlist.join(","),
            self.dsbot_group_allowlist.join(","),
            self.allow_wide_read,
            self.atomic_install_allowlist.join(","),
            self.sync_unit_allowlist.join(","),
            readonly_curl_summary.join(","),
            self.max_concurrent_dsh_jobs,
            self.max_concurrent_agy_jobs,
            self.require_notify_route.as_str(),
            self.ntfy_topic.is_some(),
        )
    }

    pub fn is_non_loopback_bind(&self) -> bool {
        matches!(validate_bind_addr(&self.bind, true), Ok(false))
    }

    pub fn has_short_ntfy_topic(&self) -> bool {
        self.ntfy_topic
            .as_deref()
            .is_some_and(|t| !t.is_empty() && t.len() < MIN_BARE_NTFY_TOPIC_REDACT_LEN)
    }

    #[cfg(test)]
    pub fn test_default() -> Self {
        Self {
            bind: "127.0.0.1:8088".to_string(),
            token: "test-token".to_string(),
            jobs_token: None,
            allowed_roots: vec![PathBuf::from("/tmp")],
            allowed_origins: None,
            allow_actions: false,
            allow_danger_full_access: false,
            allow_agy_auto: false,
            allow_dsbot_auto: false,
            dsbot_api_port: crate::tools::dsbot::DEFAULT_DSBOT_API_PORT,
            dsbot_api_token: None,
            dsbot_bot_allowlist: crate::tools::dsbot::default_dsbot_bot_allowlist(),
            dsbot_group_allowlist: crate::tools::dsbot::default_dsbot_group_allowlist(),
            allow_wide_read: false,
            atomic_install_allowlist: default_atomic_install_allowlist(),
            sync_unit_allowlist: default_sync_unit_allowlist(),
            readonly_curl_allowlist: default_readonly_curl_allowlist(),
            max_concurrent_dsh_jobs: DEFAULT_MAX_CONCURRENT_DSH_JOBS,
            max_dsh_timeout_secs: DEFAULT_MAX_DSH_TIMEOUT_SECS,
            max_concurrent_agy_jobs: DEFAULT_MAX_CONCURRENT_AGY_JOBS,
            notify_on_job_finish: false,
            require_notify_route: crate::dsh_jobs::RequireNotifyRouteMode::Warn,
            adb_model: "TEST-MODEL".to_string(),
            ha_url: "http://127.0.0.1:8123".to_string(),
            ha_token_file: PathBuf::from("/nonexistent"),
            ntfy_topic: None,
            audit_log_path: PathBuf::from("/tmp/pc-bridge-mcp-test-audit.jsonl"),
            hub_root: PathBuf::from("/tmp/pc-bridge-mcp-test-hub"),
            dsh_models_file: PathBuf::from("/tmp/pc-bridge-mcp-test-dsh-models.json"),
            dsh_model_health_file: PathBuf::from("/tmp/pc-bridge-mcp-test-dsh-model-health.json"),
        }
    }

    #[cfg(test)]
    pub(crate) fn test_with_temp_dir(prefix: &str) -> (Self, TestTempDir) {
        let tmp = TestTempDir::new(prefix);
        let cfg = Self {
            audit_log_path: tmp.join("audit.jsonl"),
            hub_root: tmp.join("hub"),
            dsh_models_file: tmp.join("dsh-models.json"),
            dsh_model_health_file: tmp.join("dsh-model-health.json"),
            ..Self::test_default()
        };
        (cfg, tmp)
    }
}

#[cfg(test)]
pub(crate) struct TestTempDir(PathBuf);

#[cfg(test)]
impl TestTempDir {
    pub(crate) fn new(prefix: &str) -> Self {
        Self::new_in(&std::env::temp_dir(), prefix)
    }

    pub(crate) fn new_in(parent: &Path, prefix: &str) -> Self {
        static TEST_TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = TEST_TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = parent.join(format!("{prefix}-{}-{uniq}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }

    pub(crate) fn join(&self, rel: impl AsRef<Path>) -> PathBuf {
        self.0.join(rel)
    }
}

#[cfg(test)]
impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn home_dir_from(raw: Option<std::ffi::OsString>) -> Result<PathBuf, String> {
    raw.filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "HOME environment variable is not set or empty".to_string())
}

pub fn home_dir() -> Result<PathBuf, String> {
    home_dir_from(env::var_os("HOME"))
}

pub fn expand_tilde(raw: &str, home: &Path) -> PathBuf {
    if raw == "~" {
        home.to_path_buf()
    } else if let Some(rest) = raw.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(raw)
    }
}

fn dsh_model_health_file_with_home(home: &Path) -> PathBuf {
    match env::var("PC_BRIDGE_DSH_MODEL_HEALTH_FILE") {
        Ok(p) if !p.trim().is_empty() => expand_tilde(p.trim(), home),
        _ => home.join(".config/pc-bridge-mcp/dsh-model-health.json"),
    }
}

/// Resolve the DSH model health file path for standalone CLI commands without
/// requiring the full server configuration (token, allowed roots, etc.).
pub fn dsh_model_health_file_from_env() -> Result<PathBuf, String> {
    let home = home_dir()?;
    Ok(dsh_model_health_file_with_home(&home))
}

#[inline(never)]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff: usize = a.len() ^ b.len();
    for i in 0..max_len {
        let ba = if i < a.len() { a[i] } else { 0 };
        let bb = if i < b.len() { b[i] } else { 0 };
        diff |= usize::from(ba ^ bb);
    }
    diff == 0
}

/// Drops an incomplete trailing multi-byte UTF-8 sequence so byte-capped buffers
/// never end with a split character or stray replacement glyph.
pub fn trim_incomplete_utf8_tail(bytes: &[u8]) -> &[u8] {
    if bytes.is_empty() {
        return bytes;
    }
    let mut idx = bytes.len() - 1;
    let mut cont = 0usize;
    while (bytes[idx] & 0b1100_0000) == 0b1000_0000 {
        cont += 1;
        if idx == 0 || cont >= 3 {
            return bytes;
        }
        idx -= 1;
    }
    let lead = bytes[idx];
    let expected = if lead < 0x80 {
        1
    } else if (lead & 0b1110_0000) == 0b1100_0000 {
        2
    } else if (lead & 0b1111_0000) == 0b1110_0000 {
        3
    } else if (lead & 0b1111_1000) == 0b1111_0000 {
        4
    } else {
        return bytes;
    };
    if bytes.len() - idx < expected {
        &bytes[..idx]
    } else {
        bytes
    }
}

/// Masks known runtime secrets and common credential patterns in error messages.
fn is_bridge_secret_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "PC_BRIDGE_TOKEN"
            | "PC_BRIDGE_TOKEN_FILE"
            | "PC_BRIDGE_HA_TOKEN_FILE"
            | "PC_BRIDGE_NTFY_TOPIC_FILE"
            | "NTFY_TOPIC"
            | "PC_CLI_TOKEN"
    ) || (upper.starts_with("PC_BRIDGE_")
        && (upper.contains("TOKEN")
            || upper.contains("SECRET")
            || upper.contains("KEY")
            || upper.contains("PASSWORD")))
}

fn scrub_bridge_env_keys<'a>(
    cmd: &mut std::process::Command,
    keys: impl IntoIterator<Item = &'a std::ffi::OsStr>,
) {
    for key in keys {
        if let Some(key_str) = key.to_str()
            && is_bridge_secret_env_key(key_str)
        {
            cmd.env_remove(key);
        }
    }
}

/// Remove pc-bridge-mcp's own secret/credential environment variables (such as
/// `PC_BRIDGE_TOKEN`, `PC_BRIDGE_*_TOKEN_FILE`, `PC_CLI_TOKEN`, and `NTFY_TOPIC`)
/// from spawned child processes while preserving non-secret bridge config
/// (`PC_BRIDGE_BIND`, `PC_BRIDGE_ALLOWED_ROOTS`, etc.) and user/DSH environment
/// variables (`DSH_*`, provider keys, `SSH_AUTH_SOCK`, `PATH`, etc.).
/// Uses `env::vars_os()` to avoid panicking on non-UTF-8 environment values.
pub fn scrub_bridge_env(cmd: &mut std::process::Command) {
    let keys: Vec<std::ffi::OsString> = env::vars_os().map(|(k, _)| k).collect();
    scrub_bridge_env_keys(cmd, keys.iter().map(|k| k.as_os_str()));
}

/// Construct a `Command` with bridge secret environment variables scrubbed.
/// All production subprocess launches should go through this helper so secret
/// scrubbing cannot be forgotten at individual call sites.
pub fn scrubbed_command(program: &str) -> std::process::Command {
    let mut cmd = std::process::Command::new(program);
    scrub_bridge_env(&mut cmd);
    cmd
}

const MIN_BRIDGE_TOKEN_LEN: usize = 8;
const MIN_DSBOT_API_TOKEN_LEN: usize = 8;
const MIN_BARE_NTFY_TOPIC_REDACT_LEN: usize = 8;

fn resolve_token_file_path(raw: &str, home: &Path) -> PathBuf {
    expand_tilde(raw.trim(), home)
}

/// Validates `PC_BRIDGE_BIND` and returns whether it targets a loopback address.
///
/// Because `pc-bridge-mcp` serves plain HTTP without TLS, non-loopback bind
/// addresses (such as `0.0.0.0:8088`, `[::]:8088`, or LAN IPs) are rejected by
/// default unless `allow_non_loopback` (`PC_BRIDGE_ALLOW_NON_LOOPBACK_BIND`) is
/// explicitly enabled.
pub fn validate_bind_addr(bind: &str, allow_non_loopback: bool) -> Result<bool, String> {
    let trimmed = bind.trim();
    if trimmed.is_empty() {
        return Err("PC_BRIDGE_BIND must not be empty".to_string());
    }

    let is_loopback = if let Ok(addr) = trimmed.parse::<std::net::SocketAddr>() {
        addr.ip().is_loopback()
    } else if let Some((host, port)) = split_host_port(trimmed) {
        if host.is_empty() || host.chars().any(char::is_whitespace) || port.parse::<u16>().is_err()
        {
            return Err(format!(
                "PC_BRIDGE_BIND ({trimmed}) must be a valid host:port address (e.g. 127.0.0.1:8088 or [::1]:8088)"
            ));
        }
        host.eq_ignore_ascii_case("localhost")
    } else {
        return Err(format!(
            "PC_BRIDGE_BIND ({trimmed}) must be a valid host:port address (e.g. 127.0.0.1:8088 or [::1]:8088)"
        ));
    };

    if !is_loopback && !allow_non_loopback {
        return Err(format!(
            "PC_BRIDGE_BIND ({trimmed}) must be a loopback address (e.g. 127.0.0.1:8088 or [::1]:8088) because pc-bridge-mcp serves plain HTTP without TLS; set PC_BRIDGE_ALLOW_NON_LOOPBACK_BIND=true only behind a TLS-terminating proxy with access controls"
        ));
    }

    Ok(is_loopback)
}

fn split_host_port(raw: &str) -> Option<(&str, &str)> {
    if let Some(rest) = raw.strip_prefix('[') {
        let (host, port_part) = rest.split_once("]:")?;
        if host.is_empty() || port_part.is_empty() {
            return None;
        }
        Some((host, port_part))
    } else {
        let (host, port) = raw.rsplit_once(':')?;
        if host.is_empty() || port.is_empty() || host.contains(':') {
            return None;
        }
        Some((host, port))
    }
}

fn validate_bridge_token(token: &str) -> Result<(), String> {
    if token.is_empty() {
        return Err("bridge token must not be empty".to_string());
    }
    if token.len() < MIN_BRIDGE_TOKEN_LEN {
        return Err(format!(
            "bridge token must be at least {MIN_BRIDGE_TOKEN_LEN} characters"
        ));
    }
    Ok(())
}

pub fn validate_jobs_token(jobs_token: &str, bridge_token: &str) -> Result<(), String> {
    if jobs_token.is_empty() {
        return Err("PC_BRIDGE_JOBS_TOKEN must not be empty".to_string());
    }
    if jobs_token.len() < MIN_BRIDGE_TOKEN_LEN {
        return Err(format!(
            "PC_BRIDGE_JOBS_TOKEN must be at least {MIN_BRIDGE_TOKEN_LEN} characters"
        ));
    }
    if jobs_token.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("PC_BRIDGE_JOBS_TOKEN contains invalid control characters".to_string());
    }
    if constant_time_eq(jobs_token.as_bytes(), bridge_token.as_bytes()) {
        return Err(
            "PC_BRIDGE_JOBS_TOKEN must differ from PC_BRIDGE_TOKEN to preserve read-only privilege separation"
                .to_string(),
        );
    }
    Ok(())
}

pub fn validate_dsbot_api_token(token: &str) -> Result<(), String> {
    if token.is_empty() {
        return Err("PC_BRIDGE_DSBOT_API_TOKEN must not be empty".to_string());
    }
    if token.len() < MIN_DSBOT_API_TOKEN_LEN {
        return Err(format!(
            "PC_BRIDGE_DSBOT_API_TOKEN must be at least {MIN_DSBOT_API_TOKEN_LEN} characters"
        ));
    }
    if token.bytes().any(|b| matches!(b, b'\r' | b'\n')) {
        return Err("PC_BRIDGE_DSBOT_API_TOKEN contains invalid control characters".to_string());
    }
    Ok(())
}

/// Redact only this server's known runtime secrets (`config.token` and
/// `config.ntfy_topic`). Safe for normal tool stdout/output boundaries where
/// generic `token=` / `api_key=` pattern replacement would corrupt code diffs
/// or documentation examples.
///
/// `config.token` is enforced to be at least `MIN_BRIDGE_TOKEN_LEN` (8) bytes
/// at startup. `config.dsbot_api_token` is likewise enforced to be at least
/// `MIN_DSBOT_API_TOKEN_LEN` (8) bytes at startup and at tool-call gates. For
/// `ntfy_topic`, the full URL (`https://ntfy.sh/<topic>`) is
/// always redacted, while bare-string replacement requires at least 8 bytes so
/// short topics do not corrupt unrelated text in tool outputs.
pub fn redact_known_secrets(input: &str, config: &Config) -> String {
    let mut out = input.to_string();
    if config.token.len() >= MIN_BRIDGE_TOKEN_LEN {
        out = out.replace(&config.token, "[REDACTED]");
    }
    if let Some(jobs_tok) = config.jobs_token.as_deref()
        && jobs_tok.len() >= MIN_BRIDGE_TOKEN_LEN
    {
        out = out.replace(jobs_tok, "[REDACTED]");
    }
    if let Some(dsbot_tok) = config.dsbot_api_token.as_deref()
        && dsbot_tok.len() >= MIN_BRIDGE_TOKEN_LEN
    {
        out = out.replace(dsbot_tok, "[REDACTED]");
    }
    if let Some(topic) = config.ntfy_topic.as_deref()
        && !topic.is_empty()
    {
        out = out.replace(
            &format!("https://ntfy.sh/{topic}"),
            "https://ntfy.sh/[REDACTED]",
        );
        if topic.len() >= MIN_BARE_NTFY_TOPIC_REDACT_LEN {
            out = out.replace(topic, "[REDACTED]");
        }
    }
    out
}

/// Redact known bridge secrets plus generic credential patterns (`bearer `,
/// `api_key=`, `token=`, etc.). Intended for error messages and diagnostics.
pub fn redact_secrets(input: &str, config: &Config) -> String {
    let mut out = redact_known_secrets(input, config);
    for prefix in [
        "bearer ",
        "basic ",
        "x-bridge-token:",
        "x-jobs-token:",
        "x-api-key:",
        "token=",
        "api_key=",
        "apikey=",
        "password=",
        "secret=",
    ] {
        out = redact_ascii_prefix_values(&out, prefix);
    }
    redact_bare_provider_keys(&out)
}

/// Redact bare provider API keys (`sk-...`, `AIza...`, `ghp_...`, etc.) while
/// preserving surrounding text. A boundary check avoids matching inside words
/// such as `risk-assessment`.
pub(crate) fn redact_bare_provider_keys(input: &str) -> String {
    const PREFIXES: &[&str] = &["sk-", "AIza", "ghp_", "gho_", "ghs_", "ghu_", "github_pat_"];
    fn is_key_char(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let at_boundary = i == 0 || !is_key_char(bytes[i - 1]);
        let matched_end = if at_boundary {
            PREFIXES.iter().find_map(|prefix| {
                let p = prefix.as_bytes();
                if i + p.len() <= bytes.len() && &bytes[i..i + p.len()] == p {
                    let mut end = i + p.len();
                    while end < bytes.len() && is_key_char(bytes[end]) {
                        end += 1;
                    }
                    ((end - (i + p.len())) >= 8).then_some(end)
                } else {
                    None
                }
            })
        } else {
            None
        };
        if let Some(end) = matched_end {
            out.push_str("[REDACTED]");
            i = end;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn redact_ascii_prefix_values(input: &str, ascii_prefix: &str) -> String {
    let plen = ascii_prefix.len();
    if input.len() < plen {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if input.is_char_boundary(i)
            && i + plen <= bytes.len()
            && input.is_char_boundary(i + plen)
            && input[i..i + plen].eq_ignore_ascii_case(ascii_prefix)
        {
            out.push_str(&input[i..i + plen]);
            let mut val_start = i + plen;
            while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'\t') {
                out.push(bytes[val_start] as char);
                val_start += 1;
            }
            let rest = &input[val_start..];
            if let Some(quote) = rest.chars().next().filter(|&c| c == '"' || c == '\'') {
                out.push(quote);
                let qlen = quote.len_utf8();
                let inner = &rest[qlen..];
                if let Some(end_idx) = inner.find(quote) {
                    if end_idx > 0 {
                        out.push_str("[REDACTED]");
                    }
                    out.push(quote);
                    i = val_start + qlen + end_idx + qlen;
                } else {
                    if !inner.is_empty() {
                        out.push_str("[REDACTED]");
                    }
                    i = bytes.len();
                }
            } else {
                let val_len = rest
                    .char_indices()
                    .find(|&(_, ch)| {
                        ch.is_whitespace()
                            || matches!(ch, '"' | '\'' | '&' | ',' | ';' | '}' | ')' | ']')
                    })
                    .map(|(idx, _)| idx)
                    .unwrap_or(rest.len());
                if val_len > 0 {
                    out.push_str("[REDACTED]");
                    i = val_start + val_len;
                } else {
                    i = val_start;
                }
            }
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

pub fn is_sensitive_path(path: &Path) -> bool {
    let normalized = path.to_string_lossy().to_lowercase();
    for blocked_substr in [
        "/.config/cloudflare",
        "/.config/fnox",
        "/.config/homeassistant",
        "/.config/gh",
        "/.config/gcloud",
        "/.config/opencode",
        "/.config/pc-bridge-mcp",
        "/.config/pc-bridge",
        "/.config/rclone",
        "/.mozilla",
        "/.config/google-chrome",
        "/.config/chromium",
        "/.config/microsoft-edge",
        "/.config/edge-profile",
        "/.config/brave-browser",
        "/.config/bravesoftware",
        "/.config/vivaldi",
        "/.config/opera",
        "/.config/librewolf",
        "/.librewolf",
        "/.waterfox",
        "/.config/zen",
        "/.zen",
        "/.config/thorium",
        "/.config/floorp",
        "/.floorp",
        "/.var/app/com.google.chrome",
        "/.var/app/org.chromium.chromium",
        "/.var/app/com.brave.browser",
        "/.var/app/com.opera.opera",
        "/.var/app/com.vivaldi.vivaldi",
        "/.var/app/org.mozilla.firefox",
        "/.var/app/io.gitlab.librewolf-community",
        "/.password-store",
        "/.config/code",
        "/.claude",
        "/.config/bitwarden",
        "/.var/app/com.bitwarden.desktop",
        "/.aws",
        "/.gemini",
        "/.kube",
        "/.docker",
        "/.gnupg",
        "/.local/share/keyrings",
        "/.dsh/.credentials.yaml",
        "/.bash_history",
        "/.zsh_history",
        "/.python_history",
        "/.node_repl_history",
        "/.mysql_history",
        "/.psql_history",
        "/.sqlite_history",
        "/.lesshst",
        "/.npmrc",
        "/.pypirc",
        "/.git-credentials",
        "/etc/shadow",
        "/etc/gshadow",
        "/proc/",
    ] {
        if normalized.contains(blocked_substr) {
            return true;
        }
    }

    for comp in path.components() {
        if let Component::Normal(os) = comp {
            let name = os.to_string_lossy().to_lowercase();
            if name == ".ssh"
                || name == ".cloudflared"
                || name == ".env"
                || name.starts_with(".env.")
                || name.ends_with(".env")
                || name.contains("secret")
                || name.contains("token")
                || name.contains("credential")
                || name == "auth.json"
                || name == "oauth_creds.json"
                || name == ".envc"
                || name.ends_with(".envc")
                || name == "hosts.yml"
                || name == "credentials.json"
                || name == "environ"
                || name.contains("wallet")
                || name.ends_with(".pem")
                || name.ends_with(".key")
                || name.ends_with(".p12")
                || name.ends_with(".pfx")
                || name.starts_with("id_rsa")
                || name.starts_with("id_ed25519")
                || name.starts_with("id_ecdsa")
                || name.starts_with("id_dsa")
                || name == ".netrc"
                || name == ".pgpass"
                || name.ends_with(".kdbx")
                || name == "login data"
                || name == "login data for account"
                || name == "web data"
                || name == "cookies"
                || name == "logins.json"
                || name == "key4.db"
                || name == "cookies.sqlite"
            {
                return true;
            }
        }
    }
    false
}

pub fn default_atomic_install_allowlist() -> Vec<String> {
    [
        "pc-bridge-mcp",
        "pc-done-notify",
        "policy-guard",
        "policy-guard-lean",
        "gpui-task-manager",
        "gpui-file-explorer",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

pub fn is_valid_binary_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

pub fn parse_atomic_install_allowlist(raw: Option<&str>) -> Vec<String> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return default_atomic_install_allowlist();
    };
    let (mut list, entries) = if let Some(override_raw) = raw.strip_prefix('=') {
        (Vec::new(), override_raw)
    } else {
        (default_atomic_install_allowlist(), raw)
    };
    for item in entries.split([',', ':']) {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !is_valid_binary_name(trimmed) {
            eprintln!("WARN: ignoring invalid PC_BRIDGE_ATOMIC_INSTALL_ALLOWLIST entry: {trimmed}");
            continue;
        }
        if !list.iter().any(|v| v == trimmed) {
            list.push(trimmed.to_string());
        }
    }
    list
}

pub fn default_sync_unit_allowlist() -> Vec<String> {
    vec!["all-repos-notebook.service".to_string()]
}

pub fn is_valid_sync_unit_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".service") else {
        return false;
    };
    !stem.is_empty()
        && name.len() <= 128
        && !name.starts_with('-')
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

pub fn parse_sync_unit_allowlist(raw: Option<&str>) -> Vec<String> {
    let Some(raw) = raw else {
        return default_sync_unit_allowlist();
    };
    let mut list = Vec::new();
    for item in raw.split([',', ':']) {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !is_valid_sync_unit_name(trimmed) {
            eprintln!("WARN: ignoring invalid PC_BRIDGE_SYNC_UNIT_ALLOWLIST entry: {trimmed}");
            continue;
        }
        if !list.iter().any(|v| v == trimmed) {
            list.push(trimmed.to_string());
        }
    }
    list
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadonlyCurlEndpoint {
    pub port: u16,
    pub path_prefix: String,
}

impl std::fmt::Display for ReadonlyCurlEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.port, self.path_prefix)
    }
}

impl ReadonlyCurlEndpoint {
    pub fn matches(&self, port: u16, path: &str) -> bool {
        if self.port != port {
            return false;
        }
        if self.path_prefix == "/" {
            return path.starts_with('/');
        }
        path == self.path_prefix
            || path
                .strip_prefix(&self.path_prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

pub fn default_readonly_curl_allowlist() -> Vec<ReadonlyCurlEndpoint> {
    [
        (8088, "/healthz"),
        (8088, "/readyz"),
        (14490, "/__health"),
        (14491, "/__health"),
        (14181, "/ping"),
        (14183, "/ping"),
    ]
    .into_iter()
    .map(|(port, path_prefix)| ReadonlyCurlEndpoint {
        port,
        path_prefix: path_prefix.to_string(),
    })
    .collect()
}

pub fn is_safe_readonly_curl_path(path: &str) -> bool {
    if !path.starts_with('/') || path.len() > 256 {
        return false;
    }
    if path.chars().any(|c| {
        c.is_whitespace() || matches!(c, '?' | '#' | '%' | '\\' | '@' | '{' | '}' | '[' | ']')
    }) || path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return false;
    }
    if path == "/" {
        return true;
    }
    for seg in path[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
    }
    true
}

pub fn parse_readonly_curl_endpoint(raw: &str) -> Option<ReadonlyCurlEndpoint> {
    let (port_str, path) = raw.split_once(':')?;
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port == 0 || !is_safe_readonly_curl_path(path) {
        return None;
    }
    Some(ReadonlyCurlEndpoint {
        port,
        path_prefix: path.to_string(),
    })
}

pub fn parse_readonly_curl_allowlist(raw: Option<&str>) -> Vec<ReadonlyCurlEndpoint> {
    let Some(raw) = raw else {
        return default_readonly_curl_allowlist();
    };
    let mut list = Vec::new();
    for item in raw.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(endpoint) = parse_readonly_curl_endpoint(trimmed) else {
            eprintln!("WARN: ignoring invalid PC_BRIDGE_READONLY_CURL_ALLOWLIST entry: {trimmed}");
            continue;
        };
        if !list.iter().any(|v| v == &endpoint) {
            list.push(endpoint);
        }
    }
    list
}

pub fn resolve_readable_path(
    raw: &str,
    allowed_roots: &[PathBuf],
    allow_wide_read: bool,
) -> Result<PathBuf, String> {
    if raw.trim().is_empty() {
        return Err("path must not be empty".to_string());
    }
    if raw.contains('\0') {
        return Err("path must not contain NUL byte".to_string());
    }
    let home = home_dir()?;
    let candidate = expand_tilde(raw.trim(), &home);

    for comp in candidate.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(
                "access denied: parent directory traversal ('..') is not allowed".to_string(),
            );
        }
    }

    let canon = fs::canonicalize(&candidate)
        .map_err(|e| format!("failed to resolve path ({}): {e}", candidate.display()))?;

    if is_sensitive_path(&canon) {
        return Err("access denied: sensitive path".to_string());
    }

    if !allow_wide_read && !allowed_roots.iter().any(|root| canon.starts_with(root)) {
        return Err("access denied: path outside allowed roots".to_string());
    }

    Ok(canon)
}

pub fn resolve_allowed_path(raw: &str, allowed_roots: &[PathBuf]) -> Result<PathBuf, String> {
    resolve_readable_path(raw, allowed_roots, false)
}

static AUDIT_LOG_FAILURE_COUNT: AtomicU64 = AtomicU64::new(0);

pub fn audit_log_failure_count() -> u64 {
    AUDIT_LOG_FAILURE_COUNT.load(Ordering::Relaxed)
}

pub fn try_write_audit_log(
    audit_path: &Path,
    tool: &str,
    arg_keys: &[String],
    ok: bool,
    elapsed_ms: u128,
) -> Result<(), String> {
    if let Some(parent) = audit_path.parent()
        && !parent.as_os_str().is_empty()
    {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(parent).map_err(|e| {
            format!(
                "failed to create audit log directory ({}): {e}",
                parent.display()
            )
        })?;
    }
    if let Ok(meta) = fs::symlink_metadata(audit_path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to write audit log through symlink ({})",
            audit_path.display()
        ));
    }
    let ts = format_utc_now();
    let entry = serde_json::json!({
        "ts": ts,
        "tool": tool,
        "arg_keys": arg_keys,
        "ok": ok,
        "elapsed_ms": elapsed_ms,
    });
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts
        .open(audit_path)
        .map_err(|e| format!("failed to open audit log ({}): {e}", audit_path.display()))?;
    writeln!(file, "{entry}")
        .map_err(|e| format!("failed to write audit log ({}): {e}", audit_path.display()))
}

pub fn write_audit_log(
    audit_path: &Path,
    tool: &str,
    arg_keys: &[String],
    ok: bool,
    elapsed_ms: u128,
) {
    if let Err(e) = try_write_audit_log(audit_path, tool, arg_keys, ok, elapsed_ms) {
        AUDIT_LOG_FAILURE_COUNT.fetch_add(1, Ordering::Relaxed);
        eprintln!("WARN: pc-bridge-mcp audit log write failed: {e}");
    }
}

fn format_utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    // Howard Hinnant civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[cfg(test)]
#[path = "security_tests.rs"]
mod tests;
