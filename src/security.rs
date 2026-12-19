use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_MAX_CONCURRENT_DSH_JOBS: usize = 10;
pub const DEFAULT_MAX_CONCURRENT_AGY_JOBS: usize = 10;
pub const MIN_MAX_CONCURRENT_DSH_JOBS: usize = 1;
pub const MAX_MAX_CONCURRENT_DSH_JOBS: usize = 32;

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
    pub allowed_roots: Vec<PathBuf>,
    pub allow_actions: bool,
    pub allow_danger_full_access: bool,
    pub allow_agy_auto: bool,
    pub max_concurrent_dsh_jobs: usize,
    pub max_concurrent_agy_jobs: usize,
    pub notify_on_job_finish: bool,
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
    let parsed = raw.parse::<usize>().map_err(|_| {
        format!(
            "PC_BRIDGE_MAX_CONCURRENT_DSH_JOBS must be an integer between {MIN_MAX_CONCURRENT_DSH_JOBS} and {MAX_MAX_CONCURRENT_DSH_JOBS}"
        )
    })?;
    if !(MIN_MAX_CONCURRENT_DSH_JOBS..=MAX_MAX_CONCURRENT_DSH_JOBS).contains(&parsed) {
        return Err(format!(
            "PC_BRIDGE_MAX_CONCURRENT_DSH_JOBS must be between {MIN_MAX_CONCURRENT_DSH_JOBS} and {MAX_MAX_CONCURRENT_DSH_JOBS}"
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

        let mut allowed_roots = Vec::new();
        for root in raw_roots {
            if let Ok(canon) = fs::canonicalize(&root) {
                allowed_roots.push(canon);
            }
        }
        if allowed_roots.is_empty() {
            return Err("no existing allowed roots could be canonicalized".to_string());
        }

        let allow_actions = parse_bool_env("PC_BRIDGE_ALLOW_ACTIONS");
        let allow_danger_full_access = parse_bool_env("PC_BRIDGE_ALLOW_DANGER_FULL_ACCESS");
        let allow_agy_auto = parse_bool_env("PC_BRIDGE_ALLOW_AGY_AUTO");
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
        let max_concurrent_agy_jobs = parse_max_concurrent_agy_jobs(
            env::var("PC_BRIDGE_MAX_CONCURRENT_AGY_JOBS")
                .ok()
                .as_deref(),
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
        let dsh_model_health_file = match env::var("PC_BRIDGE_DSH_MODEL_HEALTH_FILE") {
            Ok(p) if !p.trim().is_empty() => expand_tilde(p.trim(), &home),
            _ => home.join(".config/pc-bridge-mcp/dsh-model-health.json"),
        };

        Ok(Self {
            bind,
            token,
            allowed_roots,
            allow_actions,
            allow_danger_full_access,
            allow_agy_auto,
            max_concurrent_dsh_jobs,
            max_concurrent_agy_jobs,
            notify_on_job_finish,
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
        }
    }

    /// Non-secret single-line startup summary for operational logs.
    pub fn startup_banner(&self) -> String {
        format!(
            "pc-bridge-mcp v{} (sha={}) listening on http://{} (allowed_roots={}, allow_actions={}, allow_danger_full_access={}, allow_agy_auto={}, max_concurrent_dsh_jobs={}, max_concurrent_agy_jobs={}, ntfy_configured={})",
            env!("CARGO_PKG_VERSION"),
            env!("PC_BRIDGE_GIT_SHA"),
            self.bind,
            self.allowed_roots.len(),
            self.allow_actions,
            self.allow_danger_full_access,
            self.allow_agy_auto,
            self.max_concurrent_dsh_jobs,
            self.max_concurrent_agy_jobs,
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
            allowed_roots: vec![PathBuf::from("/tmp")],
            allow_actions: false,
            allow_danger_full_access: false,
            allow_agy_auto: false,
            max_concurrent_dsh_jobs: DEFAULT_MAX_CONCURRENT_DSH_JOBS,
            max_concurrent_agy_jobs: DEFAULT_MAX_CONCURRENT_AGY_JOBS,
            notify_on_job_finish: false,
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

/// Redact only this server's known runtime secrets (`config.token` and
/// `config.ntfy_topic`). Safe for normal tool stdout/output boundaries where
/// generic `token=` / `api_key=` pattern replacement would corrupt code diffs
/// or documentation examples.
///
/// `config.token` is enforced to be at least `MIN_BRIDGE_TOKEN_LEN` (8) bytes
/// at startup. For `ntfy_topic`, the full URL (`https://ntfy.sh/<topic>`) is
/// always redacted, while bare-string replacement requires at least 8 bytes so
/// short topics do not corrupt unrelated text in tool outputs.
pub fn redact_known_secrets(input: &str, config: &Config) -> String {
    let mut out = input.to_string();
    if config.token.len() >= MIN_BRIDGE_TOKEN_LEN {
        out = out.replace(&config.token, "[REDACTED]");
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
        "x-api-key:",
        "token=",
        "api_key=",
        "apikey=",
        "password=",
        "secret=",
    ] {
        out = redact_ascii_prefix_values(&out, prefix);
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
        "/.dsh/.credentials.yaml",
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
            {
                return true;
            }
        }
    }
    false
}

pub fn resolve_allowed_path(raw: &str, allowed_roots: &[PathBuf]) -> Result<PathBuf, String> {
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

    if !allowed_roots.iter().any(|root| canon.starts_with(root)) {
        return Err("access denied: path outside allowed roots".to_string());
    }

    Ok(canon)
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
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| {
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
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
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
mod tests {
    #[test]
    fn home_dir_from_rejects_empty_and_missing() {
        assert!(super::home_dir_from(None).is_err());
        assert!(super::home_dir_from(Some(std::ffi::OsString::new())).is_err());
        assert_eq!(
            super::home_dir_from(Some(std::ffi::OsString::from("/home/tester"))).unwrap(),
            std::path::PathBuf::from("/home/tester")
        );
    }

    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        env::temp_dir().join(format!("{prefix}-{uniq}-{seq}"))
    }

    #[test]
    fn test_is_bridge_secret_env_key() {
        assert!(is_bridge_secret_env_key("PC_BRIDGE_TOKEN"));
        assert!(is_bridge_secret_env_key("pc_bridge_token"));
        assert!(is_bridge_secret_env_key("PC_BRIDGE_TOKEN_FILE"));
        assert!(is_bridge_secret_env_key("PC_BRIDGE_HA_TOKEN_FILE"));
        assert!(is_bridge_secret_env_key("PC_BRIDGE_NTFY_TOPIC_FILE"));
        assert!(is_bridge_secret_env_key("PC_BRIDGE_CUSTOM_SECRET"));
        assert!(is_bridge_secret_env_key("pc_bridge_custom_secret"));
        assert!(is_bridge_secret_env_key("NTFY_TOPIC"));
        assert!(is_bridge_secret_env_key("ntfy_topic"));
        assert!(is_bridge_secret_env_key("PC_CLI_TOKEN"));
        assert!(is_bridge_secret_env_key("pc_cli_token"));
        // Non-secret bridge config and user/DSH env vars must be preserved.
        assert!(!is_bridge_secret_env_key("PC_BRIDGE_ALLOWED_ROOTS"));
        assert!(!is_bridge_secret_env_key("PC_BRIDGE_BIND"));
        assert!(!is_bridge_secret_env_key(
            "PC_BRIDGE_ALLOW_NON_LOOPBACK_BIND"
        ));
        assert!(!is_bridge_secret_env_key("PC_BRIDGE_ALLOW_ACTIONS"));
        assert!(!is_bridge_secret_env_key("DSH_HOME"));
        assert!(!is_bridge_secret_env_key("SSH_AUTH_SOCK"));
        assert!(!is_bridge_secret_env_key("PATH"));
    }

    #[test]
    fn test_scrub_bridge_env_end_to_end_child_process() {
        use std::ffi::OsStr;

        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.arg("-c").arg(
            r#"printf 'tok=%s|ntfy=%s|roots=%s|dsh=%s|ssh=%s|path_nonempty=%s' "$PC_BRIDGE_TOKEN" "$NTFY_TOPIC" "$PC_BRIDGE_ALLOWED_ROOTS" "$DSH_HOME" "$SSH_AUTH_SOCK" "${PATH:+yes}""#,
        );
        cmd.env("PC_BRIDGE_TOKEN", "should-be-scrubbed")
            .env("NTFY_TOPIC", "secret-topic")
            .env("PC_BRIDGE_ALLOWED_ROOTS", "/tmp")
            .env("DSH_HOME", "/tmp/dsh-home")
            .env("SSH_AUTH_SOCK", "/tmp/ssh-agent.sock");
        scrub_bridge_env_keys(
            &mut cmd,
            [
                OsStr::new("PC_BRIDGE_TOKEN"),
                OsStr::new("NTFY_TOPIC"),
                OsStr::new("PC_BRIDGE_ALLOWED_ROOTS"),
                OsStr::new("DSH_HOME"),
                OsStr::new("SSH_AUTH_SOCK"),
                OsStr::new("PATH"),
            ],
        );

        let out = cmd.output().expect("spawn /bin/sh");
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            stdout,
            "tok=|ntfy=|roots=/tmp|dsh=/tmp/dsh-home|ssh=/tmp/ssh-agent.sock|path_nonempty=yes"
        );
    }

    #[test]
    fn test_redact_known_secrets_preserves_code_examples() {
        let mut cfg = Config::test_default();
        cfg.token = "super-secret-bridge-token".to_string();
        cfg.ntfy_topic = Some("my-ntfy-topic".to_string());

        let sample = "diff: api_key=example_placeholder token=foo bridge=super-secret-bridge-token topic=my-ntfy-topic";
        let known_only = redact_known_secrets(sample, &cfg);
        assert!(known_only.contains("api_key=example_placeholder"));
        assert!(known_only.contains("token=foo"));
        assert!(!known_only.contains(&cfg.token));
        assert!(!known_only.contains("my-ntfy-topic"));
    }

    #[test]
    fn test_short_ntfy_topic_redacts_url_without_overmasking_bare_words() {
        let mut cfg = Config::test_default();
        cfg.ntfy_topic = Some("dev1".to_string());
        assert!(cfg.has_short_ntfy_topic());

        let sample = "push https://ntfy.sh/dev1 succeeded on device dev1";
        let masked = redact_known_secrets(sample, &cfg);
        assert!(masked.contains("https://ntfy.sh/[REDACTED]"));
        assert!(
            masked.contains("on device dev1"),
            "short bare topic should not over-mask ordinary text: {masked}"
        );
    }

    #[test]
    fn test_resolve_token_file_path_expands_tilde() {
        let home = Path::new("/home/tester");
        assert_eq!(
            resolve_token_file_path(" ~/.config/pc-bridge/token ", home),
            PathBuf::from("/home/tester/.config/pc-bridge/token")
        );
        assert_eq!(
            resolve_token_file_path("/etc/pc-bridge/token", home),
            PathBuf::from("/etc/pc-bridge/token")
        );
    }

    #[test]
    fn test_validate_bridge_token_enforces_min_length() {
        assert!(validate_bridge_token("").is_err());
        assert!(validate_bridge_token("short77").is_err());
        assert!(validate_bridge_token("eight888").is_ok());
    }

    #[test]
    fn test_validate_bind_addr_enforces_loopback_by_default() {
        assert!(validate_bind_addr("127.0.0.1:8088", false).unwrap());
        assert!(validate_bind_addr("127.0.0.2:8088", false).unwrap());
        assert!(validate_bind_addr("[::1]:8088", false).unwrap());
        assert!(validate_bind_addr("localhost:8088", false).unwrap());
        assert!(validate_bind_addr("LOCALHOST:8088", false).unwrap());

        // Non-loopback addresses are rejected by default (fail-closed).
        assert!(validate_bind_addr("0.0.0.0:8088", false).is_err());
        assert!(validate_bind_addr("[::]:8088", false).is_err());
        assert!(validate_bind_addr("192.168.1.10:8088", false).is_err());
        assert!(validate_bind_addr("10.0.0.5:8088", false).is_err());
        assert!(validate_bind_addr("example.com:8088", false).is_err());
        assert!(validate_bind_addr("[::ffff:127.0.0.1]:8088", false).is_err());

        // Explicit opt-in permits non-loopback addresses and reports is_loopback == false.
        assert!(!validate_bind_addr("0.0.0.0:8088", true).unwrap());
        assert!(!validate_bind_addr("[::]:8088", true).unwrap());
        assert!(!validate_bind_addr("192.168.1.10:8088", true).unwrap());
        assert!(!validate_bind_addr("example.com:8088", true).unwrap());

        // Malformed inputs are rejected even when non-loopback is allowed.
        assert!(validate_bind_addr("", false).is_err());
        assert!(validate_bind_addr("   ", true).is_err());
        assert!(validate_bind_addr("127.0.0.1", false).is_err());
        assert!(validate_bind_addr("127.0.0.1:notaport", true).is_err());
        assert!(validate_bind_addr("bad host:8088", true).is_err());
        assert!(validate_bind_addr(":8088", true).is_err());

        let mut cfg = Config::test_default();
        assert!(!cfg.is_non_loopback_bind());
        cfg.bind = "0.0.0.0:8088".to_string();
        assert!(cfg.is_non_loopback_bind());
    }

    #[test]
    fn test_startup_banner_omits_secrets() {
        let mut cfg = Config::test_default();
        cfg.token = "super-secret-bridge-token-999".to_string();
        cfg.ntfy_topic = Some("private-ntfy-topic-999".to_string());
        let banner = cfg.startup_banner();
        assert!(banner.contains(env!("CARGO_PKG_VERSION")));
        assert!(banner.contains(&format!("sha={}", env!("PC_BRIDGE_GIT_SHA"))));
        assert!(banner.contains("allow_actions=false"));
        assert!(banner.contains("allow_danger_full_access=false"));
        assert!(banner.contains("ntfy_configured=true"));
        assert!(!banner.contains(&cfg.token));
        assert!(!banner.contains("private-ntfy-topic-999"));
    }

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq(b"abc123", b"abc123"));
        assert!(!constant_time_eq(b"abc123", b"abc124"));
        assert!(!constant_time_eq(b"abc123", b"abc12"));
        assert!(!constant_time_eq(b"", b"a"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn test_sensitive_path_detection() {
        assert!(is_sensitive_path(Path::new(
            "/home/tester/.cloudflared/token"
        )));
        assert!(is_sensitive_path(Path::new("/home/tester/proj/.env")));
        assert!(is_sensitive_path(Path::new("/home/tester/proj/.env.local")));
        assert!(is_sensitive_path(Path::new(
            "/home/tester/.config/opencode/secrets/gemini.key"
        )));
        assert!(is_sensitive_path(Path::new(
            "/home/tester/.dsh/.credentials.yaml"
        )));
        assert!(!is_sensitive_path(Path::new(
            "/home/tester/workspace/README.md"
        )));
    }

    #[test]
    fn test_resolve_allowed_path_guards() {
        let base = unique_temp_dir("pc-bridge-test");
        let allowed = base.join("allowed");
        let sibling_prefix = base.join("allowed2");
        let outside = base.join("outside");
        fs::create_dir_all(&allowed).unwrap();
        fs::create_dir_all(&sibling_prefix).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(allowed.join("ok.txt"), "hello").unwrap();
        fs::write(allowed.join(".env"), "SECRET=1").unwrap();
        fs::write(sibling_prefix.join("sibling.txt"), "sibling").unwrap();
        fs::write(outside.join("nope.txt"), "nope").unwrap();

        // Symlink inside allowed root pointing outside, and pointing to a sensitive file.
        symlink(outside.join("nope.txt"), allowed.join("escape-link.txt")).unwrap();
        symlink(allowed.join(".env"), allowed.join("secret-link.txt")).unwrap();
        symlink(allowed.join("ok.txt"), allowed.join("safe-link.txt")).unwrap();

        let roots = vec![fs::canonicalize(&allowed).unwrap()];
        assert!(resolve_allowed_path(&allowed.to_string_lossy(), &roots).is_ok());
        assert!(resolve_allowed_path(&allowed.join("ok.txt").to_string_lossy(), &roots).is_ok());
        assert!(
            resolve_allowed_path(&allowed.join("safe-link.txt").to_string_lossy(), &roots).is_ok()
        );
        assert!(resolve_allowed_path(&allowed.join(".env").to_string_lossy(), &roots).is_err());
        assert!(resolve_allowed_path(&outside.join("nope.txt").to_string_lossy(), &roots).is_err());
        assert!(
            resolve_allowed_path(
                &sibling_prefix.join("sibling.txt").to_string_lossy(),
                &roots
            )
            .is_err()
        );
        assert!(
            resolve_allowed_path(&allowed.join("escape-link.txt").to_string_lossy(), &roots)
                .is_err()
        );
        assert!(
            resolve_allowed_path(&allowed.join("secret-link.txt").to_string_lossy(), &roots)
                .is_err()
        );
        assert!(resolve_allowed_path("", &roots).is_err());
        assert!(resolve_allowed_path("   ", &roots).is_err());
        assert!(resolve_allowed_path("/tmp/foo\0bar", &roots).is_err());
        assert!(
            resolve_allowed_path(
                &format!("{}/../outside/nope.txt", allowed.display()),
                &roots
            )
            .is_err()
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_trim_incomplete_utf8_tail() {
        let s = "aあ😀";
        let bytes = s.as_bytes();
        // 'a' (1) + 'あ' (3) + '😀' (4) = 8 bytes
        assert_eq!(trim_incomplete_utf8_tail(&bytes[..0]), b"");
        assert_eq!(trim_incomplete_utf8_tail(&bytes[..1]), b"a");
        assert_eq!(trim_incomplete_utf8_tail(&bytes[..2]), b"a");
        assert_eq!(trim_incomplete_utf8_tail(&bytes[..3]), b"a");
        assert_eq!(trim_incomplete_utf8_tail(&bytes[..4]), "aあ".as_bytes());
        assert_eq!(trim_incomplete_utf8_tail(&bytes[..5]), "aあ".as_bytes());
        assert_eq!(trim_incomplete_utf8_tail(&bytes[..6]), "aあ".as_bytes());
        assert_eq!(trim_incomplete_utf8_tail(&bytes[..7]), "aあ".as_bytes());
        assert_eq!(trim_incomplete_utf8_tail(bytes), bytes);
    }

    #[test]
    fn test_redact_secrets() {
        let cfg = Config {
            token: "bridge-tok-99999999".to_string(),
            ntfy_topic: Some("private-topic-xyz".to_string()),
            audit_log_path: PathBuf::from("/tmp/audit.jsonl"),
            hub_root: PathBuf::from("/tmp/hub"),
            dsh_models_file: PathBuf::from("/tmp/pc-bridge-mcp-test-dsh-models.json"),
            dsh_model_health_file: PathBuf::from("/tmp/pc-bridge-mcp-test-dsh-model-health.json"),
            ..Config::test_default()
        };

        let raw = "failed: Authorization: Bearer eyJhbGciOiJIUzI1NiJ9 token=abc123 \
                   X-Bridge-Token: bridge-tok-99999999 https://ntfy.sh/private-topic-xyz \
                   api_key=k_live_123 password=pw! 日本語メッセージ";
        let masked = redact_secrets(raw, &cfg);
        assert!(!masked.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!masked.contains("abc123"));
        assert!(!masked.contains("bridge-tok-99999999"));
        assert!(!masked.contains("private-topic-xyz"));
        assert!(!masked.contains("k_live_123"));
        assert!(!masked.contains("pw!"));
        assert!(masked.contains("[REDACTED]"));
        assert!(masked.contains("日本語メッセージ"));
    }

    #[test]
    fn test_expand_tilde() {
        let home = Path::new("/home/tester");
        assert_eq!(expand_tilde("~", home), PathBuf::from("/home/tester"));
        assert_eq!(
            expand_tilde("~/docs/a.txt", home),
            PathBuf::from("/home/tester/docs/a.txt")
        );
        assert_eq!(
            expand_tilde("~other/docs", home),
            PathBuf::from("~other/docs")
        );
        assert_eq!(expand_tilde("/tmp/x", home), PathBuf::from("/tmp/x"));
    }

    #[test]
    fn test_audit_log_failure_visibility() {
        let base = unique_temp_dir("pc-bridge-audit");
        fs::create_dir_all(&base).unwrap();
        let good_path = base.join("sub").join("audit.jsonl");
        try_write_audit_log(&good_path, "pc.system_status", &[], true, 12).unwrap();
        let content = fs::read_to_string(&good_path).unwrap();
        assert!(content.contains("\"tool\":\"pc.system_status\""));

        // Passing an existing directory as the audit log file path must fail visibly.
        let before = audit_log_failure_count();
        assert!(try_write_audit_log(&base, "pc.system_status", &[], false, 5).is_err());
        write_audit_log(&base, "pc.system_status", &[], false, 5);
        assert!(audit_log_failure_count() > before);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_parse_max_concurrent_dsh_jobs() {
        assert_eq!(
            parse_max_concurrent_dsh_jobs(None).unwrap(),
            DEFAULT_MAX_CONCURRENT_DSH_JOBS
        );
        assert_eq!(
            parse_max_concurrent_dsh_jobs(Some("  ")).unwrap(),
            DEFAULT_MAX_CONCURRENT_DSH_JOBS
        );
        assert_eq!(parse_max_concurrent_dsh_jobs(Some("1")).unwrap(), 1);
        assert_eq!(parse_max_concurrent_dsh_jobs(Some("6")).unwrap(), 6);
        assert_eq!(parse_max_concurrent_dsh_jobs(Some("10")).unwrap(), 10);
        assert_eq!(parse_max_concurrent_dsh_jobs(Some("32")).unwrap(), 32);
        assert!(parse_max_concurrent_dsh_jobs(Some("0")).is_err());
        assert!(parse_max_concurrent_dsh_jobs(Some("33")).is_err());
        assert!(parse_max_concurrent_dsh_jobs(Some("abc")).is_err());
    }

    #[test]
    fn test_parse_max_concurrent_agy_jobs() {
        assert_eq!(
            parse_max_concurrent_agy_jobs(None).unwrap(),
            DEFAULT_MAX_CONCURRENT_AGY_JOBS
        );
        assert_eq!(DEFAULT_MAX_CONCURRENT_AGY_JOBS, 10);
        assert_eq!(parse_max_concurrent_agy_jobs(Some("1")).unwrap(), 1);
        assert_eq!(parse_max_concurrent_agy_jobs(Some("10")).unwrap(), 10);
        assert_eq!(parse_max_concurrent_agy_jobs(Some("32")).unwrap(), 32);
        assert!(parse_max_concurrent_agy_jobs(Some("0")).is_err());
        assert!(parse_max_concurrent_agy_jobs(Some("33")).is_err());
        assert!(parse_max_concurrent_agy_jobs(Some("abc")).is_err());
    }

    #[test]
    fn test_redact_secrets_handles_quoted_values() {
        let cfg = Config::test_default();
        let raw = r#"err: token="super-secret-1" api_key='live-key-2' password="pw 3" ok=1"#;
        let masked = redact_secrets(raw, &cfg);
        assert!(!masked.contains("super-secret-1"), "masked={masked}");
        assert!(!masked.contains("live-key-2"), "masked={masked}");
        assert!(!masked.contains("pw 3"), "masked={masked}");
        assert!(masked.contains(r#"token="[REDACTED]""#), "masked={masked}");
        assert!(masked.contains("api_key='[REDACTED]'"), "masked={masked}");
        assert!(masked.contains("ok=1"), "masked={masked}");
    }

    #[test]
    fn test_sensitive_path_blocks_ed25519_netrc_and_pgpass() {
        assert!(is_sensitive_path(Path::new("/home/tester/id_ed25519")));
        assert!(is_sensitive_path(Path::new("/home/tester/.netrc")));
        assert!(is_sensitive_path(Path::new("/home/tester/.pgpass")));
        assert!(is_sensitive_path(Path::new("/home/tester/client.p12")));
    }

    #[test]
    fn test_try_write_audit_log_rejects_symlink() {
        let base = unique_temp_dir("pc-bridge-audit-symlink");
        fs::create_dir_all(&base).unwrap();
        let target = base.join("target.txt");
        let link = base.join("audit.jsonl");
        fs::write(&target, "keep").unwrap();
        symlink(&target, &link).unwrap();

        let err = try_write_audit_log(&link, "pc.system_status", &[], true, 1).unwrap_err();
        assert!(err.contains("symlink"), "err={err}");
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_redact_secrets_masks_basic_auth_and_x_api_key() {
        let cfg = Config::test_default();
        let raw =
            "upstream 401: Authorization: Basic dXNlcjpzZWNyZXQ= X-API-Key: sk-live-secret-99";
        let masked = redact_secrets(raw, &cfg);
        assert!(!masked.contains("dXNlcjpzZWNyZXQ="), "masked={masked}");
        assert!(!masked.contains("sk-live-secret-99"), "masked={masked}");
        assert!(masked.contains("Basic [REDACTED]"), "masked={masked}");
        assert!(masked.contains("X-API-Key: [REDACTED]"), "masked={masked}");
    }
}
