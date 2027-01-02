use super::registry::*;
use crate::dsh_models::FailureClassification;
use crate::proc::terminate_child_group;
use crate::security::{Config, DangerFullAccessPolicy, redact_secrets, scrubbed_command};
use serde_json::{Value, json};
use std::env;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PIPE_REAP_GRACE: Duration = Duration::from_millis(200);
const AUTO_LEASE_RENEW_INTERVAL: Duration = Duration::from_secs(3600);
const AUTO_LEASE_RENEW_RETRY_INTERVAL: Duration = Duration::from_secs(60);
const MAX_PHONE_TITLE_CHARS: usize = 100;

fn truncate_notification_field(value: &str, max_chars: usize) -> String {
    let count = value.chars().count();
    if count <= max_chars {
        return value.to_string();
    }
    if max_chars == 0 {
        return String::new();
    }
    if max_chars <= 3 {
        return value.chars().take(max_chars).collect();
    }
    let mut out: String = value.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

pub(super) fn format_phone_title(
    label: &str,
    status: &str,
    model_tag: Option<&str>,
    cwd_name: &str,
) -> String {
    let head = match model_tag {
        Some(tag) if !tag.is_empty() => format!("{label} {status} [{tag}]"),
        _ => format!("{label} {status}"),
    };
    let full = format!("{head} ({cwd_name})");
    if full.chars().count() <= MAX_PHONE_TITLE_CHARS {
        return full;
    }
    let fixed = head.chars().count() + 3;
    if fixed >= MAX_PHONE_TITLE_CHARS {
        return truncate_notification_field(&head, MAX_PHONE_TITLE_CHARS);
    }
    let available = MAX_PHONE_TITLE_CHARS - fixed;
    let cwd = truncate_notification_field(cwd_name, available);
    format!("{head} ({cwd})")
}

pub(super) fn format_finish_phone_notification(
    label: &str,
    status: &str,
    cwd_name: &str,
    job_id: &str,
    elapsed_secs: u64,
    exit_code: Option<i32>,
    failure: Option<(Option<&str>, FailureClassification)>,
) -> (String, String) {
    let (tag, failure_detail) = match failure {
        Some((model, cls)) => (
            Some(cls.category.tag()),
            Some((model.unwrap_or("unknown"), cls.safe_detail())),
        ),
        None => (None, None),
    };
    let title = format_phone_title(label, status, tag, cwd_name);
    let exit_part = exit_code.map(|c| format!(" exit={c}")).unwrap_or_default();
    let mut body = format!("{job_id} | {elapsed_secs}s{exit_part}");
    if let Some((model, detail)) = failure_detail {
        body.push_str(&format!(" | model={model} detail={detail}"));
    }
    (title, body)
}

pub const AGY_ALLOWED_MODELS_SUMMARY: &[&str] = &[
    "gemini-4-neon-{low,medium,high,xhigh}",
    "gemini-4-carbon-{low,medium,high,xhigh}",
    "claude-opus-5-5-high",
    "claude-sonnet-5-5-*",
];

fn is_allowed_gemini_tier(suffix: &str) -> bool {
    matches!(suffix, "low" | "medium" | "high" | "xhigh")
}

pub fn validate_agy_model(raw: &str) -> Result<String, String> {
    let model = raw.trim();
    if model.is_empty() || model.len() > 80 {
        return Err("model must be 1..=80 characters".to_string());
    }
    let allowed = model == DEFAULT_AGY_MODEL
        || model
            .strip_prefix("gemini-4-neon-")
            .is_some_and(is_allowed_gemini_tier)
        || model
            .strip_prefix("gemini-4-carbon-")
            .is_some_and(is_allowed_gemini_tier)
        || model == "claude-opus-5-5-high"
        || model
            .strip_prefix("claude-sonnet-5-5-")
            .is_some_and(|suffix| {
                !suffix.is_empty()
                    && suffix
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-')
            });
    if !allowed {
        return Err(format!(
            "model '{model}' is not in AGY allowlist (allowed: gemini-4-neon-{{low,medium,high,xhigh}}, gemini-4-carbon-{{low,medium,high,xhigh}}, claude-opus-5-5-high, claude-sonnet-5-5-*)"
        ));
    }
    Ok(model.to_string())
}

#[cfg(test)]
pub fn validate_dsh_model(raw: &str) -> Result<(&'static str, &'static str), String> {
    let model = raw.trim();
    if model.is_empty() || model.len() > 120 {
        return Err("model must be 1..=120 characters".to_string());
    }
    let Some(matched) = ALLOWED_DSH_MODELS.iter().copied().find(|m| *m == model) else {
        return Err(format!(
            "model '{model}' is not in DSH allowlist (allowed: {})",
            ALLOWED_DSH_MODELS.join(", ")
        ));
    };
    matched
        .split_once('/')
        .ok_or_else(|| format!("invalid DSH model entry: {matched}"))
}

pub struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

pub fn write_dsh_model_patch(provider: &str, model: &str) -> Result<TempFileGuard, String> {
    static PATCH_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = PATCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let path = env::temp_dir().join(format!("pc-bridge-dsh-model-{pid}-{nanos}-{seq}.yml"));

    let entry = json!({
        "id": "agent-default-model",
        "config": {
            "provider": provider,
            "model": model,
        }
    });
    let body = format!("- {entry}\n");

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&path)
        .map_err(|e| format!("failed to create temp DSH patch file: {e}"))?;
    let guard = TempFileGuard { path };
    file.write_all(body.as_bytes())
        .map_err(|e| format!("failed to write temp DSH patch file: {e}"))?;
    Ok(guard)
}

pub(crate) fn resolve_agy_program() -> String {
    if let Some(home) = env::var_os("HOME") {
        let candidate = PathBuf::from(home).join(".gemini/bin/agy");
        if candidate.is_file() {
            return candidate.display().to_string();
        }
    }
    "agy".to_string()
}

// Async DSH job tools (`pc.dsh_run_start`, `pc.dsh_run_status`, `pc.dsh_run_cancel`)
// are exposed as a single cohesive action surface gated by `PC_BRIDGE_ALLOW_ACTIONS`.
// When `allow_actions` is false, all three fail closed with the same contract error.
pub(super) fn require_actions_enabled(config: &Config) -> Result<(), String> {
    if !config.allow_actions {
        return Err("action disabled (Phase 1): set PC_BRIDGE_ALLOW_ACTIONS=true".to_string());
    }
    Ok(())
}

fn format_allowed_roots_hint(allowed_roots: &[PathBuf]) -> String {
    if allowed_roots.is_empty() {
        return "(none)".to_string();
    }
    allowed_roots
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn resolve_dsh_cwd_for_mode(
    args: &Value,
    allowed_roots: &[PathBuf],
    allow_wide_read: bool,
) -> Result<PathBuf, String> {
    let hint = format_allowed_roots_hint(allowed_roots);
    match args.get("cwd").and_then(|v| v.as_str()) {
        Some(raw) if !raw.trim().is_empty() => {
            let resolved =
                crate::security::resolve_readable_path(raw, allowed_roots, allow_wide_read)
                    .map_err(|err| {
                        if err == "access denied: path outside allowed roots" {
                            format!("{err}; pass a cwd inside PC_BRIDGE_ALLOWED_ROOTS ({hint})")
                        } else {
                            err
                        }
                    })?;
            if !resolved.is_dir() {
                return Err("cwd must be a directory".to_string());
            }
            Ok(resolved)
        }
        _ => {
            let resolved =
                crate::security::resolve_readable_path("/tmp", allowed_roots, allow_wide_read)
                    .map_err(|_| {
                        format!(
                            "default cwd '/tmp' is outside allowed roots; pass an explicit cwd inside PC_BRIDGE_ALLOWED_ROOTS ({hint})"
                        )
                    })?;
            if !resolved.is_dir() {
                return Err("cwd must be a directory".to_string());
            }
            Ok(resolved)
        }
    }
}

pub(crate) fn resolve_dsh_cwd(args: &Value, allowed_roots: &[PathBuf]) -> Result<PathBuf, String> {
    resolve_dsh_cwd_for_mode(args, allowed_roots, false)
}

pub const DANGER_FULL_ACCESS_DISABLED_ERROR: &str = "permission_mode 'danger-full-access' is disabled (set PC_BRIDGE_ALLOW_DANGER_FULL_ACCESS=true to enable)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionMode {
    ReadOnly,
    WorkspaceWrite,
    DangerFullAccess,
}

impl PermissionMode {
    pub const DEFAULT: Self = Self::WorkspaceWrite;
    pub const ALL: &'static [Self] =
        &[Self::ReadOnly, Self::WorkspaceWrite, Self::DangerFullAccess];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::WorkspaceWrite => "workspace-write",
            Self::DangerFullAccess => "danger-full-access",
        }
    }

    pub fn allowed_names(policy: DangerFullAccessPolicy) -> Vec<&'static str> {
        Self::ALL
            .iter()
            .copied()
            .filter(|mode| !matches!(mode, Self::DangerFullAccess) || policy.is_allowed())
            .map(Self::as_str)
            .collect()
    }

    pub fn invalid_mode_error() -> String {
        let names = Self::ALL
            .iter()
            .map(|m| m.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        format!("permission_mode must be one of: {names}")
    }

    pub fn parse(raw: &str, policy: DangerFullAccessPolicy) -> Result<Self, String> {
        match raw {
            "read-only" => Ok(Self::ReadOnly),
            "workspace-write" => Ok(Self::WorkspaceWrite),
            "danger-full-access" => {
                if policy.is_allowed() {
                    Ok(Self::DangerFullAccess)
                } else {
                    Err(DANGER_FULL_ACCESS_DISABLED_ERROR.to_string())
                }
            }
            _ => Err(Self::invalid_mode_error()),
        }
    }
}

pub(super) fn validate_permission_mode(
    raw: &str,
    policy: DangerFullAccessPolicy,
) -> Result<&'static str, String> {
    PermissionMode::parse(raw, policy).map(PermissionMode::as_str)
}

pub(super) fn parse_dsh_timeout_secs(args: &Value, max_timeout_secs: u64) -> Result<u64, String> {
    match args.get("timeout_secs") {
        None | Some(Value::Null) => Ok(max_timeout_secs),
        Some(v) => {
            let raw = if let Some(n) = v.as_u64() {
                n
            } else if let Some(n) = v.as_i64() {
                if n < 0 {
                    return Err("timeout_secs must be >= 0".to_string());
                }
                n as u64
            } else {
                return Err("timeout_secs must be an integer".to_string());
            };
            if raw == 0 {
                return Ok(0);
            }
            if max_timeout_secs == 0 {
                Ok(raw.max(MIN_TIMEOUT_SECS))
            } else {
                Ok(raw.clamp(MIN_TIMEOUT_SECS, max_timeout_secs))
            }
        }
    }
}

pub(super) fn parse_tail_bytes(args: &Value) -> Result<usize, String> {
    match args.get("tail_bytes") {
        None | Some(Value::Null) => Ok(DEFAULT_TAIL_BYTES),
        Some(v) => {
            let raw = if let Some(n) = v.as_u64() {
                n
            } else if let Some(n) = v.as_i64() {
                n.max(0) as u64
            } else {
                return Err("tail_bytes must be an integer".to_string());
            };
            Ok(raw.clamp(MIN_TAIL_BYTES as u64, MAX_TAIL_BYTES as u64) as usize)
        }
    }
}

const FAIL_FAST_LINE_MAX_BYTES: usize = 8 * 1024;

pub(super) struct FailFastLineScanner {
    buf: Vec<u8>,
    oversized: bool,
    triggered: bool,
}

impl FailFastLineScanner {
    pub(super) fn new() -> Self {
        Self {
            buf: Vec::new(),
            oversized: false,
            triggered: false,
        }
    }

    pub(super) fn push(&mut self, chunk: &[u8]) -> bool {
        if self.triggered {
            return true;
        }
        for &b in chunk {
            if b == b'\n' {
                if !self.oversized {
                    self.check_buf();
                    if self.triggered {
                        self.buf.clear();
                        return true;
                    }
                }
                self.buf.clear();
                self.oversized = false;
            } else if !self.oversized {
                if self.buf.len() < FAIL_FAST_LINE_MAX_BYTES {
                    self.buf.push(b);
                } else {
                    self.buf.clear();
                    self.oversized = true;
                }
            }
        }
        self.triggered
    }

    pub(super) fn finish(&mut self) -> bool {
        if !self.triggered && !self.oversized && !self.buf.is_empty() {
            self.check_buf();
        }
        self.buf.clear();
        self.oversized = false;
        self.triggered
    }

    fn check_buf(&mut self) {
        let line = String::from_utf8_lossy(&self.buf);
        if is_fail_fast_stderr_line(&line) {
            self.triggered = true;
        }
    }
}

pub(super) fn is_fail_fast_stderr_line(line: &str) -> bool {
    matches!(
        crate::dsh_models::classify_dsh_failure(line),
        Some(cls) if cls.category == crate::dsh_models::FailureCategory::BillingRequired
    )
}

pub(super) fn read_stream_into(mut reader: impl Read, target: Arc<Mutex<StreamBuf>>) {
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if let Ok(mut buf) = target.lock() {
                    buf.append_capped(&chunk[..n], MAX_JOB_OUTPUT_BYTES);
                }
            }
            Err(_) => break,
        }
    }
}

pub(super) fn read_stderr_into_with_fail_fast(
    mut reader: impl Read,
    target: Arc<Mutex<StreamBuf>>,
    fail_fast: Option<Arc<AtomicBool>>,
) {
    let mut chunk = [0u8; 4096];
    let mut scanner = fail_fast.as_ref().map(|_| FailFastLineScanner::new());
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => {
                if let (Some(flag), Some(sc)) = (&fail_fast, scanner.as_mut())
                    && sc.finish()
                {
                    flag.store(true, Ordering::Release);
                }
                break;
            }
            Ok(n) => {
                if let Ok(mut buf) = target.lock() {
                    buf.append_capped(&chunk[..n], MAX_JOB_OUTPUT_BYTES);
                }
                if let (Some(flag), Some(sc)) = (&fail_fast, scanner.as_mut())
                    && sc.push(&chunk[..n])
                {
                    flag.store(true, Ordering::Release);
                }
            }
            Err(_) => break,
        }
    }
}

// Joins a pipe-reader thread only if its completion signal arrives before the
// deadline. A grandchild that inherited the pipe end must not keep the job
// (or its caller) waiting forever, so an unfinished thread is detached.
fn join_stream_bounded(
    handle: thread::JoinHandle<()>,
    done: mpsc::Receiver<()>,
    deadline: Instant,
) {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if done.recv_timeout(remaining).is_ok() {
        let _ = handle.join();
    }
}

pub(super) fn email_target_with_stdout_fallback(
    prompt_repo: Option<String>,
    prompt_pr: Option<String>,
    stdout_tail: &str,
) -> (Option<String>, Option<String>) {
    if prompt_pr.is_some() {
        return (prompt_repo, prompt_pr);
    }
    let (stdout_repo, stdout_pr) =
        crate::dsh_jobs::email_notify::extract_repo_and_pr_from_text(stdout_tail);
    (prompt_repo.or(stdout_repo), stdout_pr)
}

fn cleanup_spawned_child(child: &mut Child, scope_unit: Option<&str>) {
    let _ = terminate_child_group(child);
    if let Some(unit) = scope_unit {
        let _ = super::scope::stop_scope_unit(unit);
    }
}

pub(super) fn build_node_options() -> Option<String> {
    let current = env::var("NODE_OPTIONS").unwrap_or_default();
    if current.contains("--dns-result-order=") {
        return None;
    }
    if current.trim().is_empty() {
        Some("--dns-result-order=ipv6first".to_string())
    } else {
        Some(format!("{current} --dns-result-order=ipv6first"))
    }
}

pub(super) fn prompt_summary_from_stdin(data: &[u8]) -> String {
    String::from_utf8_lossy(data)
        .lines()
        .find(|line| !line.trim().is_empty())
        .map(|line| line.trim().chars().take(120).collect())
        .unwrap_or_default()
}

pub(super) fn add_dirs_from_args(args: &[String]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--add-dir"
            && let Some(dir) = iter.next()
        {
            out.push(PathBuf::from(dir));
        }
    }
    out
}

#[cfg(test)]
pub(super) fn spawn_job_in_registry(
    registry: &Mutex<JobRegistry>,
    spec: SpawnSpec,
    max_concurrent_jobs: usize,
) -> Result<Arc<JobRecord>, String> {
    spawn_job_in_registry_with_meta(registry, spec, max_concurrent_jobs, "dsh", None, None)
}

#[cfg(test)]
pub(super) fn spawn_job_in_registry_with_meta(
    registry: &Mutex<JobRegistry>,
    spec: SpawnSpec,
    max_concurrent_jobs: usize,
    job_prefix: &'static str,
    prompt_summary_override: Option<String>,
    lease_ref_override: Option<String>,
) -> Result<Arc<JobRecord>, String> {
    spawn_job_in_registry_full(
        registry,
        spec,
        max_concurrent_jobs,
        job_prefix,
        prompt_summary_override,
        lease_ref_override,
        None,
        None,
        None,
        None,
    )
}

pub(super) fn spawn_agy_consult_job(
    registry: &Mutex<JobRegistry>,
    spec: SpawnSpec,
    max_concurrent_jobs: usize,
    borrow_lease_holder: String,
    lease_ref: String,
) -> Result<Arc<JobRecord>, String> {
    spawn_job_in_registry_full(
        registry,
        spec,
        max_concurrent_jobs,
        "agy",
        None,
        Some(lease_ref),
        None,
        None,
        None,
        Some(borrow_lease_holder),
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_job_in_registry_full(
    registry: &Mutex<JobRegistry>,
    spec: SpawnSpec,
    max_concurrent_jobs: usize,
    job_prefix: &'static str,
    prompt_summary_override: Option<String>,
    lease_ref_override: Option<String>,
    temp_patch: Option<TempFileGuard>,
    model_health: Option<ModelHealthHook>,
    agy_consult: Option<(String, String)>,
    borrowed_lease_holder: Option<String>,
) -> Result<Arc<JobRecord>, String> {
    spawn_job_in_registry_with_salvage(
        registry,
        spec,
        max_concurrent_jobs,
        job_prefix,
        prompt_summary_override,
        lease_ref_override,
        temp_patch,
        model_health,
        agy_consult,
        borrowed_lease_holder,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_job_in_registry_with_salvage(
    registry: &Mutex<JobRegistry>,
    spec: SpawnSpec,
    max_concurrent_jobs: usize,
    job_prefix: &'static str,
    prompt_summary_override: Option<String>,
    lease_ref_override: Option<String>,
    temp_patch: Option<TempFileGuard>,
    model_health: Option<ModelHealthHook>,
    agy_consult: Option<(String, String)>,
    borrowed_lease_holder: Option<String>,
    salvage_plan: Option<super::salvage::JobSalvagePlan>,
) -> Result<Arc<JobRecord>, String> {
    spawn_job_in_registry_with_peer_and_salvage(
        registry,
        super::registry::sibling_registry_for(registry),
        spec,
        max_concurrent_jobs,
        job_prefix,
        prompt_summary_override,
        lease_ref_override,
        temp_patch,
        model_health,
        agy_consult,
        borrowed_lease_holder,
        salvage_plan,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_job_in_registry_with_peer(
    registry: &Mutex<JobRegistry>,
    peer_registry: Option<&Mutex<JobRegistry>>,
    spec: SpawnSpec,
    max_concurrent_jobs: usize,
    job_prefix: &'static str,
    prompt_summary_override: Option<String>,
    lease_ref_override: Option<String>,
    temp_patch: Option<TempFileGuard>,
    model_health: Option<ModelHealthHook>,
    agy_consult: Option<(String, String)>,
    borrowed_lease_holder: Option<String>,
) -> Result<Arc<JobRecord>, String> {
    spawn_job_in_registry_with_peer_and_salvage(
        registry,
        peer_registry,
        spec,
        max_concurrent_jobs,
        job_prefix,
        prompt_summary_override,
        lease_ref_override,
        temp_patch,
        model_health,
        agy_consult,
        borrowed_lease_holder,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_job_in_registry_with_peer_and_salvage(
    registry: &Mutex<JobRegistry>,
    peer_registry: Option<&Mutex<JobRegistry>>,
    spec: SpawnSpec,
    max_concurrent_jobs: usize,
    job_prefix: &'static str,
    prompt_summary_override: Option<String>,
    lease_ref_override: Option<String>,
    temp_patch: Option<TempFileGuard>,
    model_health: Option<ModelHealthHook>,
    agy_consult: Option<(String, String)>,
    borrowed_lease_holder: Option<String>,
    salvage_plan: Option<super::salvage::JobSalvagePlan>,
) -> Result<Arc<JobRecord>, String> {
    // Phase 1 (short lock): reserve a slot, then release the registry lock
    // before spawning so a slow spawn/stdin write cannot block other jobs.
    // The reservation guard frees the slot on any early return (RAII).
    let record_add_dirs = if job_prefix == "dsh" {
        add_dirs_from_args(&spec.args)
    } else {
        Vec::new()
    };
    let mut write_paths = Vec::new();
    if is_write_permission_mode(&spec.permission_mode) {
        let canon_cwd = std::fs::canonicalize(&spec.cwd).unwrap_or_else(|_| spec.cwd.clone());
        write_paths.push(canon_cwd);
        for dir in &record_add_dirs {
            let canon_dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
            if !write_paths.iter().any(|existing| existing == &canon_dir) {
                write_paths.push(canon_dir);
            }
        }
    }
    let mut reservation = super::registry::reserve_slot_with_peer(
        registry,
        peer_registry,
        max_concurrent_jobs,
        &write_paths,
        borrowed_lease_holder.as_deref(),
    )?;
    let job_id = next_job_id_with_prefix(job_prefix);
    let mut auto_leases: Vec<AutoLeaseGuard> = Vec::new();
    let mut lease_resource_key: Option<String> = None;
    if !write_paths.is_empty()
        && let Some(ref cfg) = spec.lease_config
    {
        if let Some(parent_holder) = borrowed_lease_holder.as_deref() {
            let mut seen_keys = Vec::new();
            for dir in &write_paths {
                for (key, _) in crate::claims::workspace_lease_targets(dir) {
                    if seen_keys.iter().any(|existing| existing == &key) {
                        continue;
                    }
                    seen_keys.push(key.clone());
                    let held = crate::claims::auto_lease_held_by(cfg, &key, parent_holder)
                        .map_err(|e| format!("failed to verify parent workspace lease: {e}"))?;
                    if !held {
                        return Err(format!(
                            "parent workspace lease is no longer held for '{key}'; refusing agy consult"
                        ));
                    }
                    if lease_resource_key.is_none() {
                        lease_resource_key = Some(key);
                    }
                }
            }
        } else {
            let holder = format!("{job_prefix}:{job_id}");
            let reference = lease_ref_override
                .unwrap_or_else(|| format!("{job_prefix}_run_start ({})", spec.permission_mode));
            let ttl = if spec.timeout_secs == 0 {
                crate::claims::MAX_TTL_SECS
            } else {
                spec.timeout_secs
                    .saturating_add(60)
                    .min(crate::claims::MAX_TTL_SECS)
            };
            let mut seen_keys = Vec::new();
            for dir in &write_paths {
                for (key, ancestors) in crate::claims::workspace_lease_targets(dir) {
                    if seen_keys.iter().any(|existing| existing == &key) {
                        continue;
                    }
                    seen_keys.push(key.clone());
                    let acquired = crate::claims::acquire_auto_lease_with_ancestors(
                        cfg, &key, &ancestors, &holder, ttl, &reference,
                    )?;
                    if !acquired {
                        return Err(format!(
                            "failed to acquire workspace auto-lease for '{key}'"
                        ));
                    }
                    if lease_resource_key.is_none() {
                        lease_resource_key = Some(key.clone());
                    }
                    auto_leases.push(AutoLeaseGuard {
                        config: cfg.clone(),
                        resource_key: key,
                        holder: holder.clone(),
                        active: true,
                        renew_failures: 0,
                    });
                }
            }
        }
    }

    let isolated_wt_guard = if let Some(plan) = salvage_plan.as_ref()
        && plan.isolate_worktree
    {
        let (protected_worktrees, protected_job_ids) =
            super::registry::collect_active_worktree_guards(registry, peer_registry);
        Some(super::salvage::IsolatedWorktreeGuard::new(
            super::salvage::create_isolated_worktree_with_active(
                &spec.cwd,
                &job_id,
                &plan.redact_config.allowed_roots,
                &protected_worktrees,
                &protected_job_ids,
            )?,
        ))
    } else {
        None
    };
    let effective_cwd = isolated_wt_guard
        .as_ref()
        .and_then(|g| g.worktree_path())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| spec.cwd.clone());

    // Phase 2 (no registry lock held): build and spawn the child. On Unix
    // process_group(0) gives the child its own process group (pgid == pid).
    // When available, DSH runs inside a transient systemd user scope for Phase 1
    // memory isolation; `--scope` stays in the client's namespaces, so PrivateTmp
    // temp patch / consult auth files remain visible to the child.
    let scoped_command = if super::scope::applies_to_job(job_prefix, &spec.program) {
        super::scope::ScopeConfig::from_env().map(|config| {
            super::scope::build_scoped_command(&config, &job_id, &spec.program, &spec.args)
        })
    } else {
        None
    };
    let scope_unit = scoped_command
        .as_ref()
        .map(|scoped| scoped.unit_name.clone());
    let mut cmd = match &scoped_command {
        Some(scoped) => {
            let mut cmd = scrubbed_command(&scoped.program);
            cmd.args(&scoped.args);
            cmd
        }
        None => {
            let mut cmd = scrubbed_command(&spec.program);
            cmd.args(&spec.args);
            cmd
        }
    };
    cmd.current_dir(&effective_cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // INVARIANT: agy children must never receive consult relay credentials so
    // they cannot recursively call back into /internal/agy-consult.
    cmd.env_remove("PC_BRIDGE_AGY_CONSULT_URL")
        .env_remove("PC_BRIDGE_AGY_CONSULT_TOKEN")
        .env_remove("PC_BRIDGE_AGY_CONSULT_AUTH_FILE");
    #[cfg(unix)]
    cmd.process_group(0);
    if spec.set_node_options
        && let Some(node_opts) = build_node_options()
    {
        cmd.env("NODE_OPTIONS", node_opts);
    }
    let (consult_token, consult_auth_file) = if is_write_permission_mode(&spec.permission_mode)
        && let Some((url, token)) = agy_consult
    {
        let auth_file = match super::agy_consult::ConsultAuthFileGuard::create(&job_id, &token) {
            Ok(guard) => {
                cmd.env("PC_BRIDGE_AGY_CONSULT_AUTH_FILE", guard.path());
                Some(guard)
            }
            Err(e) => {
                eprintln!(
                    "WARN: pc-bridge-mcp {job_prefix} job {job_id} failed to create consult auth file: {e}"
                );
                None
            }
        };
        cmd.env("PC_BRIDGE_AGY_CONSULT_URL", url)
            .env("PC_BRIDGE_AGY_CONSULT_TOKEN", &token);
        (Some(token), auth_file)
    } else {
        (None, None)
    };

    let started_at = Instant::now();
    let started_at_unix_secs = current_unix_secs();
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            return Err(format!("failed to spawn {}: {e}", spec.program));
        }
    };

    if let Some(mut stdin) = child.stdin.take()
        && let Err(e) = stdin.write_all(&spec.stdin_data)
    {
        eprintln!("WARN: pc-bridge-mcp {job_prefix} job {job_id} stdin write error: {e}");
    }

    let stdout_pipe = match child.stdout.take() {
        Some(pipe) => pipe,
        None => {
            cleanup_spawned_child(&mut child, scope_unit.as_deref());
            return Err(format!("{}: stdout unavailable", spec.program));
        }
    };
    let stderr_pipe = match child.stderr.take() {
        Some(pipe) => pipe,
        None => {
            cleanup_spawned_child(&mut child, scope_unit.as_deref());
            return Err(format!("{}: stderr unavailable", spec.program));
        }
    };

    let state = Arc::new(Mutex::new(JobState {
        status: JobStatus::Running,
        exit_code: None,
        finished_elapsed_secs: None,
        error: None,
        failure_category: None,
        failure_detail: None,
        lease_warning: None,
        salvage: None,
    }));
    let stdout = Arc::new(Mutex::new(StreamBuf::new()));
    let stderr = Arc::new(Mutex::new(StreamBuf::new()));
    let cancel_requested = Arc::new(AtomicBool::new(false));
    let cleanup_done = Arc::new(AtomicBool::new(false));

    let record_prompt_summary =
        prompt_summary_override.unwrap_or_else(|| prompt_summary_from_stdin(&spec.stdin_data));
    let is_write_job = is_write_permission_mode(&spec.permission_mode);
    let hop_count = salvage_plan.as_ref().map(|p| p.hop_count).unwrap_or(0);
    let salvage_cwd = effective_cwd.clone();
    let record = Arc::new(JobRecord {
        id: job_id.clone(),
        harness: job_prefix,
        scope_unit: scope_unit.clone(),
        cwd: effective_cwd,
        permission_mode: spec.permission_mode,
        timeout_secs: spec.timeout_secs,
        hop_count,
        lease_resource_key,
        add_dirs: record_add_dirs,
        prompt_summary: record_prompt_summary,
        started_at,
        started_at_unix_secs,
        state: Arc::clone(&state),
        stdout: Arc::clone(&stdout),
        stderr: Arc::clone(&stderr),
        cancel_requested: Arc::clone(&cancel_requested),
        cleanup_done: Arc::clone(&cleanup_done),
        agy_consult: Arc::new(Mutex::new(super::agy_consult::AgyConsultState::with_token(
            consult_token,
        ))),
    });
    let email_stdout = Arc::clone(&stdout);

    // Phase 3 (short lock): publish the job and convert the reservation in
    // the same critical section so the slot is never lost or double-counted.
    // If shutdown started during Phase 2, abort and terminate the child group.
    if let Err(e) = publish_job_in_registry(registry, &record, &mut reservation, &mut child) {
        cleanup_spawned_child(&mut child, scope_unit.as_deref());
        return Err(e);
    }
    let isolated_wt = isolated_wt_guard.and_then(super::salvage::IsolatedWorktreeGuard::into_inner);
    if let Some(unit) = scope_unit.as_deref() {
        eprintln!(
            "INFO: pc-bridge-mcp {job_prefix} job {} started (cwd={}, mode={}, timeout={}s, scope_unit={unit})",
            record.id,
            record.cwd.display(),
            record.permission_mode,
            record.timeout_secs
        );
    } else {
        eprintln!(
            "INFO: pc-bridge-mcp {job_prefix} job {} started (cwd={}, mode={}, timeout={}s)",
            record.id,
            record.cwd.display(),
            record.permission_mode,
            record.timeout_secs
        );
    }

    let (tx_out_done, rx_out_done) = mpsc::channel();
    let t_out = thread::spawn(move || {
        read_stream_into(stdout_pipe, stdout);
        let _ = tx_out_done.send(());
    });
    let fail_fast_triggered = model_health
        .is_some()
        .then(|| Arc::new(AtomicBool::new(false)));
    let fail_fast_for_err = fail_fast_triggered.clone();
    let (tx_err_done, rx_err_done) = mpsc::channel();
    let t_err = thread::spawn(move || {
        read_stderr_into_with_fail_fast(stderr_pipe, stderr, fail_fast_for_err);
        let _ = tx_err_done.send(());
    });

    let health_stderr = Arc::clone(&record.stderr);
    let notify_config = spec.notify_config;
    let notify_job_id = record.id.clone();
    let email_notify = spec.email_notify;
    let email_job_id = record.id.clone();
    let email_summary = record.prompt_summary.clone();
    let (email_target_repo, email_target_pr) = if email_notify.is_some() {
        crate::dsh_jobs::email_notify::extract_repo_and_pr_from_text(&String::from_utf8_lossy(
            &spec.stdin_data,
        ))
    } else {
        (None, None)
    };
    let email_guard = crate::dsh_jobs::email_notify::EmailOnceGuard::new();
    let notify_cwd_name = record
        .cwd
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "workspace".to_string());
    let timeout = (spec.timeout_secs > 0).then(|| Duration::from_secs(spec.timeout_secs));
    thread::spawn(move || {
        let mut last_lease_renew = Instant::now();
        let mut next_lease_renew_interval = AUTO_LEASE_RENEW_INTERVAL;
        let (final_status, exit_code, err_msg) = loop {
            if cancel_requested.load(Ordering::Relaxed) {
                terminate_child_group(&mut child);
                break (JobStatus::Cancelled, None, None);
            }
            match child.try_wait() {
                Ok(Some(st)) => {
                    let code = st.code().unwrap_or(-1);
                    let status = if code == 0 {
                        JobStatus::Completed
                    } else {
                        JobStatus::Failed
                    };
                    break (status, Some(code), None);
                }
                Ok(None) => {
                    if fail_fast_triggered
                        .as_ref()
                        .is_some_and(|flag| flag.load(Ordering::Acquire))
                    {
                        eprintln!(
                            "INFO: pc-bridge-mcp {job_prefix} job {job_id} fail-fast triggered on billing_required stderr"
                        );
                        terminate_child_group(&mut child);
                        break (
                            JobStatus::Failed,
                            None,
                            Some(format!(
                                "{job_prefix} aborted early (fail-fast): billing_required"
                            )),
                        );
                    }
                    if let Some(limit) = timeout
                        && started_at.elapsed() >= limit
                    {
                        cancel_requested.store(true, Ordering::Relaxed);
                        terminate_child_group(&mut child);
                        break (
                            JobStatus::TimedOut,
                            None,
                            Some(format!("{job_prefix} timed out after {}s", limit.as_secs())),
                        );
                    }
                    if !auto_leases.is_empty()
                        && (spec.timeout_secs == 0
                            || spec.timeout_secs > crate::claims::MAX_TTL_SECS.saturating_sub(60))
                        && last_lease_renew.elapsed() >= next_lease_renew_interval
                    {
                        let outcome = renew_auto_leases_detailed(&mut auto_leases, &job_id);
                        if let Ok(mut st) = state.lock() {
                            st.lease_warning = outcome.warning_message();
                        }
                        next_lease_renew_interval = outcome.next_interval();
                        last_lease_renew = Instant::now();
                    }
                    thread::sleep(Duration::from_millis(100));
                }
                Err(e) => {
                    terminate_child_group(&mut child);
                    break (
                        JobStatus::Failed,
                        None,
                        Some(format!("wait failed for {job_prefix}: {e}")),
                    );
                }
            }
        };

        // Reap the child process group and stop any transient systemd scope
        // before releasing workspace auto-leases, then mark the job terminal.
        // This establishes a strict happens-before guarantee while keeping
        // leases held when the child could not be confirmed reaped.
        let reaped = terminate_child_group(&mut child);
        let scope_reaped = match scope_unit.as_deref() {
            Some(unit) => super::scope::stop_scope_unit(unit),
            None => true,
        };
        drop(temp_patch);
        drop(consult_auth_file);

        let (salvage_summary, email_salvage) = super::salvage::finalize_job_salvage(
            final_status,
            is_write_job,
            &salvage_cwd,
            &job_id,
            salvage_plan.as_ref(),
            isolated_wt.as_ref(),
            reaped && scope_reaped,
        );

        let update_state = |salvage: Option<super::salvage::SalvageSummary>| {
            let elapsed = started_at.elapsed().as_secs();
            if let Ok(mut st) = state.lock() {
                st.status = final_status;
                st.exit_code = exit_code;
                st.finished_elapsed_secs = Some(elapsed);
                st.error = err_msg;
                st.salvage = salvage;
            }
            eprintln!(
                "INFO: pc-bridge-mcp {job_prefix} job {job_id} finished (status={}, exit_code={exit_code:?}, elapsed={elapsed}s)",
                final_status.as_str()
            );
        };

        if reaped && scope_reaped {
            for mut lease in auto_leases {
                lease.release();
            }
        } else {
            eprintln!(
                "WARN: pc-bridge-mcp {job_prefix} job {job_id} cleanup incomplete (reaped={reaped}, scope_reaped={scope_reaped}); keeping workspace auto-leases held until TTL"
            );
            for mut lease in auto_leases {
                lease.abandon();
            }
        }

        // Mark the job terminal (with salvage populated atomically) strictly
        // after releasing workspace auto-leases so callers never observe
        // terminal status while leases are still held.
        update_state(salvage_summary);

        // The job owns its process group, so once the leader has exited for
        // any terminal status, any remaining member is an orphan that may
        // still hold the pipe ends. Join the readers with a deadline instead
        // of joining them unboundedly.
        let deadline = Instant::now() + PIPE_REAP_GRACE;
        join_stream_bounded(t_out, rx_out_done, deadline);
        join_stream_bounded(t_err, rx_err_done, deadline);

        let (failure_classification, outcome_model_id) = if let Some(mut hook) = model_health {
            let succeeded = final_status == JobStatus::Completed && exit_code == Some(0);
            let mut trusted_error_output = String::new();
            if !succeeded && let Ok(err_buf) = health_stderr.lock() {
                trusted_error_output.push_str(&String::from_utf8_lossy(&err_buf.bytes));
            }
            let was_probe = hook.probe_guard.is_some();
            if let Some(ref mut g) = hook.probe_guard {
                g.disarm();
            }
            let safe_stderr = redact_secrets(&trusted_error_output, &hook.redact_config);
            let cls = crate::dsh_models::record_outcome(
                &hook.health_path,
                &hook.model_id,
                succeeded,
                &safe_stderr,
                was_probe,
                crate::dsh_models::current_unix_secs(),
            );
            if let Some(cls) = cls {
                if let Ok(mut st) = state.lock() {
                    st.failure_category = Some(cls.category.as_str().to_string());
                    st.failure_detail = Some(cls.safe_detail());
                }
                eprintln!(
                    "INFO: pc-bridge-mcp {job_prefix} job {job_id} failure classified (category={}, detail={})",
                    cls.category.as_str(),
                    cls.safe_detail()
                );
            }
            (cls, Some(hook.model_id))
        } else {
            (None, None)
        };

        cleanup_done.store(true, Ordering::Release);

        if let Some(cfg) = notify_config {
            let elapsed = started_at.elapsed().as_secs();
            let label = job_prefix.to_ascii_uppercase();
            let failure = failure_classification.map(|cls| (outcome_model_id.as_deref(), cls));
            let (title, body) = format_finish_phone_notification(
                &label,
                final_status.as_str(),
                &notify_cwd_name,
                &notify_job_id,
                elapsed,
                exit_code,
                failure,
            );
            thread::spawn(move || {
                if let Err(e) = crate::tools::send_phone_notification(&cfg, &title, &body) {
                    eprintln!("WARN: pc-bridge-mcp finish notify failed for {notify_job_id}: {e}");
                }
            });
        }

        if let Some(email_cfg) = email_notify {
            let (email_target_repo, email_target_pr) = if email_target_pr.is_none() {
                let stdout_tail = email_stdout
                    .lock()
                    .map(|buf| buf.tail_utf8(MAX_JOB_OUTPUT_BYTES).0)
                    .unwrap_or_default();
                email_target_with_stdout_fallback(email_target_repo, email_target_pr, &stdout_tail)
            } else {
                (email_target_repo, email_target_pr)
            };
            let fields = crate::dsh_jobs::email_notify::DoneEmailFields {
                harness: job_prefix.to_string(),
                status: final_status.as_str().to_string(),
                job_id: email_job_id,
                exit_code,
                repo: email_target_repo.unwrap_or(notify_cwd_name),
                pr: email_target_pr,
                summary: email_summary,
                failure: failure_classification.map(|classification| {
                    crate::dsh_jobs::email_notify::DoneFailureMeta {
                        model: outcome_model_id
                            .clone()
                            .unwrap_or_else(|| "unknown".to_string()),
                        classification,
                    }
                }),
                salvage: email_salvage,
            };
            let _ = crate::dsh_jobs::email_notify::notify_job_done_once(
                &email_cfg,
                &email_guard,
                &fields,
            );
        }
    });

    Ok(record)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LeaseRenewOutcome {
    pub(super) renewed: u64,
    pub(super) not_held: u64,
    pub(super) store_errors: u64,
    pub(super) max_consecutive_failures: u64,
}

impl LeaseRenewOutcome {
    pub(super) fn failed(self) -> u64 {
        self.not_held + self.store_errors
    }

    pub(super) fn next_interval(self) -> Duration {
        if self.failed() > 0 {
            AUTO_LEASE_RENEW_RETRY_INTERVAL
        } else {
            AUTO_LEASE_RENEW_INTERVAL
        }
    }

    pub(super) fn warning_message(self) -> Option<String> {
        if self.not_held > 0 {
            Some(format!(
                "workspace auto-lease no longer held (not_held={}, consecutive_failures={})",
                self.not_held, self.max_consecutive_failures
            ))
        } else if self.store_errors > 0 {
            Some(format!(
                "workspace auto-lease renewal store error (store_errors={}, consecutive_failures={})",
                self.store_errors, self.max_consecutive_failures
            ))
        } else {
            None
        }
    }
}

pub(super) fn renew_auto_leases_detailed(
    leases: &mut [AutoLeaseGuard],
    job_id: &str,
) -> LeaseRenewOutcome {
    let mut outcome = LeaseRenewOutcome {
        renewed: 0,
        not_held: 0,
        store_errors: 0,
        max_consecutive_failures: 0,
    };
    for lease in leases.iter_mut() {
        match crate::claims::renew_auto_lease(
            &lease.config,
            &lease.resource_key,
            &lease.holder,
            crate::claims::MAX_TTL_SECS,
        ) {
            Ok(true) => {
                if lease.renew_failures > 0 {
                    eprintln!(
                        "INFO: pc-bridge-mcp auto-lease renew recovered (job_id={job_id}, resource={}, holder={}, previous_failures={})",
                        lease.resource_key, lease.holder, lease.renew_failures
                    );
                }
                lease.renew_failures = 0;
                outcome.renewed += 1;
            }
            Ok(false) => {
                outcome.not_held += 1;
                lease.renew_failures = lease.renew_failures.saturating_add(1);
                outcome.max_consecutive_failures =
                    outcome.max_consecutive_failures.max(lease.renew_failures);
                eprintln!(
                    "WARN: pc-bridge-mcp auto-lease renew failed (reason=lease_not_held, job_id={job_id}, resource={}, holder={}, consecutive_failures={})",
                    lease.resource_key, lease.holder, lease.renew_failures
                );
            }
            Err(e) => {
                outcome.store_errors += 1;
                lease.renew_failures = lease.renew_failures.saturating_add(1);
                outcome.max_consecutive_failures =
                    outcome.max_consecutive_failures.max(lease.renew_failures);
                eprintln!(
                    "WARN: pc-bridge-mcp auto-lease renew failed (reason=store_error, job_id={job_id}, resource={}, holder={}, consecutive_failures={}, error={e})",
                    lease.resource_key, lease.holder, lease.renew_failures
                );
            }
        }
    }
    outcome
}

#[cfg(test)]
pub(super) fn renew_auto_leases_once(leases: &mut [AutoLeaseGuard], job_id: &str) -> u64 {
    renew_auto_leases_detailed(leases, job_id).failed()
}
