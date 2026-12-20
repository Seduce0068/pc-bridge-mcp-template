use crate::security::{
    Config, DangerFullAccessPolicy, redact_known_secrets, redact_secrets, resolve_allowed_path,
    scrubbed_command, trim_incomplete_utf8_tail,
};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::env;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_PROMPT_CHARS: usize = 8000;
const MIN_TIMEOUT_SECS: u64 = 30;
const DEFAULT_TIMEOUT_SECS: u64 = 600;
const MAX_TIMEOUT_SECS: u64 = 1800;
const MAX_ADD_DIRS: usize = 4;
const MAX_RETAINED_JOBS: usize = 32;
const MAX_JOB_OUTPUT_BYTES: usize = 256 * 1024;
const MIN_TAIL_BYTES: usize = 256;
const DEFAULT_TAIL_BYTES: usize = 16 * 1024;
const MAX_TAIL_BYTES: usize = 64 * 1024;
const GROUP_TERM_GRACE: Duration = Duration::from_millis(500);
pub(crate) const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobStatus {
    Running,
    Completed,
    Failed,
    TimedOut,
    Cancelled,
}

impl JobStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::TimedOut => "timed_out",
            Self::Cancelled => "cancelled",
        }
    }

    fn is_terminal(self) -> bool {
        !matches!(self, Self::Running)
    }
}

struct StreamBuf {
    bytes: Vec<u8>,
    truncated: bool,
    total_bytes: u64,
    dropped_bytes: u64,
}

impl StreamBuf {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            truncated: false,
            total_bytes: 0,
            dropped_bytes: 0,
        }
    }

    fn append_capped(&mut self, chunk: &[u8], cap: usize) {
        self.total_bytes += chunk.len() as u64;
        if self.bytes.len() < cap {
            let take = (cap - self.bytes.len()).min(chunk.len());
            self.bytes.extend_from_slice(&chunk[..take]);
            if take < chunk.len() {
                self.truncated = true;
                self.dropped_bytes += (chunk.len() - take) as u64;
            }
        } else if !chunk.is_empty() {
            self.truncated = true;
            self.dropped_bytes += chunk.len() as u64;
        }
    }

    fn tail_utf8(&self, tail_bytes: usize) -> (String, bool) {
        let valid_end = if self.truncated {
            trim_incomplete_utf8_tail(&self.bytes)
        } else {
            &self.bytes
        };
        if valid_end.len() <= tail_bytes {
            return (
                String::from_utf8_lossy(valid_end).into_owned(),
                self.truncated,
            );
        }
        let mut start = valid_end.len() - tail_bytes;
        // Advance past UTF-8 continuation bytes so we never split a multi-byte character.
        while start < valid_end.len() && (valid_end[start] & 0b1100_0000) == 0b1000_0000 {
            start += 1;
        }
        (
            String::from_utf8_lossy(&valid_end[start..]).into_owned(),
            true,
        )
    }
}

struct JobState {
    status: JobStatus,
    exit_code: Option<i32>,
    finished_elapsed_secs: Option<u64>,
    error: Option<String>,
}

struct JobRecord {
    id: String,
    cwd: PathBuf,
    permission_mode: String,
    timeout_secs: u64,
    lease_resource_key: Option<String>,
    add_dirs: Vec<PathBuf>,
    prompt_summary: String,
    started_at: Instant,
    started_at_unix_secs: u64,
    state: Arc<Mutex<JobState>>,
    stdout: Arc<Mutex<StreamBuf>>,
    stderr: Arc<Mutex<StreamBuf>>,
    cancel_requested: Arc<AtomicBool>,
}

impl JobRecord {
    fn elapsed_secs(&self, state: &JobState) -> u64 {
        state
            .finished_elapsed_secs
            .unwrap_or_else(|| self.started_at.elapsed().as_secs())
    }
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn is_write_permission_mode(mode: &str) -> bool {
    mode != PermissionMode::ReadOnly.as_str()
}

struct JobRegistry {
    jobs: VecDeque<Arc<JobRecord>>,
    reserved_slots: usize,
    reserved_write_paths: Vec<PathBuf>,
    shutting_down: bool,
}

impl JobRegistry {
    fn new() -> Self {
        Self {
            jobs: VecDeque::new(),
            reserved_slots: 0,
            reserved_write_paths: Vec::new(),
            shutting_down: false,
        }
    }

    fn find_conflicting_write_job(&self, write_paths: &[PathBuf]) -> Option<String> {
        for job in &self.jobs {
            if !is_write_permission_mode(&job.permission_mode) {
                continue;
            }
            let running = job
                .state
                .lock()
                .map(|s| !s.status.is_terminal())
                .unwrap_or(false);
            if running
                && write_paths.iter().any(|candidate| {
                    paths_overlap(&job.cwd, candidate)
                        || job.add_dirs.iter().any(|dir| paths_overlap(dir, candidate))
                })
            {
                return Some(job.id.clone());
            }
        }
        if self.reserved_write_paths.iter().any(|reserved| {
            write_paths
                .iter()
                .any(|candidate| paths_overlap(reserved, candidate))
        }) {
            return Some("in-flight-spawn".to_string());
        }
        None
    }

    fn remove_reserved_write_paths(&mut self, paths: &[PathBuf]) {
        for path in paths {
            if let Some(idx) = self.reserved_write_paths.iter().position(|p| p == path) {
                self.reserved_write_paths.swap_remove(idx);
            }
        }
    }

    fn running_count(&self) -> usize {
        self.jobs
            .iter()
            .filter(|job| {
                job.state
                    .lock()
                    .map(|s| !s.status.is_terminal())
                    .unwrap_or(false)
            })
            .count()
    }

    fn occupied_slots(&self) -> usize {
        self.reserved_slots + self.running_count()
    }

    fn prune_finished(&mut self) {
        while self.jobs.len() >= MAX_RETAINED_JOBS {
            let remove_idx = self.jobs.iter().position(|job| {
                job.state
                    .lock()
                    .map(|s| s.status.is_terminal())
                    .unwrap_or(true)
            });
            match remove_idx {
                Some(idx) => {
                    self.jobs.remove(idx);
                }
                None => break,
            }
        }
    }

    fn find(&self, job_id: &str) -> Option<Arc<JobRecord>> {
        self.jobs.iter().find(|j| j.id == job_id).cloned()
    }
}

#[cfg(test)]
pub const MAX_CONCURRENT_AGY_JOBS: usize = crate::security::DEFAULT_MAX_CONCURRENT_AGY_JOBS;
pub const DEFAULT_AGY_MODEL: &str = "gemini-4-neon-medium";
#[cfg(test)]
pub const ALLOWED_DSH_MODELS: &[&str] = &[
    "opencode-go/deepseek-v4.1-flash",
    "opencode-go/beam-contributor",
    "opencode-go-responses/iceman-contributor-free",
    "opencode-go-responses/subq-savant-1.4-free",
];
pub const AGY_AUTO_DISABLED_ERROR: &str =
    "pc.agy_run_* is disabled (set PC_BRIDGE_ALLOW_AGY_AUTO=true to enable)";

fn global_registry() -> &'static Mutex<JobRegistry> {
    static REGISTRY: OnceLock<Mutex<JobRegistry>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(JobRegistry::new()))
}

fn agy_registry() -> &'static Mutex<JobRegistry> {
    static REGISTRY: OnceLock<Mutex<JobRegistry>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(JobRegistry::new()))
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
fn next_job_id() -> String {
    next_job_id_with_prefix("dsh")
}

fn next_job_id_with_prefix(prefix: &str) -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let secs = current_unix_secs();
    format!("{prefix}-{secs}-{seq}")
}

pub fn validate_agy_model(raw: &str) -> Result<String, String> {
    let model = raw.trim();
    if model.is_empty() || model.len() > 80 {
        return Err("model must be 1..=80 characters".to_string());
    }
    let allowed = model == DEFAULT_AGY_MODEL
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
            "model '{model}' is not in AGY allowlist (allowed: {DEFAULT_AGY_MODEL}, claude-opus-5-5-high, claude-sonnet-5-5-*)"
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

fn resolve_agy_program() -> String {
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
fn require_actions_enabled(config: &Config) -> Result<(), String> {
    if !config.allow_actions {
        return Err("action disabled (Phase 1): set PC_BRIDGE_ALLOW_ACTIONS=true".to_string());
    }
    Ok(())
}

pub(crate) fn resolve_dsh_cwd(args: &Value, allowed_roots: &[PathBuf]) -> Result<PathBuf, String> {
    match args.get("cwd").and_then(|v| v.as_str()) {
        Some(raw) if !raw.trim().is_empty() => {
            let resolved = resolve_allowed_path(raw, allowed_roots)?;
            if !resolved.is_dir() {
                return Err("cwd must be a directory".to_string());
            }
            Ok(resolved)
        }
        _ => {
            let resolved = resolve_allowed_path("/tmp", allowed_roots).map_err(|_| {
                "default cwd '/tmp' is outside allowed roots; pass an explicit cwd inside PC_BRIDGE_ALLOWED_ROOTS"
                    .to_string()
            })?;
            if !resolved.is_dir() {
                return Err("cwd must be a directory".to_string());
            }
            Ok(resolved)
        }
    }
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

fn validate_permission_mode(
    raw: &str,
    policy: DangerFullAccessPolicy,
) -> Result<&'static str, String> {
    PermissionMode::parse(raw, policy).map(PermissionMode::as_str)
}

fn parse_timeout_secs(args: &Value) -> Result<u64, String> {
    match args.get("timeout_secs") {
        None | Some(Value::Null) => Ok(DEFAULT_TIMEOUT_SECS),
        Some(v) => {
            let raw = if let Some(n) = v.as_u64() {
                n
            } else if let Some(n) = v.as_i64() {
                n.max(0) as u64
            } else {
                return Err("timeout_secs must be an integer".to_string());
            };
            Ok(raw.clamp(MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS))
        }
    }
}

fn parse_tail_bytes(args: &Value) -> Result<usize, String> {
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

fn read_stream_into(mut reader: impl Read, target: Arc<Mutex<StreamBuf>>) {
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

fn build_node_options() -> Option<String> {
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

struct SpawnSpec {
    program: String,
    args: Vec<String>,
    cwd: PathBuf,
    stdin_data: Vec<u8>,
    permission_mode: String,
    timeout_secs: u64,
    set_node_options: bool,
    notify_config: Option<Config>,
    lease_config: Option<Config>,
}

#[derive(Debug)]
struct ModelHealthHook {
    health_path: PathBuf,
    model_id: String,
    probe_guard: Option<crate::dsh_models::ProbeReservationGuard>,
    redact_config: Config,
}

struct AutoLeaseGuard {
    config: Config,
    resource_key: String,
    holder: String,
    active: bool,
}

impl AutoLeaseGuard {
    fn release(&mut self) {
        if self.active {
            crate::claims::release_auto_lease(&self.config, &self.resource_key, &self.holder);
            self.active = false;
        }
    }
}

impl Drop for AutoLeaseGuard {
    fn drop(&mut self) {
        self.release();
    }
}

// INVARIANT: jobs are spawned with process_group(0) on Unix, so the child
// pid is also its process-group id. Signalling `-pgid` therefore reaches the
// leader and every descendant that stayed in the group (grandchildren).
// Descendants that explicitly detach into a new session/group (e.g. `setsid`)
// are outside PGID containment and rely on systemd cgroup cleanup on stop.
// `unsafe` is forbidden in this crate, so group signalling goes through the
// external `kill` utility (procps-ng) instead of libc `killpg`.
#[cfg(unix)]
fn signal_process_group(pgid: i32, signal: &str) -> bool {
    if pgid <= 1 {
        return false;
    }
    for program in ["/bin/kill", "/usr/bin/kill"] {
        match scrubbed_command(program)
            .arg(format!("-{signal}"))
            .arg("--")
            .arg(format!("-{pgid}"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            Ok(status) => return status.success(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                if signal != "0" {
                    eprintln!(
                        "WARN: pc-bridge-mcp failed to invoke {program} -{signal} -- -{pgid}: {e}; falling back to leader-only kill"
                    );
                }
                return false;
            }
        }
    }
    if signal != "0" {
        eprintln!(
            "WARN: pc-bridge-mcp could not find /bin/kill or /usr/bin/kill for -{signal} -- -{pgid}; falling back to leader-only kill"
        );
    }
    false
}

#[cfg(unix)]
fn process_group_alive(pgid: i32) -> bool {
    signal_process_group(pgid, "0")
}

fn terminate_child_group(child: &mut Child) {
    #[cfg(unix)]
    {
        let pgid = i32::try_from(child.id()).unwrap_or(-1);
        if pgid > 1 && signal_process_group(pgid, "TERM") {
            let deadline = Instant::now() + GROUP_TERM_GRACE;
            loop {
                match child.try_wait() {
                    Ok(Some(_)) | Err(_) => break,
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            break;
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                }
            }
            // The leader may have died from TERM while a grandchild ignored
            // it, or the leader itself ignored TERM. Escalate the whole
            // group to KILL if anything in it is still alive.
            if process_group_alive(pgid) {
                let _ = signal_process_group(pgid, "KILL");
            }
            let _ = child.wait();
            return;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

struct SlotReservation<'a> {
    registry: &'a Mutex<JobRegistry>,
    active: bool,
    write_paths: Vec<PathBuf>,
}

impl SlotReservation<'_> {
    fn release(&mut self, reg: &mut JobRegistry) {
        if self.active {
            reg.reserved_slots = reg.reserved_slots.saturating_sub(1);
            if !self.write_paths.is_empty() {
                let paths = std::mem::take(&mut self.write_paths);
                reg.remove_reserved_write_paths(&paths);
            }
            self.active = false;
        }
    }
}

impl Drop for SlotReservation<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        match self.registry.lock() {
            Ok(mut reg) => {
                reg.reserved_slots = reg.reserved_slots.saturating_sub(1);
                if !self.write_paths.is_empty() {
                    let paths = std::mem::take(&mut self.write_paths);
                    reg.remove_reserved_write_paths(&paths);
                }
            }
            Err(poisoned) => {
                let mut reg = poisoned.into_inner();
                reg.reserved_slots = reg.reserved_slots.saturating_sub(1);
                if !self.write_paths.is_empty() {
                    let paths = std::mem::take(&mut self.write_paths);
                    reg.remove_reserved_write_paths(&paths);
                }
            }
        }
    }
}

fn reserve_slot<'a>(
    registry: &'a Mutex<JobRegistry>,
    max_concurrent_jobs: usize,
    write_paths: &[PathBuf],
) -> Result<SlotReservation<'a>, String> {
    let mut reg = registry
        .lock()
        .map_err(|_| "dsh job registry lock poisoned".to_string())?;
    if reg.shutting_down {
        return Err("server is shutting down; cannot start new dsh jobs".to_string());
    }
    let limit = max_concurrent_jobs.max(1);
    if reg.occupied_slots() >= limit {
        return Err(format!(
            "too many concurrent dsh jobs (max {limit}); wait or cancel an active job"
        ));
    }
    if !write_paths.is_empty()
        && let Some(conflict_id) = reg.find_conflicting_write_job(write_paths)
    {
        return Err(format!(
            "workspace write conflict: active dsh job '{conflict_id}' is already running on an overlapping directory; wait, cancel it, or use a dedicated git worktree"
        ));
    }
    reg.reserved_slots += 1;
    let tracked_paths = write_paths.to_vec();
    reg.reserved_write_paths
        .extend(tracked_paths.iter().cloned());
    Ok(SlotReservation {
        registry,
        active: true,
        write_paths: tracked_paths,
    })
}

fn publish_job_in_registry(
    registry: &Mutex<JobRegistry>,
    record: &Arc<JobRecord>,
    reservation: &mut SlotReservation<'_>,
    child: &mut Child,
) -> Result<(), String> {
    let shutting_down = {
        let mut reg = match registry.lock() {
            Ok(guard) => guard,
            Err(_) => {
                terminate_child_group(child);
                return Err("dsh job registry lock poisoned".to_string());
            }
        };
        if reg.shutting_down {
            true
        } else {
            reg.prune_finished();
            reg.jobs.push_back(Arc::clone(record));
            reservation.release(&mut reg);
            false
        }
    };
    if shutting_down {
        // Keep `reservation` active until `terminate_child_group` finishes so
        // `shutdown_jobs_in_registry` waits for this in-flight child to be reaped.
        terminate_child_group(child);
        return Err("server is shutting down; aborted newly spawned dsh job".to_string());
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShutdownReport {
    pub(crate) requested: usize,
    pub(crate) stopped: usize,
    pub(crate) still_running: Vec<String>,
    pub(crate) remaining_in_flight_spawns: usize,
}

fn shutdown_jobs_in_registry(registry: &Mutex<JobRegistry>, grace: Duration) -> ShutdownReport {
    let running: Vec<Arc<JobRecord>> = {
        let mut reg = match registry.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        reg.shutting_down = true;
        reg.jobs
            .iter()
            .filter(|job| {
                job.state
                    .lock()
                    .map(|s| !s.status.is_terminal())
                    .unwrap_or(false)
            })
            .cloned()
            .collect()
    };
    let requested = running.len();
    for job in &running {
        job.cancel_requested.store(true, Ordering::Relaxed);
    }
    let deadline = Instant::now() + grace;
    loop {
        let any_running = running.iter().any(|job| {
            job.state
                .lock()
                .map(|s| !s.status.is_terminal())
                .unwrap_or(false)
        });
        let in_flight = match registry.lock() {
            Ok(reg) => reg.reserved_slots,
            Err(poisoned) => poisoned.into_inner().reserved_slots,
        };
        if (!any_running && in_flight == 0) || Instant::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let still_running: Vec<String> = running
        .iter()
        .filter(|job| {
            job.state
                .lock()
                .map(|s| !s.status.is_terminal())
                .unwrap_or(false)
        })
        .map(|job| job.id.clone())
        .collect();
    let stopped = requested.saturating_sub(still_running.len());
    let remaining_in_flight_spawns = match registry.lock() {
        Ok(reg) => reg.reserved_slots,
        Err(poisoned) => poisoned.into_inner().reserved_slots,
    };
    ShutdownReport {
        requested,
        stopped,
        still_running,
        remaining_in_flight_spawns,
    }
}

pub(crate) fn shutdown_all_running_jobs(grace: Duration) -> ShutdownReport {
    let dsh = shutdown_jobs_in_registry(global_registry(), grace);
    let agy = shutdown_jobs_in_registry(agy_registry(), grace);
    let mut still_running = dsh.still_running;
    still_running.extend(agy.still_running);
    ShutdownReport {
        requested: dsh.requested + agy.requested,
        stopped: dsh.stopped + agy.stopped,
        still_running,
        remaining_in_flight_spawns: dsh.remaining_in_flight_spawns + agy.remaining_in_flight_spawns,
    }
}

pub(crate) fn is_shutting_down() -> bool {
    let dsh_down = global_registry()
        .lock()
        .map(|reg| reg.shutting_down)
        .unwrap_or(true);
    let agy_down = agy_registry()
        .lock()
        .map(|reg| reg.shutting_down)
        .unwrap_or(true);
    dsh_down || agy_down
}

pub(crate) fn running_jobs_count() -> usize {
    global_registry()
        .lock()
        .map(|reg| reg.running_count())
        .unwrap_or(0)
}

pub(crate) fn running_all_jobs_count() -> usize {
    let dsh = running_jobs_count();
    let agy = agy_registry()
        .lock()
        .map(|reg| reg.running_count())
        .unwrap_or(0);
    dsh + agy
}

fn prompt_summary_from_stdin(data: &[u8]) -> String {
    String::from_utf8_lossy(data)
        .lines()
        .find(|line| !line.trim().is_empty())
        .map(|line| line.trim().chars().take(120).collect())
        .unwrap_or_default()
}

fn add_dirs_from_args(args: &[String]) -> Vec<PathBuf> {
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
fn spawn_job_in_registry(
    registry: &Mutex<JobRegistry>,
    spec: SpawnSpec,
    max_concurrent_jobs: usize,
) -> Result<Arc<JobRecord>, String> {
    spawn_job_in_registry_with_meta(registry, spec, max_concurrent_jobs, "dsh", None, None)
}

fn spawn_job_in_registry_with_meta(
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
    )
}

#[allow(clippy::too_many_arguments)]
fn spawn_job_in_registry_full(
    registry: &Mutex<JobRegistry>,
    spec: SpawnSpec,
    max_concurrent_jobs: usize,
    job_prefix: &'static str,
    prompt_summary_override: Option<String>,
    lease_ref_override: Option<String>,
    temp_patch: Option<TempFileGuard>,
    model_health: Option<ModelHealthHook>,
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
        write_paths.push(spec.cwd.clone());
        for dir in &record_add_dirs {
            if !write_paths.iter().any(|existing| existing == dir) {
                write_paths.push(dir.clone());
            }
        }
    }
    let mut reservation = reserve_slot(registry, max_concurrent_jobs, &write_paths)?;
    let job_id = next_job_id_with_prefix(job_prefix);
    let mut auto_leases: Vec<AutoLeaseGuard> = Vec::new();
    let mut lease_resource_key: Option<String> = None;
    if !write_paths.is_empty()
        && let Some(ref cfg) = spec.lease_config
    {
        let holder = format!("{job_prefix}:{job_id}");
        let reference = lease_ref_override
            .unwrap_or_else(|| format!("{job_prefix}_run_start ({})", spec.permission_mode));
        let ttl = spec.timeout_secs.saturating_add(60);
        let mut seen_keys = Vec::new();
        for dir in &write_paths {
            let key = crate::claims::workspace_resource_key(dir);
            if seen_keys.iter().any(|existing| existing == &key) {
                continue;
            }
            seen_keys.push(key.clone());
            let acquired = crate::claims::acquire_auto_lease(cfg, &key, &holder, ttl, &reference)?;
            if acquired {
                if lease_resource_key.is_none() {
                    lease_resource_key = Some(key.clone());
                }
                auto_leases.push(AutoLeaseGuard {
                    config: cfg.clone(),
                    resource_key: key,
                    holder: holder.clone(),
                    active: true,
                });
            }
        }
    }

    // Phase 2 (no registry lock held): build and spawn the child. On Unix
    // process_group(0) gives the child its own process group (pgid == pid).
    let mut cmd = scrubbed_command(&spec.program);
    cmd.args(&spec.args)
        .current_dir(&spec.cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    cmd.process_group(0);
    if spec.set_node_options
        && let Some(node_opts) = build_node_options()
    {
        cmd.env("NODE_OPTIONS", node_opts);
    }

    let started_at = Instant::now();
    let started_at_unix_secs = current_unix_secs();
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn {}: {e}", spec.program))?;

    if let Some(mut stdin) = child.stdin.take()
        && let Err(e) = stdin.write_all(&spec.stdin_data)
    {
        eprintln!("WARN: pc-bridge-mcp {job_prefix} job {job_id} stdin write error: {e}");
    }

    let stdout_pipe = match child.stdout.take() {
        Some(pipe) => pipe,
        None => {
            terminate_child_group(&mut child);
            return Err(format!("{}: stdout unavailable", spec.program));
        }
    };
    let stderr_pipe = match child.stderr.take() {
        Some(pipe) => pipe,
        None => {
            terminate_child_group(&mut child);
            return Err(format!("{}: stderr unavailable", spec.program));
        }
    };

    let state = Arc::new(Mutex::new(JobState {
        status: JobStatus::Running,
        exit_code: None,
        finished_elapsed_secs: None,
        error: None,
    }));
    let stdout = Arc::new(Mutex::new(StreamBuf::new()));
    let stderr = Arc::new(Mutex::new(StreamBuf::new()));
    let cancel_requested = Arc::new(AtomicBool::new(false));

    let record_prompt_summary =
        prompt_summary_override.unwrap_or_else(|| prompt_summary_from_stdin(&spec.stdin_data));
    let record = Arc::new(JobRecord {
        id: job_id.clone(),
        cwd: spec.cwd,
        permission_mode: spec.permission_mode,
        timeout_secs: spec.timeout_secs,
        lease_resource_key,
        add_dirs: record_add_dirs,
        prompt_summary: record_prompt_summary,
        started_at,
        started_at_unix_secs,
        state: Arc::clone(&state),
        stdout: Arc::clone(&stdout),
        stderr: Arc::clone(&stderr),
        cancel_requested: Arc::clone(&cancel_requested),
    });

    // Phase 3 (short lock): publish the job and convert the reservation in
    // the same critical section so the slot is never lost or double-counted.
    // If shutdown started during Phase 2, abort and terminate the child group.
    publish_job_in_registry(registry, &record, &mut reservation, &mut child)?;
    eprintln!(
        "INFO: pc-bridge-mcp {job_prefix} job {} started (cwd={}, mode={}, timeout={}s)",
        record.id,
        record.cwd.display(),
        record.permission_mode,
        record.timeout_secs
    );

    let t_out = thread::spawn(move || read_stream_into(stdout_pipe, stdout));
    let t_err = thread::spawn(move || read_stream_into(stderr_pipe, stderr));

    let health_stdout = Arc::clone(&record.stdout);
    let health_stderr = Arc::clone(&record.stderr);
    let notify_config = spec.notify_config;
    let notify_job_id = record.id.clone();
    let notify_cwd_name = record
        .cwd
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "workspace".to_string());
    let timeout = Duration::from_secs(spec.timeout_secs.max(1));
    thread::spawn(move || {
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
                    if started_at.elapsed() >= timeout {
                        terminate_child_group(&mut child);
                        break (
                            JobStatus::TimedOut,
                            None,
                            Some(format!(
                                "{job_prefix} timed out after {}s",
                                timeout.as_secs()
                            )),
                        );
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

        // Release workspace auto-leases immediately after the child process group
        // has been reaped and BEFORE transitioning the job to a terminal state.
        // This establishes a strict happens-before guarantee: once any caller
        // observes a terminal status (or shutdown finishes), all workspace leases
        // are already released, and a grandchild holding a pipe cannot keep a
        // lease pinned.
        for mut lease in auto_leases {
            lease.release();
        }
        drop(temp_patch);

        // On normal exit, drain pipes before marking terminal so callers see full output.
        // On cancel/timeout, mark terminal immediately so grandchild-held pipes cannot stall status.
        let update_state = || {
            let elapsed = started_at.elapsed().as_secs();
            if let Ok(mut st) = state.lock() {
                st.status = final_status;
                st.exit_code = exit_code;
                st.finished_elapsed_secs = Some(elapsed);
                st.error = err_msg;
            }
            eprintln!(
                "INFO: pc-bridge-mcp {job_prefix} job {job_id} finished (status={}, exit_code={exit_code:?}, elapsed={elapsed}s)",
                final_status.as_str()
            );
        };

        if matches!(final_status, JobStatus::Completed | JobStatus::Failed) {
            let _ = t_out.join();
            let _ = t_err.join();
            update_state();
        } else {
            update_state();
            let _ = t_out.join();
            let _ = t_err.join();
        }

        if let Some(mut hook) = model_health {
            let succeeded = final_status == JobStatus::Completed && exit_code == Some(0);
            let mut combined = String::new();
            if !succeeded {
                if let Ok(err_buf) = health_stderr.lock() {
                    combined.push_str(&String::from_utf8_lossy(&err_buf.bytes));
                }
                if let Ok(out_buf) = health_stdout.lock() {
                    if !combined.is_empty() {
                        combined.push('\n');
                    }
                    combined.push_str(&String::from_utf8_lossy(&out_buf.bytes));
                }
            }
            let was_probe = hook.probe_guard.is_some();
            if let Some(ref mut g) = hook.probe_guard {
                g.disarm();
            }
            let safe_combined = redact_secrets(&combined, &hook.redact_config);
            crate::dsh_models::record_outcome(
                &hook.health_path,
                &hook.model_id,
                succeeded,
                &safe_combined,
                was_probe,
                crate::dsh_models::current_unix_secs(),
            );
        }

        if let Some(cfg) = notify_config {
            let elapsed = started_at.elapsed().as_secs();
            let label = job_prefix.to_ascii_uppercase();
            let title = format!("{label} {} ({})", final_status.as_str(), notify_cwd_name);
            let exit_part = exit_code.map(|c| format!(" exit={c}")).unwrap_or_default();
            let body = format!("{notify_job_id} | {elapsed}s{exit_part}");
            thread::spawn(move || {
                if let Err(e) = crate::tools::send_phone_notification(&cfg, &title, &body) {
                    eprintln!("WARN: pc-bridge-mcp finish notify failed for {notify_job_id}: {e}");
                }
            });
        }
    });

    Ok(record)
}

pub fn dsh_run_start(args: &Value, config: &Config) -> Result<String, String> {
    require_actions_enabled(config)?;

    let prompt = args
        .get("prompt")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing string parameter: prompt".to_string())?
        .trim();
    if prompt.is_empty() || prompt.chars().count() > MAX_PROMPT_CHARS {
        return Err(format!("prompt must be 1..={MAX_PROMPT_CHARS} characters"));
    }

    let cwd = resolve_dsh_cwd(args, &config.allowed_roots)?;

    let mode_raw = args
        .get("permission_mode")
        .and_then(|v| v.as_str())
        .unwrap_or(PermissionMode::DEFAULT.as_str());
    let permission_mode = validate_permission_mode(mode_raw, config.danger_full_access_policy())?;
    let timeout_secs = parse_timeout_secs(args)?;

    let mut add_dirs = Vec::new();
    if let Some(raw_dirs) = args.get("add_dirs")
        && !raw_dirs.is_null()
    {
        let arr = raw_dirs
            .as_array()
            .ok_or_else(|| "add_dirs must be an array of strings".to_string())?;
        if arr.len() > MAX_ADD_DIRS {
            return Err(format!(
                "add_dirs must contain at most {MAX_ADD_DIRS} items"
            ));
        }
        for item in arr {
            let raw = item
                .as_str()
                .ok_or_else(|| "add_dirs entries must be strings".to_string())?;
            let resolved = resolve_allowed_path(raw, &config.allowed_roots)?;
            if !resolved.is_dir() {
                return Err("add_dirs entries must be directories".to_string());
            }
            add_dirs.push(resolved);
        }
    }

    let requested_model = match args.get("model") {
        Some(v) if !v.is_null() => {
            let raw = v
                .as_str()
                .ok_or_else(|| "parameter 'model' must be a string".to_string())?;
            Some(raw)
        }
        _ => None,
    };
    let (resolved_model, probe_guard) = crate::dsh_models::resolve_and_reserve_model(
        &config.dsh_models_file,
        &config.dsh_model_health_file,
        requested_model,
        crate::dsh_models::current_unix_secs(),
    )?;
    let model_health_hook = Some(ModelHealthHook {
        health_path: config.dsh_model_health_file.clone(),
        model_id: resolved_model.id.clone(),
        probe_guard,
        redact_config: config.clone(),
    });
    let needs_patch =
        requested_model.is_some() || resolved_model.id != crate::dsh_models::DEFAULT_DSH_MODEL;
    let selected_model = if needs_patch {
        let guard = write_dsh_model_patch(&resolved_model.provider, &resolved_model.model)?;
        Some(guard)
    } else {
        None
    };

    let mut cmd_args = vec!["--profile".to_string(), "headless".to_string()];
    // Launcher flags like `--patch` must precede profile app args (`--permission-mode`, etc.).
    let temp_patch = match selected_model {
        Some(guard) => {
            cmd_args.push("--patch".to_string());
            cmd_args.push(guard.path().display().to_string());
            Some(guard)
        }
        None => None,
    };
    let response_model = resolved_model.id.clone();
    cmd_args.extend([
        "--permission-mode".to_string(),
        permission_mode.to_string(),
        "--approval-policy".to_string(),
        "never".to_string(),
    ]);
    for dir in &add_dirs {
        cmd_args.push("--add-dir".to_string());
        cmd_args.push(dir.display().to_string());
    }
    cmd_args.push("-".to_string());

    let record = spawn_job_in_registry_full(
        global_registry(),
        SpawnSpec {
            program: "dsh".to_string(),
            args: cmd_args,
            cwd: cwd.clone(),
            stdin_data: prompt.as_bytes().to_vec(),
            permission_mode: permission_mode.to_string(),
            timeout_secs,
            set_node_options: true,
            notify_config: config.notify_on_job_finish.then(|| config.clone()),
            lease_config: is_write_permission_mode(permission_mode).then(|| config.clone()),
        },
        config.max_concurrent_dsh_jobs,
        "dsh",
        None,
        None,
        temp_patch,
        model_health_hook,
    )?;

    Ok(json!({
        "job_id": record.id,
        "status": JobStatus::Running.as_str(),
        "cwd": cwd.display().to_string(),
        "model": response_model,
        "permission_mode": permission_mode,
        "timeout_secs": timeout_secs,
        "lease_resource_key": record.lease_resource_key,
    })
    .to_string())
}

fn format_job_status(job: &JobRecord, tail_bytes: usize, config: &Config) -> Result<Value, String> {
    let st = job
        .state
        .lock()
        .map_err(|_| "job state lock poisoned".to_string())?;
    let (stdout, stdout_truncated, stdout_bytes, stdout_total, stdout_dropped) = job
        .stdout
        .lock()
        .map(|b| {
            let (s, trunc) = b.tail_utf8(tail_bytes);
            (s, trunc, b.bytes.len(), b.total_bytes, b.dropped_bytes)
        })
        .unwrap_or_else(|_| (String::new(), false, 0, 0, 0));
    let (stderr, stderr_truncated, stderr_bytes, stderr_total, stderr_dropped) = job
        .stderr
        .lock()
        .map(|b| {
            let (s, trunc) = b.tail_utf8(tail_bytes);
            (s, trunc, b.bytes.len(), b.total_bytes, b.dropped_bytes)
        })
        .unwrap_or_else(|_| (String::new(), false, 0, 0, 0));

    let redacted_stdout = redact_known_secrets(&stdout, config);
    let redacted_stderr = redact_known_secrets(&stderr, config);
    let redacted_error = st.error.as_deref().map(|e| redact_secrets(e, config));

    Ok(json!({
        "job_id": job.id,
        "status": st.status.as_str(),
        "cwd": job.cwd.display().to_string(),
        "permission_mode": job.permission_mode,
        "timeout_secs": job.timeout_secs,
        "started_at_unix_secs": job.started_at_unix_secs,
        "elapsed_secs": job.elapsed_secs(&st),
        "cancel_requested": job.cancel_requested.load(Ordering::Relaxed),
        "exit_code": st.exit_code,
        "error": redacted_error,
        "stdout": redacted_stdout,
        "stderr": redacted_stderr,
        "stdout_bytes": stdout_bytes,
        "stderr_bytes": stderr_bytes,
        "stdout_total_bytes": stdout_total,
        "stderr_total_bytes": stderr_total,
        "stdout_dropped_bytes": stdout_dropped,
        "stderr_dropped_bytes": stderr_dropped,
        "stdout_truncated": stdout_truncated,
        "stderr_truncated": stderr_truncated,
        "tail_bytes_applied": tail_bytes,
        "lease_resource_key": job.lease_resource_key,
        "add_dirs": job
            .add_dirs
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>(),
        "prompt_summary": redact_secrets(&job.prompt_summary, config),
    }))
}

fn dsh_run_status_in_registry(
    registry: &Mutex<JobRegistry>,
    args: &Value,
    config: &Config,
) -> Result<String, String> {
    let tail_bytes = parse_tail_bytes(args)?;

    let reg = registry
        .lock()
        .map_err(|_| "dsh job registry lock poisoned".to_string())?;

    if let Some(raw_id) = args.get("job_id").and_then(|v| v.as_str()) {
        let job_id = raw_id.trim();
        if job_id.is_empty() || job_id.len() > 64 {
            return Err("job_id must be 1..=64 characters".to_string());
        }
        let job = reg
            .find(job_id)
            .ok_or_else(|| format!("unknown job_id: {job_id}"))?;
        drop(reg);
        return Ok(format_job_status(&job, tail_bytes, config)?.to_string());
    }

    let running_count = reg.running_count();
    let reserved_slots = reg.reserved_slots;
    let occupied_slots = reg.occupied_slots();
    let retained_count = reg.jobs.len();
    let shutting_down = reg.shutting_down;
    let job_refs: Vec<Arc<JobRecord>> = reg.jobs.iter().rev().cloned().collect();
    drop(reg);

    let mut items = Vec::with_capacity(job_refs.len());
    for job in &job_refs {
        if let Ok(st) = job.state.lock() {
            let (stdout_bytes, stdout_truncated, stdout_total, stdout_dropped) = job
                .stdout
                .lock()
                .map(|b| (b.bytes.len(), b.truncated, b.total_bytes, b.dropped_bytes))
                .unwrap_or((0, false, 0, 0));
            let (stderr_bytes, stderr_truncated, stderr_total, stderr_dropped) = job
                .stderr
                .lock()
                .map(|b| (b.bytes.len(), b.truncated, b.total_bytes, b.dropped_bytes))
                .unwrap_or((0, false, 0, 0));
            let redacted_error = st.error.as_deref().map(|e| redact_secrets(e, config));
            items.push(json!({
                "job_id": job.id,
                "status": st.status.as_str(),
                "cwd": job.cwd.display().to_string(),
                "permission_mode": job.permission_mode,
                "timeout_secs": job.timeout_secs,
                "started_at_unix_secs": job.started_at_unix_secs,
                "elapsed_secs": job.elapsed_secs(&st),
                "cancel_requested": job.cancel_requested.load(Ordering::Relaxed),
                "exit_code": st.exit_code,
                "error": redacted_error,
                "stdout_bytes": stdout_bytes,
                "stderr_bytes": stderr_bytes,
                "stdout_total_bytes": stdout_total,
                "stderr_total_bytes": stderr_total,
                "stdout_dropped_bytes": stdout_dropped,
                "stderr_dropped_bytes": stderr_dropped,
                "stdout_truncated": stdout_truncated,
                "stderr_truncated": stderr_truncated,
                "lease_resource_key": job.lease_resource_key,
                "add_dirs": job
                    .add_dirs
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>(),
                "prompt_summary": redact_secrets(&job.prompt_summary, config),
            }));
        }
    }
    Ok(json!({
        "running_count": running_count,
        "reserved_slots": reserved_slots,
        "occupied_slots": occupied_slots,
        "retained_count": retained_count,
        "shutting_down": shutting_down,
        "jobs": items,
    })
    .to_string())
}

pub(crate) fn jobs_snapshot_json(config: &Config, tail_bytes: usize) -> String {
    let (running_count, reserved_slots, occupied_slots, shutting_down, job_refs) = {
        let Ok(reg) = global_registry().lock() else {
            return json!({ "jobs": [], "running_count": 0, "reserved_slots": 0 }).to_string();
        };
        (
            reg.running_count(),
            reg.reserved_slots,
            reg.occupied_slots(),
            reg.shutting_down,
            reg.jobs.iter().rev().cloned().collect::<Vec<_>>(),
        )
    };
    let jobs: Vec<Value> = job_refs
        .iter()
        .filter_map(|job| format_job_status(job, tail_bytes, config).ok())
        .collect();
    json!({
        "running_count": running_count,
        "reserved_slots": reserved_slots,
        "occupied_slots": occupied_slots,
        "retained_count": jobs.len(),
        "shutting_down": shutting_down,
        "jobs": jobs,
    })
    .to_string()
}

pub fn dsh_run_status(args: &Value, config: &Config) -> Result<String, String> {
    require_actions_enabled(config)?;
    dsh_run_status_in_registry(global_registry(), args, config)
}

fn dsh_run_cancel_in_registry(
    registry: &Mutex<JobRegistry>,
    args: &Value,
) -> Result<String, String> {
    let job_id = args
        .get("job_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing string parameter: job_id".to_string())?
        .trim();
    if job_id.is_empty() || job_id.len() > 64 {
        return Err("job_id must be 1..=64 characters".to_string());
    }

    let reg = registry
        .lock()
        .map_err(|_| "dsh job registry lock poisoned".to_string())?;
    let job = reg
        .find(job_id)
        .ok_or_else(|| format!("unknown job_id: {job_id}"))?;
    drop(reg);

    let current_status = job
        .state
        .lock()
        .map(|s| s.status)
        .map_err(|_| "job state lock poisoned".to_string())?;

    if current_status.is_terminal() {
        return Ok(json!({
            "job_id": job.id,
            "cancel_requested": false,
            "status": current_status.as_str(),
        })
        .to_string());
    }

    job.cancel_requested.store(true, Ordering::Relaxed);
    Ok(json!({
        "job_id": job.id,
        "cancel_requested": true,
        "status": current_status.as_str(),
    })
    .to_string())
}

pub fn dsh_run_cancel(args: &Value, config: &Config) -> Result<String, String> {
    require_actions_enabled(config)?;
    dsh_run_cancel_in_registry(global_registry(), args)
}

fn require_agy_auto_enabled(config: &Config) -> Result<(), String> {
    require_actions_enabled(config)?;
    if !config.allow_agy_auto {
        return Err(AGY_AUTO_DISABLED_ERROR.to_string());
    }
    Ok(())
}

pub fn agy_run_start(args: &Value, config: &Config) -> Result<String, String> {
    require_agy_auto_enabled(config)?;

    let prompt = args
        .get("prompt")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing string parameter: prompt".to_string())?
        .trim();
    if prompt.is_empty() || prompt.chars().count() > MAX_PROMPT_CHARS {
        return Err(format!("prompt must be 1..={MAX_PROMPT_CHARS} characters"));
    }

    let cwd = resolve_dsh_cwd(args, &config.allowed_roots)?;
    let model_raw = args
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or(DEFAULT_AGY_MODEL);
    let model = validate_agy_model(model_raw)?;
    let timeout_secs = parse_timeout_secs(args)?;

    let summary = prompt_summary_from_stdin(prompt.as_bytes());
    let cmd_args = vec![
        "-p".to_string(),
        prompt.to_string(),
        "--model".to_string(),
        model.clone(),
    ];

    let record = spawn_job_in_registry_with_meta(
        agy_registry(),
        SpawnSpec {
            program: resolve_agy_program(),
            args: cmd_args,
            cwd: cwd.clone(),
            stdin_data: Vec::new(),
            permission_mode: PermissionMode::DEFAULT.as_str().to_string(),
            timeout_secs,
            set_node_options: false,
            notify_config: config.notify_on_job_finish.then(|| config.clone()),
            lease_config: Some(config.clone()),
        },
        config.max_concurrent_agy_jobs,
        "agy",
        Some(summary),
        Some(format!("agy_run_start ({model})")),
    )?;

    Ok(json!({
        "job_id": record.id,
        "status": JobStatus::Running.as_str(),
        "cwd": cwd.display().to_string(),
        "model": model,
        "timeout_secs": timeout_secs,
        "lease_resource_key": record.lease_resource_key,
    })
    .to_string())
}

pub fn agy_run_status(args: &Value, config: &Config) -> Result<String, String> {
    require_agy_auto_enabled(config)?;
    dsh_run_status_in_registry(agy_registry(), args, config)
}

pub fn agy_run_cancel(args: &Value, config: &Config) -> Result<String, String> {
    require_agy_auto_enabled(config)?;
    dsh_run_cancel_in_registry(agy_registry(), args)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn wait_until_terminal(registry: &Mutex<JobRegistry>, job_id: &str) -> Value {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let cfg = dummy_dsh_config(DangerFullAccessPolicy::Disabled);
            let text =
                dsh_run_status_in_registry(registry, &json!({ "job_id": job_id }), &cfg).unwrap();
            let v: Value = serde_json::from_str(&text).unwrap();
            if v["status"].as_str() != Some("running") || Instant::now() >= deadline {
                return v;
            }
            thread::sleep(Duration::from_millis(25));
        }
    }

    #[test]
    fn test_validate_permission_mode() {
        assert_eq!(
            validate_permission_mode("read-only", DangerFullAccessPolicy::Disabled).unwrap(),
            "read-only"
        );
        assert_eq!(
            validate_permission_mode("read-only", DangerFullAccessPolicy::Allowed).unwrap(),
            "read-only"
        );
        assert_eq!(
            validate_permission_mode("workspace-write", DangerFullAccessPolicy::Disabled).unwrap(),
            "workspace-write"
        );
        assert_eq!(
            validate_permission_mode("workspace-write", DangerFullAccessPolicy::Allowed).unwrap(),
            "workspace-write"
        );
        assert_eq!(
            validate_permission_mode("danger-full-access", DangerFullAccessPolicy::Allowed)
                .unwrap(),
            "danger-full-access"
        );
        let invalid =
            validate_permission_mode("full-access", DangerFullAccessPolicy::Allowed).unwrap_err();
        assert_eq!(invalid, PermissionMode::invalid_mode_error());
        assert!(validate_permission_mode("auto", DangerFullAccessPolicy::Allowed).is_err());
        assert!(validate_permission_mode("full-access", DangerFullAccessPolicy::Disabled).is_err());
    }

    fn dummy_dsh_config(danger_policy: DangerFullAccessPolicy) -> Config {
        Config {
            token: "secret".to_string(),
            allow_actions: true,
            allow_danger_full_access: danger_policy.is_allowed(),
            audit_log_path: PathBuf::from("/tmp/pc-bridge-dsh-test-audit.jsonl"),
            hub_root: PathBuf::from("/tmp/pc-bridge-dsh-test-hub"),
            dsh_models_file: PathBuf::from("/tmp/pc-bridge-dsh_jobs-test-dsh-models.json"),
            dsh_model_health_file: PathBuf::from(
                "/tmp/pc-bridge-dsh_jobs-test-dsh-model-health.json",
            ),
            ..Config::test_default()
        }
    }

    #[test]
    fn test_danger_full_access_rejected_when_not_allowed() {
        let err = validate_permission_mode("danger-full-access", DangerFullAccessPolicy::Disabled)
            .unwrap_err();
        assert_eq!(err, DANGER_FULL_ACCESS_DISABLED_ERROR);

        assert_eq!(
            validate_permission_mode("danger-full-access", DangerFullAccessPolicy::Allowed)
                .unwrap(),
            "danger-full-access"
        );
    }

    #[test]
    fn test_dsh_run_start_rejects_danger_full_access_when_disabled() {
        let cfg = dummy_dsh_config(DangerFullAccessPolicy::Disabled);
        let err = dsh_run_start(
            &json!({ "prompt": "hello", "permission_mode": "danger-full-access" }),
            &cfg,
        )
        .unwrap_err();
        assert!(err.contains("permission_mode 'danger-full-access' is disabled"));
        assert!(err.contains("PC_BRIDGE_ALLOW_DANGER_FULL_ACCESS=true"));
    }

    #[test]
    fn test_parse_timeout_secs_clamping() {
        assert_eq!(
            parse_timeout_secs(&json!({})).unwrap(),
            DEFAULT_TIMEOUT_SECS
        );
        assert_eq!(
            parse_timeout_secs(&json!({ "timeout_secs": null })).unwrap(),
            DEFAULT_TIMEOUT_SECS
        );
        assert_eq!(
            parse_timeout_secs(&json!({ "timeout_secs": 0 })).unwrap(),
            MIN_TIMEOUT_SECS
        );
        assert_eq!(
            parse_timeout_secs(&json!({ "timeout_secs": -10 })).unwrap(),
            MIN_TIMEOUT_SECS
        );
        assert_eq!(
            parse_timeout_secs(&json!({ "timeout_secs": 15 })).unwrap(),
            MIN_TIMEOUT_SECS
        );
        assert_eq!(
            parse_timeout_secs(&json!({ "timeout_secs": 120 })).unwrap(),
            120
        );
        assert_eq!(
            parse_timeout_secs(&json!({ "timeout_secs": 99999 })).unwrap(),
            MAX_TIMEOUT_SECS
        );
        assert!(parse_timeout_secs(&json!({ "timeout_secs": "60" })).is_err());
        assert!(parse_timeout_secs(&json!({ "timeout_secs": 60.5 })).is_err());
    }

    #[test]
    fn test_parse_tail_bytes_clamping() {
        assert_eq!(parse_tail_bytes(&json!({})).unwrap(), DEFAULT_TAIL_BYTES);
        assert_eq!(
            parse_tail_bytes(&json!({ "tail_bytes": 10 })).unwrap(),
            MIN_TAIL_BYTES
        );
        assert_eq!(
            parse_tail_bytes(&json!({ "tail_bytes": -1 })).unwrap(),
            MIN_TAIL_BYTES
        );
        assert_eq!(
            parse_tail_bytes(&json!({ "tail_bytes": 1_000_000 })).unwrap(),
            MAX_TAIL_BYTES
        );
        assert!(parse_tail_bytes(&json!({ "tail_bytes": "big" })).is_err());
    }

    #[test]
    fn test_stream_buf_tail_utf8_boundary() {
        let mut buf = StreamBuf::new();
        buf.append_capped("あいうえお".as_bytes(), 1024);
        // Each hiragana char is 3 bytes (15 bytes total). Tail 4 bytes must not split UTF-8.
        let (tail, truncated) = buf.tail_utf8(4);
        assert!(truncated);
        assert_eq!(tail, "お");

        // Cap mid-character at the end (10 bytes of 15-byte "あいうえお" cuts 'え' in half).
        let mut capped = StreamBuf::new();
        capped.append_capped("あいうえお".as_bytes(), 10);
        let (out, truncated) = capped.tail_utf8(1024);
        assert!(truncated);
        assert_eq!(out, "あいう");
        assert!(!out.contains('\u{FFFD}'));
    }

    #[test]
    fn test_stream_buf_counts_total_and_dropped_bytes() {
        let mut buf = StreamBuf::new();
        buf.append_capped(b"0123456789", 4);
        assert_eq!(buf.bytes.len(), 4);
        assert_eq!(buf.total_bytes, 10);
        assert_eq!(buf.dropped_bytes, 6);
        assert!(buf.truncated);
        buf.append_capped(b"abcde", 4);
        assert_eq!(buf.total_bytes, 15);
        assert_eq!(buf.dropped_bytes, 11);
        let mut whole = StreamBuf::new();
        whole.append_capped(b"short", 1024);
        assert_eq!(whole.total_bytes, 5);
        assert_eq!(whole.dropped_bytes, 0);
        assert!(!whole.truncated);
    }

    #[test]
    fn test_format_job_status_reports_total_dropped_and_lease() {
        let record = JobRecord {
            id: next_job_id(),
            cwd: PathBuf::from("/tmp"),
            permission_mode: "read-only".to_string(),
            timeout_secs: 30,
            lease_resource_key: Some("cwd:pc-bridge-mcp".to_string()),
            add_dirs: vec![PathBuf::from("/tmp")],
            prompt_summary: "hello prompt".to_string(),
            started_at: Instant::now(),
            started_at_unix_secs: 0,
            state: Arc::new(Mutex::new(JobState {
                status: JobStatus::Running,
                exit_code: None,
                finished_elapsed_secs: None,
                error: None,
            })),
            stdout: Arc::new(Mutex::new({
                let mut b = StreamBuf::new();
                b.append_capped(b"0123456789", 4);
                b
            })),
            stderr: Arc::new(Mutex::new(StreamBuf::new())),
            cancel_requested: Arc::new(AtomicBool::new(false)),
        };
        let status = format_job_status(&record, 1024, &Config::test_default()).unwrap();
        assert_eq!(status["stdout_bytes"], 4);
        assert_eq!(status["stdout_total_bytes"], 10);
        assert_eq!(status["stdout_dropped_bytes"], 6);
        assert_eq!(status["stderr_total_bytes"], 0);
        assert_eq!(status["tail_bytes_applied"], 1024);
        assert_eq!(status["lease_resource_key"], "cwd:pc-bridge-mcp");
        assert_eq!(status["add_dirs"][0], "/tmp");
        assert_eq!(status["prompt_summary"], "hello prompt");
    }

    #[test]
    fn test_prompt_summary_and_add_dirs_derivation() {
        assert_eq!(
            prompt_summary_from_stdin(b"\n\n  hello world  \nsecond"),
            "hello world"
        );
        assert_eq!(prompt_summary_from_stdin(b""), "");
        assert_eq!(
            prompt_summary_from_stdin(&vec![b'x'; 300]).chars().count(),
            120
        );
        let args = vec![
            "--profile".to_string(),
            "headless".into(),
            "--add-dir".into(),
            "/tmp/a".into(),
            "--add-dir".into(),
            "/tmp/b".into(),
            "-".into(),
        ];
        assert_eq!(
            add_dirs_from_args(&args),
            vec![PathBuf::from("/tmp/a"), PathBuf::from("/tmp/b")]
        );
        assert!(add_dirs_from_args(&[]).is_empty());
    }

    #[test]
    fn test_async_job_completes_with_stdin_and_output() {
        let registry = Mutex::new(JobRegistry::new());
        let record = spawn_job_in_registry(
            &registry,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "cat; echo err-line >&2".to_string()],
                cwd: PathBuf::from("/tmp"),
                stdin_data: b"hello from stdin".to_vec(),
                permission_mode: "workspace-write".to_string(),
                timeout_secs: 5,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            2,
        )
        .unwrap();

        let status = wait_until_terminal(&registry, &record.id);
        assert_eq!(status["status"], "completed");
        assert_eq!(status["exit_code"], 0);
        assert_eq!(status["stdout"], "hello from stdin");
        assert!(status["stderr"].as_str().unwrap().contains("err-line"));
    }

    #[test]
    fn test_async_job_cancel() {
        let registry = Mutex::new(JobRegistry::new());
        let record = spawn_job_in_registry(
            &registry,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "exec sleep 30".to_string()],
                cwd: PathBuf::from("/tmp"),
                stdin_data: Vec::new(),
                permission_mode: "workspace-write".to_string(),
                timeout_secs: 30,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            2,
        )
        .unwrap();

        let cancel_resp: Value = serde_json::from_str(
            &dsh_run_cancel_in_registry(&registry, &json!({ "job_id": record.id })).unwrap(),
        )
        .unwrap();
        assert_eq!(cancel_resp["cancel_requested"], true);

        let status = wait_until_terminal(&registry, &record.id);
        assert_eq!(status["status"], "cancelled");
    }

    #[test]
    fn test_async_job_timeout() {
        let registry = Mutex::new(JobRegistry::new());
        let record = spawn_job_in_registry(
            &registry,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "exec sleep 10".to_string()],
                cwd: PathBuf::from("/tmp"),
                stdin_data: Vec::new(),
                permission_mode: "read-only".to_string(),
                timeout_secs: 1,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            2,
        )
        .unwrap();

        let status = wait_until_terminal(&registry, &record.id);
        assert_eq!(status["status"], "timed_out");
        assert!(status["error"].as_str().unwrap().contains("timed out"));
    }

    #[test]
    fn test_concurrency_limit_enforced() {
        let registry = Mutex::new(JobRegistry::new());
        let j1 = spawn_job_in_registry(
            &registry,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "exec sleep 10".to_string()],
                cwd: PathBuf::from("/tmp"),
                stdin_data: Vec::new(),
                permission_mode: "read-only".to_string(),
                timeout_secs: 10,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            2,
        )
        .unwrap();
        let j2 = spawn_job_in_registry(
            &registry,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "exec sleep 10".to_string()],
                cwd: PathBuf::from("/tmp"),
                stdin_data: Vec::new(),
                permission_mode: "read-only".to_string(),
                timeout_secs: 10,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            2,
        )
        .unwrap();

        let err = spawn_job_in_registry(
            &registry,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "echo third".to_string()],
                cwd: PathBuf::from("/tmp"),
                stdin_data: Vec::new(),
                permission_mode: "read-only".to_string(),
                timeout_secs: 10,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            2,
        )
        .err()
        .expect("3rd concurrent job must fail");
        assert!(err.contains("too many concurrent dsh jobs"));

        let _ = dsh_run_cancel_in_registry(&registry, &json!({ "job_id": j1.id }));
        let _ = dsh_run_cancel_in_registry(&registry, &json!({ "job_id": j2.id }));
        let _ = wait_until_terminal(&registry, &j1.id);
        let _ = wait_until_terminal(&registry, &j2.id);
    }

    #[cfg(target_os = "linux")]
    fn pid_alive(pid: u32) -> bool {
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return false;
        };
        let Some(after_comm) = stat.rfind(')').and_then(|idx| stat.get(idx + 1..)) else {
            return false;
        };
        let Some(state) = after_comm.split_whitespace().next() else {
            return false;
        };
        !matches!(state, "Z" | "X" | "x")
    }

    #[cfg(target_os = "linux")]
    fn wait_pid_dead(pid: u32, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if !pid_alive(pid) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(25));
        }
    }

    #[cfg(target_os = "linux")]
    fn grandchild_test_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!("pc-bridge-{tag}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(target_os = "linux")]
    fn wait_for_grandchild_pid(pidfile: &Path) -> u32 {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(text) = std::fs::read_to_string(pidfile)
                && let Ok(pid) = text.trim().parse::<u32>()
            {
                return pid;
            }
            assert!(Instant::now() < deadline, "grandchild pid file not written");
            thread::sleep(Duration::from_millis(25));
        }
    }

    // The leader and its grandchild both ignore SIGTERM (ignored dispositions
    // are inherited across exec), so only the TERM-to-KILL group escalation
    // can stop them.
    #[cfg(target_os = "linux")]
    fn spawn_job_with_term_ignoring_grandchild(
        registry: &Mutex<JobRegistry>,
        timeout_secs: u64,
    ) -> (Arc<JobRecord>, u32, PathBuf) {
        let dir = grandchild_test_dir("grandchild");
        let pidfile = dir.join("grandchild.pid");
        let script = format!(
            "trap '' TERM; sleep 30 & echo $! > {}; wait",
            pidfile.display()
        );
        let record = spawn_job_in_registry(
            registry,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), script],
                cwd: dir.clone(),
                stdin_data: Vec::new(),
                permission_mode: "read-only".to_string(),
                timeout_secs,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            10,
        )
        .unwrap();
        let grandchild_pid = wait_for_grandchild_pid(&pidfile);
        (record, grandchild_pid, dir)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_cancel_kills_grandchild_ignoring_term() {
        let registry = Mutex::new(JobRegistry::new());
        let (record, grandchild_pid, dir) = spawn_job_with_term_ignoring_grandchild(&registry, 30);
        assert!(pid_alive(grandchild_pid));

        let _ = dsh_run_cancel_in_registry(&registry, &json!({ "job_id": record.id }));
        let status = wait_until_terminal(&registry, &record.id);
        assert_eq!(status["status"], "cancelled");

        let dead = wait_pid_dead(grandchild_pid, Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(dead, "grandchild {grandchild_pid} survived cancel");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_timeout_kills_grandchild_ignoring_term() {
        let registry = Mutex::new(JobRegistry::new());
        let (record, grandchild_pid, dir) = spawn_job_with_term_ignoring_grandchild(&registry, 1);
        assert!(pid_alive(grandchild_pid));

        let status = wait_until_terminal(&registry, &record.id);
        assert_eq!(status["status"], "timed_out");

        let dead = wait_pid_dead(grandchild_pid, Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(dead, "grandchild {grandchild_pid} survived timeout");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_shutdown_stops_all_running_jobs_and_grandchildren() {
        let registry = Mutex::new(JobRegistry::new());
        let (record, grandchild_pid, dir) = spawn_job_with_term_ignoring_grandchild(&registry, 30);
        let plain = spawn_job_in_registry(
            &registry,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "exec sleep 30".to_string()],
                cwd: PathBuf::from("/tmp"),
                stdin_data: Vec::new(),
                permission_mode: "read-only".to_string(),
                timeout_secs: 30,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            10,
        )
        .unwrap();

        let report = shutdown_jobs_in_registry(&registry, Duration::from_secs(5));
        assert_eq!(report.requested, 2);
        assert_eq!(report.stopped, 2);
        assert!(report.still_running.is_empty());
        assert_eq!(report.remaining_in_flight_spawns, 0);

        assert_eq!(
            wait_until_terminal(&registry, &record.id)["status"],
            "cancelled"
        );
        assert_eq!(
            wait_until_terminal(&registry, &plain.id)["status"],
            "cancelled"
        );

        let dead = wait_pid_dead(grandchild_pid, Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(dead, "grandchild {grandchild_pid} survived shutdown");
    }

    #[test]
    fn test_spawn_failure_releases_reserved_slot() {
        let registry = Mutex::new(JobRegistry::new());
        for _ in 0..3 {
            let err = spawn_job_in_registry(
                &registry,
                SpawnSpec {
                    program: "/nonexistent/pc-bridge-no-such-program".to_string(),
                    args: Vec::new(),
                    cwd: PathBuf::from("/tmp"),
                    stdin_data: Vec::new(),
                    permission_mode: "read-only".to_string(),
                    timeout_secs: 5,
                    set_node_options: false,
                    notify_config: None,
                    lease_config: None,
                },
                1,
            )
            .err()
            .expect("spawn of a nonexistent program must fail");
            assert!(err.contains("failed to spawn"), "unexpected error: {err}");
            assert!(
                !err.contains("too many concurrent"),
                "slot leaked after spawn failure: {err}"
            );
        }
        assert_eq!(registry.lock().unwrap().reserved_slots, 0);
        assert_eq!(registry.lock().unwrap().occupied_slots(), 0);

        let record = spawn_job_in_registry(
            &registry,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "echo ok".to_string()],
                cwd: PathBuf::from("/tmp"),
                stdin_data: Vec::new(),
                permission_mode: "read-only".to_string(),
                timeout_secs: 5,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            1,
        )
        .unwrap();
        let status = wait_until_terminal(&registry, &record.id);
        assert_eq!(status["status"], "completed");
    }

    #[test]
    fn test_concurrent_spawn_respects_limit() {
        let registry = Arc::new(Mutex::new(JobRegistry::new()));
        let mut handles = Vec::new();
        for _ in 0..6 {
            let reg = Arc::clone(&registry);
            handles.push(thread::spawn(move || {
                spawn_job_in_registry(
                    &reg,
                    SpawnSpec {
                        program: "/bin/sh".to_string(),
                        args: vec!["-c".to_string(), "exec sleep 10".to_string()],
                        cwd: PathBuf::from("/tmp"),
                        stdin_data: Vec::new(),
                        permission_mode: "read-only".to_string(),
                        timeout_secs: 10,
                        set_node_options: false,
                        notify_config: None,
                        lease_config: None,
                    },
                    2,
                )
                .map(|record| record.id.clone())
            }));
        }
        let results: Vec<Result<String, String>> =
            handles.into_iter().map(|h| h.join().unwrap()).collect();
        let spawned: Vec<&String> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
        let rejected: Vec<&String> = results.iter().filter_map(|r| r.as_ref().err()).collect();
        assert_eq!(spawned.len(), 2, "results: {results:?}");
        assert_eq!(rejected.len(), 4, "results: {results:?}");
        assert!(
            rejected
                .iter()
                .all(|e| e.contains("too many concurrent dsh jobs")),
            "results: {results:?}"
        );

        for job_id in &spawned {
            let _ = dsh_run_cancel_in_registry(&registry, &json!({ "job_id": *job_id }));
        }
        for job_id in &spawned {
            assert_eq!(
                wait_until_terminal(&registry, job_id)["status"],
                "cancelled"
            );
        }
    }

    #[test]
    fn test_shutdown_rejects_new_spawns() {
        let registry = Mutex::new(JobRegistry::new());
        let report = shutdown_jobs_in_registry(&registry, Duration::from_secs(1));
        assert_eq!(report.requested, 0);
        assert_eq!(report.stopped, 0);
        assert!(report.still_running.is_empty());
        assert_eq!(report.remaining_in_flight_spawns, 0);

        let err = spawn_job_in_registry(
            &registry,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "echo should-not-run".to_string()],
                cwd: PathBuf::from("/tmp"),
                stdin_data: Vec::new(),
                permission_mode: "read-only".to_string(),
                timeout_secs: 5,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            4,
        )
        .err()
        .expect("spawn after shutdown must be rejected");
        assert!(err.contains("shutting down"), "unexpected error: {err}");
        assert_eq!(registry.lock().unwrap().reserved_slots, 0);
        assert!(registry.lock().unwrap().jobs.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_shutdown_aborts_and_waits_for_in_flight_spawn() {
        let registry = Arc::new(Mutex::new(JobRegistry::new()));
        let (tx_ready, rx_ready) = std::sync::mpsc::channel::<u32>();
        let (tx_proceed, rx_proceed) = std::sync::mpsc::channel::<()>();

        let reg_spawn = Arc::clone(&registry);
        let spawn_thread = thread::spawn(move || {
            let mut reservation = reserve_slot(&reg_spawn, 2, &[]).unwrap();
            let mut cmd = std::process::Command::new("/bin/sh");
            cmd.args(["-c", "exec sleep 30"])
                .current_dir("/tmp")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0);
            let mut child = cmd.spawn().unwrap();
            let pid = child.id();
            tx_ready.send(pid).unwrap();
            rx_proceed.recv().unwrap();

            let record = Arc::new(JobRecord {
                id: next_job_id(),
                cwd: PathBuf::from("/tmp"),
                permission_mode: "read-only".to_string(),
                timeout_secs: 30,
                lease_resource_key: None,
                add_dirs: Vec::new(),
                prompt_summary: String::new(),
                started_at: Instant::now(),
                started_at_unix_secs: 0,
                state: Arc::new(Mutex::new(JobState {
                    status: JobStatus::Running,
                    exit_code: None,
                    finished_elapsed_secs: None,
                    error: None,
                })),
                stdout: Arc::new(Mutex::new(StreamBuf::new())),
                stderr: Arc::new(Mutex::new(StreamBuf::new())),
                cancel_requested: Arc::new(AtomicBool::new(false)),
            });
            publish_job_in_registry(&reg_spawn, &record, &mut reservation, &mut child)
        });

        let child_pid = rx_ready.recv().unwrap();
        assert!(pid_alive(child_pid));

        let reg_shutdown = Arc::clone(&registry);
        let shutdown_thread =
            thread::spawn(move || shutdown_jobs_in_registry(&reg_shutdown, Duration::from_secs(5)));

        // Wait until shutdown has flipped `shutting_down = true` while the
        // reservation is still held.
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if registry.lock().unwrap().shutting_down {
                break;
            }
            assert!(Instant::now() < deadline, "shutdown flag was not set");
            thread::sleep(Duration::from_millis(10));
        }

        tx_proceed.send(()).unwrap();
        let publish_res = spawn_thread.join().unwrap();
        let err = publish_res.expect_err("in-flight publish during shutdown must abort");
        assert!(err.contains("shutting down"), "unexpected error: {err}");

        let report = shutdown_thread.join().unwrap();
        assert_eq!(report.requested, 0);
        assert_eq!(report.stopped, 0);
        assert!(report.still_running.is_empty());
        assert_eq!(report.remaining_in_flight_spawns, 0);
        assert!(registry.lock().unwrap().jobs.is_empty());
        assert_eq!(registry.lock().unwrap().reserved_slots, 0);
        assert!(
            wait_pid_dead(child_pid, Duration::from_secs(2)),
            "in-flight child {child_pid} survived shutdown abort"
        );
    }

    #[test]
    fn test_shutdown_report_tracks_still_running_on_zero_grace() {
        let registry = Mutex::new(JobRegistry::new());
        let job = spawn_job_in_registry(
            &registry,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "exec sleep 30".to_string()],
                cwd: PathBuf::from("/tmp"),
                stdin_data: Vec::new(),
                permission_mode: "read-only".to_string(),
                timeout_secs: 30,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            4,
        )
        .unwrap();

        let report = shutdown_jobs_in_registry(&registry, Duration::ZERO);
        assert_eq!(report.requested, 1);
        assert_eq!(report.stopped + report.still_running.len(), 1);
        assert_eq!(report.remaining_in_flight_spawns, 0);

        let status = wait_until_terminal(&registry, &job.id);
        assert_eq!(status["status"], "cancelled");
    }

    #[test]
    fn test_resolve_dsh_cwd_contract() {
        let tmp_canon = std::fs::canonicalize("/tmp").unwrap();
        let allowed_with_tmp = vec![tmp_canon.clone()];
        assert_eq!(
            resolve_dsh_cwd(&json!({}), &allowed_with_tmp).unwrap(),
            tmp_canon
        );
        assert_eq!(
            resolve_dsh_cwd(&json!({ "cwd": "   " }), &allowed_with_tmp).unwrap(),
            tmp_canon
        );

        let isolated = env::temp_dir().join(format!("pc-bridge-cwd-test-{}", current_unix_secs()));
        std::fs::create_dir_all(&isolated).unwrap();
        let isolated_canon = std::fs::canonicalize(&isolated).unwrap();
        let allowed_no_tmp = vec![isolated_canon.clone()];

        let err = resolve_dsh_cwd(&json!({}), &allowed_no_tmp).unwrap_err();
        assert!(err.contains("default cwd '/tmp' is outside allowed roots"));
        assert_eq!(
            resolve_dsh_cwd(
                &json!({ "cwd": isolated_canon.display().to_string() }),
                &allowed_no_tmp
            )
            .unwrap(),
            isolated_canon
        );
        let _ = std::fs::remove_dir_all(&isolated);
    }

    #[test]
    fn test_allow_actions_false_blocks_all_dsh_run_tools() {
        let cfg = Config {
            bind: "127.0.0.1:8088".to_string(),
            token: "tok".to_string(),
            allowed_roots: vec![PathBuf::from("/tmp")],
            allow_actions: false,
            allow_danger_full_access: false,
            allow_agy_auto: false,
            max_concurrent_dsh_jobs: 4,
            max_concurrent_agy_jobs: 10,
            notify_on_job_finish: false,
            adb_model: "TEST".to_string(),
            ha_url: "http://127.0.0.1:8123".to_string(),
            ha_token_file: PathBuf::from("/nonexistent"),
            ntfy_topic: None,
            audit_log_path: PathBuf::from("/tmp/pc-bridge-test-audit.jsonl"),
            hub_root: PathBuf::from("/tmp/pc-bridge-test-hub"),
            dsh_models_file: PathBuf::from("/tmp/pc-bridge-dsh_jobs-test-dsh-models.json"),
            dsh_model_health_file: PathBuf::from(
                "/tmp/pc-bridge-dsh_jobs-test-dsh-model-health.json",
            ),
        };
        for err in [
            dsh_run_start(&json!({ "prompt": "hi" }), &cfg).unwrap_err(),
            dsh_run_status(&json!({}), &cfg).unwrap_err(),
            dsh_run_cancel(&json!({ "job_id": "dsh-1-1" }), &cfg).unwrap_err(),
        ] {
            assert!(err.contains("action disabled (Phase 1)"));
            assert!(err.contains("PC_BRIDGE_ALLOW_ACTIONS=true"));
        }
    }

    #[test]
    fn test_status_observability_fields() {
        let registry = Mutex::new(JobRegistry::new());
        let job = spawn_job_in_registry(
            &registry,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "printf hello; printf err >&2".to_string()],
                cwd: PathBuf::from("/tmp"),
                stdin_data: Vec::new(),
                permission_mode: "read-only".to_string(),
                timeout_secs: 30,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            4,
        )
        .unwrap();

        let single = wait_until_terminal(&registry, &job.id);
        assert_eq!(single["status"], "completed");
        assert!(single["started_at_unix_secs"].as_u64().unwrap() > 0);
        assert_eq!(single["cancel_requested"], false);
        assert_eq!(single["stdout_bytes"], 5);
        assert_eq!(single["stderr_bytes"], 3);

        let cfg = dummy_dsh_config(DangerFullAccessPolicy::Disabled);
        let list_text = dsh_run_status_in_registry(&registry, &json!({}), &cfg).unwrap();
        let list: Value = serde_json::from_str(&list_text).unwrap();
        assert_eq!(list["running_count"], 0);
        assert_eq!(list["reserved_slots"], 0);
        assert_eq!(list["occupied_slots"], 0);
        assert_eq!(list["retained_count"], 1);
        assert_eq!(list["shutting_down"], false);
        let item = &list["jobs"][0];
        assert_eq!(item["job_id"], job.id);
        assert_eq!(item["timeout_secs"], 30);
        assert_eq!(item["cancel_requested"], false);
        assert_eq!(item["stdout_bytes"], 5);
        assert_eq!(item["stderr_bytes"], 3);
        assert_eq!(item["stdout_truncated"], false);
        assert_eq!(item["stderr_truncated"], false);
    }

    #[test]
    fn test_format_job_status_redacts_known_secrets_without_corrupting_code_examples() {
        let registry = Mutex::new(JobRegistry::new());
        let mut cfg = dummy_dsh_config(DangerFullAccessPolicy::Disabled);
        cfg.token = "bridge-super-secret-token-value".to_string();
        cfg.ntfy_topic = Some("bridge-ntfy-topic-secret".to_string());
        let cmd_script = format!(
            "printf 'tok={} api_key=example_doc_value'; printf 'topic={}' >&2",
            cfg.token,
            cfg.ntfy_topic.as_deref().unwrap()
        );
        let job = spawn_job_in_registry(
            &registry,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), cmd_script],
                cwd: PathBuf::from("/tmp"),
                stdin_data: Vec::new(),
                permission_mode: "read-only".to_string(),
                timeout_secs: 30,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            4,
        )
        .unwrap();

        let _ = wait_until_terminal(&registry, &job.id);
        let raw =
            dsh_run_status_in_registry(&registry, &json!({ "job_id": job.id }), &cfg).unwrap();
        let status: Value = serde_json::from_str(&raw).unwrap();
        let stdout = status["stdout"].as_str().unwrap();
        let stderr = status["stderr"].as_str().unwrap();
        assert!(!stdout.contains(&cfg.token), "stdout leaked bridge token");
        assert!(
            stdout.contains("api_key=example_doc_value"),
            "stdout code example was unexpectedly corrupted: {stdout}"
        );
        assert!(
            !stderr.contains("bridge-ntfy-topic-secret"),
            "stderr leaked ntfy topic"
        );
        assert!(stdout.contains("[REDACTED]"));
        assert!(stderr.contains("[REDACTED]"));
    }

    #[test]
    fn test_workspace_write_conflict_blocks_overlapping_cwd_and_allows_distinct_worktrees() {
        let registry = Mutex::new(JobRegistry::new());
        let base = env::temp_dir().join(format!("pc-bridge-cwd-guard-{}", current_unix_secs()));
        let sub = base.join("sub");
        let other = env::temp_dir().join(format!("pc-bridge-cwd-other-{}", current_unix_secs()));
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(&other).unwrap();

        let j1 = spawn_job_in_registry(
            &registry,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "exec sleep 10".to_string()],
                cwd: base.clone(),
                stdin_data: Vec::new(),
                permission_mode: "workspace-write".to_string(),
                timeout_secs: 10,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            4,
        )
        .unwrap();

        let err_same = spawn_job_in_registry(
            &registry,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "echo same".to_string()],
                cwd: base.clone(),
                stdin_data: Vec::new(),
                permission_mode: "workspace-write".to_string(),
                timeout_secs: 10,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            4,
        )
        .err()
        .expect("same cwd workspace-write must conflict");
        assert!(err_same.contains("workspace write conflict"));
        assert!(err_same.contains(&j1.id));

        let err_sub = spawn_job_in_registry(
            &registry,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "echo sub".to_string()],
                cwd: sub.clone(),
                stdin_data: Vec::new(),
                permission_mode: "workspace-write".to_string(),
                timeout_secs: 10,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            4,
        )
        .err()
        .expect("nested cwd workspace-write must conflict");
        assert!(err_sub.contains("workspace write conflict"));

        let ro = spawn_job_in_registry(
            &registry,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "echo ro".to_string()],
                cwd: base.clone(),
                stdin_data: Vec::new(),
                permission_mode: "read-only".to_string(),
                timeout_secs: 10,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            4,
        )
        .expect("read-only on same cwd must be allowed");

        let wt = spawn_job_in_registry(
            &registry,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "echo wt".to_string()],
                cwd: other.clone(),
                stdin_data: Vec::new(),
                permission_mode: "workspace-write".to_string(),
                timeout_secs: 10,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            4,
        )
        .expect("distinct worktree cwd must be allowed");

        let _ = wait_until_terminal(&registry, &ro.id);
        let _ = wait_until_terminal(&registry, &wt.id);
        j1.cancel_requested.store(true, Ordering::Relaxed);
        let _ = wait_until_terminal(&registry, &j1.id);

        let j_after = spawn_job_in_registry(
            &registry,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "echo after".to_string()],
                cwd: base.clone(),
                stdin_data: Vec::new(),
                permission_mode: "workspace-write".to_string(),
                timeout_secs: 10,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            4,
        )
        .expect("workspace-write after prior job completes must succeed");
        let _ = wait_until_terminal(&registry, &j_after.id);

        let _ = std::fs::remove_dir_all(base);
        let _ = std::fs::remove_dir_all(other);
    }

    fn temp_hub_config() -> (Config, PathBuf) {
        static LEASE_TEST_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = LEASE_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = crate::security::home_dir()
            .unwrap()
            .join(".cache")
            .join(format!(
                "pc-bridge-dsh-lease-test-{}-{}-{}",
                std::process::id(),
                current_unix_secs(),
                seq
            ));
        let hub = dir.join("hub");
        let work = dir.join("my-repo");
        std::fs::create_dir_all(&hub).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        let mut cfg = dummy_dsh_config(DangerFullAccessPolicy::Disabled);
        cfg.allow_actions = true;
        cfg.allowed_roots = vec![dir.clone(), PathBuf::from("/tmp")];
        cfg.hub_root = hub;
        (cfg, work)
    }

    #[test]
    fn write_job_auto_acquires_and_releases_workspace_lease() {
        let (cfg, work) = temp_hub_config();
        let reg = Mutex::new(JobRegistry::new());
        let expected_key = crate::claims::workspace_resource_key(&work);

        let rec = spawn_job_in_registry(
            &reg,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "exec sleep 10".to_string()],
                cwd: work.clone(),
                stdin_data: Vec::new(),
                permission_mode: "workspace-write".to_string(),
                timeout_secs: 10,
                set_node_options: false,
                notify_config: None,
                lease_config: Some(cfg.clone()),
            },
            2,
        )
        .expect("write job should acquire auto-lease");

        assert_eq!(
            rec.lease_resource_key.as_deref(),
            Some(expected_key.as_str())
        );
        let list_raw = crate::claims::claim_list(&cfg, &json!({})).unwrap();
        let list: Value = serde_json::from_str(&list_raw).unwrap();
        assert_eq!(list["active_count"], 1);
        assert_eq!(list["active"][0]["resource_key"], expected_key);
        assert_eq!(list["active"][0]["holder"], format!("dsh:{}", rec.id));

        rec.cancel_requested.store(true, Ordering::Relaxed);
        wait_until_terminal(&reg, &rec.id);
        // Auto-leases are released BEFORE update_state(), so the lease must
        // already be gone with zero polling as soon as terminal status is observed.
        let after_raw = crate::claims::claim_list(&cfg, &json!({})).unwrap();
        let after: Value = serde_json::from_str(&after_raw).unwrap();
        assert_eq!(
            after["active_count"], 0,
            "auto-lease must already be released when terminal status is observed"
        );

        let _ = std::fs::remove_dir_all(work.parent().unwrap());
    }

    #[test]
    fn write_job_rejects_when_another_harness_holds_workspace_lease() {
        let (cfg, work) = temp_hub_config();
        let reg = Mutex::new(JobRegistry::new());
        let key = crate::claims::workspace_resource_key(&work);

        crate::claims::claim_acquire(
            &cfg,
            &json!({
                "resource_key": key,
                "holder": "opencode:session-1",
                "ttl_secs": 300,
                "ref": "manual-edit"
            }),
        )
        .unwrap();

        let err = spawn_job_in_registry(
            &reg,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "echo blocked".to_string()],
                cwd: work.clone(),
                stdin_data: Vec::new(),
                permission_mode: "workspace-write".to_string(),
                timeout_secs: 10,
                set_node_options: false,
                notify_config: None,
                lease_config: Some(cfg.clone()),
            },
            2,
        )
        .err()
        .expect("write job must be rejected when another harness holds lease");
        assert!(
            err.contains("workspace lease conflict"),
            "unexpected error: {err}"
        );
        assert!(
            err.contains("opencode:session-1"),
            "unexpected error: {err}"
        );

        // Read-only job on the same directory must still succeed.
        let ro = spawn_job_in_registry(
            &reg,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "echo ro-ok".to_string()],
                cwd: work.clone(),
                stdin_data: Vec::new(),
                permission_mode: "read-only".to_string(),
                timeout_secs: 10,
                set_node_options: false,
                notify_config: None,
                lease_config: Some(cfg.clone()),
            },
            2,
        )
        .expect("read-only job should not be blocked by write lease");
        assert!(ro.lease_resource_key.is_none());
        wait_until_terminal(&reg, &ro.id);

        let _ = std::fs::remove_dir_all(work.parent().unwrap());
    }

    #[test]
    fn spawn_failure_releases_auto_lease() {
        let (cfg, work) = temp_hub_config();
        let reg = Mutex::new(JobRegistry::new());

        let err = spawn_job_in_registry(
            &reg,
            SpawnSpec {
                program: "/nonexistent/pc-bridge-no-such-program".to_string(),
                args: Vec::new(),
                cwd: work.clone(),
                stdin_data: Vec::new(),
                permission_mode: "workspace-write".to_string(),
                timeout_secs: 10,
                set_node_options: false,
                notify_config: None,
                lease_config: Some(cfg.clone()),
            },
            2,
        )
        .err()
        .expect("spawn must fail");
        assert!(err.contains("failed to spawn"), "unexpected error: {err}");

        let list_raw = crate::claims::claim_list(&cfg, &json!({})).unwrap();
        let list: Value = serde_json::from_str(&list_raw).unwrap();
        assert_eq!(
            list["active_count"], 0,
            "auto-lease must be released on spawn failure"
        );

        let _ = std::fs::remove_dir_all(work.parent().unwrap());
    }

    #[test]
    fn write_job_detects_conflict_and_acquires_lease_for_add_dirs() {
        let (cfg, work) = temp_hub_config();
        let extra = work.parent().unwrap().join("extra-repo");
        let other = work.parent().unwrap().join("other-repo");
        std::fs::create_dir_all(&extra).unwrap();
        std::fs::create_dir_all(&other).unwrap();

        let reg = Mutex::new(JobRegistry::new());
        let expected_work_key = crate::claims::workspace_resource_key(&work);
        let expected_extra_key = crate::claims::workspace_resource_key(&extra);
        assert_ne!(expected_work_key, expected_extra_key);

        let rec = spawn_job_in_registry(
            &reg,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec![
                    "-c".to_string(),
                    "exec sleep 10".to_string(),
                    "--".to_string(),
                    "--add-dir".to_string(),
                    extra.display().to_string(),
                ],
                cwd: work.clone(),
                stdin_data: Vec::new(),
                permission_mode: "workspace-write".to_string(),
                timeout_secs: 10,
                set_node_options: false,
                notify_config: None,
                lease_config: Some(cfg.clone()),
            },
            3,
        )
        .expect("write job with add_dirs should start");

        // Both cwd and add_dir should have active auto-leases.
        let list_raw = crate::claims::claim_list(&cfg, &json!({})).unwrap();
        let list: Value = serde_json::from_str(&list_raw).unwrap();
        assert_eq!(list["active_count"], 2);
        let keys: Vec<&str> = list["active"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v["resource_key"].as_str())
            .collect();
        assert!(keys.contains(&expected_work_key.as_str()));
        assert!(keys.contains(&expected_extra_key.as_str()));

        // Another write job targeting `extra` as its cwd must conflict.
        let err1 = spawn_job_in_registry(
            &reg,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "echo blocked".to_string()],
                cwd: extra.clone(),
                stdin_data: Vec::new(),
                permission_mode: "workspace-write".to_string(),
                timeout_secs: 10,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            3,
        )
        .err()
        .expect("write job whose cwd overlaps active job add_dir must fail");
        assert!(err1.contains("workspace write conflict"), "got {err1}");

        // Another write job targeting `other` with `--add-dir <work>` must conflict.
        let err2 = spawn_job_in_registry(
            &reg,
            SpawnSpec {
                program: "/bin/sh".to_string(),
                args: vec![
                    "-c".to_string(),
                    "echo blocked".to_string(),
                    "--".to_string(),
                    "--add-dir".to_string(),
                    work.display().to_string(),
                ],
                cwd: other.clone(),
                stdin_data: Vec::new(),
                permission_mode: "workspace-write".to_string(),
                timeout_secs: 10,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            3,
        )
        .err()
        .expect("write job whose add_dir overlaps active job cwd must fail");
        assert!(err2.contains("workspace write conflict"), "got {err2}");

        rec.cancel_requested.store(true, Ordering::Relaxed);
        wait_until_terminal(&reg, &rec.id);
        let after_raw = crate::claims::claim_list(&cfg, &json!({})).unwrap();
        let after: Value = serde_json::from_str(&after_raw).unwrap();
        assert_eq!(
            after["active_count"], 0,
            "auto-leases for cwd and add_dir must already be released on terminal status"
        );

        let _ = std::fs::remove_dir_all(work.parent().unwrap());
    }

    #[test]
    fn test_validate_agy_model_allowlist() {
        assert_eq!(
            validate_agy_model("gemini-4-neon-medium").unwrap(),
            "gemini-4-neon-medium"
        );
        assert_eq!(
            validate_agy_model("  claude-opus-5-5-high  ").unwrap(),
            "claude-opus-5-5-high"
        );
        assert_eq!(
            validate_agy_model("claude-sonnet-5-5-medium").unwrap(),
            "claude-sonnet-5-5-medium"
        );
        assert!(validate_agy_model("").is_err());
        assert!(validate_agy_model("claude-sonnet-5-5-").is_err());
        assert!(validate_agy_model("claude-sonnet-5-5-high;rm -rf /").is_err());
        assert!(validate_agy_model("gpt-4o").is_err());
        assert!(validate_agy_model("gemini-4-neon-high").is_err());
    }

    #[test]
    fn test_agy_run_start_rejects_disabled_outside_cwd_and_bad_model() {
        let disabled_cfg = Config {
            allow_actions: true,
            allow_agy_auto: false,
            ..Config::test_default()
        };
        let err = agy_run_start(&json!({ "prompt": "hi" }), &disabled_cfg).unwrap_err();
        assert_eq!(err, AGY_AUTO_DISABLED_ERROR);

        let enabled_cfg = Config {
            allow_actions: true,
            allow_agy_auto: true,
            ..Config::test_default()
        };
        let bad_model = agy_run_start(
            &json!({ "prompt": "hi", "model": "not-allowed-model" }),
            &enabled_cfg,
        )
        .unwrap_err();
        assert!(bad_model.contains("allowlist"), "err={bad_model}");

        let outside_cwd =
            agy_run_start(&json!({ "prompt": "hi", "cwd": "/etc" }), &enabled_cfg).unwrap_err();
        assert!(
            outside_cwd.to_ascii_lowercase().contains("allowed")
                || outside_cwd.to_ascii_lowercase().contains("root")
                || outside_cwd.to_ascii_lowercase().contains("sensitive"),
            "err={outside_cwd}"
        );
    }

    #[test]
    fn test_agy_registry_enforces_configurable_concurrency_cap() {
        assert_eq!(MAX_CONCURRENT_AGY_JOBS, 10);
        let registry = Mutex::new(JobRegistry::new());
        let base = std::env::temp_dir().join(format!("pc-bridge-agy-cap-{}", std::process::id()));
        let dir1 = base.join("repo1");
        let dir2 = base.join("repo2");
        let dir3 = base.join("repo3");
        let _ = std::fs::create_dir_all(&dir1);
        let _ = std::fs::create_dir_all(&dir2);
        let _ = std::fs::create_dir_all(&dir3);

        let first = spawn_job_in_registry_with_meta(
            &registry,
            SpawnSpec {
                program: "sh".to_string(),
                args: vec!["-c".to_string(), "sleep 5".to_string()],
                cwd: dir1,
                stdin_data: Vec::new(),
                permission_mode: PermissionMode::DEFAULT.as_str().to_string(),
                timeout_secs: 30,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            2,
            "agy",
            Some("first agy job".to_string()),
            Some("agy_run_start (gemini-4-neon-medium)".to_string()),
        )
        .expect("first agy job should start");
        assert!(first.id.starts_with("agy-"), "id={}", first.id);

        let second = spawn_job_in_registry_with_meta(
            &registry,
            SpawnSpec {
                program: "sh".to_string(),
                args: vec!["-c".to_string(), "sleep 5".to_string()],
                cwd: dir2,
                stdin_data: Vec::new(),
                permission_mode: PermissionMode::DEFAULT.as_str().to_string(),
                timeout_secs: 30,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            2,
            "agy",
            Some("second agy job".to_string()),
            Some("agy_run_start (gemini-4-neon-medium)".to_string()),
        )
        .expect("second agy job should start within cap 2");
        assert!(second.id.starts_with("agy-"), "id={}", second.id);

        let third_res = spawn_job_in_registry_with_meta(
            &registry,
            SpawnSpec {
                program: "sh".to_string(),
                args: vec!["-c".to_string(), "sleep 5".to_string()],
                cwd: dir3,
                stdin_data: Vec::new(),
                permission_mode: PermissionMode::DEFAULT.as_str().to_string(),
                timeout_secs: 30,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            2,
            "agy",
            Some("third agy job".to_string()),
            Some("agy_run_start (gemini-4-neon-medium)".to_string()),
        );
        let third_err = match third_res {
            Ok(_) => panic!("expected third agy job to be rejected by concurrency cap 2"),
            Err(e) => e,
        };
        assert!(
            third_err.contains("max 2"),
            "expected concurrency cap error, got: {third_err}"
        );

        let _ = dsh_run_cancel_in_registry(&registry, &json!({ "job_id": first.id }));
        let _ = dsh_run_cancel_in_registry(&registry, &json!({ "job_id": second.id }));
        let _ = shutdown_jobs_in_registry(&registry, Duration::from_secs(2));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_agy_prompt_add_dir_token_is_not_parsed_as_add_dir() {
        let registry = Mutex::new(JobRegistry::new());
        let job = spawn_job_in_registry_with_meta(
            &registry,
            SpawnSpec {
                program: "sh".to_string(),
                args: vec![
                    "-p".to_string(),
                    "--add-dir".to_string(),
                    "--model".to_string(),
                    "gemini-4-neon-medium".to_string(),
                ],
                cwd: std::env::temp_dir(),
                stdin_data: Vec::new(),
                permission_mode: PermissionMode::ReadOnly.as_str().to_string(),
                timeout_secs: 30,
                set_node_options: false,
                notify_config: None,
                lease_config: None,
            },
            MAX_CONCURRENT_AGY_JOBS,
            "agy",
            Some("--add-dir".to_string()),
            Some("agy_run_start (gemini-4-neon-medium)".to_string()),
        )
        .expect("agy job should spawn");
        assert!(
            job.add_dirs.is_empty(),
            "agy prompt '--add-dir' must not be parsed as add_dir: {:?}",
            job.add_dirs
        );
        let _ = shutdown_jobs_in_registry(&registry, Duration::from_secs(2));
    }

    #[test]
    fn test_validate_dsh_model_allowlist() {
        for allowed in ALLOWED_DSH_MODELS {
            let (provider, model) = validate_dsh_model(allowed).unwrap();
            assert!(!provider.is_empty() && !model.is_empty());
        }
        assert_eq!(
            validate_dsh_model("  opencode-go/beam-contributor  ").unwrap(),
            ("opencode-go", "beam-contributor")
        );
        assert_eq!(
            validate_dsh_model("opencode-go-responses/iceman-contributor-free").unwrap(),
            ("opencode-go-responses", "iceman-contributor-free")
        );
        assert!(validate_dsh_model("").is_err());
        assert!(validate_dsh_model("console-openrouter/google/gemma-4-31b-it:free").is_err());
        assert!(validate_dsh_model("opencode-go/hy4-flash").is_err());
        assert!(validate_dsh_model("opencode-go-responses/muse-ember-1.1-free").is_err());
        assert!(validate_dsh_model("opencode-go/deepseek-v4.1-flash;rm -rf /").is_err());
        assert!(validate_dsh_model("unknown/model").is_err());
    }

    #[test]
    fn test_write_dsh_model_patch_format_and_cleanup() {
        let guard = write_dsh_model_patch("opencode-go-responses", "subq-savant-1.4-free").unwrap();
        let path = guard.path().to_path_buf();
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.starts_with("- "));
        let parsed: Value = serde_json::from_str(content.trim_start_matches("- ").trim()).unwrap();
        assert_eq!(parsed["id"], "agent-default-model");
        assert_eq!(parsed["config"]["provider"], "opencode-go-responses");
        assert_eq!(parsed["config"]["model"], "subq-savant-1.4-free");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        drop(guard);
        assert!(!path.exists());
    }

    #[test]
    fn test_dsh_run_start_rejects_disallowed_model() {
        let cfg = Config {
            allow_actions: true,
            ..Config::test_default()
        };
        let err = dsh_run_start(
            &json!({
                "prompt": "hi",
                "cwd": std::env::temp_dir().display().to_string(),
                "model": "opencode-go/hy4-flash"
            }),
            &cfg,
        )
        .unwrap_err();
        assert!(err.contains("not in DSH catalog"), "got {err}");
    }
}
