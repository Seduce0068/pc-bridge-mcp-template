use super::registry::*;
use crate::security::{
    Config, DangerFullAccessPolicy, redact_secrets, resolve_allowed_path, scrubbed_command,
};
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

// Upper bound on how long a reaped job waits for its stdout/stderr readers to
// hit EOF. A grandchild that inherited the pipes can keep them open forever.
const PIPE_DRAIN_GRACE: Duration = Duration::from_millis(500);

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

pub(super) fn validate_permission_mode(
    raw: &str,
    policy: DangerFullAccessPolicy,
) -> Result<&'static str, String> {
    PermissionMode::parse(raw, policy).map(PermissionMode::as_str)
}

pub(super) fn parse_timeout_secs(args: &Value) -> Result<u64, String> {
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

// INVARIANT: jobs are spawned with process_group(0) on Unix, so the child
// pid is also its process-group id. Signalling `-pgid` therefore reaches the
// leader and every descendant that stayed in the group (grandchildren).
// Descendants that explicitly detach into a new session/group (e.g. `setsid`)
// are outside PGID containment and rely on systemd cgroup cleanup on stop.
// `unsafe` is forbidden in this crate, so group signalling goes through the
// external `kill` utility (procps-ng) instead of libc `killpg`.
#[cfg(unix)]
pub(super) fn signal_process_group(pgid: i32, signal: &str) -> bool {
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
pub(super) fn process_group_alive(pgid: i32) -> bool {
    signal_process_group(pgid, "0")
}

pub(super) fn terminate_child_group(child: &mut Child) {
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

    let (tx_out, rx_out) = mpsc::channel();
    let t_out = thread::spawn(move || {
        read_stream_into(stdout_pipe, stdout);
        let _ = tx_out.send(());
    });
    let (tx_err, rx_err) = mpsc::channel();
    let t_err = thread::spawn(move || {
        read_stream_into(stderr_pipe, stderr);
        let _ = tx_err.send(());
    });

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

        // Mark terminal as soon as the child is reaped. A grandchild that inherited
        // stdout/stderr keeps the pipes open past EOF, so an unbounded join here would
        // leave the job running forever and pin its concurrency slot. The drain below
        // is bounded; on expiry the readers are detached and keep appending output
        // until they reach EOF.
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

        update_state();
        let drain_deadline = Instant::now() + PIPE_DRAIN_GRACE;
        let rem = drain_deadline.saturating_duration_since(Instant::now());
        if rx_out.recv_timeout(rem).is_ok() {
            let _ = t_out.join();
        }
        let rem = drain_deadline.saturating_duration_since(Instant::now());
        if rx_err.recv_timeout(rem).is_ok() {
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
