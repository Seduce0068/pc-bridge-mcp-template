use crate::security::{Config, resolve_allowed_path, trim_incomplete_utf8_tail};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::env;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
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
}

impl StreamBuf {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            truncated: false,
        }
    }

    fn append_capped(&mut self, chunk: &[u8], cap: usize) {
        if self.bytes.len() < cap {
            let take = (cap - self.bytes.len()).min(chunk.len());
            self.bytes.extend_from_slice(&chunk[..take]);
            if take < chunk.len() {
                self.truncated = true;
            }
        } else if !chunk.is_empty() {
            self.truncated = true;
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
    started_at: Instant,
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

struct JobRegistry {
    jobs: VecDeque<Arc<JobRecord>>,
    reserved_slots: usize,
    shutting_down: bool,
}

impl JobRegistry {
    fn new() -> Self {
        Self {
            jobs: VecDeque::new(),
            reserved_slots: 0,
            shutting_down: false,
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

fn global_registry() -> &'static Mutex<JobRegistry> {
    static REGISTRY: OnceLock<Mutex<JobRegistry>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(JobRegistry::new()))
}

fn next_job_id() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("dsh-{secs}-{seq}")
}

fn validate_permission_mode(
    raw: &str,
    allow_danger_full_access: bool,
) -> Result<&'static str, String> {
    match raw {
        "read-only" => Ok("read-only"),
        "workspace-write" => Ok("workspace-write"),
        "danger-full-access" => {
            if allow_danger_full_access {
                Ok("danger-full-access")
            } else {
                Err(
                    "permission_mode 'danger-full-access' is disabled (set PC_BRIDGE_ALLOW_DANGER_FULL_ACCESS=true to enable)"
                        .to_string(),
                )
            }
        }
        _ => Err(
            "permission_mode must be one of: read-only, workspace-write, danger-full-access"
                .to_string(),
        ),
    }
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
        match Command::new(program)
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
}

impl SlotReservation<'_> {
    fn release(&mut self, reg: &mut JobRegistry) {
        if self.active {
            reg.reserved_slots = reg.reserved_slots.saturating_sub(1);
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
            }
            Err(poisoned) => {
                let mut reg = poisoned.into_inner();
                reg.reserved_slots = reg.reserved_slots.saturating_sub(1);
            }
        }
    }
}

fn reserve_slot<'a>(
    registry: &'a Mutex<JobRegistry>,
    max_concurrent_jobs: usize,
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
    reg.reserved_slots += 1;
    Ok(SlotReservation {
        registry,
        active: true,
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
    shutdown_jobs_in_registry(global_registry(), grace)
}

fn spawn_job_in_registry(
    registry: &Mutex<JobRegistry>,
    spec: SpawnSpec,
    max_concurrent_jobs: usize,
) -> Result<Arc<JobRecord>, String> {
    // Phase 1 (short lock): reserve a slot, then release the registry lock
    // before spawning so a slow spawn/stdin write cannot block other jobs.
    // The reservation guard frees the slot on any early return (RAII).
    let mut reservation = reserve_slot(registry, max_concurrent_jobs)?;

    // Phase 2 (no registry lock held): build and spawn the child. On Unix
    // process_group(0) gives the child its own process group (pgid == pid).
    let mut cmd = Command::new(&spec.program);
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
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn {}: {e}", spec.program))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&spec.stdin_data);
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

    let job_id = next_job_id();
    let state = Arc::new(Mutex::new(JobState {
        status: JobStatus::Running,
        exit_code: None,
        finished_elapsed_secs: None,
        error: None,
    }));
    let stdout = Arc::new(Mutex::new(StreamBuf::new()));
    let stderr = Arc::new(Mutex::new(StreamBuf::new()));
    let cancel_requested = Arc::new(AtomicBool::new(false));

    let record = Arc::new(JobRecord {
        id: job_id,
        cwd: spec.cwd,
        permission_mode: spec.permission_mode,
        timeout_secs: spec.timeout_secs,
        started_at,
        state: Arc::clone(&state),
        stdout: Arc::clone(&stdout),
        stderr: Arc::clone(&stderr),
        cancel_requested: Arc::clone(&cancel_requested),
    });

    // Phase 3 (short lock): publish the job and convert the reservation in
    // the same critical section so the slot is never lost or double-counted.
    // If shutdown started during Phase 2, abort and terminate the child group.
    publish_job_in_registry(registry, &record, &mut reservation, &mut child)?;

    let t_out = thread::spawn(move || read_stream_into(stdout_pipe, stdout));
    let t_err = thread::spawn(move || read_stream_into(stderr_pipe, stderr));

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
                            Some(format!("dsh timed out after {}s", timeout.as_secs())),
                        );
                    }
                    thread::sleep(Duration::from_millis(100));
                }
                Err(e) => {
                    terminate_child_group(&mut child);
                    break (
                        JobStatus::Failed,
                        None,
                        Some(format!("wait failed for dsh: {e}")),
                    );
                }
            }
        };

        // On normal exit, drain pipes before marking terminal so callers see full output.
        // On cancel/timeout, mark terminal immediately so grandchild-held pipes cannot stall status.
        let update_state = || {
            if let Ok(mut st) = state.lock() {
                st.status = final_status;
                st.exit_code = exit_code;
                st.finished_elapsed_secs = Some(started_at.elapsed().as_secs());
                st.error = err_msg;
            }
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
    });

    Ok(record)
}

pub fn dsh_run_start(args: &Value, config: &Config) -> Result<String, String> {
    if !config.allow_actions {
        return Err("action disabled (Phase 1)".to_string());
    }

    let prompt = args
        .get("prompt")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing string parameter: prompt".to_string())?
        .trim();
    if prompt.is_empty() || prompt.chars().count() > MAX_PROMPT_CHARS {
        return Err(format!("prompt must be 1..={MAX_PROMPT_CHARS} characters"));
    }

    let cwd = match args.get("cwd").and_then(|v| v.as_str()) {
        Some(raw) if !raw.trim().is_empty() => {
            let resolved = resolve_allowed_path(raw, &config.allowed_roots)?;
            if !resolved.is_dir() {
                return Err("cwd must be a directory".to_string());
            }
            resolved
        }
        _ => Path::new("/tmp").to_path_buf(),
    };

    let mode_raw = args
        .get("permission_mode")
        .and_then(|v| v.as_str())
        .unwrap_or("workspace-write");
    let permission_mode = validate_permission_mode(mode_raw, config.allow_danger_full_access)?;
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

    let mut cmd_args = vec![
        "--profile".to_string(),
        "headless".to_string(),
        "--permission-mode".to_string(),
        permission_mode.to_string(),
        "--approval-policy".to_string(),
        "never".to_string(),
    ];
    for dir in &add_dirs {
        cmd_args.push("--add-dir".to_string());
        cmd_args.push(dir.display().to_string());
    }
    cmd_args.push("-".to_string());

    let record = spawn_job_in_registry(
        global_registry(),
        SpawnSpec {
            program: "dsh".to_string(),
            args: cmd_args,
            cwd: cwd.clone(),
            stdin_data: prompt.as_bytes().to_vec(),
            permission_mode: permission_mode.to_string(),
            timeout_secs,
            set_node_options: true,
        },
        config.max_concurrent_dsh_jobs,
    )?;

    Ok(json!({
        "job_id": record.id,
        "status": JobStatus::Running.as_str(),
        "cwd": cwd.display().to_string(),
        "permission_mode": permission_mode,
        "timeout_secs": timeout_secs,
    })
    .to_string())
}

fn format_job_status(job: &JobRecord, tail_bytes: usize) -> Result<Value, String> {
    let st = job
        .state
        .lock()
        .map_err(|_| "job state lock poisoned".to_string())?;
    let (stdout, stdout_truncated) = job
        .stdout
        .lock()
        .map(|b| b.tail_utf8(tail_bytes))
        .unwrap_or_else(|_| (String::new(), false));
    let (stderr, stderr_truncated) = job
        .stderr
        .lock()
        .map(|b| b.tail_utf8(tail_bytes))
        .unwrap_or_else(|_| (String::new(), false));

    Ok(json!({
        "job_id": job.id,
        "status": st.status.as_str(),
        "cwd": job.cwd.display().to_string(),
        "permission_mode": job.permission_mode,
        "timeout_secs": job.timeout_secs,
        "elapsed_secs": job.elapsed_secs(&st),
        "exit_code": st.exit_code,
        "error": st.error,
        "stdout": stdout,
        "stderr": stderr,
        "stdout_truncated": stdout_truncated,
        "stderr_truncated": stderr_truncated,
    }))
}

fn dsh_run_status_in_registry(
    registry: &Mutex<JobRegistry>,
    args: &Value,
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
        return Ok(format_job_status(&job, tail_bytes)?.to_string());
    }

    let mut items = Vec::new();
    for job in reg.jobs.iter().rev() {
        if let Ok(st) = job.state.lock() {
            items.push(json!({
                "job_id": job.id,
                "status": st.status.as_str(),
                "cwd": job.cwd.display().to_string(),
                "permission_mode": job.permission_mode,
                "elapsed_secs": job.elapsed_secs(&st),
                "exit_code": st.exit_code,
            }));
        }
    }
    Ok(json!({ "jobs": items }).to_string())
}

pub fn dsh_run_status(args: &Value, config: &Config) -> Result<String, String> {
    if !config.allow_actions {
        return Err("action disabled (Phase 1)".to_string());
    }
    dsh_run_status_in_registry(global_registry(), args)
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
    if !config.allow_actions {
        return Err("action disabled (Phase 1)".to_string());
    }
    dsh_run_cancel_in_registry(global_registry(), args)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wait_until_terminal(registry: &Mutex<JobRegistry>, job_id: &str) -> Value {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let text = dsh_run_status_in_registry(registry, &json!({ "job_id": job_id })).unwrap();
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
            validate_permission_mode("read-only", false).unwrap(),
            "read-only"
        );
        assert_eq!(
            validate_permission_mode("read-only", true).unwrap(),
            "read-only"
        );
        assert_eq!(
            validate_permission_mode("workspace-write", false).unwrap(),
            "workspace-write"
        );
        assert_eq!(
            validate_permission_mode("workspace-write", true).unwrap(),
            "workspace-write"
        );
        assert_eq!(
            validate_permission_mode("danger-full-access", true).unwrap(),
            "danger-full-access"
        );
        assert!(validate_permission_mode("full-access", true).is_err());
        assert!(validate_permission_mode("auto", true).is_err());
        assert!(validate_permission_mode("full-access", false).is_err());
    }

    fn dummy_dsh_config(allow_danger_full_access: bool) -> Config {
        Config {
            bind: "127.0.0.1:8088".to_string(),
            token: "secret".to_string(),
            allowed_roots: vec![PathBuf::from("/tmp")],
            allow_actions: true,
            allow_danger_full_access,
            max_concurrent_dsh_jobs: 10,
            adb_model: "TEST-MODEL".to_string(),
            ha_url: "http://127.0.0.1:8123".to_string(),
            ha_token_file: PathBuf::from("/nonexistent"),
            ntfy_topic: None,
            audit_log_path: PathBuf::from("/tmp/pc-bridge-dsh-test-audit.jsonl"),
            hub_root: PathBuf::from("/tmp/pc-bridge-dsh-test-hub"),
        }
    }

    #[test]
    fn test_danger_full_access_rejected_when_not_allowed() {
        let err = validate_permission_mode("danger-full-access", false).unwrap_err();
        assert_eq!(
            err,
            "permission_mode 'danger-full-access' is disabled (set PC_BRIDGE_ALLOW_DANGER_FULL_ACCESS=true to enable)"
        );

        assert_eq!(
            validate_permission_mode("danger-full-access", true).unwrap(),
            "danger-full-access"
        );
    }

    #[test]
    fn test_dsh_run_start_rejects_danger_full_access_when_disabled() {
        let cfg = dummy_dsh_config(false);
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
            let mut reservation = reserve_slot(&reg_spawn, 2).unwrap();
            let mut cmd = Command::new("/bin/sh");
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
                started_at: Instant::now(),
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
}
