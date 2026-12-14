use crate::security::{Config, resolve_allowed_path, trim_incomplete_utf8_tail};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::env;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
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
}

impl JobRegistry {
    fn new() -> Self {
        Self {
            jobs: VecDeque::new(),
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

fn validate_permission_mode(raw: &str) -> Result<&'static str, String> {
    match raw {
        "read-only" => Ok("read-only"),
        "workspace-write" => Ok("workspace-write"),
        "danger-full-access" => Ok("danger-full-access"),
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

fn spawn_job_in_registry(
    registry: &Mutex<JobRegistry>,
    spec: SpawnSpec,
    max_concurrent_jobs: usize,
) -> Result<Arc<JobRecord>, String> {
    let mut reg = registry
        .lock()
        .map_err(|_| "dsh job registry lock poisoned".to_string())?;
    let limit = max_concurrent_jobs.max(1);
    if reg.running_count() >= limit {
        return Err(format!(
            "too many concurrent dsh jobs (max {limit}); wait or cancel an active job"
        ));
    }

    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args)
        .current_dir(&spec.cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if spec.set_node_options
        && let Some(node_opts) = build_node_options()
    {
        cmd.env("NODE_OPTIONS", node_opts);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn {}: {e}", spec.program))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&spec.stdin_data);
    }

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| format!("{}: stdout unavailable", spec.program))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| format!("{}: stderr unavailable", spec.program))?;

    let job_id = next_job_id();
    let started_at = Instant::now();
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

    reg.prune_finished();
    reg.jobs.push_back(Arc::clone(&record));
    drop(reg);

    let t_out = thread::spawn(move || read_stream_into(stdout_pipe, stdout));
    let t_err = thread::spawn(move || read_stream_into(stderr_pipe, stderr));

    let timeout = Duration::from_secs(spec.timeout_secs.max(1));
    thread::spawn(move || {
        let (final_status, exit_code, err_msg) = loop {
            if cancel_requested.load(Ordering::Relaxed) {
                let _ = child.kill();
                let _ = child.wait();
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
                        let _ = child.kill();
                        let _ = child.wait();
                        break (
                            JobStatus::TimedOut,
                            None,
                            Some(format!("dsh timed out after {}s", timeout.as_secs())),
                        );
                    }
                    thread::sleep(Duration::from_millis(100));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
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
    let permission_mode = validate_permission_mode(mode_raw)?;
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
        assert_eq!(validate_permission_mode("read-only").unwrap(), "read-only");
        assert_eq!(
            validate_permission_mode("workspace-write").unwrap(),
            "workspace-write"
        );
        assert_eq!(
            validate_permission_mode("danger-full-access").unwrap(),
            "danger-full-access"
        );
        assert!(validate_permission_mode("full-access").is_err());
        assert!(validate_permission_mode("auto").is_err());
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
}
