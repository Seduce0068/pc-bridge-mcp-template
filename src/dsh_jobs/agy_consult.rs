use super::agy_args_and_stdin;
use super::registry::{
    DEFAULT_AGY_MODEL, JobRecord, JobRegistry, JobState, JobStatus, MAX_JOB_OUTPUT_BYTES,
    MAX_PROMPT_CHARS, SpawnSpec, agy_registry, global_registry, is_write_permission_mode,
};
use super::spawn::{
    PermissionMode, resolve_agy_program, spawn_agy_consult_job, validate_agy_model,
};
use crate::security::{Config, constant_time_eq, redact_known_secrets};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

pub(crate) const MAX_AGY_CONSULTS_PER_DSH_JOB: u32 = 2;
pub(crate) const MIN_AGY_CONSULT_TIMEOUT_SECS: u64 = 10;
pub(crate) const DEFAULT_AGY_CONSULT_TIMEOUT_SECS: u64 = 180;
pub(crate) const MAX_AGY_CONSULT_TIMEOUT_SECS: u64 = 300;
const CONSULT_POLL_INTERVAL: Duration = Duration::from_millis(100);

pub(super) struct AgyConsultState {
    pub(super) token: Option<String>,
    pub(super) used: u32,
    pub(super) in_flight: bool,
}

impl AgyConsultState {
    #[cfg(test)]
    pub(super) fn disabled() -> Self {
        Self {
            token: None,
            used: 0,
            in_flight: false,
        }
    }

    pub(super) fn with_token(token: Option<String>) -> Self {
        Self {
            token,
            used: 0,
            in_flight: false,
        }
    }
}

struct AgyConsultGuard {
    state: Arc<Mutex<AgyConsultState>>,
}

impl Drop for AgyConsultGuard {
    fn drop(&mut self) {
        if let Ok(mut st) = self.state.lock() {
            st.in_flight = false;
        }
    }
}

/// Ephemeral per-job auth file (`0600` inside a `0700` temp dir) holding the
/// consult relay token. Passed via `PC_BRIDGE_AGY_CONSULT_AUTH_FILE` so agent
/// harnesses that strip `*_TOKEN` environment variables from bash subshells can
/// still authenticate to `/internal/agy-consult`.
pub(super) struct ConsultAuthFileGuard {
    dir: PathBuf,
    file: PathBuf,
}

impl ConsultAuthFileGuard {
    pub(super) fn create(job_id: &str, token: &str) -> std::io::Result<Self> {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!(
            "pc-bridge-agy-consult-{}-{}",
            std::process::id(),
            job_id
        ));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir)?;
        let file = dir.join("auth");
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = match opts.open(&file) {
            Ok(f) => f,
            Err(e) => {
                let _ = std::fs::remove_dir(&dir);
                return Err(e);
            }
        };
        if let Err(e) = f.write_all(token.as_bytes()) {
            let _ = std::fs::remove_file(&file);
            let _ = std::fs::remove_dir(&dir);
            return Err(e);
        }
        Ok(Self { dir, file })
    }

    pub(super) fn path(&self) -> &std::path::Path {
        &self.file
    }
}

impl Drop for ConsultAuthFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.file);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

pub(super) fn generate_consult_token() -> Option<String> {
    #[cfg(unix)]
    {
        use std::fs::File;
        use std::io::Read;
        let mut buf = [0u8; 32];
        let mut f = File::open("/dev/urandom").ok()?;
        f.read_exact(&mut buf).ok()?;
        let mut hex = String::with_capacity(64);
        for b in buf {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        Some(hex)
    }
    #[cfg(not(unix))]
    {
        None
    }
}

pub(super) fn loopback_consult_url(bind: &str) -> String {
    let trimmed = bind.trim();
    let host_port = if let Some(rest) = trimmed.strip_prefix("0.0.0.0:") {
        format!("127.0.0.1:{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("[::]:") {
        format!("[::1]:{rest}")
    } else {
        trimmed.to_string()
    };
    format!("http://{host_port}/internal/agy-consult")
}

fn parse_consult_timeout(args: &Value) -> Result<u64, String> {
    match args.get("timeout_secs") {
        None | Some(Value::Null) => Ok(DEFAULT_AGY_CONSULT_TIMEOUT_SECS),
        Some(v) => {
            let secs = v
                .as_u64()
                .ok_or_else(|| "parameter 'timeout_secs' must be a positive integer".to_string())?;
            if !(MIN_AGY_CONSULT_TIMEOUT_SECS..=MAX_AGY_CONSULT_TIMEOUT_SECS).contains(&secs) {
                return Err(format!(
                    "timeout_secs must be {MIN_AGY_CONSULT_TIMEOUT_SECS}..={MAX_AGY_CONSULT_TIMEOUT_SECS}"
                ));
            }
            Ok(secs)
        }
    }
}

struct AcquiredConsult {
    _guard: AgyConsultGuard,
    cwd: PathBuf,
    parent_state: Arc<Mutex<JobState>>,
    parent_cancel_requested: Arc<AtomicBool>,
    lease_holder: String,
    consult_number: u32,
}

fn parent_stopped(parent_cancel_requested: &AtomicBool, parent_state: &Mutex<JobState>) -> bool {
    if parent_cancel_requested.load(Ordering::Relaxed) {
        return true;
    }
    parent_state
        .lock()
        .map(|s| s.status.is_terminal())
        .unwrap_or(true)
}

fn acquire_consult_slot(
    registry: &Mutex<JobRegistry>,
    token: &str,
) -> Result<AcquiredConsult, (u16, String)> {
    if token.is_empty() || token.len() > 128 {
        return Err((401, "invalid consult token".to_string()));
    }

    let matched_job: Option<Arc<JobRecord>> = {
        let reg = registry
            .lock()
            .map_err(|_| (500, "job registry lock poisoned".to_string()))?;
        reg.jobs
            .iter()
            .find(|job| {
                if job.harness != "dsh" {
                    return false;
                }
                let Ok(consult) = job.agy_consult.lock() else {
                    return false;
                };
                let Some(expected) = consult.token.as_deref() else {
                    return false;
                };
                constant_time_eq(token.as_bytes(), expected.as_bytes())
            })
            .cloned()
    };

    let Some(job) = matched_job else {
        return Err((401, "unauthorized consult token".to_string()));
    };

    if !is_write_permission_mode(&job.permission_mode) {
        return Err((
            403,
            "agy consult is disabled for read-only dsh jobs".to_string(),
        ));
    }
    if parent_stopped(&job.cancel_requested, &job.state) {
        return Err((401, "parent dsh job is no longer running".to_string()));
    }

    let mut consult = job
        .agy_consult
        .lock()
        .map_err(|_| (500, "consult state lock poisoned".to_string()))?;
    if consult.in_flight {
        return Err((
            429,
            "concurrent agy consult blocked (single-flight only)".to_string(),
        ));
    }
    if consult.used >= MAX_AGY_CONSULTS_PER_DSH_JOB {
        return Err((
            429,
            format!("per-job agy consult limit reached ({MAX_AGY_CONSULTS_PER_DSH_JOB})"),
        ));
    }
    consult.in_flight = true;
    consult.used += 1;
    let consult_number = consult.used;
    drop(consult);

    Ok(AcquiredConsult {
        _guard: AgyConsultGuard {
            state: Arc::clone(&job.agy_consult),
        },
        cwd: job.cwd.clone(),
        parent_state: Arc::clone(&job.state),
        parent_cancel_requested: Arc::clone(&job.cancel_requested),
        lease_holder: format!("{}:{}", job.harness, job.id),
        consult_number,
    })
}

fn consult_spawn_error_status(err: &str) -> u16 {
    if err.contains("shutting down") {
        503
    } else if err.contains("too many concurrent") {
        429
    } else if err.contains("workspace lease") || err.contains("workspace write conflict") {
        409
    } else {
        502
    }
}

pub(crate) fn agy_consult_sync(token: &str, args: &Value, config: &Config) -> (u16, String) {
    if !config.allow_actions {
        return (
            403,
            json!({ "error": "action disabled (Phase 1): set PC_BRIDGE_ALLOW_ACTIONS=true" })
                .to_string(),
        );
    }
    if !config.allow_agy_auto {
        return (
            403,
            json!({ "error": super::registry::AGY_AUTO_DISABLED_ERROR }).to_string(),
        );
    }

    let prompt = match args.get("prompt").and_then(|v| v.as_str()).map(str::trim) {
        Some(p) if !p.is_empty() && p.chars().count() <= MAX_PROMPT_CHARS => p,
        _ => {
            return (
                400,
                json!({ "error": format!("prompt must be 1..={MAX_PROMPT_CHARS} characters") })
                    .to_string(),
            );
        }
    };

    let model_raw = args
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or(DEFAULT_AGY_MODEL);
    let model = match validate_agy_model(model_raw) {
        Ok(m) => m,
        Err(e) => return (400, json!({ "error": e }).to_string()),
    };

    let timeout_secs = match parse_consult_timeout(args) {
        Ok(t) => t,
        Err(e) => return (400, json!({ "error": e }).to_string()),
    };

    let acquired = match acquire_consult_slot(global_registry(), token) {
        Ok(a) => a,
        Err((code, msg)) => return (code, json!({ "error": msg }).to_string()),
    };

    if parent_stopped(&acquired.parent_cancel_requested, &acquired.parent_state) {
        return (
            409,
            json!({ "status": "cancelled", "error": "parent dsh job is no longer running" })
                .to_string(),
        );
    }

    let (cmd_args, stdin_data) = agy_args_and_stdin(prompt, &model);
    let spec = SpawnSpec {
        program: resolve_agy_program(),
        args: cmd_args,
        cwd: acquired.cwd.clone(),
        stdin_data,
        permission_mode: PermissionMode::DEFAULT.as_str().to_string(),
        timeout_secs,
        set_node_options: false,
        notify_config: None,
        lease_config: Some(config.clone()),
        email_notify: None,
    };
    let record = match spawn_agy_consult_job(
        agy_registry(),
        spec,
        config.max_concurrent_agy_jobs,
        acquired.lease_holder.clone(),
        format!("agy_consult ({model})"),
    ) {
        Ok(record) => record,
        Err(e) => {
            let code = consult_spawn_error_status(&e);
            return (code, json!({ "error": e }).to_string());
        }
    };

    loop {
        if record.cleanup_done.load(Ordering::Acquire) {
            break;
        }
        if parent_stopped(&acquired.parent_cancel_requested, &acquired.parent_state) {
            record.cancel_requested.store(true, Ordering::Relaxed);
        }
        thread::sleep(CONSULT_POLL_INTERVAL);
    }

    let (job_status, exit_code) = record
        .state
        .lock()
        .map(|st| (st.status, st.exit_code))
        .unwrap_or((JobStatus::Failed, None));
    let out_text = record
        .stdout
        .lock()
        .map(|b| b.tail_utf8(MAX_JOB_OUTPUT_BYTES).0)
        .unwrap_or_default();
    let err_text = record
        .stderr
        .lock()
        .map(|b| b.tail_utf8(MAX_JOB_OUTPUT_BYTES).0)
        .unwrap_or_default();

    let (final_status, http_status) = match job_status {
        JobStatus::Completed => ("completed", 200),
        JobStatus::TimedOut => ("timed_out", 504),
        JobStatus::Cancelled => ("cancelled", 409),
        JobStatus::Failed | JobStatus::Running => ("failed", 502),
    };
    let mut body = json!({
        "status": final_status,
        "exit_code": exit_code,
        "stdout": redact_known_secrets(&out_text, config),
        "stderr": redact_known_secrets(&err_text, config),
    });
    body["model"] = json!(model);
    body["consult_number"] = json!(acquired.consult_number);
    body["max_consults"] = json!(MAX_AGY_CONSULTS_PER_DSH_JOB);
    (http_status, body.to_string())
}

#[cfg(test)]
mod tests {
    use super::super::registry::StreamBuf;
    use super::*;
    use std::time::Instant;

    #[test]
    fn test_loopback_consult_url_maps_wildcards() {
        assert_eq!(
            loopback_consult_url("0.0.0.0:14180"),
            "http://127.0.0.1:14180/internal/agy-consult"
        );
        assert_eq!(
            loopback_consult_url("[::]:14180"),
            "http://[::1]:14180/internal/agy-consult"
        );
        assert_eq!(
            loopback_consult_url("127.0.0.1:9999"),
            "http://127.0.0.1:9999/internal/agy-consult"
        );
    }

    #[test]
    fn test_generate_consult_token_is_hex_and_unique() {
        let a = generate_consult_token().expect("token a");
        let b = generate_consult_token().expect("token b");
        assert_eq!(a.len(), 64);
        assert_eq!(b.len(), 64);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn test_parse_consult_timeout_bounds() {
        assert_eq!(
            parse_consult_timeout(&json!({})).unwrap(),
            DEFAULT_AGY_CONSULT_TIMEOUT_SECS
        );
        assert_eq!(
            parse_consult_timeout(&json!({ "timeout_secs": 30 })).unwrap(),
            30
        );
        assert!(parse_consult_timeout(&json!({ "timeout_secs": 5 })).is_err());
        assert!(parse_consult_timeout(&json!({ "timeout_secs": 301 })).is_err());
    }

    #[test]
    fn test_agy_consult_sync_rejects_disabled_flags() {
        let mut cfg = Config::test_default();
        cfg.allow_actions = false;
        cfg.allow_agy_auto = true;
        let (code, _) = agy_consult_sync("abc", &json!({ "prompt": "hi" }), &cfg);
        assert_eq!(code, 403);

        cfg.allow_actions = true;
        cfg.allow_agy_auto = false;
        let (code, _) = agy_consult_sync("abc", &json!({ "prompt": "hi" }), &cfg);
        assert_eq!(code, 403);
    }

    fn consult_test_job(
        token: Option<String>,
        permission_mode: &str,
        status: JobStatus,
        cancel_requested: bool,
    ) -> Arc<JobRecord> {
        Arc::new(JobRecord {
            id: "dsh-test-consult".to_string(),
            harness: "dsh",
            scope_unit: None,
            cwd: std::env::temp_dir(),
            permission_mode: permission_mode.to_string(),
            timeout_secs: 0,
            lease_resource_key: None,
            add_dirs: Vec::new(),
            prompt_summary: "test".to_string(),
            started_at: Instant::now(),
            started_at_unix_secs: 1,
            state: Arc::new(Mutex::new(JobState {
                status,
                exit_code: None,
                finished_elapsed_secs: None,
                error: None,
                failure_category: None,
                failure_detail: None,
            })),
            stdout: Arc::new(Mutex::new(StreamBuf::new())),
            stderr: Arc::new(Mutex::new(StreamBuf::new())),
            cancel_requested: Arc::new(AtomicBool::new(cancel_requested)),
            cleanup_done: Arc::new(AtomicBool::new(false)),
            agy_consult: Arc::new(Mutex::new(AgyConsultState::with_token(token))),
        })
    }

    #[test]
    fn test_acquire_consult_slot_enforces_auth_single_flight_and_limit() {
        let reg = Mutex::new(JobRegistry::new());
        let token = "deadbeef".repeat(8);
        let job = consult_test_job(
            Some(token.clone()),
            "workspace-write",
            JobStatus::Running,
            false,
        );
        reg.lock().unwrap().jobs.push_back(Arc::clone(&job));

        assert_eq!(acquire_consult_slot(&reg, "wrong").err().unwrap().0, 401);

        let g1 = acquire_consult_slot(&reg, &token).unwrap();
        assert_eq!(g1.consult_number, 1);
        assert_eq!(acquire_consult_slot(&reg, &token).err().unwrap().0, 429);
        drop(g1);

        let g2 = acquire_consult_slot(&reg, &token).unwrap();
        assert_eq!(g2.consult_number, 2);
        drop(g2);

        assert_eq!(acquire_consult_slot(&reg, &token).err().unwrap().0, 429);

        job.state.lock().unwrap().status = JobStatus::Completed;
        assert_eq!(acquire_consult_slot(&reg, &token).err().unwrap().0, 401);
    }

    #[test]
    fn test_acquire_consult_slot_rejects_read_only_and_cancelled_parents() {
        let token = "feedface".repeat(8);
        let readonly_reg = Mutex::new(JobRegistry::new());
        let read_only =
            consult_test_job(Some(token.clone()), "read-only", JobStatus::Running, false);
        readonly_reg
            .lock()
            .unwrap()
            .jobs
            .push_back(Arc::clone(&read_only));
        assert_eq!(
            acquire_consult_slot(&readonly_reg, &token).err().unwrap().0,
            403
        );

        let cancelled_reg = Mutex::new(JobRegistry::new());
        let cancelled = consult_test_job(
            Some(token.clone()),
            "workspace-write",
            JobStatus::Running,
            true,
        );
        cancelled_reg
            .lock()
            .unwrap()
            .jobs
            .push_back(Arc::clone(&cancelled));
        assert_eq!(
            acquire_consult_slot(&cancelled_reg, &token)
                .err()
                .unwrap()
                .0,
            401
        );
    }
}
