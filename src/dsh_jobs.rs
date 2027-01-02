mod agy_consult;
mod email_notify;
mod registry;
mod route_guard;
mod salvage;
mod scope;
mod spawn;
pub(crate) use agy_consult::agy_consult_sync;
pub use route_guard::RequireNotifyRouteMode;
pub(crate) use spawn::{AGY_ALLOWED_MODELS_SUMMARY, resolve_agy_program};

pub use registry::{AGY_AUTO_DISABLED_ERROR, DEFAULT_AGY_MODEL, JobStatus};
#[cfg(test)]
pub use registry::{ALLOWED_DSH_MODELS, MAX_CONCURRENT_AGY_JOBS};
pub(crate) use registry::{
    SHUTDOWN_GRACE, is_shutting_down, running_all_jobs_count, running_jobs_count,
    shutdown_all_running_jobs,
};
#[cfg(test)]
pub use spawn::{DANGER_FULL_ACCESS_DISABLED_ERROR, validate_dsh_model};
pub use spawn::{PermissionMode, validate_agy_model, write_dsh_model_patch};
pub(crate) use spawn::{resolve_dsh_cwd, resolve_dsh_cwd_for_mode};

use registry::*;
use spawn::*;

use crate::security::{Config, redact_known_secrets, redact_secrets, resolve_readable_path};
use serde_json::{Value, json};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

#[cfg(test)]
fn parse_notify_route_config(args: &Value) -> Result<(Option<String>, Vec<String>), String> {
    let parsed = route_guard::parse_notify_route_args(args)?;
    Ok((parsed.notify_route, parsed.notify_route_lanes))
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

    let mode_raw = args
        .get("permission_mode")
        .and_then(|v| v.as_str())
        .unwrap_or(PermissionMode::DEFAULT.as_str());
    let permission_mode = validate_permission_mode(mode_raw, config.danger_full_access_policy())?;
    let wide_read = false;
    let cwd = resolve_dsh_cwd_for_mode(args, &config.allowed_roots, wide_read)?;
    let timeout_secs = parse_dsh_timeout_secs(args, config.max_dsh_timeout_secs)?;
    let hop_count = salvage::parse_hop_count(args, salvage::resolve_max_hop_count())?;
    let salvage_mode = salvage::parse_salvage_mode(args)?;
    let parsed_route = route_guard::parse_notify_route_args(args)?;
    let route_guard_outcome = route_guard::evaluate_route_guard(
        "pc.dsh_run_start",
        &parsed_route,
        config.require_notify_route,
    )?;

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
            let resolved = resolve_readable_path(raw, &config.allowed_roots, wide_read)?;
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
    let done_email = if !parsed_route.notify_route_lanes.is_empty() {
        email_notify::EmailNotifyConfig::from_env(config)
            .with_notify_route_lanes(parsed_route.notify_route_lanes.clone())
    } else {
        email_notify::EmailNotifyConfig::from_env(config)
            .with_notify_route(parsed_route.notify_route.clone())
    };

    let agy_consult = if config.allow_agy_auto && is_write_permission_mode(permission_mode) {
        agy_consult::generate_consult_token()
            .map(|token| (agy_consult::loopback_consult_url(&config.bind), token))
    } else {
        None
    };
    let record = spawn_job_in_registry_with_salvage(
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
            email_notify: done_email.is_active().then_some(done_email),
        },
        config.max_concurrent_dsh_jobs,
        "dsh",
        None,
        None,
        temp_patch,
        model_health_hook,
        agy_consult,
        None,
        Some(salvage::JobSalvagePlan {
            hop_count,
            mode: salvage_mode,
            isolate_worktree: false,
            redact_config: config.clone(),
        }),
    )?;

    let mut resp = json!({
        "job_id": record.id,
        "status": JobStatus::Running.as_str(),
        "cwd": cwd.display().to_string(),
        "model": response_model,
        "permission_mode": permission_mode,
        "timeout_secs": timeout_secs,
        "hop_count": hop_count,
        "salvage_mode": salvage_mode.as_str(),
        "lease_resource_key": record.lease_resource_key,
    });
    route_guard::emit_route_guard_warning("pc.dsh_run_start", &route_guard_outcome);
    route_guard::apply_route_fields_to_response(&mut resp, &parsed_route, &route_guard_outcome);
    Ok(resp.to_string())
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
        "harness": job.harness,
        "status": st.status.as_str(),
        "cwd": job.cwd.display().to_string(),
        "permission_mode": job.permission_mode,
        "timeout_secs": job.timeout_secs,
        "hop_count": job.hop_count,
        "started_at_unix_secs": job.started_at_unix_secs,
        "elapsed_secs": job.elapsed_secs(&st),
        "cancel_requested": job.cancel_requested.load(Ordering::Relaxed),
        "exit_code": st.exit_code,
        "error": redacted_error,
        "failure_category": st.failure_category,
        "failure_detail": st.failure_detail,
        "lease_warning": st.lease_warning,
        "salvage": st.salvage.as_ref().map(salvage::SalvageSummary::to_json),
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
                "harness": job.harness,
                "status": st.status.as_str(),
                "cwd": job.cwd.display().to_string(),
                "permission_mode": job.permission_mode,
                "timeout_secs": job.timeout_secs,
                "hop_count": job.hop_count,
                "started_at_unix_secs": job.started_at_unix_secs,
                "elapsed_secs": job.elapsed_secs(&st),
                "cancel_requested": job.cancel_requested.load(Ordering::Relaxed),
                "exit_code": st.exit_code,
                "error": redacted_error,
                "failure_category": st.failure_category,
                "failure_detail": st.failure_detail,
                "lease_warning": st.lease_warning,
                "salvage": st.salvage.as_ref().map(salvage::SalvageSummary::to_json),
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

struct RegistrySnapshot {
    running_count: usize,
    reserved_slots: usize,
    occupied_slots: usize,
    shutting_down: bool,
    jobs: Vec<(u64, String, Value)>,
}

fn snapshot_registry(
    registry: &Mutex<JobRegistry>,
    config: &Config,
    tail_bytes: usize,
) -> RegistrySnapshot {
    let Ok(reg) = registry.lock() else {
        return RegistrySnapshot {
            running_count: 0,
            reserved_slots: 0,
            occupied_slots: 0,
            shutting_down: false,
            jobs: Vec::new(),
        };
    };
    let running_count = reg.running_count();
    let reserved_slots = reg.reserved_slots;
    let occupied_slots = reg.occupied_slots();
    let shutting_down = reg.shutting_down;
    let job_refs: Vec<Arc<JobRecord>> = reg.jobs.iter().cloned().collect();
    drop(reg);
    let jobs = job_refs
        .iter()
        .filter_map(|job| {
            format_job_status(job, tail_bytes, config)
                .ok()
                .map(|value| (job.started_at_unix_secs, job.id.clone(), value))
        })
        .collect();
    RegistrySnapshot {
        running_count,
        reserved_slots,
        occupied_slots,
        shutting_down,
        jobs,
    }
}

fn jobs_snapshot_json_from_registries(
    dsh_registry: &Mutex<JobRegistry>,
    agy_registry: &Mutex<JobRegistry>,
    config: &Config,
    tail_bytes: usize,
) -> String {
    let dsh = snapshot_registry(dsh_registry, config, tail_bytes);
    let agy = snapshot_registry(agy_registry, config, tail_bytes);
    let dsh_running_count = dsh.running_count;
    let agy_running_count = agy.running_count;
    let dsh_retained_count = dsh.jobs.len();
    let agy_retained_count = agy.jobs.len();
    let mut all_jobs = dsh.jobs;
    all_jobs.extend(agy.jobs);
    all_jobs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let jobs: Vec<Value> = all_jobs.into_iter().map(|(_, _, value)| value).collect();
    json!({
        "running_count": dsh_running_count + agy_running_count,
        "reserved_slots": dsh.reserved_slots + agy.reserved_slots,
        "occupied_slots": dsh.occupied_slots + agy.occupied_slots,
        "retained_count": jobs.len(),
        "dsh_running_count": dsh_running_count,
        "agy_running_count": agy_running_count,
        "dsh_retained_count": dsh_retained_count,
        "agy_retained_count": agy_retained_count,
        "shutting_down": dsh.shutting_down || agy.shutting_down,
        "jobs": jobs,
    })
    .to_string()
}

pub(crate) fn jobs_snapshot_json(config: &Config, tail_bytes: usize) -> String {
    jobs_snapshot_json_from_registries(global_registry(), agy_registry(), config, tail_bytes)
}

pub(crate) const DEFAULT_JOBS_LOG_TAIL_BYTES: usize = 8 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JobLogError {
    InvalidId,
    NotFound,
    Unavailable,
}

fn is_valid_jobs_log_job_id(job_id: &str) -> bool {
    !job_id.is_empty()
        && job_id.len() <= 64
        && job_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn parse_jobs_log_query_job_id(query: &str) -> Result<&str, JobLogError> {
    if query.is_empty() {
        return Err(JobLogError::InvalidId);
    }
    let mut found: Option<&str> = None;
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            return Err(JobLogError::InvalidId);
        };
        if key != "id" || found.is_some() {
            return Err(JobLogError::InvalidId);
        }
        found = Some(value);
    }
    let job_id = found.ok_or(JobLogError::InvalidId)?;
    if !is_valid_jobs_log_job_id(job_id) {
        return Err(JobLogError::InvalidId);
    }
    Ok(job_id)
}

fn find_job_by_id(job_id: &str) -> Option<Arc<JobRecord>> {
    let dsh = global_registry()
        .lock()
        .ok()
        .and_then(|registry| registry.find(job_id));
    if dsh.is_some() {
        return dsh;
    }
    agy_registry()
        .lock()
        .ok()
        .and_then(|registry| registry.find(job_id))
}

fn format_job_log(job: &JobRecord, tail_bytes: usize, config: &Config) -> Result<String, String> {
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
    Ok(json!({
        "job_id": job.id,
        "harness": job.harness,
        "status": st.status.as_str(),
        "elapsed_secs": job.elapsed_secs(&st),
        "stdout": redacted_stdout,
        "stderr": redacted_stderr,
        "stdout_truncated": stdout_truncated,
        "stderr_truncated": stderr_truncated,
        "stdout_bytes": stdout_bytes,
        "stderr_bytes": stderr_bytes,
        "stdout_total_bytes": stdout_total,
        "stderr_total_bytes": stderr_total,
        "stdout_dropped_bytes": stdout_dropped,
        "stderr_dropped_bytes": stderr_dropped,
        "tail_bytes_applied": tail_bytes,
    })
    .to_string())
}

pub(crate) fn jobs_log_json(config: &Config, query: &str) -> Result<String, JobLogError> {
    let job_id = parse_jobs_log_query_job_id(query)?;
    let job = find_job_by_id(job_id).ok_or(JobLogError::NotFound)?;
    format_job_log(&job, DEFAULT_JOBS_LOG_TAIL_BYTES, config).map_err(|_| JobLogError::Unavailable)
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
    job.stop_scope_best_effort();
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

pub(super) fn agy_args_and_stdin(prompt: &str, model: &str) -> (Vec<String>, Vec<u8>) {
    // INVARIANT: agy reads the prompt from stdin in print mode when no prompt
    // flag is present; prompt text must never be placed in argv.
    (
        vec!["--model".to_string(), model.to_string()],
        prompt.as_bytes().to_vec(),
    )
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
    let timeout_secs = parse_dsh_timeout_secs(args, config.max_dsh_timeout_secs)?;
    let hop_count = salvage::parse_hop_count(args, salvage::resolve_max_hop_count())?;
    let salvage_mode = salvage::parse_salvage_mode(args)?;
    let isolate_worktree = salvage::parse_isolate_worktree(args)?;
    let parsed_route = route_guard::parse_notify_route_args(args)?;
    let route_guard_outcome = route_guard::evaluate_route_guard(
        "pc.agy_run_start",
        &parsed_route,
        config.require_notify_route,
    )?;

    let summary = prompt_summary_from_stdin(prompt.as_bytes());
    let done_email = if !parsed_route.notify_route_lanes.is_empty() {
        email_notify::EmailNotifyConfig::from_env(config)
            .with_notify_route_lanes(parsed_route.notify_route_lanes.clone())
    } else {
        email_notify::EmailNotifyConfig::from_env(config)
            .with_notify_route(parsed_route.notify_route.clone())
    };
    let (cmd_args, stdin_data) = agy_args_and_stdin(prompt, &model);

    let record = spawn_job_in_registry_with_salvage(
        agy_registry(),
        SpawnSpec {
            program: resolve_agy_program(),
            args: cmd_args,
            cwd: cwd.clone(),
            stdin_data,
            permission_mode: PermissionMode::DEFAULT.as_str().to_string(),
            timeout_secs,
            set_node_options: false,
            notify_config: config.notify_on_job_finish.then(|| config.clone()),
            lease_config: Some(config.clone()),
            email_notify: done_email.is_active().then_some(done_email),
        },
        config.max_concurrent_agy_jobs,
        "agy",
        Some(summary),
        Some(format!("agy_run_start ({model})")),
        None,
        None,
        None,
        None,
        Some(salvage::JobSalvagePlan {
            hop_count,
            mode: salvage_mode,
            isolate_worktree,
            redact_config: config.clone(),
        }),
    )?;

    let mut resp = json!({
        "job_id": record.id,
        "status": JobStatus::Running.as_str(),
        "cwd": record.cwd.display().to_string(),
        "model": model,
        "timeout_secs": timeout_secs,
        "hop_count": hop_count,
        "salvage_mode": salvage_mode.as_str(),
        "isolate_worktree": isolate_worktree,
        "lease_resource_key": record.lease_resource_key,
    });
    route_guard::emit_route_guard_warning("pc.agy_run_start", &route_guard_outcome);
    route_guard::apply_route_fields_to_response(&mut resp, &parsed_route, &route_guard_outcome);
    Ok(resp.to_string())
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
mod tests;
#[cfg(test)]
mod tests_jobs_ui;
#[cfg(test)]
mod tests_leases;
#[cfg(test)]
mod tests_leases_overlap;
