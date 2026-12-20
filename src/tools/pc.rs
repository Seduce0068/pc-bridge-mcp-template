use super::{MAX_OUTPUT_BYTES, req_str};
use crate::proc::run_command_with_timeout;
use crate::security::{Config, is_sensitive_path, redact_secrets, resolve_allowed_path};
use serde_json::{Value, json};
use std::fs;
use std::time::{Duration, Instant};

pub(super) fn pc_system_status() -> Result<String, String> {
    let hostname = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let uptime = fs::read_to_string("/proc/uptime").unwrap_or_default();
    let uptime_secs: f64 = uptime
        .split_whitespace()
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0.0);
    let loadavg = fs::read_to_string("/proc/loadavg")
        .unwrap_or_default()
        .trim()
        .to_string();

    let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mut mem_lines = Vec::new();
    for line in meminfo.lines() {
        if line.starts_with("MemTotal:")
            || line.starts_with("MemAvailable:")
            || line.starts_with("SwapTotal:")
            || line.starts_with("SwapFree:")
        {
            mem_lines.push(line.trim());
        }
    }

    let df_out = run_command_with_timeout(
        "df",
        &["-h", "/", "/tmp"],
        None,
        None,
        Duration::from_secs(5),
        8192,
    )
    .map(|o| o.stdout)
    .unwrap_or_else(|e| format!("df error: {e}"));

    let mut svc_lines = Vec::new();
    for svc in [
        "dsh-web-agentrouter.service",
        "cloudflared.service",
        "pc-bridge-mcp.service",
    ] {
        let st = run_command_with_timeout(
            "systemctl",
            &["--user", "is-active", svc],
            None,
            None,
            Duration::from_secs(3),
            256,
        )
        .map(|o| o.stdout.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
        svc_lines.push(format!("{svc}: {st}"));
    }
    let jarvis_st = run_command_with_timeout(
        "systemctl",
        &["is-active", "jarvis-mcp-gw.service"],
        None,
        None,
        Duration::from_secs(3),
        256,
    )
    .map(|o| o.stdout.trim().to_string())
    .unwrap_or_else(|_| "unknown".to_string());
    svc_lines.push(format!("jarvis-mcp-gw.service: {jarvis_st}"));

    let result = json!({
        "hostname": hostname,
        "version": env!("CARGO_PKG_VERSION"),
        "git_sha": env!("PC_BRIDGE_GIT_SHA"),
        "uptime_hours": (uptime_secs / 3600.0 * 10.0).round() / 10.0,
        "bridge_uptime_secs": crate::http::server_uptime_secs(),
        "loadavg": loadavg,
        "memory": mem_lines,
        "disk": df_out.lines().collect::<Vec<_>>(),
        "services": svc_lines,
        "running_dsh_jobs": crate::dsh_jobs::running_jobs_count(),
        "active_connections": crate::http::active_connection_count(),
        "auth_failures": crate::http::auth_failure_count(),
        "audit_log_failures": crate::security::audit_log_failure_count(),
    });
    serde_json::to_string_pretty(&result).map_err(|e| e.to_string())
}

pub(super) fn pc_list_dir(args: &Value, config: &Config) -> Result<String, String> {
    let raw_path = args.get("path").and_then(|v| v.as_str()).map(str::trim);
    if raw_path.is_none() || raw_path == Some("") {
        let roots: Vec<String> = config
            .allowed_roots
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        return serde_json::to_string_pretty(&json!({ "allowed_roots": roots }))
            .map_err(|e| e.to_string());
    }

    let max_entries = args
        .get("max_entries")
        .and_then(|v| v.as_u64())
        .unwrap_or(100)
        .clamp(1, 300) as usize;

    let target = resolve_allowed_path(raw_path.unwrap_or_default(), &config.allowed_roots)?;
    if !target.is_dir() {
        return Err("target path is not a directory".to_string());
    }

    let mut entries = Vec::new();
    let rd = fs::read_dir(&target).map_err(|e| format!("read_dir failed: {e}"))?;
    for item in rd {
        let Ok(entry) = item else { continue };
        let p = entry.path();
        if is_sensitive_path(&p) {
            continue;
        }
        let ft = entry.file_type().ok();
        let is_symlink = ft.as_ref().is_some_and(|t| t.is_symlink());
        if is_symlink {
            let Ok(resolved) = fs::canonicalize(&p) else {
                continue;
            };
            if is_sensitive_path(&resolved)
                || !config.allowed_roots.iter().any(|r| resolved.starts_with(r))
            {
                continue;
            }
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let meta = entry.metadata().ok();
        let kind = if is_symlink {
            "symlink"
        } else if ft.as_ref().is_some_and(|t| t.is_dir()) {
            "dir"
        } else {
            "file"
        };
        let size = meta.map(|m| m.len()).unwrap_or(0);
        entries.push(json!({ "name": name, "type": kind, "size": size }));
    }
    entries.sort_by(|a, b| {
        a.get("name")
            .and_then(|v| v.as_str())
            .cmp(&b.get("name").and_then(|v| v.as_str()))
    });
    let total = entries.len();
    entries.truncate(max_entries);

    serde_json::to_string_pretty(&json!({
        "path": target.to_string_lossy(),
        "total_visible": total,
        "truncated": total > max_entries,
        "entries": entries
    }))
    .map_err(|e| e.to_string())
}

pub(super) fn pc_read_file(args: &Value, config: &Config) -> Result<String, String> {
    let raw_path = req_str(args, "path")?;
    let path = resolve_allowed_path(raw_path, &config.allowed_roots)?;
    if !path.is_file() {
        return Err("target path is not a regular file".to_string());
    }

    let meta = fs::metadata(&path).map_err(|e| format!("stat failed: {e}"))?;
    if meta.len() > 2 * 1024 * 1024 {
        return Err("file exceeds 2MB safety cap".to_string());
    }

    let bytes = fs::read(&path).map_err(|e| format!("read failed: {e}"))?;
    if bytes.iter().take(4096).any(|&b| b == 0) {
        return Err("refusing to read binary file".to_string());
    }

    let text = String::from_utf8(bytes).map_err(|_| "file is not valid UTF-8".to_string())?;
    let lines: Vec<&str> = text.lines().collect();
    let total_lines = lines.len();
    let start_line = args
        .get("start_line")
        .and_then(|v| v.as_u64())
        .unwrap_or(1)
        .max(1) as usize;
    let end_line = args
        .get("end_line")
        .and_then(|v| v.as_u64())
        .map(|v| v as usize)
        .unwrap_or_else(|| start_line.saturating_add(199))
        .max(start_line);

    let mut out = String::new();
    let mut byte_truncated = false;
    if start_line <= total_lines {
        let end_idx = end_line.min(total_lines);
        for (idx, line) in lines[start_line - 1..end_idx].iter().enumerate() {
            let formatted = format!("{}: {line}\n", start_line + idx);
            if out.len() + formatted.len() > MAX_OUTPUT_BYTES {
                byte_truncated = true;
                break;
            }
            out.push_str(&formatted);
        }
    }

    serde_json::to_string_pretty(&json!({
        "path": path.to_string_lossy(),
        "total_lines": total_lines,
        "start_line": start_line,
        "end_line": end_line.min(total_lines),
        "byte_truncated": byte_truncated,
        "content": out
    }))
    .map_err(|e| e.to_string())
}

pub(super) fn pc_git_status(args: &Value, config: &Config) -> Result<String, String> {
    let raw_path = req_str(args, "repo_path")?;
    let repo = resolve_allowed_path(raw_path, &config.allowed_roots)?;
    let repo_s = repo.to_string_lossy().into_owned();

    let st = run_command_with_timeout(
        "git",
        &[
            "-C",
            &repo_s,
            "-c",
            "core.fsmonitor=false",
            "status",
            "--short",
            "--branch",
        ],
        None,
        None,
        Duration::from_secs(10),
        MAX_OUTPUT_BYTES,
    )?;
    if st.status_code != 0 {
        return Err(format!(
            "git status failed ({}): {}",
            st.status_code,
            st.stderr.trim()
        ));
    }

    let log = run_command_with_timeout(
        "git",
        &[
            "-C",
            &repo_s,
            "-c",
            "core.fsmonitor=false",
            "log",
            "-n",
            "5",
            "--oneline",
        ],
        None,
        None,
        Duration::from_secs(10),
        16 * 1024,
    )?;

    Ok(format!(
        "=== status ===\n{}\n=== recent commits ===\n{}",
        st.stdout.trim_end(),
        log.stdout.trim_end()
    ))
}

pub(super) fn pc_git_diff(args: &Value, config: &Config) -> Result<String, String> {
    let raw_path = req_str(args, "repo_path")?;
    let repo = resolve_allowed_path(raw_path, &config.allowed_roots)?;
    let repo_s = repo.to_string_lossy().into_owned();
    let staged = args
        .get("staged")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let mut stat_args = vec![
        "-C",
        &repo_s,
        "-c",
        "core.fsmonitor=false",
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--stat",
    ];
    let mut diff_args = vec![
        "-C",
        &repo_s,
        "-c",
        "core.fsmonitor=false",
        "diff",
        "--no-ext-diff",
        "--no-textconv",
    ];
    if staged {
        stat_args.push("--cached");
        diff_args.push("--cached");
    }

    let stat = run_command_with_timeout(
        "git",
        &stat_args,
        None,
        None,
        Duration::from_secs(10),
        16 * 1024,
    )?;
    let diff = run_command_with_timeout(
        "git",
        &diff_args,
        None,
        None,
        Duration::from_secs(15),
        MAX_OUTPUT_BYTES,
    )?;
    if diff.status_code != 0 {
        return Err(format!(
            "git diff failed ({}): {}",
            diff.status_code,
            diff.stderr.trim()
        ));
    }

    let mut out = format!("=== stat ===\n{}", stat.stdout);
    out.push_str("\n=== diff ===\n");
    out.push_str(&diff.stdout);
    if diff.stdout_truncated {
        out.push_str("\n...(diff truncated at 64KB)");
    }
    Ok(out)
}

pub(super) fn dsh_ask_args() -> &'static [&'static str] {
    &[
        "--profile",
        "headless",
        "--permission-mode",
        "read-only",
        "--approval-policy",
        "never",
        "-",
    ]
}

pub(super) fn pc_dsh_models(config: &Config) -> Result<String, String> {
    let payload = crate::dsh_models::models_status_json(
        &config.dsh_models_file,
        &config.dsh_model_health_file,
        crate::dsh_models::current_unix_secs(),
    )?;
    serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())
}

pub(super) fn pc_dsh_ask(args: &Value, config: &Config) -> Result<String, String> {
    let prompt = req_str(args, "prompt")?.trim();
    if prompt.is_empty() || prompt.chars().count() > 4000 {
        return Err("prompt must be 1..=4000 characters".to_string());
    }

    let cwd_buf = crate::dsh_jobs::resolve_dsh_cwd(args, &config.allowed_roots)?;

    let requested_model = match args.get("model") {
        Some(v) if !v.is_null() => {
            let raw = v
                .as_str()
                .ok_or_else(|| "parameter 'model' must be a string".to_string())?;
            Some(raw)
        }
        _ => None,
    };
    let (resolved_model, mut probe_guard) = crate::dsh_models::resolve_and_reserve_model(
        &config.dsh_models_file,
        &config.dsh_model_health_file,
        requested_model,
        crate::dsh_models::current_unix_secs(),
    )?;
    let needs_patch =
        requested_model.is_some() || resolved_model.id != crate::dsh_models::DEFAULT_DSH_MODEL;
    let temp_patch = if needs_patch {
        Some(crate::dsh_jobs::write_dsh_model_patch(
            &resolved_model.provider,
            &resolved_model.model,
        )?)
    } else {
        None
    };

    let patch_path = temp_patch.as_ref().map(|g| g.path().display().to_string());
    let mut owned_args: Vec<&str> = Vec::with_capacity(9);
    if let Some(ref p) = patch_path {
        let base = dsh_ask_args();
        // Launcher flags like `--patch` must precede profile app args (`--permission-mode`, etc.).
        owned_args.extend_from_slice(&base[..2]);
        owned_args.push("--patch");
        owned_args.push(p.as_str());
        owned_args.extend_from_slice(&base[2..]);
    } else {
        owned_args.extend_from_slice(dsh_ask_args());
    }

    eprintln!(
        "INFO: pc-bridge-mcp pc.dsh_ask start (prompt_chars={}, cwd={}, custom_model={})",
        prompt.chars().count(),
        cwd_buf.display(),
        temp_patch.is_some()
    );
    let started = Instant::now();
    let out = match run_command_with_timeout(
        "dsh",
        &owned_args,
        Some(&cwd_buf),
        Some(prompt.as_bytes()),
        Duration::from_secs(90),
        MAX_OUTPUT_BYTES,
    ) {
        Ok(out) => out,
        Err(err) => {
            let was_probe = probe_guard.is_some();
            if let Some(ref mut g) = probe_guard {
                g.disarm();
            }
            let safe_err = redact_secrets(&err, config);
            crate::dsh_models::record_outcome(
                &config.dsh_model_health_file,
                &resolved_model.id,
                false,
                &safe_err,
                was_probe,
                crate::dsh_models::current_unix_secs(),
            );
            eprintln!(
                "INFO: pc-bridge-mcp pc.dsh_ask failed (elapsed={:?}, cwd={}): {}",
                started.elapsed(),
                cwd_buf.display(),
                safe_err
            );
            return Err(err);
        }
    };
    let safe_combined_out = if out.status_code == 0 {
        String::new()
    } else {
        let mut combined = String::new();
        if !out.stderr.is_empty() {
            combined.push_str(&out.stderr);
        }
        if !out.stdout.is_empty() {
            if !combined.is_empty() {
                combined.push('\n');
            }
            combined.push_str(&out.stdout);
        }
        redact_secrets(&combined, config)
    };
    let was_probe = probe_guard.is_some();
    if let Some(ref mut g) = probe_guard {
        g.disarm();
    }
    crate::dsh_models::record_outcome(
        &config.dsh_model_health_file,
        &resolved_model.id,
        out.status_code == 0,
        &safe_combined_out,
        was_probe,
        crate::dsh_models::current_unix_secs(),
    );
    eprintln!(
        "INFO: pc-bridge-mcp pc.dsh_ask end (elapsed={:?}, status={}, stdout_bytes={})",
        started.elapsed(),
        out.status_code,
        out.stdout.len()
    );

    if out.status_code != 0 {
        return Err(format!(
            "dsh headless failed ({}): {}",
            out.status_code,
            out.stderr.trim()
        ));
    }

    let mut text = out.stdout;
    if out.stdout_truncated {
        text.push_str("\n...(output truncated at 64KB)");
    }
    Ok(text)
}

pub(super) fn pc_notify(args: &Value) -> Result<String, String> {
    let title = req_str(args, "title")?.trim();
    let body = req_str(args, "body")?.trim();
    if title.is_empty() || title.chars().count() > 100 {
        return Err("title must be 1..=100 characters".to_string());
    }
    if body.is_empty() || body.chars().count() > 500 {
        return Err("body must be 1..=500 characters".to_string());
    }

    let out = run_command_with_timeout(
        "notify-send",
        &["--app-name=pc-bridge-mcp", "--", title, body],
        None,
        None,
        Duration::from_secs(5),
        4096,
    )?;
    if out.status_code != 0 {
        return Err(format!(
            "notify-send failed ({}): {}",
            out.status_code,
            out.stderr.trim()
        ));
    }
    Ok("desktop notification sent".to_string())
}
