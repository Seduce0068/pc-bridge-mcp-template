pub(super) use super::atomic_install::pc_atomic_install_binary;
#[cfg(test)]
pub(super) use super::atomic_install::{atomic_install_into_dirs, sha256_hex};
pub(super) use super::git_sanitize::{sanitize_git_diff, sanitize_git_stat};
use super::{MAX_OUTPUT_BYTES, req_str};
use crate::proc::{
    run_command_with_timeout, run_command_with_timeout_env_policy,
    run_command_with_timeout_inherited_env,
};
use crate::security::{Config, is_sensitive_path, redact_secrets, resolve_readable_path};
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

    let target = resolve_readable_path(
        raw_path.unwrap_or_default(),
        &config.allowed_roots,
        config.allow_wide_read,
    )?;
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
                || (!config.allow_wide_read
                    && !config.allowed_roots.iter().any(|r| resolved.starts_with(r)))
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
    let path = resolve_readable_path(raw_path, &config.allowed_roots, config.allow_wide_read)?;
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
    let repo = resolve_readable_path(raw_path, &config.allowed_roots, config.allow_wide_read)?;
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
    let repo = resolve_readable_path(raw_path, &config.allowed_roots, config.allow_wide_read)?;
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
        "-c",
        "color.ui=never",
        "-c",
        "color.diff=never",
        "diff",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--stat",
    ];
    let mut diff_args = vec![
        "-C",
        &repo_s,
        "-c",
        "core.fsmonitor=false",
        "-c",
        "color.ui=never",
        "-c",
        "color.diff=never",
        "diff",
        "--no-color",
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

    let sanitized_stat = sanitize_git_stat(&repo, &stat.stdout);
    let sanitized_diff = sanitize_git_diff(&repo, &diff.stdout);
    let mut out = format!("=== stat ===\n{}", redact_secrets(&sanitized_stat, config));
    out.push_str("\n=== diff ===\n");
    out.push_str(&redact_secrets(&sanitized_diff, config));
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
    let out = match run_command_with_timeout_inherited_env(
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
    // Only provider/DSH stderr is trusted for failure classification; stdout
    // may contain arbitrary code/test output that merely mentions status text.
    let safe_stderr = if out.status_code == 0 {
        String::new()
    } else {
        redact_secrets(&out.stderr, config)
    };
    let was_probe = probe_guard.is_some();
    if let Some(ref mut g) = probe_guard {
        g.disarm();
    }
    crate::dsh_models::record_outcome(
        &config.dsh_model_health_file,
        &resolved_model.id,
        out.status_code == 0,
        &safe_stderr,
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

const MAX_READONLY_ARGS: usize = 16;
const READONLY_FIXED_PATH: &str = "/usr/bin:/bin";

fn resolve_system_binary(program: &str) -> Result<String, String> {
    for dir in ["/usr/bin", "/bin"] {
        let candidate = std::path::Path::new(dir).join(program);
        if candidate.is_file() {
            return Ok(candidate.display().to_string());
        }
    }
    Err(format!(
        "system binary '{program}' not found in /usr/bin or /bin"
    ))
}

fn validate_loopback_http_url(
    url: &str,
    allowlist: &[crate::security::ReadonlyCurlEndpoint],
) -> Result<(), String> {
    if url.contains('@')
        || url.contains('\\')
        || url.contains('#')
        || url.contains('{')
        || url.contains('}')
        || url.contains('[')
        || url.contains(']')
        || url.chars().any(char::is_whitespace)
        || url.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(
            "curl URL must not contain userinfo, backslash, fragment, globbing chars, control chars, or whitespace"
                .to_string(),
        );
    }
    let Some(rest) = url.strip_prefix("http://127.0.0.1") else {
        return Err("curl only allows exact http://127.0.0.1 loopback URLs".to_string());
    };
    let (port, path_and_query) =
        if rest.is_empty() || rest.starts_with('/') || rest.starts_with('?') {
            (80u16, rest)
        } else if let Some(after_colon) = rest.strip_prefix(':') {
            let port_end = after_colon.find(['/', '?']).unwrap_or(after_colon.len());
            let port_str = &after_colon[..port_end];
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("invalid loopback port in curl URL: '{port_str}'"));
            }
            let port: u16 = port_str
                .parse()
                .map_err(|_| format!("invalid loopback port in curl URL: '{port_str}'"))?;
            if port == 0 {
                return Err("loopback port must be 1..=65535".to_string());
            }
            (port, &after_colon[port_end..])
        } else {
            return Err("curl only allows exact http://127.0.0.1 loopback URLs".to_string());
        };

    let path = path_and_query.split('?').next().unwrap_or("");
    if !crate::security::is_safe_readonly_curl_path(path) {
        return Err(format!(
            "invalid or unsafe loopback path in curl URL: '{path}'"
        ));
    }
    if allowlist.is_empty() {
        return Err("curl readonly_curl_allowlist is empty (fail-closed)".to_string());
    }
    if !allowlist.iter().any(|rule| rule.matches(port, path)) {
        return Err(format!(
            "loopback target 127.0.0.1:{port}{path} is not in readonly_curl_allowlist"
        ));
    }
    Ok(())
}

fn is_safe_unit_or_value(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ':' | '+' | ',')
        })
}

fn is_safe_journal_time_value(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | ':' | '.' | '+' | '_' | '/')
        })
}

fn validate_journalctl_option_value(flag: &str, val: &str) -> Result<(), String> {
    match flag {
        "-n" | "--lines" => {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("journalctl {flag} must be a positive integer"));
            }
            let n: u32 = val
                .parse()
                .map_err(|_| format!("journalctl {flag} out of range"))?;
            if n == 0 || n > 1000 {
                return Err(format!("journalctl {flag} must be between 1 and 1000"));
            }
            Ok(())
        }
        "--since" | "--until" => {
            if !is_safe_journal_time_value(val) {
                return Err(format!("invalid journalctl {flag} value: '{val}'"));
            }
            Ok(())
        }
        _ => {
            if !is_safe_unit_or_value(val) {
                return Err(format!("invalid journalctl {flag} value: '{val}'"));
            }
            Ok(())
        }
    }
}

fn require_explicit_path_arg(raw: &str, program: &str) -> Result<(), String> {
    if raw.starts_with('/') || raw == "~" || raw.starts_with("~/") {
        Ok(())
    } else {
        Err(format!(
            "{program} requires absolute or '~/' path arguments (relative path rejected: '{raw}')"
        ))
    }
}

pub(super) fn validate_readonly_cmd(
    program: &str,
    args: &[String],
    config: &Config,
) -> Result<Vec<String>, String> {
    if program.trim().is_empty() || program.contains('/') || program.contains('\0') {
        return Err("program must be a bare allowlisted command name".to_string());
    }
    if args.len() > MAX_READONLY_ARGS {
        return Err(format!(
            "args must contain at most {MAX_READONLY_ARGS} items"
        ));
    }
    for a in args {
        if a.contains('\0') || a.contains('\n') || a.contains('\r') || a.len() > 512 {
            return Err("invalid argument (control char or exceeds 512 bytes)".to_string());
        }
    }

    match program {
        "systemctl" => {
            if args.first().map(String::as_str) != Some("--user") {
                return Err("systemctl requires exact '--user' as first argument".to_string());
            }
            let Some(sub) = args.get(1).map(String::as_str) else {
                return Err("systemctl --user requires a read-only subcommand".to_string());
            };
            if !matches!(
                sub,
                "status" | "show" | "is-active" | "is-enabled" | "list-units" | "list-timers"
            ) {
                return Err(
                    "systemctl --user only permits: status, show, is-active, is-enabled, list-units, list-timers"
                        .to_string(),
                );
            }
            let mut expect_value = false;
            for a in &args[2..] {
                if expect_value {
                    if !is_safe_unit_or_value(a) {
                        return Err(format!("invalid systemctl option value: '{a}'"));
                    }
                    expect_value = false;
                    continue;
                }
                match a.as_str() {
                    "--no-pager" | "--plain" | "--full" | "--all" | "-a" | "--no-legend"
                    | "--value" => {}
                    "-p" => expect_value = true,
                    s if s.starts_with("--property=") => {
                        let v = &s["--property=".len()..];
                        if !is_safe_unit_or_value(v) {
                            return Err(format!("invalid systemctl --property value: '{v}'"));
                        }
                    }
                    s if s.starts_with('-') => {
                        return Err(format!("systemctl flag '{s}' is not allowlisted"));
                    }
                    s if is_safe_unit_or_value(s) => {}
                    s => return Err(format!("invalid systemctl argument: '{s}'")),
                }
            }
            if expect_value {
                return Err("systemctl -p requires a value".to_string());
            }
            Ok(args.to_vec())
        }
        "journalctl" => {
            if args.first().map(String::as_str) != Some("--user") {
                return Err("journalctl requires exact '--user' as first argument".to_string());
            }
            let mut expect_val: Option<&str> = None;
            for a in &args[1..] {
                if let Some(flag) = expect_val {
                    validate_journalctl_option_value(flag, a)?;
                    expect_val = None;
                    continue;
                }
                match a.as_str() {
                    "--no-pager" | "--show-cursor" | "--utc" | "--reverse" | "-r" | "--boot"
                    | "-b" => {}
                    "-u" | "-n" | "-o" | "-p" => expect_val = Some(a.as_str()),
                    s => {
                        let matched = [
                            "--unit=",
                            "--lines=",
                            "--output=",
                            "--priority=",
                            "--since=",
                            "--until=",
                        ]
                        .into_iter()
                        .find_map(|prefix| {
                            s.strip_prefix(prefix)
                                .map(|val| (prefix.trim_end_matches('='), val))
                        });
                        if let Some((flag, val)) = matched {
                            validate_journalctl_option_value(flag, val)?;
                        } else {
                            return Err(format!("journalctl argument '{s}' is not allowlisted"));
                        }
                    }
                }
            }
            if let Some(flag) = expect_val {
                return Err(format!("journalctl {flag} requires a value"));
            }
            Ok(args.to_vec())
        }
        "readlink" | "ls" | "stat" | "sha256sum" => {
            let mut normalized = Vec::with_capacity(args.len());
            let mut after_dd = false;
            let mut expect_stat_fmt = false;
            let mut path_count = 0usize;
            for a in args {
                if expect_stat_fmt {
                    normalized.push(a.clone());
                    expect_stat_fmt = false;
                    continue;
                }
                if !after_dd && a == "--" {
                    after_dd = true;
                    normalized.push(a.clone());
                    continue;
                }
                if !after_dd && a.starts_with('-') {
                    let allowed = match program {
                        "ls" => matches!(
                            a.as_str(),
                            "-l" | "-a"
                                | "-A"
                                | "-h"
                                | "-d"
                                | "-1"
                                | "-t"
                                | "-r"
                                | "-S"
                                | "-la"
                                | "-al"
                                | "-lh"
                                | "-lha"
                                | "-lah"
                                | "-ld"
                                | "--color=never"
                        ),
                        "readlink" => {
                            matches!(
                                a.as_str(),
                                "-f" | "-e" | "-m" | "-n" | "--canonicalize" | "--no-newline"
                            )
                        }
                        "stat" => {
                            if a == "-c" {
                                expect_stat_fmt = true;
                                true
                            } else {
                                matches!(a.as_str(), "-L" | "--dereference" | "-t" | "--terse")
                                    || a.starts_with("--format=")
                            }
                        }
                        "sha256sum" => matches!(a.as_str(), "-b" | "--binary" | "-t" | "--text"),
                        _ => false,
                    };
                    if !allowed {
                        return Err(format!("{program} flag '{a}' is not allowlisted"));
                    }
                    normalized.push(a.clone());
                    continue;
                }
                require_explicit_path_arg(a, program)?;
                let resolved =
                    resolve_readable_path(a, &config.allowed_roots, config.allow_wide_read)?;
                normalized.push(resolved.display().to_string());
                path_count += 1;
            }
            if expect_stat_fmt {
                return Err("stat -c requires a format value".to_string());
            }
            if path_count == 0 {
                return Err(format!(
                    "{program} requires at least one explicit path argument"
                ));
            }
            Ok(normalized)
        }
        "ss" => {
            for a in args {
                let ok = matches!(
                    a.as_str(),
                    "-t" | "-u"
                        | "-l"
                        | "-n"
                        | "-p"
                        | "-a"
                        | "-4"
                        | "-6"
                        | "-H"
                        | "--tcp"
                        | "--udp"
                        | "--listening"
                        | "--numeric"
                        | "--processes"
                        | "--all"
                        | "--no-header"
                ) || (a.starts_with('-')
                    && a.len() >= 2
                    && !a.starts_with("--")
                    && a[1..]
                        .chars()
                        .all(|c| matches!(c, 't' | 'u' | 'l' | 'n' | 'p' | 'a' | '4' | '6' | 'H')));
                if !ok {
                    return Err(format!("ss argument '{a}' is not allowlisted"));
                }
            }
            Ok(args.to_vec())
        }
        "ps" => {
            let mut expect_val = false;
            for a in args {
                if expect_val {
                    if !is_safe_unit_or_value(a) {
                        return Err(format!("invalid ps option value: '{a}'"));
                    }
                    expect_val = false;
                    continue;
                }
                match a.as_str() {
                    "-e" | "-f" | "-A" | "-ef" | "--no-headers" => {}
                    "-u" | "-p" | "-o" => expect_val = true,
                    s if s.starts_with("--sort=") => {
                        let v = &s["--sort=".len()..];
                        let stripped = v.strip_prefix(['+', '-']).unwrap_or(v);
                        if !is_safe_unit_or_value(stripped) {
                            return Err(format!("invalid ps --sort value: '{v}'"));
                        }
                    }
                    s => return Err(format!("ps argument '{s}' is not allowlisted")),
                }
            }
            if expect_val {
                return Err("ps option requires a value".to_string());
            }
            Ok(args.to_vec())
        }
        "df" => {
            let mut normalized = Vec::with_capacity(args.len());
            for a in args {
                if a.starts_with('-') {
                    if !matches!(
                        a.as_str(),
                        "-h" | "-H"
                            | "-T"
                            | "-k"
                            | "-P"
                            | "--human-readable"
                            | "--print-type"
                            | "--portability"
                    ) {
                        return Err(format!("df flag '{a}' is not allowlisted"));
                    }
                    normalized.push(a.clone());
                } else {
                    require_explicit_path_arg(a, program)?;
                    let resolved =
                        resolve_readable_path(a, &config.allowed_roots, config.allow_wide_read)?;
                    normalized.push(resolved.display().to_string());
                }
            }
            Ok(normalized)
        }
        "free" => {
            for a in args {
                if !matches!(
                    a.as_str(),
                    "-h" | "-b"
                        | "-k"
                        | "-m"
                        | "-g"
                        | "--human"
                        | "--bytes"
                        | "--kilo"
                        | "--mega"
                        | "--giga"
                        | "-t"
                        | "--total"
                        | "-w"
                        | "--wide"
                ) {
                    return Err(format!("free argument '{a}' is not allowlisted"));
                }
            }
            Ok(args.to_vec())
        }
        "curl" => {
            let mut url_count = 0usize;
            let mut expect_max_time = false;
            // `--disable` must be the very first argument so curl skips ~/.curlrc.
            let mut normalized = vec![
                "--disable".to_string(),
                "--noproxy".to_string(),
                "*".to_string(),
                "--globoff".to_string(),
            ];
            for a in args {
                if expect_max_time {
                    let parsed = a
                        .parse::<f64>()
                        .map_err(|_| "curl --max-time value must be numeric".to_string())?;
                    if !parsed.is_finite() || parsed <= 0.0 || parsed > 15.0 {
                        return Err(
                            "curl --max-time value must be finite and within (0, 15]".to_string()
                        );
                    }
                    normalized.push(a.clone());
                    expect_max_time = false;
                    continue;
                }
                if matches!(a.as_str(), "-m" | "--max-time") {
                    expect_max_time = true;
                    normalized.push(a.clone());
                    continue;
                }
                if matches!(
                    a.as_str(),
                    "-s" | "-S" | "-sS" | "-i" | "--silent" | "--show-error" | "--include"
                ) {
                    normalized.push(a.clone());
                    continue;
                }
                if a.starts_with("http://") {
                    validate_loopback_http_url(a, &config.readonly_curl_allowlist)?;
                    url_count += 1;
                    normalized.push(a.clone());
                    continue;
                }
                return Err(format!(
                    "curl only allows loopback GET (http://127.0.0.1) with read-only flags; rejected '{a}'"
                ));
            }
            if expect_max_time {
                return Err("curl --max-time requires a value".to_string());
            }
            if url_count != 1 {
                return Err("curl requires exactly one http://127.0.0.1 URL".to_string());
            }
            Ok(normalized)
        }
        _ => Err(format!(
            "command '{program}' is not in readonly allowlist (allowed: systemctl, journalctl, readlink, ls, stat, sha256sum, ss, ps, df, free, curl)"
        )),
    }
}

pub(super) fn pc_run_readonly_cmd(args: &Value, config: &Config) -> Result<String, String> {
    let program = req_str(args, "program")?.trim();
    let cmd_args: Vec<String> = match args.get("args") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => {
            let arr = v
                .as_array()
                .ok_or_else(|| "parameter 'args' must be an array of strings".to_string())?;
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(
                    item.as_str()
                        .ok_or_else(|| "parameter 'args' entries must be strings".to_string())?
                        .to_string(),
                );
            }
            out
        }
    };
    let timeout_secs = args
        .get("timeout_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(10)
        .clamp(1, 15);

    let normalized_args = validate_readonly_cmd(program, &cmd_args, config)?;
    let bin_path = resolve_system_binary(program)?;
    let arg_refs: Vec<&str> = normalized_args.iter().map(String::as_str).collect();
    let out = run_command_with_timeout_env_policy(
        &bin_path,
        &arg_refs,
        Some(std::path::Path::new("/")),
        None,
        Duration::from_secs(timeout_secs),
        MAX_OUTPUT_BYTES / 2,
        &[("PATH", READONLY_FIXED_PATH)],
        &[],
    )?;

    serde_json::to_string_pretty(&json!({
        "program": program,
        "exit_code": out.status_code,
        "stdout": redact_secrets(&out.stdout, config),
        "stderr": redact_secrets(&out.stderr, config),
        "stdout_truncated": out.stdout_truncated,
        "stderr_truncated": out.stderr_truncated,
    }))
    .map_err(|e| e.to_string())
}
