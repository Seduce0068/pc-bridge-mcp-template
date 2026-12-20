//! Read-only Google Tasks (`gwscli tasks list_tasks`) -> local `pc-bridge-mcp`
//! (`pc.dsh_run_start`) queue poller.
//!
//! Design goals:
//! - Uses ONLY read-only `gwscli tasks list_tasks` (paginated via `nextPageToken`,
//!   scoped to a required dedicated `DSH_TASK_QUEUE_TASK_LIST_ID` via `--filter`)
//!   so unattended `systemd --user` timers never stall on interactive `gwscli` write
//!   HITL prompts and never read arbitrary/shared task lists.
//! - Rejects assigned/shared tasks (`assignmentInfo` / `assignment_info`).
//! - Scrubs all bridge secret environment variables (matching `src/security.rs`)
//!   when spawning `gwscli`, enforcing a 30s timeout and 2 MiB stdout cap.
//! - Deduplicates processed Google Task IDs locally in an atomic `0600` JSON state
//!   file (`~/.local/state/dsh-task-queue/seen.json` by default), storing only
//!   `job_id` and `dispatched_at` (no raw Workspace text/title persisted) and
//!   capping retained entries to the newest 500.
//! - Validates `[DSH-QUEUE]` title prefix, JSON payload in `description`/`notes`,
//!   and `permission_mode` (defaults to `read-only`; `workspace-write` requires
//!   `DSH_TASK_QUEUE_ALLOW_WRITE=true`; `danger-full-access` is always rejected).
//! - Calls local `pc-bridge-mcp` over loopback TCP (`127.0.0.1`, `[::1]`, or
//!   `localhost`; default `127.0.0.1:8088`) with `X-Bridge-Token: <token>` from
//!   `PC_BRIDGE_TOKEN_FILE` / `PC_BRIDGE_TOKEN` / `~/.config/cloudflare/pc-bridge-token`,
//!   verifies `result.isError != true`, and parses `job_id` from
//!   `result.content[0].text` before recording `seen`.

#![forbid(unsafe_code)]
#![deny(warnings)]

use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

const QUEUE_PREFIX: &str = "[DSH-QUEUE]";
const DEFAULT_BIND: &str = "127.0.0.1:8088";
const DEFAULT_GWSCLI: &str = "gwscli";
const MAX_PAGES: usize = 20;
const GWSCLI_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_GWSCLI_STDOUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_GWSCLI_STDERR_BYTES: usize = 64 * 1024;
const MAX_SEEN_ENTRIES: usize = 500;
const MAX_HTTP_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_SEEN_FILE_BYTES: u64 = 512 * 1024;
const MAX_TOKEN_FILE_BYTES: u64 = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
struct QueueTask {
    id: String,
    body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SeenEntry {
    job_id: String,
    dispatched_at: u64,
}

#[derive(Debug, Clone, PartialEq)]
struct DispatchSpec {
    cwd: String,
    permission_mode: String,
    prompt: String,
    add_dirs: Option<Vec<String>>,
    timeout_secs: Option<u64>,
}

fn home_dir() -> Result<PathBuf, String> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| "HOME is not set".to_string())
}

fn expand_tilde(raw: &str) -> PathBuf {
    if raw == "~"
        && let Ok(home) = home_dir()
    {
        return home;
    }
    if let Some(rest) = raw.strip_prefix("~/")
        && let Ok(home) = home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(raw)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn env_flag(name: &str) -> bool {
    env::var(name)
        .map(|v| {
            let t = v.trim();
            t == "1" || t.eq_ignore_ascii_case("true")
        })
        .unwrap_or(false)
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

fn sanitize_log(msg: &str, token: Option<&str>) -> String {
    let mut redacted = match token {
        Some(tok) if !tok.is_empty() => msg.replace(tok, "[REDACTED]"),
        _ => msg.to_string(),
    };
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
        redacted = redact_ascii_prefix_values(&redacted, prefix);
    }
    redacted
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn is_bridge_secret_env_key(key: &OsStr) -> bool {
    let upper = key.to_string_lossy().to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "PC_BRIDGE_TOKEN"
            | "PC_BRIDGE_TOKEN_FILE"
            | "PC_BRIDGE_HA_TOKEN"
            | "PC_BRIDGE_HA_TOKEN_FILE"
            | "PC_BRIDGE_NTFY_TOPIC_FILE"
            | "NTFY_TOPIC"
            | "PC_CLI_TOKEN"
    ) {
        return true;
    }
    upper.starts_with("PC_BRIDGE_")
        && (upper.contains("TOKEN")
            || upper.contains("SECRET")
            || upper.contains("KEY")
            || upper.contains("PASSWORD"))
}

fn scrub_command_env_keys<I, S>(cmd: &mut Command, keys: I)
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    for key in keys {
        if is_bridge_secret_env_key(key.as_ref()) {
            cmd.env_remove(key.as_ref());
        }
    }
}

fn scrub_command_env(cmd: &mut Command) {
    scrub_command_env_keys(cmd, env::vars_os().map(|(k, _)| k));
}

fn validate_token(raw: &str) -> Result<String, String> {
    let tok = raw.trim();
    if tok.is_empty() {
        return Err("pc-bridge token is empty".to_string());
    }
    if tok.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err("pc-bridge token contains illegal control characters".to_string());
    }
    Ok(tok.to_string())
}

fn reject_symlink(path: &Path, label: &str) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!("refusing to access {label} through symlink"));
    }
    Ok(())
}

fn read_text_bounded(path: &Path, max_bytes: u64, label: &str) -> Result<String, String> {
    let file = fs::File::open(path).map_err(|e| format!("read {label} {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("stat {label} {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{label} {} is not a regular file", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "{label} {} exceeds {max_bytes} byte limit",
            path.display()
        ));
    }
    let mut buf = Vec::new();
    let limit = max_bytes.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {label} {}: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "{label} {} exceeds {max_bytes} byte limit",
            path.display()
        ));
    }
    String::from_utf8(buf)
        .map_err(|e| format!("{label} {} is not valid UTF-8: {e}", path.display()))
}

fn load_token() -> Result<String, String> {
    if let Ok(path) = env::var("PC_BRIDGE_TOKEN_FILE") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            let content = read_text_bounded(
                &expand_tilde(trimmed),
                MAX_TOKEN_FILE_BYTES,
                "PC_BRIDGE_TOKEN_FILE",
            )?;
            return validate_token(&content);
        }
    }
    if let Ok(tok) = env::var("PC_BRIDGE_TOKEN")
        && !tok.trim().is_empty()
    {
        return validate_token(&tok);
    }
    let home = home_dir()?;
    let candidate = home.join(".config/cloudflare/pc-bridge-token");
    if candidate.is_file() {
        let content = read_text_bounded(&candidate, MAX_TOKEN_FILE_BYTES, "token file")?;
        return validate_token(&content);
    }
    Err(
        "no pc-bridge token found (set PC_BRIDGE_TOKEN_FILE, PC_BRIDGE_TOKEN, or ~/.config/cloudflare/pc-bridge-token)"
            .to_string(),
    )
}

fn load_seen(path: &Path) -> Result<BTreeMap<String, SeenEntry>, String> {
    reject_symlink(path, "state file")?;
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(format!("stat state {}: {e}", path.display())),
        Ok(_) => {}
    }
    let text = read_text_bounded(path, MAX_SEEN_FILE_BYTES, "state")?;
    let parsed: Value =
        serde_json::from_str(&text).map_err(|e| format!("parse state {}: {e}", path.display()))?;
    let obj = parsed
        .as_object()
        .ok_or_else(|| format!("state {} must be a JSON object", path.display()))?;
    let mut map = BTreeMap::new();
    for (k, v) in obj {
        let entry_obj = v
            .as_object()
            .ok_or_else(|| format!("state {} entry '{}' must be an object", path.display(), k))?;
        let job_id = entry_obj
            .get("job_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                format!(
                    "state {} entry '{}' missing non-empty job_id",
                    path.display(),
                    k
                )
            })?
            .to_string();
        let dispatched_at = entry_obj
            .get("dispatched_at")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        // Strip any legacy fields (such as `title`) by projecting strictly to SeenEntry.
        map.insert(
            k.clone(),
            SeenEntry {
                job_id,
                dispatched_at,
            },
        );
    }
    Ok(map)
}

fn prune_seen(
    seen: &mut BTreeMap<String, SeenEntry>,
    active_ids: &HashSet<String>,
    max_entries: usize,
) -> Result<(), String> {
    if seen.len() <= max_entries {
        return Ok(());
    }
    // Only prune entries that are no longer present in the fetched uncompleted task set
    // (i.e., completed or deleted tasks). Never evict an active uncompleted task ID.
    let mut prunable: Vec<(u64, String)> = seen
        .iter()
        .filter(|(k, _)| !active_ids.contains(*k))
        .map(|(k, v)| (v.dispatched_at, k.clone()))
        .collect();
    prunable.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let to_remove = seen.len() - max_entries;
    for (_, key) in prunable.into_iter().take(to_remove) {
        seen.remove(&key);
    }
    if seen.len() > max_entries {
        return Err(format!(
            "seen.json exceeded MAX_SEEN_ENTRIES ({max_entries}) with {} active uncompleted task(s); complete or delete processed tasks in Google Tasks before continuing",
            seen.len()
        ));
    }
    Ok(())
}

fn save_seen(
    path: &Path,
    seen: &mut BTreeMap<String, SeenEntry>,
    active_ids: &HashSet<String>,
) -> Result<(), String> {
    reject_symlink(path, "state file")?;
    prune_seen(seen, active_ids, MAX_SEEN_ENTRIES)?;

    if let Some(parent) = path.parent() {
        #[cfg(unix)]
        {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|e| format!("create state dir {}: {e}", parent.display()))?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create state dir {}: {e}", parent.display()))?;
        }
    }

    let mut obj = Map::with_capacity(seen.len());
    for (k, v) in seen.iter() {
        obj.insert(
            k.clone(),
            json!({
                "job_id": v.job_id,
                "dispatched_at": v.dispatched_at,
            }),
        );
    }
    let payload =
        serde_json::to_string_pretty(&Value::Object(obj)).map_err(|e| format!("serialize: {e}"))?;
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let mut tmp = None;
    for _ in 0..16 {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = path.with_extension(format!("tmp.{pid}.{nanos}.{seq}"));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(mut file) => {
                let write_res = file
                    .write_all(payload.as_bytes())
                    .and_then(|_| file.write_all(b"\n"))
                    .and_then(|_| file.sync_all());
                drop(file);
                if let Err(e) = write_res {
                    let _ = fs::remove_file(&candidate);
                    return Err(format!("write temp state: {e}"));
                }
                tmp = Some(candidate);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("open temp state {}: {e}", candidate.display())),
        }
    }
    let tmp =
        tmp.ok_or_else(|| "open temp state: failed to allocate unique temp file".to_string())?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename state {}: {e}", path.display())
    })?;
    Ok(())
}

fn parse_tasks_page(
    raw_json: &str,
    required_list_id: &str,
) -> Result<(Vec<QueueTask>, Option<String>), String> {
    let val: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid tasks JSON: {e}"))?;
    let next_page = val
        .get("nextPageToken")
        .or_else(|| val.get("next_page_token"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let items = if let Some(arr) = val.as_array() {
        arr.as_slice()
    } else if let Some(arr) = val.get("tasks").and_then(Value::as_array) {
        arr.as_slice()
    } else if let Some(arr) = val.get("items").and_then(Value::as_array) {
        arr.as_slice()
    } else {
        return Ok((Vec::new(), next_page));
    };

    let mut out = Vec::new();
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        if let Some(task_list) = obj
            .get("taskListId")
            .or_else(|| obj.get("task_list_id"))
            .and_then(Value::as_str)
            && task_list != required_list_id
        {
            continue;
        }
        // Reject shared/assigned tasks (e.g., assigned from Docs/Chat).
        if obj.get("assignmentInfo").is_some_and(|v| !v.is_null())
            || obj.get("assignment_info").is_some_and(|v| !v.is_null())
        {
            continue;
        }
        if obj
            .get("completed")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || obj
                .get("status")
                .and_then(Value::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case("completed"))
        {
            continue;
        }
        let Some(id) = obj.get("id").and_then(Value::as_str).map(str::trim) else {
            continue;
        };
        let Some(title) = obj.get("title").and_then(Value::as_str).map(str::trim) else {
            continue;
        };
        if id.is_empty() || !title.starts_with(QUEUE_PREFIX) {
            continue;
        }
        let body = obj
            .get("description")
            .or_else(|| obj.get("notes"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        out.push(QueueTask {
            id: id.to_string(),
            body,
        });
    }
    Ok((out, next_page))
}

fn parse_dispatch_spec(body: &str, allow_write: bool) -> Result<DispatchSpec, String> {
    let trimmed = body.trim();
    let json_text = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```"))
        .and_then(|s| s.strip_suffix("```"))
        .map(str::trim)
        .unwrap_or(trimmed);

    let val: Value =
        serde_json::from_str(json_text).map_err(|e| format!("task body is not valid JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "task body JSON must be an object".to_string())?;

    let is_safe_abs_path = |s: &str| {
        !s.is_empty()
            && s.starts_with('/')
            && !s.contains('\0')
            && !Path::new(s)
                .components()
                .any(|c| matches!(c, Component::ParentDir))
    };

    let cwd = obj
        .get("cwd")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| is_safe_abs_path(s))
        .ok_or_else(|| "missing or invalid absolute cwd".to_string())?
        .to_string();

    let prompt = obj
        .get("prompt")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing or empty prompt".to_string())?
        .to_string();

    let permission_mode = match obj.get("permission_mode").and_then(Value::as_str) {
        None | Some("read-only") => "read-only".to_string(),
        Some("workspace-write") => {
            if !allow_write {
                return Err("workspace-write requires DSH_TASK_QUEUE_ALLOW_WRITE=true".to_string());
            }
            "workspace-write".to_string()
        }
        Some(other) => {
            return Err(format!(
                "disallowed permission_mode '{other}' (only read-only or opt-in workspace-write allowed)"
            ));
        }
    };

    let add_dirs = match obj.get("add_dirs") {
        None | Some(Value::Null) => None,
        Some(Value::Array(arr)) => {
            let mut dirs = Vec::with_capacity(arr.len());
            for v in arr {
                let s = v
                    .as_str()
                    .map(str::trim)
                    .filter(|s| is_safe_abs_path(s))
                    .ok_or_else(|| "invalid entry in add_dirs".to_string())?;
                dirs.push(s.to_string());
            }
            Some(dirs)
        }
        Some(_) => return Err("add_dirs must be an array of strings".to_string()),
    };

    let timeout_secs = match obj.get("timeout_secs") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let n = v
                .as_u64()
                .filter(|&n| (30..=1800).contains(&n))
                .ok_or_else(|| "timeout_secs must be between 30 and 1800".to_string())?;
            Some(n)
        }
    };

    Ok(DispatchSpec {
        cwd,
        permission_mode,
        prompt,
        add_dirs,
        timeout_secs,
    })
}

fn run_command_bounded(
    mut cmd: Command,
    timeout: Duration,
    max_stdout: usize,
    max_stderr: usize,
) -> Result<Vec<u8>, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn command: {e}"))?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "missing stdout pipe".to_string())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "missing stderr pipe".to_string())?;

    let stdout_handle = thread::spawn(move || -> std::io::Result<(Vec<u8>, bool)> {
        let mut buf = Vec::new();
        let limit = (max_stdout as u64).saturating_add(1);
        stdout_pipe.take(limit).read_to_end(&mut buf)?;
        let truncated = buf.len() > max_stdout;
        if truncated {
            buf.truncate(max_stdout);
        }
        Ok((buf, truncated))
    });

    let stderr_handle = thread::spawn(move || -> std::io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        stderr_pipe.take(max_stderr as u64).read_to_end(&mut buf)?;
        Ok(buf)
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!(
                        "gwscli tasks list_tasks timed out after {}s",
                        timeout.as_secs()
                    ));
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(format!("wait failed for gwscli: {e}"));
            }
        }
    };

    let (stdout_bytes, stdout_truncated) = stdout_handle
        .join()
        .map_err(|_| "stdout reader thread panicked".to_string())?
        .map_err(|e| format!("read gwscli stdout: {e}"))?;
    let stderr_bytes = stderr_handle
        .join()
        .map_err(|_| "stderr reader thread panicked".to_string())?
        .map_err(|e| format!("read gwscli stderr: {e}"))?;

    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        return Err(format!(
            "gwscli tasks list_tasks failed ({status}): {}",
            sanitize_log(stderr.trim(), None)
        ));
    }
    if stdout_truncated {
        return Err(format!(
            "gwscli tasks list_tasks stdout exceeded {} byte limit",
            max_stdout
        ));
    }
    Ok(stdout_bytes)
}

fn fetch_all_queue_tasks(
    gwscli_bin: &str,
    required_list_id: &str,
) -> Result<Vec<QueueTask>, String> {
    let mut all = Vec::new();
    let mut page_token: Option<String> = None;
    let filter_json = json!({ "taskListId": required_list_id }).to_string();

    for _ in 0..MAX_PAGES {
        let mut cmd = Command::new(gwscli_bin);
        scrub_command_env(&mut cmd);
        cmd.args(["tasks", "list_tasks", "--filter", &filter_json]);
        if let Some(tok) = page_token.as_deref() {
            cmd.args(["--pageToken", tok]);
        }
        let stdout_bytes = run_command_bounded(
            cmd,
            GWSCLI_TIMEOUT,
            MAX_GWSCLI_STDOUT_BYTES,
            MAX_GWSCLI_STDERR_BYTES,
        )?;
        let raw =
            String::from_utf8(stdout_bytes).map_err(|e| format!("non-UTF8 gwscli output: {e}"))?;
        let (page_tasks, next) = parse_tasks_page(&raw, required_list_id)?;
        all.extend(page_tasks);
        match next {
            Some(tok) => page_token = Some(tok),
            None => return Ok(all),
        }
    }

    Err(format!(
        "gwscli tasks list_tasks exceeded MAX_PAGES ({MAX_PAGES}) with remaining pages"
    ))
}

fn extract_job_id_from_mcp_response(parsed: &Value) -> Result<String, String> {
    if let Some(err) = parsed.get("error") {
        return Err(format!("pc-bridge-mcp JSON-RPC error: {err}"));
    }
    let result = parsed
        .get("result")
        .ok_or_else(|| "pc-bridge-mcp response missing result".to_string())?;
    if result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let detail = result
            .pointer("/content/0/text")
            .and_then(Value::as_str)
            .unwrap_or("tool returned isError=true");
        return Err(format!("pc.dsh_run_start error: {detail}"));
    }

    let text = result
        .pointer("/content/0/text")
        .and_then(Value::as_str)
        .ok_or_else(|| "pc.dsh_run_start response missing result.content[0].text".to_string())?;
    let payload: Value = serde_json::from_str(text)
        .map_err(|e| format!("pc.dsh_run_start content text is not valid JSON: {e}"))?;
    let job_id = payload
        .get("job_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "pc.dsh_run_start result missing non-empty job_id".to_string())?;
    Ok(job_id.to_string())
}

fn resolve_loopback_addrs(bind: &str) -> Result<Vec<SocketAddr>, String> {
    let trimmed = bind.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("invalid PC_BRIDGE_BIND".to_string());
    }
    let addrs: Vec<SocketAddr> = trimmed
        .to_socket_addrs()
        .map_err(|e| {
            format!("invalid PC_BRIDGE_BIND '{trimmed}' (must be loopback host:port): {e}")
        })?
        .collect();
    if addrs.is_empty() {
        return Err(format!(
            "PC_BRIDGE_BIND '{trimmed}' resolved to no addresses"
        ));
    }
    for addr in &addrs {
        if !addr.ip().is_loopback() {
            return Err(format!(
                "refusing non-loopback PC_BRIDGE_BIND: {trimmed} (resolved to {addr})"
            ));
        }
    }
    Ok(addrs)
}

fn post_dsh_run_start(bind: &str, token: &str, spec: &DispatchSpec) -> Result<String, String> {
    let bind = bind.trim();
    let tok = validate_token(token)?;
    let addrs = resolve_loopback_addrs(bind)?;

    let mut args = Map::new();
    args.insert("cwd".to_string(), Value::String(spec.cwd.clone()));
    args.insert(
        "permission_mode".to_string(),
        Value::String(spec.permission_mode.clone()),
    );
    args.insert("prompt".to_string(), Value::String(spec.prompt.clone()));
    if let Some(dirs) = &spec.add_dirs {
        args.insert(
            "add_dirs".to_string(),
            Value::Array(dirs.iter().cloned().map(Value::String).collect()),
        );
    }
    if let Some(t) = spec.timeout_secs {
        args.insert("timeout_secs".to_string(), json!(t));
    }

    let rpc = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "pc.dsh_run_start",
            "arguments": Value::Object(args)
        }
    });
    let body = serde_json::to_vec(&rpc).map_err(|e| format!("encode rpc: {e}"))?;

    let mut stream_opt = None;
    let mut last_connect_err = None;
    for addr in &addrs {
        match TcpStream::connect_timeout(addr, Duration::from_secs(5)) {
            Ok(s) => {
                stream_opt = Some(s);
                break;
            }
            Err(e) => {
                last_connect_err = Some(e);
            }
        }
    }
    let mut stream = stream_opt.ok_or_else(|| {
        format!(
            "connect pc-bridge-mcp ({bind}): {}",
            last_connect_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no loopback address reachable".to_string())
        )
    })?;

    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .map_err(|e| format!("set_read_timeout: {e}"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| format!("set_write_timeout: {e}"))?;

    let req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {bind}\r\nX-Bridge-Token: {tok}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.write_all(&body))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("write HTTP request: {e}"))?;

    let mut raw = Vec::new();
    let limit = (MAX_HTTP_RESPONSE_BYTES as u64).saturating_add(1);
    stream
        .take(limit)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read HTTP response: {e}"))?;
    if raw.len() > MAX_HTTP_RESPONSE_BYTES {
        return Err(format!(
            "HTTP response from pc-bridge-mcp exceeded {} byte limit",
            MAX_HTTP_RESPONSE_BYTES
        ));
    }
    let resp_str = String::from_utf8_lossy(&raw);
    let (head, resp_body) = resp_str
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response from pc-bridge-mcp".to_string())?;
    let status_line = head.lines().next().unwrap_or("");
    if !status_line.contains(" 200 ") {
        return Err(sanitize_log(
            &format!("pc-bridge-mcp returned {status_line}: {}", resp_body.trim()),
            Some(&tok),
        ));
    }

    let parsed: Value = serde_json::from_str(resp_body.trim())
        .map_err(|e| format!("invalid JSON-RPC response: {e}"))?;
    extract_job_id_from_mcp_response(&parsed).map_err(|e| sanitize_log(&e, Some(&tok)))
}

fn run_once(dry_run: bool) -> Result<(), String> {
    let required_list_id = env::var("DSH_TASK_QUEUE_TASK_LIST_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "DSH_TASK_QUEUE_TASK_LIST_ID is required (fail-closed: configure a dedicated Google Tasks list ID)".to_string()
        })?;

    let state_path = env::var("DSH_TASK_QUEUE_STATE")
        .map(|s| expand_tilde(&s))
        .unwrap_or_else(|_| {
            home_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(".local/state/dsh-task-queue/seen.json")
        });
    let bind = env::var("PC_BRIDGE_BIND").unwrap_or_else(|_| DEFAULT_BIND.to_string());
    let gwscli = env::var("GWSCLI_BIN").unwrap_or_else(|_| DEFAULT_GWSCLI.to_string());
    let allow_write = env_flag("DSH_TASK_QUEUE_ALLOW_WRITE");

    let mut seen = load_seen(&state_path)?;
    let tasks = fetch_all_queue_tasks(&gwscli, &required_list_id)?;
    let active_ids: HashSet<String> = tasks.iter().map(|t| t.id.clone()).collect();
    prune_seen(&mut seen, &active_ids, MAX_SEEN_ENTRIES)?;

    let mut dispatched = 0usize;
    let mut skipped = 0usize;
    let mut failures = 0usize;

    let token = if dry_run || tasks.iter().all(|t| seen.contains_key(&t.id)) {
        None
    } else {
        Some(load_token()?)
    };

    for task in tasks {
        if seen.contains_key(&task.id) {
            skipped += 1;
            continue;
        }
        let spec = match parse_dispatch_spec(&task.body, allow_write) {
            Ok(s) => s,
            Err(err) => {
                eprintln!(
                    "dsh-task-queue: skipping invalid task {}: {}",
                    sanitize_log(&task.id, token.as_deref()),
                    sanitize_log(&err, token.as_deref())
                );
                failures += 1;
                continue;
            }
        };

        if dry_run {
            println!(
                "dry-run: would dispatch task {} -> cwd={} mode={}",
                sanitize_log(&task.id, None),
                sanitize_log(&spec.cwd, None),
                spec.permission_mode
            );
            dispatched += 1;
            continue;
        }

        // Fail-closed BEFORE dispatching if recording this task would exceed MAX_SEEN_ENTRIES
        // even after pruning inactive (completed/deleted) entries.
        if seen.len() >= MAX_SEEN_ENTRIES {
            prune_seen(&mut seen, &active_ids, MAX_SEEN_ENTRIES.saturating_sub(1))?;
        }

        let tok = token.as_deref().unwrap_or("");
        match post_dsh_run_start(&bind, tok, &spec) {
            Ok(job_id) => {
                println!(
                    "dsh-task-queue: dispatched task {} -> job_id={}",
                    sanitize_log(&task.id, Some(tok)),
                    sanitize_log(&job_id, Some(tok))
                );
                seen.insert(
                    task.id.clone(),
                    SeenEntry {
                        job_id,
                        dispatched_at: now_unix_secs(),
                    },
                );
                save_seen(&state_path, &mut seen, &active_ids)?;
                dispatched += 1;
            }
            Err(err) => {
                eprintln!(
                    "dsh-task-queue: dispatch failed for task {}: {}",
                    sanitize_log(&task.id, Some(tok)),
                    sanitize_log(&err, Some(tok))
                );
                failures += 1;
            }
        }
    }

    if dispatched > 0 || dry_run {
        println!("dsh-task-queue: dispatched={dispatched} skipped={skipped} failures={failures}");
    }
    if failures > 0 {
        return Err(format!("{failures} task(s) failed to dispatch"));
    }
    Ok(())
}

fn main() -> ExitCode {
    let mut dry_run = false;
    for arg in env::args().skip(1) {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("Usage: dsh-task-queue [--dry-run]");
                return ExitCode::SUCCESS;
            }
            "--dry-run" => dry_run = true,
            other => {
                eprintln!(
                    "dsh-task-queue: unknown argument '{}' (usage: dsh-task-queue [--dry-run])",
                    sanitize_log(other, None)
                );
                return ExitCode::from(2);
            }
        }
    }
    match run_once(dry_run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("dsh-task-queue: {}", sanitize_log(&err, None));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn extracts_only_open_prefixed_unassigned_tasks_and_next_page_token() {
        let sample = r#"{
            "tasks": [
                {"id": "t1", "taskListId": "list-a", "title": "[DSH-QUEUE] review PR", "description": "{\"cwd\":\"/tmp/a\",\"prompt\":\"hi\"}", "completed": false},
                {"id": "t2", "taskListId": "list-a", "title": "[DSH-QUEUE] already done", "description": "{}", "completed": true},
                {"id": "t3", "taskListId": "list-b", "title": "[DSH-QUEUE] wrong list", "description": "{}", "completed": false},
                {"id": "t4", "taskListId": "list-a", "title": "Buy milk", "description": "", "completed": false},
                {"id": "t5", "taskListId": "list-a", "title": "[DSH-QUEUE] assigned task", "description": "{}", "completed": false, "assignmentInfo": {"surfaceType": "DOCUMENT"}},
                {"id": "t6", "title": "[DSH-QUEUE] implicit list ok", "description": "{\"cwd\":\"/tmp/b\",\"prompt\":\"ok\"}", "completed": false}
            ],
            "nextPageToken": "tok-2"
        }"#;
        let (tasks, next) = parse_tasks_page(sample, "list-a").unwrap();
        assert_eq!(tasks.len(), 2);
        assert_eq!(tasks[0].id, "t1");
        assert_eq!(tasks[1].id, "t6");
        assert_eq!(next.as_deref(), Some("tok-2"));
    }

    #[test]
    fn parses_valid_dispatch_spec_defaults_to_read_only_and_gates_write() {
        let body =
            "```json\n{\"cwd\":\"/home/user/work\",\"prompt\":\"check\",\"timeout_secs\":300}\n```";
        let spec = parse_dispatch_spec(body, false).unwrap();
        assert_eq!(spec.permission_mode, "read-only");

        let write_body =
            r#"{"cwd":"/home/user/work","permission_mode":"workspace-write","prompt":"edit"}"#;
        assert!(parse_dispatch_spec(write_body, false).is_err());
        assert_eq!(
            parse_dispatch_spec(write_body, true)
                .unwrap()
                .permission_mode,
            "workspace-write"
        );
    }

    #[test]
    fn rejects_danger_full_access_and_traversal() {
        let danger =
            r#"{"cwd":"/home/user/work","permission_mode":"danger-full-access","prompt":"x"}"#;
        assert!(parse_dispatch_spec(danger, true).is_err());

        let traversal = r#"{"cwd":"/home/user/../etc","prompt":"x"}"#;
        assert!(parse_dispatch_spec(traversal, true).is_err());
    }

    #[test]
    fn extracts_job_id_and_rejects_is_error_and_malformed_mcp_results() {
        let ok = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "content": [{"type": "text", "text": "{\"job_id\":\"dsh-123\",\"status\":\"running\"}"}],
                "isError": false
            }
        });
        assert_eq!(extract_job_id_from_mcp_response(&ok).unwrap(), "dsh-123");

        let tool_err = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "content": [{"type": "text", "text": "PC_BRIDGE_ALLOW_ACTIONS is disabled"}],
                "isError": true
            }
        });
        assert!(extract_job_id_from_mcp_response(&tool_err).is_err());

        let malformed = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"structuredContent": {"job_id": "dsh-999"}}
        });
        assert!(extract_job_id_from_mcp_response(&malformed).is_err());
    }

    fn read_full_http_request(stream: &mut TcpStream) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => return buf,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        };
        let content_length = String::from_utf8_lossy(&buf[..header_end])
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.eq_ignore_ascii_case("content-length") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        let total = header_end.saturating_add(content_length);
        while buf.len() < total {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        buf
    }

    #[test]
    fn loopback_server_contract_verifies_x_bridge_token_200_and_401_and_localhost() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_token = "secret-bridge-token";

        let handle = thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let buf = read_full_http_request(&mut stream);
                let req = String::from_utf8_lossy(&buf).to_lowercase();
                let resp = if req.contains(&format!("x-bridge-token: {expected_token}")) {
                    let body = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"job_id\":\"dsh-ok-1\"}"}],"isError":false}}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else {
                    let body = r#"{"error":"unauthorized"}"#;
                    format!(
                        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                };
                stream.write_all(resp.as_bytes()).unwrap();
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
                let mut drain = [0u8; 64];
                while matches!(stream.read(&mut drain), Ok(n) if n > 0) {}
            }
        });

        let spec = DispatchSpec {
            cwd: "/home/user/work".into(),
            permission_mode: "read-only".into(),
            prompt: "hi".into(),
            add_dirs: None,
            timeout_secs: None,
        };

        let ok = post_dsh_run_start(&addr.to_string(), expected_token, &spec).unwrap();
        assert_eq!(ok, "dsh-ok-1");

        let localhost_bind = format!("localhost:{}", addr.port());
        let ok_localhost = post_dsh_run_start(&localhost_bind, expected_token, &spec).unwrap();
        assert_eq!(ok_localhost, "dsh-ok-1");

        let unauth = post_dsh_run_start(&addr.to_string(), "wrong-token", &spec);
        assert!(unauth.is_err());

        handle.join().unwrap();
    }

    #[test]
    fn rejects_non_loopback_bind_and_crlf_token() {
        let spec = DispatchSpec {
            cwd: "/home/user/work".into(),
            permission_mode: "read-only".into(),
            prompt: "hi".into(),
            add_dirs: None,
            timeout_secs: None,
        };
        assert!(post_dsh_run_start("192.168.1.10:8088", "tok", &spec).is_err());
        assert!(post_dsh_run_start("127.0.0.1:8088", "bad\r\ntoken", &spec).is_err());
        assert!(resolve_loopback_addrs("localhost:8088").is_ok());
    }

    #[test]
    fn scrubs_bridge_secrets_from_child_process_env() {
        assert!(is_bridge_secret_env_key(OsStr::new("PC_BRIDGE_TOKEN")));
        assert!(is_bridge_secret_env_key(OsStr::new("NTFY_TOPIC")));
        assert!(is_bridge_secret_env_key(OsStr::new(
            "PC_BRIDGE_CUSTOM_SECRET"
        )));
        assert!(is_bridge_secret_env_key(OsStr::new("PC_BRIDGE_API_KEY")));
        assert!(is_bridge_secret_env_key(OsStr::new(
            "PC_BRIDGE_DB_PASSWORD"
        )));
        assert!(!is_bridge_secret_env_key(OsStr::new("PC_BRIDGE_BIND")));
        assert!(!is_bridge_secret_env_key(OsStr::new("DSH_SAFE_TEST_VAR")));

        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "printf '%s|%s|%s|%s' \"${PC_BRIDGE_TOKEN:-}\" \"${NTFY_TOPIC:-}\" \"${PC_BRIDGE_CUSTOM_SECRET:-}\" \"${DSH_SAFE_TEST_VAR:-}\"",
        ]);
        cmd.env("PC_BRIDGE_TOKEN", "secret-tok")
            .env("NTFY_TOPIC", "secret-topic")
            .env("PC_BRIDGE_CUSTOM_SECRET", "secret-val")
            .env("DSH_SAFE_TEST_VAR", "keep");
        scrub_command_env_keys(
            &mut cmd,
            [
                "PC_BRIDGE_TOKEN",
                "NTFY_TOPIC",
                "PC_BRIDGE_CUSTOM_SECRET",
                "DSH_SAFE_TEST_VAR",
            ],
        );
        let out = run_command_bounded(cmd, Duration::from_secs(5), 4096, 4096).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "|||keep");
    }

    #[test]
    fn prunes_only_inactive_seen_entries_never_evicts_active_and_fails_closed() {
        let dir = env::temp_dir().join(format!("dsh-task-queue-test-{}", std::process::id()));
        let path = dir.join("seen.json");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            &path,
            r#"{"t1":{"job_id":"dsh-1","dispatched_at":10,"title":"secret title"}}"#,
        )
        .unwrap();

        let mut loaded = load_seen(&path).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded["t1"].job_id, "dsh-1");

        for i in 2..=505u64 {
            loaded.insert(
                format!("t{i}"),
                SeenEntry {
                    job_id: format!("dsh-{i}"),
                    dispatched_at: i * 10,
                },
            );
        }

        // t1 is still active (uncompleted) despite being the oldest entry -> MUST NOT be evicted.
        // t2..t6 are inactive (completed/deleted) -> pruned first.
        let mut active = HashSet::new();
        active.insert("t1".to_string());
        active.insert("t505".to_string());

        save_seen(&path, &mut loaded, &active).unwrap();
        assert_eq!(loaded.len(), MAX_SEEN_ENTRIES);
        assert!(loaded.contains_key("t1"));
        assert!(!loaded.contains_key("t2"));
        assert!(loaded.contains_key("t505"));

        let saved_text = fs::read_to_string(&path).unwrap();
        assert!(!saved_text.contains("secret title"));

        // If active uncompleted entries themselves exceed MAX_SEEN_ENTRIES, fail-closed without evicting.
        let all_active: HashSet<String> = (1..=501u64).map(|i| format!("a{i}")).collect();
        let mut overflow = BTreeMap::new();
        for i in 1..=501u64 {
            overflow.insert(
                format!("a{i}"),
                SeenEntry {
                    job_id: format!("dsh-a{i}"),
                    dispatched_at: i,
                },
            );
        }
        assert!(prune_seen(&mut overflow, &all_active, MAX_SEEN_ENTRIES).is_err());
        assert_eq!(overflow.len(), 501);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitizes_control_chars_and_redacts_token_in_logs() {
        let cleaned = sanitize_log("err\r\nfor secret-tok\x1b[31m!", Some("secret-tok"));
        assert!(!cleaned.contains("secret-tok"));
        assert!(!cleaned.contains('\r'));
        assert!(!cleaned.contains('\n'));
        assert!(!cleaned.contains('\x1b'));
        assert!(cleaned.contains("[REDACTED]"));
    }

    #[test]
    fn parse_dispatch_spec_allows_double_dot_filename_and_rejects_nul() {
        let ok = r#"{"cwd":"/tmp/release-v1..v2","prompt":"check","add_dirs":["/tmp/a..b"]}"#;
        let spec = parse_dispatch_spec(ok, false).unwrap();
        assert_eq!(spec.cwd, "/tmp/release-v1..v2");
        assert_eq!(
            spec.add_dirs.as_deref(),
            Some(&["/tmp/a..b".to_string()][..])
        );

        let with_nul = r#"{"cwd":"/tmp/bad\u0000dir","prompt":"check"}"#;
        assert!(parse_dispatch_spec(with_nul, false).is_err());
    }

    #[test]
    fn post_dsh_run_start_rejects_oversized_http_response() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = read_full_http_request(&mut stream);
            let big = vec![b'a'; MAX_HTTP_RESPONSE_BYTES + 128];
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                big.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(&big);
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 64];
            while matches!(stream.read(&mut drain), Ok(n) if n > 0) {}
        });

        let spec = DispatchSpec {
            cwd: "/tmp".into(),
            permission_mode: "read-only".into(),
            prompt: "hi".into(),
            add_dirs: None,
            timeout_secs: None,
        };
        let err = post_dsh_run_start(&format!(" {} ", addr), "tok-secret-1234", &spec).unwrap_err();
        assert!(err.contains("exceeded"), "err={err}");
        handle.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn load_and_save_seen_reject_symlinks_and_oversized_state() {
        use std::os::unix::fs::symlink;

        let dir = env::temp_dir().join(format!(
            "dsh-task-queue-symlink-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let target = dir.join("target.json");
        fs::write(&target, "{}").unwrap();
        let link = dir.join("seen.json");
        symlink(&target, &link).unwrap();

        let err_load = load_seen(&link).unwrap_err();
        assert!(err_load.contains("symlink"), "err_load={err_load}");

        let mut map = BTreeMap::new();
        let err_save = save_seen(&link, &mut map, &HashSet::new()).unwrap_err();
        assert!(err_save.contains("symlink"), "err_save={err_save}");

        let oversized = dir.join("oversized.json");
        let big = vec![b' '; (MAX_SEEN_FILE_BYTES as usize) + 64];
        fs::write(&oversized, &big).unwrap();
        let err_big = load_seen(&oversized).unwrap_err();
        assert!(err_big.contains("exceeds"), "err_big={err_big}");

        let oversized_tok = dir.join("oversized-token");
        fs::write(
            &oversized_tok,
            vec![b'a'; (MAX_TOKEN_FILE_BYTES as usize) + 16],
        )
        .unwrap();
        let err_tok = read_text_bounded(&oversized_tok, MAX_TOKEN_FILE_BYTES, "token").unwrap_err();
        assert!(err_tok.contains("exceeds"), "err_tok={err_tok}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_log_redacts_generic_credentials_without_token_arg() {
        let raw = "gwscli failed: Authorization: Bearer ya29.secret-oauth Basic dXNlcjpwYXNz X-API-Key: sk-live-999 token=abc api_key=def password=pw secret=xyz";
        let cleaned = sanitize_log(raw, None);
        for leaked in [
            "ya29.secret-oauth",
            "dXNlcjpwYXNz",
            "sk-live-999",
            "abc",
            "def",
            "pw",
            "xyz",
        ] {
            assert!(!cleaned.contains(leaked), "leaked {leaked} in {cleaned}");
        }
        assert!(cleaned.contains("[REDACTED]"));
    }
}
