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
//!   capping retained entries to the newest 500. A `dispatching` marker is
//!   persisted before the bridge call and finalized with the real `job_id` only
//!   after it succeeds, so a failed state write can never cause a second dispatch.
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

mod state;
#[cfg(test)]
mod tests;

use serde_json::{Map, Value, json};
use state::*;
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const MIN_DISPATCH_TIMEOUT_SECS: u64 = 30;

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
            let n = v.as_u64().ok_or_else(|| {
                "timeout_secs must be 0 (unlimited) or a non-negative integer".to_string()
            })?;
            let n = if n == 0 {
                0
            } else {
                n.max(MIN_DISPATCH_TIMEOUT_SECS)
            };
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

const DISPATCHING_JOB_ID: &str = "dispatching";

#[derive(Debug, Default, PartialEq, Eq)]
struct DispatchOutcome {
    dispatched: usize,
    skipped: usize,
    failures: usize,
}

/// Dispatch every not-yet-seen task exactly once.
///
/// A `dispatching` marker is persisted *before* the side-effecting dispatch and
/// finalized with the real job id afterwards. If the final write fails, the
/// marker stays on disk and the task is skipped on the next run (at-most-once)
/// instead of being dispatched twice.
fn dispatch_pending_tasks(
    tasks: Vec<QueueTask>,
    seen: &mut BTreeMap<String, SeenEntry>,
    state_path: &Path,
    token: Option<&str>,
    allow_write: bool,
    dry_run: bool,
    mut dispatch: impl FnMut(&DispatchSpec) -> Result<String, String>,
) -> Result<DispatchOutcome, String> {
    let mut outcome = DispatchOutcome::default();
    let active_ids: HashSet<String> = tasks.iter().map(|t| t.id.clone()).collect();

    for task in tasks {
        if let Some(entry) = seen.get(&task.id) {
            if entry.job_id == DISPATCHING_JOB_ID {
                eprintln!(
                    "dsh-task-queue: skipping task {}: previous dispatch is unconfirmed (dispatching marker from {}); verify the job and complete the Google Task or remove the state entry",
                    sanitize_log(&task.id, token),
                    entry.dispatched_at
                );
            }
            outcome.skipped += 1;
            continue;
        }
        let spec = match parse_dispatch_spec(&task.body, allow_write) {
            Ok(s) => s,
            Err(err) => {
                eprintln!(
                    "dsh-task-queue: skipping invalid task {}: {}",
                    sanitize_log(&task.id, token),
                    sanitize_log(&err, token)
                );
                outcome.failures += 1;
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
            outcome.dispatched += 1;
            continue;
        }

        // Fail-closed BEFORE dispatching if recording this task would exceed MAX_SEEN_ENTRIES
        // even after pruning inactive (completed/deleted) entries.
        if seen.len() >= MAX_SEEN_ENTRIES {
            prune_seen(seen, &active_ids, MAX_SEEN_ENTRIES.saturating_sub(1))?;
        }

        // Phase 1: persist the marker first. Refuse to dispatch if that fails,
        // otherwise a later write error would leave no trace of the dispatch.
        seen.insert(
            task.id.clone(),
            SeenEntry {
                job_id: DISPATCHING_JOB_ID.to_string(),
                dispatched_at: now_unix_secs(),
            },
        );
        if let Err(err) = save_seen(state_path, seen, &active_ids) {
            seen.remove(&task.id);
            eprintln!(
                "dsh-task-queue: refusing to dispatch task {}: failed to persist dispatching marker: {}",
                sanitize_log(&task.id, token),
                sanitize_log(&err, token)
            );
            outcome.failures += 1;
            continue;
        }

        match dispatch(&spec) {
            Ok(job_id) => {
                println!(
                    "dsh-task-queue: dispatched task {} -> job_id={}",
                    sanitize_log(&task.id, token),
                    sanitize_log(&job_id, token)
                );
                // Phase 2: finalize the marker. A failure here keeps the marker,
                // so the next run skips the task instead of dispatching it again.
                seen.insert(
                    task.id.clone(),
                    SeenEntry {
                        job_id: job_id.clone(),
                        dispatched_at: now_unix_secs(),
                    },
                );
                match save_seen(state_path, seen, &active_ids) {
                    Ok(()) => outcome.dispatched += 1,
                    Err(err) => {
                        eprintln!(
                            "dsh-task-queue: dispatched task {} -> job_id={} but failed to persist final state (dispatching marker kept, no re-dispatch): {}",
                            sanitize_log(&task.id, token),
                            sanitize_log(&job_id, token),
                            sanitize_log(&err, token)
                        );
                        outcome.failures += 1;
                    }
                }
            }
            Err(err) => {
                seen.remove(&task.id);
                if let Err(save_err) = save_seen(state_path, seen, &active_ids) {
                    eprintln!(
                        "dsh-task-queue: dispatch failed for task {} and the dispatching marker could not be cleared (task stays skipped): {}",
                        sanitize_log(&task.id, token),
                        sanitize_log(&save_err, token)
                    );
                }
                eprintln!(
                    "dsh-task-queue: dispatch failed for task {}: {}",
                    sanitize_log(&task.id, token),
                    sanitize_log(&err, token)
                );
                outcome.failures += 1;
            }
        }
    }

    Ok(outcome)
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

    let token = if dry_run || tasks.iter().all(|t| seen.contains_key(&t.id)) {
        None
    } else {
        Some(load_token()?)
    };

    let tok = token.as_deref().unwrap_or("");
    let outcome = dispatch_pending_tasks(
        tasks,
        &mut seen,
        &state_path,
        token.as_deref(),
        allow_write,
        dry_run,
        |spec| post_dsh_run_start(&bind, tok, spec),
    )?;

    if outcome.dispatched > 0 || dry_run {
        println!(
            "dsh-task-queue: dispatched={} skipped={} failures={}",
            outcome.dispatched, outcome.skipped, outcome.failures
        );
    }
    if outcome.failures > 0 {
        return Err(format!("{} task(s) failed to dispatch", outcome.failures));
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
