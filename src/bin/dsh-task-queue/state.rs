use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) const QUEUE_PREFIX: &str = "[DSH-QUEUE]";
pub(crate) const DEFAULT_BIND: &str = "127.0.0.1:8088";
pub(crate) const DEFAULT_GWSCLI: &str = "gwscli";
pub(crate) const MAX_PAGES: usize = 20;
pub(crate) const GWSCLI_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const MAX_GWSCLI_STDOUT_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_GWSCLI_STDERR_BYTES: usize = 64 * 1024;
pub(crate) const MAX_SEEN_ENTRIES: usize = 500;
pub(crate) const MAX_HTTP_RESPONSE_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_SEEN_FILE_BYTES: u64 = 512 * 1024;
pub(crate) const MAX_TOKEN_FILE_BYTES: u64 = 4096;
pub(crate) const STALE_DISPATCHING_SECS: u64 = 300;
pub(crate) const DEFAULT_MAX_DISPATCHES_PER_RUN: usize = 5;
pub(crate) const MAX_DISPATCHES_PER_RUN_LIMIT: usize = 50;
pub(crate) const BRIDGE_MAX_RETAINED_JOBS: usize = 32;

pub(crate) struct SeenLockGuard {
    _file: fs::File,
}

fn ensure_state_dir(parent: &Path) -> Result<(), String> {
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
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
    Ok(())
}

fn open_seen_lock_file(state_path: &Path) -> Result<(fs::File, PathBuf), String> {
    reject_symlink(state_path, "state file")?;
    let parent = state_path.parent().ok_or_else(|| {
        format!(
            "state path {} has no parent directory",
            state_path.display()
        )
    })?;
    ensure_state_dir(parent)?;
    let lock_path = parent.join(".seen.lock");
    reject_symlink(&lock_path, "state lock file")?;
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }
    let file = opts
        .open(&lock_path)
        .map_err(|e| format!("open state lock {}: {e}", lock_path.display()))?;
    Ok((file, lock_path))
}

pub(crate) fn try_lock_seen(state_path: &Path) -> Result<Option<SeenLockGuard>, String> {
    let (file, lock_path) = open_seen_lock_file(state_path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(SeenLockGuard { _file: file })),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(e)) => {
            Err(format!("acquire state lock {}: {e}", lock_path.display()))
        }
    }
}

pub(crate) fn lock_seen_blocking(state_path: &Path) -> Result<SeenLockGuard, String> {
    let (file, lock_path) = open_seen_lock_file(state_path)?;
    file.lock()
        .map_err(|e| format!("acquire state lock {}: {e}", lock_path.display()))?;
    Ok(SeenLockGuard { _file: file })
}

pub(crate) fn parse_max_dispatches_per_run(raw: Option<&str>) -> Result<usize, String> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(DEFAULT_MAX_DISPATCHES_PER_RUN);
    };
    let parsed = raw.parse::<usize>().map_err(|_| {
        format!(
            "DSH_TASK_QUEUE_MAX_DISPATCHES_PER_RUN must be an integer between 1 and {MAX_DISPATCHES_PER_RUN_LIMIT}"
        )
    })?;
    if !(1..=MAX_DISPATCHES_PER_RUN_LIMIT).contains(&parsed) {
        return Err(format!(
            "DSH_TASK_QUEUE_MAX_DISPATCHES_PER_RUN must be between 1 and {MAX_DISPATCHES_PER_RUN_LIMIT}"
        ));
    }
    Ok(parsed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QueueTask {
    pub(crate) id: String,
    pub(crate) body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SeenEntry {
    pub(crate) job_id: String,
    pub(crate) dispatched_at: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct DispatchSpec {
    pub(crate) cwd: String,
    pub(crate) permission_mode: String,
    pub(crate) prompt: String,
    pub(crate) add_dirs: Option<Vec<String>>,
    pub(crate) timeout_secs: Option<u64>,
}

pub(crate) fn home_dir() -> Result<PathBuf, String> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| "HOME is not set".to_string())
}

pub(crate) fn expand_tilde(raw: &str) -> PathBuf {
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

pub(crate) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn env_flag(name: &str) -> bool {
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

pub(crate) fn sanitize_log(msg: &str, token: Option<&str>) -> String {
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

pub(crate) fn is_bridge_secret_env_key(key: &OsStr) -> bool {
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

pub(crate) fn scrub_command_env_keys<I, S>(cmd: &mut Command, keys: I)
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

pub(crate) fn scrub_command_env(cmd: &mut Command) {
    scrub_command_env_keys(cmd, env::vars_os().map(|(k, _)| k));
}

pub(crate) fn validate_token(raw: &str) -> Result<String, String> {
    let tok = raw.trim();
    if tok.is_empty() {
        return Err("pc-bridge token is empty".to_string());
    }
    if tok.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err("pc-bridge token contains illegal control characters".to_string());
    }
    Ok(tok.to_string())
}

pub(crate) fn reject_symlink(path: &Path, label: &str) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!("refusing to access {label} through symlink"));
    }
    Ok(())
}

pub(crate) fn read_text_bounded(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<String, String> {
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

pub(crate) fn load_token() -> Result<String, String> {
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

pub(crate) fn load_seen(path: &Path) -> Result<BTreeMap<String, SeenEntry>, String> {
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

pub(crate) fn prune_seen(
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

pub(crate) fn save_seen(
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
