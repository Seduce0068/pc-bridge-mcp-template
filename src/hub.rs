//! agent-hub (Tier 1) 連携ツール。
//!
//! 読み取りは hub 直下の `state/` と `memory/` に限定し、書き込みは
//! `PC_BRIDGE_ALLOW_ACTIONS` ゲートと禁止文字列チェックを通した場合だけ行う。
//! 秘密値・Tier 2・個人情報は受け付けない。

use crate::security::{Config, home_dir, is_sensitive_path};
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_READ_BYTES: u64 = 64 * 1024;
const MAX_OUTPUT_CHARS: usize = 64 * 1024;
const MAX_MEMORY_BYTES: usize = 32 * 1024;
const MAX_LEDGER_LINE: usize = 4096;
const MAX_MEMORY_FILES: usize = 200;

const HARNESSES: &[&str] = &[
    "dsh",
    "opencode",
    "t3",
    "gemini-task",
    "muse",
    "agy",
    "hermes",
];
const ACTIONS: &[&str] = &[
    "init",
    "collect",
    "pr_created",
    "pr_merged",
    "task_done",
    "audit",
    "incident",
    "handoff",
];
const STATUSES: &[&str] = &["ok", "warn", "blocked", "error"];

fn create_private_dir_all(dir: &Path, label: &str) -> Result<(), String> {
    #[cfg(unix)]
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|error| format!("create {label} dir: {error}"))
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).map_err(|error| format!("create {label} dir: {error}"))
    }
}

fn reject_symlink(path: &Path, label: &str) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!("refusing to access {label} through symlink"));
    }
    Ok(())
}

pub fn get_state(config: &Config, args: &Value) -> Result<String, String> {
    let root = hub_root(config)?;
    let limit = int_arg(args, "limit", 20, 1, 100)? as usize;
    let state_path = root.join("state/current.json");
    if !state_path.is_file() {
        return Err("hub state not found: state/current.json".to_string());
    }
    let state_text = read_text_limited(&state_path, MAX_READ_BYTES)?;
    let state: Value =
        serde_json::from_str(&state_text).map_err(|error| format!("invalid hub state: {error}"))?;
    let context_text = read_text_limited(&root.join("state/context.md"), MAX_READ_BYTES)
        .unwrap_or_else(|_| String::new());
    let month = state
        .get("generated_at")
        .and_then(Value::as_str)
        .and_then(month_of)
        .map(str::to_string)
        .or_else(|| month_of(&now_ts().unwrap_or_default()).map(str::to_string))
        .unwrap_or_default();
    let mut ledger = Vec::new();
    let mut ledger_total_lines = 0usize;
    if !month.is_empty() {
        let ledger_path = root.join("ledger").join(format!("{month}.jsonl"));
        if ledger_path.is_file() {
            let text = read_text_limited(&ledger_path, 4 * 1024 * 1024)?;
            let lines: Vec<&str> = text
                .lines()
                .filter(|line| !line.trim().is_empty())
                .collect();
            ledger_total_lines = lines.len();
            for line in lines.iter().rev().take(limit).rev() {
                if let Ok(entry) = serde_json::from_str::<Value>(line) {
                    ledger.push(entry);
                }
            }
        }
    }
    let ledger_entries_returned = ledger.len();
    let output = json!({
        "state": state,
        "context": context_text,
        "ledger_month": month,
        "ledger_total_lines": ledger_total_lines,
        "ledger_entries_returned": ledger_entries_returned,
        "ledger": ledger,
    });
    let text =
        serde_json::to_string_pretty(&output).map_err(|error| format!("serialize: {error}"))?;
    if text.chars().count() > MAX_OUTPUT_CHARS {
        return Err("hub state output exceeds 64KB".to_string());
    }
    Ok(text)
}

pub fn memory_search(config: &Config, args: &Value) -> Result<String, String> {
    let root = hub_root(config)?;
    let query = req_str(args, "query")?.trim().to_string();
    if query.is_empty() || query.chars().count() > 200 {
        return Err("query must be 1..200 characters".to_string());
    }
    let limit = int_arg(args, "limit", 10, 1, 20)? as usize;
    let mut files = Vec::new();
    collect_memory_files(&root.join("memory"), 0, &mut files)?;
    files.sort();
    let needle = query.to_lowercase();
    let mut hits = Vec::new();
    let mut scanned_files = 0usize;
    for file in files {
        if hits.len() >= limit {
            break;
        }
        if is_sensitive_path(&file) {
            continue;
        }
        let Ok(text) = read_text_limited(&file, MAX_READ_BYTES) else {
            continue;
        };
        scanned_files += 1;
        let mtime_unix_secs = fs::metadata(&file)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs());
        let relative = file
            .strip_prefix(&root)
            .unwrap_or(&file)
            .to_string_lossy()
            .replace('\\', "/");
        for (index, line) in text.lines().enumerate() {
            if hits.len() >= limit {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() || contains_forbidden(trimmed) {
                continue;
            }
            if trimmed.to_lowercase().contains(&needle) {
                hits.push(json!({
                    "file": relative,
                    "line": index + 1,
                    "snippet": truncate_chars(trimmed, 200),
                    "mtime_unix_secs": mtime_unix_secs,
                }));
            }
        }
    }
    serde_json::to_string_pretty(&json!({
        "query": query,
        "hits": hits,
        "scanned_files": scanned_files,
        "checked_at_unix_secs": unix_now(),
    }))
    .map_err(|error| format!("serialize: {error}"))
}

pub fn log_event(config: &Config, args: &Value) -> Result<String, String> {
    require_actions(config)?;
    let root = hub_root(config)?;
    let ts = match args.get("ts") {
        Some(value) => value
            .as_str()
            .ok_or_else(|| "ts must be a string".to_string())?
            .trim()
            .to_string(),
        None => now_ts()?,
    };
    if !valid_ts(&ts) {
        return Err("ts must be RFC 3339 with a +HH:MM offset".to_string());
    }
    let harness = req_enum(args, "harness", HARNESSES)?;
    let action = req_enum(args, "action", ACTIONS)?;
    let status = req_enum(args, "status", STATUSES)?;
    let repo = req_str(args, "repo")?.trim().to_string();
    if repo.is_empty() || repo.chars().count() > 120 || repo.contains('\n') {
        return Err("repo must be 1..120 characters on one line".to_string());
    }
    let summary = req_str(args, "summary")?.trim().to_string();
    if summary.is_empty() || summary.chars().count() > 200 || summary.contains('\n') {
        return Err("summary must be 1..200 characters on one line".to_string());
    }
    let reference = match args.get("ref") {
        Some(value) => value
            .as_str()
            .ok_or_else(|| "ref must be a string".to_string())?
            .trim()
            .to_string(),
        None => String::new(),
    };
    if reference.chars().count() > 500 {
        return Err("ref is too long".to_string());
    }
    let entry = json!({
        "ts": ts,
        "harness": harness,
        "repo": repo,
        "action": action,
        "status": status,
        "summary": summary,
        "ref": reference,
    });
    let line = serde_json::to_string(&entry).map_err(|error| format!("serialize: {error}"))?;
    if line.len() > MAX_LEDGER_LINE {
        return Err(format!("event exceeds {MAX_LEDGER_LINE} bytes"));
    }
    if contains_forbidden(&line) {
        return Err("event contains forbidden text (secret / PII / absolute path)".to_string());
    }
    let month = &ts[..7];
    let dir = root.join("ledger");
    create_private_dir_all(&dir, "ledger")?;
    let path = dir.join(format!("{month}.jsonl"));
    if is_sensitive_path(&path) {
        return Err("access denied: sensitive ledger path".to_string());
    }
    reject_symlink(&path, "ledger file")?;
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts
        .open(&path)
        .map_err(|error| format!("open ledger: {error}"))?;
    writeln!(file, "{line}").map_err(|error| format!("append ledger: {error}"))?;
    Ok(json!({ "status": "appended", "path": format!("ledger/{month}.jsonl") }).to_string())
}

pub fn memory_upsert(config: &Config, args: &Value) -> Result<String, String> {
    require_actions(config)?;
    let root = hub_root(config)?;
    let slug = req_str(args, "slug")?.trim();
    if !valid_slug(slug) {
        return Err("slug must be kebab-case: [a-z0-9][a-z0-9-]{0,63}".to_string());
    }
    let title = req_str(args, "title")?.trim();
    if title.is_empty() || title.chars().count() > 120 || title.contains('\n') {
        return Err("title must be 1..120 characters on one line".to_string());
    }
    let content = req_str(args, "content")?;
    if content.trim().is_empty() || content.len() > MAX_MEMORY_BYTES {
        return Err(format!("content must be 1..{MAX_MEMORY_BYTES} bytes"));
    }
    let tags = match args.get("tags") {
        None => Vec::new(),
        Some(Value::Array(items)) => {
            if items.len() > 5 {
                return Err("tags must contain at most 5 entries".to_string());
            }
            let mut tags = Vec::new();
            for item in items {
                let tag = item
                    .as_str()
                    .ok_or_else(|| "tags must be strings".to_string())?
                    .trim();
                if tag.is_empty() || tag.chars().count() > 32 || !tag.chars().all(valid_tag_char) {
                    return Err("each tag must be 1..32 chars of [a-z0-9-]".to_string());
                }
                tags.push(tag.to_string());
            }
            tags
        }
        Some(_) => return Err("tags must be an array".to_string()),
    };
    let now = now_ts()?;
    let date = &now[..10];
    let mut text = format!("# {title}\n\n更新: {date}\nTier: 1\n");
    if !tags.is_empty() {
        text.push_str(&format!("tags: {}\n", tags.join(", ")));
    }
    text.push('\n');
    text.push_str(content.trim_end());
    text.push('\n');
    if contains_forbidden(&text) {
        return Err("content contains forbidden text (secret / PII / absolute path)".to_string());
    }
    let dir = root.join("memory");
    create_private_dir_all(&dir, "memory")?;
    let path = dir.join(format!("{slug}.md"));
    if is_sensitive_path(&path) {
        return Err("access denied: sensitive memory path".to_string());
    }
    reject_symlink(&path, "memory file")?;
    let created = !path.exists();
    let tmp = write_atomic_private(&dir, slug, text.as_bytes())?;
    fs::rename(&tmp, &path).map_err(|error| {
        let _ = fs::remove_file(&tmp);
        format!("replace memory file: {error}")
    })?;
    Ok(
        json!({ "status": "upserted", "path": format!("memory/{slug}.md"), "created": created })
            .to_string(),
    )
}

fn write_atomic_private(dir: &Path, slug: &str, bytes: &[u8]) -> Result<PathBuf, String> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    for _ in 0..16 {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = dir.join(format!(".{slug}.md.tmp.{pid}.{nanos}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        match opts.open(&tmp) {
            Ok(mut file) => {
                if let Err(error) = file.write_all(bytes).and_then(|_| file.sync_all()) {
                    drop(file);
                    let _ = fs::remove_file(&tmp);
                    return Err(format!("write memory tmp: {error}"));
                }
                return Ok(tmp);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("create memory tmp: {error}")),
        }
    }
    Err("create memory tmp: failed to allocate unique temp file".to_string())
}

pub(crate) fn require_actions(config: &Config) -> Result<(), String> {
    if config.allow_actions {
        Ok(())
    } else {
        Err("action disabled (Phase 1): set PC_BRIDGE_ALLOW_ACTIONS=true".to_string())
    }
}

pub(crate) fn hub_root(config: &Config) -> Result<PathBuf, String> {
    let canonical = fs::canonicalize(&config.hub_root)
        .map_err(|error| format!("hub root not found: {error}"))?;
    let home = home_dir()?;
    let canonical_home = fs::canonicalize(&home).unwrap_or(home);
    if !canonical.starts_with(&canonical_home) {
        return Err("access denied: hub root outside home".to_string());
    }
    if is_sensitive_path(&canonical) {
        return Err("access denied: sensitive hub path".to_string());
    }
    Ok(canonical)
}

pub(crate) fn int_arg(
    args: &Value,
    key: &str,
    default: u64,
    min: u64,
    max: u64,
) -> Result<u64, String> {
    match args.get(key) {
        None => Ok(default),
        Some(value) if value.is_null() => Ok(default),
        Some(value) => value
            .as_u64()
            .filter(|number| *number >= min && *number <= max)
            .ok_or_else(|| format!("{key} must be an integer in {min}..{max}")),
    }
}

pub(crate) fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string parameter: {key}"))
}

fn req_enum(args: &Value, key: &str, allowed: &[&str]) -> Result<String, String> {
    let value = req_str(args, key)?;
    if allowed.contains(&value) {
        Ok(value.to_string())
    } else {
        Err(format!("{key} must be one of: {}", allowed.join(", ")))
    }
}

fn read_text_limited(path: &Path, max_bytes: u64) -> Result<String, String> {
    reject_symlink(path, "hub file")?;
    let file = fs::File::open(path).map_err(|error| format!("read: {error}"))?;
    let metadata = file.metadata().map_err(|error| format!("stat: {error}"))?;
    if !metadata.is_file() {
        return Err("hub path is not a regular file".to_string());
    }
    if metadata.len() > max_bytes {
        return Err(format!("file exceeds {max_bytes} bytes"));
    }
    let mut buf = Vec::new();
    let limit = max_bytes.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|error| format!("read: {error}"))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!("file exceeds {max_bytes} bytes"));
    }
    String::from_utf8(buf).map_err(|error| format!("read: {error}"))
}

fn collect_memory_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if depth > 2 || out.len() >= MAX_MEMORY_FILES || !dir.is_dir() {
        return Ok(());
    }
    let entries = fs::read_dir(dir).map_err(|error| format!("read memory dir: {error}"))?;
    for entry in entries.flatten() {
        if out.len() >= MAX_MEMORY_FILES {
            break;
        }
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            collect_memory_files(&path, depth + 1, out)?;
        } else if file_type.is_file()
            && path
                .extension()
                .map(|value| value.eq_ignore_ascii_case("md"))
                .unwrap_or(false)
        {
            out.push(path);
        }
    }
    Ok(())
}

fn valid_ts(ts: &str) -> bool {
    let bytes = ts.as_bytes();
    if !matches!(bytes.len(), 20 | 25) {
        return false;
    }
    let has_digits = |indices: &[usize]| indices.iter().all(|index| bytes[*index].is_ascii_digit());
    let common = bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
        && bytes[13] == b':'
        && bytes[16] == b':';
    match ts.len() {
        20 => {
            common
                && bytes[19] == b'Z'
                && has_digits(&[0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18])
        }
        25 => {
            common
                && matches!(bytes[19], b'+' | b'-')
                && bytes[22] == b':'
                && has_digits(&[
                    0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18, 20, 21, 23, 24,
                ])
        }
        _ => false,
    }
}

fn month_of(ts: &str) -> Option<&str> {
    let bytes = ts.as_bytes();
    if bytes.len() >= 7
        && bytes[4] == b'-'
        && bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[5..7].iter().all(u8::is_ascii_digit)
    {
        Some(&ts[..7])
    } else {
        None
    }
}

fn valid_slug(slug: &str) -> bool {
    let bytes = slug.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

fn valid_tag_char(character: char) -> bool {
    character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-'
}

fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        text.chars().take(max).collect()
    }
}

pub(crate) fn contains_forbidden(text: &str) -> bool {
    let lower = text.to_lowercase();
    const FORBIDDEN: &[&str] = &[
        "bearer ",
        "authorization:",
        "token=",
        "api_key",
        "apikey",
        "password=",
        "private key",
        "/home/",
        "/users/",
    ];
    if FORBIDDEN.iter().any(|pattern| lower.contains(pattern)) {
        return true;
    }
    text.split(|character: char| character.is_whitespace() || character == '"' || character == '\'')
        .any(looks_like_email)
}

fn looks_like_email(word: &str) -> bool {
    if let Some(at) = word.find('@') {
        let (local, domain) = word.split_at(at);
        let domain = &domain[1..];
        // `pkg@1.6.8` / `pkg@2.0.0-rc.1` のようなバージョン表記をメールと
        // 誤検知しないよう、最後のラベルが英字 2 文字以上の TLD であることを必須にする。
        let tld = domain.rsplit('.').next().unwrap_or_default();
        !local.is_empty()
            && domain.contains('.')
            && !domain.starts_with('.')
            && tld.len() >= 2
            && tld.chars().all(|character| character.is_ascii_alphabetic())
    } else {
        false
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_ts() -> Result<String, String> {
    let output = crate::security::scrubbed_command("date")
        .arg("+%Y-%m-%dT%H:%M:%S%:z")
        .output()
        .map_err(|error| format!("clock: {error}"))?;
    if !output.status.success() {
        return Err("clock command failed".to_string());
    }
    let ts = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !valid_ts(&ts) {
        return Err("unexpected clock format".to_string());
    }
    Ok(ts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_hub() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = home_dir().expect("home").join(".cache");
        let dir = base.join(format!("pc-bridge-hub-{nanos}-{unique}"));
        fs::create_dir_all(dir.join("state")).expect("state dir");
        fs::create_dir_all(dir.join("ledger")).expect("ledger dir");
        fs::create_dir_all(dir.join("memory")).expect("memory dir");
        dir
    }

    fn test_config(root: &Path, allow_actions: bool) -> Config {
        Config {
            token: "secret".to_string(),
            allow_actions,
            audit_log_path: PathBuf::from("/tmp/pc-bridge-test-audit.jsonl"),
            hub_root: root.to_path_buf(),
            dsh_models_file: root.join("dsh-models.json"),
            dsh_model_health_file: root.join("dsh-model-health.json"),
            ..Config::test_default()
        }
    }

    #[test]
    fn log_event_requires_actions() {
        let root = temp_hub();
        let config = test_config(&root, false);
        let error = log_event(
            &config,
            &json!({
                "harness": "dsh",
                "repo": "example/agent-hub",
                "action": "collect",
                "status": "ok",
                "summary": "test"
            }),
        )
        .unwrap_err();
        assert!(error.contains("action disabled"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn log_event_appends_jsonl() {
        let root = temp_hub();
        let config = test_config(&root, true);
        let result = log_event(
            &config,
            &json!({
                "harness": "dsh",
                "repo": "example/agent-hub",
                "action": "collect",
                "status": "ok",
                "summary": "dsh=active"
            }),
        )
        .expect("append");
        let resp: Value = serde_json::from_str(&result).expect("response json");
        assert_eq!(resp["status"], "appended");
        let rel_path = resp["path"].as_str().expect("path");
        assert!(
            rel_path.starts_with("ledger/")
                && rel_path.ends_with(".jsonl")
                && rel_path.len() == "ledger/YYYY-MM.jsonl".len(),
            "unexpected ledger path: {rel_path}"
        );
        let text = fs::read_to_string(root.join(rel_path)).unwrap_or_default();
        let line = text.lines().last().expect("line");
        let value: Value = serde_json::from_str(line).expect("json");
        assert_eq!(value["summary"], "dsh=active");
        assert!(valid_ts(value["ts"].as_str().unwrap()));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn log_event_rejects_secret_summary() {
        let root = temp_hub();
        let config = test_config(&root, true);
        let error = log_event(
            &config,
            &json!({
                "harness": "dsh",
                "repo": "example/agent-hub",
                "action": "collect",
                "status": "ok",
                "summary": "Authorization: Bearer abc"
            }),
        )
        .unwrap_err();
        assert!(error.contains("forbidden"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn memory_upsert_rejects_traversal_and_writes() {
        let root = temp_hub();
        let config = test_config(&root, true);
        for slug in ["../evil", "UPPER", "a/b", ""] {
            let error = memory_upsert(
                &config,
                &json!({ "slug": slug, "title": "t", "content": "c" }),
            )
            .unwrap_err();
            assert!(error.contains("slug"), "{slug}: {error}");
        }
        let result = memory_upsert(
            &config,
            &json!({
                "slug": "pc-bridge",
                "title": "PC bridge",
                "content": "hub tools",
                "tags": ["hub", "mcp"]
            }),
        )
        .expect("upsert");
        assert!(result.contains("upserted"));
        assert!(result.contains("\"created\":true"), "{result}");
        let result2 = memory_upsert(
            &config,
            &json!({
                "slug": "pc-bridge",
                "title": "PC bridge",
                "content": "hub tools v2",
                "tags": ["hub", "mcp"]
            }),
        )
        .expect("upsert2");
        assert!(result2.contains("\"created\":false"), "{result2}");
        let text = fs::read_to_string(root.join("memory/pc-bridge.md")).expect("memory");
        assert!(text.contains("Tier: 1"));
        assert!(text.contains("tags: hub, mcp"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn memory_search_finds_and_skips_secrets() {
        let root = temp_hub();
        let config = test_config(&root, true);
        fs::write(
            root.join("memory/note.md"),
            "# note\n\nhub collector runs daily\nAuthorization: Bearer abc\n",
        )
        .expect("write");
        let result =
            memory_search(&config, &json!({ "query": "hub", "limit": 5 })).expect("search");
        let value: Value = serde_json::from_str(&result).expect("json");
        let hits = value["hits"].as_array().expect("hits");
        assert!(hits.iter().any(|hit| hit["file"] == "memory/note.md"));
        assert!(hits.iter().any(|hit| hit["mtime_unix_secs"].is_number()));
        assert!(value["scanned_files"].as_u64().unwrap_or(0) >= 1);
        assert!(value["checked_at_unix_secs"].as_u64().unwrap_or(0) > 0);
        assert!(!result.contains("Bearer"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn email_detection_ignores_version_suffixes() {
        assert!(!looks_like_email("dsh-remote@1.6.8"));
        assert!(!looks_like_email("pkg@2.0.0-rc.1"));
        assert!(looks_like_email("user@example.com"));
        assert!(!looks_like_email("no-at-sign"));
    }

    #[test]
    fn timestamp_accepts_z_and_negative_offsets() {
        assert!(valid_ts("2026-12-12T12:00:00Z"));
        assert!(valid_ts("2026-12-12T12:00:00+09:00"));
        assert!(valid_ts("2026-12-12T12:00:00-05:00"));
        assert!(!valid_ts(""));
        assert!(!valid_ts("2026-12-12"));
        assert!(!valid_ts("2026-12-12T12:00:00"));
        assert!(!valid_ts("2026-12-12 12:00:00+09:00"));
    }

    #[test]
    fn month_of_rejects_multibyte_and_invalid_values() {
        assert_eq!(month_of("2026-12-13T00:00:00Z"), Some("2026-12"));
        assert_eq!(month_of("2026-あいう"), None);
        assert_eq!(month_of("2026-../x"), None);
        assert_eq!(month_of("short"), None);
    }

    #[test]
    fn truncate_chars_handles_multibyte() {
        assert_eq!(truncate_chars("あいうえお", 3), "あいう");
        assert_eq!(truncate_chars("abc", 10), "abc");
    }

    #[cfg(unix)]
    #[test]
    fn memory_upsert_writes_0600_and_leaves_no_tmp_files() {
        use std::os::unix::fs::PermissionsExt;
        let root = temp_hub();
        let config = test_config(&root, true);
        memory_upsert(
            &config,
            &json!({
                "slug": "private-note",
                "title": "Private Note",
                "content": "atomic 0600 write",
            }),
        )
        .unwrap();
        let mem_dir = root.join("memory");
        let file_path = mem_dir.join("private-note.md");
        let mode = fs::metadata(&file_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "memory file must have 0600 permissions");
        let leftovers: Vec<_> = fs::read_dir(&mem_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "no temp files should remain");
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn log_event_writes_0600_and_rejects_symlink() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = temp_hub();
        let config = test_config(&root, true);

        log_event(
            &config,
            &json!({
                "ts": "2026-11-01T00:00:00Z",
                "harness": "dsh",
                "repo": "example/agent-hub",
                "action": "collect",
                "status": "ok",
                "summary": "perm-check"
            }),
        )
        .unwrap();
        let ledger_path = root.join("ledger/2026-11.jsonl");
        let mode = fs::metadata(&ledger_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "ledger file must have 0600 permissions");

        let target = root.join("outside-target.txt");
        fs::write(&target, "untouched").unwrap();
        let link = root.join("ledger/2026-10.jsonl");
        symlink(&target, &link).unwrap();
        let err = log_event(
            &config,
            &json!({
                "ts": "2026-10-01T00:00:00Z",
                "harness": "dsh",
                "repo": "example/agent-hub",
                "action": "collect",
                "status": "ok",
                "summary": "symlink-check"
            }),
        )
        .unwrap_err();
        assert!(err.contains("symlink"), "err={err}");
        assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn read_text_limited_enforces_size_cap_and_regular_file() {
        let root = temp_hub();
        let file = root.join("state/sample.txt");
        fs::write(&file, "1234567890").unwrap();
        assert_eq!(read_text_limited(&file, 10).unwrap(), "1234567890");
        let err = read_text_limited(&file, 9).unwrap_err();
        assert!(err.contains("exceeds"), "err={err}");

        let err_dir = read_text_limited(&root.join("state"), 1024).unwrap_err();
        assert!(err_dir.contains("not a regular file"), "err_dir={err_dir}");

        let _ = fs::remove_dir_all(root);
    }
}
