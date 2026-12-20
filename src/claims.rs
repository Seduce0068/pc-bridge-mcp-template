//! マルチハーネス横断の軽量 Lease（排他ロック）ストア。
//!
//! `<hub_root>/state/claims.json` に現在アクティブな着手 Lease と
//! 直近の完了済み冪等履歴（最大 100 件）を原子的に永続化する。
//! プロセス内 `Mutex` と一時ファイル `rename` により、新規外部依存ゼロで
//! 原子的な読み書きを提供する。排他はプロセス内に限られ、複数プロセスが
//! 同一 store を共有する場合の CAS は提供しない（単一インスタンス前提。
//! systemd の pc-bridge-mcp は 1 プロセスで運用する）。

use crate::hub::{contains_forbidden, hub_root, int_arg, req_str, require_actions};
use crate::security::{Config, is_sensitive_path};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_TTL_SECS: u64 = 2700;
const MIN_TTL_SECS: u64 = 60;
const MAX_TTL_SECS: u64 = 14_400;
const MAX_ACTIVE_CLAIMS: usize = 256;
const MAX_COMPLETED_HISTORY: usize = 100;
const MAX_STORE_BYTES: u64 = 512 * 1024;
const OUTCOMES: &[&str] = &["completed", "aborted"];

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClaimRecord {
    resource_key: String,
    holder: String,
    acquired_at_unix_secs: u64,
    expires_at_unix_secs: u64,
    idempotency_key: Option<String>,
    base_sha: Option<String>,
    worktree: Option<String>,
    reference: Option<String>,
}

impl ClaimRecord {
    fn to_json(&self) -> Value {
        json!({
            "resource_key": self.resource_key,
            "holder": self.holder,
            "acquired_at_unix_secs": self.acquired_at_unix_secs,
            "expires_at_unix_secs": self.expires_at_unix_secs,
            "idempotency_key": self.idempotency_key,
            "base_sha": self.base_sha,
            "worktree": self.worktree,
            "ref": self.reference,
        })
    }

    fn from_json(v: &Value) -> Option<Self> {
        Some(Self {
            resource_key: v.get("resource_key")?.as_str()?.to_string(),
            holder: v.get("holder")?.as_str()?.to_string(),
            acquired_at_unix_secs: v.get("acquired_at_unix_secs")?.as_u64()?,
            expires_at_unix_secs: v.get("expires_at_unix_secs")?.as_u64()?,
            idempotency_key: v
                .get("idempotency_key")
                .and_then(Value::as_str)
                .map(str::to_string),
            base_sha: v
                .get("base_sha")
                .and_then(Value::as_str)
                .map(str::to_string),
            worktree: v
                .get("worktree")
                .and_then(Value::as_str)
                .map(str::to_string),
            reference: v.get("ref").and_then(Value::as_str).map(str::to_string),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CompletedRecord {
    resource_key: String,
    idempotency_key: Option<String>,
    holder: String,
    completed_at_unix_secs: u64,
    result_ref: Option<String>,
    result_sha: Option<String>,
}

impl CompletedRecord {
    fn to_json(&self) -> Value {
        json!({
            "resource_key": self.resource_key,
            "idempotency_key": self.idempotency_key,
            "holder": self.holder,
            "completed_at_unix_secs": self.completed_at_unix_secs,
            "result_ref": self.result_ref,
            "result_sha": self.result_sha,
        })
    }

    fn from_json(v: &Value) -> Option<Self> {
        Some(Self {
            resource_key: v.get("resource_key")?.as_str()?.to_string(),
            idempotency_key: v
                .get("idempotency_key")
                .and_then(Value::as_str)
                .map(str::to_string),
            holder: v.get("holder")?.as_str()?.to_string(),
            completed_at_unix_secs: v.get("completed_at_unix_secs")?.as_u64()?,
            result_ref: v
                .get("result_ref")
                .and_then(Value::as_str)
                .map(str::to_string),
            result_sha: v
                .get("result_sha")
                .and_then(Value::as_str)
                .map(str::to_string),
        })
    }
}

#[derive(Debug, Default)]
struct ClaimStore {
    active: BTreeMap<String, ClaimRecord>,
    completed: Vec<CompletedRecord>,
}

impl ClaimStore {
    fn purge_expired(&mut self, now: u64) {
        self.active
            .retain(|_, record| record.expires_at_unix_secs > now);
    }

    fn to_json(&self) -> Value {
        let mut active_map = Map::new();
        for (k, v) in &self.active {
            active_map.insert(k.clone(), v.to_json());
        }
        let completed_arr: Vec<Value> = self
            .completed
            .iter()
            .map(CompletedRecord::to_json)
            .collect();
        json!({
            "version": 1,
            "active": Value::Object(active_map),
            "completed": completed_arr,
        })
    }

    fn from_json(v: &Value) -> Result<Self, String> {
        let version = v
            .get("version")
            .and_then(Value::as_u64)
            .ok_or_else(|| "claims store is missing version".to_string())?;
        if version != 1 {
            return Err(format!("unsupported claims store version: {version}"));
        }
        let obj = v
            .get("active")
            .and_then(Value::as_object)
            .ok_or_else(|| "claims store active must be an object".to_string())?;
        let arr = v
            .get("completed")
            .and_then(Value::as_array)
            .ok_or_else(|| "claims store completed must be an array".to_string())?;
        let mut store = Self::default();
        for (k, val) in obj {
            let rec = ClaimRecord::from_json(val)
                .ok_or_else(|| format!("invalid active claim record: {k}"))?;
            if rec.resource_key != *k {
                return Err(format!("active claim key mismatch: {k}"));
            }
            store.active.insert(k.clone(), rec);
        }
        for (i, val) in arr.iter().enumerate() {
            let rec = CompletedRecord::from_json(val)
                .ok_or_else(|| format!("invalid completed claim record at index {i}"))?;
            store.completed.push(rec);
        }
        Ok(store)
    }
}

fn claims_mutex() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn claims_path(config: &Config) -> Result<PathBuf, String> {
    let root = hub_root(config)?;
    let path = root.join("state").join("claims.json");
    if is_sensitive_path(&path) {
        return Err("access denied: sensitive claims path".to_string());
    }
    Ok(path)
}

fn reject_symlink(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err("refusing to access claims store through symlink".to_string());
    }
    Ok(())
}

fn load_store(path: &Path) -> Result<ClaimStore, String> {
    reject_symlink(path)?;
    let file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(ClaimStore::default()),
        Err(e) => return Err(format!("read claims store: {e}")),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("stat claims store: {e}"))?;
    if !meta.is_file() {
        return Err("claims store is not a regular file".to_string());
    }
    if meta.len() > MAX_STORE_BYTES {
        return Err(format!("claims store exceeds {MAX_STORE_BYTES} bytes"));
    }
    let mut buf = Vec::new();
    let limit = MAX_STORE_BYTES.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read claims store: {e}"))?;
    if buf.len() as u64 > MAX_STORE_BYTES {
        return Err(format!("claims store exceeds {MAX_STORE_BYTES} bytes"));
    }
    let text = String::from_utf8(buf).map_err(|e| format!("invalid claims store utf-8: {e}"))?;
    let val: Value =
        serde_json::from_str(&text).map_err(|e| format!("invalid claims store json: {e}"))?;
    ClaimStore::from_json(&val)
}

fn write_atomic_private(dir: &Path, bytes: &[u8]) -> Result<PathBuf, String> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    for _ in 0..16 {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = dir.join(format!(".claims.json.tmp.{pid}.{nanos}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        match opts.open(&tmp) {
            Ok(mut file) => {
                if let Err(e) = file.write_all(bytes).and_then(|_| file.sync_all()) {
                    drop(file);
                    let _ = fs::remove_file(&tmp);
                    return Err(format!("write claims tmp: {e}"));
                }
                return Ok(tmp);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create claims tmp: {e}")),
        }
    }
    Err("create claims tmp: failed to allocate unique temp file".to_string())
}

/// 過去のクラッシュで残った一時ファイルを回収する。別プロセスの書き込み中
/// ファイルを消さないよう、1 時間より古いものだけを対象にする。
fn sweep_stale_tmp(dir: &Path, now: SystemTime) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with(".claims.json.tmp.") {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let Ok(modified) = meta.modified() else {
            continue;
        };
        if now
            .duration_since(modified)
            .map(|age| age.as_secs() > 3600)
            .unwrap_or(false)
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn save_store(path: &Path, store: &ClaimStore) -> Result<(), String> {
    reject_symlink(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| "claims store path has no parent directory".to_string())?;
    #[cfg(unix)]
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| format!("create claims state dir: {e}"))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(parent).map_err(|e| format!("create claims state dir: {e}"))?;
    }
    let serialized = serde_json::to_string_pretty(&store.to_json())
        .map_err(|e| format!("serialize claims store: {e}"))?;
    if contains_forbidden(&serialized) {
        return Err("claim contains forbidden text (secret / PII / absolute path)".to_string());
    }
    if serialized.len() as u64 > MAX_STORE_BYTES {
        return Err(format!("claims store exceeds {MAX_STORE_BYTES} bytes"));
    }
    sweep_stale_tmp(parent, SystemTime::now());
    let tmp = write_atomic_private(parent, serialized.as_bytes())?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("replace claims store: {e}")
    })?;
    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn validate_resource_key(raw: &str) -> Result<String, String> {
    let key = raw.trim();
    if key.is_empty() || key.len() > 128 {
        return Err("resource_key must be 1..128 characters".to_string());
    }
    let bytes = key.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err("resource_key must start with [a-z0-9]".to_string());
    }
    if !bytes.iter().all(|b| {
        b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || matches!(b, b':' | b'.' | b'_' | b'/' | b'#' | b'-')
    }) {
        return Err("resource_key contains invalid characters".to_string());
    }
    if key.contains("..") {
        return Err("resource_key must not contain '..'".to_string());
    }
    Ok(key.to_string())
}

fn validate_holder(raw: &str) -> Result<String, String> {
    let holder = raw.trim();
    if holder.is_empty() || holder.chars().count() > 80 || holder.contains('\n') {
        return Err("holder must be 1..80 characters on one line".to_string());
    }
    if contains_forbidden(holder) {
        return Err("holder contains forbidden text".to_string());
    }
    Ok(holder.to_string())
}

fn opt_str_field(args: &Value, key: &str, max_chars: usize) -> Result<Option<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| format!("{key} must be a string"))?
                .trim();
            if s.is_empty() {
                return Ok(None);
            }
            if s.chars().count() > max_chars || s.contains('\n') {
                return Err(format!(
                    "{key} must be 1..{max_chars} characters on one line"
                ));
            }
            if contains_forbidden(s) {
                return Err(format!(
                    "{key} contains forbidden text (secret / PII / absolute path)"
                ));
            }
            Ok(Some(s.to_string()))
        }
    }
}

fn opt_sha_field(args: &Value, key: &str) -> Result<Option<String>, String> {
    let Some(s) = opt_str_field(args, key, 40)? else {
        return Ok(None);
    };
    if s.len() < 7 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{key} must be 7..40 hex characters"));
    }
    Ok(Some(s.to_ascii_lowercase()))
}

fn opt_bool_field(args: &Value, key: &str, default: bool) -> Result<bool, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => v
            .as_bool()
            .ok_or_else(|| format!("{key} must be a boolean")),
    }
}

pub fn claim_list(config: &Config, args: &Value) -> Result<String, String> {
    claim_list_at(config, args, current_unix_secs())
}

fn claim_list_at(config: &Config, args: &Value, now: u64) -> Result<String, String> {
    let prefix = opt_str_field(args, "prefix", 128)?;
    let include_completed = opt_bool_field(args, "include_completed", true)?;
    let path = claims_path(config)?;

    let _guard = claims_mutex()
        .lock()
        .map_err(|_| "claims lock poisoned".to_string())?;
    let mut store = load_store(&path)?;
    store.purge_expired(now);

    let active: Vec<Value> = store
        .active
        .values()
        .filter(|rec| {
            prefix
                .as_deref()
                .map(|p| rec.resource_key.starts_with(p))
                .unwrap_or(true)
        })
        .map(ClaimRecord::to_json)
        .collect();

    let completed: Vec<Value> = if include_completed {
        store
            .completed
            .iter()
            .filter(|rec| {
                prefix
                    .as_deref()
                    .map(|p| rec.resource_key.starts_with(p))
                    .unwrap_or(true)
            })
            .map(CompletedRecord::to_json)
            .collect()
    } else {
        Vec::new()
    };

    serde_json::to_string_pretty(&json!({
        "now_unix_secs": now,
        "active_count": active.len(),
        "active": active,
        "completed": completed,
    }))
    .map_err(|e| format!("serialize: {e}"))
}

/// Structured denial/conflict error: the human-readable message is kept for
/// substring matching, while machine-readable fields (existing claim,
/// remaining TTL, error code) let cross-harness callers act without a
/// follow-up `claim_list` round-trip.
fn claim_denied_error(
    code: &str,
    message: String,
    resource_key: &str,
    existing: &ClaimRecord,
    now: u64,
) -> String {
    json!({
        "error_code": code,
        "message": message,
        "resource_key": resource_key,
        "now_unix_secs": now,
        "remaining_secs": existing.expires_at_unix_secs.saturating_sub(now),
        "claim": existing.to_json(),
    })
    .to_string()
}

fn too_many_active_error(active_count: usize) -> String {
    json!({
        "error_code": "too_many_active",
        "message": format!(
            "too many active claims (max {MAX_ACTIVE_CLAIMS}); release finished claims first"
        ),
        "active_count": active_count,
        "max_active_claims": MAX_ACTIVE_CLAIMS,
    })
    .to_string()
}

pub fn claim_acquire(config: &Config, args: &Value) -> Result<String, String> {
    claim_acquire_at(config, args, current_unix_secs())
}

fn claim_acquire_at(config: &Config, args: &Value, now: u64) -> Result<String, String> {
    require_actions(config)?;
    let resource_key = validate_resource_key(req_str(args, "resource_key")?)?;
    let holder = validate_holder(req_str(args, "holder")?)?;
    let ttl_secs = int_arg(
        args,
        "ttl_secs",
        DEFAULT_TTL_SECS,
        MIN_TTL_SECS,
        MAX_TTL_SECS,
    )?;
    let idempotency_key = opt_str_field(args, "idempotency_key", 128)?;
    let base_sha = opt_sha_field(args, "base_sha")?;
    let worktree = opt_str_field(args, "worktree", 120)?;
    let reference = opt_str_field(args, "ref", 500)?;
    let path = claims_path(config)?;

    let _guard = claims_mutex()
        .lock()
        .map_err(|_| "claims lock poisoned".to_string())?;
    let mut store = load_store(&path)?;
    store.purge_expired(now);

    if let Some(ref idem) = idempotency_key
        && let Some(done) = store.completed.iter().rev().find(|rec| {
            rec.resource_key == resource_key
                && rec.idempotency_key.as_deref() == Some(idem.as_str())
        })
    {
        return serde_json::to_string_pretty(&json!({
            "status": "already_completed",
            "completed": done.to_json(),
        }))
        .map_err(|e| format!("serialize: {e}"));
    }

    let mut reentered = false;
    let mut previous: Option<ClaimRecord> = None;
    if let Some(existing) = store.active.get(&resource_key) {
        if existing.holder != holder {
            return Err(claim_denied_error(
                "conflict",
                format!(
                    "claim conflict: resource '{}' is held by '{}' until {}",
                    resource_key, existing.holder, existing.expires_at_unix_secs
                ),
                &resource_key,
                existing,
                now,
            ));
        }
        reentered = true;
        previous = Some(existing.clone());
    } else if store.active.len() >= MAX_ACTIVE_CLAIMS {
        return Err(too_many_active_error(store.active.len()));
    }

    let inherit = |current: Option<String>,
                   old: Option<&ClaimRecord>,
                   pick: fn(&ClaimRecord) -> &Option<String>| {
        current.or_else(|| old.and_then(|r| pick(r).clone()))
    };
    let record = ClaimRecord {
        resource_key: resource_key.clone(),
        holder,
        acquired_at_unix_secs: now,
        expires_at_unix_secs: now.saturating_add(ttl_secs),
        idempotency_key: inherit(idempotency_key, previous.as_ref(), |r| &r.idempotency_key),
        base_sha: inherit(base_sha, previous.as_ref(), |r| &r.base_sha),
        worktree: inherit(worktree, previous.as_ref(), |r| &r.worktree),
        reference: inherit(reference, previous.as_ref(), |r| &r.reference),
    };
    store.active.insert(resource_key, record.clone());
    save_store(&path, &store)?;

    serde_json::to_string_pretty(&json!({
        "status": "acquired",
        "reentered": reentered,
        "claim": record.to_json(),
    }))
    .map_err(|e| format!("serialize: {e}"))
}

pub fn claim_renew(config: &Config, args: &Value) -> Result<String, String> {
    claim_renew_at(config, args, current_unix_secs())
}

fn claim_renew_at(config: &Config, args: &Value, now: u64) -> Result<String, String> {
    require_actions(config)?;
    let resource_key = validate_resource_key(req_str(args, "resource_key")?)?;
    let holder = validate_holder(req_str(args, "holder")?)?;
    let ttl_secs = int_arg(
        args,
        "ttl_secs",
        DEFAULT_TTL_SECS,
        MIN_TTL_SECS,
        MAX_TTL_SECS,
    )?;
    let path = claims_path(config)?;

    let _guard = claims_mutex()
        .lock()
        .map_err(|_| "claims lock poisoned".to_string())?;
    let mut store = load_store(&path)?;
    store.purge_expired(now);

    let Some(record) = store.active.get_mut(&resource_key) else {
        return Err(json!({
            "error_code": "not_found_or_expired",
            "message": format!("claim not found or expired: '{resource_key}'"),
            "resource_key": resource_key,
            "now_unix_secs": now,
            "next_action": "check hub.claim_list; if the lease expired, re-acquire it",
        })
        .to_string());
    };
    if record.holder != holder {
        return Err(claim_denied_error(
            "denied",
            format!(
                "claim renew denied: resource '{}' is held by '{}'",
                resource_key, record.holder
            ),
            &resource_key,
            record,
            now,
        ));
    }
    record.expires_at_unix_secs = now.saturating_add(ttl_secs);
    let updated = record.clone();
    save_store(&path, &store)?;

    serde_json::to_string_pretty(&json!({
        "status": "renewed",
        "claim": updated.to_json(),
    }))
    .map_err(|e| format!("serialize: {e}"))
}

pub fn claim_release(config: &Config, args: &Value) -> Result<String, String> {
    claim_release_at(config, args, current_unix_secs())
}

fn claim_release_at(config: &Config, args: &Value, now: u64) -> Result<String, String> {
    require_actions(config)?;
    let resource_key = validate_resource_key(req_str(args, "resource_key")?)?;
    let holder = validate_holder(req_str(args, "holder")?)?;
    let outcome = match args.get("outcome") {
        None | Some(Value::Null) => "completed".to_string(),
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| "outcome must be a string".to_string())?;
            if OUTCOMES.contains(&s) {
                s.to_string()
            } else {
                return Err(format!("outcome must be one of: {}", OUTCOMES.join(", ")));
            }
        }
    };
    let result_ref = opt_str_field(args, "result_ref", 500)?;
    let result_sha = opt_sha_field(args, "result_sha")?;
    let force = opt_bool_field(args, "force", false)?;
    let path = claims_path(config)?;

    let _guard = claims_mutex()
        .lock()
        .map_err(|_| "claims lock poisoned".to_string())?;
    let mut store = load_store(&path)?;
    store.purge_expired(now);

    let Some(existing) = store.active.get(&resource_key) else {
        return Ok(json!({
            "status": "not_found",
            "resource_key": resource_key,
        })
        .to_string());
    };
    if existing.holder != holder && !force {
        return Err(claim_denied_error(
            "denied",
            format!(
                "claim release denied: resource '{}' is held by '{}' (pass force=true to override)",
                resource_key, existing.holder
            ),
            &resource_key,
            existing,
            now,
        ));
    }

    let removed = store
        .active
        .remove(&resource_key)
        .expect("verified present");

    let mut completed_entry = None;
    if outcome == "completed" {
        let rec = CompletedRecord {
            resource_key: removed.resource_key.clone(),
            idempotency_key: removed.idempotency_key.clone(),
            holder: removed.holder.clone(),
            completed_at_unix_secs: now,
            result_ref: result_ref.or(removed.reference),
            result_sha,
        };
        store.completed.push(rec.clone());
        if store.completed.len() > MAX_COMPLETED_HISTORY {
            let excess = store.completed.len() - MAX_COMPLETED_HISTORY;
            store.completed.drain(0..excess);
        }
        completed_entry = Some(rec.to_json());
    }

    save_store(&path, &store)?;

    serde_json::to_string_pretty(&json!({
        "status": "released",
        "resource_key": resource_key,
        "outcome": outcome,
        "completed": completed_entry,
    }))
    .map_err(|e| format!("serialize: {e}"))
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x00000100000001b3);
    }
    hash
}

pub(crate) fn workspace_resource_key(cwd: &Path) -> String {
    let canonical = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let hash = fnv1a_64(canonical.as_os_str().as_encoded_bytes());
    let raw = canonical
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("workspace");
    // Reserve room for "cwd:" (4) + "#" (1) + 16 hex chars = 21 chars (limit 128).
    const MAX_SLUG_LEN: usize = 100;
    let mut slug = String::with_capacity(raw.len().min(MAX_SLUG_LEN));
    let mut prev_dash = false;
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || matches!(lower, '.' | '_' | '-')
        {
            slug.push(lower);
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= MAX_SLUG_LEN {
            break;
        }
    }
    let trimmed = slug.trim_matches(|c: char| !c.is_ascii_lowercase() && !c.is_ascii_digit());
    let final_slug = if trimmed.is_empty() {
        "workspace".to_string()
    } else {
        trimmed.replace("..", "-")
    };
    format!("cwd:{final_slug}#{hash:016x}")
}

pub(crate) fn acquire_auto_lease(
    config: &Config,
    resource_key: &str,
    holder: &str,
    ttl_secs: u64,
    reference: &str,
) -> Result<bool, String> {
    let key = validate_resource_key(resource_key)?;
    let holder = validate_holder(holder)?;
    let path = match claims_path(config) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("WARN: pc-bridge-mcp auto-lease skipped for '{key}': {e}");
            return Ok(false);
        }
    };
    let now = current_unix_secs();
    let ttl = ttl_secs.clamp(MIN_TTL_SECS, MAX_TTL_SECS);
    let ref_val = (!reference.trim().is_empty() && !contains_forbidden(reference))
        .then(|| reference.trim().to_string());

    let _guard = claims_mutex()
        .lock()
        .map_err(|_| "claims lock poisoned".to_string())?;
    let mut store = load_store(&path)?;
    store.purge_expired(now);

    if let Some(existing) = store.active.get(&key)
        && existing.holder != holder
    {
        return Err(claim_denied_error(
            "conflict",
            format!(
                "workspace lease conflict: resource '{}' is held by '{}' until {}",
                key, existing.holder, existing.expires_at_unix_secs
            ),
            &key,
            existing,
            now,
        ));
    }
    if !store.active.contains_key(&key) && store.active.len() >= MAX_ACTIVE_CLAIMS {
        return Err(too_many_active_error(store.active.len()));
    }

    let record = ClaimRecord {
        resource_key: key.clone(),
        holder,
        acquired_at_unix_secs: now,
        expires_at_unix_secs: now.saturating_add(ttl),
        idempotency_key: None,
        base_sha: None,
        worktree: None,
        reference: ref_val,
    };
    store.active.insert(key, record);
    save_store(&path, &store)?;
    Ok(true)
}

pub(crate) fn release_auto_lease(config: &Config, resource_key: &str, holder: &str) {
    let Ok(path) = claims_path(config) else {
        return;
    };
    let Ok(_guard) = claims_mutex().lock() else {
        return;
    };
    let Ok(mut store) = load_store(&path) else {
        return;
    };
    store.purge_expired(current_unix_secs());
    if let Some(existing) = store.active.get(resource_key)
        && existing.holder == holder
    {
        store.active.remove(resource_key);
        if let Err(e) = save_store(&path, &store) {
            eprintln!(
                "WARN: pc-bridge-mcp auto-lease release save failed for '{resource_key}': {e}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::home_dir;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_config(allow_actions: bool) -> (Config, PathBuf) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = home_dir()
            .expect("home")
            .join(".cache")
            .join(format!("pc-bridge-claims-test-{nanos}-{unique}"));
        fs::create_dir_all(root.join("state")).expect("mkdir state");
        let cfg = Config {
            allow_actions,
            hub_root: root.clone(),
            dsh_models_file: root.join("dsh-models.json"),
            dsh_model_health_file: root.join("dsh-model-health.json"),
            ..Config::test_default()
        };
        (cfg, root)
    }

    #[test]
    fn test_acquire_conflict_reenter_and_expiry() {
        let (cfg, root) = temp_config(true);

        let r1: Value = serde_json::from_str(
            &claim_acquire_at(
                &cfg,
                &json!({
                    "resource_key": "issue:agents#42",
                    "holder": "gemini:s1",
                    "ttl_secs": 300,
                    "ref": "https://github.com/<owner>/agents-template/pull/42"
                }),
                1000,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(r1["status"], "acquired");
        assert_eq!(r1["reentered"], false);
        assert_eq!(r1["claim"]["expires_at_unix_secs"], 1300);

        let err = claim_acquire_at(
            &cfg,
            &json!({
                "resource_key": "issue:agents#42",
                "holder": "dsh:job-1",
                "ttl_secs": 300
            }),
            1100,
        )
        .unwrap_err();
        assert!(err.contains("claim conflict"));
        assert!(err.contains("gemini:s1"));
        let v: Value = serde_json::from_str(&err).unwrap();
        assert_eq!(v["error_code"], "conflict");
        assert_eq!(v["claim"]["holder"], "gemini:s1");
        assert_eq!(v["remaining_secs"], 200);

        let r2: Value = serde_json::from_str(
            &claim_acquire_at(
                &cfg,
                &json!({
                    "resource_key": "issue:agents#42",
                    "holder": "gemini:s1",
                    "ttl_secs": 600
                }),
                1100,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(r2["status"], "acquired");
        assert_eq!(r2["reentered"], true);
        assert_eq!(r2["claim"]["expires_at_unix_secs"], 1700);

        let r3: Value = serde_json::from_str(
            &claim_acquire_at(
                &cfg,
                &json!({
                    "resource_key": "issue:agents#42",
                    "holder": "dsh:job-1",
                    "ttl_secs": 300
                }),
                1701,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(r3["status"], "acquired");
        assert_eq!(r3["claim"]["holder"], "dsh:job-1");

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn test_reacquire_inherits_omitted_fields() {
        let (cfg, root) = temp_config(true);
        claim_acquire_at(
            &cfg,
            &json!({
                "resource_key": "issue:inherit#1",
                "holder": "dsh:job-1",
                "ttl_secs": 300,
                "idempotency_key": "inherit-v1",
                "base_sha": "abcdef0123456789",
                "ref": "https://github.com/<owner>/agents-template/pull/1"
            }),
            7000,
        )
        .unwrap();
        let again: Value = serde_json::from_str(
            &claim_acquire_at(
                &cfg,
                &json!({
                    "resource_key": "issue:inherit#1",
                    "holder": "dsh:job-1",
                    "ttl_secs": 600
                }),
                7100,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(again["reentered"], true);
        assert_eq!(again["claim"]["idempotency_key"], "inherit-v1");
        assert_eq!(again["claim"]["base_sha"], "abcdef0123456789");
        assert_eq!(
            again["claim"]["ref"],
            "https://github.com/<owner>/agents-template/pull/1"
        );
        assert_eq!(again["claim"]["expires_at_unix_secs"], 7700);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn test_release_records_idempotency_and_prevents_rerun() {
        let (cfg, root) = temp_config(true);

        claim_acquire_at(
            &cfg,
            &json!({
                "resource_key": "prompt:lock-design",
                "holder": "dsh:job-9",
                "idempotency_key": "lock-design-v1"
            }),
            2000,
        )
        .unwrap();

        let rel: Value = serde_json::from_str(
            &claim_release_at(
                &cfg,
                &json!({
                    "resource_key": "prompt:lock-design",
                    "holder": "dsh:job-9",
                    "outcome": "completed",
                    "result_ref": "https://github.com/<owner>/agents-template/pull/33",
                    "result_sha": "2025050"
                }),
                2100,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(rel["status"], "released");
        assert_eq!(rel["completed"]["idempotency_key"], "lock-design-v1");

        let rerun: Value = serde_json::from_str(
            &claim_acquire_at(
                &cfg,
                &json!({
                    "resource_key": "prompt:lock-design",
                    "holder": "opencode",
                    "idempotency_key": "lock-design-v1"
                }),
                2200,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(rerun["status"], "already_completed");
        assert_eq!(rerun["completed"]["result_sha"], "2025050");

        let listed: Value = serde_json::from_str(
            &claim_list_at(&cfg, &json!({ "prefix": "prompt:" }), 2200).unwrap(),
        )
        .unwrap();
        assert_eq!(listed["active_count"], 0);
        assert_eq!(listed["completed"].as_array().unwrap().len(), 1);

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn test_renew_force_release_and_forbidden_rejection() {
        let (cfg, root) = temp_config(true);

        claim_acquire_at(
            &cfg,
            &json!({
                "resource_key": "pr-review:pc-bridge-mcp#23",
                "holder": "dsh:job-1",
                "ttl_secs": 300
            }),
            3000,
        )
        .unwrap();

        let err = claim_renew_at(
            &cfg,
            &json!({
                "resource_key": "pr-review:pc-bridge-mcp#23",
                "holder": "opencode",
                "ttl_secs": 300
            }),
            3100,
        )
        .unwrap_err();
        assert!(err.contains("renew denied"));
        let v: Value = serde_json::from_str(&err).unwrap();
        assert_eq!(v["error_code"], "denied");
        assert!(v["claim"]["holder"].is_string());
        assert!(v["remaining_secs"].is_number());

        let renewed: Value = serde_json::from_str(
            &claim_renew_at(
                &cfg,
                &json!({
                    "resource_key": "pr-review:pc-bridge-mcp#23",
                    "holder": "dsh:job-1",
                    "ttl_secs": 600
                }),
                3100,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(renewed["claim"]["expires_at_unix_secs"], 3700);

        let err = claim_release_at(
            &cfg,
            &json!({
                "resource_key": "pr-review:pc-bridge-mcp#23",
                "holder": "gemini:s2"
            }),
            3200,
        )
        .unwrap_err();
        assert!(err.contains("release denied"));
        let v: Value = serde_json::from_str(&err).unwrap();
        assert_eq!(v["error_code"], "denied");
        assert!(v["claim"]["holder"].is_string());

        let forced: Value = serde_json::from_str(
            &claim_release_at(
                &cfg,
                &json!({
                    "resource_key": "pr-review:pc-bridge-mcp#23",
                    "holder": "gemini:s2",
                    "outcome": "aborted",
                    "force": true
                }),
                3200,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(forced["status"], "released");
        assert!(forced["completed"].is_null());

        let err = claim_acquire_at(
            &cfg,
            &json!({
                "resource_key": "issue:agents#99",
                "holder": "dsh",
                "worktree": "/home/secretuser/work"
            }),
            3300,
        )
        .unwrap_err();
        assert!(err.contains("forbidden"));

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn test_read_only_mode_allows_list_and_blocks_mutations() {
        let (cfg, root) = temp_config(false);
        let listed: Value =
            serde_json::from_str(&claim_list_at(&cfg, &json!({}), 1000).unwrap()).unwrap();
        assert_eq!(listed["active_count"], 0);

        let err = claim_acquire_at(
            &cfg,
            &json!({ "resource_key": "issue:agents#1", "holder": "dsh" }),
            1000,
        )
        .unwrap_err();
        assert!(err.contains("action disabled"));

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn workspace_resource_key_normalizes_and_sanitizes() {
        let k1 = workspace_resource_key(Path::new("/home/user/work/pc-bridge-mcp"));
        assert!(k1.starts_with("cwd:pc-bridge-mcp#"), "got {k1}");
        assert!(validate_resource_key(&k1).is_ok());

        let k2 = workspace_resource_key(Path::new("/home/user/other/pc-bridge-mcp"));
        assert!(k2.starts_with("cwd:pc-bridge-mcp#"), "got {k2}");
        assert_ne!(k1, k2, "distinct paths with same basename must not collide");

        let k_space = workspace_resource_key(Path::new("/tmp/Policy_Discussion Casual"));
        assert!(
            k_space.starts_with("cwd:policy_discussion-casual#"),
            "got {k_space}"
        );
        assert!(validate_resource_key(&k_space).is_ok());

        let k_root = workspace_resource_key(Path::new("/"));
        assert!(k_root.starts_with("cwd:workspace#"), "got {k_root}");
        assert!(validate_resource_key(&k_root).is_ok());

        let k_weird = workspace_resource_key(Path::new("/tmp/..weird.."));
        assert!(validate_resource_key(&k_weird).is_ok());
        assert!(!contains_forbidden(&k1));
    }

    #[cfg(unix)]
    #[test]
    fn claims_store_writes_0600_leaves_no_tmp_and_rejects_symlink() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let (cfg, root) = temp_config(true);

        claim_acquire_at(
            &cfg,
            &json!({
                "resource_key": "issue:test#1",
                "holder": "gemini:s1",
                "ttl_secs": 300
            }),
            4000,
        )
        .unwrap();

        let state_dir = root.join("state");
        let store_path = state_dir.join("claims.json");
        let mode = fs::metadata(&store_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "claims.json must have 0600 permissions");
        let leftovers: Vec<_> = fs::read_dir(&state_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "no temp files should remain");

        fs::remove_file(&store_path).unwrap();
        let target = root.join("outside.txt");
        fs::write(&target, "keep").unwrap();
        symlink(&target, &store_path).unwrap();

        let err = claim_list_at(&cfg, &json!({}), 4100).unwrap_err();
        assert!(err.contains("symlink"), "err={err}");
        let err = claim_acquire_at(
            &cfg,
            &json!({ "resource_key": "issue:test#2", "holder": "gemini:s1" }),
            4100,
        )
        .unwrap_err();
        assert!(err.contains("symlink"), "err={err}");
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn load_store_rejects_oversized_and_non_regular_file() {
        let (_cfg, root) = temp_config(true);
        let state_dir = root.join("state");
        fs::create_dir_all(&state_dir).unwrap();

        let oversized = state_dir.join("oversized.json");
        fs::write(&oversized, vec![b' '; (MAX_STORE_BYTES as usize) + 32]).unwrap();
        let err = load_store(&oversized).unwrap_err();
        assert!(err.contains("exceeds"), "err={err}");

        let err_dir = load_store(&state_dir).unwrap_err();
        assert!(err_dir.contains("not a regular file"), "err_dir={err_dir}");

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn load_store_rejects_corrupt_and_version_mismatch() {
        let (_cfg, root) = temp_config(true);
        let state_dir = root.join("state");
        let path = state_dir.join("claims.json");

        fs::write(&path, r#"{"active":{},"completed":[]}"#).unwrap();
        assert!(load_store(&path).unwrap_err().contains("missing version"));

        fs::write(&path, r#"{"version":2,"active":{},"completed":[]}"#).unwrap();
        assert!(load_store(&path).unwrap_err().contains("unsupported"));

        fs::write(
            &path,
            r#"{"version":1,"active":{},"completed":[{"bad":true}]}"#,
        )
        .unwrap();
        assert!(load_store(&path).unwrap_err().contains("invalid completed"));

        let rec = json!({
            "resource_key": "issue:other#1",
            "holder": "dsh",
            "acquired_at_unix_secs": 1,
            "expires_at_unix_secs": 2,
            "idempotency_key": null,
            "base_sha": null,
            "worktree": null,
            "ref": null,
        });
        fs::write(
            &path,
            json!({"version":1,"active":{"issue:test#1":rec},"completed":[]}).to_string(),
        )
        .unwrap();
        assert!(load_store(&path).unwrap_err().contains("key mismatch"));

        fs::write(&path, r#"{"version":1,"active":{},"completed":[]}"#).unwrap();
        assert_eq!(load_store(&path).unwrap().active.len(), 0);

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn idempotency_is_scoped_per_resource() {
        let (cfg, root) = temp_config(true);
        claim_acquire_at(
            &cfg,
            &json!({"resource_key":"prompt:a","holder":"dsh","idempotency_key":"same"}),
            5000,
        )
        .unwrap();
        claim_release_at(
            &cfg,
            &json!({"resource_key":"prompt:a","holder":"dsh"}),
            5100,
        )
        .unwrap();
        let out: Value = serde_json::from_str(
            &claim_acquire_at(
                &cfg,
                &json!({"resource_key":"prompt:b","holder":"dsh","idempotency_key":"same"}),
                5200,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(out["status"], "acquired");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn active_claim_limit_is_enforced() {
        let (cfg, root) = temp_config(true);
        let path = root.join("state").join("claims.json");
        let mut store = ClaimStore::default();
        for i in 0..MAX_ACTIVE_CLAIMS {
            let key = format!("issue:test#{i}");
            store.active.insert(
                key.clone(),
                ClaimRecord {
                    resource_key: key,
                    holder: "dsh".to_string(),
                    acquired_at_unix_secs: 1000,
                    expires_at_unix_secs: 9000,
                    idempotency_key: None,
                    base_sha: None,
                    worktree: None,
                    reference: None,
                },
            );
        }
        save_store(&path, &store).unwrap();
        let err = claim_acquire_at(
            &cfg,
            &json!({"resource_key":"issue:test#new","holder":"dsh"}),
            1500,
        )
        .unwrap_err();
        assert!(err.contains("too_many_active"), "err={err}");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn concurrent_acquire_has_single_winner() {
        let (cfg, root) = temp_config(true);
        let cfg = &cfg;
        let results = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|i| {
                    scope.spawn(move || {
                        claim_acquire_at(
                            cfg,
                            &json!({"resource_key":"issue:race#1","holder":format!("dsh:{i}")}),
                            6000,
                        )
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });
        let winners = results.iter().filter(|r| r.is_ok()).count();
        assert_eq!(winners, 1, "exactly one acquire must win");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn sweep_stale_tmp_removes_only_old_files() {
        let (_cfg, root) = temp_config(true);
        let dir = root.join("state");
        let old = dir.join(".claims.json.tmp.1.1.1");
        let fresh = dir.join(".claims.json.tmp.2.2.2");
        fs::write(&old, b"x").unwrap();
        fs::write(&fresh, b"x").unwrap();
        let f = fs::File::options().write(true).open(&old).unwrap();
        f.set_modified(SystemTime::now() - std::time::Duration::from_secs(7200))
            .unwrap();
        drop(f);
        sweep_stale_tmp(&dir, SystemTime::now());
        assert!(!old.exists(), "old tmp should be swept");
        assert!(fresh.exists(), "fresh tmp must be kept");
        let _ = fs::remove_dir_all(root);
    }
}
