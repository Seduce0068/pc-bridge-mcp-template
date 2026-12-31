use crate::hub::{contains_forbidden, hub_root};
use crate::security::{Config, is_sensitive_path};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) const MAX_ACTIVE_CLAIMS: usize = 256;
pub(super) const MAX_COMPLETED_HISTORY: usize = 100;
pub(super) const MAX_STORE_BYTES: u64 = 512 * 1024;
pub(super) const OUTCOMES: &[&str] = &["completed", "aborted"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ClaimRecord {
    pub(super) resource_key: String,
    pub(super) holder: String,
    pub(super) acquired_at_unix_secs: u64,
    pub(super) expires_at_unix_secs: u64,
    pub(super) idempotency_key: Option<String>,
    pub(super) base_sha: Option<String>,
    pub(super) worktree: Option<String>,
    pub(super) reference: Option<String>,
    pub(super) ancestor_hashes: Vec<String>,
}

fn opt_json_str(v: &Value, key: &str) -> Result<Option<String>, String> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("field '{key}' must be a string or null")),
    }
}

fn opt_json_bool(v: &Value, key: &str, default: bool) -> Result<bool, String> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("field '{key}' must be a boolean or null")),
    }
}

impl ClaimRecord {
    pub(super) fn to_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("resource_key".to_string(), json!(self.resource_key));
        obj.insert("holder".to_string(), json!(self.holder));
        obj.insert(
            "acquired_at_unix_secs".to_string(),
            json!(self.acquired_at_unix_secs),
        );
        obj.insert(
            "expires_at_unix_secs".to_string(),
            json!(self.expires_at_unix_secs),
        );
        obj.insert("idempotency_key".to_string(), json!(self.idempotency_key));
        obj.insert("base_sha".to_string(), json!(self.base_sha));
        obj.insert("worktree".to_string(), json!(self.worktree));
        obj.insert("ref".to_string(), json!(self.reference));
        if !self.ancestor_hashes.is_empty() {
            obj.insert("ancestor_hashes".to_string(), json!(self.ancestor_hashes));
        }
        Value::Object(obj)
    }

    pub(super) fn from_json(v: &Value) -> Result<Self, String> {
        let resource_key = v
            .get("resource_key")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing string field 'resource_key'".to_string())?
            .to_string();
        let holder = v
            .get("holder")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing string field 'holder'".to_string())?
            .to_string();
        let acquired_at_unix_secs = v
            .get("acquired_at_unix_secs")
            .and_then(Value::as_u64)
            .ok_or_else(|| "missing u64 field 'acquired_at_unix_secs'".to_string())?;
        let expires_at_unix_secs = v
            .get("expires_at_unix_secs")
            .and_then(Value::as_u64)
            .ok_or_else(|| "missing u64 field 'expires_at_unix_secs'".to_string())?;
        let ancestor_hashes = match v.get("ancestor_hashes") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(arr)) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let s = item.as_str().ok_or_else(|| {
                        "field 'ancestor_hashes' entries must be strings".to_string()
                    })?;
                    out.push(s.to_string());
                }
                out
            }
            Some(_) => return Err("field 'ancestor_hashes' must be an array or null".to_string()),
        };
        Ok(Self {
            resource_key,
            holder,
            acquired_at_unix_secs,
            expires_at_unix_secs,
            idempotency_key: opt_json_str(v, "idempotency_key")?,
            base_sha: opt_json_str(v, "base_sha")?,
            worktree: opt_json_str(v, "worktree")?,
            reference: opt_json_str(v, "ref")?,
            ancestor_hashes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CompletedRecord {
    pub(super) resource_key: String,
    pub(super) idempotency_key: Option<String>,
    pub(super) holder: String,
    pub(super) outcome: String,
    pub(super) forced: bool,
    pub(super) released_by: Option<String>,
    pub(super) completed_at_unix_secs: u64,
    pub(super) result_ref: Option<String>,
    pub(super) result_sha: Option<String>,
}

impl CompletedRecord {
    pub(super) fn to_json(&self) -> Value {
        json!({
            "resource_key": self.resource_key,
            "idempotency_key": self.idempotency_key,
            "holder": self.holder,
            "outcome": self.outcome,
            "forced": self.forced,
            "released_by": self.released_by,
            "completed_at_unix_secs": self.completed_at_unix_secs,
            "result_ref": self.result_ref,
            "result_sha": self.result_sha,
        })
    }

    pub(super) fn from_json(v: &Value) -> Result<Self, String> {
        let resource_key = v
            .get("resource_key")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing string field 'resource_key'".to_string())?
            .to_string();
        let holder = v
            .get("holder")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing string field 'holder'".to_string())?
            .to_string();
        let completed_at_unix_secs = v
            .get("completed_at_unix_secs")
            .and_then(Value::as_u64)
            .ok_or_else(|| "missing u64 field 'completed_at_unix_secs'".to_string())?;
        let outcome = match opt_json_str(v, "outcome")? {
            None => "completed".to_string(),
            Some(s) if OUTCOMES.contains(&s.as_str()) => s,
            Some(other) => return Err(format!("invalid outcome: {other}")),
        };
        Ok(Self {
            resource_key,
            idempotency_key: opt_json_str(v, "idempotency_key")?,
            holder,
            outcome,
            forced: opt_json_bool(v, "forced", false)?,
            released_by: opt_json_str(v, "released_by")?,
            completed_at_unix_secs,
            result_ref: opt_json_str(v, "result_ref")?,
            result_sha: opt_json_str(v, "result_sha")?,
        })
    }
}

#[derive(Debug, Default)]
pub(super) struct ClaimStore {
    pub(super) active: BTreeMap<String, ClaimRecord>,
    pub(super) completed: Vec<CompletedRecord>,
}

impl ClaimStore {
    pub(super) fn purge_expired(&mut self, now: u64) {
        self.active
            .retain(|_, record| record.expires_at_unix_secs > now);
    }

    pub(super) fn push_history(&mut self, record: CompletedRecord) {
        self.completed.push(record);
        if self.completed.len() > MAX_COMPLETED_HISTORY {
            let excess = self.completed.len() - MAX_COMPLETED_HISTORY;
            self.completed.drain(0..excess);
        }
    }

    pub(super) fn to_json(&self) -> Value {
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

    pub(super) fn from_json(v: &Value) -> Result<Self, String> {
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
                .map_err(|e| format!("invalid active claim record '{k}': {e}"))?;
            if rec.resource_key != *k {
                return Err(format!("active claim key mismatch: {k}"));
            }
            store.active.insert(k.clone(), rec);
        }
        for (i, val) in arr.iter().enumerate() {
            let rec = CompletedRecord::from_json(val)
                .map_err(|e| format!("invalid completed claim record at index {i}: {e}"))?;
            store.completed.push(rec);
        }
        Ok(store)
    }
}

fn claims_mutex() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

// INVARIANT: `_file` is declared before `_mutex` so Drop releases the OS file
// lock while the intra-process mutex is still held, preventing same-process
// threads from racing on the lock file descriptor.
pub(super) struct ClaimsLockGuard {
    _file: Option<File>,
    _mutex: MutexGuard<'static, ()>,
}

fn ensure_state_dir(parent: &Path) -> Result<(), String> {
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
    Ok(())
}

pub(super) fn lock_file_path(store_path: &Path) -> Result<PathBuf, String> {
    let parent = store_path
        .parent()
        .ok_or_else(|| "claims store path has no parent directory".to_string())?;
    Ok(parent.join(".claims.lock"))
}

pub(super) fn lock_store_exclusive(store_path: &Path) -> Result<ClaimsLockGuard, String> {
    let mutex_guard = claims_mutex()
        .lock()
        .map_err(|_| "claims lock poisoned".to_string())?;
    reject_symlink(store_path)?;
    let parent = store_path
        .parent()
        .ok_or_else(|| "claims store path has no parent directory".to_string())?;
    ensure_state_dir(parent)?;
    let lock_path = parent.join(".claims.lock");
    reject_symlink(&lock_path)?;
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let file = opts
        .open(&lock_path)
        .map_err(|e| format!("open claims lock file: {e}"))?;
    file.lock()
        .map_err(|e| format!("acquire exclusive claims file lock: {e}"))?;
    Ok(ClaimsLockGuard {
        _file: Some(file),
        _mutex: mutex_guard,
    })
}

pub(super) fn lock_store_shared(store_path: &Path) -> Result<ClaimsLockGuard, String> {
    let mutex_guard = claims_mutex()
        .lock()
        .map_err(|_| "claims lock poisoned".to_string())?;
    reject_symlink(store_path)?;
    let lock_path = lock_file_path(store_path)?;
    reject_symlink(&lock_path)?;
    let file = match OpenOptions::new().read(true).open(&lock_path) {
        Ok(f) => {
            f.lock_shared()
                .map_err(|e| format!("acquire shared claims file lock: {e}"))?;
            Some(f)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("open claims lock file: {e}")),
    };
    Ok(ClaimsLockGuard {
        _file: file,
        _mutex: mutex_guard,
    })
}

pub(super) fn claims_path(config: &Config) -> Result<PathBuf, String> {
    let root = hub_root(config)?;
    let path = root.join("state").join("claims.json");
    if is_sensitive_path(&path) {
        return Err("access denied: sensitive claims path".to_string());
    }
    Ok(path)
}

pub(super) fn reject_symlink(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err("refusing to access claims store through symlink".to_string());
    }
    Ok(())
}

pub(super) fn load_store(path: &Path) -> Result<ClaimStore, String> {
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

pub(super) fn sweep_stale_tmp(dir: &Path, now: SystemTime) {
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

pub(super) fn save_store(path: &Path, store: &ClaimStore) -> Result<(), String> {
    reject_symlink(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| "claims store path has no parent directory".to_string())?;
    ensure_state_dir(parent)?;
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
