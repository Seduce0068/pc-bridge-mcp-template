//! マルチハーネス横断の軽量 Lease（排他ロック）ストア。
//!
//! `<hub_root>/state/claims.json` に現在アクティブな着手 Lease と
//! 直近の履歴（完了済み冪等レコードおよび aborted tombstone、最大 100 件）を
//! 原子的に永続化する。
//! プロセス内 `Mutex` + OS アドバイザリファイルロック（`.claims.lock`、`0600`）+
//! 一時ファイル `sync_all` & `rename` により、新規外部依存ゼロで
//! 跨プロセス排他と原子的永続化を提供する。

mod store;
#[cfg(test)]
mod tests;

use crate::hub::{contains_forbidden, int_arg, req_str, require_actions};
use crate::security::Config;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use store::{
    ClaimRecord, CompletedRecord, MAX_ACTIVE_CLAIMS, MAX_COMPLETED_HISTORY, OUTCOMES, claims_path,
    load_store, lock_store_exclusive, lock_store_shared, save_store, sweep_stale_tmp,
};

const DEFAULT_TTL_SECS: u64 = 2700;
const MIN_TTL_SECS: u64 = 60;
pub(crate) const MAX_TTL_SECS: u64 = 14_400;
const DEFAULT_LIST_LIMIT: u64 = 100;
const MIN_LIST_LIMIT: u64 = 1;
const MAX_LIST_LIMIT: u64 = 256;

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn sweep_stale_tmp_on_startup(config: &Config) {
    let Ok(path) = claims_path(config) else {
        return;
    };
    let Some(parent) = path.parent() else {
        return;
    };
    if parent.is_dir() {
        sweep_stale_tmp(parent, SystemTime::now());
    }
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
    let limit = int_arg(
        args,
        "limit",
        DEFAULT_LIST_LIMIT,
        MIN_LIST_LIMIT,
        MAX_LIST_LIMIT,
    )? as usize;
    let path = claims_path(config)?;

    let _guard = lock_store_shared(&path)?;
    let mut store = load_store(&path)?;
    store.purge_expired(now);

    let active_matching: Vec<&ClaimRecord> = store
        .active
        .values()
        .filter(|rec| {
            prefix
                .as_deref()
                .map(|p| rec.resource_key.starts_with(p))
                .unwrap_or(true)
        })
        .collect();
    let active_total = active_matching.len();
    let active: Vec<Value> = active_matching
        .into_iter()
        .take(limit)
        .map(ClaimRecord::to_json)
        .collect();

    let (completed, completed_total) = if include_completed {
        let matching: Vec<&CompletedRecord> = store
            .completed
            .iter()
            .filter(|rec| {
                prefix
                    .as_deref()
                    .map(|p| rec.resource_key.starts_with(p))
                    .unwrap_or(true)
            })
            .collect();
        let total = matching.len();
        let skip = total.saturating_sub(limit);
        let items = matching
            .into_iter()
            .skip(skip)
            .map(CompletedRecord::to_json)
            .collect();
        (items, total)
    } else {
        (Vec::new(), 0)
    };

    serde_json::to_string_pretty(&json!({
        "now_unix_secs": now,
        "limit": limit,
        "active_count": active.len(),
        "active_total": active_total,
        "active_truncated": active_total > active.len(),
        "active": active,
        "completed_count": completed.len(),
        "completed_total": completed_total,
        "completed_truncated": completed_total > completed.len(),
        "completed_history_limit": MAX_COMPLETED_HISTORY,
        "completed": completed,
    }))
    .map_err(|e| format!("serialize: {e}"))
}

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

    let _guard = lock_store_exclusive(&path)?;
    let mut store = load_store(&path)?;
    store.purge_expired(now);

    if let Some(ref idem) = idempotency_key
        && let Some(done) = store.completed.iter().rev().find(|rec| {
            rec.outcome == "completed"
                && rec.resource_key == resource_key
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
        ancestor_hashes: previous
            .as_ref()
            .map(|r| r.ancestor_hashes.clone())
            .unwrap_or_default(),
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

    let _guard = lock_store_exclusive(&path)?;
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

    let _guard = lock_store_exclusive(&path)?;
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

    let released_by = (force || removed.holder != holder).then(|| holder.clone());
    let rec = CompletedRecord {
        resource_key: removed.resource_key.clone(),
        idempotency_key: removed.idempotency_key.clone(),
        holder: removed.holder.clone(),
        outcome: outcome.clone(),
        forced: force,
        released_by: released_by.clone(),
        completed_at_unix_secs: now,
        result_ref: result_ref.or(removed.reference),
        result_sha,
    };
    store.push_history(rec.clone());
    let rec_json = rec.to_json();
    let (completed_entry, tombstone_entry) = if outcome == "completed" {
        (Some(rec_json), None)
    } else {
        (None, Some(rec_json))
    };

    save_store(&path, &store)?;

    serde_json::to_string_pretty(&json!({
        "status": "released",
        "resource_key": resource_key,
        "outcome": outcome,
        "forced": force,
        "released_by": released_by,
        "completed": completed_entry,
        "tombstone": tombstone_entry,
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

pub(crate) fn workspace_ancestor_hashes(cwd: &Path) -> Vec<String> {
    let canonical = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let mut out = Vec::new();
    for ancestor in canonical.ancestors().skip(1) {
        let hash = fnv1a_64(ancestor.as_os_str().as_encoded_bytes());
        out.push(format!("{hash:016x}"));
    }
    out
}

fn find_git_worktree_root(canonical: &Path) -> Option<PathBuf> {
    let home = crate::security::home_dir()
        .ok()
        .and_then(|h| fs::canonicalize(&h).ok().or(Some(h)));
    for ancestor in canonical.ancestors() {
        if home.as_deref() == Some(ancestor) || ancestor.parent().is_none() {
            break;
        }
        if fs::symlink_metadata(ancestor.join(".git")).is_ok() {
            return Some(ancestor.to_path_buf());
        }
    }
    None
}

/// Returns `(resource_key, ancestor_hashes)` pairs that must be leased for a
/// write job rooted at `cwd`. Always includes `cwd` first, plus its enclosing
/// git worktree root (when `cwd` is a subdirectory inside a git working tree).
pub(crate) fn workspace_lease_targets(cwd: &Path) -> Vec<(String, Vec<String>)> {
    let canonical = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let mut targets = vec![(
        workspace_resource_key(&canonical),
        workspace_ancestor_hashes(&canonical),
    )];
    if let Some(git_root) = find_git_worktree_root(&canonical)
        && git_root != canonical
    {
        let root_key = workspace_resource_key(&git_root);
        if !targets.iter().any(|(k, _)| k == &root_key) {
            targets.push((root_key, workspace_ancestor_hashes(&git_root)));
        }
    }
    targets
}

fn extract_cwd_key_hash(resource_key: &str) -> Option<&str> {
    let rest = resource_key.strip_prefix("cwd:")?;
    let (_, hash) = rest.rsplit_once('#')?;
    (hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit())).then_some(hash)
}

#[cfg(test)]
pub(crate) fn acquire_auto_lease(
    config: &Config,
    resource_key: &str,
    holder: &str,
    ttl_secs: u64,
    reference: &str,
) -> Result<bool, String> {
    acquire_auto_lease_with_ancestors(config, resource_key, &[], holder, ttl_secs, reference)
}

pub(crate) fn acquire_auto_lease_with_ancestors(
    config: &Config,
    resource_key: &str,
    ancestor_hashes: &[String],
    holder: &str,
    ttl_secs: u64,
    reference: &str,
) -> Result<bool, String> {
    let key = validate_resource_key(resource_key)?;
    let holder = validate_holder(holder)?;
    let path = claims_path(config)
        .map_err(|e| format!("workspace auto-lease store unavailable for '{key}': {e}"))?;
    let now = current_unix_secs();
    let ttl = ttl_secs.clamp(MIN_TTL_SECS, MAX_TTL_SECS);
    let ref_val = (!reference.trim().is_empty() && !contains_forbidden(reference))
        .then(|| reference.trim().to_string());

    let _guard = lock_store_exclusive(&path)?;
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
    let new_hash = extract_cwd_key_hash(&key);
    for existing in store.active.values() {
        if existing.holder == holder {
            continue;
        }
        let existing_hash = extract_cwd_key_hash(&existing.resource_key);
        let new_is_ancestor =
            new_hash.is_some_and(|h| existing.ancestor_hashes.iter().any(|a| a == h));
        let existing_is_ancestor =
            existing_hash.is_some_and(|h| ancestor_hashes.iter().any(|a| a == h));
        if new_is_ancestor || existing_is_ancestor {
            return Err(claim_denied_error(
                "conflict",
                format!(
                    "workspace lease conflict: resource '{}' overlaps active resource '{}' held by '{}' until {}",
                    key, existing.resource_key, existing.holder, existing.expires_at_unix_secs
                ),
                &key,
                existing,
                now,
            ));
        }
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
        ancestor_hashes: ancestor_hashes.to_vec(),
    };
    store.active.insert(key, record);
    save_store(&path, &store)?;
    Ok(true)
}

pub(crate) fn renew_auto_lease(
    config: &Config,
    resource_key: &str,
    holder: &str,
    ttl_secs: u64,
) -> Result<bool, String> {
    let path = claims_path(config)?;
    let _guard = lock_store_exclusive(&path)?;
    let mut store = load_store(&path)?;
    let now = current_unix_secs();
    store.purge_expired(now);
    let ttl = ttl_secs.clamp(MIN_TTL_SECS, MAX_TTL_SECS);
    if let Some(existing) = store.active.get_mut(resource_key)
        && existing.holder == holder
    {
        existing.expires_at_unix_secs = now.saturating_add(ttl);
        save_store(&path, &store)?;
        return Ok(true);
    }
    Ok(false)
}

pub(crate) fn release_auto_lease(config: &Config, resource_key: &str, holder: &str) {
    let Ok(path) = claims_path(config) else {
        return;
    };
    let Ok(_guard) = lock_store_exclusive(&path) else {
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

pub(crate) fn auto_lease_held_by(
    config: &Config,
    resource_key: &str,
    holder: &str,
) -> Result<bool, String> {
    let key = validate_resource_key(resource_key)?;
    let holder = validate_holder(holder)?;
    let path = claims_path(config)?;
    let _guard = lock_store_exclusive(&path)?;
    let mut store = load_store(&path)?;
    store.purge_expired(current_unix_secs());
    Ok(store
        .active
        .get(&key)
        .is_some_and(|record| record.holder == holder))
}
