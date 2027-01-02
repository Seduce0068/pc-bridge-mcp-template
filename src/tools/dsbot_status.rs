//! Compact, bounded summaries for `pc.dsbot_run_status` responses.

use crate::security::{Config, redact_secrets};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

use super::super::{DSBOT_SUMMARY_MAX_RUNS, contains_forbidden_dsbot_marker};
use super::{RawDsbotRun, RawDsbotTarget, sanitize_dsbot_run, sanitize_dsbot_text};

pub(super) const DEFAULT_DSBOT_OUTPUT_TAIL_BYTES: usize = 16 * 1024;
pub(super) const MAX_DSBOT_OUTPUT_TAIL_BYTES: usize = 64 * 1024;

const MAX_RECENT_MESSAGES: usize = 3;
const MAX_MESSAGE_CHARS: usize = 120;
const MAX_DELIVERABLES: usize = 20;
const MAX_OUTPUT_MESSAGES: usize = 200;
const MAX_ROLE_CHARS: usize = 32;
const MAX_STATUS_IDENTIFIER_CHARS: usize = 128;
const MAX_STATUS_SESSIONS: usize = 20;
const MAX_STATUS_ACTIVE_RUNS: usize = 20;
const MAX_GENERIC_DEPTH: usize = 6;
const MAX_GENERIC_KEYS: usize = 32;
const MAX_GENERIC_ARRAY_ITEMS: usize = 20;
const MAX_GENERIC_STRING_CHARS: usize = 240;
const MAX_GENERIC_BUDGET_BYTES: usize = 48 * 1024;

struct StatusRun {
    summary: Value,
    run_id: String,
    target_kind: String,
    target_name: String,
    status: String,
    created_at: Option<String>,
    stale_queued: bool,
    message_count: usize,
    recent_messages: Vec<Value>,
}

struct StatusSession {
    target_kind: String,
    target_name: String,
    run_count: usize,
    running_count: usize,
    queued_count: usize,
    stale_queued_count: usize,
    latest_run_id: String,
    latest_status: String,
    latest_at: Option<String>,
    latest_sort_key: String,
    recent_messages: Vec<Value>,
}

pub(super) fn summarize_dsbot_run_status_body(
    config: &Config,
    body: &Value,
    now_unix_secs: u64,
) -> Value {
    if let Some(runs) = body.get("runs").and_then(Value::as_array) {
        return summarize_runs(config, runs, now_unix_secs);
    }
    if looks_like_run(body) {
        return summarize_single_run(config, body, now_unix_secs);
    }
    let mut compactor = GenericCompactor {
        config,
        budget: MAX_GENERIC_BUDGET_BYTES,
    };
    compactor.compact(body, 0)
}

fn looks_like_run(value: &Value) -> bool {
    let Some(map) = value.as_object() else {
        return false;
    };
    ["runId", "id", "state", "status", "target", "output"]
        .iter()
        .any(|key| map.contains_key(*key))
}

fn string_field(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::to_string)
}

fn raw_run_from_value(run: &Value) -> Option<RawDsbotRun> {
    run.as_object()?;
    let target = match run.get("target") {
        Some(Value::Object(_)) => RawDsbotTarget {
            kind: string_field(run.get("target").unwrap_or(&Value::Null), "kind"),
            name: string_field(run.get("target").unwrap_or(&Value::Null), "name"),
            id: string_field(run.get("target").unwrap_or(&Value::Null), "id"),
        },
        Some(Value::String(name)) => RawDsbotTarget {
            kind: None,
            name: Some(name.clone()),
            id: None,
        },
        _ => RawDsbotTarget::default(),
    };
    let (error_code, error_message) = match run.get("error") {
        Some(Value::String(message)) => (None, Some(message.clone())),
        Some(Value::Object(error)) => (
            error
                .get("code")
                .and_then(Value::as_str)
                .map(str::to_string),
            error
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_string),
        ),
        _ => (None, None),
    };
    Some(RawDsbotRun {
        run_id: string_field(run, "runId").or_else(|| string_field(run, "id")),
        target,
        mode: string_field(run, "mode"),
        status: string_field(run, "status").or_else(|| string_field(run, "state")),
        created_at: string_field(run, "createdAt"),
        started_at: string_field(run, "startedAt"),
        finished_at: string_field(run, "finishedAt"),
        error_code,
        error_message,
    })
}

fn message_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Object(map) => map
            .get("text")
            .or_else(|| map.get("content"))
            .and_then(message_text),
        Value::Array(parts) => {
            let texts: Vec<String> = parts.iter().filter_map(message_text).collect();
            if texts.is_empty() {
                None
            } else {
                Some(texts.join(" "))
            }
        }
        _ => None,
    }
}

enum RoleCheck {
    None,
    Forbidden,
    Allowed(String),
}

fn message_role_checked(config: &Config, value: &Value) -> RoleCheck {
    let Some(map) = value.as_object() else {
        return RoleCheck::None;
    };
    for key in ["role", "sender", "author"] {
        if let Some(raw_role) = map.get(key).and_then(Value::as_str) {
            let normalized = sanitize_dsbot_text(raw_role, MAX_ROLE_CHARS);
            if contains_forbidden_dsbot_marker(raw_role)
                || contains_forbidden_dsbot_marker(&normalized)
            {
                return RoleCheck::Forbidden;
            }
            let redacted = redact_secrets(&normalized, config);
            if contains_forbidden_dsbot_marker(&redacted) {
                return RoleCheck::Forbidden;
            }
            let sanitized = sanitize_dsbot_text(&redacted, MAX_ROLE_CHARS);
            if !sanitized.is_empty() {
                return RoleCheck::Allowed(sanitized);
            }
        }
    }
    RoleCheck::None
}

fn recent_messages(config: &Config, run: &Value) -> (usize, Vec<Value>) {
    let messages = run
        .get("output")
        .and_then(|output| output.get("messages"))
        .and_then(Value::as_array)
        .or_else(|| run.get("messages").and_then(Value::as_array));
    let Some(messages) = messages else {
        return (0, Vec::new());
    };
    let total = messages.len();
    let start = total.saturating_sub(MAX_RECENT_MESSAGES);
    let mut out = Vec::new();
    for message in &messages[start..] {
        let Some(raw_text) = message_text(message) else {
            continue;
        };
        if contains_forbidden_dsbot_marker(&raw_text) {
            continue;
        }
        let redacted = redact_secrets(&raw_text, config);
        let text = sanitize_dsbot_text(&redacted, MAX_MESSAGE_CHARS);
        if text.is_empty() {
            continue;
        }
        let role = match message_role_checked(config, message) {
            RoleCheck::Forbidden => continue,
            RoleCheck::Allowed(r) => Some(r),
            RoleCheck::None => None,
        };
        let mut compact = Map::new();
        if let Some(role) = role {
            compact.insert("role".to_string(), Value::String(role));
        }
        compact.insert("text".to_string(), Value::String(text));
        out.push(Value::Object(compact));
    }
    (total, out)
}

fn build_status_run(config: &Config, run: &Value, now_unix_secs: u64) -> Option<StatusRun> {
    let raw = raw_run_from_value(run)?;
    let summary = sanitize_dsbot_run(config, raw, now_unix_secs)?;
    let run_id = summary.get("run_id")?.as_str()?.to_string();
    let target_kind = summary.get("target_kind")?.as_str()?.to_string();
    let target_name = summary.get("target_name")?.as_str()?.to_string();
    let status = summary.get("status")?.as_str()?.to_string();
    let created_at = summary
        .get("created_at")
        .and_then(Value::as_str)
        .map(str::to_string);
    let stale_queued = summary
        .get("stale_queued")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let (message_count, recent_messages) = recent_messages(config, run);
    Some(StatusRun {
        summary,
        run_id,
        target_kind,
        target_name,
        status,
        created_at,
        stale_queued,
        message_count,
        recent_messages,
    })
}

fn summarize_runs(config: &Config, raw_runs: &[Value], now_unix_secs: u64) -> Value {
    let mut detailed_runs = Vec::new();
    let mut active_runs = Vec::new();
    let mut sessions: Vec<StatusSession> = Vec::new();
    let mut status_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut run_count = 0usize;
    let mut running_count = 0usize;
    let mut queued_count = 0usize;
    let mut stale_queued_count = 0usize;

    for raw_run in raw_runs {
        let Some(run) = build_status_run(config, raw_run, now_unix_secs) else {
            continue;
        };
        run_count += 1;
        *status_counts.entry(run.status.clone()).or_insert(0) += 1;
        if run.status == "running" {
            running_count += 1;
        } else if run.status == "queued" {
            queued_count += 1;
            if run.stale_queued {
                stale_queued_count += 1;
            }
        }
        if matches!(run.status.as_str(), "running" | "queued")
            && active_runs.len() < MAX_STATUS_ACTIVE_RUNS
        {
            active_runs.push(json!({
                "run_id": run.run_id,
                "target_kind": run.target_kind,
                "target_name": run.target_name,
                "status": run.status,
                "stale_queued": run.stale_queued,
            }));
        }
        update_session(&mut sessions, &run);
        if detailed_runs.len() < DSBOT_SUMMARY_MAX_RUNS {
            let mut detail = run.summary.clone();
            if let Some(map) = detail.as_object_mut() {
                map.insert("runId".to_string(), Value::String(run.run_id.clone()));
                map.insert("message_count".to_string(), json!(run.message_count));
            }
            detailed_runs.push(detail);
        }
    }

    let overall_state = if running_count > 0 {
        "running"
    } else if queued_count > 0 {
        "queued"
    } else {
        "idle"
    };
    let sessions_json: Vec<Value> = sessions
        .into_iter()
        .take(MAX_STATUS_SESSIONS)
        .map(|session| {
            let state = if session.running_count > 0 {
                "running"
            } else if session.queued_count > 0 {
                "queued"
            } else {
                "idle"
            };
            json!({
                "target_kind": session.target_kind,
                "target_name": session.target_name,
                "state": state,
                "run_count": session.run_count,
                "running_count": session.running_count,
                "queued_count": session.queued_count,
                "stale_queued_count": session.stale_queued_count,
                "latest_run_id": session.latest_run_id,
                "latest_status": session.latest_status,
                "latest_at": session.latest_at,
                "recent_messages": session.recent_messages,
            })
        })
        .collect();
    let status_counts_json: Map<String, Value> = status_counts
        .into_iter()
        .map(|(status, count)| (status, json!(count)))
        .collect();
    json!({
        "summary": true,
        "state": overall_state,
        "running_count": running_count,
        "queued_count": queued_count,
        "stale_queued_count": stale_queued_count,
        "run_count": run_count,
        "status_counts": Value::Object(status_counts_json),
        "active_runs": active_runs,
        "sessions": sessions_json,
        "runs": detailed_runs,
    })
}

fn update_session(sessions: &mut Vec<StatusSession>, run: &StatusRun) {
    let sort_key = run
        .created_at
        .clone()
        .or_else(|| {
            run.summary
                .get("started_at")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .or_else(|| {
            run.summary
                .get("finished_at")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_default();
    let latest_at = run
        .created_at
        .clone()
        .or_else(|| {
            run.summary
                .get("started_at")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .or_else(|| {
            run.summary
                .get("finished_at")
                .and_then(Value::as_str)
                .map(str::to_string)
        });
    let existing = sessions.iter_mut().find(|session| {
        session.target_kind == run.target_kind && session.target_name == run.target_name
    });
    if let Some(session) = existing {
        session.run_count += 1;
        if run.status == "running" {
            session.running_count += 1;
        } else if run.status == "queued" {
            session.queued_count += 1;
            if run.stale_queued {
                session.stale_queued_count += 1;
            }
        }
        if sort_key >= session.latest_sort_key {
            session.latest_sort_key = sort_key;
            session.latest_run_id = run.run_id.clone();
            session.latest_status = run.status.clone();
            session.latest_at = latest_at;
            session.recent_messages = run.recent_messages.clone();
        }
        return;
    }
    if sessions.len() >= MAX_STATUS_SESSIONS {
        return;
    }
    sessions.push(StatusSession {
        target_kind: run.target_kind.clone(),
        target_name: run.target_name.clone(),
        run_count: 1,
        running_count: usize::from(run.status == "running"),
        queued_count: usize::from(run.status == "queued"),
        stale_queued_count: usize::from(run.stale_queued),
        latest_run_id: run.run_id.clone(),
        latest_status: run.status.clone(),
        latest_at,
        latest_sort_key: sort_key,
        recent_messages: run.recent_messages.clone(),
    });
}

fn summarize_single_run(config: &Config, run: &Value, now_unix_secs: u64) -> Value {
    let Some(entry) = build_status_run(config, run, now_unix_secs) else {
        return json!({
            "summary": true,
            "filtered": true,
        });
    };
    let mut out = entry.summary.as_object().cloned().unwrap_or_default();
    out.insert("summary".to_string(), Value::Bool(true));
    if let Some(original_id) = string_field(run, "id") {
        let id = sanitize_dsbot_text(
            &redact_secrets(&original_id, config),
            MAX_STATUS_IDENTIFIER_CHARS,
        );
        if !id.is_empty() && !contains_forbidden_dsbot_marker(&id) {
            out.insert("id".to_string(), Value::String(id));
        }
    }
    if let Some(original_run_id) = string_field(run, "runId") {
        let run_id = sanitize_dsbot_text(
            &redact_secrets(&original_run_id, config),
            MAX_STATUS_IDENTIFIER_CHARS,
        );
        if !run_id.is_empty() && !contains_forbidden_dsbot_marker(&run_id) {
            out.insert("runId".to_string(), Value::String(run_id));
        }
    }
    let state = match string_field(run, "state") {
        Some(raw_state) => {
            let normalized = sanitize_dsbot_text(&raw_state, MAX_STATUS_IDENTIFIER_CHARS);
            if contains_forbidden_dsbot_marker(&raw_state)
                || contains_forbidden_dsbot_marker(&normalized)
            {
                return json!({
                    "summary": true,
                    "filtered": true,
                });
            }
            let redacted = redact_secrets(&normalized, config);
            sanitize_dsbot_text(&redacted, MAX_STATUS_IDENTIFIER_CHARS)
        }
        None => match entry.status.as_str() {
            "running" => "running".to_string(),
            "queued" => "queued".to_string(),
            _ => "idle".to_string(),
        },
    };
    out.insert("state".to_string(), Value::String(state));
    let (output_total_bytes, output_truncated) = output_summary_metrics(config, run);
    out.insert("message_count".to_string(), json!(entry.message_count));
    out.insert(
        "recent_messages".to_string(),
        Value::Array(entry.recent_messages),
    );
    out.insert("output_total_bytes".to_string(), json!(output_total_bytes));
    out.insert(
        "output_truncated".to_string(),
        Value::Bool(output_truncated),
    );
    if let Some(usage) = extract_usage(run) {
        out.insert("usage".to_string(), usage);
    }
    Value::Object(out)
}

pub(super) fn summarize_dsbot_single_run_with_output(
    config: &Config,
    run: &Value,
    now_unix_secs: u64,
    tail_bytes: usize,
) -> Value {
    let budget_limit = tail_bytes.clamp(1, MAX_DSBOT_OUTPUT_TAIL_BYTES);
    let base_summary = summarize_single_run(config, run, now_unix_secs);
    let mut out = base_summary.as_object().cloned().unwrap_or_default();
    if out.get("filtered").and_then(Value::as_bool) == Some(true) {
        return json!({
            "summary": false,
            "include_output": true,
            "tail_bytes_applied": budget_limit,
            "filtered": true,
            "output_messages": [],
            "output_total_bytes": 0,
            "output_truncated": false,
        });
    }
    let mut remaining = budget_limit;
    let mut truncated = run
        .get("output")
        .and_then(|o| o.get("truncated"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut total_bytes = 0usize;

    out.insert("summary".to_string(), Value::Bool(false));
    out.insert("include_output".to_string(), Value::Bool(true));
    out.insert("tail_bytes_applied".to_string(), json!(budget_limit));

    if let Some(raw_output_text) = run
        .get("output")
        .and_then(|o| o.get("text"))
        .and_then(Value::as_str)
        && let Some(sanitized) = prepare_output_text(raw_output_text, config)
    {
        total_bytes = total_bytes.saturating_add(sanitized.len());
        let (slice, was_trunc) = tail_utf8_bytes(&sanitized, remaining);
        if was_trunc {
            truncated = true;
        }
        if !slice.is_empty() || !was_trunc {
            remaining = remaining.saturating_sub(slice.len());
            out.insert("output_text".to_string(), Value::String(slice.to_string()));
        } else {
            remaining = 0;
        }
    }

    let messages = run
        .get("output")
        .and_then(|o| o.get("messages"))
        .and_then(Value::as_array)
        .or_else(|| run.get("messages").and_then(Value::as_array));
    let mut collected_messages = Vec::new();
    if let Some(messages) = messages {
        // Walk from newest to oldest so the final answer is preserved first under tight budgets.
        for message in messages.iter().rev() {
            let role = match message_role_checked(config, message) {
                RoleCheck::Forbidden => continue,
                RoleCheck::Allowed(r) => Some(r),
                RoleCheck::None => None,
            };
            let Some(raw_text) = message_text(message) else {
                continue;
            };
            let Some(sanitized) = prepare_output_text(&raw_text, config) else {
                continue;
            };
            if sanitized.is_empty() {
                continue;
            }
            total_bytes = total_bytes.saturating_add(sanitized.len());
            if remaining == 0 || collected_messages.len() >= MAX_OUTPUT_MESSAGES {
                truncated = true;
                continue;
            }
            let (slice, was_trunc) = tail_utf8_bytes(&sanitized, remaining);
            if was_trunc {
                truncated = true;
            }
            if slice.is_empty() {
                // Remaining budget is smaller than one UTF-8 character; stop pushing empty items.
                remaining = 0;
                continue;
            }
            remaining = remaining.saturating_sub(slice.len());
            let mut item = Map::new();
            if let Some(role) = role {
                item.insert("role".to_string(), Value::String(role));
            }
            item.insert("text".to_string(), Value::String(slice.to_string()));
            if was_trunc {
                item.insert("truncated".to_string(), Value::Bool(true));
            }
            collected_messages.push(Value::Object(item));
        }
        collected_messages.reverse();
    }
    out.insert(
        "output_messages".to_string(),
        Value::Array(collected_messages),
    );

    if let Some(deliverables) = run
        .get("output")
        .and_then(|o| o.get("deliverables"))
        .and_then(Value::as_array)
    {
        if deliverables.len() > MAX_DELIVERABLES {
            truncated = true;
        }
        let mut sanitized_deliverables = Vec::new();
        for item in deliverables.iter().take(MAX_DELIVERABLES) {
            let Ok(raw) = serde_json::to_string(item) else {
                continue;
            };
            let normalized_raw = sanitize_output_text(&raw);
            if contains_forbidden_dsbot_marker(&raw)
                || contains_forbidden_dsbot_marker(&normalized_raw)
            {
                continue;
            }
            let mut compactor = GenericCompactor {
                config,
                budget: remaining.min(MAX_GENERIC_BUDGET_BYTES),
            };
            let compacted = compactor.compact(item, 0);
            let Ok(encoded) = serde_json::to_string(&compacted) else {
                continue;
            };
            if contains_forbidden_dsbot_marker(&encoded) {
                continue;
            }
            let encoded_len = encoded.len();
            total_bytes = total_bytes.saturating_add(encoded_len);
            if encoded_len > remaining {
                truncated = true;
                continue;
            }
            remaining = remaining.saturating_sub(encoded_len);
            sanitized_deliverables.push(compacted);
        }
        out.insert(
            "output_deliverables".to_string(),
            Value::Array(sanitized_deliverables),
        );
    }

    out.insert("output_total_bytes".to_string(), json!(total_bytes));
    out.insert("output_truncated".to_string(), Value::Bool(truncated));

    Value::Object(out)
}

fn extract_usage(run: &Value) -> Option<Value> {
    let usage = run.get("usage")?.as_object()?;
    let mut out = Map::new();
    for key in ["inputTokens", "outputTokens", "cacheReadTokens", "calls"] {
        if let Some(val) = usage.get(key).and_then(Value::as_u64) {
            out.insert(key.to_string(), json!(val));
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(Value::Object(out))
    }
}

fn sanitize_output_text(value: &str) -> String {
    // Replace non-whitespace control chars with space so split markers/secrets cannot reassemble.
    value
        .chars()
        .map(|ch| {
            if ch.is_control() && !matches!(ch, '\n' | '\t') {
                ' '
            } else {
                ch
            }
        })
        .collect::<String>()
        .trim()
        .to_string()
}

fn prepare_output_text(raw: &str, config: &Config) -> Option<String> {
    let normalized = sanitize_output_text(raw);
    if contains_forbidden_dsbot_marker(raw) || contains_forbidden_dsbot_marker(&normalized) {
        return None;
    }
    let redacted = redact_secrets(&normalized, config);
    if contains_forbidden_dsbot_marker(&redacted) {
        return None;
    }
    Some(sanitize_output_text(&redacted))
}

fn tail_utf8_bytes(value: &str, max_bytes: usize) -> (&str, bool) {
    if value.len() <= max_bytes {
        return (value, false);
    }
    let mut start = value.len() - max_bytes;
    while !value.is_char_boundary(start) {
        start += 1;
    }
    (&value[start..], true)
}

fn output_summary_metrics(config: &Config, run: &Value) -> (usize, bool) {
    let mut total_bytes = 0usize;
    let mut truncated = run
        .get("output")
        .and_then(|o| o.get("truncated"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if let Some(raw_text) = run
        .get("output")
        .and_then(|o| o.get("text"))
        .and_then(Value::as_str)
        && let Some(sanitized) = prepare_output_text(raw_text, config)
    {
        total_bytes = total_bytes.saturating_add(sanitized.len());
        if !sanitized.is_empty() {
            truncated = true;
        }
    }

    let messages = run
        .get("output")
        .and_then(|o| o.get("messages"))
        .and_then(Value::as_array)
        .or_else(|| run.get("messages").and_then(Value::as_array));
    if let Some(messages) = messages {
        if messages.len() > MAX_RECENT_MESSAGES {
            truncated = true;
        }
        for message in messages {
            if matches!(message_role_checked(config, message), RoleCheck::Forbidden) {
                continue;
            }
            let Some(raw_text) = message_text(message) else {
                continue;
            };
            let Some(sanitized) = prepare_output_text(&raw_text, config) else {
                continue;
            };
            total_bytes = total_bytes.saturating_add(sanitized.len());
            if sanitized.chars().count() > MAX_MESSAGE_CHARS {
                truncated = true;
            }
        }
    }
    (total_bytes, truncated)
}

struct GenericCompactor<'a> {
    config: &'a Config,
    budget: usize,
}

impl GenericCompactor<'_> {
    fn compact(&mut self, value: &Value, depth: usize) -> Value {
        if depth > MAX_GENERIC_DEPTH || self.budget == 0 {
            return Value::Null;
        }
        match value {
            Value::Null | Value::Bool(_) | Value::Number(_) => {
                let cost = serde_json::to_string(value).map_or(4, |s| s.len().max(1));
                self.budget = self.budget.saturating_sub(cost);
                value.clone()
            }
            Value::String(raw) => {
                let redacted = redact_secrets(raw, self.config);
                let text = sanitize_dsbot_text(&redacted, MAX_GENERIC_STRING_CHARS);
                self.budget = self.budget.saturating_sub(text.len());
                Value::String(text)
            }
            Value::Array(items) => {
                let mut out = Vec::new();
                for item in items.iter().take(MAX_GENERIC_ARRAY_ITEMS) {
                    if self.budget == 0 {
                        break;
                    }
                    out.push(self.compact(item, depth + 1));
                }
                Value::Array(out)
            }
            Value::Object(map) => {
                let mut out = Map::new();
                for (key, item) in map.iter().take(MAX_GENERIC_KEYS) {
                    if self.budget == 0 {
                        break;
                    }
                    let redacted_key = redact_secrets(key, self.config);
                    let clean_key = sanitize_dsbot_text(&redacted_key, 64);
                    self.budget = self.budget.saturating_sub(clean_key.len() + 4);
                    out.insert(clean_key, self.compact(item, depth + 1));
                }
                Value::Object(out)
            }
        }
    }
}
