use crate::dsh_jobs::PermissionMode;
use crate::proc::run_command_with_timeout;
use crate::security::{
    Config, DangerFullAccessPolicy, ToolPolicy, is_sensitive_path, redact_secrets,
    resolve_allowed_path,
};
use serde_json::{Value, json};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

const MAX_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_HA_RESPONSE_BYTES: u64 = 2 * 1024 * 1024;
const HA_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

pub fn tool_definitions(policy: ToolPolicy) -> Vec<Value> {
    let mut tools = vec![
        json!({
            "name": "pc.system_status",
            "description": "Get local Kubuntu PC uptime, loadavg, memory, disk usage, and key service statuses.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "pc.list_dir",
            "description": "List entries in an allowed workspace directory (omits sensitive paths). Omit path to list allowed roots.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Directory path inside allowed roots (optional)" },
                    "max_entries": { "type": "integer", "minimum": 1, "maximum": 300, "default": 100 }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "pc.read_file",
            "description": "Read a UTF-8 text file slice (up to 64KB) inside allowed roots. Sensitive files and binaries are blocked.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "File path inside allowed roots" },
                    "start_line": { "type": "integer", "minimum": 1, "default": 1 },
                    "end_line": { "type": "integer", "minimum": 1 }
                },
                "required": ["path"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "pc.git_status",
            "description": "Show git status --short --branch and last 5 commits for a repository inside allowed roots.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo_path": { "type": "string", "description": "Git repository path inside allowed roots" }
                },
                "required": ["repo_path"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "pc.git_diff",
            "description": "Show git diff --stat and diff (capped at 64KB) for a repository inside allowed roots.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo_path": { "type": "string", "description": "Git repository path inside allowed roots" },
                    "staged": { "type": "boolean", "default": false }
                },
                "required": ["repo_path"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "pc.dsh_models",
            "description": "List allowed OpenCode Go DSH models, enabled flags, tier/pricing, and quota cooldown/recovery health state (read-only).",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "pc.dsh_ask",
            "description": "Delegate a read-only question or investigation task to local DSH headless (--permission-mode read-only).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "prompt": { "type": "string", "description": "Read-only prompt for DSH (max 4000 chars)" },
                    "cwd": { "type": "string", "description": "Optional working directory inside allowed roots (defaults to /tmp only when /tmp is inside PC_BRIDGE_ALLOWED_ROOTS; otherwise required)" },
                    "model": {
                        "type": "string",
                        "description": "Optional allowlisted DSH model in provider/model format (defaults to headless profile opencode-go/deepseek-v4.1-flash). Examples: opencode-go/hy4-flash, opencode-go-responses/subq-savant-1.4-free, console-openrouter/google/gemma-4-31b-it:free, console-openrouter/nvidia/nemotron-3.5-super-vl:free"
                    }
                },
                "required": ["prompt"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "pc.notify",
            "description": "Send a desktop notification on the local Kubuntu PC via notify-send.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": { "type": "string", "maxLength": 100 },
                    "body": { "type": "string", "maxLength": 500 }
                },
                "required": ["title", "body"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "phone.status",
            "description": "Get Android device battery, display, foreground app via ADB plus HA Companion & Muse node status.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "phone.list_files",
            "description": "List files in /sdcard/Download or /sdcard/Documents on the phone via ADB (LAN).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "dir": { "type": "string", "enum": ["Download", "Documents"] }
                },
                "required": ["dir"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "phone.notify",
            "description": "Send a notification to the phone via Home Assistant mobile_app (if registered) or ntfy.sh fallback.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": { "type": "string", "maxLength": 100 },
                    "body": { "type": "string", "maxLength": 500 }
                },
                "required": ["title", "body"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": true }
        }),
        json!({
            "name": "hub.get_state",
            "description": "Read the Tier 1 agent-hub state/current.json, context.md, and recent ledger entries (read-only).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100, "default": 20 }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "hub.memory_search",
            "description": "Search Tier 1 agent-hub memory Markdown files (read-only, secret lines are skipped).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "minLength": 1, "maxLength": 200 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 20, "default": 10 }
                },
                "required": ["query"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "hub.claim_list",
            "description": "List active cross-harness task/PR/review leases and recent completed idempotency records (read-only).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "prefix": { "type": "string", "maxLength": 128, "description": "Optional resource_key prefix filter (e.g. 'issue:agents#')" },
                    "include_completed": { "type": "boolean", "default": true }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        }),
    ];

    if policy.allow_actions {
        tools.push(json!({
            "name": "hub.log_event",
            "description": "Append one event to the Tier 1 agent-hub ledger (gated, rejects secrets/PII/absolute paths).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ts": { "type": "string", "description": "RFC 3339 with +HH:MM offset (optional, defaults to now)" },
                    "harness": { "type": "string", "enum": ["dsh", "opencode", "t3", "gemini-task", "muse", "agy", "hermes"] },
                    "repo": { "type": "string", "minLength": 1, "maxLength": 120 },
                    "action": { "type": "string", "enum": ["init", "collect", "pr_created", "pr_merged", "task_done", "audit", "incident", "handoff"] },
                    "status": { "type": "string", "enum": ["ok", "warn", "blocked", "error"] },
                    "summary": { "type": "string", "minLength": 1, "maxLength": 200 },
                    "ref": { "type": "string", "maxLength": 500 }
                },
                "required": ["harness", "repo", "action", "status", "summary"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
        }));
        tools.push(json!({
            "name": "hub.claim_acquire",
            "description": "Atomically acquire or re-enter a TTL lease for a task, prompt, PR, or review to prevent duplicate work across harnesses.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "resource_key": { "type": "string", "minLength": 1, "maxLength": 128, "description": "Unique resource key (e.g. 'issue:agents#42', 'pr-review:pc-bridge-mcp#23', 'prompt:lock-design')" },
                    "holder": { "type": "string", "minLength": 1, "maxLength": 80, "description": "Harness/session identifier (e.g. 'gemini:s1', 'dsh:job-1', 'opencode', 'muse', 't3-opencode', 'agy')" },
                    "ttl_secs": { "type": "integer", "minimum": 60, "maximum": 14400, "default": 2700 },
                    "idempotency_key": { "type": "string", "maxLength": 128, "description": "Optional idempotency key; returns already_completed if previously finished" },
                    "base_sha": { "type": "string", "minLength": 7, "maxLength": 40 },
                    "worktree": { "type": "string", "maxLength": 120, "description": "Optional relative worktree label (no absolute home paths)" },
                    "ref": { "type": "string", "maxLength": 500, "description": "Optional related PR or Issue URL" }
                },
                "required": ["resource_key", "holder"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
        }));
        tools.push(json!({
            "name": "hub.claim_renew",
            "description": "Extend the TTL of an active lease held by the same holder.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "resource_key": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "holder": { "type": "string", "minLength": 1, "maxLength": 80 },
                    "ttl_secs": { "type": "integer", "minimum": 60, "maximum": 14400, "default": 2700 }
                },
                "required": ["resource_key", "holder"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
        }));
        tools.push(json!({
            "name": "hub.claim_release",
            "description": "Release an active lease and optionally record its completion in the idempotency history.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "resource_key": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "holder": { "type": "string", "minLength": 1, "maxLength": 80 },
                    "outcome": { "type": "string", "enum": ["completed", "aborted"], "default": "completed" },
                    "result_ref": { "type": "string", "maxLength": 500 },
                    "result_sha": { "type": "string", "minLength": 7, "maxLength": 40 },
                    "force": { "type": "boolean", "default": false }
                },
                "required": ["resource_key", "holder"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
        }));
        tools.push(json!({
            "name": "hub.memory_upsert",
            "description": "Create or replace one Tier 1 agent-hub memory file (gated, rejects secrets/PII/absolute paths).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "slug": { "type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,63}$" },
                    "title": { "type": "string", "minLength": 1, "maxLength": 120 },
                    "content": { "type": "string", "minLength": 1, "maxLength": 32768 },
                    "tags": { "type": "array", "items": { "type": "string" }, "maxItems": 5 }
                },
                "required": ["slug", "title", "content"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
        }));
        tools.push(json!({
            "name": "phone.open_url",
            "description": "Open an https:// URL on the phone via ADB VIEW intent (Phase 2 gated).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string", "maxLength": 1024 }
                },
                "required": ["url"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": true }
        }));
        tools.push(json!({
            "name": "pc.dsh_run_start",
            "description": "Start an asynchronous local DSH headless job (gated by PC_BRIDGE_ALLOW_ACTIONS) to avoid HTTP proxy timeouts.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "prompt": { "type": "string", "minLength": 1, "maxLength": 8000 },
                    "cwd": { "type": "string", "description": "Optional working directory inside allowed roots (defaults to /tmp only when /tmp is inside PC_BRIDGE_ALLOWED_ROOTS; otherwise required)" },
                    "model": {
                        "type": "string",
                        "description": "Optional allowlisted DSH model in provider/model format (defaults to headless profile opencode-go/deepseek-v4.1-flash). Examples: opencode-go/hy4-flash, opencode-go-responses/subq-savant-1.4-free, console-openrouter/google/gemma-4-31b-it:free, console-openrouter/nvidia/nemotron-3.5-super-vl:free"
                    },
                    "permission_mode": {
                        "type": "string",
                        "enum": permission_mode_enum(policy.danger_full_access),
                        "default": PermissionMode::DEFAULT.as_str()
                    },
                    "timeout_secs": { "type": "integer", "minimum": 30, "maximum": 1800, "default": 600 },
                    "add_dirs": {
                        "type": "array",
                        "items": { "type": "string" },
                        "maxItems": 4,
                        "description": "Optional extra writable directories inside allowed roots (--add-dir)"
                    }
                },
                "required": ["prompt"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "openWorldHint": true }
        }));
        tools.push(json!({
            "name": "pc.dsh_run_status",
            "description": "Check status and tail output of an async DSH headless job, or list recent jobs if job_id is omitted.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": { "type": "string", "minLength": 1, "maxLength": 64 },
                    "tail_bytes": { "type": "integer", "minimum": 256, "maximum": 65536, "default": 16384 }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        }));
        tools.push(json!({
            "name": "pc.dsh_run_cancel",
            "description": "Cancel a running async DSH headless job by job_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": { "type": "string", "minLength": 1, "maxLength": 64 }
                },
                "required": ["job_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
        }));
        if policy.allow_agy_auto {
            tools.push(json!({
                "name": "pc.agy_run_start",
                "description": "Start a single-shot asynchronous local agy -p job (gated by PC_BRIDGE_ALLOW_ACTIONS and PC_BRIDGE_ALLOW_AGY_AUTO; configurable concurrency limit, default 10).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "prompt": { "type": "string", "minLength": 1, "maxLength": 8000 },
                        "cwd": { "type": "string", "description": "Optional working directory inside allowed roots (defaults to /tmp only when /tmp is inside PC_BRIDGE_ALLOWED_ROOTS; otherwise required)" },
                        "model": {
                            "type": "string",
                            "default": crate::dsh_jobs::DEFAULT_AGY_MODEL,
                            "description": "Allowed model ID: gemini-4-neon-medium (default), claude-opus-5-5-high, or claude-sonnet-5-5-*"
                        },
                        "timeout_secs": { "type": "integer", "minimum": 30, "maximum": 1800, "default": 600 }
                    },
                    "required": ["prompt"],
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": false, "destructiveHint": true, "openWorldHint": true }
            }));
            tools.push(json!({
                "name": "pc.agy_run_status",
                "description": "Check status and tail output of an async agy -p job, or list recent jobs if job_id is omitted.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "job_id": { "type": "string", "minLength": 1, "maxLength": 64 },
                        "tail_bytes": { "type": "integer", "minimum": 256, "maximum": 65536, "default": 16384 }
                    },
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
            }));
            tools.push(json!({
                "name": "pc.agy_run_cancel",
                "description": "Cancel a running async agy -p job by job_id.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "job_id": { "type": "string", "minLength": 1, "maxLength": 64 }
                    },
                    "required": ["job_id"],
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
            }));
        }
    }

    tools
}

fn permission_mode_enum(policy: DangerFullAccessPolicy) -> Vec<Value> {
    PermissionMode::allowed_names(policy)
        .into_iter()
        .map(Value::from)
        .collect()
}

pub fn removed_tool_migration_message(name: &str) -> Option<&'static str> {
    match name {
        "pc.opencode_run_start" | "pc.opencode_run_status" | "pc.opencode_run_cancel" => Some(
            "tool removed in v0.2.0: use pc.dsh_run_start / pc.dsh_run_status / pc.dsh_run_cancel instead",
        ),
        _ => None,
    }
}

pub fn call_tool(name: &str, args: &Value, config: &Config) -> Result<String, String> {
    match name {
        "pc.system_status" => pc_system_status(),
        "pc.list_dir" => pc_list_dir(args, config),
        "pc.read_file" => pc_read_file(args, config),
        "pc.git_status" => pc_git_status(args, config),
        "pc.git_diff" => pc_git_diff(args, config),
        "pc.dsh_models" => pc_dsh_models(config),
        "pc.dsh_ask" => pc_dsh_ask(args, config),
        "pc.dsh_run_start" => crate::dsh_jobs::dsh_run_start(args, config),
        "pc.dsh_run_status" => crate::dsh_jobs::dsh_run_status(args, config),
        "pc.dsh_run_cancel" => crate::dsh_jobs::dsh_run_cancel(args, config),
        "pc.agy_run_start" => crate::dsh_jobs::agy_run_start(args, config),
        "pc.agy_run_status" => crate::dsh_jobs::agy_run_status(args, config),
        "pc.agy_run_cancel" => crate::dsh_jobs::agy_run_cancel(args, config),
        "hub.get_state" => crate::hub::get_state(config, args),
        "hub.memory_search" => crate::hub::memory_search(config, args),
        "hub.log_event" => crate::hub::log_event(config, args),
        "hub.memory_upsert" => crate::hub::memory_upsert(config, args),
        "hub.claim_list" => crate::claims::claim_list(config, args),
        "hub.claim_acquire" => crate::claims::claim_acquire(config, args),
        "hub.claim_renew" => crate::claims::claim_renew(config, args),
        "hub.claim_release" => crate::claims::claim_release(config, args),
        "pc.notify" => pc_notify(args),
        "phone.status" => phone_status(config),
        "phone.list_files" => phone_list_files(args, config),
        "phone.notify" => phone_notify(args, config),
        "phone.open_url" => phone_open_url(args, config),
        _ => {
            if let Some(msg) = removed_tool_migration_message(name) {
                Err(format!("{name}: {msg}"))
            } else {
                Err(format!("unknown tool: {name}"))
            }
        }
    }
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("missing string parameter: {key}"))
}

fn pc_system_status() -> Result<String, String> {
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

fn pc_list_dir(args: &Value, config: &Config) -> Result<String, String> {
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

fn pc_read_file(args: &Value, config: &Config) -> Result<String, String> {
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

fn pc_git_status(args: &Value, config: &Config) -> Result<String, String> {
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

fn pc_git_diff(args: &Value, config: &Config) -> Result<String, String> {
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

fn dsh_ask_args() -> &'static [&'static str] {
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

fn pc_dsh_models(config: &Config) -> Result<String, String> {
    let payload = crate::dsh_models::models_status_json(
        &config.dsh_models_file,
        &config.dsh_model_health_file,
        crate::dsh_models::current_unix_secs(),
    )?;
    serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())
}

fn pc_dsh_ask(args: &Value, config: &Config) -> Result<String, String> {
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

fn pc_notify(args: &Value) -> Result<String, String> {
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

#[derive(Debug)]
struct AdbDevice {
    serial: String,
    model: String,
    transport: String,
}

fn normalize_model_name(s: &str) -> String {
    s.trim().replace('-', "_").to_ascii_lowercase()
}

fn find_target_adb_device(preferred_model: &str) -> Result<Option<AdbDevice>, String> {
    let out = run_command_with_timeout(
        "adb",
        &["devices", "-l"],
        None,
        None,
        Duration::from_secs(5),
        16 * 1024,
    )?;
    if out.status_code != 0 {
        return Err(format!("adb devices failed: {}", out.stderr.trim()));
    }

    let target_norm = normalize_model_name(preferred_model);
    let mut devices = Vec::new();
    for line in out.stdout.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 || parts[1] != "device" {
            continue;
        }
        let serial = parts[0].to_string();
        let model = parts
            .iter()
            .find_map(|p| p.strip_prefix("model:"))
            .unwrap_or("")
            .to_string();
        let transport = if serial.starts_with("emulator-") {
            "emulator".to_string()
        } else if serial.contains(':') {
            "wireless_adb".to_string()
        } else {
            "usb_adb".to_string()
        };
        devices.push(AdbDevice {
            serial,
            model,
            transport,
        });
    }

    if !target_norm.is_empty()
        && let Some(found) = devices
            .iter()
            .position(|d| !d.model.is_empty() && normalize_model_name(&d.model) == target_norm)
    {
        return Ok(Some(devices.remove(found)));
    }
    if let Some(found) = devices
        .iter()
        .position(|d| !d.serial.starts_with("emulator-"))
    {
        return Ok(Some(devices.remove(found)));
    }
    Ok(None)
}

fn parse_ha_host_port(url: &str) -> Result<(String, u16), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| "only local http:// HA URL is supported".to_string())?;
    let host_port = rest.split('/').next().unwrap_or(rest);
    if host_port.is_empty() {
        return Err("HA host must not be empty".to_string());
    }
    if let Some((h, p)) = host_port.split_once(':') {
        if h.is_empty() {
            return Err("HA host must not be empty".to_string());
        }
        let port = p
            .parse::<u16>()
            .map_err(|_| "invalid HA port".to_string())?;
        if port == 0 {
            return Err("invalid HA port".to_string());
        }
        Ok((h.to_string(), port))
    } else {
        Ok((host_port.to_string(), 80))
    }
}

fn validate_ha_token(raw: &str) -> Result<String, String> {
    let token = raw.trim();
    if token.is_empty() {
        return Err("HA token file is empty".to_string());
    }
    if token.chars().any(|c| c.is_control()) {
        return Err("HA token contains disallowed control characters".to_string());
    }
    Ok(token.to_string())
}

fn ha_http_request(
    config: &Config,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(u16, String), String> {
    let raw_token = fs::read_to_string(&config.ha_token_file)
        .map_err(|e| format!("failed to read HA token file: {e}"))?;
    let token = validate_ha_token(&raw_token)?;
    let (host, port) = parse_ha_host_port(&config.ha_url)?;
    let addr = format!("{host}:{port}");
    let sock_addrs: Vec<_> = addr
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve HA ({addr}): {e}"))?
        .collect();
    if sock_addrs.is_empty() {
        return Err(format!("failed to resolve HA ({addr}): no addresses"));
    }
    let mut last_err = None;
    let mut stream_opt = None;
    for sock_addr in sock_addrs {
        match TcpStream::connect_timeout(&sock_addr, HA_CONNECT_TIMEOUT) {
            Ok(s) => {
                stream_opt = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let mut stream = stream_opt.ok_or_else(|| {
        format!(
            "failed to connect HA ({addr}): {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no reachable address".to_string())
        )
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let payload = body.unwrap_or("");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n"
    );
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    req.push_str(payload);

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("HA write failed: {e}"))?;

    let mut resp = Vec::new();
    stream
        .take(MAX_HA_RESPONSE_BYTES + 1)
        .read_to_end(&mut resp)
        .map_err(|e| format!("HA read failed: {e}"))?;
    if resp.len() as u64 > MAX_HA_RESPONSE_BYTES {
        return Err(format!(
            "HA response exceeded {MAX_HA_RESPONSE_BYTES} byte safety cap"
        ));
    }
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, resp_body.to_string()))
}

fn ha_mobile_overview(config: &Config) -> (Vec<Value>, Vec<String>) {
    let mut mobile_entities = Vec::new();
    let mut notify_services = Vec::new();

    if let Ok((200, body)) = ha_http_request(config, "GET", "/api/states", None)
        && let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&body)
    {
        for item in items {
            let eid = item.get("entity_id").and_then(|v| v.as_str()).unwrap_or("");
            let low = eid.to_ascii_lowercase();
            if low.contains("sm_s948")
                || low.contains("s26")
                || low.contains("galaxy")
                || low.contains("mobile_app")
                || (low.starts_with("device_tracker.") && !low.contains("router"))
            {
                mobile_entities.push(json!({
                    "entity_id": eid,
                    "state": item.get("state").cloned().unwrap_or(Value::Null)
                }));
            }
        }
    }

    if let Ok((200, body)) = ha_http_request(config, "GET", "/api/services", None)
        && let Ok(Value::Array(domains)) = serde_json::from_str::<Value>(&body)
    {
        for dom in domains {
            if dom.get("domain").and_then(|v| v.as_str()) == Some("notify")
                && let Some(svcs) = dom.get("services").and_then(|v| v.as_object())
            {
                for k in svcs.keys() {
                    if k.starts_with("mobile_app_") {
                        notify_services.push(format!("notify.{k}"));
                    }
                }
            }
        }
    }

    (mobile_entities, notify_services)
}

fn phone_status(config: &Config) -> Result<String, String> {
    let adb_dev = find_target_adb_device(&config.adb_model)?;
    let adb_info = if let Some(dev) = adb_dev {
        let batt = run_command_with_timeout(
            "adb",
            &["-s", &dev.serial, "shell", "dumpsys", "battery"],
            None,
            None,
            Duration::from_secs(6),
            8192,
        )
        .map(|o| {
            o.stdout
                .lines()
                .filter(|l| {
                    let t = l.trim();
                    t.starts_with("level:")
                        || t.starts_with("status:")
                        || t.starts_with("temperature:")
                        || t.starts_with("AC powered:")
                        || t.starts_with("USB powered:")
                        || t.starts_with("Wireless powered:")
                })
                .map(|l| l.trim().to_string())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

        let power = run_command_with_timeout(
            "adb",
            &["-s", &dev.serial, "shell", "dumpsys", "power"],
            None,
            None,
            Duration::from_secs(6),
            16 * 1024,
        )
        .map(|o| {
            o.stdout
                .lines()
                .filter(|l| l.contains("mWakefulness=") || l.contains("Display Power: state="))
                .take(4)
                .map(|l| l.trim().to_string())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

        let focus = run_command_with_timeout(
            "adb",
            &["-s", &dev.serial, "shell", "dumpsys", "window", "displays"],
            None,
            None,
            Duration::from_secs(6),
            32 * 1024,
        )
        .map(|o| {
            o.stdout
                .lines()
                .filter(|l| l.contains("mCurrentFocus") || l.contains("mFocusedApp"))
                .take(4)
                .map(|l| l.trim().to_string())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

        json!({
            "connected": true,
            "serial": dev.serial,
            "model": dev.model,
            "transport": dev.transport,
            "battery": batt,
            "power": power,
            "foreground": focus
        })
    } else {
        json!({
            "connected": false,
            "note": "No physical ADB device online on LAN (wireless ADB may be asleep or off-LAN)."
        })
    };

    let (ha_entities, ha_notify) = ha_mobile_overview(config);

    let out = json!({
        "adb": adb_info,
        "home_assistant": {
            "mobile_app_registered": !ha_entities.is_empty() || !ha_notify.is_empty(),
            "mobile_entities": ha_entities,
            "mobile_notify_services": ha_notify
        },
        "muse_android_node": "Muse natively exposes connected Android phone nodes (e.g. S26 Ultra) directly inside Muse."
    });
    serde_json::to_string_pretty(&out).map_err(|e| e.to_string())
}

fn phone_list_files(args: &Value, config: &Config) -> Result<String, String> {
    let dir = req_str(args, "dir")?;
    if dir != "Download" && dir != "Documents" {
        return Err("dir must be 'Download' or 'Documents'".to_string());
    }
    let dev = find_target_adb_device(&config.adb_model)?
        .ok_or_else(|| "phone not connected via ADB on LAN".to_string())?;
    let target = format!("/sdcard/{dir}");
    let out = run_command_with_timeout(
        "adb",
        &["-s", &dev.serial, "shell", "ls", "-la", &target],
        None,
        None,
        Duration::from_secs(8),
        MAX_OUTPUT_BYTES,
    )?;
    if out.status_code != 0 {
        return Err(format!(
            "adb ls failed ({}): {}",
            out.status_code,
            out.stderr.trim()
        ));
    }

    let lines: Vec<&str> = out.stdout.lines().take(100).collect();
    let truncated = out.stdout.lines().count() > 100 || out.stdout_truncated;
    serde_json::to_string_pretty(&json!({
        "serial": dev.serial,
        "dir": target,
        "truncated": truncated,
        "entries": lines
    }))
    .map_err(|e| e.to_string())
}

pub(crate) fn send_phone_notification(
    config: &Config,
    title: &str,
    body: &str,
) -> Result<String, String> {
    phone_notify(&json!({ "title": title, "body": body }), config)
}

fn phone_notify(args: &Value, config: &Config) -> Result<String, String> {
    let title = req_str(args, "title")?.trim();
    let body = req_str(args, "body")?.trim();
    if title.is_empty() || title.chars().count() > 100 {
        return Err("title must be 1..=100 characters".to_string());
    }
    if body.is_empty() || body.chars().count() > 500 {
        return Err("body must be 1..=500 characters".to_string());
    }

    let (_, ha_notify) = ha_mobile_overview(config);
    if let Some(svc) = ha_notify.first() {
        let svc_name = svc.strip_prefix("notify.").unwrap_or(svc);
        let payload = json!({ "title": title, "message": body }).to_string();
        let (code, resp) = ha_http_request(
            config,
            "POST",
            &format!("/api/services/notify/{svc_name}"),
            Some(&payload),
        )?;
        if (200..300).contains(&code) {
            return Ok(format!("sent via Home Assistant ({svc})"));
        }
        return Err(redact_secrets(
            &format!("HA notify ({svc}) returned HTTP {code}: {resp}"),
            config,
        ));
    }

    let Some(topic) = config.ntfy_topic.as_deref() else {
        return Err(
            "no HA mobile_app notify service registered and NTFY_TOPIC is not configured"
                .to_string(),
        );
    };
    if !topic
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("invalid NTFY_TOPIC format".to_string());
    }

    // Pass URL via stdin (-K -) so topic is not exposed in process arguments,
    // and use --data-raw so '@'-prefixed bodies never read local files.
    let curl_cfg = format!("url = \"https://ntfy.sh/{topic}\"\n");
    let header_title = format!("Title: {}", title.replace(['\r', '\n'], " "));
    let curl_args = ntfy_curl_args(&header_title, body);
    let out = run_command_with_timeout(
        "curl",
        &curl_args,
        None,
        Some(curl_cfg.as_bytes()),
        Duration::from_secs(12),
        4096,
    )?;
    if out.status_code != 0 {
        return Err(redact_secrets(
            &format!(
                "ntfy.sh send failed ({}): {}",
                out.status_code,
                out.stderr.trim()
            ),
            config,
        ));
    }
    Ok("sent via ntfy.sh fallback (HA mobile_app not yet registered)".to_string())
}

fn ntfy_curl_args<'a>(header_title: &'a str, body: &'a str) -> [&'a str; 9] {
    [
        "-sS",
        "--max-time",
        "10",
        "-K",
        "-",
        "-H",
        header_title,
        "--data-raw",
        body,
    ]
}

fn validate_and_quote_phone_url(raw: &str) -> Result<String, String> {
    let url = raw.trim();
    let Some(rest) = url.strip_prefix("https://") else {
        return Err("url must start with https:// and be <= 1024 chars".to_string());
    };
    if url.len() > 1024 || rest.is_empty() || rest.starts_with('/') {
        return Err("url must start with https:// and be <= 1024 chars".to_string());
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("url must not contain whitespace or control characters".to_string());
    }
    if url.chars().any(|c| {
        matches!(
            c,
            '\'' | '"' | '`' | '$' | '\\' | ';' | '|' | '<' | '>' | '(' | ')' | '{' | '}'
        )
    }) {
        return Err("url contains disallowed shell metacharacters".to_string());
    }
    // `adb shell` joins arguments and passes them to `/system/bin/sh -c` on Android.
    // Single-quoting guarantees characters like `&` in query strings remain literal.
    Ok(format!("'{url}'"))
}

fn phone_open_url(args: &Value, config: &Config) -> Result<String, String> {
    if !config.allow_actions {
        return Err("action disabled (Phase 1)".to_string());
    }
    let quoted_url = validate_and_quote_phone_url(req_str(args, "url")?)?;

    let dev = find_target_adb_device(&config.adb_model)?
        .ok_or_else(|| "phone not connected via ADB on LAN".to_string())?;
    let out = run_command_with_timeout(
        "adb",
        &[
            "-s",
            &dev.serial,
            "shell",
            "am",
            "start",
            "-a",
            "android.intent.action.VIEW",
            "-d",
            &quoted_url,
        ],
        None,
        None,
        Duration::from_secs(8),
        4096,
    )?;
    if out.status_code != 0 {
        return Err(format!(
            "adb am start failed ({}): {}",
            out.status_code,
            out.stderr.trim()
        ));
    }
    Ok("URL opened on phone".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        env::temp_dir().join(format!("{prefix}-{uniq}-{seq}"))
    }

    fn dummy_config(allow_actions: bool) -> Config {
        Config {
            token: "secret".to_string(),
            allow_actions,
            audit_log_path: PathBuf::from("/tmp/pc-bridge-test-audit.jsonl"),
            hub_root: PathBuf::from("/tmp/pc-bridge-hub-test"),
            dsh_models_file: PathBuf::from("/tmp/pc-bridge-tools-test-dsh-models.json"),
            dsh_model_health_file: PathBuf::from("/tmp/pc-bridge-tools-test-dsh-model-health.json"),
            ..Config::test_default()
        }
    }

    #[test]
    fn test_phase1_excludes_and_blocks_open_url() {
        let tools = tool_definitions(ToolPolicy {
            allow_actions: false,
            danger_full_access: DangerFullAccessPolicy::Disabled,
            allow_agy_auto: false,
        });
        assert_eq!(tools.len(), 14);
        assert!(tools.iter().any(|t| t["name"] == "hub.claim_list"));
        assert!(tools.iter().all(|t| t["name"] != "hub.claim_acquire"));
        assert!(tools.iter().all(|t| t["name"] != "hub.claim_renew"));
        assert!(tools.iter().all(|t| t["name"] != "hub.claim_release"));
        assert!(tools.iter().all(|t| t["name"] != "phone.open_url"));
        assert!(tools.iter().all(|t| t["name"] != "hub.log_event"));
        assert!(tools.iter().all(|t| t["name"] != "hub.memory_upsert"));
        assert!(tools.iter().all(|t| t["name"] != "pc.dsh_run_start"));
        assert!(tools.iter().all(|t| t["name"] != "pc.dsh_run_status"));
        assert!(tools.iter().all(|t| t["name"] != "pc.dsh_run_cancel"));

        let action_tools = tool_definitions(ToolPolicy {
            allow_actions: true,
            danger_full_access: DangerFullAccessPolicy::Disabled,
            allow_agy_auto: false,
        });
        assert!(action_tools.iter().any(|t| t["name"] == "pc.dsh_run_start"));
        assert!(
            action_tools
                .iter()
                .any(|t| t["name"] == "pc.dsh_run_status")
        );
        assert!(
            action_tools
                .iter()
                .any(|t| t["name"] == "pc.dsh_run_cancel")
        );

        let cfg = dummy_config(false);
        let err = call_tool(
            "phone.open_url",
            &json!({ "url": "https://example.com" }),
            &cfg,
        )
        .unwrap_err();
        assert!(err.contains("action disabled (Phase 1)"));

        let err = call_tool(
            "hub.log_event",
            &json!({
                "harness": "dsh",
                "repo": "example/agent-hub",
                "action": "collect",
                "status": "ok",
                "summary": "test"
            }),
            &cfg,
        )
        .unwrap_err();
        assert!(err.contains("action disabled (Phase 1)"));

        let err =
            call_tool("pc.dsh_run_start", &json!({ "prompt": "echo hello" }), &cfg).unwrap_err();
        assert!(err.contains("action disabled (Phase 1)"));

        let err = call_tool("pc.dsh_run_status", &json!({}), &cfg).unwrap_err();
        assert!(err.contains("action disabled (Phase 1)"));

        let err =
            call_tool("pc.dsh_run_cancel", &json!({ "job_id": "dsh-1-1" }), &cfg).unwrap_err();
        assert!(err.contains("action disabled (Phase 1)"));
    }

    #[test]
    fn test_dsh_run_start_permission_mode_enum_reflects_danger_flag() {
        fn permission_modes(allow_danger_full_access: bool) -> Vec<String> {
            let tools = tool_definitions(ToolPolicy {
                allow_actions: true,
                danger_full_access: DangerFullAccessPolicy::from_allowed(allow_danger_full_access),
                allow_agy_auto: false,
            });
            let tool = tools
                .iter()
                .find(|t| t["name"] == "pc.dsh_run_start")
                .expect("pc.dsh_run_start present when actions enabled");
            tool["inputSchema"]["properties"]["permission_mode"]["enum"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        }

        assert_eq!(
            permission_modes(false),
            vec!["read-only".to_string(), "workspace-write".to_string()]
        );
        assert_eq!(
            permission_modes(true),
            vec![
                "read-only".to_string(),
                "workspace-write".to_string(),
                "danger-full-access".to_string()
            ]
        );
    }

    #[test]
    fn test_normalize_model_name() {
        assert_eq!(normalize_model_name("TEST-MODEL"), "test_model");
        assert_eq!(normalize_model_name("TEST_MODEL"), "test_model");
    }

    #[test]
    fn test_parse_ha_host_port() {
        assert_eq!(
            parse_ha_host_port("http://127.0.0.1:8123").unwrap(),
            ("127.0.0.1".to_string(), 8123)
        );
        assert_eq!(
            parse_ha_host_port("http://localhost/api").unwrap(),
            ("localhost".to_string(), 80)
        );
        assert!(parse_ha_host_port("https://127.0.0.1:8123").is_err());
        assert!(parse_ha_host_port("http://:8123").is_err());
        assert!(parse_ha_host_port("http://127.0.0.1:0").is_err());
        assert!(parse_ha_host_port("http://127.0.0.1:abc").is_err());
    }

    #[test]
    fn test_validate_ha_token() {
        assert_eq!(
            validate_ha_token("  eyJhbGciOiJIUzI1NiJ9.abc.def\n").unwrap(),
            "eyJhbGciOiJIUzI1NiJ9.abc.def"
        );
        assert!(validate_ha_token("").is_err());
        assert!(validate_ha_token("   \n\t ").is_err());
        assert!(validate_ha_token("abc\r\nX-Injected: 1").is_err());
        assert!(validate_ha_token("abc\ndef").is_err());
        assert!(validate_ha_token("abc\0def").is_err());
    }

    #[test]
    fn test_pc_system_status_includes_bridge_observability() {
        let raw = pc_system_status().unwrap();
        let val: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(val["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(val["git_sha"], env!("PC_BRIDGE_GIT_SHA"));
        assert!(val["bridge_uptime_secs"].is_u64());
        assert!(val["running_dsh_jobs"].is_u64());
        assert!(val["active_connections"].is_u64());
        assert!(val["auth_failures"].is_u64());
        assert!(val["audit_log_failures"].is_u64());
    }

    #[test]
    fn test_pc_list_dir_filters_sensitive_and_escape_symlinks() {
        let base = unique_temp_dir("pc-bridge-listdir");
        let allowed = base.join("allowed");
        let outside = base.join("outside");
        fs::create_dir_all(allowed.join("subdir")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(allowed.join("readme.md"), "ok").unwrap();
        fs::write(allowed.join(".env"), "K=V").unwrap();
        fs::write(outside.join("secret.txt"), "nope").unwrap();
        symlink(allowed.join("readme.md"), allowed.join("safe-link")).unwrap();
        symlink(outside.join("secret.txt"), allowed.join("escape-link")).unwrap();
        symlink(allowed.join(".env"), allowed.join("env-link")).unwrap();

        let mut cfg = dummy_config(false);
        cfg.allowed_roots = vec![fs::canonicalize(&allowed).unwrap()];

        let raw = pc_list_dir(&json!({ "path": allowed.to_string_lossy() }), &cfg).unwrap();
        let val: Value = serde_json::from_str(&raw).unwrap();
        let entries = val["entries"].as_array().unwrap();
        let names: Vec<&str> = entries.iter().filter_map(|e| e["name"].as_str()).collect();
        assert!(names.contains(&"readme.md"));
        assert!(names.contains(&"subdir"));
        assert!(names.contains(&"safe-link"));
        assert!(!names.contains(&".env"));
        assert!(!names.contains(&"escape-link"));
        assert!(!names.contains(&"env-link"));

        let link_entry = entries.iter().find(|e| e["name"] == "safe-link").unwrap();
        assert_eq!(link_entry["type"], "symlink");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_pc_read_file_slices_utf8_and_blocks_binary() {
        let base = unique_temp_dir("pc-bridge-readfile");
        fs::create_dir_all(&base).unwrap();
        let text_path = base.join("notes.txt");
        let bin_path = base.join("bin.dat");
        fs::write(&text_path, "一行目\n二行目\n三行目\n").unwrap();
        fs::write(&bin_path, [0u8, 1, 2, 3]).unwrap();

        let mut cfg = dummy_config(false);
        cfg.allowed_roots = vec![fs::canonicalize(&base).unwrap()];

        let raw = pc_read_file(
            &json!({ "path": text_path.to_string_lossy(), "start_line": 2, "end_line": 3 }),
            &cfg,
        )
        .unwrap();
        let val: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(val["total_lines"], 3);
        assert_eq!(val["content"], "2: 二行目\n3: 三行目\n");

        let err = pc_read_file(&json!({ "path": bin_path.to_string_lossy() }), &cfg).unwrap_err();
        assert!(err.contains("binary"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_phone_open_url_validation() {
        let cfg = dummy_config(true);
        assert!(phone_open_url(&json!({ "url": "http://example.com" }), &cfg).is_err());
        assert!(phone_open_url(&json!({ "url": "https://example.com/a b" }), &cfg).is_err());
        assert!(phone_open_url(&json!({ "url": "https://example.com/\n" }), &cfg).is_err());
        assert!(validate_and_quote_phone_url("https://").is_err());
        assert!(validate_and_quote_phone_url("https:///only-path").is_err());
        for bad in [
            "https://example.com/;id",
            "https://example.com/$(whoami)",
            "https://example.com/`id`",
            "https://example.com/|cat",
            "https://example.com/'injected'",
            "https://example.com/\"quoted\"",
            "https://example.com/>/sdcard/x",
        ] {
            assert!(
                validate_and_quote_phone_url(bad).is_err(),
                "expected rejection for {bad}"
            );
        }
        assert_eq!(
            validate_and_quote_phone_url("https://example.com/search?a=1&b=2#top").unwrap(),
            "'https://example.com/search?a=1&b=2#top'"
        );
    }

    #[test]
    fn test_ntfy_curl_args_uses_data_raw_for_at_prefix() {
        let args = ntfy_curl_args("Title: alert", "@/etc/passwd");
        assert!(args.contains(&"--data-raw"));
        assert!(!args.contains(&"--data-binary"));
        assert_eq!(args.last(), Some(&"@/etc/passwd"));
    }

    #[test]
    fn test_dsh_ask_enforces_allowed_roots_and_passes_prompt_on_stdin() {
        assert_eq!(dsh_ask_args().last(), Some(&"-"));
        let base = unique_temp_dir("pc-bridge-dsh-ask-roots");
        fs::create_dir_all(&base).unwrap();
        let mut cfg = dummy_config(false);
        cfg.allowed_roots = vec![fs::canonicalize(&base).unwrap()];
        let err = pc_dsh_ask(&json!({ "prompt": "--help" }), &cfg).unwrap_err();
        assert!(
            err.contains("outside allowed roots"),
            "unexpected error: {err}"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_dsh_ask_rejects_disallowed_model() {
        let base = unique_temp_dir("pc-bridge-dsh-ask-model");
        fs::create_dir_all(&base).unwrap();
        let mut cfg = dummy_config(false);
        cfg.allowed_roots = vec![fs::canonicalize(&base).unwrap()];
        let err = pc_dsh_ask(
            &json!({
                "prompt": "hello",
                "cwd": base.display().to_string(),
                "model": "opencode-go/hy4-flash"
            }),
            &cfg,
        )
        .unwrap_err();
        assert!(err.contains("not in DSH catalog"), "got {err}");
        let _ = fs::remove_dir_all(&base);
    }
}
