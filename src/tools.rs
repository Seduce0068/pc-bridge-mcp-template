mod atomic_install;
pub mod dsbot;
mod git_sanitize;
mod pc;
mod phone;
mod sync_unit;

#[cfg(test)]
mod tests;

pub(crate) use phone::send_phone_notification;

use crate::dsh_jobs::PermissionMode;
use crate::security::{Config, DangerFullAccessPolicy, ToolPolicy};
use pc::*;
use phone::*;
use serde_json::{Value, json};
use std::time::Duration;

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
            "description": "List entries in a readable directory (inside PC_BRIDGE_ALLOWED_ROOTS, or any non-sensitive path when PC_BRIDGE_ALLOW_WIDE_READ=true; omits sensitive paths). Omit path to list allowed roots.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Directory path (inside allowed roots, or any non-sensitive path when wide read is enabled; optional)" },
                    "max_entries": { "type": "integer", "minimum": 1, "maximum": 300, "default": 100 }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "pc.read_file",
            "description": "Read a UTF-8 text file slice (up to 64KB) inside PC_BRIDGE_ALLOWED_ROOTS (or any non-sensitive path when PC_BRIDGE_ALLOW_WIDE_READ=true). Sensitive files and binaries are blocked.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "File path (inside allowed roots, or any non-sensitive path when wide read is enabled)" },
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
            "description": "Show git status --short --branch and last 5 commits for a repository inside PC_BRIDGE_ALLOWED_ROOTS (or any non-sensitive path when PC_BRIDGE_ALLOW_WIDE_READ=true).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo_path": { "type": "string", "description": "Git repository path (inside allowed roots, or any non-sensitive path when wide read is enabled)" }
                },
                "required": ["repo_path"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "pc.git_diff",
            "description": "Show git diff --stat and diff (capped at 64KB) for a repository inside PC_BRIDGE_ALLOWED_ROOTS (or any non-sensitive path when PC_BRIDGE_ALLOW_WIDE_READ=true).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo_path": { "type": "string", "description": "Git repository path (inside allowed roots, or any non-sensitive path when wide read is enabled)" },
                    "staged": { "type": "boolean", "default": false }
                },
                "required": ["repo_path"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "pc.run_readonly_cmd",
            "description": "Run an allowlisted read-only diagnostic command without a shell (systemctl --user, journalctl --user, readlink, ls, stat, sha256sum, ss, ps, df, free, curl http://127.0.0.1).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "program": {
                        "type": "string",
                        "enum": ["systemctl", "journalctl", "readlink", "ls", "stat", "sha256sum", "ss", "ps", "df", "free", "curl"]
                    },
                    "args": {
                        "type": "array",
                        "items": { "type": "string" },
                        "maxItems": 16
                    },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 15, "default": 10 }
                },
                "required": ["program"],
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
            "name": "pc.quota_status",
            "description": "Return unified read-only quota status combining cached `agy usage` (120s TTL, 15s refresh throttle, stderr omitted) and `pc.dsh_models` health state.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "refresh": {
                        "type": "boolean",
                        "default": false,
                        "description": "Bypass TTL cache if at least 15s have elapsed since the last live agy usage fetch"
                    }
                },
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
                    "include_completed": { "type": "boolean", "default": true },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 256, "default": 100, "description": "Max entries returned per list (active and completed)" }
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
                    "idempotency_key": { "type": "string", "maxLength": 128, "description": "Optional idempotency key scoped to (resource_key, idempotency_key); returns already_completed if found in the latest 100 completed history entries" },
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
            "description": "Release an active lease and record its completion or aborted tombstone (with releaser audit on force=true) in the bounded history (max 100).",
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
            "description": "Start an asynchronous local DSH headless job (gated by PC_BRIDGE_ALLOW_ACTIONS) to avoid HTTP proxy timeouts. Non-orchestrator threads should pass 2-lane notify_route_lanes ([\"<TAG>\", \"<TAG>-L2\"]) with mutually exclusive email_based triggers; orchestrator/cron callers using the default route should pass allow_default_route: true.",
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
                    "timeout_secs": { "type": "integer", "minimum": 0, "default": 0, "description": "Timeout in seconds (0 = unlimited; when omitted, defaults to PC_BRIDGE_MAX_DSH_TIMEOUT_SECS if positive or 0/unlimited otherwise; positive values 1..29 clamp to 30 and are capped by PC_BRIDGE_MAX_DSH_TIMEOUT_SECS when positive)" },
                    "add_dirs": {
                        "type": "array",
                        "items": { "type": "string" },
                        "maxItems": 4,
                        "description": "Optional extra writable directories inside allowed roots (--add-dir)"
                    },
                    "notify_route": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 24,
                        "description": "Optional ASCII route tag ([A-Z0-9_-], normalized to uppercase) appended as [ROUTE:<TAG>] to the [DSH-DONE] email subject for thread-specific routing (mutually exclusive with notify_route_lanes and allow_default_route: true; prefer 2-lane notify_route_lanes for repeated delegations within 15 min)"
                    },
                    "notify_route_lanes": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1, "maxLength": 24 },
                        "minItems": 1,
                        "maxItems": 4,
                        "description": "Recommended 2-lane list of 1..=4 ASCII route tags (e.g. [\"<TAG>\", \"<TAG>-L2\"], [A-Z0-9_-], normalized to uppercase, deduplicated) for per-thread LRF cooldown avoidance; register mutually exclusive email_based triggers with L1 excluding -subject:\"[ROUTE:<TAG>-L2]\" and end_time (mutually exclusive with notify_route and allow_default_route: true)"
                    },
                    "allow_default_route": {
                        "type": "boolean",
                        "default": false,
                        "description": "Set true ONLY for orchestrator/cron callers intentionally using the default unrouted [DSH-DONE] route (bypasses PC_BRIDGE_REQUIRE_NOTIFY_ROUTE warn/enforce; mutually exclusive with notify_route and notify_route_lanes)"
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
            "name": "pc.atomic_install_binary",
            "description": "Atomically back up and replace an allowlisted binary in ~/.local/bin/<name> from a regular file inside PC_BRIDGE_ALLOWED_ROOTS (gated by PC_BRIDGE_ALLOW_ACTIONS, O_NOFOLLOW, optional sha256 check).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "src": { "type": "string", "description": "Source regular file inside PC_BRIDGE_ALLOWED_ROOTS" },
                    "name": { "type": "string", "description": "Allowlisted destination binary name under ~/.local/bin/" },
                    "expected_sha256": { "type": "string", "description": "Optional expected 64-char hex SHA-256 digest" }
                },
                "required": ["src", "name"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
        }));
        tools.push(json!({
            "name": "pc.trigger_sync_unit",
            "description": "Trigger an allowlisted systemd --user .service unit with --no-block (gated by PC_BRIDGE_ALLOW_ACTIONS, fail-closed allowlist, in-process mutex + cooldown, active-state deduplication).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "unit": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128,
                        "description": "Allowlisted systemd --user .service unit name (e.g. 'all-repos-notebook.service')"
                    }
                },
                "required": ["unit"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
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
                "description": "Start a single-shot asynchronous local agy -p job (gated by PC_BRIDGE_ALLOW_ACTIONS and PC_BRIDGE_ALLOW_AGY_AUTO; configurable concurrency limit, default 10). Non-orchestrator threads should pass 2-lane notify_route_lanes ([\"<TAG>\", \"<TAG>-L2\"]) with mutually exclusive email_based triggers; orchestrator/cron callers using the default route should pass allow_default_route: true.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "prompt": { "type": "string", "minLength": 1, "maxLength": 8000 },
                        "cwd": { "type": "string", "description": "Optional working directory inside allowed roots (defaults to /tmp only when /tmp is inside PC_BRIDGE_ALLOWED_ROOTS; otherwise required)" },
                        "model": {
                            "type": "string",
                            "default": crate::dsh_jobs::DEFAULT_AGY_MODEL,
                            "description": "Allowed model ID: gemini-4-neon-{low,medium,high,xhigh} (default gemini-4-neon-medium), gemini-4-carbon-{low,medium,high,xhigh}, claude-opus-5-5-high, or claude-sonnet-5-5-*"
                        },
                        "timeout_secs": { "type": "integer", "minimum": 0, "default": 0, "description": "Timeout in seconds (0 = unlimited; when omitted, defaults to PC_BRIDGE_MAX_DSH_TIMEOUT_SECS if positive or 0/unlimited otherwise; positive values 1..29 clamp to 30 and are capped by PC_BRIDGE_MAX_DSH_TIMEOUT_SECS when positive)" },
                        "notify_route": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": 24,
                            "description": "Optional ASCII route tag ([A-Z0-9_-], normalized to uppercase) appended as [ROUTE:<TAG>] to the [DSH-DONE] email subject for thread-specific routing (mutually exclusive with notify_route_lanes and allow_default_route: true; prefer 2-lane notify_route_lanes for repeated delegations within 15 min)"
                        },
                        "notify_route_lanes": {
                            "type": "array",
                            "items": { "type": "string", "minLength": 1, "maxLength": 24 },
                            "minItems": 1,
                            "maxItems": 4,
                            "description": "Recommended 2-lane list of 1..=4 ASCII route tags (e.g. [\"<TAG>\", \"<TAG>-L2\"], [A-Z0-9_-], normalized to uppercase, deduplicated) for per-thread LRF cooldown avoidance; register mutually exclusive email_based triggers with L1 excluding -subject:\"[ROUTE:<TAG>-L2]\" and end_time (mutually exclusive with notify_route and allow_default_route: true)"
                        },
                        "allow_default_route": {
                            "type": "boolean",
                            "default": false,
                            "description": "Set true ONLY for orchestrator/cron callers intentionally using the default unrouted [DSH-DONE] route (bypasses PC_BRIDGE_REQUIRE_NOTIFY_ROUTE warn/enforce; mutually exclusive with notify_route and notify_route_lanes)"
                        }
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
        if policy.allow_dsbot_auto {
            tools.push(json!({
                "name": "pc.dsbot_run_start",
                "description": "Delegate a message or task to an allowlisted DS Bot target (bot or group) via loopback Local API (127.0.0.1; gated by PC_BRIDGE_ALLOW_ACTIONS and PC_BRIDGE_ALLOW_DSBOT_AUTO; vault-keeper forbidden).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_type": { "type": "string", "enum": ["bot", "group"] },
                        "target": { "type": "string", "minLength": 1, "maxLength": 64, "description": "Allowlisted Bot name (e.g. local-builder, hub-librarian) or Group name (e.g. dev-office); vault-keeper is unconditionally forbidden" },
                        "text": { "type": "string", "minLength": 1, "maxLength": 16000 },
                        "mode": { "type": "string", "enum": ["chat", "task"], "default": "chat", "description": "Only applies when target_type is 'bot' (DS Bot v0.4.15+ retired 'task' in favor of 'chat')" },
                        "title": { "type": "string", "minLength": 1, "maxLength": 120, "description": "Optional task title when target_type is 'bot'" },
                        "mentions": { "type": "array", "items": { "type": "string", "minLength": 1, "maxLength": 64 }, "description": "Optional allowlisted Bot names to mention when target_type is 'group'" },
                        "idempotency_key": { "type": "string", "minLength": 1, "maxLength": 128 },
                        "notify_route": { "type": "string", "minLength": 1, "maxLength": 24, "description": "Optional ASCII route tag ([A-Z0-9_-]) appended as a pc-done-notify routing instruction for thread-scoped completion notification" }
                    },
                    "required": ["target_type", "target", "text"],
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": false, "destructiveHint": true, "openWorldHint": true }
            }));
            tools.push(json!({
                "name": "pc.dsbot_run_status",
                "description": "Check status of a DS Bot Local API run by run_id, or list recent runs if run_id is omitted.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "run_id": { "type": "string", "minLength": 1, "maxLength": 128 }
                    },
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
            }));
            tools.push(json!({
                "name": "pc.dsbot_run_cancel",
                "description": "Cancel a running DS Bot Local API run by run_id.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "run_id": { "type": "string", "minLength": 1, "maxLength": 128 }
                    },
                    "required": ["run_id"],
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
        "pc.run_readonly_cmd" => pc_run_readonly_cmd(args, config),
        "pc.atomic_install_binary" => pc_atomic_install_binary(args, config),
        "pc.trigger_sync_unit" => sync_unit::pc_trigger_sync_unit(args, config),
        "pc.dsh_models" => pc_dsh_models(config),
        "pc.quota_status" => crate::quota::quota_status(args, config),
        "pc.dsh_ask" => pc_dsh_ask(args, config),
        "pc.dsh_run_start" => crate::dsh_jobs::dsh_run_start(args, config),
        "pc.dsh_run_status" => crate::dsh_jobs::dsh_run_status(args, config),
        "pc.dsh_run_cancel" => crate::dsh_jobs::dsh_run_cancel(args, config),
        "pc.agy_run_start" => crate::dsh_jobs::agy_run_start(args, config),
        "pc.agy_run_status" => crate::dsh_jobs::agy_run_status(args, config),
        "pc.agy_run_cancel" => crate::dsh_jobs::agy_run_cancel(args, config),
        "pc.dsbot_run_start" => dsbot::pc_dsbot_run_start(args, config),
        "pc.dsbot_run_status" => dsbot::pc_dsbot_run_status(args, config),
        "pc.dsbot_run_cancel" => dsbot::pc_dsbot_run_cancel(args, config),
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
