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
const NOTIFY_ROUTE_PATTERN: &str = "^[A-Za-z0-9_-]{1,24}$";
const RESOURCE_KEY_PATTERN: &str = "^[a-z0-9][a-z0-9:._/#-]{0,127}$";
const SHA_PATTERN: &str = "^[0-9a-fA-F]{7,40}$";
const SHA256_PATTERN: &str = "^[0-9a-fA-F]{64}$";
const JOB_ID_PATTERN: &str = "^[A-Za-z0-9._-]{1,64}$";
const RUN_ID_PATTERN: &str = "^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$";
const RFC3339_PATTERN: &str =
    "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(Z|[+-][0-9]{2}:[0-9]{2})$";
const HTTPS_URL_PATTERN: &str = "^https://\\S+$";
const NOTIFY_ROUTE_DESC: &str = "Optional ASCII route tag appended as [ROUTE:<TAG>] to email subject; excludes notify_route_lanes and allow_default_route=true.";
const NOTIFY_ROUTE_LANES_DESC: &str = "2-lane tags [\"<TAG>\", \"<TAG>-L2\"] (LRF cooldown); mutually exclusive email_based triggers with end_time; L1 excludes -subject:\"[ROUTE:<TAG>-L2]\"; excludes notify_route/allow_default_route.";
const ALLOW_DEFAULT_ROUTE_DESC: &str = "Set true ONLY for orchestrator/cron unrouted [DSH-DONE] default route (bypasses PC_BRIDGE_REQUIRE_NOTIFY_ROUTE warn/enforce); excludes notify_route/notify_route_lanes.";
const TIMEOUT_SECS_DESC: &str = "Timeout secs (0=unlimited; default PC_BRIDGE_MAX_DSH_TIMEOUT_SECS; 1..29 clamp to 30 and cap).";
const CWD_DESC: &str =
    "Optional cwd under allowed roots (default /tmp iff allowed; else required).";
const DSBOT_NOTIFY_ROUTE_DESC: &str =
    "Optional ASCII route tag for thread-scoped completion notification.";

fn notify_route_property(description: &str) -> Value {
    json!({
        "type": "string",
        "minLength": 1,
        "maxLength": 24,
        "pattern": NOTIFY_ROUTE_PATTERN,
        "description": description
    })
}

fn notify_route_lanes_property() -> Value {
    json!({
        "type": "array",
        "items": {
            "type": "string",
            "minLength": 1,
            "maxLength": 24,
            "pattern": NOTIFY_ROUTE_PATTERN
        },
        "minItems": 1,
        "maxItems": 4,
        "uniqueItems": true,
        "description": NOTIFY_ROUTE_LANES_DESC
    })
}

fn allow_default_route_property() -> Value {
    json!({
        "type": "boolean",
        "default": false,
        "description": ALLOW_DEFAULT_ROUTE_DESC
    })
}

fn timeout_secs_property() -> Value {
    json!({
        "type": "integer",
        "minimum": 0,
        "default": 0,
        "description": TIMEOUT_SECS_DESC
    })
}

fn cwd_property() -> Value {
    json!({
        "type": "string",
        "description": CWD_DESC
    })
}

fn job_id_property() -> Value {
    json!({
        "type": "string",
        "minLength": 1,
        "maxLength": 64,
        "pattern": JOB_ID_PATTERN
    })
}

fn run_id_property() -> Value {
    json!({
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        "pattern": RUN_ID_PATTERN
    })
}

fn allowlisted_string_property(
    description: &str,
    min_length: usize,
    max_length: usize,
    allowed: &[String],
) -> Value {
    let mut property = json!({
        "type": "string",
        "minLength": min_length,
        "maxLength": max_length,
        "description": description
    });
    let mut unique = Vec::new();
    for value in allowed {
        if !unique.iter().any(|existing| existing == value) {
            unique.push(value.clone());
        }
    }
    if !unique.is_empty() {
        property["enum"] = json!(unique);
    }
    property
}

fn dsbot_target_allowlist(config: &Config) -> Vec<String> {
    let mut targets = Vec::new();
    for target in config
        .dsbot_bot_allowlist
        .iter()
        .chain(config.dsbot_group_allowlist.iter())
    {
        if !dsbot::is_forbidden_dsbot_target(target) && !targets.iter().any(|v| v == target) {
            targets.push(target.clone());
        }
    }
    if !dsbot::local_builder_pool_candidates(config).is_empty()
        && !targets
            .iter()
            .any(|v| v == dsbot::DSBOT_LOCAL_BUILDER_AUTO_TARGET)
    {
        targets.push(dsbot::DSBOT_LOCAL_BUILDER_AUTO_TARGET.to_string());
    }
    targets
}

pub fn tool_definitions(policy: ToolPolicy, config: &Config) -> Vec<Value> {
    let sync_unit_prop = allowlisted_string_property(
        "Allowlisted .service unit name.",
        1,
        128,
        &config.sync_unit_allowlist,
    );
    let atomic_name_prop = allowlisted_string_property(
        "Allowlisted destination binary under ~/.local/bin/.",
        1,
        64,
        &config.atomic_install_allowlist,
    );
    let dsbot_targets = dsbot_target_allowlist(config);
    let dsbot_target_prop = allowlisted_string_property(
        "Allowlisted Bot or Group name (vault-keeper forbidden).",
        1,
        64,
        &dsbot_targets,
    );
    let mut tools = vec![
        json!({
            "name": "pc.system_status",
            "description": "Kubuntu PC uptime, load, memory, disk, and service statuses.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "pc.list_dir",
            "description": "List entries in allowed roots (or non-sensitive wide-read paths; sensitive omitted). Omit path to list roots.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Optional directory path (allowed roots or non-sensitive wide-read path)." },
                    "max_entries": { "type": "integer", "minimum": 1, "maximum": 300, "default": 100 }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "pc.read_file",
            "description": "Read UTF-8 slice (<=64KB) in allowed roots (or wide-read non-sensitive paths); blocks sensitive files/binaries.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "File path (allowed roots or non-sensitive wide-read path)." },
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
            "description": "Show git status --short --branch and last 5 commits in allowed roots (or wide-read non-sensitive paths).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo_path": { "type": "string", "description": "Git repository path (allowed roots or non-sensitive wide-read path)." }
                },
                "required": ["repo_path"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "pc.git_diff",
            "description": "Show git diff --stat and diff (<=64KB) in allowed roots (or wide-read non-sensitive paths).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo_path": { "type": "string", "description": "Git repository path (allowed roots or non-sensitive wide-read path)." },
                    "staged": { "type": "boolean", "default": false }
                },
                "required": ["repo_path"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "pc.run_readonly_cmd",
            "description": "Run an allowlisted read-only diagnostic command without a shell (enum lists allowed programs).",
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
            "description": "List allowed DSH models with enabled flags, pricing, and quota cooldown/recovery state.",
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
            "description": "Read-only quota from cached `agy usage` (120s TTL, 15s refresh) + pc.dsh_models health.",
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
                        "description": "Bypass TTL cache if >=15s since the last live agy usage fetch."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "pc.dsh_ask",
            "description": "Delegate a read-only question to local DSH headless.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "prompt": { "type": "string", "minLength": 1, "maxLength": 4000, "description": "Read-only prompt (max 4000 chars)." },
                    "cwd": cwd_property(),
                    "model": {
                        "type": "string",
                        "description": "Allowlisted provider/model (default opencode-go/deepseek-v4.1-flash); e.g. opencode-go/hy4-flash, console-openrouter/google/gemma-4-31b-it:free."
                    }
                },
                "required": ["prompt"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "pc.notify",
            "description": "Desktop notification via notify-send.",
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
            "description": "Android battery/display/foreground app via ADB + HA Companion/Muse status.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "phone.list_files",
            "description": "List phone Download/Documents files via ADB (LAN).",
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
            "description": "Notify phone via Home Assistant mobile_app or ntfy.sh.",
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
            "description": "Read agent-hub state/current.json, context.md, and ledger entries.",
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
            "description": "Search agent-hub memory Markdown (secret lines skipped).",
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
            "description": "List active leases and recent completed idempotency records.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "prefix": { "type": "string", "maxLength": 128, "description": "Optional resource_key prefix filter (e.g. 'issue:agents#')." },
                    "include_completed": { "type": "boolean", "default": true },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 256, "default": 100, "description": "Max entries per list (active and completed)." }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        }),
    ];

    if policy.allow_actions {
        tools.push(json!({
            "name": "hub.log_event",
            "description": "Append one event to the Tier 1 agent-hub ledger (rejects secrets/PII/absolute paths).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ts": { "type": "string", "pattern": RFC3339_PATTERN, "description": "Optional RFC 3339 timestamp with Z or ±HH:MM offset (default now)." },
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
            "description": "Acquire/re-enter a TTL lease to prevent duplicate work across harnesses.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "resource_key": { "type": "string", "minLength": 1, "maxLength": 128, "pattern": RESOURCE_KEY_PATTERN, "description": "Unique resource key (e.g. 'issue:agents#42', 'prompt:lock-design')." },
                    "holder": { "type": "string", "minLength": 1, "maxLength": 80, "description": "Harness/session ID (e.g. 'gemini:s1', 'dsh:job-1')." },
                    "ttl_secs": { "type": "integer", "minimum": 60, "maximum": 14400, "default": 2700 },
                    "idempotency_key": { "type": "string", "maxLength": 128, "description": "Optional key scoped to (resource_key, idempotency_key); returns already_completed from last 100 entries." },
                    "base_sha": { "type": "string", "minLength": 7, "maxLength": 40, "pattern": SHA_PATTERN },
                    "worktree": { "type": "string", "maxLength": 120, "description": "Optional relative worktree label (no absolute paths)." },
                    "ref": { "type": "string", "maxLength": 500, "description": "Optional related PR/Issue URL." }
                },
                "required": ["resource_key", "holder"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
        }));
        tools.push(json!({
            "name": "hub.claim_renew",
            "description": "Extend the TTL of an active lease for the same holder.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "resource_key": { "type": "string", "minLength": 1, "maxLength": 128, "pattern": RESOURCE_KEY_PATTERN },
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
            "description": "Release an active lease and record completion/aborted tombstone (max 100; force=true audits releaser).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "resource_key": { "type": "string", "minLength": 1, "maxLength": 128, "pattern": RESOURCE_KEY_PATTERN },
                    "holder": { "type": "string", "minLength": 1, "maxLength": 80 },
                    "outcome": { "type": "string", "enum": ["completed", "aborted"], "default": "completed" },
                    "result_ref": { "type": "string", "maxLength": 500 },
                    "result_sha": { "type": "string", "minLength": 7, "maxLength": 40, "pattern": SHA_PATTERN },
                    "force": { "type": "boolean", "default": false }
                },
                "required": ["resource_key", "holder"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
        }));
        tools.push(json!({
            "name": "hub.memory_upsert",
            "description": "Create/replace a Tier 1 agent-hub memory file (rejects secrets/PII/absolute paths).",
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
            "description": "Open an https URL on phone via ADB VIEW intent (Phase 2).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string", "maxLength": 1024, "pattern": HTTPS_URL_PATTERN }
                },
                "required": ["url"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": true }
        }));
        tools.push(json!({
            "name": "pc.dsh_run_start",
            "description": "Start async local DSH headless job (PC_BRIDGE_ALLOW_ACTIONS). Non-orchestrator: 2-lane notify_route_lanes; orchestrator/cron: allow_default_route: true.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "prompt": { "type": "string", "minLength": 1, "maxLength": 8000 },
                    "cwd": cwd_property(),
                    "model": {
                        "type": "string",
                        "description": "Allowlisted provider/model (default opencode-go/deepseek-v4.1-flash); e.g. opencode-go/hy4-flash, console-openrouter/google/gemma-4-31b-it:free."
                    },
                    "permission_mode": {
                        "type": "string",
                        "enum": permission_mode_enum(policy.danger_full_access),
                        "default": PermissionMode::DEFAULT.as_str()
                    },
                    "timeout_secs": timeout_secs_property(),
                    "add_dirs": {
                        "type": "array",
                        "items": { "type": "string" },
                        "maxItems": 4,
                        "description": "Optional extra writable dirs inside allowed roots."
                    },
                    "notify_route": notify_route_property(NOTIFY_ROUTE_DESC),
                    "notify_route_lanes": notify_route_lanes_property(),
                    "allow_default_route": allow_default_route_property(),
                    "hop_count": { "type": "integer", "minimum": 0, "maximum": 3, "default": 0 },
                    "salvage_mode": { "type": "string", "enum": ["inspect", "wip_branch", "clean"], "default": "inspect" }
                },
                "required": ["prompt"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "openWorldHint": true }
        }));
        tools.push(json!({
            "name": "pc.dsh_run_status",
            "description": "Check DSH job status/tail by job_id, or list recent jobs.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": job_id_property(),
                    "tail_bytes": { "type": "integer", "minimum": 256, "maximum": 65536, "default": 16384 }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        }));
        tools.push(json!({
            "name": "pc.atomic_install_binary",
            "description": "Back up and atomically replace an allowlisted ~/.local/bin binary from allowed roots (O_NOFOLLOW, optional sha256; Phase 2).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "src": { "type": "string", "description": "Source regular file inside PC_BRIDGE_ALLOWED_ROOTS." },
                    "name": atomic_name_prop,
                    "expected_sha256": { "type": "string", "pattern": SHA256_PATTERN, "description": "Optional expected 64-char hex SHA-256." }
                },
                "required": ["src", "name"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
        }));
        tools.push(json!({
            "name": "pc.trigger_sync_unit",
            "description": "Trigger an allowlisted systemd --user .service with --no-block (Phase 2; mutex/cooldown/dedup).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "unit": sync_unit_prop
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
                    "job_id": job_id_property()
                },
                "required": ["job_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
        }));
        if policy.allow_agy_auto {
            tools.push(json!({
                "name": "pc.agy_run_start",
                "description": "Start async local agy -p job (PC_BRIDGE_ALLOW_ACTIONS + PC_BRIDGE_ALLOW_AGY_AUTO; concurrency 10). Non-orchestrator: 2-lane notify_route_lanes; orchestrator/cron: allow_default_route: true.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "prompt": { "type": "string", "minLength": 1, "maxLength": 8000 },
                        "cwd": cwd_property(),
                        "model": {
                            "type": "string",
                            "default": crate::dsh_jobs::DEFAULT_AGY_MODEL,
                            "description": "Allowed model: gemini-4-{neon,carbon}-{low..xhigh}, claude-opus-5-5-high, claude-sonnet-5-5-*."
                        },
                        "timeout_secs": timeout_secs_property(),
                        "notify_route": notify_route_property(NOTIFY_ROUTE_DESC),
                        "notify_route_lanes": notify_route_lanes_property(),
                        "allow_default_route": allow_default_route_property(),
                        "hop_count": { "type": "integer", "minimum": 0, "maximum": 3, "default": 0 },
                        "salvage_mode": { "type": "string", "enum": ["inspect", "wip_branch", "clean"], "default": "inspect" },
                        "isolate_worktree": { "type": "boolean", "default": false }
                    },
                    "required": ["prompt"],
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": false, "destructiveHint": true, "openWorldHint": true }
            }));
            tools.push(json!({
                "name": "pc.agy_run_status",
                "description": "Check agy job status/tail by job_id, or list recent jobs.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "job_id": job_id_property(),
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
                        "job_id": job_id_property()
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
                "description": "Delegate to allowlisted DS Bot target via loopback Local API (127.0.0.1; PC_BRIDGE_ALLOW_ACTIONS + PC_BRIDGE_ALLOW_DSBOT_AUTO; vault-keeper forbidden).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_type": { "type": "string", "enum": ["bot", "group"] },
                        "target": dsbot_target_prop,
                        "text": { "type": "string", "minLength": 1, "maxLength": 16000 },
                        "mode": { "type": "string", "enum": ["chat", "task"], "default": "chat", "description": "Only for target_type 'bot' (v0.4.15+ uses 'chat')." },
                        "title": { "type": "string", "minLength": 1, "maxLength": 120, "description": "Optional task title for target_type 'bot'." },
                        "mentions": { "type": "array", "items": { "type": "string", "minLength": 1, "maxLength": 64 }, "description": "Optional allowlisted Bot names for target_type 'group'." },
                        "idempotency_key": { "type": "string", "minLength": 1, "maxLength": 128 },
                        "notify_route": notify_route_property(DSBOT_NOTIFY_ROUTE_DESC)
                    },
                    "required": ["target_type", "target", "text"],
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": false, "destructiveHint": true, "openWorldHint": true }
            }));
            tools.push(json!({
                "name": "pc.dsbot_run_status",
                "description": "Check a DS Bot run by run_id, or list recent runs.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "run_id": run_id_property(),
                        "include_output": { "type": "boolean" },
                        "tail_bytes": { "type": "integer", "minimum": 1, "maximum": 65536, "default": 16384 }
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
                        "run_id": run_id_property()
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
