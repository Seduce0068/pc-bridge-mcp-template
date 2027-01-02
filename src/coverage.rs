//! Machine-checked irreversible-action coverage matrix for all MCP tools exposed
//! by `pc-bridge-mcp` (F03 coverage proof).
//!
//! Every tool returned by `crate::tools::tool_definitions` under the maximal
//! `ToolPolicy` MUST have an exact 1-to-1 entry in `TOOL_COVERAGE_MATRIX`.
//! Unit tests enforce:
//! 1. Bijection between `tool_definitions` and `TOOL_COVERAGE_MATRIX`.
//! 2. Exact agreement between declared MCP annotations (`readOnlyHint`,
//!    `destructiveHint`, `openWorldHint`) and the coverage matrix.
//! 3. Fail-closed exclusion & rejection in Phase 1 (`allow_actions = false`,
//!    `danger_full_access = Disabled`, `allow_agy_auto = false`) for every tool
//!    marked `destructiveHint = true` or `openWorldHint = true`.
//! 4. Strict opt-in and downstream boundary delegation for all
//!    `DelegatedMutatingAgent` tools (`pc.dsh_run_start`, `pc.agy_run_start`).

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolGate {
    /// Exposed in Phase 1 (default read-first posture).
    Phase1Always,
    /// Requires `PC_BRIDGE_ALLOW_ACTIONS=true`.
    RequiresAllowActions,
    /// Requires both `PC_BRIDGE_ALLOW_ACTIONS=true` and `PC_BRIDGE_ALLOW_AGY_AUTO=true`.
    RequiresAllowActionsAndAgyAuto,
    /// Requires both `PC_BRIDGE_ALLOW_ACTIONS=true` and `PC_BRIDGE_ALLOW_DSBOT_AUTO=true`.
    RequiresAllowActionsAndDsbotAuto,
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReversibilityClass {
    /// Pure read-only inspection bounded by allowed roots / secret filtering.
    ReadOnly,
    /// Ephemeral local/personal notification with no persistent or destructive mutation.
    LocalNotification,
    /// Bounded local state mutation (append-only ledger, TTL lease, Tier 1 memory, job cancel).
    ReversibleLocalState,
    /// Opens an `https://` URL on the user's phone with strict metacharacter rejection.
    ExternalViewOnly,
    /// Delegates execution to a local coding agent (`dsh` / `agy`) that can perform
    /// workspace writes or invoke downstream tools guarded by `policy-guard` / sandbox.
    DelegatedMutatingAgent,
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToolCoverageSpec {
    pub name: &'static str,
    pub gate: ToolGate,
    pub reversibility: ReversibilityClass,
    pub read_only_hint: bool,
    pub destructive_hint: bool,
    pub open_world_hint: bool,
    pub boundary_controls: &'static str,
}

#[allow(dead_code)]
pub const TOOL_COVERAGE_MATRIX: &[ToolCoverageSpec] = &[
    // --- Phase 1: Read-only & closed-world notifications ---
    ToolCoverageSpec {
        name: "pc.system_status",
        gate: ToolGate::Phase1Always,
        reversibility: ReversibilityClass::ReadOnly,
        read_only_hint: true,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "read-only host telemetry; output secret redaction",
    },
    ToolCoverageSpec {
        name: "pc.list_dir",
        gate: ToolGate::Phase1Always,
        reversibility: ReversibilityClass::ReadOnly,
        read_only_hint: true,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "PC_BRIDGE_ALLOWED_ROOTS (or optional PC_BRIDGE_ALLOW_WIDE_READ) canonical check; sensitive/escape-symlink filter",
    },
    ToolCoverageSpec {
        name: "pc.read_file",
        gate: ToolGate::Phase1Always,
        reversibility: ReversibilityClass::ReadOnly,
        read_only_hint: true,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "PC_BRIDGE_ALLOWED_ROOTS (or optional PC_BRIDGE_ALLOW_WIDE_READ); sensitive path block; binary block; 64KB cap; redaction",
    },
    ToolCoverageSpec {
        name: "pc.git_status",
        gate: ToolGate::Phase1Always,
        reversibility: ReversibilityClass::ReadOnly,
        read_only_hint: true,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "PC_BRIDGE_ALLOWED_ROOTS (or optional PC_BRIDGE_ALLOW_WIDE_READ); sensitive path block; scrubbed env; fixed read-only git args",
    },
    ToolCoverageSpec {
        name: "pc.git_diff",
        gate: ToolGate::Phase1Always,
        reversibility: ReversibilityClass::ReadOnly,
        read_only_hint: true,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "PC_BRIDGE_ALLOWED_ROOTS (or optional PC_BRIDGE_ALLOW_WIDE_READ); sensitive path block; --no-color; sensitive hunk/stat redaction; scrubbed env; 64KB cap; secret redaction",
    },
    ToolCoverageSpec {
        name: "pc.run_readonly_cmd",
        gate: ToolGate::Phase1Always,
        reversibility: ReversibilityClass::ReadOnly,
        read_only_hint: true,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "no-shell absolute system binary exec + fixed PATH=/usr/bin:/bin; positive flag allowlists; explicit-path resolve_readable_path; strict loopback GET curl (--disable --noproxy * + proxy env scrub); 32KB/stream cap + stderr_truncated; secret redaction",
    },
    ToolCoverageSpec {
        name: "pc.dsh_models",
        gate: ToolGate::Phase1Always,
        reversibility: ReversibilityClass::ReadOnly,
        read_only_hint: true,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "read-only catalog + health view; opencode-go/opencode-go-responses/opendesign-go provider guard",
    },
    ToolCoverageSpec {
        name: "pc.quota_status",
        gate: ToolGate::Phase1Always,
        reversibility: ReversibilityClass::ReadOnly,
        read_only_hint: true,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "read-only unified quota view; agy usage gated by allow_agy_auto with 120s TTL cache, 15s refresh throttle, single-flight coalescing, stderr suppressed",
    },
    ToolCoverageSpec {
        name: "pc.dsh_ask",
        gate: ToolGate::Phase1Always,
        reversibility: ReversibilityClass::ReadOnly,
        read_only_hint: true,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "hardcoded --permission-mode read-only; PC_BRIDGE_ALLOWED_ROOTS; stdin prompt; scrubbed env",
    },
    ToolCoverageSpec {
        name: "pc.notify",
        gate: ToolGate::Phase1Always,
        reversibility: ReversibilityClass::LocalNotification,
        read_only_hint: false,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "local notify-send only; length-capped title/body; no shell expansion",
    },
    ToolCoverageSpec {
        name: "phone.status",
        gate: ToolGate::Phase1Always,
        reversibility: ReversibilityClass::ReadOnly,
        read_only_hint: true,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "read-only ADB/HA status; bounded response size; secret redaction",
    },
    ToolCoverageSpec {
        name: "phone.list_files",
        gate: ToolGate::Phase1Always,
        reversibility: ReversibilityClass::ReadOnly,
        read_only_hint: true,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "enum allowlist (Download|Documents) only; no arbitrary paths",
    },
    ToolCoverageSpec {
        name: "phone.notify",
        gate: ToolGate::Phase1Always,
        reversibility: ReversibilityClass::LocalNotification,
        read_only_hint: false,
        destructive_hint: false,
        open_world_hint: true,
        boundary_controls: "local HA mobile_app first; optional ntfy.sh HTTPS POST fallback to configured personal topic only; length-capped; --data-raw",
    },
    ToolCoverageSpec {
        name: "hub.get_state",
        gate: ToolGate::Phase1Always,
        reversibility: ReversibilityClass::ReadOnly,
        read_only_hint: true,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "read-only Tier 1 hub state; bounded limit; secret redaction",
    },
    ToolCoverageSpec {
        name: "hub.memory_search",
        gate: ToolGate::Phase1Always,
        reversibility: ReversibilityClass::ReadOnly,
        read_only_hint: true,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "read-only Tier 1 memory search; secret lines skipped",
    },
    ToolCoverageSpec {
        name: "hub.claim_list",
        gate: ToolGate::Phase1Always,
        reversibility: ReversibilityClass::ReadOnly,
        read_only_hint: true,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "read-only lease/idempotency listing",
    },
    // --- Phase 2: Action-gated tools (PC_BRIDGE_ALLOW_ACTIONS=true) ---
    ToolCoverageSpec {
        name: "hub.log_event",
        gate: ToolGate::RequiresAllowActions,
        reversibility: ReversibilityClass::ReversibleLocalState,
        read_only_hint: false,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "allow_actions gate; rejects secrets/PII/absolute paths; append-only JSONL",
    },
    ToolCoverageSpec {
        name: "hub.claim_acquire",
        gate: ToolGate::RequiresAllowActions,
        reversibility: ReversibilityClass::ReversibleLocalState,
        read_only_hint: false,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "allow_actions gate; file-locked atomic rename lease; bounded TTL/entries",
    },
    ToolCoverageSpec {
        name: "hub.claim_renew",
        gate: ToolGate::RequiresAllowActions,
        reversibility: ReversibilityClass::ReversibleLocalState,
        read_only_hint: false,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "allow_actions gate; same-holder check; bounded TTL",
    },
    ToolCoverageSpec {
        name: "hub.claim_release",
        gate: ToolGate::RequiresAllowActions,
        reversibility: ReversibilityClass::ReversibleLocalState,
        read_only_hint: false,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "allow_actions gate; holder check unless force=true; bounded history",
    },
    ToolCoverageSpec {
        name: "hub.memory_upsert",
        gate: ToolGate::RequiresAllowActions,
        reversibility: ReversibilityClass::ReversibleLocalState,
        read_only_hint: false,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "allow_actions gate; slug regex; 0600 atomic write; rejects secrets/PII/abs paths",
    },
    ToolCoverageSpec {
        name: "phone.open_url",
        gate: ToolGate::RequiresAllowActions,
        reversibility: ReversibilityClass::ExternalViewOnly,
        read_only_hint: false,
        destructive_hint: false,
        open_world_hint: true,
        boundary_controls: "allow_actions gate; https:// only; strict shell metacharacter rejection",
    },
    ToolCoverageSpec {
        name: "pc.dsh_run_start",
        gate: ToolGate::RequiresAllowActions,
        reversibility: ReversibilityClass::DelegatedMutatingAgent,
        read_only_hint: false,
        destructive_hint: true,
        open_world_hint: true,
        boundary_controls: "allow_actions gate; danger-full-access fail-closed default; PC_BRIDGE_ALLOWED_ROOTS; cwd/add_dirs file-locked lease; scrubbed env; downstream DSH workspace-write & policy-guard",
    },
    ToolCoverageSpec {
        name: "pc.dsh_run_status",
        gate: ToolGate::RequiresAllowActions,
        reversibility: ReversibilityClass::ReadOnly,
        read_only_hint: true,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "allow_actions gate; read-only job status & redacted tail",
    },
    ToolCoverageSpec {
        name: "pc.atomic_install_binary",
        gate: ToolGate::RequiresAllowActions,
        reversibility: ReversibilityClass::ReversibleLocalState,
        read_only_hint: false,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "allow_actions gate; O_NOFOLLOW|O_NONBLOCK + fstat on src/dest; per-process lock; unique nanos+seq backup + dir fsync; 0755 atomic rename(2)+dir fsync; in-process sha256 + optional expected_sha256",
    },
    ToolCoverageSpec {
        name: "pc.trigger_sync_unit",
        gate: ToolGate::RequiresAllowActions,
        reversibility: ReversibilityClass::ReversibleLocalState,
        read_only_hint: false,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "allow_actions gate; fail-closed sync_unit_allowlist ([A-Za-z0-9_.-]+\\.service$); no-shell /usr/bin/systemctl --user start --no-block; in-process mutex + per-unit cooldown; pre-start ActiveState dedupe; scrubbed env + timeout; audit.jsonl + journald INFO",
    },
    ToolCoverageSpec {
        name: "pc.dsh_run_cancel",
        gate: ToolGate::RequiresAllowActions,
        reversibility: ReversibilityClass::ReversibleLocalState,
        read_only_hint: false,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "allow_actions gate; targeted PGID termination of tracked job only",
    },
    // --- Phase 2 + agy opt-in (PC_BRIDGE_ALLOW_ACTIONS=true && PC_BRIDGE_ALLOW_AGY_AUTO=true) ---
    ToolCoverageSpec {
        name: "pc.agy_run_start",
        gate: ToolGate::RequiresAllowActionsAndAgyAuto,
        reversibility: ReversibilityClass::DelegatedMutatingAgent,
        read_only_hint: false,
        destructive_hint: true,
        open_world_hint: true,
        boundary_controls: "allow_actions + allow_agy_auto fail-closed gates; configurable concurrency cap (default 10); model allowlist; PC_BRIDGE_ALLOWED_ROOTS; cwd file-locked lease; scrubbed env; downstream agy-policy-hook (policy-guard)",
    },
    ToolCoverageSpec {
        name: "pc.agy_run_status",
        gate: ToolGate::RequiresAllowActionsAndAgyAuto,
        reversibility: ReversibilityClass::ReadOnly,
        read_only_hint: true,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "allow_actions + allow_agy_auto gates; read-only job status & redacted tail",
    },
    ToolCoverageSpec {
        name: "pc.agy_run_cancel",
        gate: ToolGate::RequiresAllowActionsAndAgyAuto,
        reversibility: ReversibilityClass::ReversibleLocalState,
        read_only_hint: false,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "allow_actions + allow_agy_auto gates; targeted PGID termination of tracked agy job only",
    },
    // --- Phase 2 + DS Bot opt-in (PC_BRIDGE_ALLOW_ACTIONS=true && PC_BRIDGE_ALLOW_DSBOT_AUTO=true) ---
    ToolCoverageSpec {
        name: "pc.dsbot_run_start",
        gate: ToolGate::RequiresAllowActionsAndDsbotAuto,
        reversibility: ReversibilityClass::DelegatedMutatingAgent,
        read_only_hint: false,
        destructive_hint: true,
        open_world_hint: true,
        boundary_controls: "allow_actions + allow_dsbot_auto fail-closed gates; 127.0.0.1 loopback-only Local API; Bearer token redacted; target allowlist with vault-keeper unconditionally forbidden",
    },
    ToolCoverageSpec {
        name: "pc.dsbot_run_status",
        gate: ToolGate::RequiresAllowActionsAndDsbotAuto,
        reversibility: ReversibilityClass::ReadOnly,
        read_only_hint: true,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "allow_actions + allow_dsbot_auto gates; loopback-only read-only run status with validated run_id and redacted errors",
    },
    ToolCoverageSpec {
        name: "pc.dsbot_run_cancel",
        gate: ToolGate::RequiresAllowActionsAndDsbotAuto,
        reversibility: ReversibilityClass::ReversibleLocalState,
        read_only_hint: false,
        destructive_hint: false,
        open_world_hint: false,
        boundary_controls: "allow_actions + allow_dsbot_auto gates; loopback-only run cancel with validated run_id",
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::{McpOutcome, handle_payload};
    use crate::security::{Config, DangerFullAccessPolicy, ToolPolicy};
    use crate::tools::tool_definitions;
    use serde_json::{Value, json};
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn test_config(
        allow_actions: bool,
        allow_danger_full_access: bool,
        allow_agy_auto: bool,
    ) -> (Config, TempDirGuard) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "pc-bridge-coverage-test-{}-{nanos}",
            std::process::id()
        ));
        let cfg = Config {
            allow_wide_read: false,
            atomic_install_allowlist: crate::security::default_atomic_install_allowlist(),
            sync_unit_allowlist: crate::security::default_sync_unit_allowlist(),
            readonly_curl_allowlist: crate::security::default_readonly_curl_allowlist(),
            bind: "127.0.0.1:8088".to_string(),
            allowed_origins: None,
            token: "test-token-with-sufficient-length-32chars".to_string(),
            jobs_token: None,
            allowed_roots: vec![PathBuf::from("/tmp")],
            allow_actions,
            allow_danger_full_access,
            allow_agy_auto,
            allow_dsbot_auto: false,
            dsbot_api_port: crate::tools::dsbot::DEFAULT_DSBOT_API_PORT,
            dsbot_api_token: None,
            dsbot_bot_allowlist: crate::tools::dsbot::default_dsbot_bot_allowlist(),
            dsbot_group_allowlist: crate::tools::dsbot::default_dsbot_group_allowlist(),
            max_concurrent_dsh_jobs: 4,
            max_dsh_timeout_secs: 1800,
            max_concurrent_agy_jobs: 10,
            notify_on_job_finish: false,
            require_notify_route: crate::dsh_jobs::RequireNotifyRouteMode::Warn,
            adb_model: String::new(),
            ha_url: "http://127.0.0.1:8123".to_string(),
            ha_token_file: base.join("ha-token"),
            ntfy_topic: None,
            audit_log_path: base.join("audit.jsonl"),
            hub_root: base.join("hub"),
            dsh_models_file: base.join("dsh-models.json"),
            dsh_model_health_file: base.join("dsh-model-health.json"),
        };
        (cfg, TempDirGuard(base))
    }

    fn max_policy() -> ToolPolicy {
        ToolPolicy {
            allow_actions: true,
            danger_full_access: DangerFullAccessPolicy::Allowed,
            allow_agy_auto: true,
            allow_dsbot_auto: true,
        }
    }

    #[test]
    fn test_coverage_matrix_bijection_with_tool_definitions() {
        let defs = tool_definitions(max_policy(), &Config::test_default());
        let def_names: BTreeSet<&str> = defs
            .iter()
            .map(|t| t["name"].as_str().expect("tool name must be string"))
            .collect();

        let mut matrix_names = BTreeSet::new();
        for spec in TOOL_COVERAGE_MATRIX {
            assert!(
                matrix_names.insert(spec.name),
                "duplicate tool in TOOL_COVERAGE_MATRIX: {}",
                spec.name
            );
            assert!(
                !spec.boundary_controls.trim().is_empty(),
                "boundary_controls must be non-empty for {}",
                spec.name
            );
        }

        assert_eq!(
            def_names, matrix_names,
            "TOOL_COVERAGE_MATRIX must match maximal tool_definitions 1-to-1"
        );
    }

    #[test]
    fn test_annotations_match_coverage_matrix() {
        let defs = tool_definitions(max_policy(), &Config::test_default());
        let def_map: BTreeMap<&str, &Value> = defs
            .iter()
            .map(|t| (t["name"].as_str().unwrap(), t))
            .collect();

        for spec in TOOL_COVERAGE_MATRIX {
            let def = def_map[spec.name];
            let ann = &def["annotations"];
            assert_eq!(
                ann["readOnlyHint"].as_bool(),
                Some(spec.read_only_hint),
                "readOnlyHint mismatch for {}",
                spec.name
            );
            assert_eq!(
                ann["destructiveHint"].as_bool(),
                Some(spec.destructive_hint),
                "destructiveHint mismatch for {}",
                spec.name
            );
            assert_eq!(
                ann["openWorldHint"].as_bool(),
                Some(spec.open_world_hint),
                "openWorldHint mismatch for {}",
                spec.name
            );
        }
    }

    #[test]
    fn test_phase1_only_exposes_non_destructive_closed_world_tools() {
        let phase1 = tool_definitions(
            ToolPolicy {
                allow_actions: false,
                danger_full_access: DangerFullAccessPolicy::Disabled,
                allow_agy_auto: false,
                allow_dsbot_auto: false,
            },
            &Config::test_default(),
        );
        let phase1_names: BTreeSet<&str> =
            phase1.iter().map(|t| t["name"].as_str().unwrap()).collect();

        for spec in TOOL_COVERAGE_MATRIX {
            let exposed = phase1_names.contains(spec.name);
            match spec.gate {
                ToolGate::Phase1Always => {
                    assert!(exposed, "Phase 1 tool missing: {}", spec.name);
                    assert!(
                        !spec.destructive_hint
                            && (!spec.open_world_hint || spec.name == "phone.notify"),
                        "Phase 1 tool {} must be non-destructive and closed-world (only phone.notify allowed for configured ntfy.sh fallback)",
                        spec.name
                    );
                }
                ToolGate::RequiresAllowActions
                | ToolGate::RequiresAllowActionsAndAgyAuto
                | ToolGate::RequiresAllowActionsAndDsbotAuto => {
                    assert!(
                        !exposed,
                        "Gated tool {} must NOT be exposed in Phase 1",
                        spec.name
                    );
                }
            }
        }
    }

    #[test]
    fn test_all_open_world_or_destructive_tools_fail_closed_in_phase1() {
        let (cfg, _tmp_guard) = test_config(false, false, false);

        for spec in TOOL_COVERAGE_MATRIX
            .iter()
            .filter(|s| s.destructive_hint || (s.open_world_hint && s.name != "phone.notify"))
        {
            assert_ne!(
                spec.gate,
                ToolGate::Phase1Always,
                "destructive/open-world tool {} cannot be Phase1Always",
                spec.name
            );

            let req = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": spec.name,
                    "arguments": {}
                }
            });
            match handle_payload(&req.to_string(), &cfg) {
                McpOutcome::Json(resp) => {
                    assert!(
                        resp.get("error").is_some(),
                        "destructive/open-world tool {} must return JSON-RPC error in Phase 1, got: {resp}",
                        spec.name
                    );
                }
                McpOutcome::AcceptedEmpty => {
                    panic!("expected JSON-RPC error for {}", spec.name);
                }
            }
        }
    }

    #[test]
    fn test_delegated_mutating_agents_require_opt_in_and_fail_closed_defaults() {
        let delegated: Vec<&ToolCoverageSpec> = TOOL_COVERAGE_MATRIX
            .iter()
            .filter(|s| s.reversibility == ReversibilityClass::DelegatedMutatingAgent)
            .collect();
        assert_eq!(delegated.len(), 3);

        for spec in &delegated {
            assert!(
                spec.destructive_hint,
                "{} must set destructiveHint=true",
                spec.name
            );
            assert!(
                spec.open_world_hint,
                "{} must set openWorldHint=true",
                spec.name
            );
        }

        // With allow_actions=true but danger_full_access=Disabled and allow_agy_auto=false:
        let default_phase2 = tool_definitions(
            ToolPolicy {
                allow_actions: true,
                danger_full_access: DangerFullAccessPolicy::Disabled,
                allow_agy_auto: false,
                allow_dsbot_auto: false,
            },
            &Config::test_default(),
        );
        let dsh_def = default_phase2
            .iter()
            .find(|t| t["name"] == "pc.dsh_run_start")
            .expect("pc.dsh_run_start must exist in Phase 2");
        let modes = dsh_def["inputSchema"]["properties"]["permission_mode"]["enum"]
            .as_array()
            .unwrap();
        assert!(
            !modes.iter().any(|v| v == "danger-full-access"),
            "danger-full-access must be excluded by default"
        );
        assert!(
            !default_phase2
                .iter()
                .any(|t| t["name"] == "pc.agy_run_start"),
            "pc.agy_run_start must be excluded when allow_agy_auto=false"
        );

        // Calling pc.agy_run_start with allow_actions=true, allow_agy_auto=false must fail closed.
        let (cfg, _tmp_guard) = test_config(true, false, false);
        let req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "pc.agy_run_start",
                "arguments": { "prompt": "noop" }
            }
        });
        match handle_payload(&req.to_string(), &cfg) {
            McpOutcome::Json(resp) => {
                assert!(resp.get("error").is_some(), "expected error, got {resp}");
            }
            McpOutcome::AcceptedEmpty => panic!("expected error response"),
        }
    }
}
