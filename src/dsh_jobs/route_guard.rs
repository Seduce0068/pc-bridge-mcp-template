use super::email_notify;
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum RequireNotifyRouteMode {
    Off,
    #[default]
    Warn,
    Enforce,
}

impl RequireNotifyRouteMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Warn => "warn",
            Self::Enforce => "enforce",
        }
    }

    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(Self::Warn);
        };
        if trimmed.eq_ignore_ascii_case("off") {
            Ok(Self::Off)
        } else if trimmed.eq_ignore_ascii_case("warn") {
            Ok(Self::Warn)
        } else if trimmed.eq_ignore_ascii_case("enforce") {
            Ok(Self::Enforce)
        } else {
            Err(format!(
                "invalid PC_BRIDGE_REQUIRE_NOTIFY_ROUTE '{trimmed}': expected off, warn, or enforce"
            ))
        }
    }

    pub fn from_env_result(raw: Result<String, std::env::VarError>) -> Result<Self, String> {
        match raw {
            Ok(val) => Self::parse(Some(&val)),
            Err(std::env::VarError::NotPresent) => Ok(Self::Warn),
            Err(std::env::VarError::NotUnicode(_)) => {
                Err("invalid PC_BRIDGE_REQUIRE_NOTIFY_ROUTE: value is not valid UTF-8".to_string())
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedNotifyRoute {
    pub(crate) notify_route: Option<String>,
    pub(crate) notify_route_lanes: Vec<String>,
    pub(crate) allow_default_route: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RouteGuardOutcome {
    pub(crate) warning: Option<String>,
    pub(crate) next_required_steps: Vec<String>,
}

pub(crate) fn parse_notify_route_args(args: &Value) -> Result<ParsedNotifyRoute, String> {
    let notify_route = match args.get("notify_route") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let raw = v
                .as_str()
                .ok_or_else(|| "parameter 'notify_route' must be a string".to_string())?;
            Some(email_notify::validate_notify_route(raw)?)
        }
    };
    let notify_route_lanes = match args.get("notify_route_lanes") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => {
            let arr = v.as_array().ok_or_else(|| {
                "parameter 'notify_route_lanes' must be an array of strings".to_string()
            })?;
            if arr.is_empty() || arr.len() > email_notify::MAX_NOTIFY_ROUTE_LANES {
                return Err(format!(
                    "notify_route_lanes must contain 1..={} route tags",
                    email_notify::MAX_NOTIFY_ROUTE_LANES
                ));
            }
            let mut raw_lanes = Vec::with_capacity(arr.len());
            for item in arr {
                let raw = item
                    .as_str()
                    .ok_or_else(|| "notify_route_lanes entries must be strings".to_string())?;
                raw_lanes.push(raw.to_string());
            }
            email_notify::validate_notify_route_lanes(&raw_lanes)?
        }
    };
    let allow_default_route = match args.get("allow_default_route") {
        None | Some(Value::Null) => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| "parameter 'allow_default_route' must be a boolean".to_string())?,
    };
    if notify_route.is_some() && !notify_route_lanes.is_empty() {
        return Err("specify either 'notify_route' or 'notify_route_lanes', not both".to_string());
    }
    if allow_default_route && (notify_route.is_some() || !notify_route_lanes.is_empty()) {
        return Err(
            "specify 'allow_default_route: true' only when omitting 'notify_route' and 'notify_route_lanes'"
                .to_string(),
        );
    }
    Ok(ParsedNotifyRoute {
        notify_route,
        notify_route_lanes,
        allow_default_route,
    })
}

fn status_tool_for(tool_name: &str) -> &'static str {
    if tool_name == "pc.agy_run_start" {
        "pc.agy_run_status"
    } else {
        "pc.dsh_run_status"
    }
}

fn normalize_for_gmail_token_match(tag: &str) -> String {
    tag.replace('_', "-")
}

fn build_lane_filter(lane: &str, all_lanes: &[String]) -> String {
    let mut filter = format!("subject:\"[ROUTE:{lane}]\"");
    let lane_norm = normalize_for_gmail_token_match(lane);
    // Gmail tokenization treats punctuation like `-` / `_` as separators, so
    // `subject:"[ROUTE:TAG]"` can also match `[ROUTE:TAG-L2]`. Exclude any
    // strictly longer lane whose normalized tag contains this lane so lanes
    // remain mutually exclusive without excluding a shorter prefix from a
    // longer lane or creating circular exclusions on equal-length variants.
    for other in all_lanes {
        if other == lane {
            continue;
        }
        let other_norm = normalize_for_gmail_token_match(other);
        if other_norm.len() > lane_norm.len() && other_norm.contains(&lane_norm) {
            filter.push_str(&format!(" -subject:\"[ROUTE:{other}]\""));
        }
    }
    filter
}

pub(crate) fn evaluate_route_guard(
    tool_name: &str,
    parsed: &ParsedNotifyRoute,
    mode: RequireNotifyRouteMode,
) -> Result<RouteGuardOutcome, String> {
    let status_tool = status_tool_for(tool_name);

    if !parsed.notify_route_lanes.is_empty() {
        let lane_specs: Vec<String> = parsed
            .notify_route_lanes
            .iter()
            .enumerate()
            .map(|(idx, lane)| {
                let filter = build_lane_filter(lane, &parsed.notify_route_lanes);
                format!("L{}: {filter}", idx + 1)
            })
            .collect();
        return Ok(RouteGuardOutcome {
            warning: None,
            next_required_steps: vec![
                format!(
                    "Ensure mutually exclusive email_based triggers (with end_time) are registered for each lane: {}",
                    lane_specs.join("; ")
                ),
                format!(
                    "Do not busy-poll {status_tool} in-turn; wait for the completion email and mark_completed the triggers once all delegated jobs finish."
                ),
            ],
        });
    }

    if let Some(route) = parsed.notify_route.as_deref() {
        let two_lane_hint = if route.len() + 3 <= email_notify::MAX_NOTIFY_ROUTE_CHARS {
            format!(
                "prefer 2-lane notify_route_lanes: [\"{route}\", \"{route}-L2\"] to avoid cooldown"
            )
        } else {
            format!(
                "prefer 2-lane notify_route_lanes with 2 tags <= {} chars (e.g. [\"<TAG>\", \"<TAG>-L2\"]) to avoid cooldown",
                email_notify::MAX_NOTIFY_ROUTE_CHARS
            )
        };
        return Ok(RouteGuardOutcome {
            warning: None,
            next_required_steps: vec![
                format!(
                    "Ensure an email_based trigger (with end_time) is registered for: subject:\"[ROUTE:{route}]\" (for repeated delegations within 15 min, {two_lane_hint})"
                ),
                format!(
                    "Do not busy-poll {status_tool} in-turn; wait for the completion email and mark_completed the trigger once all delegated jobs finish."
                ),
            ],
        });
    }

    if parsed.allow_default_route {
        return Ok(RouteGuardOutcome {
            warning: None,
            next_required_steps: Vec::new(),
        });
    }

    match mode {
        RequireNotifyRouteMode::Off => Ok(RouteGuardOutcome {
            warning: None,
            next_required_steps: Vec::new(),
        }),
        RequireNotifyRouteMode::Warn => Ok(RouteGuardOutcome {
            warning: Some(
                "No notify_route/notify_route_lanes specified; if completion email is enabled, it will use the default orchestrator route. Pass notify_route_lanes (non-orchestrator threads) or allow_default_route: true (orchestrator/cron)."
                    .to_string(),
            ),
            next_required_steps: vec![
                "For non-orchestrator threads, pass notify_route_lanes: [\"<TAG>\", \"<TAG>-L2\"] and register 2 mutually exclusive email_based triggers: L1 'subject:\"[ROUTE:<TAG>]\" -subject:\"[ROUTE:<TAG>-L2]\"' and L2 'subject:\"[ROUTE:<TAG>-L2]\"' (both with end_time).".to_string(),
                "For orchestrator/cron callers intentionally using the default route, pass allow_default_route: true to silence this warning.".to_string(),
            ],
        }),
        RequireNotifyRouteMode::Enforce => {
            eprintln!(
                "WARN: pc-bridge-mcp {tool_name} rejected (reason=notify_route_required mode=enforce)"
            );
            Err(
                "notify_route or notify_route_lanes is required (or set allow_default_route: true for orchestrator/cron callers). For non-orchestrator threads, pass notify_route_lanes: [\"<TAG>\", \"<TAG>-L2\"] and register 2 mutually exclusive email_based triggers: L1 'subject:\"[ROUTE:<TAG>]\" -subject:\"[ROUTE:<TAG>-L2]\"' and L2 'subject:\"[ROUTE:<TAG>-L2]\"' (both with end_time)."
                    .to_string(),
            )
        }
    }
}

pub(crate) fn emit_route_guard_warning(tool_name: &str, outcome: &RouteGuardOutcome) {
    if outcome.warning.is_some() {
        eprintln!(
            "WARN: pc-bridge-mcp {tool_name} started without notify_route/notify_route_lanes or allow_default_route=true (reason=default_route_fallback mode=warn; set PC_BRIDGE_REQUIRE_NOTIFY_ROUTE=enforce after auditing callers)"
        );
    }
}

pub(crate) fn apply_route_fields_to_response(
    resp: &mut Value,
    parsed: &ParsedNotifyRoute,
    outcome: &RouteGuardOutcome,
) {
    if let Some(route) = &parsed.notify_route {
        resp["notify_route"] = json!(route);
    }
    if !parsed.notify_route_lanes.is_empty() {
        resp["notify_route_lanes"] = json!(parsed.notify_route_lanes);
    }
    if parsed.allow_default_route {
        resp["allow_default_route"] = json!(true);
    }
    if let Some(warning) = &outcome.warning {
        resp["notify_route_warning"] = json!(warning);
    }
    if !outcome.next_required_steps.is_empty() {
        resp["next_required_steps"] = json!(outcome.next_required_steps);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dsh_jobs::{agy_run_start, dsh_run_start};
    use crate::security::Config;
    use serde_json::json;
    use std::ffi::OsString;

    #[test]
    fn test_require_notify_route_mode_parse_and_env_result_variants() {
        assert_eq!(
            RequireNotifyRouteMode::parse(None).unwrap(),
            RequireNotifyRouteMode::Warn
        );
        assert_eq!(
            RequireNotifyRouteMode::parse(Some("")).unwrap(),
            RequireNotifyRouteMode::Warn
        );
        assert_eq!(
            RequireNotifyRouteMode::parse(Some("  ")).unwrap(),
            RequireNotifyRouteMode::Warn
        );
        assert_eq!(
            RequireNotifyRouteMode::parse(Some("off")).unwrap(),
            RequireNotifyRouteMode::Off
        );
        assert_eq!(
            RequireNotifyRouteMode::parse(Some("OFF")).unwrap(),
            RequireNotifyRouteMode::Off
        );
        assert_eq!(
            RequireNotifyRouteMode::parse(Some("warn")).unwrap(),
            RequireNotifyRouteMode::Warn
        );
        assert_eq!(
            RequireNotifyRouteMode::parse(Some("Enforce")).unwrap(),
            RequireNotifyRouteMode::Enforce
        );
        let err = RequireNotifyRouteMode::parse(Some("strict")).unwrap_err();
        assert!(err.contains("PC_BRIDGE_REQUIRE_NOTIFY_ROUTE"), "err={err}");
        assert!(err.contains("off, warn, or enforce"), "err={err}");

        assert_eq!(
            RequireNotifyRouteMode::from_env_result(Err(std::env::VarError::NotPresent)).unwrap(),
            RequireNotifyRouteMode::Warn
        );
        let non_utf8 = RequireNotifyRouteMode::from_env_result(Err(
            std::env::VarError::NotUnicode(OsString::from("bad")),
        ))
        .unwrap_err();
        assert!(non_utf8.contains("UTF-8"), "err={non_utf8}");
    }

    #[test]
    fn test_parse_notify_route_args_allow_default_route_validation() {
        let parsed = parse_notify_route_args(&json!({"allow_default_route": true})).unwrap();
        assert!(parsed.allow_default_route);
        assert_eq!(parsed.notify_route, None);
        assert!(parsed.notify_route_lanes.is_empty());

        let parsed_explicit_false = parse_notify_route_args(
            &json!({"notify_route": "tag-1", "allow_default_route": false}),
        )
        .unwrap();
        assert!(!parsed_explicit_false.allow_default_route);
        assert_eq!(parsed_explicit_false.notify_route.as_deref(), Some("TAG-1"));

        let err_type =
            parse_notify_route_args(&json!({"allow_default_route": "true"})).unwrap_err();
        assert!(err_type.contains("boolean"), "err={err_type}");

        let err_conflict_single =
            parse_notify_route_args(&json!({"notify_route": "tag-1", "allow_default_route": true}))
                .unwrap_err();
        assert!(
            err_conflict_single.contains("allow_default_route"),
            "err={err_conflict_single}"
        );

        let err_conflict_lanes = parse_notify_route_args(
            &json!({"notify_route_lanes": ["tag-1", "tag-1-l2"], "allow_default_route": true}),
        )
        .unwrap_err();
        assert!(
            err_conflict_lanes.contains("allow_default_route"),
            "err={err_conflict_lanes}"
        );
    }

    #[test]
    fn test_evaluate_route_guard_modes_and_response_fields_when_unrouted() {
        let unrouted = parse_notify_route_args(&json!({})).unwrap();

        let off = evaluate_route_guard("pc.dsh_run_start", &unrouted, RequireNotifyRouteMode::Off)
            .unwrap();
        assert_eq!(off.warning, None);
        assert!(off.next_required_steps.is_empty());
        let mut resp_off = json!({"job_id": "dsh-off"});
        apply_route_fields_to_response(&mut resp_off, &unrouted, &off);
        assert!(resp_off.get("notify_route_warning").is_none());
        assert!(resp_off.get("next_required_steps").is_none());

        let warn =
            evaluate_route_guard("pc.dsh_run_start", &unrouted, RequireNotifyRouteMode::Warn)
                .unwrap();
        assert!(warn.warning.is_some());
        assert_eq!(warn.next_required_steps.len(), 2);
        assert!(warn.next_required_steps[0].contains("-subject:\"[ROUTE:<TAG>-L2]\""));
        assert!(warn.next_required_steps[0].contains("end_time"));
        assert!(warn.next_required_steps[1].contains("allow_default_route: true"));
        let mut resp_warn = json!({"job_id": "dsh-warn"});
        apply_route_fields_to_response(&mut resp_warn, &unrouted, &warn);
        assert!(resp_warn["notify_route_warning"].is_string());
        assert_eq!(
            resp_warn["next_required_steps"].as_array().unwrap().len(),
            2
        );

        let enforce_err = evaluate_route_guard(
            "pc.dsh_run_start",
            &unrouted,
            RequireNotifyRouteMode::Enforce,
        )
        .unwrap_err();
        assert!(enforce_err.contains("allow_default_route: true"));
        assert!(enforce_err.contains("-subject:\"[ROUTE:<TAG>-L2]\""));
        assert!(enforce_err.contains("end_time"));
    }

    #[test]
    fn test_evaluate_route_guard_allow_default_route_bypasses_enforce() {
        let explicit_default =
            parse_notify_route_args(&json!({"allow_default_route": true})).unwrap();
        let out = evaluate_route_guard(
            "pc.dsh_run_start",
            &explicit_default,
            RequireNotifyRouteMode::Enforce,
        )
        .unwrap();
        assert_eq!(out.warning, None);
        assert!(out.next_required_steps.is_empty());

        let mut resp = json!({"job_id": "dsh-1"});
        apply_route_fields_to_response(&mut resp, &explicit_default, &out);
        assert_eq!(resp["allow_default_route"], true);
        assert!(resp.get("notify_route_warning").is_none());
        assert!(resp.get("next_required_steps").is_none());
    }

    #[test]
    fn test_evaluate_route_guard_expands_lanes_token_collisions_and_max_len_route() {
        let two_lanes = parse_notify_route_args(
            &json!({"notify_route_lanes": ["nb-sync-270101", "nb-sync-270101-l2"]}),
        )
        .unwrap();
        let out = evaluate_route_guard(
            "pc.agy_run_start",
            &two_lanes,
            RequireNotifyRouteMode::Enforce,
        )
        .unwrap();
        assert_eq!(out.warning, None);
        assert_eq!(out.next_required_steps.len(), 2);
        let step0 = &out.next_required_steps[0];
        assert!(
            step0.contains(
                "L1: subject:\"[ROUTE:NB-SYNC-270101]\" -subject:\"[ROUTE:NB-SYNC-270101-L2]\""
            ),
            "step0={step0}"
        );
        assert!(
            step0.contains("L2: subject:\"[ROUTE:NB-SYNC-270101-L2]\""),
            "step0={step0}"
        );
        assert!(
            !step0.contains("L2: subject:\"[ROUTE:NB-SYNC-270101-L2]\" -subject:"),
            "step0={step0}"
        );
        assert!(out.next_required_steps[1].contains("pc.agy_run_status"));

        // 3 lanes with underscore/hyphen normalization and equal-length non-circular handling
        let mixed = parse_notify_route_args(
            &json!({"notify_route_lanes": ["A_B", "A-B", "A-B-L2", "A_B_L3"]}),
        )
        .unwrap();
        let out_mixed =
            evaluate_route_guard("pc.dsh_run_start", &mixed, RequireNotifyRouteMode::Off).unwrap();
        let mixed_step = &out_mixed.next_required_steps[0];
        assert!(
            mixed_step.contains(
                "L1: subject:\"[ROUTE:A_B]\" -subject:\"[ROUTE:A-B-L2]\" -subject:\"[ROUTE:A_B_L3]\""
            ),
            "mixed_step={mixed_step}"
        );
        assert!(
            !mixed_step.contains("L1: subject:\"[ROUTE:A_B]\" -subject:\"[ROUTE:A-B]\""),
            "equal-length variant must not cause circular exclusion: {mixed_step}"
        );
        assert!(
            mixed_step.contains("L3: subject:\"[ROUTE:A-B-L2]\""),
            "mixed_step={mixed_step}"
        );

        // Single short route suggests "{route}-L2"
        let single = parse_notify_route_args(&json!({"notify_route": "solo-1"})).unwrap();
        let out_single =
            evaluate_route_guard("pc.dsh_run_start", &single, RequireNotifyRouteMode::Enforce)
                .unwrap();
        assert!(out_single.next_required_steps[0].contains("subject:\"[ROUTE:SOLO-1]\""));
        assert!(out_single.next_required_steps[0].contains("SOLO-1-L2"));
        assert!(out_single.next_required_steps[1].contains("pc.dsh_run_status"));

        // Single 24-char route must NOT suggest an invalid 27-char "{route}-L2" tag
        let max_route = "A".repeat(email_notify::MAX_NOTIFY_ROUTE_CHARS);
        let max_parsed = parse_notify_route_args(&json!({"notify_route": max_route})).unwrap();
        let out_max = evaluate_route_guard(
            "pc.dsh_run_start",
            &max_parsed,
            RequireNotifyRouteMode::Enforce,
        )
        .unwrap();
        let max_step = &out_max.next_required_steps[0];
        assert!(
            !max_step.contains(&format!("{max_route}-L2")),
            "must not suggest >24 char tag: {max_step}"
        );
        assert!(max_step.contains("<= 24 chars"), "max_step={max_step}");
    }

    #[test]
    fn test_dsh_and_agy_run_start_reject_unrouted_under_enforce() {
        let (mut cfg, _tmp) = Config::test_with_temp_dir("route-guard-enforce");
        cfg.allow_actions = true;
        cfg.allow_agy_auto = true;
        cfg.require_notify_route = RequireNotifyRouteMode::Enforce;

        let dsh_err = dsh_run_start(&json!({"prompt": "hi", "cwd": "/tmp"}), &cfg).unwrap_err();
        assert!(
            dsh_err.contains("notify_route or notify_route_lanes is required"),
            "dsh_err={dsh_err}"
        );
        assert!(dsh_err.contains("allow_default_route: true"));

        let agy_err = agy_run_start(&json!({"prompt": "hi", "cwd": "/tmp"}), &cfg).unwrap_err();
        assert!(
            agy_err.contains("notify_route or notify_route_lanes is required"),
            "agy_err={agy_err}"
        );
        assert!(agy_err.contains("allow_default_route: true"));
    }

    #[test]
    fn test_tool_definitions_expose_allow_default_route_and_route_guidance() {
        let cfg = Config::test_default();
        let mut policy = cfg.tool_policy();
        policy.allow_actions = true;
        policy.allow_agy_auto = true;
        let defs = crate::tools::tool_definitions(policy, &cfg);

        for tool_name in ["pc.dsh_run_start", "pc.agy_run_start"] {
            let def = defs
                .iter()
                .find(|t| t["name"] == tool_name)
                .unwrap_or_else(|| panic!("missing tool {tool_name}"));
            let props = &def["inputSchema"]["properties"];
            assert_eq!(props["allow_default_route"]["type"], "boolean");
            assert_eq!(props["allow_default_route"]["default"], false);
            let lanes_desc = props["notify_route_lanes"]["description"]
                .as_str()
                .unwrap_or_default();
            assert!(
                lanes_desc.contains("2-lane") || lanes_desc.contains("L2"),
                "{tool_name} notify_route_lanes desc={lanes_desc}"
            );
        }
    }
}
