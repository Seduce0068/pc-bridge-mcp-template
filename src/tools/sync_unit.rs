use super::req_str;
use crate::proc::{CmdOutput, run_command_with_timeout};
use crate::security::{Config, is_valid_sync_unit_name};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

const SYSTEMCTL_PATH: &str = "/usr/bin/systemctl";
const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(8);
const SYSTEMCTL_MAX_OUTPUT_BYTES: usize = 8 * 1024;
const TRIGGER_COOLDOWN: Duration = Duration::from_secs(45);

static TRIGGER_STATE: LazyLock<Mutex<HashMap<String, Instant>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(Clone, Debug, PartialEq, Eq)]
struct UnitState {
    active_state: String,
    sub_state: String,
    invocation_id: String,
}

impl UnitState {
    fn unknown() -> Self {
        Self {
            active_state: "unknown".to_string(),
            sub_state: "unknown".to_string(),
            invocation_id: String::new(),
        }
    }

    fn is_already_active(&self) -> bool {
        matches!(
            self.active_state.as_str(),
            "activating" | "active" | "reloading"
        )
    }
}

fn parse_unit_state(stdout: &str) -> UnitState {
    let mut active_state = String::new();
    let mut sub_state = String::new();
    let mut invocation_id = String::new();
    for line in stdout.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key.trim() {
            "ActiveState" => active_state = value.trim().to_string(),
            "SubState" => sub_state = value.trim().to_string(),
            "InvocationID" => invocation_id = value.trim().to_string(),
            _ => {}
        }
    }
    UnitState {
        active_state,
        sub_state,
        invocation_id,
    }
}

trait SystemctlRunner {
    fn run(&self, args: &[&str]) -> Result<CmdOutput, String>;
}

struct RealSystemctlRunner;

impl SystemctlRunner for RealSystemctlRunner {
    fn run(&self, args: &[&str]) -> Result<CmdOutput, String> {
        run_command_with_timeout(
            SYSTEMCTL_PATH,
            args,
            None,
            None,
            SYSTEMCTL_TIMEOUT,
            SYSTEMCTL_MAX_OUTPUT_BYTES,
        )
    }
}

fn show_unit_state(runner: &impl SystemctlRunner, unit: &str) -> Result<UnitState, String> {
    let out = runner.run(&[
        "--user",
        "show",
        "-p",
        "ActiveState,SubState,InvocationID",
        unit,
    ])?;
    if out.status_code != 0 {
        let detail = if !out.stderr.trim().is_empty() {
            out.stderr.trim()
        } else {
            out.stdout.trim()
        };
        return Err(format!(
            "systemctl --user show {unit} failed (exit={}): {detail}",
            out.status_code
        ));
    }
    Ok(parse_unit_state(&out.stdout))
}

fn format_trigger_response(
    unit: &str,
    accepted: bool,
    already_active: bool,
    state: &UnitState,
    post_show_error: Option<&str>,
) -> Result<String, String> {
    let mut body = json!({
        "unit": unit,
        "accepted": accepted,
        "already_active": already_active,
        "active_state": state.active_state,
        "sub_state": state.sub_state,
        "invocation_id": state.invocation_id,
    });
    if let Some(err) = post_show_error {
        body["post_show_error"] = Value::String(err.to_string());
    }
    serde_json::to_string_pretty(&body).map_err(|e| e.to_string())
}

pub(super) fn pc_trigger_sync_unit(args: &Value, config: &Config) -> Result<String, String> {
    trigger_sync_unit_with(
        args,
        config,
        &TRIGGER_STATE,
        &RealSystemctlRunner,
        Instant::now(),
        TRIGGER_COOLDOWN,
    )
}

fn trigger_sync_unit_with(
    args: &Value,
    config: &Config,
    state_lock: &Mutex<HashMap<String, Instant>>,
    runner: &impl SystemctlRunner,
    now: Instant,
    cooldown: Duration,
) -> Result<String, String> {
    if !config.allow_actions {
        return Err("action disabled (Phase 1): set PC_BRIDGE_ALLOW_ACTIONS=true".to_string());
    }
    if let Some(obj) = args.as_object() {
        for key in obj.keys() {
            if key != "unit" {
                return Err(format!("unexpected parameter: {key}"));
            }
        }
    }
    let unit = req_str(args, "unit")?;
    if config.sync_unit_allowlist.is_empty() {
        return Err("sync_unit_allowlist is empty (fail-closed)".to_string());
    }
    if !is_valid_sync_unit_name(unit) {
        return Err(format!("invalid systemd service unit name: '{unit}'"));
    }
    if !config.sync_unit_allowlist.iter().any(|u| u == unit) {
        return Err(format!(
            "unit '{unit}' is not in sync_unit_allowlist (allowed: {})",
            config.sync_unit_allowlist.join(", ")
        ));
    }

    let mut last_triggered = state_lock
        .lock()
        .map_err(|_| "trigger_sync_unit lock poisoned".to_string())?;

    let pre_state = show_unit_state(runner, unit)?;
    if pre_state.is_already_active() {
        eprintln!(
            "INFO: pc-bridge-mcp trigger_sync_unit unit={unit} accepted=false already_active=true active_state={} sub_state={} invocation_id={}",
            pre_state.active_state, pre_state.sub_state, pre_state.invocation_id
        );
        return format_trigger_response(unit, false, true, &pre_state, None);
    }

    if let Some(&last) = last_triggered.get(unit) {
        let elapsed = now.saturating_duration_since(last);
        if elapsed < cooldown {
            let remaining_secs = cooldown.saturating_sub(elapsed).as_secs().max(1);
            eprintln!(
                "INFO: pc-bridge-mcp trigger_sync_unit unit={unit} accepted=false already_active=false cooldown_remaining_secs={remaining_secs} active_state={} sub_state={} invocation_id={}",
                pre_state.active_state, pre_state.sub_state, pre_state.invocation_id
            );
            return Err(format!(
                "unit '{unit}' is in cooldown ({remaining_secs}s remaining)"
            ));
        }
    }

    let start_out = runner.run(&["--user", "start", "--no-block", unit])?;
    if start_out.status_code != 0 {
        let detail = if !start_out.stderr.trim().is_empty() {
            start_out.stderr.trim()
        } else {
            start_out.stdout.trim()
        };
        return Err(format!(
            "systemctl --user start --no-block {unit} failed (exit={}): {detail}",
            start_out.status_code
        ));
    }

    last_triggered.insert(unit.to_string(), now);

    let (post_state, post_show_error) = match show_unit_state(runner, unit) {
        Ok(state) => (state, None),
        Err(err) => {
            eprintln!("WARN: pc-bridge-mcp trigger_sync_unit post-show failed unit={unit}: {err}");
            (UnitState::unknown(), Some(err))
        }
    };
    eprintln!(
        "INFO: pc-bridge-mcp trigger_sync_unit unit={unit} accepted=true already_active=false active_state={} sub_state={} invocation_id={}",
        post_state.active_state, post_state.sub_state, post_state.invocation_id
    );
    format_trigger_response(unit, true, false, &post_state, post_show_error.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::{default_sync_unit_allowlist, parse_sync_unit_allowlist};
    use std::cell::RefCell;
    use std::collections::VecDeque;

    struct MockRunner {
        responses: RefCell<VecDeque<Result<CmdOutput, String>>>,
        recorded_args: RefCell<Vec<Vec<String>>>,
    }

    impl MockRunner {
        fn new(responses: Vec<Result<CmdOutput, String>>) -> Self {
            Self {
                responses: RefCell::new(responses.into()),
                recorded_args: RefCell::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<Vec<String>> {
            self.recorded_args.borrow().clone()
        }
    }

    impl SystemctlRunner for MockRunner {
        fn run(&self, args: &[&str]) -> Result<CmdOutput, String> {
            self.recorded_args
                .borrow_mut()
                .push(args.iter().map(|s| (*s).to_string()).collect());
            self.responses
                .borrow_mut()
                .pop_front()
                .expect("unexpected systemctl call in mock")
        }
    }

    fn ok_out(stdout: &str) -> Result<CmdOutput, String> {
        Ok(CmdOutput {
            status_code: 0,
            stdout: stdout.to_string(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        })
    }

    fn err_out(code: i32, stderr: &str) -> Result<CmdOutput, String> {
        Ok(CmdOutput {
            status_code: code,
            stdout: String::new(),
            stderr: stderr.to_string(),
            stdout_truncated: false,
            stderr_truncated: false,
        })
    }

    fn action_cfg() -> Config {
        Config {
            allow_actions: true,
            ..Config::test_default()
        }
    }

    #[test]
    fn test_sync_unit_name_validation_and_allowlist_parsing() {
        assert_eq!(
            default_sync_unit_allowlist(),
            vec!["all-repos-notebook.service"]
        );
        assert_eq!(
            parse_sync_unit_allowlist(None),
            vec!["all-repos-notebook.service"]
        );
        assert!(parse_sync_unit_allowlist(Some("")).is_empty());
        assert!(parse_sync_unit_allowlist(Some("   ")).is_empty());
        assert!(
            parse_sync_unit_allowlist(Some(
                "foo@bar.service,../evil.service,-flag.service,a/b.service,foo..bar.service,foo.timer,.service"
            ))
            .is_empty()
        );
        assert_eq!(
            parse_sync_unit_allowlist(Some(
                "all-repos-notebook.service,custom_sync-1.2.service,all-repos-notebook.service,bad@1.service"
            )),
            vec!["all-repos-notebook.service", "custom_sync-1.2.service"]
        );
    }

    #[test]
    fn test_trigger_rejects_phase1_and_invalid_or_unlisted_units() {
        let lock = Mutex::new(HashMap::new());
        let runner = MockRunner::new(vec![]);
        let now = Instant::now();

        let phase1_cfg = Config::test_default();
        let err = trigger_sync_unit_with(
            &json!({ "unit": "all-repos-notebook.service" }),
            &phase1_cfg,
            &lock,
            &runner,
            now,
            TRIGGER_COOLDOWN,
        )
        .unwrap_err();
        assert!(err.contains("action disabled (Phase 1)"));

        let cfg = action_cfg();
        for bad in [
            "",
            "all-repos-notebook.timer",
            "foo@bar.service",
            "../all-repos-notebook.service",
            "foo/bar.service",
            "-all-repos-notebook.service",
            "foo..bar.service",
            ".service",
            "all-repos-notebook.service ",
        ] {
            let err = trigger_sync_unit_with(
                &json!({ "unit": bad }),
                &cfg,
                &lock,
                &runner,
                now,
                TRIGGER_COOLDOWN,
            )
            .unwrap_err();
            assert!(
                err.contains("invalid systemd service unit name"),
                "unit={bad}, err={err}"
            );
        }

        let unlisted_err = trigger_sync_unit_with(
            &json!({ "unit": "other-unit.service" }),
            &cfg,
            &lock,
            &runner,
            now,
            TRIGGER_COOLDOWN,
        )
        .unwrap_err();
        assert!(unlisted_err.contains("not in sync_unit_allowlist"));

        let empty_cfg = Config {
            sync_unit_allowlist: Vec::new(),
            ..action_cfg()
        };
        let empty_err = trigger_sync_unit_with(
            &json!({ "unit": "all-repos-notebook.service" }),
            &empty_cfg,
            &lock,
            &runner,
            now,
            TRIGGER_COOLDOWN,
        )
        .unwrap_err();
        assert!(empty_err.contains("sync_unit_allowlist is empty"));

        let extra_arg_err = trigger_sync_unit_with(
            &json!({ "unit": "all-repos-notebook.service", "wait": true }),
            &cfg,
            &lock,
            &runner,
            now,
            TRIGGER_COOLDOWN,
        )
        .unwrap_err();
        assert!(extra_arg_err.contains("unexpected parameter: wait"));

        assert!(runner.calls().is_empty());
    }

    #[test]
    fn test_trigger_skips_when_already_active() {
        let cfg = action_cfg();
        for (active_state, sub_state) in [
            ("activating", "start"),
            ("active", "running"),
            ("reloading", "reload"),
        ] {
            let lock = Mutex::new(HashMap::new());
            let runner = MockRunner::new(vec![ok_out(&format!(
                "ActiveState={active_state}\nSubState={sub_state}\nInvocationID=inv-existing-123\n"
            ))]);
            let resp = trigger_sync_unit_with(
                &json!({ "unit": "all-repos-notebook.service" }),
                &cfg,
                &lock,
                &runner,
                Instant::now(),
                TRIGGER_COOLDOWN,
            )
            .unwrap();
            let parsed: Value = serde_json::from_str(&resp).unwrap();
            assert_eq!(parsed["unit"], "all-repos-notebook.service");
            assert_eq!(parsed["accepted"], false);
            assert_eq!(parsed["already_active"], true);
            assert_eq!(parsed["active_state"], active_state);
            assert_eq!(parsed["sub_state"], sub_state);
            assert_eq!(parsed["invocation_id"], "inv-existing-123");
            assert!(parsed.get("post_show_error").is_none());
            assert_eq!(runner.calls().len(), 1);
            assert_eq!(
                runner.calls()[0],
                vec![
                    "--user",
                    "show",
                    "-p",
                    "ActiveState,SubState,InvocationID",
                    "all-repos-notebook.service"
                ]
            );
        }
    }

    #[test]
    fn test_parse_unit_state_key_value_order_independent() {
        let state = parse_unit_state(
            "\nInvocationID=inv-reordered-42\nIgnoredKey=foo=bar\nSubState=running\nActiveState=active\nmalformed-line\n",
        );
        assert_eq!(
            state,
            UnitState {
                active_state: "active".to_string(),
                sub_state: "running".to_string(),
                invocation_id: "inv-reordered-42".to_string(),
            }
        );

        let empty_invocation =
            parse_unit_state("SubState=dead\nActiveState=inactive\nInvocationID=\n");
        assert_eq!(
            empty_invocation,
            UnitState {
                active_state: "inactive".to_string(),
                sub_state: "dead".to_string(),
                invocation_id: String::new(),
            }
        );
    }

    #[test]
    fn test_trigger_starts_and_enforces_per_unit_cooldown() {
        let cfg = Config {
            sync_unit_allowlist: vec![
                "all-repos-notebook.service".to_string(),
                "secondary-sync.service".to_string(),
            ],
            ..action_cfg()
        };
        let lock = Mutex::new(HashMap::new());
        let t0 = Instant::now();
        let cooldown = Duration::from_secs(45);

        let runner = MockRunner::new(vec![
            // 1st trigger: pre-show (inactive) -> start -> post-show (activating)
            ok_out("ActiveState=inactive\nSubState=dead\nInvocationID=inv-old\n"),
            ok_out(""),
            ok_out("InvocationID=inv-new-1\nSubState=start\nActiveState=activating\n"),
            // 2nd trigger within cooldown: pre-show (inactive) -> rejected by cooldown (no start)
            ok_out("ActiveState=inactive\nSubState=dead\nInvocationID=inv-new-1\n"),
            // Different unit during 1st unit's cooldown: allowed
            ok_out("ActiveState=inactive\nSubState=dead\nInvocationID=\n"),
            ok_out(""),
            ok_out("ActiveState=activating\nSubState=start\nInvocationID=inv-sec-1\n"),
            // 1st unit after cooldown elapsed: allowed again
            ok_out("ActiveState=inactive\nSubState=dead\nInvocationID=inv-new-1\n"),
            ok_out(""),
            ok_out("ActiveState=activating\nSubState=start\nInvocationID=inv-new-2\n"),
        ]);

        let resp1 = trigger_sync_unit_with(
            &json!({ "unit": "all-repos-notebook.service" }),
            &cfg,
            &lock,
            &runner,
            t0,
            cooldown,
        )
        .unwrap();
        let parsed1: Value = serde_json::from_str(&resp1).unwrap();
        assert_eq!(parsed1["accepted"], true);
        assert_eq!(parsed1["already_active"], false);
        assert_eq!(parsed1["active_state"], "activating");
        assert_eq!(parsed1["sub_state"], "start");
        assert_eq!(parsed1["invocation_id"], "inv-new-1");
        assert!(parsed1.get("post_show_error").is_none());

        let err2 = trigger_sync_unit_with(
            &json!({ "unit": "all-repos-notebook.service" }),
            &cfg,
            &lock,
            &runner,
            t0 + Duration::from_secs(10),
            cooldown,
        )
        .unwrap_err();
        assert!(err2.contains("in cooldown"), "err2={err2}");
        assert!(err2.contains("35s remaining"), "err2={err2}");

        let resp_other = trigger_sync_unit_with(
            &json!({ "unit": "secondary-sync.service" }),
            &cfg,
            &lock,
            &runner,
            t0 + Duration::from_secs(10),
            cooldown,
        )
        .unwrap();
        let parsed_other: Value = serde_json::from_str(&resp_other).unwrap();
        assert_eq!(parsed_other["accepted"], true);
        assert_eq!(parsed_other["invocation_id"], "inv-sec-1");

        let resp3 = trigger_sync_unit_with(
            &json!({ "unit": "all-repos-notebook.service" }),
            &cfg,
            &lock,
            &runner,
            t0 + Duration::from_secs(45),
            cooldown,
        )
        .unwrap();
        let parsed3: Value = serde_json::from_str(&resp3).unwrap();
        assert_eq!(parsed3["accepted"], true);
        assert_eq!(parsed3["invocation_id"], "inv-new-2");

        let calls = runner.calls();
        assert_eq!(calls.len(), 10);
        assert_eq!(
            calls[1],
            vec![
                "--user",
                "start",
                "--no-block",
                "all-repos-notebook.service"
            ]
        );
    }

    #[test]
    fn test_trigger_post_show_failure_returns_unknown_state_instead_of_stale_pre_state() {
        let cfg = action_cfg();
        let lock = Mutex::new(HashMap::new());
        let t0 = Instant::now();

        let runner = MockRunner::new(vec![
            ok_out("ActiveState=inactive\nSubState=dead\nInvocationID=inv-stale\n"),
            ok_out(""),
            err_out(1, "Failed to connect to bus: Connection refused"),
        ]);

        let resp = trigger_sync_unit_with(
            &json!({ "unit": "all-repos-notebook.service" }),
            &cfg,
            &lock,
            &runner,
            t0,
            TRIGGER_COOLDOWN,
        )
        .unwrap();
        let parsed: Value = serde_json::from_str(&resp).unwrap();
        assert_eq!(parsed["unit"], "all-repos-notebook.service");
        assert_eq!(parsed["accepted"], true);
        assert_eq!(parsed["already_active"], false);
        assert_eq!(parsed["active_state"], "unknown");
        assert_eq!(parsed["sub_state"], "unknown");
        assert_eq!(parsed["invocation_id"], "");
        let post_err = parsed["post_show_error"]
            .as_str()
            .expect("post_show_error must be present when post-show fails");
        assert!(
            post_err.contains("Connection refused"),
            "post_show_error={post_err}"
        );
        assert!(
            lock.lock()
                .unwrap()
                .contains_key("all-repos-notebook.service")
        );
    }

    #[test]
    fn test_trigger_propagates_systemctl_errors_without_recording_cooldown() {
        let cfg = action_cfg();
        let lock = Mutex::new(HashMap::new());
        let t0 = Instant::now();

        let runner = MockRunner::new(vec![
            ok_out("ActiveState=inactive\nSubState=dead\nInvocationID=\n"),
            err_out(5, "Unit all-repos-notebook.service not found."),
        ]);
        let err = trigger_sync_unit_with(
            &json!({ "unit": "all-repos-notebook.service" }),
            &cfg,
            &lock,
            &runner,
            t0,
            TRIGGER_COOLDOWN,
        )
        .unwrap_err();
        assert!(err.contains("systemctl --user start --no-block"));
        assert!(err.contains("not found"));
        assert!(lock.lock().unwrap().is_empty());
    }
}
