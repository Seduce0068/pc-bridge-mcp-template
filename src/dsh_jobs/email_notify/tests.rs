use super::*;
use crate::dsh_jobs::registry::{JobRegistry, SpawnSpec};
use crate::dsh_jobs::spawn::spawn_job_in_registry_full;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;

fn test_config() -> Config {
    let mut cfg = Config::test_default();
    cfg.token = "bridge-token-123456789".to_string();
    cfg.ntfy_topic = Some("ntfy-secret-topic".to_string());
    cfg
}

fn active_config(cfg: &Config) -> EmailNotifyConfig {
    EmailNotifyConfig::from_raw_values(
        Some("true"),
        Some("ops@example.com"),
        Some("stub-gwscli"),
        Some("15"),
        "gwscli",
        cfg,
    )
}

fn sample_fields(job_id: &str) -> DoneEmailFields {
    DoneEmailFields {
        harness: "dsh".to_string(),
        status: "completed".to_string(),
        job_id: job_id.to_string(),
        exit_code: Some(0),
        repo: "pc-bridge-mcp".to_string(),
        pr: None,
        summary: "run checks".to_string(),
        ..Default::default()
    }
}

#[test]
fn test_default_disabled_and_invalid_email_noop() {
    let cfg = test_config();
    let disabled = EmailNotifyConfig::from_raw_values(
        None,
        Some("ops@example.com"),
        None,
        None,
        "gwscli",
        &cfg,
    );
    assert!(!disabled.is_active());
    let flag_false = EmailNotifyConfig::from_raw_values(
        Some("false"),
        Some("ops@example.com"),
        None,
        None,
        "gwscli",
        &cfg,
    );
    assert!(!flag_false.is_active());

    let (tx, rx) = mpsc::sync_channel(EMAIL_QUEUE_CAPACITY);
    let guard = EmailOnceGuard::new();
    let fields = sample_fields("dsh-1-1");
    assert_eq!(
        dispatch_job_email(&disabled, &guard, &fields, &tx),
        EnqueueOutcome::Disabled
    );
    assert!(rx.try_recv().is_err());

    for bad_to in [
        "not-an-email",
        "a@b",
        "a@b..com",
        "a@-b.com",
        "a@b.com\nBcc: x@example.com",
        "a b@example.com",
    ] {
        let invalid = EmailNotifyConfig::from_raw_values(
            Some("true"),
            Some(bad_to),
            None,
            None,
            "gwscli",
            &cfg,
        );
        assert!(!invalid.is_active(), "bad_to={bad_to:?}");
        assert_eq!(
            dispatch_job_email(&invalid, &guard, &fields, &tx),
            EnqueueOutcome::Disabled
        );
    }
    assert!(rx.try_recv().is_err());
}

#[test]
fn test_config_path_override_and_timeout_clamp() {
    let cfg = test_config();
    let active = EmailNotifyConfig::from_raw_values(
        Some("1"),
        Some(" ops@example.com "),
        None,
        Some("9999"),
        "gwscli",
        &cfg,
    );
    assert!(active.is_active());
    assert_eq!(active.to, "ops@example.com");
    assert_eq!(active.gwscli_path, "gwscli");
    assert_eq!(active.timeout, Duration::from_secs(MAX_EMAIL_TIMEOUT_SECS));

    let custom = EmailNotifyConfig::from_raw_values(
        Some("true"),
        Some("ops@example.com"),
        Some(" /custom/gwscli "),
        Some("0"),
        "gwscli",
        &cfg,
    );
    assert_eq!(custom.gwscli_path, "/custom/gwscli");
    assert_eq!(custom.timeout, Duration::from_secs(MIN_EMAIL_TIMEOUT_SECS));

    let invalid_timeout = EmailNotifyConfig::from_raw_values(
        Some("true"),
        Some("ops@example.com"),
        None,
        Some("not-a-number"),
        "gwscli",
        &cfg,
    );
    assert_eq!(
        invalid_timeout.timeout,
        Duration::from_secs(DEFAULT_EMAIL_TIMEOUT_SECS)
    );
}

#[test]
fn test_resolve_gwscli_program_home_dynamic_fallback() {
    assert_eq!(resolve_gwscli_program_from_home(None), "gwscli");
    let unique = format!(
        "pc-bridge-email-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    );
    let home = std::env::temp_dir().join(unique);
    let bin_dir = home.join(".local/bin");
    fs::create_dir_all(&bin_dir).unwrap();
    assert_eq!(resolve_gwscli_program_from_home(Some(&home)), "gwscli");
    let bin = bin_dir.join("gwscli");
    fs::write(&bin, b"#!/bin/sh\nexit 0\n").unwrap();
    assert_eq!(
        resolve_gwscli_program_from_home(Some(&home)),
        bin.display().to_string()
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn test_duplicate_job_email_suppressed_by_once_guard() {
    let cfg = test_config();
    let active = active_config(&cfg);
    let (tx, rx) = mpsc::sync_channel(EMAIL_QUEUE_CAPACITY);
    let guard = EmailOnceGuard::new();
    let fields = sample_fields("dsh-dup-1");
    assert_eq!(
        dispatch_job_email(&active, &guard, &fields, &tx),
        EnqueueOutcome::Queued
    );
    assert_eq!(
        dispatch_job_email(&active, &guard, &fields, &tx),
        EnqueueOutcome::Duplicate
    );
    assert!(rx.try_recv().is_ok());
    assert!(rx.try_recv().is_err());
}

#[test]
fn test_queue_full_drops_without_blocking() {
    let cfg = test_config();
    let active = active_config(&cfg);
    let (tx, rx) = mpsc::sync_channel(EMAIL_QUEUE_CAPACITY);
    let started = Instant::now();
    for idx in 0..EMAIL_QUEUE_CAPACITY {
        let guard = EmailOnceGuard::new();
        let mut fields = sample_fields("dsh-q");
        fields.job_id = format!("dsh-q-{idx}");
        assert_eq!(
            dispatch_job_email(&active, &guard, &fields, &tx),
            EnqueueOutcome::Queued
        );
    }
    let guard = EmailOnceGuard::new();
    let mut fields = sample_fields("dsh-q");
    fields.job_id = "dsh-q-overflow".to_string();
    assert_eq!(
        dispatch_job_email(&active, &guard, &fields, &tx),
        EnqueueOutcome::QueueFull
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "queue-full path blocked: {:?}",
        started.elapsed()
    );
    let mut queued = 0;
    while rx.try_recv().is_ok() {
        queued += 1;
    }
    assert_eq!(queued, EMAIL_QUEUE_CAPACITY);

    drop(rx);
    let guard = EmailOnceGuard::new();
    let mut fields = sample_fields("dsh-q");
    fields.job_id = "dsh-q-disconnected".to_string();
    assert_eq!(
        dispatch_job_email(&active, &guard, &fields, &tx),
        EnqueueOutcome::QueueDisconnected
    );
}

#[test]
fn test_payload_sanitizes_control_bidi_newlines_and_secrets() {
    let cfg = test_config();
    let active = active_config(&cfg);
    let mut fields = sample_fields("dsh-1-2");
    fields.repo = "repo\n\u{202E}name".to_string();
    fields.summary = format!(
        "fix PR #123\r\nline\u{202E}\u{2066} token=topsecret123 {} {}",
        cfg.token,
        "x".repeat(400)
    );
    let message = build_email_message(&active, &fields).unwrap();
    assert_eq!(message.to, "ops@example.com");
    assert_eq!(
        message.subject,
        "[DSH-DONE] DSH completed dsh-1-2 (repo_name)"
    );
    assert!(!message.subject.contains('\u{202E}'));
    assert!(!message.subject.chars().any(char::is_control));

    let lines: Vec<&str> = message.body.split('\n').collect();
    assert_eq!(lines.len(), 6);
    assert_eq!(lines[0], "job_id: dsh-1-2");
    assert_eq!(lines[1], "status: completed");
    assert_eq!(lines[2], "exit_code: 0");
    assert_eq!(lines[3], "repo: repo_name");
    assert_eq!(lines[4], "pr: #123");
    assert!(lines[5].starts_with("summary: "));
    for line in &lines {
        assert!(!contains_forbidden(line), "forbidden char in {line:?}");
    }
    assert!(!message.body.contains("topsecret123"));
    assert!(!message.body.contains(&cfg.token));
    assert!(!message.body.contains("ntfy-secret-topic"));
    assert!(message.body.contains("[REDACTED]"));
    let summary_value = lines[5].strip_prefix("summary: ").unwrap();
    assert!(summary_value.chars().count() <= MAX_SUMMARY_CHARS);
}

#[test]
fn test_payload_field_limits_and_pr_whitelist() {
    let cfg = test_config();
    let active = active_config(&cfg);
    let mut fields = sample_fields("agy-5-1");
    fields.harness = "agy".to_string();
    fields.status = "timed_out".to_string();
    fields.exit_code = None;
    fields.repo = "r".repeat(250);
    fields.pr = Some("https://github.com/Seduce0068/pc-bridge-mcp/pull/81".to_string());
    fields.summary = "あ".repeat(500);
    let message = build_email_message(&active, &fields).unwrap();
    assert!(
        message
            .subject
            .starts_with("[DSH-DONE] AGY timed_out agy-5-1 ("),
        "subject={}",
        message.subject
    );
    assert!(message.subject.chars().count() <= MAX_SUBJECT_CHARS);
    let lines: Vec<&str> = message.body.split('\n').collect();
    assert_eq!(lines.len(), 6);
    assert_eq!(lines[2], "exit_code: none");
    assert_eq!(
        lines[4],
        "pr: https://github.com/Seduce0068/pc-bridge-mcp/pull/81"
    );
    let repo_value = lines[3].strip_prefix("repo: ").unwrap();
    assert_eq!(repo_value.chars().count(), MAX_REPO_CHARS);
    let summary_value = lines[5].strip_prefix("summary: ").unwrap();
    assert_eq!(summary_value.chars().count(), MAX_SUMMARY_CHARS);

    fields.pr = Some("https://evil.example/pull/1\nBcc: x@example.com".to_string());
    fields.repo = "../../secret".to_string();
    let sanitized = build_email_message(&active, &fields).unwrap();
    assert!(sanitized.body.contains("\npr: none\n"));
    assert!(!sanitized.body.contains("evil.example"));
    assert!(!sanitized.body.contains("../"));
    assert!(!contains_forbidden(&sanitized.subject));
}

#[test]
fn test_payload_rejects_invalid_whitelisted_fields() {
    let cfg = test_config();
    let active = active_config(&cfg);

    let mut fields = sample_fields("dsh-1-1");
    fields.harness = "dsh\nBcc: x".to_string();
    assert!(build_email_message(&active, &fields).is_err());

    let mut fields = sample_fields("dsh-1-2");
    fields.status = "completed\r\nBcc: x".to_string();
    assert!(build_email_message(&active, &fields).is_err());

    let mut fields = sample_fields("bad id");
    fields.status = "failed".to_string();
    assert!(build_email_message(&active, &fields).is_err());

    let long_id = "d".repeat(MAX_JOB_ID_CHARS + 1);
    let fields = sample_fields(&long_id);
    assert!(build_email_message(&active, &fields).is_err());
}

#[test]
fn test_extract_and_normalize_pr_refs() {
    assert_eq!(
        extract_pr_ref("fix https://github.com/Seduce0068/pc-bridge-mcp/pull/81 thanks").as_deref(),
        Some("https://github.com/Seduce0068/pc-bridge-mcp/pull/81")
    );
    assert_eq!(
        normalize_pr_ref("https://github.com/Seduce0068/pc-bridge-mcp/pull/81/files").as_deref(),
        Some("https://github.com/Seduce0068/pc-bridge-mcp/pull/81")
    );
    assert_eq!(extract_pr_ref("PR #42, please").as_deref(), Some("#42"));
    assert_eq!(extract_pr_ref("no pr reference here"), None);
    assert_eq!(
        normalize_pr_ref("https://github.com/a/b/pull/not-a-number"),
        None
    );
    assert_eq!(normalize_pr_ref("#1234567890"), None);
    assert_eq!(normalize_pr_ref("#42\nBcc: x"), None);
}

#[test]
fn test_circuit_breaker_opens_after_three_failures_and_half_open_recovers() {
    assert_eq!(CIRCUIT_FAILURE_THRESHOLD, 3);
    assert_eq!(CIRCUIT_COOLDOWN, Duration::from_secs(600));
    let t0 = Instant::now();
    let mut breaker = CircuitBreaker::new(CIRCUIT_FAILURE_THRESHOLD, CIRCUIT_COOLDOWN);

    for _ in 0..2 {
        assert!(breaker.allow_request(t0));
        breaker.record_failure(t0);
        assert_eq!(breaker.state(), CircuitState::Closed);
    }
    assert!(breaker.allow_request(t0));
    breaker.record_failure(t0);
    assert_eq!(breaker.state(), CircuitState::Open);
    assert!(!breaker.allow_request(t0 + Duration::from_secs(599)));

    let after_cooldown = t0 + CIRCUIT_COOLDOWN;
    assert!(breaker.allow_request(after_cooldown));
    assert_eq!(breaker.state(), CircuitState::HalfOpen);
    assert!(!breaker.allow_request(after_cooldown));
    breaker.record_success();
    assert_eq!(breaker.state(), CircuitState::Closed);
    assert!(breaker.allow_request(after_cooldown + Duration::from_secs(1)));
}

#[test]
fn test_circuit_breaker_half_open_failure_reopens() {
    let t0 = Instant::now();
    let mut breaker = CircuitBreaker::new(CIRCUIT_FAILURE_THRESHOLD, CIRCUIT_COOLDOWN);
    for _ in 0..CIRCUIT_FAILURE_THRESHOLD {
        assert!(breaker.allow_request(t0));
        breaker.record_failure(t0);
    }
    assert_eq!(breaker.state(), CircuitState::Open);

    let first_trial = t0 + CIRCUIT_COOLDOWN;
    assert!(breaker.allow_request(first_trial));
    assert_eq!(breaker.state(), CircuitState::HalfOpen);
    breaker.record_failure(first_trial);
    assert_eq!(breaker.state(), CircuitState::Open);
    assert!(!breaker.allow_request(first_trial + Duration::from_secs(599)));

    let second_trial = first_trial + CIRCUIT_COOLDOWN;
    assert!(breaker.allow_request(second_trial));
    assert_eq!(breaker.state(), CircuitState::HalfOpen);
    breaker.record_success();
    assert_eq!(breaker.state(), CircuitState::Closed);
}

#[test]
fn test_worker_respects_open_circuit_breaker() {
    let cfg = test_config();
    let active = active_config(&cfg);
    let (tx, rx) = mpsc::sync_channel(EMAIL_QUEUE_CAPACITY);
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_for_sender = Arc::clone(&calls);
    let sender: EmailSender = Arc::new(move |_cfg, _message| {
        calls_for_sender.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err("mock failure".to_string())
    });
    let handle = thread::spawn(move || {
        run_worker(
            rx,
            sender,
            CircuitBreaker::new(CIRCUIT_FAILURE_THRESHOLD, CIRCUIT_COOLDOWN),
            LrfLaneSelector::from_raw_values(None, None),
        )
    });
    for idx in 0..5 {
        let guard = EmailOnceGuard::new();
        let mut fields = sample_fields("dsh-w");
        fields.job_id = format!("dsh-w-{idx}");
        assert_eq!(
            dispatch_job_email(&active, &guard, &fields, &tx),
            EnqueueOutcome::Queued
        );
    }
    drop(tx);
    handle.join().unwrap();
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        CIRCUIT_FAILURE_THRESHOLD as usize
    );
}

#[cfg(unix)]
#[test]
fn test_spawn_finish_dispatches_stub_gwscli_for_dsh_and_agy() {
    let cfg = test_config();
    for (harness, expected_label) in [("dsh", "DSH"), ("agy", "AGY")] {
        let unique = format!(
            "pc-bridge-email-int-{harness}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        fs::create_dir_all(&dir).unwrap();
        let out = dir.join("args.txt");
        let script = dir.join("gwscli-stub");
        let script_body = format!(
            "#!/bin/sh\nout='{}'\n{{\n  printf '%s\\n' \"$1\" \"$2\" \"$3\" \"$4\" \"$5\" \"$6\"\n  printf '%s\\n' \"$7\"\n  printf '%s\\n' \"$8\"\n  printf 'env=%s\\n' \"${{GOOGLE_LOGTOSTDERR:-}}\"\n}} > \"$out.tmp\"\nmv \"$out.tmp\" \"$out\"\n",
            out.display()
        );
        fs::write(&script, script_body).unwrap();
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).unwrap();
        let active = EmailNotifyConfig::from_raw_values(
            Some("true"),
            Some("ops@example.com"),
            Some(script.display().to_string().as_str()),
            Some("5"),
            "gwscli",
            &cfg,
        );
        let registry = Mutex::new(JobRegistry::new());
        let spec = SpawnSpec {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "exit 0".to_string()],
            cwd: std::env::temp_dir(),
            stdin_data: b"integration check #7".to_vec(),
            permission_mode: "read-only".to_string(),
            timeout_secs: 5,
            set_node_options: false,
            notify_config: None,
            lease_config: None,
            email_notify: Some(active),
        };
        let _record = spawn_job_in_registry_full(
            &registry, spec, 4, harness, None, None, None, None, None, None,
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !out.is_file() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(out.is_file(), "stub gwscli was not invoked for {harness}");
        let text = fs::read_to_string(&out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines.len() >= 8, "unexpected stub output: {text:?}");
        assert_eq!(lines[0], "gmail");
        assert_eq!(lines[1], "send_message");
        assert_eq!(lines[2], "--to");
        assert_eq!(lines[3], "ops@example.com");
        assert_eq!(lines[4], "--subject");
        assert!(
            lines[5].starts_with(&format!("[DSH-DONE] {expected_label} completed {harness}-")),
            "subject={}",
            lines[5]
        );
        assert_eq!(lines[6], "--body");
        assert_eq!(
            lines[7],
            "job_id: ".to_string() + lines[5].split(' ').nth(3).unwrap()
        );
        assert_eq!(lines[8], "status: completed");
        assert_eq!(lines[9], "exit_code: 0");
        assert_eq!(lines[10], "repo: tmp");
        assert_eq!(lines[11], "pr: #7");
        assert!(lines[12].starts_with("summary: integration check #7"));
        assert_eq!(lines[13], "env=1");
        let _ = fs::remove_dir_all(&dir);
    }
}

fn contains_forbidden(value: &str) -> bool {
    value
        .chars()
        .any(|c| c.is_control() || is_bidi_control(c) || matches!(c, '\u{2028}' | '\u{2029}'))
}

#[test]
fn test_validate_notify_route_accepts_and_rejects() {
    assert_eq!(validate_notify_route(" audit-1_ok ").unwrap(), "AUDIT-1_OK");
    assert!(validate_notify_route("").is_err());
    assert!(validate_notify_route("   ").is_err());
    assert!(validate_notify_route("-leading").is_err());
    assert!(validate_notify_route("has space").is_err());
    assert!(validate_notify_route("bad:colon").is_err());
    assert!(validate_notify_route("bad]bracket").is_err());
    assert!(validate_notify_route(&"A".repeat(MAX_NOTIFY_ROUTE_CHARS + 1)).is_err());
}

#[test]
fn test_payload_appends_route_tag_when_configured() {
    let cfg = test_config();
    let active = active_config(&cfg).with_notify_route(Some("audit-01".to_string()));
    let fields = sample_fields("dsh-9-1");
    let message = build_email_message(&active, &fields).unwrap();
    assert_eq!(
        message.subject,
        "[DSH-DONE] DSH completed dsh-9-1 (pc-bridge-mcp) [ROUTE:AUDIT-01]"
    );
    assert_eq!(message.body.split('\n').count(), 6);
}

#[test]
fn test_extract_repo_and_pr_from_multiline_prompt_and_shorthand() {
    let prompt_with_url = "以下の Gemini 作成 PR をレビューしてください。\n\n対象: example-owner/agent-hub PR #73 (https://github.com/example-owner/agent-hub/pull/73)\nhead SHA: af52031";
    assert_eq!(
        extract_repo_and_pr_from_text(prompt_with_url),
        (
            Some("agent-hub".to_string()),
            Some("https://github.com/example-owner/agent-hub/pull/73".to_string())
        )
    );

    let prompt_with_shorthand =
        "Seduce0068/pc-bridge-mcp#92 のレビューとマージを実施してください。";
    assert_eq!(
        extract_repo_and_pr_from_text(prompt_with_shorthand),
        (
            Some("pc-bridge-mcp".to_string()),
            Some("https://github.com/Seduce0068/pc-bridge-mcp/pull/92".to_string())
        )
    );

    assert_eq!(
        extract_repo_and_pr_from_text("Review PR #42 please"),
        (None, Some("#42".to_string()))
    );
    assert_eq!(
        extract_repo_and_pr_from_text("No PR reference here"),
        (None, None)
    );
}

#[test]
fn test_extract_repo_and_pr_edge_cases_punctuation_japanese_and_file_paths() {
    // Trailing punctuation on full GitHub PR URLs
    assert_eq!(
        extract_repo_and_pr_from_text(
            "Review https://github.com/Seduce0068/pc-bridge-mcp/pull/93."
        ),
        (
            Some("pc-bridge-mcp".to_string()),
            Some("https://github.com/Seduce0068/pc-bridge-mcp/pull/93".to_string())
        )
    );
    assert_eq!(
        extract_repo_and_pr_from_text(
            "URL: https://github.com/Seduce0068/pc-bridge-mcp/pull/93: please"
        ),
        (
            Some("pc-bridge-mcp".to_string()),
            Some("https://github.com/Seduce0068/pc-bridge-mcp/pull/93".to_string())
        )
    );

    // Japanese character immediately preceding shorthand owner/repo#num
    assert_eq!(
        extract_repo_and_pr_from_text("対象はSeduce0068/pc-bridge-mcp#93です"),
        (
            Some("pc-bridge-mcp".to_string()),
            Some("https://github.com/Seduce0068/pc-bridge-mcp/pull/93".to_string())
        )
    );

    // Relative file paths with numeric fragments must not be misparsed as repo/PR
    assert_eq!(
        extract_repo_and_pr_from_text("See docs/guide.md#123 for details"),
        (None, None)
    );
    assert_eq!(
        extract_repo_and_pr_from_text("Check src/email_notify.rs#45 and config/app.yaml#9"),
        (None, None)
    );

    // Valid dotted repository names (e.g. GitHub Pages) remain supported
    assert_eq!(
        extract_repo_and_pr_from_text("Seduce0068/seduce0068.github.io#12"),
        (
            Some("seduce0068.github.io".to_string()),
            Some("https://github.com/Seduce0068/seduce0068.github.io/pull/12".to_string())
        )
    );
}

#[test]
fn builds_model_failure_email_with_tag_and_route_preserved() {
    let mut cfg = active_config(&test_config());
    cfg.notify_route = Some("TEST-ROUTE".to_string());
    let fields = DoneEmailFields {
        harness: "dsh".to_string(),
        status: "failed".to_string(),
        job_id: "dsh-1798196513-5".to_string(),
        exit_code: Some(1),
        repo: "pc-bridge-mcp".to_string(),
        pr: None,
        summary: "Seduce0068/pc-bridge-mcp#101".to_string(),
        salvage: None,
        failure: Some(DoneFailureMeta {
            model: "opendesign-go/deepseek-v4.1-flash-eco-1214".to_string(),
            classification: crate::dsh_models::FailureClassification {
                category: crate::dsh_models::FailureCategory::BillingRequired,
                http_status: Some(402),
                code: Some("insufficient_balance/first_recharge_required"),
            },
        }),
    };
    let msg = build_email_message(&cfg, &fields).unwrap();
    assert_eq!(
        msg.subject,
        "[DSH-DONE] DSH failed dsh-1798196513-5 (pc-bridge-mcp) [ROUTE:TEST-ROUTE] [MODEL:BILLING]"
    );
    let lines: Vec<&str> = msg.body.split('\n').collect();
    assert_eq!(lines.len(), 9);
    assert_eq!(
        lines[6],
        "model: opendesign-go/deepseek-v4.1-flash-eco-1214"
    );
    assert_eq!(lines[7], "failure_category: billing_required");
    assert_eq!(
        lines[8],
        "failure_detail: http=402 code=insufficient_balance/first_recharge_required"
    );
}

#[test]
fn test_lrf_selector_initial_rotation_and_cooldown_recovery() {
    let t0 = Instant::now();
    let mut selector = LrfLaneSelector::from_raw_values(None, None);
    assert_eq!(
        selector.lanes(),
        &[None, Some("DSH-L2".to_string()), Some("DSH-L3".to_string())]
    );
    assert_eq!(
        selector.cooldown(),
        Duration::from_secs(DEFAULT_LRF_COOLDOWN_SECS)
    );

    // Initial selection prefers lane 0 (untagged)
    let s0 = selector.select(t0);
    assert_eq!(s0.lane_index, 0);
    assert_eq!(s0.route, None);
    selector.record_success(s0.lane_index, t0);

    // Burst notifications rotate None -> DSH-L2 -> DSH-L3 -> None
    let t1 = t0 + Duration::from_secs(10);
    let s1 = selector.select(t1);
    assert_eq!(s1.lane_index, 1);
    assert_eq!(s1.route, Some("DSH-L2"));
    selector.record_success(s1.lane_index, t1);

    let t2 = t0 + Duration::from_secs(20);
    let s2 = selector.select(t2);
    assert_eq!(s2.lane_index, 2);
    assert_eq!(s2.route, Some("DSH-L3"));
    selector.record_success(s2.lane_index, t2);

    // All lanes cooling down: pick least-recently-fired (lane 0)
    let t3 = t0 + Duration::from_secs(30);
    let s3 = selector.select(t3);
    assert_eq!(s3.lane_index, 0);
    assert_eq!(s3.route, None);

    // Without recording t3, after lane 0 cooldown elapses it recovers to lane 0
    let after_lane0_cooldown = t0 + Duration::from_secs(DEFAULT_LRF_COOLDOWN_SECS);
    let s_recover = selector.select(after_lane0_cooldown);
    assert_eq!(s_recover.lane_index, 0);
    assert_eq!(s_recover.route, None);

    // Even after all lanes exceed cooldown, oldest (lane 0) is chosen
    let after_all_cooldown = t0 + Duration::from_secs(DEFAULT_LRF_COOLDOWN_SECS + 120);
    let s_all_ready = selector.select(after_all_cooldown);
    assert_eq!(s_all_ready.lane_index, 0);
    assert_eq!(s_all_ready.route, None);

    // Failure (no record_success) keeps same lane selected on retry
    let s_retry = selector.select(after_all_cooldown + Duration::from_secs(5));
    assert_eq!(s_retry.lane_index, 0);
    assert_eq!(s_retry.route, None);
}

#[test]
fn test_lrf_selector_env_parsing_disable_custom_dedup_invalid_and_clamp() {
    for disabled in ["", "   ", "off", "OFF", " Off ", "none", "NONE", "None"] {
        let selector = LrfLaneSelector::from_raw_values(Some(disabled), None);
        assert_eq!(selector.lanes(), &[None], "disabled={disabled:?}");
        let sel = selector.select(Instant::now());
        assert_eq!(sel.lane_index, 0);
        assert_eq!(sel.route, None);
    }

    let custom = LrfLaneSelector::from_raw_values(
        Some(" dsh-l2, bad:tag, DSH-L2, , -leading, dsh-l4 , dsh-l3 "),
        Some("120"),
    );
    assert_eq!(
        custom.lanes(),
        &[
            None,
            Some("DSH-L2".to_string()),
            Some("DSH-L4".to_string()),
            Some("DSH-L3".to_string()),
        ]
    );
    assert_eq!(custom.cooldown(), Duration::from_secs(120));

    let only_invalid = LrfLaneSelector::from_raw_values(Some("bad:1, has space"), Some("10"));
    assert_eq!(only_invalid.lanes(), &[None]);
    assert_eq!(
        only_invalid.cooldown(),
        Duration::from_secs(MIN_LRF_COOLDOWN_SECS)
    );

    let clamped_high = LrfLaneSelector::from_raw_values(None, Some("99999"));
    assert_eq!(
        clamped_high.cooldown(),
        Duration::from_secs(MAX_LRF_COOLDOWN_SECS)
    );

    let invalid_cooldown = LrfLaneSelector::from_raw_values(None, Some("not-a-number"));
    assert_eq!(
        invalid_cooldown.cooldown(),
        Duration::from_secs(DEFAULT_LRF_COOLDOWN_SECS)
    );
}

#[test]
fn test_worker_lrf_rotation_explicit_route_skip_and_failure_preserves_lane() {
    let cfg = test_config();
    let default_cfg = active_config(&cfg);
    let explicit_cfg = active_config(&cfg).with_notify_route(Some("audit-99".to_string()));
    let (tx, rx) = mpsc::sync_channel(EMAIL_QUEUE_CAPACITY);

    let subjects = Arc::new(Mutex::new(Vec::<String>::new()));
    let subjects_for_sender = Arc::clone(&subjects);
    let attempt = Arc::new(AtomicUsize::new(0));
    let attempt_for_sender = Arc::clone(&attempt);

    // Fail on attempt #2 (index 1, which is the first DSH-L2 attempt) to verify lane timestamp is NOT updated on failure
    let sender: EmailSender = Arc::new(move |_cfg, message| {
        let idx = attempt_for_sender.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        subjects_for_sender
            .lock()
            .unwrap()
            .push(message.subject.clone());
        if idx == 1 {
            Err("transient failure".to_string())
        } else {
            Ok(())
        }
    });

    let handle = thread::spawn(move || {
        run_worker(
            rx,
            sender,
            CircuitBreaker::new(CIRCUIT_FAILURE_THRESHOLD, CIRCUIT_COOLDOWN),
            LrfLaneSelector::from_raw_values(None, None),
        )
    });

    // 1. Default route -> Lane 0 (untagged), succeeds
    let g0 = EmailOnceGuard::new();
    assert_eq!(
        dispatch_job_email(&default_cfg, &g0, &sample_fields("dsh-lrf-0"), &tx),
        EnqueueOutcome::Queued
    );
    // 2. Default route -> Lane 1 (DSH-L2), fails (timestamp NOT updated)
    let g1 = EmailOnceGuard::new();
    assert_eq!(
        dispatch_job_email(&default_cfg, &g1, &sample_fields("dsh-lrf-1"), &tx),
        EnqueueOutcome::Queued
    );
    // 3. Explicit notify_route -> must bypass LRF and keep AUDIT-99
    let g2 = EmailOnceGuard::new();
    assert_eq!(
        dispatch_job_email(&explicit_cfg, &g2, &sample_fields("dsh-lrf-2"), &tx),
        EnqueueOutcome::Queued
    );
    // 4. Default route -> retries Lane 1 (DSH-L2) because previous attempt failed; also verify [MODEL:...] ordering
    let g3 = EmailOnceGuard::new();
    let mut fields_with_model = sample_fields("dsh-lrf-3");
    fields_with_model.status = "failed".to_string();
    fields_with_model.failure = Some(DoneFailureMeta {
        model: "test-model".to_string(),
        classification: crate::dsh_models::FailureClassification {
            category: crate::dsh_models::FailureCategory::RateLimited,
            http_status: Some(429),
            code: Some("rate_limit"),
        },
    });
    assert_eq!(
        dispatch_job_email(&default_cfg, &g3, &fields_with_model, &tx),
        EnqueueOutcome::Queued
    );
    // 5. Default route -> Lane 2 (DSH-L3), succeeds
    let g4 = EmailOnceGuard::new();
    assert_eq!(
        dispatch_job_email(&default_cfg, &g4, &sample_fields("dsh-lrf-4"), &tx),
        EnqueueOutcome::Queued
    );
    // 6. Default route -> all cooling down -> rotates back to Lane 0 (untagged)
    let g5 = EmailOnceGuard::new();
    assert_eq!(
        dispatch_job_email(&default_cfg, &g5, &sample_fields("dsh-lrf-5"), &tx),
        EnqueueOutcome::Queued
    );

    drop(tx);
    handle.join().unwrap();

    let sent = subjects.lock().unwrap();
    assert_eq!(
        sent.as_slice(),
        &[
            "[DSH-DONE] DSH completed dsh-lrf-0 (pc-bridge-mcp)",
            "[DSH-DONE] DSH completed dsh-lrf-1 (pc-bridge-mcp) [ROUTE:DSH-L2]",
            "[DSH-DONE] DSH completed dsh-lrf-2 (pc-bridge-mcp) [ROUTE:AUDIT-99]",
            "[DSH-DONE] DSH failed dsh-lrf-3 (pc-bridge-mcp) [ROUTE:DSH-L2] [MODEL:RATE_LIMIT]",
            "[DSH-DONE] DSH completed dsh-lrf-4 (pc-bridge-mcp) [ROUTE:DSH-L3]",
            "[DSH-DONE] DSH completed dsh-lrf-5 (pc-bridge-mcp)",
        ]
    );
}

#[test]
fn test_validate_notify_route_lanes_normalizes_dedups_and_rejects_invalid() {
    let lanes = validate_notify_route_lanes(&[
        " opt-1 ".to_string(),
        "OPT-2".to_string(),
        "opt-1".to_string(),
    ])
    .unwrap();
    assert_eq!(lanes, vec!["OPT-1".to_string(), "OPT-2".to_string()]);

    assert!(validate_notify_route_lanes(&[]).is_err());
    assert!(
        validate_notify_route_lanes(&[
            "L1".to_string(),
            "L2".to_string(),
            "L3".to_string(),
            "L4".to_string(),
            "L5".to_string(),
        ])
        .is_err()
    );
    assert!(validate_notify_route_lanes(&["bad:tag".to_string()]).is_err());
}

#[test]
fn test_lrf_explicit_lanes_selection_recovery_and_bounded_eviction() {
    let mut selector = LrfLaneSelector::new(Vec::new(), Duration::from_secs(930));
    let candidates = vec!["OPT-L1".to_string(), "OPT-L2".to_string()];
    let t0 = Instant::now();

    // Untried first -> index 0
    assert_eq!(selector.select_explicit(&candidates, t0), Some("OPT-L1"));
    selector.record_explicit_success("OPT-L1", t0);

    // Within cooldown -> index 1
    let t1 = t0 + Duration::from_secs(60);
    assert_eq!(selector.select_explicit(&candidates, t1), Some("OPT-L2"));
    selector.record_explicit_success("OPT-L2", t1);

    // All cooling down -> oldest sent (OPT-L1)
    let t2 = t0 + Duration::from_secs(120);
    assert_eq!(selector.select_explicit(&candidates, t2), Some("OPT-L1"));

    // After cooldown expires for OPT-L1 -> recovers to index 0
    let t3 = t0 + Duration::from_secs(930);
    assert_eq!(selector.select_explicit(&candidates, t3), Some("OPT-L1"));

    // Bounded tracking map does not grow unbounded beyond MAX_EXPLICIT_LRF_TRACKED_ROUTES
    for i in 0..(MAX_EXPLICIT_LRF_TRACKED_ROUTES + 20) {
        selector
            .record_explicit_success(&format!("R-{i}"), t3 + Duration::from_millis(i as u64 + 1));
    }
    assert!(selector.last_sent.len() <= MAX_EXPLICIT_LRF_TRACKED_ROUTES + selector.lanes.len());
}

#[test]
fn test_worker_explicit_notify_route_lanes_rotation_failure_and_single_route_sharing() {
    let cfg = test_config();
    let single_cfg = active_config(&cfg).with_notify_route(Some("opt-1".to_string()));
    let lanes_cfg =
        active_config(&cfg).with_notify_route_lanes(vec!["OPT-1".to_string(), "OPT-2".to_string()]);
    let (tx, rx) = mpsc::sync_channel(EMAIL_QUEUE_CAPACITY);

    let subjects = Arc::new(Mutex::new(Vec::<String>::new()));
    let subjects_for_sender = Arc::clone(&subjects);
    let attempt = Arc::new(AtomicUsize::new(0));
    let attempt_for_sender = Arc::clone(&attempt);

    // Fail attempt #2 (index 1, first OPT-2) to verify lane timestamp is NOT recorded on failure
    let sender: EmailSender = Arc::new(move |_cfg, message| {
        let idx = attempt_for_sender.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        subjects_for_sender
            .lock()
            .unwrap()
            .push(message.subject.clone());
        if idx == 1 {
            Err("transient failure".to_string())
        } else {
            Ok(())
        }
    });

    let handle = thread::spawn(move || {
        run_worker(
            rx,
            sender,
            CircuitBreaker::new(CIRCUIT_FAILURE_THRESHOLD, CIRCUIT_COOLDOWN),
            LrfLaneSelector::from_raw_values(None, None),
        )
    });

    // 1. Single explicit notify_route OPT-1 succeeds -> records OPT-1 cooldown
    let g0 = EmailOnceGuard::new();
    assert_eq!(
        dispatch_job_email(&single_cfg, &g0, &sample_fields("dsh-exp-0"), &tx),
        EnqueueOutcome::Queued
    );
    // 2. Explicit lanes [OPT-1, OPT-2] -> picks OPT-2 (OPT-1 cooling down), fails
    let g1 = EmailOnceGuard::new();
    assert_eq!(
        dispatch_job_email(&lanes_cfg, &g1, &sample_fields("dsh-exp-1"), &tx),
        EnqueueOutcome::Queued
    );
    // 3. Explicit lanes [OPT-1, OPT-2] -> retries OPT-2 (previous attempt failed) with [MODEL:...]
    let g2 = EmailOnceGuard::new();
    let mut fields_with_model = sample_fields("dsh-exp-2");
    fields_with_model.status = "failed".to_string();
    fields_with_model.failure = Some(DoneFailureMeta {
        model: "test-model".to_string(),
        classification: crate::dsh_models::FailureClassification {
            category: crate::dsh_models::FailureCategory::RateLimited,
            http_status: Some(429),
            code: Some("rate_limit"),
        },
    });
    assert_eq!(
        dispatch_job_email(&lanes_cfg, &g2, &fields_with_model, &tx),
        EnqueueOutcome::Queued
    );
    // 4. Both OPT-1 and OPT-2 cooling down -> picks oldest (OPT-1)
    let g3 = EmailOnceGuard::new();
    assert_eq!(
        dispatch_job_email(&lanes_cfg, &g3, &sample_fields("dsh-exp-3"), &tx),
        EnqueueOutcome::Queued
    );

    drop(tx);
    handle.join().unwrap();

    let sent = subjects.lock().unwrap();
    assert_eq!(
        sent.as_slice(),
        &[
            "[DSH-DONE] DSH completed dsh-exp-0 (pc-bridge-mcp) [ROUTE:OPT-1]",
            "[DSH-DONE] DSH completed dsh-exp-1 (pc-bridge-mcp) [ROUTE:OPT-2]",
            "[DSH-DONE] DSH failed dsh-exp-2 (pc-bridge-mcp) [ROUTE:OPT-2] [MODEL:RATE_LIMIT]",
            "[DSH-DONE] DSH completed dsh-exp-3 (pc-bridge-mcp) [ROUTE:OPT-1]",
        ]
    );
}

#[test]
fn test_worker_shared_cooldown_between_default_lrf_and_explicit_routes() {
    let cfg = test_config();
    let default_cfg = active_config(&cfg);
    let mixed_lanes_cfg = active_config(&cfg)
        .with_notify_route_lanes(vec!["dsh-l2".to_string(), "OPT-2".to_string()]);
    let explicit_dsh_l3 = active_config(&cfg).with_notify_route(Some("DSH-L3".to_string()));
    let (tx, rx) = mpsc::sync_channel(EMAIL_QUEUE_CAPACITY);

    let subjects = Arc::new(Mutex::new(Vec::<String>::new()));
    let subjects_for_sender = Arc::clone(&subjects);
    let sender: EmailSender = Arc::new(move |_cfg, message| {
        subjects_for_sender
            .lock()
            .unwrap()
            .push(message.subject.clone());
        Ok(())
    });

    let handle = thread::spawn(move || {
        run_worker(
            rx,
            sender,
            CircuitBreaker::new(CIRCUIT_FAILURE_THRESHOLD, CIRCUIT_COOLDOWN),
            LrfLaneSelector::from_raw_values(None, None),
        )
    });

    // 1. Default route -> Lane 0 (untagged)
    assert_eq!(
        dispatch_job_email(
            &default_cfg,
            &EmailOnceGuard::new(),
            &sample_fields("dsh-share-0"),
            &tx
        ),
        EnqueueOutcome::Queued
    );
    // 2. Default route -> Lane 1 (DSH-L2)
    assert_eq!(
        dispatch_job_email(
            &default_cfg,
            &EmailOnceGuard::new(),
            &sample_fields("dsh-share-1"),
            &tx
        ),
        EnqueueOutcome::Queued
    );
    // 3. Explicit lanes ["dsh-l2", "OPT-2"] -> must see DSH-L2 cooling down and pick OPT-2
    assert_eq!(
        dispatch_job_email(
            &mixed_lanes_cfg,
            &EmailOnceGuard::new(),
            &sample_fields("dsh-share-2"),
            &tx
        ),
        EnqueueOutcome::Queued
    );
    // 4. Single explicit notify_route DSH-L3 -> records DSH-L3 cooldown
    assert_eq!(
        dispatch_job_email(
            &explicit_dsh_l3,
            &EmailOnceGuard::new(),
            &sample_fields("dsh-share-3"),
            &tx
        ),
        EnqueueOutcome::Queued
    );
    // 5. Default route -> all default lanes (untagged, DSH-L2, DSH-L3) cooling down -> rotates to oldest (untagged)
    assert_eq!(
        dispatch_job_email(
            &default_cfg,
            &EmailOnceGuard::new(),
            &sample_fields("dsh-share-4"),
            &tx
        ),
        EnqueueOutcome::Queued
    );

    drop(tx);
    handle.join().unwrap();

    let sent = subjects.lock().unwrap();
    assert_eq!(
        sent.as_slice(),
        &[
            "[DSH-DONE] DSH completed dsh-share-0 (pc-bridge-mcp)",
            "[DSH-DONE] DSH completed dsh-share-1 (pc-bridge-mcp) [ROUTE:DSH-L2]",
            "[DSH-DONE] DSH completed dsh-share-2 (pc-bridge-mcp) [ROUTE:OPT-2]",
            "[DSH-DONE] DSH completed dsh-share-3 (pc-bridge-mcp) [ROUTE:DSH-L3]",
            "[DSH-DONE] DSH completed dsh-share-4 (pc-bridge-mcp)",
        ]
    );
}
