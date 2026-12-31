use super::*;

fn temp_path(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "pc-bridge-dsh-models-{label}-{}-{nanos}.json",
        std::process::id()
    ))
}

#[test]
fn test_classify_by_price_policy() {
    assert_eq!(
        classify_by_price(Some(0.0), Some(0.0)),
        (ModelTier::Free, true)
    );
    assert_eq!(
        classify_by_price(Some(0.5), Some(1.0)),
        (ModelTier::Quota, false)
    );
    assert_eq!(
        classify_by_price(Some(0.0), Some(0.2)),
        (ModelTier::Quota, false)
    );
    assert_eq!(classify_by_price(None, None), (ModelTier::Unknown, false));
}

#[test]
fn test_builtin_fallback_and_provider_guard() {
    let missing = temp_path("missing-catalog");
    let catalog = load_catalog(&missing).unwrap();
    assert_eq!(catalog.source_label, "builtin");
    assert_eq!(catalog.models.len(), 4);
    assert!(validate_model_against_catalog(&catalog, "opencode-go/deepseek-v4.1-flash").is_ok());
    assert!(validate_model_against_catalog(&catalog, "opencode-go/beam-contributor").is_ok());
    assert!(
        validate_model_against_catalog(&catalog, "opencode-go-responses/iceman-contributor-free")
            .is_ok()
    );
    assert!(
        validate_model_against_catalog(&catalog, "opencode-go-responses/subq-savant-1.4-free")
            .is_ok()
    );
    assert!(validate_model_against_catalog(&catalog, "opencode-go/hy4-flash").is_err());
    assert!(
        validate_model_against_catalog(&catalog, "console-openrouter/google/gemma-4-31b-it:free")
            .is_err()
    );
    assert!(validate_model_against_catalog(&catalog, "opencode-go/a;rm -rf /").is_err());
}

#[test]
fn test_parse_external_catalog_defaults_and_rejects_bad_provider() {
    let raw = r#"{
            "default_model": "opencode-go/deepseek-v4.1-flash",
            "models": [
                {"id": "opencode-go/deepseek-v4.1-flash", "input_price": 0, "output_price": 0},
                {"id": "opencode-go/paid-model", "input_price": 1.0, "output_price": 2.0},
                {"id": "opencode-go/unknown-model"}
            ]
        }"#;
    let catalog = parse_catalog_json(raw, "test").unwrap();
    assert!(catalog.models[0].enabled);
    assert_eq!(catalog.models[0].tier, ModelTier::Free);
    assert!(!catalog.models[1].enabled);
    assert_eq!(catalog.models[1].tier, ModelTier::Quota);
    assert!(!catalog.models[2].enabled);
    assert_eq!(catalog.models[2].tier, ModelTier::Unknown);

    assert!(validate_model_against_catalog(&catalog, "opencode-go/paid-model").is_err());

    let bad_provider = r#"{"models":[{"id":"console-openrouter/foo"}]}"#;
    assert!(parse_catalog_json(bad_provider, "bad").is_err());

    let opendesign_raw = r#"{
            "default_model": "opencode-go/deepseek-v4.1-flash",
            "models": [
                {"id": "opendesign-go/deepseek-v4.1-flash-eco-1214", "enabled": true},
                {"id": "opendesign-go/deepseek-v4.1-flash-1214"}
            ]
        }"#;
    let od_catalog = parse_catalog_json(opendesign_raw, "opendesign-test").unwrap();
    assert!(od_catalog.models[0].enabled);
    assert!(!od_catalog.models[1].enabled);
    assert!(
        validate_model_against_catalog(&od_catalog, "opendesign-go/deepseek-v4.1-flash-eco-1214")
            .is_ok()
    );
    assert!(
        validate_model_against_catalog(&od_catalog, "opendesign-go/deepseek-v4.1-flash-1214")
            .is_err()
    );
}

#[test]
fn test_quota_circuit_breaker_backoff_and_recovery() {
    let catalog_path = temp_path("cb-catalog-missing");
    let health_path = temp_path("cb-health");

    // 1. Healthy initially.
    let (_, probe) = resolve_and_reserve_model(&catalog_path, &health_path, None, 1_000).unwrap();
    assert!(probe.is_none());

    // 2. First quota failure -> cooldown for 300s.
    record_outcome(
        &health_path,
        DEFAULT_DSH_MODEL,
        false,
        "HTTP 429 Too Many Requests: quota exceeded",
        false,
        1_000,
    );
    let err =
        resolve_and_reserve_model(&catalog_path, &health_path, Some(DEFAULT_DSH_MODEL), 1_100)
            .unwrap_err();
    assert!(err.contains("cooldown"));

    // 3. After 300s -> half_open allows exactly 1 probe.
    let (_, mut probe) =
        resolve_and_reserve_model(&catalog_path, &health_path, Some(DEFAULT_DSH_MODEL), 1_300)
            .unwrap();
    assert!(probe.is_some());
    let err =
        resolve_and_reserve_model(&catalog_path, &health_path, Some(DEFAULT_DSH_MODEL), 1_301)
            .unwrap_err();
    assert!(err.contains("half_open"));

    // 4. Non-quota error during probe releases probe without extending backoff.
    if let Some(ref mut g) = probe {
        g.disarm();
    }
    record_outcome(
        &health_path,
        DEFAULT_DSH_MODEL,
        false,
        "syntax error",
        true,
        1_302,
    );
    let (_, probe) =
        resolve_and_reserve_model(&catalog_path, &health_path, Some(DEFAULT_DSH_MODEL), 1_303)
            .unwrap();
    assert!(probe.is_some());
    // Dropping guard without disarm simulates spawn/patch failure and releases probe!
    drop(probe);
    let (_, mut probe) =
        resolve_and_reserve_model(&catalog_path, &health_path, Some(DEFAULT_DSH_MODEL), 1_304)
            .unwrap();
    assert!(probe.is_some());

    // 5. Quota failure during probe doubles cooldown to 600s.
    if let Some(ref mut g) = probe {
        g.disarm();
    }
    record_outcome(
        &health_path,
        DEFAULT_DSH_MODEL,
        false,
        "insufficient_quota",
        true,
        1_310,
    );
    assert!(
        resolve_and_reserve_model(&catalog_path, &health_path, Some(DEFAULT_DSH_MODEL), 1_909)
            .is_err()
    );

    // 6. Probe after 600s succeeds -> back to healthy with persisted timestamp.
    let (_, mut probe) =
        resolve_and_reserve_model(&catalog_path, &health_path, Some(DEFAULT_DSH_MODEL), 1_910)
            .unwrap();
    assert!(probe.is_some());
    if let Some(ref mut g) = probe {
        g.disarm();
    }
    record_outcome(&health_path, DEFAULT_DSH_MODEL, true, "", true, 1_920);
    let status = models_status_json(&catalog_path, &health_path, 1_921).unwrap();
    assert_eq!(status["models"][0]["health"]["status"], "healthy");
    assert_eq!(
        status["models"][0]["health"]["consecutive_quota_failures"],
        0
    );
    assert_eq!(
        status["models"][0]["health"]["last_success_at_unix_secs"],
        1_920
    );

    // 7. Subsequent success while already healthy still updates last_success_at_unix_secs.
    record_outcome(&health_path, DEFAULT_DSH_MODEL, true, "", false, 2_000);
    let status = models_status_json(&catalog_path, &health_path, 2_001).unwrap();
    assert_eq!(
        status["models"][0]["health"]["last_success_at_unix_secs"],
        2_000
    );

    let _ = fs::remove_file(&health_path);
}

#[test]
fn test_quota_error_classifier() {
    assert!(is_quota_or_rate_limit_error(
        "Error: HTTP 429 Too Many Requests"
    ));
    assert!(is_quota_or_rate_limit_error("insufficient_quota"));
    assert!(is_quota_or_rate_limit_error("rate_limit reached"));
    assert!(!is_quota_or_rate_limit_error("unknown option '--patch'"));
    assert!(!is_quota_or_rate_limit_error("syntax error on line 4290"));
}

#[test]
fn test_stale_half_open_probe_is_reclaimed_after_restart() {
    let catalog_path = temp_path("stale-probe-catalog");
    let health_path = temp_path("stale-probe-health");

    // Trigger cooldown at t=1000 -> until t=1300.
    record_outcome(
        &health_path,
        DEFAULT_DSH_MODEL,
        false,
        "HTTP 429 quota exceeded",
        false,
        1_000,
    );
    // Acquire probe at t=1300 and simulate process crash by disarming guard without recording outcome.
    let (_, mut probe) =
        resolve_and_reserve_model(&catalog_path, &health_path, Some(DEFAULT_DSH_MODEL), 1_300)
            .unwrap();
    probe.as_mut().unwrap().disarm();
    drop(probe);

    // Fresh probe still blocks concurrent callers before PROBE_STALE_SECS.
    let err = resolve_and_reserve_model(
        &catalog_path,
        &health_path,
        Some(DEFAULT_DSH_MODEL),
        1_300 + PROBE_STALE_SECS - 1,
    )
    .unwrap_err();
    assert!(err.contains("half_open"));

    // Once PROBE_STALE_SECS elapses, the stale probe is reclaimed cleanly.
    let (_, probe2) = resolve_and_reserve_model(
        &catalog_path,
        &health_path,
        Some(DEFAULT_DSH_MODEL),
        1_300 + PROBE_STALE_SECS,
    )
    .unwrap();
    assert!(probe2.is_some());
    drop(probe2);

    // Legacy persisted entry with half_open_probe_in_flight=true and no timestamp is also reclaimed.
    fs::write(
            &health_path,
            format!(
                r#"{{"version":1,"models":{{"{DEFAULT_DSH_MODEL}":{{"status":"half_open","consecutive_quota_failures":1,"half_open_probe_in_flight":true}}}}}}"#
            ),
        )
        .unwrap();
    let (_, probe3) =
        resolve_and_reserve_model(&catalog_path, &health_path, Some(DEFAULT_DSH_MODEL), 5_000)
            .unwrap();
    assert!(probe3.is_some());
    drop(probe3);

    let _ = fs::remove_file(&health_path);
}

#[cfg(unix)]
#[test]
fn test_save_health_store_rejects_symlink() {
    use std::os::unix::fs::symlink;
    let target = temp_path("symlink-target");
    let link = temp_path("symlink-health");
    fs::write(&target, "keep").unwrap();
    symlink(&target, &link).unwrap();

    let err = save_health_store(&link, &HealthStore::default()).unwrap_err();
    assert!(err.contains("symlink"), "err={err}");
    assert_eq!(fs::read_to_string(&target).unwrap(), "keep");

    let _ = fs::remove_file(&link);
    let _ = fs::remove_file(&target);
}

#[test]
fn test_quota_failure_reason_redacts_secrets_before_persisting() {
    let catalog_path = temp_path("redact-catalog");
    let health_path = temp_path("redact-health");
    let cfg = crate::security::Config {
        token: "super-secret-bridge-token".to_string(),
        ..crate::security::Config::test_default()
    };
    let raw_err = "HTTP 429 quota exceeded: Bearer topsecret123 api_key=mykey999 token=super-secret-bridge-token";
    let safe_err = crate::security::redact_secrets(raw_err, &cfg);
    record_outcome(
        &health_path,
        DEFAULT_DSH_MODEL,
        false,
        &safe_err,
        false,
        1_000,
    );

    let persisted = fs::read_to_string(&health_path).unwrap();
    assert!(
        !persisted.contains("topsecret123"),
        "leaked bearer: {persisted}"
    );
    assert!(
        !persisted.contains("mykey999"),
        "leaked api_key: {persisted}"
    );
    assert!(
        !persisted.contains("super-secret-bridge-token"),
        "leaked bridge token: {persisted}"
    );
    let status = models_status_json(&catalog_path, &health_path, 1_001).unwrap();
    let reason = status["models"][0]["health"]["last_failure_reason"]
        .as_str()
        .unwrap();
    assert!(reason.contains("[REDACTED]"));
    assert!(!reason.contains("topsecret123"));

    let _ = fs::remove_file(&health_path);
}

#[test]
fn test_classify_dsh_failure_categories_and_billing_block() {
    let billing_raw = r#"dsh: QUOTA: 402: {"code":"insufficient_balance","details":{"billingReason":"first_recharge_required","rechargeUrl":"https://open-design.ai/cloud/dashboard?workspaceId=abc&billing=recharge"}}"#;
    let cls = classify_dsh_failure(billing_raw).expect("must classify 402 billing");
    assert_eq!(cls.category, FailureCategory::BillingRequired);
    assert_eq!(cls.http_status, Some(402));
    assert_eq!(
        cls.safe_detail(),
        "http=402 code=insufficient_balance/first_recharge_required"
    );
    assert!(cls.category.requires_manual_reset());

    assert_eq!(
        classify_dsh_failure("HTTP 429 Too Many Requests")
            .unwrap()
            .category,
        FailureCategory::RateLimited
    );
    assert_eq!(
        classify_dsh_failure("insufficient_quota").unwrap().category,
        FailureCategory::QuotaExhausted
    );
    assert_eq!(
        classify_dsh_failure("HTTP 401 invalid_api_key")
            .unwrap()
            .category,
        FailureCategory::AuthError
    );
    assert_eq!(
        classify_dsh_failure("HTTP 410 model_not_found")
            .unwrap()
            .category,
        FailureCategory::ModelUnavailable
    );
    assert!(classify_dsh_failure("syntax error on line 4020").is_none());

    // Verify Blocked transition does not auto-probe and masks billing URL.
    let catalog_path = temp_path("blocked-catalog");
    let health_path = temp_path("blocked-health");
    let ret = record_outcome(
        &health_path,
        DEFAULT_DSH_MODEL,
        false,
        billing_raw,
        false,
        1_000,
    );
    assert_eq!(ret.unwrap().category, FailureCategory::BillingRequired);

    // Even far in the future, Blocked model must stay rejected until manual reset.
    let err = resolve_and_reserve_model(
        &catalog_path,
        &health_path,
        Some(DEFAULT_DSH_MODEL),
        100_000,
    )
    .unwrap_err();
    assert!(err.contains("blocked"), "err={err}");
    assert!(err.contains("billing_required"), "err={err}");

    let status = models_status_json(&catalog_path, &health_path, 100_000).unwrap();
    let health = &status["models"][0]["health"];
    assert_eq!(health["status"], "blocked");
    assert_eq!(health["last_failure_category"], "billing_required");
    assert_eq!(health["requires_manual_reset"], true);
    let reason = health["last_failure_reason"].as_str().unwrap();
    assert!(reason.contains("[REDACTED_URL]"), "reason={reason}");
    assert!(!reason.contains("workspaceId=abc"), "reason={reason}");

    // Blocked is terminal: stale successes and transient failures do not clear it.
    record_outcome(&health_path, DEFAULT_DSH_MODEL, true, "", false, 100_001);
    record_outcome(
        &health_path,
        DEFAULT_DSH_MODEL,
        false,
        "HTTP 429 Too Many Requests",
        false,
        100_002,
    );
    record_outcome(
        &health_path,
        DEFAULT_DSH_MODEL,
        false,
        "HTTP 401 invalid_api_key",
        false,
        100_003,
    );
    let status = models_status_json(&catalog_path, &health_path, 100_002).unwrap();
    assert_eq!(status["models"][0]["health"]["status"], "blocked");
    assert_eq!(status["models"][0]["health"]["requires_manual_reset"], true);
    assert_eq!(
        status["models"][0]["health"]["last_failure_category"],
        "billing_required"
    );
    assert_eq!(
        status["models"][0]["health"]["last_failure_at_unix_secs"],
        1_000
    );
    assert_eq!(
        status["models"][0]["health"]["consecutive_quota_failures"],
        0
    );

    // Explicit manual reset clears Blocked back to Healthy.
    let reset = reset_blocked_models(&health_path, Some(DEFAULT_DSH_MODEL), 100_004).unwrap();
    assert_eq!(reset, vec![DEFAULT_DSH_MODEL.to_string()]);
    let status = models_status_json(&catalog_path, &health_path, 100_005).unwrap();
    assert_eq!(status["models"][0]["health"]["status"], "healthy");
    assert_eq!(
        status["models"][0]["health"]["requires_manual_reset"],
        false
    );
    assert!(status["models"][0]["health"]["last_failure_category"].is_null());
    assert!(status["models"][0]["health"]["last_failure_reason"].is_null());
    assert!(status["models"][0]["health"]["last_failure_at_unix_secs"].is_null());

    let _ = fs::remove_file(&health_path);
}

#[test]
fn test_auth_and_model_unavailable_block_paths_and_manual_reset() {
    let catalog_path = temp_path("auth-model-catalog");
    let health_path = temp_path("auth-model-health");

    let auth = record_outcome(
        &health_path,
        DEFAULT_DSH_MODEL,
        false,
        "HTTP 401 invalid_api_key",
        false,
        1_000,
    )
    .unwrap();
    assert_eq!(auth.category, FailureCategory::AuthError);
    assert_eq!(auth.http_status, Some(401));
    assert_eq!(auth.code, Some("invalid_api_key"));

    let err = resolve_and_reserve_model(
        &catalog_path,
        &health_path,
        Some(DEFAULT_DSH_MODEL),
        100_000,
    )
    .unwrap_err();
    assert!(err.contains("blocked"), "err={err}");
    assert!(err.contains("auth_error"), "err={err}");
    let status = models_status_json(&catalog_path, &health_path, 100_000).unwrap();
    assert_eq!(status["models"][0]["health"]["status"], "blocked");
    assert_eq!(
        status["models"][0]["health"]["last_failure_category"],
        "auth_error"
    );
    assert_eq!(status["models"][0]["health"]["requires_manual_reset"], true);
    assert_eq!(
        status["models"][0]["health"]["consecutive_quota_failures"],
        0
    );
    assert_eq!(status["health_file"], health_path.display().to_string());

    let reset = reset_blocked_models(&health_path, Some(DEFAULT_DSH_MODEL), 100_001).unwrap();
    assert_eq!(reset, vec![DEFAULT_DSH_MODEL.to_string()]);
    assert!(
        resolve_and_reserve_model(
            &catalog_path,
            &health_path,
            Some(DEFAULT_DSH_MODEL),
            100_002
        )
        .is_ok()
    );

    let unavailable = record_outcome(
        &health_path,
        DEFAULT_DSH_MODEL,
        false,
        "status code: 410 model_not_found",
        false,
        100_003,
    )
    .unwrap();
    assert_eq!(unavailable.category, FailureCategory::ModelUnavailable);
    assert_eq!(unavailable.http_status, Some(410));
    assert_eq!(unavailable.code, Some("model_not_found"));
    let status = models_status_json(&catalog_path, &health_path, 100_004).unwrap();
    assert_eq!(status["models"][0]["health"]["status"], "blocked");
    assert_eq!(
        status["models"][0]["health"]["last_failure_category"],
        "model_unavailable"
    );
    assert!(
        resolve_and_reserve_model(
            &catalog_path,
            &health_path,
            Some(DEFAULT_DSH_MODEL),
            100_005
        )
        .is_err()
    );

    // Reset-all also clears blocked entries.
    let reset_all = reset_blocked_models(&health_path, None, 100_006).unwrap();
    assert_eq!(reset_all, vec![DEFAULT_DSH_MODEL.to_string()]);
    assert!(
        resolve_and_reserve_model(
            &catalog_path,
            &health_path,
            Some(DEFAULT_DSH_MODEL),
            100_007
        )
        .is_ok()
    );

    let _ = fs::remove_file(&health_path);
}

#[test]
fn test_success_clears_stale_failure_metadata_when_not_blocked() {
    let catalog_path = temp_path("clear-failure-catalog");
    let health_path = temp_path("clear-failure-health");

    record_outcome(
        &health_path,
        DEFAULT_DSH_MODEL,
        false,
        "HTTP 429 Too Many Requests",
        false,
        1_000,
    );
    record_outcome(&health_path, DEFAULT_DSH_MODEL, true, "", false, 1_001);
    let status = models_status_json(&catalog_path, &health_path, 1_002).unwrap();
    let health = &status["models"][0]["health"];
    assert_eq!(health["status"], "healthy");
    assert!(health["last_failure_category"].is_null());
    assert!(health["last_failure_reason"].is_null());
    assert!(health["last_failure_at_unix_secs"].is_null());
    assert_eq!(health["last_success_at_unix_secs"], 1_001);

    let _ = fs::remove_file(&health_path);
}

#[test]
fn test_classifier_anchored_forms_and_ignores_code_output() {
    let cls = classify_dsh_failure(r#"{"status":401}"#).unwrap();
    assert_eq!(cls.category, FailureCategory::AuthError);
    assert_eq!(cls.http_status, Some(401));

    let cls = classify_dsh_failure(r#"{"status":403}"#).unwrap();
    assert_eq!(cls.category, FailureCategory::AuthError);
    assert_eq!(cls.http_status, Some(403));
    assert_eq!(cls.code, Some("forbidden"));

    let cls = classify_dsh_failure("status code: 410").unwrap();
    assert_eq!(cls.category, FailureCategory::ModelUnavailable);
    assert_eq!(cls.http_status, Some(410));

    let cls = classify_dsh_failure(r#"{"status":402,"code":"insufficient_balance"}"#).unwrap();
    assert_eq!(cls.category, FailureCategory::BillingRequired);
    assert_eq!(cls.http_status, Some(402));
    assert_eq!(cls.code, Some("insufficient_balance"));

    let cls = classify_dsh_failure("HTTP/1.1 429 Too Many Requests").unwrap();
    assert_eq!(cls.category, FailureCategory::RateLimited);
    assert_eq!(cls.http_status, Some(429));

    let cls = classify_dsh_failure(r#"{"error":{"status":401,"code":"invalid_api_key"}}"#).unwrap();
    assert_eq!(cls.category, FailureCategory::AuthError);
    assert_eq!(cls.http_status, Some(401));
    assert_eq!(cls.code, Some("invalid_api_key"));

    assert!(classify_dsh_failure("assert_eq!(msg, \"HTTP 401 invalid_api_key\")").is_none());
    assert!(classify_dsh_failure("test output: HTTP 401 invalid_api_key").is_none());
    assert!(classify_dsh_failure("line 410 status code: 410").is_none());
    assert!(classify_dsh_failure("syntax error on line 4290").is_none());
    assert!(classify_dsh_failure("export const status = 402;").is_none());
    assert!(classify_dsh_failure(r#"debug {"status":401}"#).is_none());

    let cls = classify_dsh_failure(r#"Error: {"status":401}"#).unwrap();
    assert_eq!(cls.category, FailureCategory::AuthError);
    assert_eq!(cls.http_status, Some(401));
}

#[test]
fn test_health_schema_unknown_status_and_version_fail_closed() {
    let catalog_path = temp_path("schema-catalog");
    let health_path = temp_path("schema-health");

    fs::write(
        &health_path,
        format!(r#"{{"version":2,"models":{{"{DEFAULT_DSH_MODEL}":{{"status":"mystery"}}}}}}"#),
    )
    .unwrap();
    let status = models_status_json(&catalog_path, &health_path, 1_000).unwrap();
    assert_eq!(status["models"][0]["health"]["status"], "blocked");
    assert_eq!(status["models"][0]["health"]["requires_manual_reset"], true);
    assert_eq!(
        status["models"][0]["health"]["last_failure_category"],
        "unknown_status"
    );
    assert!(
        resolve_and_reserve_model(&catalog_path, &health_path, Some(DEFAULT_DSH_MODEL), 1_000)
            .is_err()
    );

    fs::write(
        &health_path,
        format!(r#"{{"version":99,"models":{{"{DEFAULT_DSH_MODEL}":{{"status":"healthy"}}}}}}"#),
    )
    .unwrap();
    let err = models_status_json(&catalog_path, &health_path, 1_000).unwrap_err();
    assert!(err.contains("unsupported"), "err={err}");
    assert!(
        resolve_and_reserve_model(&catalog_path, &health_path, Some(DEFAULT_DSH_MODEL), 1_000)
            .is_err()
    );

    let _ = fs::remove_file(&health_path);
}

#[test]
fn test_redaction_case_insensitive_urls_and_bare_provider_keys() {
    let catalog_path = temp_path("redact-edge-catalog");
    let health_path = temp_path("redact-edge-health");
    let raw_err = "HTTP 429 quota exceeded HTTPS://Example.com/secret sk-live-secret-99 AIzaSyTESTKEY1234567890 ghp_1234567890abcdef risk-assessment";
    record_outcome(
        &health_path,
        DEFAULT_DSH_MODEL,
        false,
        raw_err,
        false,
        1_000,
    );
    let status = models_status_json(&catalog_path, &health_path, 1_001).unwrap();
    let reason = status["models"][0]["health"]["last_failure_reason"]
        .as_str()
        .unwrap();
    assert!(reason.contains("[REDACTED_URL]"), "reason={reason}");
    assert!(!reason.contains("Example.com"), "reason={reason}");
    assert!(!reason.contains("sk-live-secret-99"), "reason={reason}");
    assert!(
        !reason.contains("AIzaSyTESTKEY1234567890"),
        "reason={reason}"
    );
    assert!(!reason.contains("ghp_1234567890abcdef"), "reason={reason}");
    assert!(reason.contains("risk-assessment"), "reason={reason}");

    let _ = fs::remove_file(&health_path);
}

#[test]
fn test_auto_mode_fallback_to_healthy_free_model_when_default_blocked() {
    let catalog_path = temp_path("fallback-blocked-catalog");
    let health_path = temp_path("fallback-blocked-health");

    // Block the default model (billing/auth/model-unavailable class -> blocked).
    record_outcome(
        &health_path,
        DEFAULT_DSH_MODEL,
        false,
        "HTTP 402 insufficient_balance",
        false,
        1_000,
    );

    // Auto mode (requested=None) should fallback to another enabled free model.
    let (entry, probe) =
        resolve_and_reserve_model(&catalog_path, &health_path, None, 1_001).unwrap();
    assert_ne!(entry.id, DEFAULT_DSH_MODEL);
    assert_eq!(entry.tier, ModelTier::Free);
    assert!(entry.enabled);
    assert!(probe.is_none(), "healthy fallback should not require probe");

    // Explicit requested default remains strict/fail-closed.
    let err =
        resolve_and_reserve_model(&catalog_path, &health_path, Some(DEFAULT_DSH_MODEL), 1_001)
            .unwrap_err();
    assert!(err.contains("blocked"));

    let _ = fs::remove_file(&health_path);
}

#[test]
fn test_auto_mode_fallback_when_default_cooldown_or_half_open_inflight() {
    let catalog_path = temp_path("fallback-cooldown-catalog");
    let health_path = temp_path("fallback-cooldown-health");

    // Put default into cooldown.
    record_outcome(
        &health_path,
        DEFAULT_DSH_MODEL,
        false,
        "HTTP 429 Too Many Requests: quota exceeded",
        false,
        1_000,
    );
    // Auto mode should skip default cooldown and pick another free model.
    let (entry, probe) =
        resolve_and_reserve_model(&catalog_path, &health_path, None, 1_100).unwrap();
    assert_ne!(entry.id, DEFAULT_DSH_MODEL);
    assert!(probe.is_none());

    // Make default half_open with in-flight probe (not stale).
    let _ = fs::remove_file(&health_path);
    record_outcome(
        &health_path,
        DEFAULT_DSH_MODEL,
        false,
        "HTTP 429 Too Many Requests: quota exceeded",
        false,
        2_000,
    );
    let (_default, mut probe_guard) =
        resolve_and_reserve_model(&catalog_path, &health_path, Some(DEFAULT_DSH_MODEL), 2_300)
            .unwrap();
    assert!(probe_guard.is_some());

    // While default probe is in-flight, auto mode should fallback.
    let (fallback, fallback_probe) =
        resolve_and_reserve_model(&catalog_path, &health_path, None, 2_301).unwrap();
    assert_ne!(fallback.id, DEFAULT_DSH_MODEL);
    assert!(fallback_probe.is_none());

    // Explicit default still strict while probe in-flight.
    let err =
        resolve_and_reserve_model(&catalog_path, &health_path, Some(DEFAULT_DSH_MODEL), 2_301)
            .unwrap_err();
    assert!(err.contains("half_open"));

    if let Some(ref mut g) = probe_guard {
        g.disarm();
    }
    let _ = fs::remove_file(&health_path);
}

#[test]
fn test_auto_mode_returns_error_when_no_fallback_available() {
    let catalog_path = temp_path("fallback-none-catalog");
    let health_path = temp_path("fallback-none-health");
    // Catalog with only one enabled free model (default).
    fs::write(
        &catalog_path,
        r#"{
  "default_model": "opencode-go/deepseek-v4.1-flash",
  "models": [
    {"id":"opencode-go/deepseek-v4.1-flash","input_price":0,"output_price":0,"enabled":true,"tier":"free"}
  ]
}"#,
    )
    .unwrap();

    record_outcome(
        &health_path,
        DEFAULT_DSH_MODEL,
        false,
        "HTTP 402 insufficient_balance",
        false,
        1_000,
    );
    let err = resolve_and_reserve_model(&catalog_path, &health_path, None, 1_001).unwrap_err();
    assert!(err.contains("blocked"));

    let _ = fs::remove_file(&catalog_path);
    let _ = fs::remove_file(&health_path);
}

#[cfg(unix)]
#[test]
fn test_health_file_lock_is_exclusive_and_shared() {
    use std::os::unix::fs::PermissionsExt;
    let health_path = temp_path("lock-health");
    let lock_path = health_lock_path(&health_path);
    let _ = fs::remove_file(&health_path);
    let _ = fs::remove_file(&lock_path);

    let _exclusive = lock_health_store_exclusive(&health_path).unwrap();
    let meta = fs::metadata(&lock_path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true);
    let probe = opts.open(&lock_path).unwrap();
    let err = probe.try_lock().unwrap_err();
    assert!(matches!(err, std::fs::TryLockError::WouldBlock));
    drop(probe);
    drop(_exclusive);

    let _shared = lock_health_store_shared(&health_path).unwrap();
    let probe2 = std::fs::OpenOptions::new()
        .read(true)
        .open(&lock_path)
        .unwrap();
    // shared lock allows another shared lock
    probe2.lock_shared().unwrap();
    probe2.unlock().unwrap();
    drop(probe2);
    drop(_shared);

    let _ = fs::remove_file(&health_path);
    let _ = fs::remove_file(&lock_path);
}
