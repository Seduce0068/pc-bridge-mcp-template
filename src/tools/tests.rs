use super::*;
use std::env;
use std::fs;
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
    assert_eq!(tools.len(), 15);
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

    let err = call_tool("pc.dsh_run_start", &json!({ "prompt": "echo hello" }), &cfg).unwrap_err();
    assert!(err.contains("action disabled (Phase 1)"));

    let err = call_tool("pc.dsh_run_status", &json!({}), &cfg).unwrap_err();
    assert!(err.contains("action disabled (Phase 1)"));

    let err = call_tool("pc.dsh_run_cancel", &json!({ "job_id": "dsh-1-1" }), &cfg).unwrap_err();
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
