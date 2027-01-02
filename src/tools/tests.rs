use super::*;
use std::env;
use std::fs;
#[cfg(unix)]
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
    let cfg = dummy_config(false);
    let tools = tool_definitions(
        ToolPolicy {
            allow_actions: false,
            danger_full_access: DangerFullAccessPolicy::Disabled,
            allow_agy_auto: false,
            allow_dsbot_auto: false,
        },
        &cfg,
    );
    assert_eq!(tools.len(), 16);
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

    let action_cfg = dummy_config(true);
    let action_tools = tool_definitions(
        ToolPolicy {
            allow_actions: true,
            danger_full_access: DangerFullAccessPolicy::Disabled,
            allow_agy_auto: false,
            allow_dsbot_auto: false,
        },
        &action_cfg,
    );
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
        let cfg = dummy_config(allow_danger_full_access);
        let tools = tool_definitions(
            ToolPolicy {
                allow_actions: true,
                danger_full_access: DangerFullAccessPolicy::from_allowed(allow_danger_full_access),
                allow_agy_auto: false,
                allow_dsbot_auto: false,
            },
            &cfg,
        );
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

#[cfg(unix)]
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

#[test]
fn test_wide_read_allows_outside_roots_but_blocks_sensitive_paths() {
    let allowed = unique_temp_dir("pc-bridge-wide-allowed");
    let outside = unique_temp_dir("pc-bridge-wide-outside");
    fs::create_dir_all(&allowed).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let outside_file = outside.join("note.txt");
    fs::write(&outside_file, "hello wide read\n").unwrap();
    let secret_file = outside.join(".env");
    fs::write(&secret_file, "SECRET=1\n").unwrap();
    let gh_dir = outside.join(".config/gh");
    fs::create_dir_all(&gh_dir).unwrap();
    let gh_file = gh_dir.join("hosts.yml");
    fs::write(&gh_file, "github.com: {}\n").unwrap();

    let mut cfg = dummy_config(false);
    cfg.allowed_roots = vec![fs::canonicalize(&allowed).unwrap()];
    cfg.allow_wide_read = false;
    assert!(pc_read_file(&json!({ "path": outside_file.display().to_string() }), &cfg).is_err());

    cfg.allow_wide_read = true;
    let ok = pc_read_file(&json!({ "path": outside_file.display().to_string() }), &cfg).unwrap();
    assert!(ok.contains("hello wide read"));
    assert!(pc_read_file(&json!({ "path": secret_file.display().to_string() }), &cfg).is_err());
    assert!(pc_read_file(&json!({ "path": gh_file.display().to_string() }), &cfg).is_err());

    let _ = fs::remove_dir_all(&allowed);
    let _ = fs::remove_dir_all(&outside);
}

#[test]
fn test_validate_readonly_cmd_allowlist_and_blocks() {
    let base = unique_temp_dir("pc-bridge-ro-cmd");
    fs::create_dir_all(&base).unwrap();
    let ok_file = base.join("ok.txt");
    fs::write(&ok_file, "ok").unwrap();
    let mut cfg = dummy_config(false);
    cfg.allowed_roots = vec![fs::canonicalize(&base).unwrap()];

    // systemctl strict allowlist
    assert!(
        validate_readonly_cmd(
            "systemctl",
            &[
                "--user".into(),
                "status".into(),
                "pc-bridge-mcp.service".into()
            ],
            &cfg
        )
        .is_ok()
    );
    for bad in [
        vec!["--us", "status", "pc-bridge-mcp.service"],
        vec!["--user", "restart", "pc-bridge-mcp.service"],
        vec!["--user", "status", "--hos=evil", "pc-bridge-mcp.service"],
        vec!["--user", "status", "-Hhost", "pc-bridge-mcp.service"],
        vec!["--user", "status", "--system", "sshd"],
        vec!["status", "sshd"],
    ] {
        let v: Vec<String> = bad.into_iter().map(String::from).collect();
        assert!(
            validate_readonly_cmd("systemctl", &v, &cfg).is_err(),
            "should reject {v:?}"
        );
    }

    // journalctl strict allowlist
    assert!(
        validate_readonly_cmd(
            "journalctl",
            &[
                "--user".into(),
                "-u".into(),
                "pc-bridge-mcp.service".into(),
                "-n".into(),
                "20".into()
            ],
            &cfg
        )
        .is_ok()
    );
    for bad in [
        vec!["--user", "--flus"],
        vec!["--user", "--rotat"],
        vec!["--user", "--disk"],
        vec!["--user", "-fn", "10"],
        vec!["--user", "--system"],
        vec!["--user", "--vacuum-time=1d"],
    ] {
        let v: Vec<String> = bad.into_iter().map(String::from).collect();
        assert!(
            validate_readonly_cmd("journalctl", &v, &cfg).is_err(),
            "should reject {v:?}"
        );
    }

    // curl strict loopback GET (port/path allowlist, userinfo & HEAD rejected, --disable --noproxy * --globoff injected)
    let curl_ok = validate_readonly_cmd(
        "curl",
        &[
            "-sS".into(),
            "--max-time".into(),
            "5".into(),
            "http://127.0.0.1:8088/readyz".into(),
        ],
        &cfg,
    )
    .unwrap();
    assert_eq!(&curl_ok[..4], &["--disable", "--noproxy", "*", "--globoff"]);
    for allowed_url in [
        "http://127.0.0.1:8088/healthz",
        "http://127.0.0.1:8088/readyz",
        "http://127.0.0.1:14490/__health",
        "http://127.0.0.1:14491/__health",
        "http://127.0.0.1:14181/ping",
        "http://127.0.0.1:14183/ping",
    ] {
        assert!(
            validate_readonly_cmd("curl", &["-sS".into(), allowed_url.into()], &cfg).is_ok(),
            "should allow default health endpoint {allowed_url}"
        );
    }
    let userinfo_meta = format!(
        "http://{}:8088@{}/latest/meta-data/",
        "127.0.0.1", "169.254.169.254"
    );
    let userinfo_evil = format!("http://{}:8088@{}/", "127.0.0.1", "evil.example");
    for bad in [
        vec!["-sS", userinfo_evil.as_str()],
        vec!["-sS", userinfo_meta.as_str()],
        vec!["-sS", "http://127.0.0.1:+8088/readyz"],
        vec!["-sS", "http://127.0.0.1:0/readyz"],
        vec!["-sS", "http://127.0.0.1:49374/"],
        vec!["-sS", "http://127.0.0.1:14111/api/users"],
        vec!["-sS", "http://127.0.0.1:29484/search?q=test"],
        vec!["-sS", "http://127.0.0.1/healthz"],
        vec!["-sS", "http://127.0.0.1:8088/jobs/api"],
        vec!["-sS", "http://127.0.0.1:8088/mcp"],
        vec!["-sS", "http://127.0.0.1:8088/healthz_admin"],
        vec!["-sS", "http://127.0.0.1:8088/healthz/../jobs/api"],
        vec!["-sS", "http://127.0.0.1:8088/healthz/%2e%2e/jobs/api"],
        vec!["-sS", "http://127.0.0.1:8088/{healthz,jobs/api}"],
        vec!["-sS", "http://127.0.0.1:8088//healthz"],
        vec!["--max-time", "NaN", "http://127.0.0.1:8088/readyz"],
        vec!["--max-time", "-1", "http://127.0.0.1:8088/readyz"],
        vec!["--max-time", "999", "http://127.0.0.1:8088/readyz"],
        vec!["-I", "http://127.0.0.1:8088/readyz"],
        vec!["-X", "POST", "http://127.0.0.1:8088/readyz"],
        vec!["https://example.com"],
    ] {
        let v: Vec<String> = bad.into_iter().map(String::from).collect();
        assert!(
            validate_readonly_cmd("curl", &v, &cfg).is_err(),
            "should reject {v:?}"
        );
    }

    // Empty readonly_curl_allowlist fails closed even for default health endpoints.
    let mut closed_cfg = cfg.clone();
    closed_cfg.readonly_curl_allowlist = Vec::new();
    assert!(
        validate_readonly_cmd(
            "curl",
            &["-sS".into(), "http://127.0.0.1:8088/readyz".into()],
            &closed_cfg
        )
        .is_err()
    );
    assert!(crate::security::parse_readonly_curl_allowlist(Some("")).is_empty());
    assert!(
        crate::security::parse_readonly_curl_allowlist(Some(
            "0:/healthz,bad,8088:no-slash,8088:/a/../b"
        ))
        .is_empty()
    );
    let custom_rules = crate::security::parse_readonly_curl_allowlist(Some(
        "19000:/status, 19000:/status, invalid",
    ));
    assert_eq!(custom_rules.len(), 1);
    let mut custom_cfg = cfg.clone();
    custom_cfg.readonly_curl_allowlist = custom_rules;
    assert!(
        validate_readonly_cmd(
            "curl",
            &["-sS".into(), "http://127.0.0.1:19000/status".into()],
            &custom_cfg
        )
        .is_ok()
    );
    assert!(
        validate_readonly_cmd(
            "curl",
            &["-sS".into(), "http://127.0.0.1:8088/readyz".into()],
            &custom_cfg
        )
        .is_err()
    );

    // journalctl invalid values and path/scope bypasses
    for bad in [
        vec!["--user", "--lines=abc"],
        vec!["--user", "--lines=0"],
        vec!["--user", "--lines=9999"],
        vec!["--user", "--unit="],
        vec!["--user", "--file=/tmp/x"],
        vec!["--user", "--directory=/tmp"],
        vec!["--user", "--root=/"],
    ] {
        let v: Vec<String> = bad.into_iter().map(String::from).collect();
        assert!(
            validate_readonly_cmd("journalctl", &v, &cfg).is_err(),
            "should reject {v:?}"
        );
    }

    // ss/ps/ls dangerous flags, missing/relative path rejection & allowed_roots enforcement
    assert!(validate_readonly_cmd("ss", &["-tulnp".into()], &cfg).is_ok());
    assert!(validate_readonly_cmd("ss", &["-K".into()], &cfg).is_err());
    assert!(validate_readonly_cmd("ss", &["-tK".into()], &cfg).is_err());
    assert!(validate_readonly_cmd("ss", &["--kill".into()], &cfg).is_err());
    assert!(validate_readonly_cmd("ps", &["-ef".into()], &cfg).is_ok());
    assert!(validate_readonly_cmd("ps", &["eww".into()], &cfg).is_err());
    assert!(validate_readonly_cmd("ps", &["--sort=;id".into()], &cfg).is_err());
    assert!(validate_readonly_cmd("ls", &["-la".into(), base.display().to_string()], &cfg).is_ok());
    assert!(validate_readonly_cmd("ls", &["-la".into()], &cfg).is_err());
    assert!(validate_readonly_cmd("ls", &[".".into()], &cfg).is_err());
    assert!(validate_readonly_cmd("sha256sum", &[], &cfg).is_err());
    assert!(validate_readonly_cmd("stat", &["relative.txt".into()], &cfg).is_err());
    assert!(validate_readonly_cmd("df", &[".".into()], &cfg).is_err());
    assert!(validate_readonly_cmd("ls", &["-R".into(), base.display().to_string()], &cfg).is_err());
    assert!(validate_readonly_cmd("ls", &["/etc".into()], &cfg).is_err());
    assert!(validate_readonly_cmd("ls", &["/home/user/.ssh".into()], &cfg).is_err());
    assert!(validate_readonly_cmd("rm", &["-rf".into(), "/tmp/x".into()], &cfg).is_err());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_sha256_hex_nist_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn test_wide_read_symmetry_and_dsh_isolation() {
    let allowed = unique_temp_dir("pc-bridge-wide-sym-allowed");
    let outside = unique_temp_dir("pc-bridge-wide-sym-outside");
    fs::create_dir_all(&allowed).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let note = outside.join("note.txt");
    fs::write(&note, "outside-ok\n").unwrap();
    let kube_dir = outside.join(".kube");
    fs::create_dir_all(&kube_dir).unwrap();
    let kube_cfg = kube_dir.join("config");
    fs::write(&kube_cfg, "apiVersion: v1\n").unwrap();
    #[cfg(unix)]
    {
        let link_secret = outside.join("link-kube");
        std::os::unix::fs::symlink(&kube_cfg, &link_secret).unwrap();
    }

    let mut cfg = dummy_config(true);
    cfg.allowed_roots = vec![fs::canonicalize(&allowed).unwrap()];
    cfg.allow_wide_read = true;

    // list_dir, read_file, and readonly cmd all allow outside non-sensitive paths,
    // while list_dir hides sensitive entries and symlinks pointing to sensitive targets.
    let list_res = pc_list_dir(&json!({ "path": outside.display().to_string() }), &cfg).unwrap();
    assert!(list_res.contains("note.txt"), "got {list_res}");
    assert!(!list_res.contains(".kube"), "got {list_res}");
    assert!(!list_res.contains("link-kube"), "got {list_res}");
    assert!(validate_readonly_cmd("stat", &[note.display().to_string()], &cfg).is_ok());
    assert!(validate_readonly_cmd("stat", &[kube_cfg.display().to_string()], &cfg).is_err());

    // DSH tools (pc.dsh_ask and read-only pc.dsh_run_start) MUST remain confined to allowed_roots
    // even when allow_wide_read=true so child DSH processes cannot bypass sensitive-path blocks.
    let ask_err = pc_dsh_ask(
        &json!({ "prompt": "hi", "cwd": outside.display().to_string() }),
        &cfg,
    )
    .unwrap_err();
    assert!(ask_err.contains("outside allowed roots"), "got {ask_err}");

    let run_err = crate::dsh_jobs::dsh_run_start(
        &json!({
            "prompt": "hi",
            "cwd": outside.display().to_string(),
            "permission_mode": "read-only"
        }),
        &cfg,
    )
    .unwrap_err();
    assert!(run_err.contains("outside allowed roots"), "got {run_err}");

    let add_dir_err = crate::dsh_jobs::dsh_run_start(
        &json!({
            "prompt": "hi",
            "cwd": allowed.display().to_string(),
            "add_dirs": [outside.display().to_string()],
            "permission_mode": "read-only"
        }),
        &cfg,
    )
    .unwrap_err();
    assert!(
        add_dir_err.contains("outside allowed roots"),
        "got {add_dir_err}"
    );

    let _ = fs::remove_dir_all(&allowed);
    let _ = fs::remove_dir_all(&outside);
}

#[cfg(target_os = "linux")]
#[test]
fn test_atomic_install_into_dirs_backs_up_replaces_and_rejects_symlinks() {
    let base = unique_temp_dir("pc-bridge-atomic-install");
    let src_dir = base.join("src");
    let bin_dir = base.join("bin");
    let backup_dir = base.join("backups");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    let src = src_dir.join("policy-guard");
    let dest = bin_dir.join("policy-guard");
    fs::write(&dest, b"old-binary").unwrap();
    fs::write(&src, b"new-binary").unwrap();

    // First install backs up old-binary and verifies sha256
    let res1 = atomic_install_into_dirs(&src, "policy-guard", &bin_dir, &backup_dir, None).unwrap();
    assert_eq!(fs::read(&dest).unwrap(), b"new-binary");
    let p1: Value = serde_json::from_str(&res1).unwrap();
    let bk1 = p1
        .get("backup")
        .and_then(Value::as_str)
        .unwrap()
        .to_string();
    let sha = p1
        .get("sha256")
        .and_then(Value::as_str)
        .unwrap()
        .to_string();
    assert_eq!(sha.len(), 64);
    assert_eq!(fs::read(&bk1).unwrap(), b"old-binary");

    // Second install in the same second creates a distinct backup path
    fs::write(&src, b"newer-binary").unwrap();
    let res2 = atomic_install_into_dirs(&src, "policy-guard", &bin_dir, &backup_dir, None).unwrap();
    let p2: Value = serde_json::from_str(&res2).unwrap();
    let bk2 = p2
        .get("backup")
        .and_then(Value::as_str)
        .unwrap()
        .to_string();
    assert_ne!(bk1, bk2);
    assert_eq!(fs::read(&bk1).unwrap(), b"old-binary");
    assert_eq!(fs::read(&bk2).unwrap(), b"new-binary");

    // Expected sha256 match succeeds, while invalid format or mismatch is rejected without modifying dest
    let expected_newer = sha256_hex(b"newer-binary");
    assert!(
        atomic_install_into_dirs(
            &src,
            "policy-guard",
            &bin_dir,
            &backup_dir,
            Some(&expected_newer)
        )
        .is_ok()
    );
    assert!(
        atomic_install_into_dirs(&src, "policy-guard", &bin_dir, &backup_dir, Some("not-hex"))
            .is_err()
    );
    assert!(
        atomic_install_into_dirs(
            &src,
            "policy-guard",
            &bin_dir,
            &backup_dir,
            Some("0000000000000000000000000000000000000000000000000000000000000000")
        )
        .is_err()
    );

    // Concurrent installs create distinct backups without temp-file collisions
    let handles: Vec<_> = (0..4)
        .map(|i| {
            let s = src_dir.join(format!("bin-{i}"));
            fs::write(&s, format!("payload-{i}")).unwrap();
            let bd = bin_dir.clone();
            let bkd = backup_dir.clone();
            std::thread::spawn(move || {
                atomic_install_into_dirs(&s, "policy-guard", &bd, &bkd, None)
            })
        })
        .collect();
    for h in handles {
        assert!(h.join().unwrap().is_ok());
    }

    // Symlink src, symlink dest, and symlink target dirs are rejected
    #[cfg(unix)]
    {
        let link_src = src_dir.join("policy-guard-link");
        std::os::unix::fs::symlink(&src, &link_src).unwrap();
        assert!(
            atomic_install_into_dirs(&link_src, "policy-guard", &bin_dir, &backup_dir, None)
                .is_err()
        );

        let link_dest = bin_dir.join("policy-guard-sym");
        std::os::unix::fs::symlink(&src, &link_dest).unwrap();
        assert!(
            atomic_install_into_dirs(&src, "policy-guard-sym", &bin_dir, &backup_dir, None)
                .is_err()
        );

        let link_bin_dir = base.join("bin-symlink");
        std::os::unix::fs::symlink(&bin_dir, &link_bin_dir).unwrap();
        assert!(
            atomic_install_into_dirs(&src, "policy-guard", &link_bin_dir, &backup_dir, None)
                .is_err()
        );
    }

    let mut cfg = dummy_config(false);
    assert!(
        pc_atomic_install_binary(
            &json!({ "src": src.display().to_string(), "name": "policy-guard" }),
            &cfg
        )
        .is_err()
    );
    cfg.allow_actions = true;
    cfg.allowed_roots = vec![fs::canonicalize(&src_dir).unwrap()];
    assert!(
        pc_atomic_install_binary(
            &json!({ "src": src.display().to_string(), "name": "arbitrary-bin" }),
            &cfg
        )
        .is_err()
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_sanitize_git_diff_redacts_sensitive_hunks_and_secrets() {
    let raw = concat!(
        "diff --git a/.env b/.env\n",
        "--- a/.env\n",
        "+++ b/.env\n",
        "+API_KEY=supersecretvalue12345\n",
        "\x1b[1mdiff --git a/safe.txt b/credentials.json\x1b[m\n",
        "rename from safe.txt\n",
        "rename to credentials.json\n",
        "+-----BEGIN OPENSSH PRIVATE KEY-----\n",
        "\x1b[1mdiff --cc credentials.json\x1b[m\n",
        "@@@ -1,1 -1,1 +1,5 @@@\n",
        "++<<<<<<< HEAD\n",
        "++secret_main_payload\n",
        "++=======\n",
        "++secret_branch_payload\n",
        "++>>>>>>> branch\n",
        "diff --combined \"dir/.env\"\n",
        "++COMBINED_SECRET=abc999\n",
        "diff --git \"a/my dir/.env\" \"b/my dir/.env\"\n",
        "+QUOTED_SECRET=xyz888\n",
        "diff --git a/src/main.rs b/src/main.rs\n",
        "--- a/src/main.rs\n",
        "+++ b/src/main.rs\n",
        "+let ok = 42;\n",
    );
    let cleaned = pc::sanitize_git_diff(std::path::Path::new("/tmp/repo"), raw);
    assert!(cleaned.contains("[redacted sensitive diff]"));
    assert!(!cleaned.contains("supersecretvalue12345"));
    assert!(!cleaned.contains("BEGIN OPENSSH PRIVATE KEY"));
    assert!(!cleaned.contains("secret_main_payload"));
    assert!(!cleaned.contains("secret_branch_payload"));
    assert!(!cleaned.contains("COMBINED_SECRET"));
    assert!(!cleaned.contains("QUOTED_SECRET"));
    assert!(!cleaned.contains("a/.env"));
    assert!(!cleaned.contains("credentials.json"));
    assert!(!cleaned.contains('\x1b'));
    assert!(cleaned.contains("+let ok = 42;"));
}

#[test]
fn test_sanitize_git_stat_redacts_sensitive_paths() {
    let raw = concat!(
        " .env             | 2 ++\n",
        " safe.txt => .env | 0\n",
        " src/main.rs      | 4 ++--\n",
        " 3 files changed, 4 insertions(+), 2 deletions(-)\n",
    );
    let cleaned = pc::sanitize_git_stat(std::path::Path::new("/tmp/repo"), raw);
    assert!(cleaned.contains("[redacted sensitive file]"));
    assert!(!cleaned.contains(".env"));
    assert!(cleaned.contains("src/main.rs"));
    assert!(cleaned.contains("3 files changed"));
}

#[test]
fn test_pc_git_diff_no_color_and_merge_conflict_redacts_sensitive_hunk() {
    let base = std::env::temp_dir().join(format!(
        "pc-bridge-git-diff-conflict-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    let run_git = |args: &[&str]| {
        std::process::Command::new("git")
            .arg("-C")
            .arg(&base)
            .args(args)
            .output()
            .unwrap()
    };

    assert!(run_git(&["init", "-b", "main"]).status.success());
    assert!(
        run_git(&["config", "user.email", "test@example.com"])
            .status
            .success()
    );
    assert!(run_git(&["config", "user.name", "Tester"]).status.success());
    assert!(run_git(&["config", "color.ui", "always"]).status.success());
    assert!(
        run_git(&["config", "color.diff", "always"])
            .status
            .success()
    );

    fs::write(base.join("credentials.json"), "base-secret-value\n").unwrap();
    fs::write(base.join("notes.txt"), "hello\n").unwrap();
    assert!(run_git(&["add", "."]).status.success());
    assert!(run_git(&["commit", "-m", "base"]).status.success());

    assert!(run_git(&["checkout", "-b", "other"]).status.success());
    fs::write(
        base.join("credentials.json"),
        "other-branch-private-key-material\n",
    )
    .unwrap();
    assert!(run_git(&["commit", "-am", "other"]).status.success());

    assert!(run_git(&["checkout", "main"]).status.success());
    fs::write(
        base.join("credentials.json"),
        "main-branch-private-key-material\n",
    )
    .unwrap();
    assert!(run_git(&["commit", "-am", "main"]).status.success());

    let merge = run_git(&["merge", "other"]);
    assert!(
        !merge.status.success(),
        "expected merge conflict on credentials.json"
    );
    fs::write(base.join("notes.txt"), "hello\nworld\n").unwrap();

    let mut cfg = dummy_config(false);
    cfg.allowed_roots = vec![fs::canonicalize(&base).unwrap()];
    let out = pc::pc_git_diff(
        &json!({ "repo_path": base.display().to_string(), "staged": false }),
        &cfg,
    )
    .unwrap();

    assert!(
        !out.contains('\x1b'),
        "pc_git_diff must not emit ANSI escape sequences: {out}"
    );
    assert!(
        out.contains("[redacted sensitive diff]"),
        "expected sensitive diff redaction marker: {out}"
    );
    assert!(
        !out.contains("main-branch-private-key-material")
            && !out.contains("other-branch-private-key-material"),
        "sensitive merge conflict hunk leaked: {out}"
    );
    assert!(
        out.contains("+world"),
        "non-sensitive diff should remain visible: {out}"
    );

    let _ = fs::remove_dir_all(&base);
}

#[cfg(target_os = "linux")]
#[test]
fn test_atomic_install_rejects_fifo_without_blocking() {
    let base =
        std::env::temp_dir().join(format!("pc-bridge-atomic-fifo-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let src_dir = base.join("src");
    let bin_dir = base.join("bin");
    let backup_dir = base.join("backups");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&backup_dir).unwrap();

    let fifo = src_dir.join("fifo-bin");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(status.success());

    let (tx, rx) = std::sync::mpsc::channel();
    let fifo_c = fifo.clone();
    let bin_c = bin_dir.clone();
    let backup_c = backup_dir.clone();
    std::thread::spawn(move || {
        let res = pc::atomic_install_into_dirs(&fifo_c, "policy-guard", &bin_c, &backup_c, None);
        let _ = tx.send(res);
    });
    let err = rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("atomic_install blocked on src FIFO")
        .unwrap_err();
    assert!(
        err.contains("regular file"),
        "expected regular file rejection for src FIFO, got: {err}"
    );

    // Also verify dest FIFO rejection without blocking.
    let reg_src = src_dir.join("regular-bin");
    fs::write(&reg_src, b"#!/bin/sh\necho ok\n").unwrap();
    let dest_fifo = bin_dir.join("policy-guard");
    let status = std::process::Command::new("mkfifo")
        .arg(&dest_fifo)
        .status()
        .unwrap();
    assert!(status.success());

    let (tx2, rx2) = std::sync::mpsc::channel();
    let reg_c = reg_src.clone();
    let bin_c2 = bin_dir.clone();
    let backup_c2 = backup_dir.clone();
    std::thread::spawn(move || {
        let res = pc::atomic_install_into_dirs(&reg_c, "policy-guard", &bin_c2, &backup_c2, None);
        let _ = tx2.send(res);
    });
    let err2 = rx2
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("atomic_install blocked on dest FIFO")
        .unwrap_err();
    assert!(
        err2.contains("non-regular destination"),
        "expected non-regular destination rejection for dest FIFO, got: {err2}"
    );

    let _ = fs::remove_dir_all(&base);
}
