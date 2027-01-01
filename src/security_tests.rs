#[test]
fn home_dir_from_rejects_empty_and_missing() {
    assert!(super::home_dir_from(None).is_err());
    assert!(super::home_dir_from(Some(std::ffi::OsString::new())).is_err());
    assert_eq!(
        super::home_dir_from(Some(std::ffi::OsString::from("/home/tester"))).unwrap(),
        std::path::PathBuf::from("/home/tester")
    );
}

use super::*;
#[cfg(unix)]
use std::os::unix::fs::symlink;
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

#[test]
fn test_is_bridge_secret_env_key() {
    assert!(is_bridge_secret_env_key("PC_BRIDGE_TOKEN"));
    assert!(is_bridge_secret_env_key("pc_bridge_token"));
    assert!(is_bridge_secret_env_key("PC_BRIDGE_TOKEN_FILE"));
    assert!(is_bridge_secret_env_key("PC_BRIDGE_HA_TOKEN_FILE"));
    assert!(is_bridge_secret_env_key("PC_BRIDGE_NTFY_TOPIC_FILE"));
    assert!(is_bridge_secret_env_key("PC_BRIDGE_CUSTOM_SECRET"));
    assert!(is_bridge_secret_env_key("pc_bridge_custom_secret"));
    assert!(is_bridge_secret_env_key("NTFY_TOPIC"));
    assert!(is_bridge_secret_env_key("ntfy_topic"));
    assert!(is_bridge_secret_env_key("PC_CLI_TOKEN"));
    assert!(is_bridge_secret_env_key("pc_cli_token"));
    // Non-secret bridge config and user/DSH env vars must be preserved.
    assert!(!is_bridge_secret_env_key("PC_BRIDGE_ALLOWED_ROOTS"));
    assert!(!is_bridge_secret_env_key("PC_BRIDGE_BIND"));
    assert!(!is_bridge_secret_env_key(
        "PC_BRIDGE_ALLOW_NON_LOOPBACK_BIND"
    ));
    assert!(!is_bridge_secret_env_key("PC_BRIDGE_ALLOW_ACTIONS"));
    assert!(!is_bridge_secret_env_key("DSH_HOME"));
    assert!(!is_bridge_secret_env_key("SSH_AUTH_SOCK"));
    assert!(!is_bridge_secret_env_key("PATH"));
}

#[test]
fn test_scrub_bridge_env_end_to_end_child_process() {
    use std::ffi::OsStr;

    let mut cmd = std::process::Command::new("/bin/sh");
    cmd.arg("-c").arg(
            r#"printf 'tok=%s|ntfy=%s|roots=%s|dsh=%s|ssh=%s|path_nonempty=%s' "$PC_BRIDGE_TOKEN" "$NTFY_TOPIC" "$PC_BRIDGE_ALLOWED_ROOTS" "$DSH_HOME" "$SSH_AUTH_SOCK" "${PATH:+yes}""#,
        );
    cmd.env("PC_BRIDGE_TOKEN", "should-be-scrubbed")
        .env("NTFY_TOPIC", "secret-topic")
        .env("PC_BRIDGE_ALLOWED_ROOTS", "/tmp")
        .env("DSH_HOME", "/tmp/dsh-home")
        .env("SSH_AUTH_SOCK", "/tmp/ssh-agent.sock");
    scrub_bridge_env_keys(
        &mut cmd,
        [
            OsStr::new("PC_BRIDGE_TOKEN"),
            OsStr::new("NTFY_TOPIC"),
            OsStr::new("PC_BRIDGE_ALLOWED_ROOTS"),
            OsStr::new("DSH_HOME"),
            OsStr::new("SSH_AUTH_SOCK"),
            OsStr::new("PATH"),
        ],
    );

    let out = cmd.output().expect("spawn /bin/sh");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        stdout,
        "tok=|ntfy=|roots=/tmp|dsh=/tmp/dsh-home|ssh=/tmp/ssh-agent.sock|path_nonempty=yes"
    );
}

#[test]
fn test_redact_known_secrets_preserves_code_examples() {
    let mut cfg = Config::test_default();
    cfg.token = "super-secret-bridge-token".to_string();
    cfg.ntfy_topic = Some("my-ntfy-topic".to_string());

    let sample = "diff: api_key=example_placeholder token=foo bridge=super-secret-bridge-token topic=my-ntfy-topic";
    let known_only = redact_known_secrets(sample, &cfg);
    assert!(known_only.contains("api_key=example_placeholder"));
    assert!(known_only.contains("token=foo"));
    assert!(!known_only.contains(&cfg.token));
    assert!(!known_only.contains("my-ntfy-topic"));
}

#[test]
fn test_short_ntfy_topic_redacts_url_without_overmasking_bare_words() {
    let mut cfg = Config::test_default();
    cfg.ntfy_topic = Some("dev1".to_string());
    assert!(cfg.has_short_ntfy_topic());

    let sample = "push https://ntfy.sh/dev1 succeeded on device dev1";
    let masked = redact_known_secrets(sample, &cfg);
    assert!(masked.contains("https://ntfy.sh/[REDACTED]"));
    assert!(
        masked.contains("on device dev1"),
        "short bare topic should not over-mask ordinary text: {masked}"
    );
}

#[test]
fn test_resolve_token_file_path_expands_tilde() {
    let home = Path::new("/home/tester");
    assert_eq!(
        resolve_token_file_path(" ~/.config/pc-bridge/token ", home),
        PathBuf::from("/home/tester/.config/pc-bridge/token")
    );
    assert_eq!(
        resolve_token_file_path("/etc/pc-bridge/token", home),
        PathBuf::from("/etc/pc-bridge/token")
    );
}

#[test]
fn test_validate_bridge_token_enforces_min_length() {
    assert!(validate_bridge_token("").is_err());
    assert!(validate_bridge_token("short77").is_err());
    assert!(validate_bridge_token("eight888").is_ok());
}

#[test]
fn test_validate_dsbot_api_token_enforces_min_length() {
    assert!(validate_dsbot_api_token("").is_err());
    assert!(validate_dsbot_api_token("short77").is_err());
    assert!(validate_dsbot_api_token("dsb_1234").is_ok());
}

#[test]
fn test_validate_bind_addr_enforces_loopback_by_default() {
    assert!(validate_bind_addr("127.0.0.1:8088", false).unwrap());
    assert!(validate_bind_addr("127.0.0.2:8088", false).unwrap());
    assert!(validate_bind_addr("[::1]:8088", false).unwrap());
    assert!(validate_bind_addr("localhost:8088", false).unwrap());
    assert!(validate_bind_addr("LOCALHOST:8088", false).unwrap());

    // Non-loopback addresses are rejected by default (fail-closed).
    assert!(validate_bind_addr("0.0.0.0:8088", false).is_err());
    assert!(validate_bind_addr("[::]:8088", false).is_err());
    assert!(validate_bind_addr("192.168.1.10:8088", false).is_err());
    assert!(validate_bind_addr("10.0.0.5:8088", false).is_err());
    assert!(validate_bind_addr("example.com:8088", false).is_err());
    assert!(validate_bind_addr("[::ffff:127.0.0.1]:8088", false).is_err());

    // Explicit opt-in permits non-loopback addresses and reports is_loopback == false.
    assert!(!validate_bind_addr("0.0.0.0:8088", true).unwrap());
    assert!(!validate_bind_addr("[::]:8088", true).unwrap());
    assert!(!validate_bind_addr("192.168.1.10:8088", true).unwrap());
    assert!(!validate_bind_addr("example.com:8088", true).unwrap());

    // Malformed inputs are rejected even when non-loopback is allowed.
    assert!(validate_bind_addr("", false).is_err());
    assert!(validate_bind_addr("   ", true).is_err());
    assert!(validate_bind_addr("127.0.0.1", false).is_err());
    assert!(validate_bind_addr("127.0.0.1:notaport", true).is_err());
    assert!(validate_bind_addr("bad host:8088", true).is_err());
    assert!(validate_bind_addr(":8088", true).is_err());

    let mut cfg = Config::test_default();
    assert!(!cfg.is_non_loopback_bind());
    cfg.bind = "0.0.0.0:8088".to_string();
    assert!(cfg.is_non_loopback_bind());
}

#[test]
fn test_startup_banner_omits_secrets() {
    let mut cfg = Config::test_default();
    cfg.token = "super-secret-bridge-token-999".to_string();
    cfg.ntfy_topic = Some("private-ntfy-topic-999".to_string());
    let banner = cfg.startup_banner();
    assert!(banner.contains(env!("CARGO_PKG_VERSION")));
    assert!(banner.contains(&format!("sha={}", env!("PC_BRIDGE_GIT_SHA"))));
    assert!(banner.contains("allow_actions=false"));
    assert!(banner.contains("allow_danger_full_access=false"));
    assert!(banner.contains("ntfy_configured=true"));
    assert!(!banner.contains(&cfg.token));
    assert!(!banner.contains("private-ntfy-topic-999"));
}

#[test]
fn test_constant_time_eq() {
    assert!(constant_time_eq(b"abc123", b"abc123"));
    assert!(!constant_time_eq(b"abc123", b"abc124"));
    assert!(!constant_time_eq(b"abc123", b"abc12"));
    assert!(!constant_time_eq(b"", b"a"));
    assert!(constant_time_eq(b"", b""));
}

#[test]
fn test_sensitive_path_detection() {
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.cloudflared/token"
    )));
    assert!(is_sensitive_path(Path::new("/home/tester/proj/.env")));
    assert!(is_sensitive_path(Path::new("/home/tester/proj/.env.local")));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.config/opencode/secrets/gemini.key"
    )));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.dsh/.credentials.yaml"
    )));
    assert!(!is_sensitive_path(Path::new(
        "/home/tester/workspace/README.md"
    )));
}

#[cfg(unix)]
#[test]
fn test_resolve_allowed_path_guards() {
    let base = unique_temp_dir("pc-bridge-test");
    let allowed = base.join("allowed");
    let sibling_prefix = base.join("allowed2");
    let outside = base.join("outside");
    fs::create_dir_all(&allowed).unwrap();
    fs::create_dir_all(&sibling_prefix).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(allowed.join("ok.txt"), "hello").unwrap();
    fs::write(allowed.join(".env"), "SECRET=1").unwrap();
    fs::write(sibling_prefix.join("sibling.txt"), "sibling").unwrap();
    fs::write(outside.join("nope.txt"), "nope").unwrap();

    // Symlink inside allowed root pointing outside, and pointing to a sensitive file.
    symlink(outside.join("nope.txt"), allowed.join("escape-link.txt")).unwrap();
    symlink(allowed.join(".env"), allowed.join("secret-link.txt")).unwrap();
    symlink(allowed.join("ok.txt"), allowed.join("safe-link.txt")).unwrap();

    let roots = vec![fs::canonicalize(&allowed).unwrap()];
    assert!(resolve_allowed_path(&allowed.to_string_lossy(), &roots).is_ok());
    assert!(resolve_allowed_path(&allowed.join("ok.txt").to_string_lossy(), &roots).is_ok());
    assert!(resolve_allowed_path(&allowed.join("safe-link.txt").to_string_lossy(), &roots).is_ok());
    assert!(resolve_allowed_path(&allowed.join(".env").to_string_lossy(), &roots).is_err());
    assert!(resolve_allowed_path(&outside.join("nope.txt").to_string_lossy(), &roots).is_err());
    assert!(
        resolve_allowed_path(
            &sibling_prefix.join("sibling.txt").to_string_lossy(),
            &roots
        )
        .is_err()
    );
    assert!(
        resolve_allowed_path(&allowed.join("escape-link.txt").to_string_lossy(), &roots).is_err()
    );
    assert!(
        resolve_allowed_path(&allowed.join("secret-link.txt").to_string_lossy(), &roots).is_err()
    );
    assert!(resolve_allowed_path("", &roots).is_err());
    assert!(resolve_allowed_path("   ", &roots).is_err());
    assert!(resolve_allowed_path("/tmp/foo\0bar", &roots).is_err());
    assert!(
        resolve_allowed_path(
            &format!("{}/../outside/nope.txt", allowed.display()),
            &roots
        )
        .is_err()
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_trim_incomplete_utf8_tail() {
    let s = "aあ😀";
    let bytes = s.as_bytes();
    // 'a' (1) + 'あ' (3) + '😀' (4) = 8 bytes
    assert_eq!(trim_incomplete_utf8_tail(&bytes[..0]), b"");
    assert_eq!(trim_incomplete_utf8_tail(&bytes[..1]), b"a");
    assert_eq!(trim_incomplete_utf8_tail(&bytes[..2]), b"a");
    assert_eq!(trim_incomplete_utf8_tail(&bytes[..3]), b"a");
    assert_eq!(trim_incomplete_utf8_tail(&bytes[..4]), "aあ".as_bytes());
    assert_eq!(trim_incomplete_utf8_tail(&bytes[..5]), "aあ".as_bytes());
    assert_eq!(trim_incomplete_utf8_tail(&bytes[..6]), "aあ".as_bytes());
    assert_eq!(trim_incomplete_utf8_tail(&bytes[..7]), "aあ".as_bytes());
    assert_eq!(trim_incomplete_utf8_tail(bytes), bytes);
}

#[test]
fn test_redact_secrets() {
    let cfg = Config {
        token: "bridge-tok-99999999".to_string(),
        ntfy_topic: Some("private-topic-xyz".to_string()),
        audit_log_path: PathBuf::from("/tmp/audit.jsonl"),
        hub_root: PathBuf::from("/tmp/hub"),
        dsh_models_file: PathBuf::from("/tmp/pc-bridge-mcp-test-dsh-models.json"),
        dsh_model_health_file: PathBuf::from("/tmp/pc-bridge-mcp-test-dsh-model-health.json"),
        ..Config::test_default()
    };

    let raw = "failed: Authorization: Bearer eyJhbGciOiJIUzI1NiJ9 token=abc123 \
                   X-Bridge-Token: bridge-tok-99999999 https://ntfy.sh/private-topic-xyz \
                   api_key=k_live_123 password=pw! 日本語メッセージ";
    let masked = redact_secrets(raw, &cfg);
    assert!(!masked.contains("eyJhbGciOiJIUzI1NiJ9"));
    assert!(!masked.contains("abc123"));
    assert!(!masked.contains("bridge-tok-99999999"));
    assert!(!masked.contains("private-topic-xyz"));
    assert!(!masked.contains("k_live_123"));
    assert!(!masked.contains("pw!"));
    assert!(masked.contains("[REDACTED]"));
    assert!(masked.contains("日本語メッセージ"));
}

#[test]
fn test_expand_tilde() {
    let home = Path::new("/home/tester");
    assert_eq!(expand_tilde("~", home), PathBuf::from("/home/tester"));
    assert_eq!(
        expand_tilde("~/docs/a.txt", home),
        PathBuf::from("/home/tester/docs/a.txt")
    );
    assert_eq!(
        expand_tilde("~other/docs", home),
        PathBuf::from("~other/docs")
    );
    assert_eq!(expand_tilde("/tmp/x", home), PathBuf::from("/tmp/x"));
}

#[test]
fn test_audit_log_failure_visibility() {
    let base = unique_temp_dir("pc-bridge-audit");
    fs::create_dir_all(&base).unwrap();
    let good_path = base.join("sub").join("audit.jsonl");
    try_write_audit_log(&good_path, "pc.system_status", &[], true, 12).unwrap();
    let content = fs::read_to_string(&good_path).unwrap();
    assert!(content.contains("\"tool\":\"pc.system_status\""));

    // Passing an existing directory as the audit log file path must fail visibly.
    let before = audit_log_failure_count();
    assert!(try_write_audit_log(&base, "pc.system_status", &[], false, 5).is_err());
    write_audit_log(&base, "pc.system_status", &[], false, 5);
    assert!(audit_log_failure_count() > before);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_parse_max_concurrent_dsh_jobs() {
    assert_eq!(
        parse_max_concurrent_dsh_jobs(None).unwrap(),
        DEFAULT_MAX_CONCURRENT_DSH_JOBS
    );
    assert_eq!(
        parse_max_concurrent_dsh_jobs(Some("  ")).unwrap(),
        DEFAULT_MAX_CONCURRENT_DSH_JOBS
    );
    assert_eq!(parse_max_concurrent_dsh_jobs(Some("1")).unwrap(), 1);
    assert_eq!(parse_max_concurrent_dsh_jobs(Some("6")).unwrap(), 6);
    assert_eq!(parse_max_concurrent_dsh_jobs(Some("10")).unwrap(), 10);
    assert_eq!(parse_max_concurrent_dsh_jobs(Some("32")).unwrap(), 32);
    assert_eq!(parse_max_concurrent_dsh_jobs(Some("0")).unwrap(), 0);
    assert_eq!(parse_max_concurrent_dsh_jobs(Some("unlimited")).unwrap(), 0);
    assert!(parse_max_concurrent_dsh_jobs(Some("33")).is_err());
    assert!(parse_max_concurrent_dsh_jobs(Some("abc")).is_err());
}

#[test]
fn test_parse_max_dsh_timeout_secs() {
    assert_eq!(
        parse_max_dsh_timeout_secs(None).unwrap(),
        DEFAULT_MAX_DSH_TIMEOUT_SECS
    );
    assert_eq!(
        parse_max_dsh_timeout_secs(Some("  ")).unwrap(),
        DEFAULT_MAX_DSH_TIMEOUT_SECS
    );
    assert_eq!(parse_max_dsh_timeout_secs(Some("0")).unwrap(), 0);
    assert_eq!(parse_max_dsh_timeout_secs(Some("unlimited")).unwrap(), 0);
    assert_eq!(parse_max_dsh_timeout_secs(Some("UNLIMITED")).unwrap(), 0);
    assert_eq!(parse_max_dsh_timeout_secs(Some("30")).unwrap(), 30);
    assert_eq!(parse_max_dsh_timeout_secs(Some("7200")).unwrap(), 7200);
    assert!(parse_max_dsh_timeout_secs(Some("29")).is_err());
    assert!(parse_max_dsh_timeout_secs(Some("abc")).is_err());
}

#[test]
fn test_parse_max_concurrent_agy_jobs() {
    assert_eq!(
        parse_max_concurrent_agy_jobs(None).unwrap(),
        DEFAULT_MAX_CONCURRENT_AGY_JOBS
    );
    assert_eq!(DEFAULT_MAX_CONCURRENT_AGY_JOBS, 10);
    assert_eq!(parse_max_concurrent_agy_jobs(Some("1")).unwrap(), 1);
    assert_eq!(parse_max_concurrent_agy_jobs(Some("10")).unwrap(), 10);
    assert_eq!(parse_max_concurrent_agy_jobs(Some("32")).unwrap(), 32);
    assert!(parse_max_concurrent_agy_jobs(Some("0")).is_err());
    assert!(parse_max_concurrent_agy_jobs(Some("33")).is_err());
    assert!(parse_max_concurrent_agy_jobs(Some("abc")).is_err());
}

#[test]
fn test_redact_secrets_handles_quoted_values() {
    let cfg = Config::test_default();
    let raw = r#"err: token="super-secret-1" api_key='live-key-2' password="pw 3" ok=1"#;
    let masked = redact_secrets(raw, &cfg);
    assert!(!masked.contains("super-secret-1"), "masked={masked}");
    assert!(!masked.contains("live-key-2"), "masked={masked}");
    assert!(!masked.contains("pw 3"), "masked={masked}");
    assert!(masked.contains(r#"token="[REDACTED]""#), "masked={masked}");
    assert!(masked.contains("api_key='[REDACTED]'"), "masked={masked}");
    assert!(masked.contains("ok=1"), "masked={masked}");
}

#[test]
fn test_sensitive_path_blocks_ed25519_netrc_and_pgpass() {
    assert!(is_sensitive_path(Path::new("/home/tester/id_ed25519")));
    assert!(is_sensitive_path(Path::new("/home/tester/.netrc")));
    assert!(is_sensitive_path(Path::new("/home/tester/.pgpass")));
    assert!(is_sensitive_path(Path::new("/home/tester/client.p12")));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.config/gh/hosts.yml"
    )));
    assert!(is_sensitive_path(Path::new("/home/tester/.kube/config")));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.docker/config.json"
    )));
    assert!(is_sensitive_path(Path::new("/home/tester/.bash_history")));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.aws/credentials"
    )));
    assert!(is_sensitive_path(Path::new("/proc/1/environ")));
    assert!(is_sensitive_path(Path::new("/etc/shadow")));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.config/rclone/rclone.conf"
    )));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.mozilla/firefox/default/logins.json"
    )));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.config/google-chrome/Default/Login Data"
    )));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.config/chromium/Default/Cookies"
    )));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.config/microsoft-edge/Default/Login Data"
    )));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.config/edge-profile2/Default/Cookies"
    )));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.password-store/work.gpg"
    )));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.config/Code/User/globalStorage/state.vscdb"
    )));
    assert!(is_sensitive_path(Path::new("/home/tester/.claude.json")));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.config/pc-bridge/env"
    )));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.gemini/oauth_creds.json"
    )));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.config/BraveSoftware/Brave-Browser/Default/Login Data"
    )));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.config/BraveSoftware/Brave-Browser/Default/Preferences"
    )));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.var/app/com.google.Chrome/config/google-chrome/Default/Cookies"
    )));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.var/app/org.chromium.Chromium/config/chromium/Default/Web Data"
    )));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser/Default/History"
    )));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.config/opera/Default/Login Data"
    )));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.config/librewolf/default/logins.json"
    )));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.waterfox/default/key4.db"
    )));
    assert!(is_sensitive_path(Path::new(
        "/home/tester/.config/zen/default/cookies.sqlite"
    )));
    assert!(is_sensitive_path(Path::new(
        "/tmp/custom-browser-profile/Default/Login Data"
    )));
    assert!(is_sensitive_path(Path::new(
        "/tmp/custom-browser-profile/Default/Web Data"
    )));
    assert!(is_sensitive_path(Path::new(
        "/tmp/custom-browser-profile/Default/Cookies"
    )));
}

#[test]
fn test_parse_atomic_install_allowlist_and_banner() {
    let def = parse_atomic_install_allowlist(None);
    assert!(def.iter().any(|x| x == "policy-guard"));

    let extended = parse_atomic_install_allowlist(Some("custom-bin,../bad,foo/bar"));
    assert!(extended.iter().any(|x| x == "policy-guard"));
    assert!(extended.iter().any(|x| x == "custom-bin"));
    assert!(!extended.iter().any(|x| x.contains("..")));
    assert!(!extended.iter().any(|x| x.contains('/')));

    let replaced = parse_atomic_install_allowlist(Some("=only-one,../bad"));
    assert_eq!(replaced, vec!["only-one".to_string()]);

    let cfg = Config::test_default();
    let banner = cfg.startup_banner();
    assert!(
        banner.contains("atomic_install_allowlist=["),
        "banner={banner}"
    );
}

#[cfg(unix)]
#[test]
fn test_try_write_audit_log_rejects_symlink() {
    let base = unique_temp_dir("pc-bridge-audit-symlink");
    fs::create_dir_all(&base).unwrap();
    let target = base.join("target.txt");
    let link = base.join("audit.jsonl");
    fs::write(&target, "keep").unwrap();
    symlink(&target, &link).unwrap();

    let err = try_write_audit_log(&link, "pc.system_status", &[], true, 1).unwrap_err();
    assert!(err.contains("symlink"), "err={err}");
    assert_eq!(fs::read_to_string(&target).unwrap(), "keep");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_redact_secrets_masks_basic_auth_and_x_api_key() {
    let cfg = Config::test_default();
    let raw = "upstream 401: Authorization: Basic dXNlcjpzZWNyZXQ= X-API-Key: sk-live-secret-99";
    let masked = redact_secrets(raw, &cfg);
    assert!(!masked.contains("dXNlcjpzZWNyZXQ="), "masked={masked}");
    assert!(!masked.contains("sk-live-secret-99"), "masked={masked}");
    assert!(masked.contains("Basic [REDACTED]"), "masked={masked}");
    assert!(masked.contains("X-API-Key: [REDACTED]"), "masked={masked}");
}

#[test]
fn test_redact_secrets_masks_bare_provider_keys_without_corrupting_words() {
    let cfg = Config::test_default();
    let raw = "failed: sk-live-secret-99 AIzaSyTESTKEY1234567890 ghp_1234567890abcdef risk-assessment task-name";
    let masked = redact_secrets(raw, &cfg);
    assert!(!masked.contains("sk-live-secret-99"), "masked={masked}");
    assert!(
        !masked.contains("AIzaSyTESTKEY1234567890"),
        "masked={masked}"
    );
    assert!(!masked.contains("ghp_1234567890abcdef"), "masked={masked}");
    assert_eq!(masked.matches("[REDACTED]").count(), 3, "masked={masked}");
    assert!(masked.contains("risk-assessment"), "masked={masked}");
    assert!(masked.contains("task-name"), "masked={masked}");
}

#[test]
fn test_validate_jobs_token_enforces_length_control_chars_and_separation() {
    assert!(validate_jobs_token("jobs-readonly-9999", "bridge-full-9999").is_ok());
    assert!(validate_jobs_token("", "bridge-full-9999").is_err());
    assert!(validate_jobs_token("short", "bridge-full-9999").is_err());
    assert!(validate_jobs_token("jobs-token\r\ninject", "bridge-full-9999").is_err());
    let same_err = validate_jobs_token("bridge-full-9999", "bridge-full-9999").unwrap_err();
    assert!(same_err.contains("must differ"), "err={same_err}");
}

#[test]
fn test_jobs_token_is_scrubbed_and_redacted() {
    assert!(is_bridge_secret_env_key("PC_BRIDGE_JOBS_TOKEN"));
    assert!(is_bridge_secret_env_key("PC_BRIDGE_JOBS_TOKEN_FILE"));

    let cfg = Config {
        token: "bridge-full-secret-99".to_string(),
        jobs_token: Some("jobs-readonly-secret-88".to_string()),
        ..Config::test_default()
    };
    let raw = "leak jobs-readonly-secret-88 and X-Jobs-Token: another-val-123";
    let masked_known = redact_known_secrets(raw, &cfg);
    assert!(!masked_known.contains("jobs-readonly-secret-88"));
    assert!(masked_known.contains("[REDACTED]"));

    let masked_all = redact_secrets(raw, &cfg);
    assert!(!masked_all.contains("jobs-readonly-secret-88"));
    assert!(!masked_all.contains("another-val-123"));
    assert!(masked_all.contains("X-Jobs-Token: [REDACTED]"));
}
