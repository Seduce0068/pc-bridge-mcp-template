use super::*;

#[test]
fn parse_pc_done_and_ci_watch_args() {
    let pc = parse_args(&[
        "pc-done".into(),
        "--repo".into(),
        "policy-guard".into(),
        "--summary".into(),
        "rebuilt hook".into(),
        "--dry-run".into(),
    ])
    .expect("parse pc-done");
    assert_eq!(
        pc,
        Subcommand::PcDone {
            repo: "policy-guard".into(),
            summary: "rebuilt hook".into(),
            pr: "none".into(),
            status: "completed".into(),
            exit_code: 0,
            route: None,
            to: None,
            dry_run: true,
        }
    );

    let ci = parse_args(&[
        "ci-watch".into(),
        "--repo".into(),
        "Seduce0068/policy-guard".into(),
        "--pr".into(),
        "#52".into(),
        "--interval".into(),
        "15".into(),
    ])
    .expect("parse ci-watch");
    assert_eq!(
        ci,
        Subcommand::CiWatch {
            repo: "Seduce0068/policy-guard".into(),
            pr: "52".into(),
            interval_secs: 15,
            timeout_secs: DEFAULT_CI_TIMEOUT_SECS,
            route: None,
            to: None,
            dry_run: false,
        }
    );

    let mg = parse_args(&[
        "merge-watch".into(),
        "--repo".into(),
        "example-owner/agent-hub".into(),
        "--pr".into(),
        "72".into(),
        "--route".into(),
        "audit-1".into(),
        "--dry-run".into(),
    ])
    .expect("parse merge-watch");
    assert_eq!(
        mg,
        Subcommand::MergeWatch {
            repo: "example-owner/agent-hub".into(),
            pr: "72".into(),
            interval_secs: DEFAULT_CI_INTERVAL_SECS,
            timeout_secs: DEFAULT_CI_TIMEOUT_SECS,
            route: Some("AUDIT-1".into()),
            to: None,
            dry_run: true,
        }
    );
}

#[test]
fn rejects_invalid_ci_watch_repo_or_pr() {
    assert!(
        parse_args(&[
            "ci-watch".into(),
            "--repo".into(),
            "not-owner-repo".into(),
            "--pr".into(),
            "12".into(),
        ])
        .is_err()
    );
    assert!(
        parse_args(&[
            "ci-watch".into(),
            "--repo".into(),
            "Seduce0068/policy-guard".into(),
            "--pr".into(),
            "abc".into(),
        ])
        .is_err()
    );
    assert!(
        parse_args(&[
            "ci-watch".into(),
            "--repo".into(),
            "Seduce0068/policy-guard".into(),
            "--pr".into(),
            "0".into(),
        ])
        .is_err()
    );
}

#[test]
fn builds_sanitized_structured_notification_email() {
    let msg = build_notification_email(
            "[PC-DONE]",
            "PC",
            "pc-123",
            "completed",
            Some(0),
            "policy-guard",
            "none",
            "rebuilt Authorization: Bearer eyJauthSecret Basic dXNlcjpwYXNz token=secret123 gho_abcdef\n\u{202e}line2",
            None,
            "user@example.com",
        )
        .expect("build email");
    assert_eq!(msg.to, "user@example.com");
    assert_eq!(msg.subject, "[PC-DONE] PC completed pc-123 (policy-guard)");
    assert_eq!(msg.body.lines().count(), 6);
    assert!(!msg.body.contains("eyJauthSecret"));
    assert!(!msg.body.contains("dXNlcjpwYXNz"));
    assert!(!msg.body.contains("secret123"));
    assert!(!msg.body.contains("gho_abcdef"));
    assert!(!msg.body.contains('\u{202e}'));
    assert!(msg.body.contains("[REDACTED]"));

    let routed = build_notification_email(
        "[MERGE-DONE]",
        "MERGE",
        "merge-72-1",
        "merged",
        Some(0),
        "example-owner/agent-hub",
        "#72",
        "PR example-owner/agent-hub#72 merged",
        Some("audit"),
        "user@example.com",
    )
    .expect("build routed merge email");
    assert_eq!(
        routed.subject,
        "[MERGE-DONE] MERGE merged example-owner/agent-hub#72 [ROUTE:AUDIT]"
    );
    assert_eq!(routed.body.lines().count(), 6);
}

#[test]
fn sensitive_env_keys_are_identified_for_scrubbing() {
    assert!(is_sensitive_env_key("PC_BRIDGE_TOKEN"));
    assert!(is_sensitive_env_key("PC_CLI_TOKEN"));
    assert!(is_sensitive_env_key("NTFY_TOPIC"));
    assert!(is_sensitive_env_key("HA_TOKEN"));
    assert!(!is_sensitive_env_key("PATH"));
    assert!(!is_sensitive_env_key("HOME"));
}

#[test]
fn bounded_pipe_collection_does_not_hang_on_open_channel() {
    let (_tx, rx) = mpsc::channel::<(Vec<u8>, bool)>();
    let start = Instant::now();
    let (data, truncated) = collect_pipe_bounded_with_meta(Some(rx), Duration::from_millis(50));
    assert!(data.is_empty());
    assert!(truncated);
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[test]
fn reads_recipient_from_systemd_dropin() {
    let tmp = env::temp_dir().join(format!("pc-done-dropin-{}.conf", std::process::id()));
    fs::write(
            &tmp,
            "[Service]\nEnvironment=PC_BRIDGE_DSH_DONE_EMAIL_ENABLED=true\nEnvironment=PC_BRIDGE_DSH_DONE_EMAIL_TO=user@example.com\n",
        )
        .expect("write dropin");
    assert_eq!(
        read_email_from_systemd_dropin(&tmp),
        Some("user@example.com".to_string())
    );
    let _ = fs::remove_file(&tmp);
}

#[test]
fn parses_notify_route_trailer_ignoring_fences_and_invalid_values() {
    let body = "Summary text\n```text\nNotify-Route: IGNORED-TAG\n```\nNotify-Route: invalid tag!\n~~~yaml\nNotify-Route: ALSO-IGNORED\n~~~\nnotify-route: gui-stage2\nAuthor-Harness: gemini\n";
    assert_eq!(
        parse_notify_route_trailer(body),
        Some("GUI-STAGE2".to_string())
    );
    assert_eq!(parse_notify_route_trailer("No trailer here"), None);
    assert_eq!(
        parse_notify_route_trailer("Notify-Route: -bad-start\n"),
        None
    );
    let mixed = "````\n~~~\nNotify-Route: FAKE1\n```\nNotify-Route: FAKE2\n````\n    Notify-Route: FAKE3\n\tNotify-Route: FAKE4\nNotify-Route: real-tag\n";
    assert_eq!(
        parse_notify_route_trailer(mixed).as_deref(),
        Some("REAL-TAG")
    );
    assert_eq!(
        parse_notify_route_trailer("    ```\nNotify-Route: indented-ok\n").as_deref(),
        Some("INDENTED-OK")
    );
    assert_eq!(
        parse_notify_route_trailer("```\nNotify-Route: unclosed-ignored\n"),
        None
    );
}

#[test]
fn spawn_pipe_drain_tail_preserves_trailing_bytes() {
    let input = format!("{}\nNotify-Route: TAIL-TAG\n", "x".repeat(6000));
    let rx = spawn_pipe_drain_with_meta(std::io::Cursor::new(input.into_bytes()), 128, true);
    let (kept, truncated) = collect_pipe_bounded_with_meta(Some(rx), Duration::from_secs(1));
    assert!(truncated);
    assert_eq!(kept.len(), 128);
    assert_eq!(
        parse_notify_route_trailer(&String::from_utf8_lossy(&kept)).as_deref(),
        Some("TAIL-TAG")
    );
    let (head, head_trunc) = collect_pipe_bounded_with_meta(
        Some(spawn_pipe_drain_with_meta(
            std::io::Cursor::new(b"abcdef".to_vec()),
            3,
            false,
        )),
        Duration::from_secs(1),
    );
    assert!(head_trunc);
    assert_eq!(head, b"abc");
    let (zero, zero_trunc) = collect_pipe_bounded_with_meta(
        Some(spawn_pipe_drain_with_meta(
            std::io::Cursor::new(b"abcdef".to_vec()),
            0,
            true,
        )),
        Duration::from_secs(1),
    );
    assert!(zero_trunc);
    assert!(zero.is_empty());
}

#[test]
fn normalizes_head_oid_and_detects_push_race() {
    assert_eq!(
        normalize_head_oid("79B9065d60c3df0f5e01d3cff52fa443940d1d0e\n"),
        Some("79b9065d60c3df0f5e01d3cff52fa443940d1d0e".to_string())
    );
    assert_eq!(normalize_head_oid(""), None);
    assert_eq!(normalize_head_oid("not-a-sha!"), None);
    assert!(should_rewatch_for_new_head(
        Some("aaa1111"),
        Some("bbb2222")
    ));
    assert!(!should_rewatch_for_new_head(
        Some("aaa1111"),
        Some("aaa1111")
    ));
    assert!(!should_rewatch_for_new_head(None, Some("bbb2222")));
    assert!(!should_rewatch_for_new_head(Some("aaa1111"), None));
}

#[test]
fn detects_no_checks_reported_message() {
    assert!(is_no_checks_reported(
        b"",
        b"no checks reported on the 'feat/x' branch\n"
    ));
    assert!(is_no_checks_reported(b"No Checks Reported", b""));
    assert!(!is_no_checks_reported(b"all checks passed", b""));
}

#[test]
fn pipe_drain_meta_distinguishes_exact_cap_from_truncation() {
    let rx_exact = spawn_pipe_drain_with_meta(std::io::Cursor::new(b"abcdef".to_vec()), 6, true);
    let (exact, exact_trunc) =
        collect_pipe_bounded_with_meta(Some(rx_exact), Duration::from_secs(1));
    assert_eq!(exact, b"abcdef");
    assert!(!exact_trunc);

    let rx_over = spawn_pipe_drain_with_meta(std::io::Cursor::new(b"abcdefg".to_vec()), 6, true);
    let (over, over_trunc) = collect_pipe_bounded_with_meta(Some(rx_over), Duration::from_secs(1));
    assert_eq!(over, b"bcdefg");
    assert!(over_trunc);
}

#[test]
fn commonmark_mixed_indent_and_backtick_info_string_and_indented_close() {
    // Mixed space+tab yields 4 columns -> indented code block, not a fence opener
    assert_eq!(
        parse_notify_route_trailer(" \t```\nNotify-Route: mixed-ok\n").as_deref(),
        Some("MIXED-OK")
    );
    // Backtick info string containing backtick is not a fenced code block
    assert_eq!(
        parse_notify_route_trailer("```foo`bar\nNotify-Route: inline-ok\n").as_deref(),
        Some("INLINE-OK")
    );
    // Indented closing fence must NOT close an active fence
    assert_eq!(
        parse_notify_route_trailer("```\n    ```\nNotify-Route: still-fenced\n```\n"),
        None
    );
}

#[test]
fn redacts_authorization_bearer_without_space() {
    let out = redact_secret_tokens("Authorization:Bearer super-secret-value ok");
    assert!(!out.contains("super-secret-value"));
    assert!(out.contains("ok"));
}

#[test]
fn blockquote_and_unicode_whitespace_fence_handling() {
    assert_eq!(
        parse_notify_route_trailer("> Notify-Route: quoted-ignored\nNotify-Route: real-one\n")
            .as_deref(),
        Some("REAL-ONE")
    );
    // NBSP after closing fence must NOT close an active fence
    assert_eq!(
        parse_notify_route_trailer("```\n```\u{00a0}\nNotify-Route: still-fenced\n"),
        None
    );
}

#[test]
fn pipe_drain_head_exact_cap_not_truncated() {
    let rx_exact = spawn_pipe_drain_with_meta(std::io::Cursor::new(b"abcdef".to_vec()), 6, false);
    let (exact, exact_trunc) =
        collect_pipe_bounded_with_meta(Some(rx_exact), Duration::from_secs(1));
    assert_eq!(exact, b"abcdef");
    assert!(!exact_trunc);
}

#[test]
fn redacts_extended_auth_headers_without_space() {
    for (sample, secret) in [
        ("Authorization:Basic abcdef123 ok", "abcdef123"),
        ("Authorization:Token tok987654 ok", "tok987654"),
        ("Proxy-Authorization:Bearer proxytok1 ok", "proxytok1"),
        ("X-API-Key:apikey123 ok", "apikey123"),
        ("X-Bridge-Token:bridgetok9 ok", "bridgetok9"),
    ] {
        let out = redact_secret_tokens(sample);
        assert!(
            out.contains("[REDACTED]"),
            "expected redaction for: {sample}"
        );
        assert!(!out.contains(secret), "secret leaked in: {out}");
        assert!(
            out.ends_with("ok"),
            "expected trailing token kept for: {sample}"
        );
    }
}

#[test]
fn parse_notify_route_from_bytes_handles_truncation() {
    assert_eq!(
        parse_notify_route_from_bytes(b"Notify-Route: no-newline-cut", true),
        None
    );
    assert_eq!(
        parse_notify_route_from_bytes(b"partial-first-line\nNotify-Route: tail-ok\n", true)
            .as_deref(),
        Some("TAIL-OK")
    );
    assert_eq!(
        parse_notify_route_from_bytes(b"Notify-Route: exact-first-line\n", false).as_deref(),
        Some("EXACT-FIRST-LINE")
    );
}

#[test]
fn pipe_drain_marks_truncated_on_io_error() {
    struct ErrReader;
    impl std::io::Read for ErrReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("simulated read error"))
        }
    }
    let rx = spawn_pipe_drain_with_meta(ErrReader, 128, true);
    let (_data, truncated) = collect_pipe_bounded_with_meta(Some(rx), Duration::from_secs(1));
    assert!(truncated);
}

#[test]
fn redacts_digest_and_negotiate_schemes() {
    for (sample, secret) in [
        ("Authorization: Digest resp12345 ok", "resp12345"),
        ("Negotiate kerbtok999 ok", "kerbtok999"),
    ] {
        let out = redact_secret_tokens(sample);
        assert!(
            out.contains("[REDACTED]"),
            "expected redaction for: {sample}"
        );
        assert!(!out.contains(secret), "secret leaked in: {out}");
        assert!(out.ends_with("ok"));
    }
}
