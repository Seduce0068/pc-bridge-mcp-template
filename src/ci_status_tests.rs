use super::*;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::AtomicUsize;

type QueuedTasks = Rc<RefCell<Vec<CiRefreshTask>>>;

fn queued_spawner() -> (QueuedTasks, impl Fn(CiRefreshTask) -> bool) {
    let tasks = Rc::new(RefCell::new(Vec::new()));
    let tasks_for_spawner = Rc::clone(&tasks);
    let spawner = move |task: CiRefreshTask| {
        tasks_for_spawner.borrow_mut().push(task);
        true
    };
    (tasks, spawner)
}

fn run_next_task(tasks: &QueuedTasks) {
    let task = tasks.borrow_mut().remove(0);
    task();
}

fn shared_now(now: &Arc<Mutex<Instant>>) -> impl Fn() -> Instant + Send + Sync + 'static {
    let now = Arc::clone(now);
    move || *now.lock().unwrap()
}

fn sample_graphql_json() -> &'static str {
    r#"{
      "data": {
        "search": {
          "nodes": [
            {
              "repository": { "nameWithOwner": "Seduce0068/userscript" },
              "number": 39,
              "title": "feat: quota monitor",
              "url": "https://github.com/Seduce0068/userscript/pull/39",
              "updatedAt": "2026-12-23T06:28:00Z",
              "headRefName": "feat/gemini-quota-monitor",
              "isDraft": false,
              "commits": {
                "nodes": [{
                  "commit": {
                    "statusCheckRollup": {
                      "state": "SUCCESS",
                      "contexts": {
                        "nodes": [{
                          "__typename": "CheckRun",
                          "name": "test",
                          "status": "COMPLETED",
                          "conclusion": "SUCCESS",
                          "detailsUrl": "https://github.com/Seduce0068/userscript/actions/runs/1",
                          "startedAt": "2026-12-23T06:26:00Z",
                          "completedAt": "2026-12-23T06:28:00Z"
                        }]
                      }
                    }
                  }
                }]
              }
            },
            {
              "repository": { "nameWithOwner": "Seduce0068/rag-poc" },
              "number": 33,
              "title": "fix: skip blank chunks",
              "url": "https://github.com/Seduce0068/rag-poc/pull/33",
              "updatedAt": "2026-12-23T06:37:00Z",
              "headRefName": "fix/recreate",
              "isDraft": false,
              "commits": {
                "nodes": [{
                  "commit": {
                    "statusCheckRollup": {
                      "state": "FAILURE",
                      "contexts": {
                        "nodes": [
                          {
                            "__typename": "CheckRun",
                            "name": "gates / gates",
                            "status": "COMPLETED",
                            "conclusion": "FAILURE",
                            "detailsUrl": "javascript:alert(1)",
                            "startedAt": "2026-12-23T06:37:00Z",
                            "completedAt": "2026-12-23T06:39:00Z"
                          },
                          {
                            "__typename": "CheckRun",
                            "name": "lint",
                            "status": "COMPLETED",
                            "conclusion": "SKIPPED",
                            "detailsUrl": "https://github.com/Seduce0068/rag-poc/actions/runs/2",
                            "startedAt": "2026-12-23T06:37:00Z",
                            "completedAt": "2026-12-23T06:37:05Z"
                          }
                        ]
                      }
                    }
                  }
                }]
              }
            },
            {
              "repository": { "nameWithOwner": "Seduce0068/pc-bridge-mcp" },
              "number": 99,
              "title": "feat: ci view",
              "url": "https://github.com/Seduce0068/pc-bridge-mcp/pull/99",
              "updatedAt": "2026-12-23T06:40:00Z",
              "headRefName": "feat/jobs-ci-status",
              "isDraft": false,
              "commits": {
                "nodes": [{
                  "commit": {
                    "statusCheckRollup": {
                      "state": "PENDING",
                      "contexts": {
                        "nodes": [{
                          "__typename": "CheckRun",
                          "name": "rust-gates",
                          "status": "IN_PROGRESS",
                          "conclusion": null,
                          "detailsUrl": "https://github.com/Seduce0068/pc-bridge-mcp/actions/runs/3",
                          "startedAt": "2026-12-23T06:40:00Z",
                          "completedAt": null
                        }]
                      }
                    }
                  }
                }]
              }
            }
          ]
        }
      }
    }"#
}

#[test]
fn test_parse_ci_graphql_response_sorts_and_sanitizes() {
    let items = parse_ci_graphql_response(sample_graphql_json()).expect("parse ok");
    assert_eq!(items.len(), 3);
    assert_eq!(items[0].repo, "Seduce0068/pc-bridge-mcp");
    assert_eq!(items[0].status, "in_progress");
    assert_eq!(items[1].repo, "Seduce0068/rag-poc");
    assert_eq!(items[1].status, "failure");
    assert_eq!(items[1].failed_checks, 1);
    assert_eq!(items[1].checks[0].url, "");
    assert_eq!(items[2].repo, "Seduce0068/userscript");
    assert_eq!(items[2].status, "success");
}

#[test]
fn test_read_cached_ci_ttl_and_stale_fallback() {
    let state = Arc::new(CiCacheState::new());
    let start = Instant::now();
    let now = Arc::new(Mutex::new(start));
    let calls = Arc::new(AtomicUsize::new(0));
    let fail = Arc::new(AtomicBool::new(false));
    let (tasks, spawner) = queued_spawner();
    let make_fetcher = || {
        let calls = Arc::clone(&calls);
        let fail = Arc::clone(&fail);
        move || {
            calls.fetch_add(1, Ordering::SeqCst);
            if fail.load(Ordering::SeqCst) {
                Err("gh auth required".to_string())
            } else {
                parse_ci_graphql_response(sample_graphql_json())
            }
        }
    };

    let first = read_cached_ci(
        &state,
        shared_now(&now),
        || 1_700_000_000,
        make_fetcher(),
        &spawner,
    );
    assert_eq!(first["source"], "live");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(first["summary"]["total"], 3);
    assert_eq!(first["summary"]["in_progress"], 1);
    assert_eq!(first["summary"]["failure"], 1);
    assert_eq!(first["summary"]["success"], 1);

    // Within TTL: served from cache without calling fetcher again
    *now.lock().unwrap() = start + Duration::from_secs(CI_CACHE_TTL_SECS - 1);
    let cached = read_cached_ci(
        &state,
        shared_now(&now),
        || 1_700_000_010,
        make_fetcher(),
        &spawner,
    );
    assert_eq!(cached["source"], "cache");
    assert_eq!(cached["cached"], true);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(tasks.borrow().is_empty());

    // Past TTL + min refresh interval: stale-while-revalidate returns immediately
    *now.lock().unwrap() = start + Duration::from_secs(CI_CACHE_TTL_SECS + 5);
    fail.store(true, Ordering::SeqCst);
    let stale = read_cached_ci(
        &state,
        shared_now(&now),
        || 1_700_000_050,
        make_fetcher(),
        &spawner,
    );
    assert_eq!(stale["source"], "stale_cache");
    assert_eq!(stale["stale"], true);
    assert!(stale["error"].is_null());
    assert_eq!(stale["items"].as_array().unwrap().len(), 3);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(tasks.borrow().len(), 1);

    // While the background refresh is in flight: no duplicate spawn
    let stale_again = read_cached_ci(
        &state,
        shared_now(&now),
        || 1_700_000_051,
        make_fetcher(),
        &spawner,
    );
    assert_eq!(stale_again["source"], "stale_cache");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(tasks.borrow().len(), 1);

    // Background refresh failure keeps the last snapshot and records the error
    run_next_task(&tasks);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(tasks.borrow().is_empty());

    // Immediately after failure (within min refresh interval): throttled
    *now.lock().unwrap() = start + Duration::from_secs(CI_CACHE_TTL_SECS + 10);
    let throttled = read_cached_ci(
        &state,
        shared_now(&now),
        || 1_700_000_055,
        make_fetcher(),
        &spawner,
    );
    assert_eq!(throttled["throttled"], true);
    assert_eq!(throttled["source"], "stale_cache");
    assert_eq!(throttled["error"], "gh auth required");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(tasks.borrow().is_empty());
}

#[test]
fn test_read_cached_ci_stale_while_revalidate_refreshes_in_background_single_flight() {
    let state = Arc::new(CiCacheState::new());
    let start = Instant::now();
    let now = Arc::new(Mutex::new(start));
    let calls = Arc::new(AtomicUsize::new(0));
    let (tasks, spawner) = queued_spawner();
    let make_fetcher = || {
        let calls = Arc::clone(&calls);
        move || {
            let call = calls.fetch_add(1, Ordering::SeqCst) + 1;
            if call == 1 {
                parse_ci_graphql_response(sample_graphql_json())
            } else {
                Ok(Vec::new())
            }
        }
    };

    let first = read_cached_ci(
        &state,
        shared_now(&now),
        || 1_700_000_000,
        make_fetcher(),
        &spawner,
    );
    assert_eq!(first["source"], "live");
    assert_eq!(first["summary"]["total"], 3);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    *now.lock().unwrap() = start + Duration::from_secs(CI_CACHE_TTL_SECS + 5);
    let stale = read_cached_ci(
        &state,
        shared_now(&now),
        || 1_700_000_050,
        make_fetcher(),
        &spawner,
    );
    assert_eq!(stale["source"], "stale_cache");
    assert_eq!(stale["stale"], true);
    assert_eq!(stale["summary"]["total"], 3);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(tasks.borrow().len(), 1);

    let duplicate = read_cached_ci(
        &state,
        shared_now(&now),
        || 1_700_000_051,
        make_fetcher(),
        &spawner,
    );
    assert_eq!(duplicate["source"], "stale_cache");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(tasks.borrow().len(), 1);

    run_next_task(&tasks);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(tasks.borrow().is_empty());

    let refreshed = read_cached_ci(
        &state,
        shared_now(&now),
        || 1_700_000_050,
        make_fetcher(),
        &spawner,
    );
    assert_eq!(refreshed["source"], "cache");
    assert_eq!(refreshed["stale"], false);
    assert_eq!(refreshed["summary"]["total"], 0);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn test_read_cached_ci_initial_failure_is_unavailable() {
    let state = Arc::new(CiCacheState::new());
    let now = Instant::now();
    let (tasks, spawner) = queued_spawner();
    let res = read_cached_ci(
        &state,
        move || now,
        || 1_700_000_000,
        || Err("gh not authenticated".to_string()),
        &spawner,
    );
    assert_eq!(res["ok"], false);
    assert_eq!(res["source"], "unavailable");
    assert_eq!(res["error"], "gh not authenticated");
    assert_eq!(res["items"].as_array().unwrap().len(), 0);
    assert!(tasks.borrow().is_empty());
}

#[test]
fn test_classify_transient_transport_from_raw_stderr() {
    let cases = [
        (
            "Post \"https://api.github.com/graphql\": unexpected EOF",
            Some(GhTransientTransport::UnexpectedEof),
        ),
        (
            "read tcp 127.0.0.1:1->2: connection reset by peer",
            Some(GhTransientTransport::ConnectionReset),
        ),
        (
            "dial tcp: i/o timeout",
            Some(GhTransientTransport::IoTimeout),
        ),
        (
            "net/http: TLS handshake timeout",
            Some(GhTransientTransport::TlsHandshake),
        ),
        ("write: broken pipe", Some(GhTransientTransport::BrokenPipe)),
        (
            "warning: proxy notice\nPost ...: unexpected EOF",
            Some(GhTransientTransport::UnexpectedEof),
        ),
        ("gh exited with status 1: HTTP 401 Bad credentials", None),
        ("gh timed out after 15s", None),
        ("gh auth required", None),
    ];
    for (raw, expected) in cases {
        assert_eq!(classify_transient_transport(raw), expected, "raw={raw}");
    }
    let long_prefix = format!("{}unexpected EOF", "x".repeat(200));
    assert_eq!(
        classify_transient_transport(&long_prefix),
        Some(GhTransientTransport::UnexpectedEof)
    );
}

#[test]
fn test_merge_godebug_http2client0_preserves_inherited_settings() {
    assert_eq!(merge_godebug_http2client0(None), "http2client=0");
    assert_eq!(merge_godebug_http2client0(Some("")), "http2client=0");
    assert_eq!(
        merge_godebug_http2client0(Some("tlsmaxrsasize=32768")),
        "tlsmaxrsasize=32768,http2client=0"
    );
    assert_eq!(
        merge_godebug_http2client0(Some("x=a,http2client=1,y=b")),
        "x=a,y=b,http2client=0"
    );
    assert_eq!(
        merge_godebug_http2client0(Some(" x=a ,, http2client=1 , y=b ")),
        "x=a,y=b,http2client=0"
    );
    assert_eq!(
        merge_godebug_http2client0(Some("x=1,y=2,x=3")),
        "x=1,y=2,x=3,http2client=0"
    );
    assert_eq!(
        merge_godebug_http2client0(Some("http2client")),
        "http2client=0"
    );
}

#[test]
fn test_fetch_ci_retries_once_only_on_transient_transport_error() {
    let delay = Duration::from_millis(300);
    let mut calls = Vec::new();
    let mut sleeps = Vec::new();
    let res = fetch_ci_with_http1_retry(
        delay,
        |d| sleeps.push(d),
        |force_http1| {
            calls.push(force_http1);
            if !force_http1 {
                Err(GhFetchError::TransientTransport {
                    kind: GhTransientTransport::UnexpectedEof,
                    detail: "gh exited with status 1: unexpected EOF".to_string(),
                })
            } else {
                Ok(Vec::new())
            }
        },
    );
    assert!(res.is_ok());
    assert_eq!(calls, vec![false, true]);
    assert_eq!(sleeps, vec![delay]);

    let mut calls = Vec::new();
    let mut sleeps = Vec::new();
    let err = fetch_ci_with_http1_retry(
        delay,
        |d| sleeps.push(d),
        |force_http1| {
            calls.push(force_http1);
            Err(GhFetchError::TransientTransport {
                kind: GhTransientTransport::UnexpectedEof,
                detail: if force_http1 {
                    "gh exited with status 1: HTTP 502 Bad Gateway".to_string()
                } else {
                    "gh exited with status 1: unexpected EOF".to_string()
                },
            })
        },
    )
    .unwrap_err();
    assert_eq!(calls, vec![false, true]);
    assert_eq!(sleeps, vec![delay]);
    assert!(err.contains("502"));

    for case in [
        "local_timeout",
        "command_failed",
        "output_truncated",
        "invalid_response",
    ] {
        let expected = match case {
            "local_timeout" => "gh timed out after 15s",
            "command_failed" => "gh exited with status 1: HTTP 401 Bad credentials",
            "output_truncated" => "gh graphql output exceeded byte cap",
            _ => "github graphql error: invalid response",
        };
        let mut calls = Vec::new();
        let mut sleeps = Vec::new();
        let err = fetch_ci_with_http1_retry(
            delay,
            |d| sleeps.push(d),
            |force_http1| {
                calls.push(force_http1);
                Err(match case {
                    "local_timeout" => GhFetchError::Local(expected.to_string()),
                    "command_failed" => GhFetchError::CommandFailed(expected.to_string()),
                    "output_truncated" => GhFetchError::OutputTruncated,
                    _ => GhFetchError::InvalidResponse(expected.to_string()),
                })
            },
        )
        .unwrap_err();
        assert_eq!(err, expected, "case={case}");
        assert_eq!(calls, vec![false], "case={case}");
        assert!(sleeps.is_empty(), "case={case}");
    }
}

#[cfg(unix)]
#[test]
fn test_run_gh_ci_force_http1_merges_godebug_and_propagates_env() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!(
        "pc-bridge-mcp-ci-status-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let env_path = dir.join("env.txt");
    let script_path = dir.join("gh");
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n%s\\n' \"$GODEBUG\" \"$PATH\" > '{}'\nprintf '{{\"data\":{{\"search\":{{\"nodes\":[]}}}}}}'\n",
        env_path.display()
    );
    std::fs::write(&script_path, script).expect("write fake gh");
    let mut perms = std::fs::metadata(&script_path)
        .expect("metadata")
        .permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&script_path, perms).expect("chmod fake gh");

    let config = Config::test_default();
    let program = script_path.to_str().expect("utf8 temp path");
    let items = run_gh_ci_with_program(
        program,
        &config,
        true,
        Some("tlsmaxrsasize=32768,http2client=1"),
    )
    .expect("fake gh succeeds");
    assert!(items.is_empty());

    let recorded = std::fs::read_to_string(&env_path).expect("read env capture");
    let mut lines = recorded.lines();
    assert_eq!(lines.next(), Some("tlsmaxrsasize=32768,http2client=0"));
    let expected_path = std::env::var("PATH").unwrap_or_default();
    assert_eq!(lines.next(), Some(expected_path.as_str()));

    let err = run_gh_ci_with_program("/nonexistent/gh-for-ci-status-test", &config, true, None)
        .unwrap_err();
    assert!(matches!(err, GhFetchError::Local(_)));
    assert!(err.transient_kind().is_none());

    std::fs::remove_dir_all(&dir).expect("cleanup temp dir");
}
