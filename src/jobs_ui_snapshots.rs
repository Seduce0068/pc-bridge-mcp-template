//! Zero-dependency deterministic YAML snapshot tests for `/jobs/` HTML viewer
//! and redacted API / secret-masking outputs in `pc-bridge-mcp`.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};

use super::{
    JOBS_MANIFEST_JSON, JOBS_SW_JS, JOBS_UI_CSP, JOBS_UI_HTML, jobs_api_json_from_snapshots,
};
use crate::security::{Config, redact_known_secrets};

fn yaml_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn extract_tag_texts(html: &str, open: &str, close: &str) -> Vec<String> {
    let mut results = Vec::new();
    let mut rest = html;
    while let Some(start) = rest.find(open) {
        let after_open = &rest[start + open.len()..];
        let Some(end) = after_open.find(close) else {
            break;
        };
        results.push(after_open[..end].trim().to_string());
        rest = &after_open[end + close.len()..];
    }
    results
}

fn extract_attr_values(html: &str, attr_prefix: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut ordered = Vec::new();
    let mut rest = html;
    while let Some(pos) = rest.find(attr_prefix) {
        let after = &rest[pos + attr_prefix.len()..];
        let Some(end) = after.find('"') else {
            break;
        };
        let value = after[..end].to_string();
        if seen.insert(value.clone()) {
            ordered.push(value);
        }
        rest = &after[end + 1..];
    }
    ordered
}

fn extract_add_pill_labels(html: &str) -> Vec<String> {
    let mut labels = Vec::new();
    let mut rest = html;
    while let Some(pos) = rest.find("addPill(\"") {
        let after = &rest[pos + "addPill(\"".len()..];
        let Some(end) = after.find('"') else {
            break;
        };
        labels.push(after[..end].to_string());
        rest = &after[end + 1..];
    }
    labels
}

fn capture_jobs_ui_security_contract_snapshot() -> String {
    let title = extract_tag_texts(JOBS_UI_HTML, "<title>", "</title>")
        .into_iter()
        .next()
        .unwrap_or_default();
    let headings = extract_tag_texts(JOBS_UI_HTML, "<h2>", "</h2>");
    let data_filters = extract_attr_values(JOBS_UI_HTML, "data-filter=\"");
    let summary_pills = extract_add_pill_labels(JOBS_UI_HTML);
    let pref_keys: Vec<String> = extract_attr_values(JOBS_UI_HTML, "\"pc_bridge_jobs_ui_")
        .into_iter()
        .map(|suffix| format!("pc_bridge_jobs_ui_{suffix}"))
        .collect();

    let manifest: Value =
        serde_json::from_str(JOBS_MANIFEST_JSON).expect("valid JOBS_MANIFEST_JSON");
    let icon_sizes: Vec<String> = manifest["icons"]
        .as_array()
        .map(|icons| {
            icons
                .iter()
                .filter_map(|i| i["sizes"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let mut out = String::new();
    let _ = writeln!(out, "csp: {}", yaml_quote(JOBS_UI_CSP));
    let _ = writeln!(out, "html_security:");
    let _ = writeln!(
        out,
        "  has_inner_html: {}",
        JOBS_UI_HTML.contains(".innerHTML")
    );
    let _ = writeln!(out, "  has_eval: {}", JOBS_UI_HTML.contains("eval("));
    let _ = writeln!(
        out,
        "  has_external_asset_tag: {}",
        JOBS_UI_HTML.contains("src=\"http") || JOBS_UI_HTML.contains("href=\"http")
    );
    let _ = writeln!(
        out,
        "  restricts_pr_links_to_github_https: {}",
        JOBS_UI_HTML.contains("url.indexOf(\"https://github.com/\") === 0")
    );
    let _ = writeln!(
        out,
        "  uses_text_content: {}",
        JOBS_UI_HTML.contains(".textContent")
    );
    let _ = writeln!(
        out,
        "  registers_service_worker: {}",
        JOBS_UI_HTML.contains("/jobs/sw.js")
    );
    let _ = writeln!(out, "html_structure:");
    let _ = writeln!(out, "  title: {}", yaml_quote(&title));
    let _ = writeln!(out, "  headings:");
    for h in &headings {
        let _ = writeln!(out, "    - {}", yaml_quote(h));
    }
    let _ = writeln!(out, "  data_filters:");
    for f in &data_filters {
        let _ = writeln!(out, "    - {}", yaml_quote(f));
    }
    let _ = writeln!(out, "  pref_keys:");
    for k in &pref_keys {
        let _ = writeln!(out, "    - {}", yaml_quote(k));
    }
    let _ = writeln!(out, "  summary_pills:");
    for p in &summary_pills {
        let _ = writeln!(out, "    - {}", yaml_quote(p));
    }
    let _ = writeln!(out, "pwa_manifest:");
    let _ = writeln!(
        out,
        "  id: {}",
        yaml_quote(manifest["id"].as_str().unwrap_or_default())
    );
    let _ = writeln!(
        out,
        "  name: {}",
        yaml_quote(manifest["name"].as_str().unwrap_or_default())
    );
    let _ = writeln!(
        out,
        "  start_url: {}",
        yaml_quote(manifest["start_url"].as_str().unwrap_or_default())
    );
    let _ = writeln!(
        out,
        "  scope: {}",
        yaml_quote(manifest["scope"].as_str().unwrap_or_default())
    );
    let _ = writeln!(
        out,
        "  display: {}",
        yaml_quote(manifest["display"].as_str().unwrap_or_default())
    );
    let _ = writeln!(
        out,
        "  icon_sizes: [{}]",
        icon_sizes
            .iter()
            .map(|s| yaml_quote(s))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let _ = writeln!(out, "service_worker:");
    let _ = writeln!(
        out,
        "  guards_get_non_navigate: {}",
        JOBS_SW_JS.contains("e.request.method !== \"GET\" || e.request.mode === \"navigate\"")
    );
    out
}

fn capture_jobs_ui_compact_mode_snapshot() -> String {
    let has_dsbot_row_rule = JOBS_UI_HTML.lines().any(|line| {
        line.contains("body.compact .dsbot-card .row")
            && line.contains("{flex-wrap:nowrap;gap:6px;min-height:24px;}")
    });
    let has_dsbot_meta_hidden = JOBS_UI_HTML.lines().any(|line| {
        line.contains("body.compact .dsbot-card .meta") && line.contains("{display:none;}")
    });
    let has_dsbot_compact_prompt =
        JOBS_UI_HTML.contains("el(\"span\", \"compact-prompt compact-only\", compactSummary)");
    let has_dsbot_compact_target_mode = JOBS_UI_HTML
        .contains("(r.target_kind || \"unknown\") + \":\" + (r.target_name || \"-\")")
        && JOBS_UI_HTML.contains("\" / \" + (r.mode || \"-\")");
    let has_dsbot_compact_error =
        JOBS_UI_HTML.contains("if (r.error) compactSummary += \" / error: \" + r.error;");
    let preserves_standard_meta = JOBS_UI_HTML
        .contains("var meta = \"target: \" + (r.target_kind || \"unknown\")")
        && JOBS_UI_HTML.contains("card.appendChild(el(\"div\", \"meta\", \"error: \" + r.error));");

    let mut out = String::new();
    let _ = writeln!(out, "compact_mode:");
    let _ = writeln!(out, "  dsbot_row_compact: {has_dsbot_row_rule}");
    let _ = writeln!(out, "  dsbot_meta_hidden: {has_dsbot_meta_hidden}");
    let _ = writeln!(out, "  dsbot_compact_prompt: {has_dsbot_compact_prompt}");
    let _ = writeln!(
        out,
        "  dsbot_compact_target_mode: {has_dsbot_compact_target_mode}"
    );
    let _ = writeln!(out, "  dsbot_compact_error: {has_dsbot_compact_error}");
    let _ = writeln!(out, "  standard_meta_preserved: {preserves_standard_meta}");
    out
}

fn capture_redacted_jobs_api_snapshot(
    cfg: &Config,
    snapshot_json: &str,
    dsbot_json: &str,
) -> String {
    let raw_api = jobs_api_json_from_snapshots(cfg, snapshot_json, dsbot_json);
    let api: Value = serde_json::from_str(&raw_api).expect("valid jobs API JSON");

    let mut out = String::new();
    let _ = writeln!(
        out,
        "version: {}",
        yaml_quote(api["version"].as_str().unwrap_or_default())
    );
    let _ = writeln!(
        out,
        "has_git_sha: {}",
        api["git_sha"].as_str().is_some_and(|s| !s.is_empty())
    );
    let _ = writeln!(out, "jobs_summary:");
    let _ = writeln!(
        out,
        "  running_count: {}",
        api["jobs"]["running_count"].as_u64().unwrap_or(0)
    );
    let _ = writeln!(
        out,
        "  reserved_slots: {}",
        api["jobs"]["reserved_slots"].as_u64().unwrap_or(0)
    );
    let _ = writeln!(out, "jobs:");
    if let Some(jobs) = api["jobs"]["jobs"].as_array() {
        for job in jobs {
            let _ = writeln!(
                out,
                "  - job_id: {}",
                yaml_quote(job["job_id"].as_str().unwrap_or_default())
            );
            let _ = writeln!(
                out,
                "    harness: {}",
                yaml_quote(job["harness"].as_str().unwrap_or_default())
            );
            let _ = writeln!(
                out,
                "    status: {}",
                yaml_quote(job["status"].as_str().unwrap_or_default())
            );
            let _ = writeln!(
                out,
                "    prompt_summary: {}",
                yaml_quote(job["prompt_summary"].as_str().unwrap_or_default())
            );
            let _ = writeln!(
                out,
                "    stdout: {}",
                yaml_quote(job["stdout"].as_str().unwrap_or_default())
            );
            let _ = writeln!(
                out,
                "    stdout_total_bytes: {}",
                job["stdout_total_bytes"].as_u64().unwrap_or(0)
            );
            let _ = writeln!(
                out,
                "    stderr_total_bytes: {}",
                job["stderr_total_bytes"].as_u64().unwrap_or(0)
            );
            let _ = writeln!(
                out,
                "    stdout_dropped_bytes: {}",
                job["stdout_dropped_bytes"].as_u64().unwrap_or(0)
            );
            let _ = writeln!(
                out,
                "    stderr_dropped_bytes: {}",
                job["stderr_dropped_bytes"].as_u64().unwrap_or(0)
            );
            let _ = writeln!(
                out,
                "    error: {}",
                job["error"]
                    .as_str()
                    .map(yaml_quote)
                    .unwrap_or_else(|| "null".to_string())
            );
        }
    }
    let _ = writeln!(out, "claims_summary:");
    let _ = writeln!(
        out,
        "  active_count: {}",
        api["claims"]["active_count"].as_u64().unwrap_or(0)
    );
    let _ = writeln!(out, "dsbot_summary:");
    let _ = writeln!(
        out,
        "  status: {}",
        yaml_quote(api["dsbot"]["status"].as_str().unwrap_or_default())
    );
    let _ = writeln!(
        out,
        "  reason: {}",
        api["dsbot"]["reason"]
            .as_str()
            .map(yaml_quote)
            .unwrap_or_else(|| "null".to_string())
    );
    let _ = writeln!(
        out,
        "  running_count: {}",
        api["dsbot"]["running_count"].as_u64().unwrap_or(0)
    );
    let _ = writeln!(out, "  runs:");
    if let Some(runs) = api["dsbot"]["runs"].as_array() {
        for run in runs {
            let _ = writeln!(
                out,
                "    - run_id: {}",
                yaml_quote(run["run_id"].as_str().unwrap_or_default())
            );
            let _ = writeln!(
                out,
                "      target_kind: {}",
                yaml_quote(run["target_kind"].as_str().unwrap_or_default())
            );
            let _ = writeln!(
                out,
                "      target_name: {}",
                yaml_quote(run["target_name"].as_str().unwrap_or_default())
            );
            let _ = writeln!(
                out,
                "      status: {}",
                yaml_quote(run["status"].as_str().unwrap_or_default())
            );
            let _ = writeln!(
                out,
                "      mode: {}",
                yaml_quote(run["mode"].as_str().unwrap_or_default())
            );
            let _ = writeln!(
                out,
                "      created_at: {}",
                run["created_at"]
                    .as_str()
                    .map(yaml_quote)
                    .unwrap_or_else(|| "null".to_string())
            );
            let _ = writeln!(
                out,
                "      started_at: {}",
                run["started_at"]
                    .as_str()
                    .map(yaml_quote)
                    .unwrap_or_else(|| "null".to_string())
            );
            let _ = writeln!(
                out,
                "      finished_at: {}",
                run["finished_at"]
                    .as_str()
                    .map(yaml_quote)
                    .unwrap_or_else(|| "null".to_string())
            );
            let _ = writeln!(
                out,
                "      elapsed_secs: {}",
                run["elapsed_secs"]
                    .as_u64()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "null".to_string())
            );
            let _ = writeln!(
                out,
                "      error: {}",
                run["error"]
                    .as_str()
                    .map(yaml_quote)
                    .unwrap_or_else(|| "null".to_string())
            );
        }
    }
    out
}

fn snapshot_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("snapshots")
        .join(format!("{name}.snap.yaml"))
}

fn assert_semantic_snapshot(name: &str, actual: &str) {
    let path = snapshot_path(name);
    if std::env::var("UPDATE_SNAPSHOTS").ok().as_deref() == Some("1") {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create snapshot directory");
        }
        fs::write(&path, actual).expect("write golden snapshot");
        return;
    }

    let expected = fs::read_to_string(&path).unwrap_or_else(|err| {
        panic!(
            "missing golden snapshot {} ({err}); run with UPDATE_SNAPSHOTS=1 to generate",
            path.display()
        )
    });
    assert_eq!(
        actual, expected,
        "semantic UI snapshot mismatch for {name} (run with UPDATE_SNAPSHOTS=1 to update)"
    );
}

#[test]
fn semantic_snapshot_jobs_ui_security_contract() {
    let yaml = capture_jobs_ui_security_contract_snapshot();
    assert!(
        yaml.contains("has_inner_html: false")
            && yaml.contains("has_external_asset_tag: false")
            && yaml.contains("restricts_pr_links_to_github_https: true"),
        "jobs UI security invariants violated:\n{yaml}"
    );
    assert_semantic_snapshot("jobs_ui_security_contract", &yaml);
}

#[test]
fn semantic_snapshot_jobs_ui_compact_mode() {
    let yaml = capture_jobs_ui_compact_mode_snapshot();
    assert!(
        yaml.contains("dsbot_row_compact: true")
            && yaml.contains("dsbot_meta_hidden: true")
            && yaml.contains("dsbot_compact_prompt: true")
            && yaml.contains("dsbot_compact_target_mode: true")
            && yaml.contains("dsbot_compact_error: true")
            && yaml.contains("standard_meta_preserved: true"),
        "jobs UI dsbot compact mode regression:\n{yaml}"
    );
    assert_semantic_snapshot("jobs_ui_compact_mode", &yaml);
}

#[test]
fn semantic_snapshot_jobs_api_redacted_payload() {
    let bridge_secret = "synthetic-bridge-token-01";
    let cfg = Config {
        token: bridge_secret.to_string(),
        hub_root: PathBuf::from("/tmp/pc-bridge-snapshot-empty-hub"),
        ..Config::test_default()
    };

    let snapshot_json = json!({
        "running_count": 1,
        "reserved_slots": 0,
        "jobs": [
            {
                "job_id": "dsh-1700000000-1",
                "harness": "dsh",
                "status": "running",
                "prompt_summary": format!("Review PR with token {bridge_secret}"),
                "stdout": "",
                "stderr": "",
                "stdout_total_bytes": 128,
                "stderr_total_bytes": 32,
                "stdout_dropped_bytes": 0,
                "stderr_dropped_bytes": 0,
                "error": Value::Null
            },
            {
                "job_id": "agy-1700000001-2",
                "harness": "agy",
                "status": "failed",
                "prompt_summary": "Audit config",
                "stdout": "",
                "stderr": "",
                "stdout_total_bytes": 64,
                "stderr_total_bytes": 16,
                "stdout_dropped_bytes": 4,
                "stderr_dropped_bytes": 0,
                "error": format!("rejected {bridge_secret}")
            }
        ]
    })
    .to_string();

    let dsbot_body = json!({
        "runs": [
            {
                "runId": "run_1700000000_1",
                "target": {
                    "kind": "bot",
                    "id": "session-local-builder",
                    "name": "local-builder"
                },
                "mode": "task",
                "status": "completed",
                "createdAt": "2026-01-01T00:00:00.000Z",
                "startedAt": "2026-01-01T00:00:01.000Z",
                "finishedAt": "2026-01-01T00:01:01.000Z",
                "output": {
                    "text": format!("conversation body {bridge_secret}"),
                    "messages": [{"text": "private conversation message"}]
                },
                "error": Value::Null
            },
            {
                "runId": "run_vault_1",
                "target": {
                    "kind": "bot",
                    "id": "session-vault-test",
                    "name": "vault-keeper"
                },
                "mode": "chat",
                "status": "completed",
                "createdAt": "2026-01-01T00:00:10.000Z",
                "startedAt": "2026-01-01T00:00:11.000Z",
                "finishedAt": "2026-01-01T00:00:12.000Z",
                "output": {"text": "vault keeper private output"},
                "error": Value::Null
            },
            {
                "runId": "run_1700000060_2",
                "target": {
                    "kind": "group",
                    "id": "session-room",
                    "name": "dev-office"
                },
                "mode": "chat",
                "status": "failed",
                "createdAt": "2026-01-01T00:02:00.000Z",
                "startedAt": "2026-01-01T00:02:01.000Z",
                "finishedAt": "2026-01-01T00:02:31.000Z",
                "output": {"text": format!("conversation body {bridge_secret}")},
                "error": {
                    "code": "bot/turn-failed",
                    "message": format!("rejected {bridge_secret}")
                }
            }
        ]
    })
    .to_string();
    let dsbot_json =
        crate::tools::dsbot::dsbot_summary_json_from_api_body(&cfg, &dsbot_body, 1_700_000_100);

    let yaml = capture_redacted_jobs_api_snapshot(&cfg, &snapshot_json, &dsbot_json);
    assert!(
        !yaml.contains(bridge_secret),
        "raw bridge token leaked into redacted jobs API snapshot:\n{yaml}"
    );
    assert!(
        !yaml.contains("vault-keeper") && !yaml.contains("session-vault-test"),
        "vault-keeper run leaked into jobs API snapshot:\n{yaml}"
    );
    assert!(
        !yaml.contains("conversation body") && !yaml.contains("private conversation message"),
        "conversation body leaked into jobs API snapshot:\n{yaml}"
    );
    assert_semantic_snapshot("jobs_api_redacted_payload", &yaml);
}

#[test]
fn semantic_snapshot_detects_redaction_and_job_state_regressions() {
    let bridge_secret = "synthetic-bridge-token-02";
    let cfg = Config {
        token: bridge_secret.to_string(),
        hub_root: PathBuf::from("/tmp/pc-bridge-snapshot-empty-hub"),
        ..Config::test_default()
    };

    let masked = redact_known_secrets(&format!("header token={bridge_secret}"), &cfg);
    assert!(
        !masked.contains(bridge_secret) && masked.contains("[REDACTED]"),
        "redact_known_secrets must mask configured token: {masked}"
    );

    let running = json!({
        "running_count": 1,
        "reserved_slots": 0,
        "jobs": [{
            "job_id": "dsh-1",
            "harness": "dsh",
            "status": "running",
            "prompt_summary": "task",
            "stdout": "",
            "stderr": "",
            "stdout_total_bytes": 2,
            "stderr_total_bytes": 0,
            "stdout_dropped_bytes": 0,
            "stderr_dropped_bytes": 0,
            "error": Value::Null
        }]
    })
    .to_string();
    let completed = json!({
        "running_count": 0,
        "reserved_slots": 0,
        "jobs": [{
            "job_id": "dsh-1",
            "harness": "dsh",
            "status": "completed",
            "prompt_summary": "task",
            "stdout": "",
            "stderr": "",
            "stdout_total_bytes": 2,
            "stderr_total_bytes": 0,
            "stdout_dropped_bytes": 0,
            "stderr_dropped_bytes": 0,
            "error": Value::Null
        }]
    })
    .to_string();

    let dsbot_unavailable = json!({
        "status": "unavailable",
        "reason": "unreachable",
        "running_count": 0,
        "runs": []
    })
    .to_string();
    let snap_running = capture_redacted_jobs_api_snapshot(&cfg, &running, &dsbot_unavailable);
    let snap_completed = capture_redacted_jobs_api_snapshot(&cfg, &completed, &dsbot_unavailable);
    assert_ne!(snap_running, snap_completed);
    assert!(snap_completed.contains("status: \"completed\""));
}
