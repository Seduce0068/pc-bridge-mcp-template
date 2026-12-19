//! 読み取り専用の DSH ジョブ進捗・Lease 監視ビューア（`GET /jobs/` および `GET /jobs/api`）。
//!
//! 外部 CDN 依存ゼロ・`.innerHTML` ゼロ（DOM API + `textContent` のみ）・厳格 CSP で構成し、
//! Passkey 認証付きリバースプロキシ（Caddy `forward_auth`）経由でスマホ・PC から
//! リアルタイムに進捗とマスク済みログを確認できるようにする。

use crate::security::{Config, redact_known_secrets};
use serde_json::{Value, json};

pub const JOBS_UI_CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self'; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const DEFAULT_UI_TAIL_BYTES: usize = 8 * 1024;

fn redact_json_value(val: &mut Value, config: &Config) {
    match val {
        Value::String(s) => {
            *s = redact_known_secrets(s, config);
        }
        Value::Array(items) => {
            for item in items {
                redact_json_value(item, config);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                redact_json_value(v, config);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

pub fn jobs_api_json(config: &Config) -> String {
    let jobs_val: Value = serde_json::from_str(&crate::dsh_jobs::jobs_snapshot_json(
        config,
        DEFAULT_UI_TAIL_BYTES,
    ))
    .unwrap_or_else(|_| json!({ "jobs": [], "running_count": 0, "reserved_slots": 0 }));

    let claims_val: Value =
        crate::claims::claim_list(config, &json!({ "include_completed": true }))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| json!({ "active_count": 0, "active": [], "completed": [] }));

    let mut payload = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "git_sha": env!("PC_BRIDGE_GIT_SHA"),
        "jobs": jobs_val,
        "claims": claims_val,
    });
    redact_json_value(&mut payload, config);
    serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string())
}

pub const JOBS_ICON_192_PNG: &[u8] = include_bytes!("jobs_icon_192.png");
pub const JOBS_ICON_512_PNG: &[u8] = include_bytes!("jobs_icon_512.png");

pub const JOBS_MANIFEST_JSON: &str = r##"{
  "id": "/jobs/",
  "name": "DSH Jobs & Leases",
  "short_name": "DSH Jobs",
  "start_url": "/jobs/",
  "scope": "/jobs/",
  "display": "standalone",
  "background_color": "#0d1117",
  "theme_color": "#0d1117",
  "icons": [
    {
      "src": "/jobs/icon-192.png",
      "sizes": "192x192",
      "type": "image/png",
      "purpose": "any"
    },
    {
      "src": "/jobs/icon-512.png",
      "sizes": "512x512",
      "type": "image/png",
      "purpose": "any"
    }
  ]
}"##;

pub const JOBS_SW_JS: &str = r#"self.addEventListener("install", function() {
  self.skipWaiting();
});
self.addEventListener("activate", function(e) {
  e.waitUntil(self.clients.claim());
});
self.addEventListener("fetch", function(e) {
  if (e.request.method !== "GET" || e.request.mode === "navigate") return;
  e.respondWith(fetch(e.request));
});
"#;

pub const JOBS_UI_HTML: &str = r##"<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#0d1117">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<link rel="manifest" href="/jobs/manifest.webmanifest">
<link rel="icon" type="image/png" sizes="192x192" href="/jobs/icon-192.png">
<link rel="apple-touch-icon" href="/jobs/icon-192.png">
<title>DSH Jobs &amp; Leases</title>
<style>
:root{color-scheme:dark;--bg:#0d1117;--card:#161b22;--border:#30363d;--fg:#e6edf3;--muted:#8b949e;--run:#2f81f7;--ok:#3fb950;--err:#f85149;--warn:#d29922;}
*{box-sizing:border-box}
body{margin:0;padding:12px;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;}
header{display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:space-between;margin-bottom:12px;padding-bottom:10px;border-bottom:1px solid var(--border);}
h1{margin:0;font-size:17px;font-weight:600;}
.bar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;}
button{background:#21262d;color:var(--fg);border:1px solid var(--border);border-radius:6px;padding:6px 10px;font-size:13px;cursor:pointer;}
button:active{opacity:.8}
.summary{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;}
.pill{background:var(--card);border:1px solid var(--border);border-radius:999px;padding:4px 10px;font-size:12px;color:var(--muted);}
.pill strong{color:var(--fg);margin-left:4px;}
section{margin-bottom:16px;}
h2{margin:0 0 8px;font-size:14px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;}
.card{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:10px 12px;margin-bottom:8px;}
.row{display:flex;gap:8px;align-items:center;justify-content:space-between;flex-wrap:wrap;}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600;text-transform:uppercase;}
.b-running{background:rgba(47,129,247,.2);color:var(--run);border:1px solid rgba(47,129,247,.4);}
.b-completed{background:rgba(63,185,80,.2);color:var(--ok);border:1px solid rgba(63,185,80,.4);}
.b-failed,.b-cancelled{background:rgba(248,81,73,.2);color:var(--err);border:1px solid rgba(248,81,73,.4);}
.b-timed_out{background:rgba(210,153,34,.2);color:var(--warn);border:1px solid rgba(210,153,34,.4);}
.meta{margin-top:6px;font-size:12px;color:var(--muted);word-break:break-all;}
.prompt{margin-top:6px;font-size:13px;color:var(--fg);word-break:break-word;}
details{margin-top:8px;}
summary{cursor:pointer;font-size:12px;color:var(--run);user-select:none;}
pre{margin:6px 0 0;padding:8px;background:#090c10;border:1px solid var(--border);border-radius:6px;font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre-wrap;word-break:break-word;max-height:360px;overflow:auto;}
.empty{color:var(--muted);font-size:13px;padding:8px 0;}
.errbox{background:rgba(248,81,73,.15);border:1px solid var(--err);color:var(--fg);padding:8px 10px;border-radius:6px;margin-bottom:10px;display:none;}
</style>
</head>
<body>
<header>
  <h1>DSH Jobs &amp; Leases</h1>
  <div class="bar">
    <button id="toggleBtn" type="button">Auto: ON (3s)</button>
    <button id="refreshBtn" type="button">更新</button>
  </div>
</header>
<div id="errBox" class="errbox"></div>
<div id="summary" class="summary"></div>
<section>
  <h2>DSH Headless Jobs</h2>
  <div id="jobsList"></div>
</section>
<section>
  <h2>Active Leases</h2>
  <div id="claimsList"></div>
</section>
<script>
(function(){
  var auto = true;
  var timer = null;
  var inFlight = false;
  var openIds = {};
  var errBox = document.getElementById("errBox");
  var summaryEl = document.getElementById("summary");
  var jobsEl = document.getElementById("jobsList");
  var claimsEl = document.getElementById("claimsList");
  var toggleBtn = document.getElementById("toggleBtn");
  var refreshBtn = document.getElementById("refreshBtn");

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function addPill(label, val) {
    var p = el("span", "pill", label);
    p.appendChild(el("strong", "", val));
    summaryEl.appendChild(p);
  }

  function badgeClass(status) {
    if (status === "running") return "badge b-running";
    if (status === "completed") return "badge b-completed";
    if (status === "timed_out") return "badge b-timed_out";
    return "badge b-failed";
  }

  function fmtBytes(n) {
    if (!n) return "0B";
    if (n < 1024) return n + "B";
    return (n / 1024).toFixed(1) + "KB";
  }

  function render(data) {
    errBox.style.display = "none";
    clear(summaryEl);
    var jobs = (data.jobs && data.jobs.jobs) || [];
    var running = (data.jobs && data.jobs.running_count) || 0;
    var reserved = (data.jobs && data.jobs.reserved_slots) || 0;
    var activeClaims = (data.claims && data.claims.active) || [];
    var nowStr = new Date().toLocaleTimeString("ja-JP", { hour12: false });
    addPill("Running", running);
    if (reserved > 0) addPill("Starting", reserved);
    addPill("Retained", jobs.length);
    addPill("Leases", activeClaims.length);
    addPill("Updated", nowStr);
    if (data.version || data.git_sha) {
      addPill("Build", "v" + (data.version || "?") + (data.git_sha ? " (" + data.git_sha + ")" : ""));
    }

    clear(jobsEl);
    if (!jobs.length) {
      jobsEl.appendChild(el("div", "empty", "実行中・保持中の DSH ジョブはありません。"));
    } else {
      jobs.forEach(function(j) {
        var card = el("div", "card");
        var top = el("div", "row");
        top.appendChild(el("strong", "", j.job_id || "unknown"));
        top.appendChild(el("span", badgeClass(j.status), j.status || "unknown"));
        card.appendChild(top);

        if (j.prompt_summary) {
          card.appendChild(el("div", "prompt", j.prompt_summary));
        }

        var info = "elapsed: " + (j.elapsed_secs || 0) + "s / " + (j.timeout_secs || 0) + "s"
          + " | mode: " + (j.permission_mode || "-")
          + (j.exit_code !== null && j.exit_code !== undefined ? " | exit: " + j.exit_code : "");
        card.appendChild(el("div", "meta", info));
        if (j.cwd) card.appendChild(el("div", "meta", "cwd: " + j.cwd));
        if (Array.isArray(j.add_dirs) && j.add_dirs.length) {
          card.appendChild(el("div", "meta", "add_dirs: " + j.add_dirs.join(", ")));
        }
        if (j.lease_resource_key) {
          card.appendChild(el("div", "meta", "lease: " + j.lease_resource_key));
        }
        if (j.error) card.appendChild(el("div", "meta", "error: " + j.error));

        var outTotal = j.stdout_total_bytes || 0;
        var errTotal = j.stderr_total_bytes || 0;
        var dropped = (j.stdout_dropped_bytes || 0) + (j.stderr_dropped_bytes || 0);
        var summaryLabel = "ログ表示 (stdout " + fmtBytes(outTotal) + " / stderr " + fmtBytes(errTotal)
          + (dropped > 0 ? " | dropped " + fmtBytes(dropped) : "") + ")";

        var det = el("details");
        var isOpen = openIds[j.job_id] !== undefined ? openIds[j.job_id] : (j.status === "running");
        if (isOpen) det.open = true;
        det.addEventListener("toggle", function() { openIds[j.job_id] = det.open; });
        det.appendChild(el("summary", "", summaryLabel));

        var logParts = [];
        if (j.stderr) logParts.push("=== stderr ===\n" + j.stderr);
        if (j.stdout) logParts.push("=== stdout ===\n" + j.stdout);
        det.appendChild(el("pre", "", logParts.length ? logParts.join("\n\n") : "(出力なし)"));
        card.appendChild(det);
        jobsEl.appendChild(card);
      });
    }

    clear(claimsEl);
    if (!activeClaims.length) {
      claimsEl.appendChild(el("div", "empty", "アクティブな Lease はありません。"));
    } else {
      activeClaims.forEach(function(c) {
        var card = el("div", "card");
        var top = el("div", "row");
        top.appendChild(el("strong", "", c.resource_key || "-"));
        top.appendChild(el("span", "badge b-running", c.holder || "-"));
        card.appendChild(top);
        var exp = c.expires_at_unix_secs ? new Date(c.expires_at_unix_secs * 1000).toLocaleTimeString("ja-JP", { hour12: false }) : "-";
        card.appendChild(el("div", "meta", "expires: " + exp + (c.ref ? " | ref: " + c.ref : "")));
        claimsEl.appendChild(card);
      });
    }
  }

  function poll() {
    if (inFlight) return;
    inFlight = true;
    fetch("/jobs/api", { credentials: "same-origin", cache: "no-store" })
      .then(function(r) {
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      })
      .then(render)
      .catch(function(e) {
        errBox.textContent = "取得エラー: " + e.message;
        errBox.style.display = "block";
      })
      .finally(function() {
        inFlight = false;
      });
  }

  function schedule() {
    if (timer) clearInterval(timer);
    timer = (auto && !document.hidden) ? setInterval(poll, 3000) : null;
  }

  toggleBtn.addEventListener("click", function() {
    auto = !auto;
    toggleBtn.textContent = auto ? "Auto: ON (3s)" : "Auto: OFF";
    schedule();
  });
  refreshBtn.addEventListener("click", poll);
  document.addEventListener("visibilitychange", function() {
    schedule();
    if (auto && !document.hidden) poll();
  });
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/jobs/sw.js", { scope: "/jobs/" }).catch(function(){});
  }
  poll();
  schedule();
})();
</script>
</body>
</html>
"##;

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_redact_json_value_masks_known_secrets_preserving_valid_json() {
        let secret = r#"tok-"quote"-and-\slash-secret"#;
        let cfg = Config {
            token: secret.to_string(),
            hub_root: PathBuf::from("/tmp/pc-bridge-jobs-ui-test-hub"),
            ..Config::test_default()
        };
        let mut val = json!({
            "jobs": { "jobs": [{ "prompt_summary": format!("run with {secret}") }] },
            "claims": { "active": [{ "ref": format!("pr:{secret}"), "holder": "gemini" }] },
            "count": 1,
            "ok": true
        });
        redact_json_value(&mut val, &cfg);
        let serialized = serde_json::to_string(&val).unwrap();
        assert!(!serialized.contains(secret), "leaked secret: {serialized}");
        let reparsed: Value = serde_json::from_str(&serialized).unwrap();
        assert_eq!(
            reparsed["jobs"]["jobs"][0]["prompt_summary"],
            "run with [REDACTED]"
        );
        assert_eq!(reparsed["claims"]["active"][0]["ref"], "pr:[REDACTED]");
        assert_eq!(reparsed["count"], 1);
        assert_eq!(reparsed["ok"], true);
    }
}
