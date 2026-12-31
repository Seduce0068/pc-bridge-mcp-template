//! 読み取り専用の DSH / Agy ジョブ進捗・Lease 監視ビューア（`GET /jobs/` および `GET /jobs/api`）。
//!
//! 外部 CDN 依存ゼロ・`.innerHTML` ゼロ（DOM API + `textContent` のみ）・厳格 CSP で構成し、
//! Passkey 認証付きリバースプロキシ（Caddy `forward_auth`）が `/jobs*` ルートに
//! 読み取り専用トークン（`PC_BRIDGE_JOBS_TOKEN` → `X-Jobs-Token`）を注入して
//! スマホ・PC からリアルタイムに進捗とマスク済みログを確認できるようにする。

use crate::security::{Config, redact_known_secrets};
use serde_json::{Value, json};

pub const JOBS_UI_CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self'; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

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

fn jobs_api_json_from_snapshots(config: &Config, snapshot_json: &str, dsbot_json: &str) -> String {
    let jobs_val: Value = serde_json::from_str(snapshot_json)
        .unwrap_or_else(|_| json!({ "jobs": [], "running_count": 0, "reserved_slots": 0 }));

    let claims_val: Value =
        crate::claims::claim_list(config, &json!({ "include_completed": true }))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| json!({ "active_count": 0, "active": [], "completed": [] }));

    let dsbot_val: Value = serde_json::from_str(dsbot_json).unwrap_or_else(|_| {
        json!({
            "status": "unavailable",
            "reason": "error",
            "running_count": 0,
            "runs": [],
        })
    });

    let mut payload = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "git_sha": env!("PC_BRIDGE_GIT_SHA"),
        "jobs": jobs_val,
        "claims": claims_val,
        "dsbot": dsbot_val,
    });
    redact_json_value(&mut payload, config);
    serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string())
}

pub fn jobs_api_json(config: &Config) -> String {
    jobs_api_json_from_snapshots(
        config,
        &crate::dsh_jobs::jobs_snapshot_json(config, 0),
        &crate::tools::dsbot::dsbot_runs_summary_json(config),
    )
}

pub const JOBS_ICON_192_PNG: &[u8] = include_bytes!("jobs_icon_192.png");
pub const JOBS_ICON_512_PNG: &[u8] = include_bytes!("jobs_icon_512.png");

pub const JOBS_MANIFEST_JSON: &str = r##"{
  "id": "/jobs/",
  "name": "DSH / Agy Jobs & Leases",
  "short_name": "DSH/Agy Jobs",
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
<title>DSH / Agy Jobs &amp; Leases</title>
<style>
:root{color-scheme:dark;--bg:#0d1117;--card:#161b22;--border:#30363d;--fg:#e6edf3;--muted:#8b949e;--run:#2f81f7;--ok:#3fb950;--err:#f85149;--warn:#d29922;}
*{box-sizing:border-box}
body{margin:0;padding:12px;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;}
header{display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:space-between;margin-bottom:12px;padding-bottom:10px;border-bottom:1px solid var(--border);}
h1{margin:0;font-size:17px;font-weight:600;}
.bar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;}
button{background:#21262d;color:var(--fg);border:1px solid var(--border);border-radius:6px;padding:6px 10px;font-size:13px;cursor:pointer;}
button:active{opacity:.8}
button.active{background:var(--run);border-color:var(--run);color:#fff;}
.filter{display:flex;gap:6px;align-items:center;}
.filter button{padding:4px 10px;font-size:12px;}
.summary{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;}
.pill{background:var(--card);border:1px solid var(--border);border-radius:999px;padding:4px 10px;font-size:12px;color:var(--muted);}
.pill strong{color:var(--fg);margin-left:4px;}
section{margin-bottom:16px;}
h2{margin:0 0 8px;font-size:14px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;}
.card{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:10px 12px;margin-bottom:8px;}
.row{display:flex;gap:8px;align-items:center;justify-content:space-between;flex-wrap:wrap;}
.job-main{display:flex;gap:6px;align-items:center;min-width:0;flex:1;flex-wrap:wrap;}
.job-right{display:flex;gap:6px;align-items:center;flex-shrink:0;}
.job-id{white-space:nowrap;}
.badges{display:flex;gap:6px;align-items:center;flex-shrink:0;}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600;text-transform:uppercase;white-space:nowrap;}
.h-dsh{background:rgba(47,129,247,.2);color:var(--run);border:1px solid rgba(47,129,247,.4);}
.h-agy{background:rgba(188,140,255,.2);color:#bc8cff;border:1px solid rgba(188,140,255,.4);}
.h-dsbot{background:rgba(57,197,207,.2);color:#39c5cf;border:1px solid rgba(57,197,207,.4);}
.b-running{background:rgba(47,129,247,.2);color:var(--run);border:1px solid rgba(47,129,247,.4);}
.b-completed{background:rgba(63,185,80,.2);color:var(--ok);border:1px solid rgba(63,185,80,.4);}
.b-failed,.b-cancelled{background:rgba(248,81,73,.2);color:var(--err);border:1px solid rgba(248,81,73,.4);}
.b-timed_out{background:rgba(210,153,34,.2);color:var(--warn);border:1px solid rgba(210,153,34,.4);}
.b-queued{background:rgba(210,153,34,.2);color:var(--warn);border:1px solid rgba(210,153,34,.4);}
.b-unknown{background:rgba(139,148,158,.2);color:var(--muted);border:1px solid rgba(139,148,158,.4);}
.sec-head{display:flex;gap:8px;align-items:center;justify-content:space-between;flex-wrap:wrap;margin-bottom:8px;}
.sec-head h2{margin:0;}
.sec-meta{font-size:12px;color:var(--muted);}
.ci-link{color:var(--run);text-decoration:none;font-weight:600;word-break:break-word;}
.ci-link:hover{text-decoration:underline;}
.ci-checks{display:flex;flex-wrap:wrap;gap:6px;margin-top:6px;}
.ci-err{background:rgba(248,81,73,.12);border:1px solid var(--err);color:var(--fg);padding:8px 10px;border-radius:6px;font-size:12px;margin-bottom:8px;}
.meta{margin-top:6px;font-size:12px;color:var(--muted);word-break:break-all;}
.prompt{margin-top:6px;font-size:13px;color:var(--fg);word-break:break-word;}
.compact-only{display:none;}
.log-toggle{padding:2px 8px;font-size:11px;line-height:1.4;}
details{margin-top:8px;}
summary{cursor:pointer;font-size:12px;color:var(--run);user-select:none;}
pre{margin:6px 0 0;padding:8px;background:#090c10;border:1px solid var(--border);border-radius:6px;font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre-wrap;word-break:break-word;max-height:360px;overflow:auto;overscroll-behavior:contain;}
.empty{color:var(--muted);font-size:13px;padding:8px 0;}
.errbox{background:rgba(248,81,73,.15);border:1px solid var(--err);color:var(--fg);padding:8px 10px;border-radius:6px;margin-bottom:10px;display:none;}
body.compact .card{padding:4px 8px;margin-bottom:4px;border-radius:6px;}
body.compact .job-card .row,body.compact .lease-card .row,body.compact .ci-card .row,body.compact .dsbot-card .row{flex-wrap:nowrap;gap:6px;min-height:24px;}
body.compact .job-main{flex-wrap:nowrap;}
body.compact .job-id{font-size:12px;}
body.compact .badge{padding:1px 6px;font-size:10px;}
body.compact .compact-only{display:inline-block;}
body.compact .compact-prompt{display:block;flex:1;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-size:12px;color:var(--fg);}
body.compact .compact-elapsed{font-size:11px;color:var(--muted);white-space:nowrap;}
body.compact .std-only{display:none;}
body.compact .job-card details:not([open]){display:none;}
body.compact .job-card details[open]{margin-top:6px;padding-top:6px;border-top:1px solid var(--border);}
body.compact .compact-meta{display:block;margin:0 0 6px;font-size:11px;color:var(--muted);word-break:break-all;}
body.compact .lease-card .meta,body.compact .ci-card .prompt,body.compact .ci-card .meta,body.compact .ci-card .ci-checks,body.compact .dsbot-card .meta{display:none;}
body.compact .ci-link{white-space:nowrap;font-size:12px;}
body.compact .ci-compact-title{display:block;flex:1;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-size:12px;color:var(--muted);}
</style>
</head>
<body>
<header>
  <h1>DSH / Agy Jobs &amp; Leases</h1>
  <div class="bar">
    <div id="harnessFilter" class="filter" role="group" aria-label="ハーネスで絞り込み">
      <button type="button" data-filter="all" class="active" aria-pressed="true">All</button>
      <button type="button" data-filter="dsh" aria-pressed="false">DSH</button>
      <button type="button" data-filter="agy" aria-pressed="false">Agy</button>
    </div>
    <button id="compactBtn" type="button" aria-pressed="false">表示: 標準</button>
    <button id="toggleBtn" type="button">Auto: ON (3s)</button>
    <button id="refreshBtn" type="button">更新</button>
  </div>
</header>
<div id="errBox" class="errbox"></div>
<div id="summary" class="summary"></div>
<section>
  <h2>Headless Jobs (DSH / Agy)</h2>
  <div id="jobsList"></div>
</section>
<section>
  <div class="sec-head">
    <h2>DS Bot Runs</h2>
    <span id="dsbotMeta" class="sec-meta">読込中...</span>
  </div>
  <div id="dsbotList"></div>
</section>
<section>
  <h2>Active Leases</h2>
  <div id="claimsList"></div>
</section>
<section>
  <div class="sec-head">
    <h2>CI 進捗 (Seduce0068)</h2>
    <span id="ciMeta" class="sec-meta">読込中...</span>
  </div>
  <div id="ciList"></div>
</section>
<script>
(function(){
  var PREF_COMPACT = "pc_bridge_jobs_ui_compact";
  var PREF_FILTER = "pc_bridge_jobs_ui_filter";
  var PREF_AUTO = "pc_bridge_jobs_ui_auto";

  function loadPref(key, fallback) {
    try {
      var v = window.localStorage.getItem(key);
      return v !== null ? v : fallback;
    } catch (_) {
      return fallback;
    }
  }

  function savePref(key, val) {
    try {
      window.localStorage.setItem(key, String(val));
    } catch (_) {}
  }

  var compact = loadPref(PREF_COMPACT, "0") === "1";
  var auto = loadPref(PREF_AUTO, "1") !== "0";
  var savedFilter = loadPref(PREF_FILTER, "all");
  var filter = (savedFilter === "dsh" || savedFilter === "agy") ? savedFilter : "all";
  var timer = null;
  var inFlight = false;
  var openIds = {};
  var jobNodes = {};
  var jobStatuses = {};
  var logEntries = {};
  var emptyJobsNode = null;
  var lastData = null;
  var lastDsbotJson = null;
  var lastClaimsJson = null;
  var pollIntervalMs = 3000;
  var FETCH_TIMEOUT_MS = 10000;
  var CI_FETCH_TIMEOUT_MS = 20000;
  var errBox = document.getElementById("errBox");
  var summaryEl = document.getElementById("summary");
  var jobsEl = document.getElementById("jobsList");
  var dsbotMetaEl = document.getElementById("dsbotMeta");
  var dsbotEl = document.getElementById("dsbotList");
  var claimsEl = document.getElementById("claimsList");
  var ciMetaEl = document.getElementById("ciMeta");
  var ciEl = document.getElementById("ciList");
  var ciInFlight = false;
  var lastCiPollAt = 0;
  var ciPillText = "読込中...";
  var ciPillValueEl = null;
  var compactBtn = document.getElementById("compactBtn");
  var toggleBtn = document.getElementById("toggleBtn");
  var refreshBtn = document.getElementById("refreshBtn");
  var filterButtons = Array.prototype.slice.call(document.querySelectorAll("#harnessFilter button"));

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function fetchJsonWithTimeout(url, timeoutMs) {
    var ms = timeoutMs || FETCH_TIMEOUT_MS;
    var controller = new AbortController();
    var timeoutError = new Error("タイムアウト (" + Math.round(ms / 1000) + "s)");
    var timer = setTimeout(function() { controller.abort(timeoutError); }, ms);
    return fetch(url, { credentials: "same-origin", cache: "no-store", signal: controller.signal })
      .then(function(r) {
        if (r.status === 401) throw new Error("HTTP 401 (認証が必要: /jobs* はリバースプロキシで X-Jobs-Token または X-Bridge-Token を注入してアクセスしてください)");
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      })
      .catch(function(e) {
        if (e && e.name === "AbortError") throw timeoutError;
        throw e;
      })
      .finally(function() { clearTimeout(timer); });
  }

  function setTextIfChanged(node, text) {
    var next = text !== undefined && text !== null ? String(text) : "";
    if (node.textContent !== next) node.textContent = next;
  }

  function setOptionalLine(node, text) {
    if (text) {
      setTextIfChanged(node, text);
      if (node.style.display === "none") node.style.display = "";
    } else if (node.style.display !== "none") {
      node.style.display = "none";
      node.textContent = "";
    }
  }

  function addPill(label, val) {
    var p = el("span", "pill", label);
    var strong = el("strong", "", val);
    p.appendChild(strong);
    summaryEl.appendChild(p);
    return strong;
  }

  function setCiPill(text) {
    ciPillText = text;
    if (ciPillValueEl) {
      setTextIfChanged(ciPillValueEl, text);
    }
  }

  function badgeClass(status) {
    if (status === "running") return "badge b-running";
    if (status === "completed") return "badge b-completed";
    if (status === "timed_out") return "badge b-timed_out";
    return "badge b-failed";
  }

  function ciBadgeClass(status) {
    if (status === "in_progress") return "badge b-running";
    if (status === "queued") return "badge b-queued";
    if (status === "success" || status === "skipped") return "badge b-completed";
    if (status === "failure") return "badge b-failed";
    return "badge b-unknown";
  }

  function dsbotBadgeClass(status) {
    if (status === "running") return "badge b-running";
    if (status === "queued" || status === "waiting_human" || status === "needs_verification") return "badge b-queued";
    if (status === "completed") return "badge b-completed";
    if (status === "failed" || status === "stopped") return "badge b-failed";
    return "badge b-unknown";
  }

  function fmtAgo(iso) {
    if (!iso) return "-";
    var ms = Date.parse(iso);
    if (isNaN(ms)) return iso;
    var secs = Math.max(0, Math.floor((Date.now() - ms) / 1000));
    if (secs < 60) return secs + "s前";
    if (secs < 3600) return Math.floor(secs / 60) + "m前";
    if (secs < 86400) return Math.floor(secs / 3600) + "h前";
    return Math.floor(secs / 86400) + "d前";
  }

  function safeGithubLink(url, text, cls) {
    if (typeof url === "string" && url.indexOf("https://github.com/") === 0) {
      var a = el("a", cls || "ci-link", text);
      a.href = url;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      return a;
    }
    return el("span", cls || "", text);
  }

  function updateFilterButtons() {
    filterButtons.forEach(function(btn) {
      var active = btn.getAttribute("data-filter") === filter;
      btn.className = active ? "active" : "";
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });
  }

  function updateCompactUI() {
    if (compact) {
      document.body.classList.add("compact");
    } else {
      document.body.classList.remove("compact");
    }
    compactBtn.textContent = compact ? "表示: コンパクト" : "表示: 標準";
    compactBtn.className = compact ? "active" : "";
    compactBtn.setAttribute("aria-pressed", compact ? "true" : "false");
  }

  function updateAutoUI() {
    toggleBtn.textContent = auto ? ("Auto: ON (" + (pollIntervalMs / 1000) + "s)") : "Auto: OFF";
  }

  function fmtBytes(n) {
    if (!n) return "0B";
    if (n < 1024) return n + "B";
    return (n / 1024).toFixed(1) + "KB";
  }

  function updateLogPrePreservingScroll(pre, nextLog) {
    if (pre.textContent === nextLog) return;
    var prevTop = pre.scrollTop;
    var wasAtBottom = (pre.scrollHeight - pre.clientHeight - prevTop) <= 16;
    pre.textContent = nextLog;
    if (wasAtBottom && prevTop > 0) {
      pre.scrollTop = pre.scrollHeight;
    } else {
      pre.scrollTop = prevTop;
    }
  }

  function jobLogDisplay(entry) {
    if (!entry.fetched) {
      return entry.error ? ("(ログ取得エラー: " + entry.error + ")") : "(ロード中...)";
    }
    var logParts = [];
    if (entry.stderr) logParts.push("=== stderr ===\n" + entry.stderr);
    if (entry.stdout) logParts.push("=== stdout ===\n" + entry.stdout);
    return logParts.length ? logParts.join("\n\n") : "(出力なし)";
  }

  function renderJobLog(jobId) {
    var node = jobNodes[jobId];
    if (!node) return;
    var entry = logEntries[jobId];
    updateLogPrePreservingScroll(node.pre, entry ? jobLogDisplay(entry) : "(ロード中...)");
  }

  function loadJobLog(jobId) {
    var entry = logEntries[jobId];
    if (!entry) {
      entry = { fetched: false, inFlight: false, stdout: "", stderr: "", lastStatus: null, error: null };
      logEntries[jobId] = entry;
    }
    if (entry.inFlight) return;
    entry.inFlight = true;
    fetchJsonWithTimeout("/jobs/log?id=" + encodeURIComponent(jobId), FETCH_TIMEOUT_MS)
      .then(function(data) {
        entry.stdout = typeof data.stdout === "string" ? data.stdout : "";
        entry.stderr = typeof data.stderr === "string" ? data.stderr : "";
        entry.lastStatus = typeof data.status === "string" ? data.status : null;
        entry.fetched = true;
        entry.error = null;
        renderJobLog(jobId);
      })
      .catch(function(e) {
        entry.error = e.message;
        renderJobLog(jobId);
      })
      .finally(function() {
        entry.inFlight = false;
      });
  }

  function maybeFetchJobLog(jobId) {
    var entry = logEntries[jobId];
    var status = jobStatuses[jobId];
    if (!entry || !entry.fetched || status === "running" || entry.lastStatus === "running") {
      loadJobLog(jobId);
    }
  }

  function createJobNode(jobId) {
    var card = el("div", "card job-card");
    var top = el("div", "row");
    var main = el("div", "job-main");
    var badges = el("span", "badges");
    var harnessEl = el("span", "badge");
    var statusEl = el("span", "badge");
    badges.appendChild(harnessEl);
    badges.appendChild(statusEl);
    var idEl = el("strong", "job-id", jobId);
    var compactPromptEl = el("span", "compact-prompt compact-only", "");
    main.appendChild(badges);
    main.appendChild(idEl);
    main.appendChild(compactPromptEl);

    var right = el("div", "job-right");
    var compactElapsedEl = el("span", "compact-elapsed compact-only", "");
    var logToggleBtn = el("button", "log-toggle compact-only", "ログ");
    logToggleBtn.type = "button";
    logToggleBtn.setAttribute("aria-expanded", "false");
    right.appendChild(compactElapsedEl);
    right.appendChild(logToggleBtn);

    top.appendChild(main);
    top.appendChild(right);
    card.appendChild(top);

    var promptEl = el("div", "prompt std-only");
    var infoEl = el("div", "meta std-only");
    var cwdEl = el("div", "meta std-only");
    var addDirsEl = el("div", "meta std-only");
    var leaseEl = el("div", "meta std-only");
    var errEl = el("div", "meta std-only");
    card.appendChild(promptEl);
    card.appendChild(infoEl);
    card.appendChild(cwdEl);
    card.appendChild(addDirsEl);
    card.appendChild(leaseEl);
    card.appendChild(errEl);

    var det = el("details");
    var summary = el("summary", "", "");
    var compactMetaEl = el("div", "compact-meta compact-only", "");
    var pre = el("pre", "", "");
    det.appendChild(summary);
    det.appendChild(compactMetaEl);
    det.appendChild(pre);
    card.appendChild(det);

    function syncToggleBtn() {
      var opened = !!det.open;
      logToggleBtn.textContent = opened ? "閉じる" : "ログ";
      logToggleBtn.setAttribute("aria-expanded", opened ? "true" : "false");
    }

    det.addEventListener("toggle", function() {
      openIds[jobId] = det.open;
      syncToggleBtn();
      if (det.open) {
        renderJobLog(jobId);
        maybeFetchJobLog(jobId);
      }
    });
    logToggleBtn.addEventListener("click", function() {
      det.open = !det.open;
      openIds[jobId] = det.open;
      syncToggleBtn();
      if (det.open) {
        renderJobLog(jobId);
        maybeFetchJobLog(jobId);
      }
    });

    return {
      card: card,
      harnessEl: harnessEl,
      statusEl: statusEl,
      idEl: idEl,
      compactPromptEl: compactPromptEl,
      compactElapsedEl: compactElapsedEl,
      promptEl: promptEl,
      infoEl: infoEl,
      cwdEl: cwdEl,
      addDirsEl: addDirsEl,
      leaseEl: leaseEl,
      errEl: errEl,
      det: det,
      summary: summary,
      compactMetaEl: compactMetaEl,
      pre: pre,
      syncToggleBtn: syncToggleBtn
    };
  }

  function updateJobNode(node, j) {
    var jobId = j.job_id || "unknown";
    var harness = j.harness === "agy" ? "agy" : "dsh";
    node.harnessEl.className = "badge h-" + harness;
    setTextIfChanged(node.harnessEl, harness === "agy" ? "AGY" : "DSH");
    node.statusEl.className = badgeClass(j.status);
    setTextIfChanged(node.statusEl, j.status || "unknown");
    setTextIfChanged(node.idEl, jobId);

    var promptText = j.prompt_summary || "";
    setTextIfChanged(node.compactPromptEl, promptText);
    setOptionalLine(node.promptEl, promptText);

    var timeoutStr = j.timeout_secs ? (j.timeout_secs + "s") : "unlimited";
    var elapsedStr = (j.elapsed_secs || 0) + "s";
    setTextIfChanged(node.compactElapsedEl, elapsedStr);

    var info = "elapsed: " + elapsedStr + " / " + timeoutStr
      + " | mode: " + (j.permission_mode || "-")
      + (j.exit_code !== null && j.exit_code !== undefined ? " | exit: " + j.exit_code : "");
    setTextIfChanged(node.infoEl, info);
    setOptionalLine(node.cwdEl, j.cwd ? ("cwd: " + j.cwd) : "");
    setOptionalLine(node.addDirsEl, (Array.isArray(j.add_dirs) && j.add_dirs.length) ? ("add_dirs: " + j.add_dirs.join(", ")) : "");
    setOptionalLine(node.leaseEl, j.lease_resource_key ? ("lease: " + j.lease_resource_key) : "");
    setOptionalLine(node.errEl, j.error ? ("error: " + j.error) : "");

    var compactMetaParts = [info];
    if (j.cwd) compactMetaParts.push("cwd: " + j.cwd);
    if (j.error) compactMetaParts.push("error: " + j.error);
    setTextIfChanged(node.compactMetaEl, compactMetaParts.join(" | "));

    var outTotal = j.stdout_total_bytes || 0;
    var errTotal = j.stderr_total_bytes || 0;
    var dropped = (j.stdout_dropped_bytes || 0) + (j.stderr_dropped_bytes || 0);
    var summaryLabel = "ログ表示 (stdout " + fmtBytes(outTotal) + " / stderr " + fmtBytes(errTotal)
      + (dropped > 0 ? " | dropped " + fmtBytes(dropped) : "") + ")";
    setTextIfChanged(node.summary, summaryLabel);

    var shouldOpen = !!openIds[jobId];
    if (node.det.open !== shouldOpen) {
      node.det.open = shouldOpen;
    }
    node.syncToggleBtn();

    jobStatuses[jobId] = j.status || "";
    if (node.det.open) {
      renderJobLog(jobId);
      maybeFetchJobLog(jobId);
    } else if (!logEntries[jobId]) {
      updateLogPrePreservingScroll(node.pre, "");
    }
  }

  function render(data) {
    lastData = data;
    errBox.style.display = "none";
    clear(summaryEl);
    ciPillValueEl = null;
    var jobs = (data.jobs && data.jobs.jobs) || [];
    var running = (data.jobs && data.jobs.running_count) || 0;
    var reserved = (data.jobs && data.jobs.reserved_slots) || 0;
    var dshRunning = (data.jobs && data.jobs.dsh_running_count) || 0;
    var agyRunning = (data.jobs && data.jobs.agy_running_count) || 0;
    var dshRetained = (data.jobs && data.jobs.dsh_retained_count) || 0;
    var agyRetained = (data.jobs && data.jobs.agy_retained_count) || 0;
    var activeClaims = (data.claims && data.claims.active) || [];
    var dsbot = data.dsbot || null;
    var nowStr = new Date().toLocaleTimeString("ja-JP", { hour12: false });
    addPill("Running", running + " (DSH " + dshRunning + " / Agy " + agyRunning + ")");
    if (reserved > 0) addPill("Starting", reserved);
    addPill("Retained", jobs.length + " (DSH " + dshRetained + " / Agy " + agyRetained + ")");
    addPill("Leases", activeClaims.length);
    var dsbotPillText = "unavailable";
    if (dsbot && dsbot.status === "ok") {
      dsbotPillText = (dsbot.running_count || 0) + " running";
    }
    addPill("DS Bot", dsbotPillText);
    addPill("Updated", nowStr);
    if (data.version || data.git_sha) {
      addPill("Build", "v" + (data.version || "?") + (data.git_sha ? " (" + data.git_sha + ")" : ""));
    }
    ciPillValueEl = addPill("CI", ciPillText);

    var visibleJobs = jobs.filter(function(j) {
      return filter === "all" || (j.harness || "dsh") === filter;
    });
    if (!visibleJobs.length) {
      Object.keys(jobNodes).forEach(function(id) {
        if (jobNodes[id].card.parentNode === jobsEl) jobsEl.removeChild(jobNodes[id].card);
        delete jobNodes[id];
      });
      var emptyMsg = filter === "agy" ? "Agy ジョブはありません。"
        : (filter === "dsh" ? "DSH ジョブはありません。" : "実行中・保持中の DSH / Agy ジョブはありません。");
      if (!emptyJobsNode) {
        emptyJobsNode = el("div", "empty", emptyMsg);
      } else {
        setTextIfChanged(emptyJobsNode, emptyMsg);
      }
      if (emptyJobsNode.parentNode !== jobsEl) jobsEl.appendChild(emptyJobsNode);
    } else {
      if (emptyJobsNode && emptyJobsNode.parentNode === jobsEl) {
        jobsEl.removeChild(emptyJobsNode);
      }
      var visibleIdSet = {};
      visibleJobs.forEach(function(j, idx) {
        var id = j.job_id || ("unknown-" + idx);
        visibleIdSet[id] = true;
      });
      Object.keys(jobNodes).forEach(function(id) {
        if (!visibleIdSet[id]) {
          if (jobNodes[id].card.parentNode === jobsEl) jobsEl.removeChild(jobNodes[id].card);
          delete jobNodes[id];
        }
      });
      visibleJobs.forEach(function(j, idx) {
        var id = j.job_id || ("unknown-" + idx);
        var node = jobNodes[id];
        if (!node) {
          node = createJobNode(id);
          jobNodes[id] = node;
        }
        updateJobNode(node, j);
        var currentAtIdx = jobsEl.children[idx] || null;
        if (currentAtIdx !== node.card) {
          jobsEl.insertBefore(node.card, currentAtIdx);
        }
      });
    }

    renderDsbot(dsbot);

    var nextClaimsJson = JSON.stringify(activeClaims);
    if (nextClaimsJson !== lastClaimsJson) {
      lastClaimsJson = nextClaimsJson;
      clear(claimsEl);
      if (!activeClaims.length) {
        claimsEl.appendChild(el("div", "empty", "アクティブな Lease はありません。"));
      } else {
        activeClaims.forEach(function(c) {
          var card = el("div", "card lease-card");
          var top = el("div", "row");
          top.appendChild(el("strong", "job-id", c.resource_key || "-"));
          top.appendChild(el("span", "badge b-running", c.holder || "-"));
          card.appendChild(top);
          var exp = c.expires_at_unix_secs ? new Date(c.expires_at_unix_secs * 1000).toLocaleTimeString("ja-JP", { hour12: false }) : "-";
          card.appendChild(el("div", "meta", "expires: " + exp + (c.ref ? " | ref: " + c.ref : "")));
          claimsEl.appendChild(card);
        });
      }
    }
    updatePollInterval(data);
  }

  function updatePollInterval(data) {
    var running = (data && data.jobs && data.jobs.running_count) || 0;
    var dsbotRunning = (data && data.dsbot && data.dsbot.running_count) || 0;
    var next = (running > 0 || dsbotRunning > 0) ? 3000 : 10000;
    if (next === pollIntervalMs) return;
    pollIntervalMs = next;
    updateAutoUI();
    schedule();
  }

  function renderDsbot(dsbot) {
    var nextJson = JSON.stringify(dsbot);
    if (nextJson === lastDsbotJson) return;
    lastDsbotJson = nextJson;
    clear(dsbotEl);
    if (!dsbot) {
      dsbotMetaEl.textContent = "unavailable";
      dsbotEl.appendChild(el("div", "empty", "DS Bot の状態を取得できません。"));
      return;
    }
    if (dsbot.status !== "ok") {
      var reason = dsbot.reason ? " (" + dsbot.reason + ")" : "";
      dsbotMetaEl.textContent = "unavailable" + reason;
      dsbotEl.appendChild(el("div", "empty", "DS Bot は利用できません" + reason + "。"));
      return;
    }
    var runs = Array.isArray(dsbot.runs) ? dsbot.runs : [];
    dsbotMetaEl.textContent = "稼働中 " + (dsbot.running_count || 0) + " / 直近 " + runs.length + " 件（メタデータのみ）";
    if (!runs.length) {
      dsbotEl.appendChild(el("div", "empty", "DS Bot の実行履歴はありません。"));
      return;
    }
    runs.forEach(function(r) {
      var card = el("div", "card dsbot-card");
      var top = el("div", "row");
      var main = el("div", "job-main");
      var badges = el("span", "badges");
      badges.appendChild(el("span", "badge h-dsbot", "DSBOT"));
      badges.appendChild(el("span", dsbotBadgeClass(r.status), r.status || "unknown"));
      main.appendChild(badges);
      main.appendChild(el("strong", "job-id", r.run_id || "-"));
      var compactSummary = (r.target_kind || "unknown") + ":" + (r.target_name || "-")
        + " / " + (r.mode || "-");
      if (r.error) compactSummary += " / error: " + r.error;
      main.appendChild(el("span", "compact-prompt compact-only", compactSummary));
      top.appendChild(main);

      var elapsed = (r.elapsed_secs !== null && r.elapsed_secs !== undefined) ? (r.elapsed_secs + "s") : "-";
      var right = el("div", "job-right");
      right.appendChild(el("span", "compact-elapsed", elapsed));
      top.appendChild(right);
      card.appendChild(top);

      var meta = "target: " + (r.target_kind || "unknown") + ":" + (r.target_name || "-")
        + " | mode: " + (r.mode || "-") + " | elapsed: " + elapsed;
      card.appendChild(el("div", "meta", meta));
      card.appendChild(el("div", "meta",
        "created: " + (r.created_at || "-")
        + " | started: " + (r.started_at || "-")
        + " | finished: " + (r.finished_at || "-")));
      if (r.error) {
        card.appendChild(el("div", "meta", "error: " + r.error));
      }
      dsbotEl.appendChild(card);
    });
  }

  function renderCi(data) {
    clear(ciEl);
    var s = data && data.summary ? data.summary : null;
    if (data && data.error) {
      setCiPill("取得エラー");
    } else if (!s) {
      setCiPill("未取得");
    } else {
      var pillParts = [
        "全" + (s.total || 0),
        "実行中" + (s.in_progress || 0),
        "待機" + (s.queued || 0),
        "失敗" + (s.failure || 0)
      ];
      setCiPill(pillParts.join(" / "));
    }
    var parts = [];
    if (s) {
      parts.push("全" + (s.total || 0));
      if (s.in_progress) parts.push("実行中" + s.in_progress);
      if (s.queued) parts.push("待機" + s.queued);
      if (s.failure) parts.push("失敗" + s.failure);
      if (s.success) parts.push("成功" + s.success);
    }
    if (data && data.source) {
      var srcLabel = data.source;
      if (data.cache_age_secs !== null && data.cache_age_secs !== undefined) {
        srcLabel += " " + data.cache_age_secs + "s";
      }
      parts.push(srcLabel);
    }
    ciMetaEl.textContent = parts.length ? parts.join(" / ") : "取得済み";

    if (data && data.error) {
      ciEl.appendChild(el("div", "ci-err", "CI 取得エラー: " + data.error + (data.stale ? "（キャッシュ表示中）" : "")));
    }
    var items = (data && Array.isArray(data.items)) ? data.items : [];
    if (!items.length) {
      if (!(data && data.error)) {
        ciEl.appendChild(el("div", "empty", "オープン PR / 進行中 CI はありません。"));
      }
      return;
    }
    items.forEach(function(item) {
      var card = el("div", "card ci-card");
      var top = el("div", "row");
      var headText = (item.repo || "-") + (item.number ? " #" + item.number : "");
      top.appendChild(safeGithubLink(item.url, headText, "ci-link"));
      if (item.title) {
        top.appendChild(el("span", "ci-compact-title compact-only", item.title));
      }
      var badges = el("span", "badges");
      if (item.is_draft) badges.appendChild(el("span", "badge b-unknown", "DRAFT"));
      badges.appendChild(el("span", ciBadgeClass(item.status), item.status || "unknown"));
      top.appendChild(badges);
      card.appendChild(top);

      if (item.title) card.appendChild(el("div", "prompt", item.title));
      var meta = "branch: " + (item.branch || "-")
        + " | checks: " + (item.passed_checks || 0) + "/" + (item.total_checks || 0)
        + (item.failed_checks ? " (fail " + item.failed_checks + ")" : "")
        + (item.running_checks ? " (run " + item.running_checks + ")" : "")
        + " | " + fmtAgo(item.updated_at);
      card.appendChild(el("div", "meta", meta));

      var checks = Array.isArray(item.checks) ? item.checks : [];
      if (checks.length) {
        var row = el("div", "ci-checks");
        checks.forEach(function(ch) {
          var label = (ch.name || "-") + ": " + (ch.status || "unknown");
          row.appendChild(safeGithubLink(ch.url, label, ciBadgeClass(ch.status)));
        });
        card.appendChild(row);
      }
      ciEl.appendChild(card);
    });
  }

  function pollCi(force) {
    if (ciInFlight) return;
    var nowMs = Date.now();
    if (!force && nowMs - lastCiPollAt < 30000) return;
    ciInFlight = true;
    lastCiPollAt = nowMs;
    fetchJsonWithTimeout("/jobs/ci", CI_FETCH_TIMEOUT_MS)
      .then(renderCi)
      .catch(function(e) {
        var message = (e && e.message) ? e.message : "不明なエラー";
        ciMetaEl.textContent = "エラー: " + message;
        setCiPill("取得エラー");
        if (!ciEl.querySelector(".ci-card")) {
          clear(ciEl);
          ciEl.appendChild(el("div", "ci-err", "CI 取得エラー: " + message));
        }
        lastCiPollAt = nowMs - 20000;
      })
      .finally(function() {
        ciInFlight = false;
      });
  }

  function poll() {
    pollCi(false);
    if (inFlight) return;
    inFlight = true;
    fetchJsonWithTimeout("/jobs/api", FETCH_TIMEOUT_MS)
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
    timer = (auto && !document.hidden) ? setInterval(poll, pollIntervalMs) : null;
  }

  compactBtn.addEventListener("click", function() {
    compact = !compact;
    savePref(PREF_COMPACT, compact ? "1" : "0");
    updateCompactUI();
  });
  toggleBtn.addEventListener("click", function() {
    auto = !auto;
    savePref(PREF_AUTO, auto ? "1" : "0");
    updateAutoUI();
    schedule();
  });
  refreshBtn.addEventListener("click", function() {
    poll();
    pollCi(true);
  });
  filterButtons.forEach(function(btn) {
    btn.addEventListener("click", function() {
      filter = btn.getAttribute("data-filter") || "all";
      savePref(PREF_FILTER, filter);
      updateFilterButtons();
      if (lastData) render(lastData);
    });
  });
  updateCompactUI();
  updateAutoUI();
  updateFilterButtons();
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

    #[test]
    fn test_jobs_ui_defaults_logs_closed_preserves_scroll_and_persists_compact_mode() {
        assert!(!JOBS_UI_HTML.contains(".innerHTML"));
        assert!(!JOBS_UI_HTML.contains("j.status === \"running\""));
        assert!(JOBS_UI_HTML.contains("var shouldOpen = !!openIds[jobId];"));
        assert!(JOBS_UI_HTML.contains("updateLogPrePreservingScroll"));
        assert!(JOBS_UI_HTML.contains("pre.scrollTop = prevTop;"));
        assert!(JOBS_UI_HTML.contains("id=\"compactBtn\""));
        assert!(JOBS_UI_HTML.contains("pc_bridge_jobs_ui_compact"));
        assert!(JOBS_UI_HTML.contains("window.localStorage.setItem"));
        assert!(JOBS_UI_HTML.contains("body.compact"));
        assert!(JOBS_UI_HTML.contains("id=\"dsbotList\""));
        assert!(JOBS_UI_HTML.contains("id=\"dsbotMeta\""));
        assert!(JOBS_UI_HTML.contains("renderDsbot"));
    }

    #[test]
    fn test_jobs_ui_summary_ci_pill_preserves_state_across_render() {
        assert!(JOBS_UI_HTML.contains("var ciPillText = \"読込中...\";"));
        assert!(JOBS_UI_HTML.contains("ciPillValueEl = addPill(\"CI\", ciPillText);"));
        assert!(JOBS_UI_HTML.contains("function setCiPill(text)"));
        assert!(JOBS_UI_HTML.contains("setCiPill(\"取得エラー\")"));
        assert!(JOBS_UI_HTML.contains("setCiPill(\"未取得\")"));
        assert!(JOBS_UI_HTML.contains("\"実行中\" + (s.in_progress || 0)"));
        assert!(JOBS_UI_HTML.contains("\"待機\" + (s.queued || 0)"));
        assert!(JOBS_UI_HTML.contains("\"失敗\" + (s.failure || 0)"));
        assert!(JOBS_UI_HTML.contains("nowMs - lastCiPollAt < 30000"));
        assert!(JOBS_UI_HTML.contains("setInterval(poll, pollIntervalMs)"));
        assert!(
            JOBS_UI_HTML.contains("var next = (running > 0 || dsbotRunning > 0) ? 3000 : 10000;")
        );
    }

    #[test]
    fn test_jobs_ui_logs_are_fetched_on_demand_with_abort_timeout_and_render_cache() {
        assert!(JOBS_UI_HTML.contains("fetchJsonWithTimeout(\"/jobs/api\", FETCH_TIMEOUT_MS)"));
        assert!(JOBS_UI_HTML.contains("fetchJsonWithTimeout(\"/jobs/ci\", CI_FETCH_TIMEOUT_MS)"));
        assert!(JOBS_UI_HTML.contains(
            "fetchJsonWithTimeout(\"/jobs/log?id=\" + encodeURIComponent(jobId), FETCH_TIMEOUT_MS)"
        ));
        assert!(JOBS_UI_HTML.contains("encodeURIComponent(jobId)"));
        assert!(JOBS_UI_HTML.contains("new AbortController()"));
        assert!(JOBS_UI_HTML.contains("var FETCH_TIMEOUT_MS = 10000;"));
        assert!(JOBS_UI_HTML.contains("var CI_FETCH_TIMEOUT_MS = 20000;"));
        assert!(JOBS_UI_HTML.contains("function fetchJsonWithTimeout(url, timeoutMs)"));
        assert!(JOBS_UI_HTML.contains(
            "var timeoutError = new Error(\"タイムアウト (\" + Math.round(ms / 1000) + \"s)\");"
        ));
        assert!(JOBS_UI_HTML.contains("controller.abort(timeoutError)"));
        assert!(!JOBS_UI_HTML.contains("controller.abort()"));
        assert!(JOBS_UI_HTML.contains("if (e && e.name === \"AbortError\") throw timeoutError;"));
        assert!(JOBS_UI_HTML.contains("lastCiPollAt = nowMs - 20000;"));
        assert!(JOBS_UI_HTML.contains("if (!ciEl.querySelector(\".ci-card\")) {"));
        assert!(JOBS_UI_HTML.contains("ciMetaEl.textContent = \"エラー: \" + message;"));
        assert!(JOBS_UI_HTML.contains("if (nextJson === lastDsbotJson) return;"));
        assert!(JOBS_UI_HTML.contains("if (nextClaimsJson !== lastClaimsJson) {"));
        assert!(JOBS_UI_HTML.contains("maybeFetchJobLog"));
        assert!(JOBS_UI_HTML.contains(
            "if (!entry || !entry.fetched || status === \"running\" || entry.lastStatus === \"running\")"
        ));
        assert!(!JOBS_UI_HTML.contains("fetch(\"/jobs/api\""));
        assert!(!JOBS_UI_HTML.contains("if (j.stderr) logParts.push"));
    }

    #[test]
    fn test_jobs_ui_dsbot_card_applies_compact_mode() {
        assert!(JOBS_UI_HTML.contains(
            "body.compact .job-card .row,body.compact .lease-card .row,body.compact .ci-card .row,body.compact .dsbot-card .row{flex-wrap:nowrap;gap:6px;min-height:24px;}"
        ));
        assert!(JOBS_UI_HTML.contains(
            "body.compact .lease-card .meta,body.compact .ci-card .prompt,body.compact .ci-card .meta,body.compact .ci-card .ci-checks,body.compact .dsbot-card .meta{display:none;}"
        ));
        assert!(JOBS_UI_HTML.contains(
            "var compactSummary = (r.target_kind || \"unknown\") + \":\" + (r.target_name || \"-\")"
        ));
        assert!(JOBS_UI_HTML.contains("+ \" / \" + (r.mode || \"-\");"));
        assert!(JOBS_UI_HTML.contains("if (r.error) compactSummary += \" / error: \" + r.error;"));
        assert!(JOBS_UI_HTML.contains(
            "main.appendChild(el(\"span\", \"compact-prompt compact-only\", compactSummary));"
        ));
        assert!(JOBS_UI_HTML.contains("var meta = \"target: \" + (r.target_kind || \"unknown\")"));
        assert!(
            JOBS_UI_HTML
                .contains("card.appendChild(el(\"div\", \"meta\", \"error: \" + r.error));")
        );
    }
}

#[cfg(test)]
#[path = "jobs_ui_snapshots.rs"]
mod tests_snapshots;
