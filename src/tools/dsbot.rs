//! Loopback-only DS Bot Local API (`127.0.0.1:<port>`) delegation tools.
//!
//! Security & hygiene invariants:
//! - Requires both `PC_BRIDGE_ALLOW_ACTIONS=true` and `PC_BRIDGE_ALLOW_DSBOT_AUTO=true`.
//! - Hard-wired to `127.0.0.1` (`Ipv4Addr::LOCALHOST`) to prevent SSRF.
//! - Target Bot/Group names are fail-closed allowlisted and `@vault-keeper` is
//!   unconditionally forbidden even if present in env configuration.
//! - Bearer tokens are never logged and are scrubbed from error responses via
//!   `redact_secrets`.
//! - Zero external crates beyond `std` and `serde_json`.

use crate::security::{Config, redact_known_secrets, redact_secrets, validate_dsbot_api_token};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::time::Duration;

pub const DSBOT_AUTO_DISABLED_ERROR: &str =
    "dsbot auto delegation disabled (set PC_BRIDGE_ALLOW_DSBOT_AUTO=true)";
pub const DEFAULT_DSBOT_API_PORT: u16 = 17830;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_TEXT_CHARS: usize = 16_000;
const MAX_TITLE_CHARS: usize = 120;
const MAX_IDEMPOTENCY_KEY_CHARS: usize = 128;
const MAX_RUN_ID_CHARS: usize = 128;
const MAX_ROUTE_CHARS: usize = 24;
const MAX_HTTP_RESPONSE_BYTES: usize = 128 * 1024;

pub fn default_dsbot_bot_allowlist() -> Vec<String> {
    vec!["local-builder".to_string(), "hub-librarian".to_string()]
}

pub fn default_dsbot_group_allowlist() -> Vec<String> {
    vec!["dev-office".to_string()]
}

pub fn is_forbidden_dsbot_target(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "vault-keeper" | "vault_keeper")
}

pub fn is_valid_dsbot_target_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !is_forbidden_dsbot_target(name)
        && !name.starts_with('-')
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

pub fn parse_dsbot_allowlist(
    raw: Option<&str>,
    defaults: Vec<String>,
    env_name: &str,
) -> Vec<String> {
    let Some(raw) = raw else {
        return defaults;
    };
    let mut list = Vec::new();
    for item in raw.split([',', ':']) {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !is_valid_dsbot_target_name(trimmed) {
            eprintln!("WARN: ignoring invalid or forbidden {env_name} entry: {trimmed}");
            continue;
        }
        if !list.iter().any(|v| v == trimmed) {
            list.push(trimmed.to_string());
        }
    }
    list
}

fn is_valid_run_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_RUN_ID_CHARS
        && !id.starts_with('.')
        && !id.contains("..")
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn is_valid_idempotency_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_IDEMPOTENCY_KEY_CHARS
        && key
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'\r' | b'\n'))
}

fn normalize_notify_route(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_ROUTE_CHARS {
        return Err(format!(
            "invalid notify_route: must be 1..={MAX_ROUTE_CHARS} ASCII [A-Z0-9_-] characters"
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(
            "invalid notify_route: only ASCII [A-Z0-9_-] characters are allowed".to_string(),
        );
    }
    Ok(trimmed.to_ascii_uppercase())
}

fn require_dsbot_enabled(config: &Config) -> Result<&str, String> {
    if !config.allow_actions {
        return Err("action disabled (Phase 1)".to_string());
    }
    if !config.allow_dsbot_auto {
        return Err(DSBOT_AUTO_DISABLED_ERROR.to_string());
    }
    let token = config
        .dsbot_api_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            "DS Bot Local API token is not configured (set PC_BRIDGE_DSBOT_API_TOKEN)".to_string()
        })?;
    validate_dsbot_api_token(token)?;
    Ok(token)
}

pub fn pc_dsbot_run_start(args: &Value, config: &Config) -> Result<String, String> {
    let token = require_dsbot_enabled(config)?;

    let target_type = args
        .get("target_type")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required string argument: target_type".to_string())?;
    if !matches!(target_type, "bot" | "group") {
        return Err("invalid target_type: must be 'bot' or 'group'".to_string());
    }

    let target = args
        .get("target")
        .and_then(Value::as_str)
        .map(str::trim)
        .ok_or_else(|| "missing required string argument: target".to_string())?;
    if is_forbidden_dsbot_target(target) {
        return Err(format!("forbidden dsbot target: {target}"));
    }
    if !is_valid_dsbot_target_name(target) {
        return Err(format!("invalid dsbot target name: {target}"));
    }

    let allowlist = if target_type == "bot" {
        &config.dsbot_bot_allowlist
    } else {
        &config.dsbot_group_allowlist
    };
    if !allowlist.iter().any(|allowed| allowed == target) {
        return Err(format!(
            "dsbot {target_type} '{target}' is not in allowlist"
        ));
    }

    let raw_text = args
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required string argument: text".to_string())?;
    if raw_text.trim().is_empty() || raw_text.chars().count() > MAX_TEXT_CHARS {
        return Err(format!(
            "invalid text: must be non-empty and <= {MAX_TEXT_CHARS} characters"
        ));
    }

    let notify_route = match args.get("notify_route") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(normalize_notify_route(s)?),
        _ => return Err("invalid notify_route: expected string".to_string()),
    };

    let final_text = if let Some(ref route) = notify_route {
        format!(
            "{raw_text}\n\n[Notification Route: {route} — 完了・失敗時は ~/.local/bin/pc-done-notify pc-done --route \"{route}\" を使用してください]"
        )
    } else {
        raw_text.to_string()
    };

    let idempotency_key = match args.get("idempotency_key") {
        None | Some(Value::Null) => None,
        Some(Value::String(k)) => {
            if !is_valid_idempotency_key(k) {
                return Err(format!(
                    "invalid idempotency_key: must be 1..={MAX_IDEMPOTENCY_KEY_CHARS} printable ASCII chars without whitespace"
                ));
            }
            Some(k.as_str())
        }
        _ => return Err("invalid idempotency_key: expected string".to_string()),
    };

    let mut payload = serde_json::Map::new();
    payload.insert("text".to_string(), Value::String(final_text));

    let path = if target_type == "bot" {
        let mode = match args.get("mode") {
            None | Some(Value::Null) => "chat",
            Some(Value::String(m)) if matches!(m.as_str(), "chat" | "task") => m.as_str(),
            _ => return Err("invalid mode: must be 'chat' or 'task'".to_string()),
        };
        payload.insert("mode".to_string(), Value::String(mode.to_string()));

        if let Some(title_val) = args.get("title")
            && !title_val.is_null()
        {
            let title = title_val
                .as_str()
                .ok_or_else(|| "invalid title: expected string".to_string())?;
            if title.trim().is_empty() || title.chars().count() > MAX_TITLE_CHARS {
                return Err(format!(
                    "invalid title: must be non-empty and <= {MAX_TITLE_CHARS} characters"
                ));
            }
            payload.insert("title".to_string(), Value::String(title.to_string()));
        }
        format!("/v1/bots/{target}/messages")
    } else {
        if let Some(mentions_val) = args.get("mentions")
            && !mentions_val.is_null()
        {
            let arr = mentions_val
                .as_array()
                .ok_or_else(|| "invalid mentions: expected array of strings".to_string())?;
            let mut validated = Vec::with_capacity(arr.len());
            for item in arr {
                let name = item
                    .as_str()
                    .map(str::trim)
                    .ok_or_else(|| "invalid mentions entry: expected string".to_string())?;
                if is_forbidden_dsbot_target(name)
                    || !is_valid_dsbot_target_name(name)
                    || !config.dsbot_bot_allowlist.iter().any(|b| b == name)
                {
                    return Err(format!("mention target '{name}' is not allowed"));
                }
                validated.push(Value::String(name.to_string()));
            }
            if !validated.is_empty() {
                payload.insert("mentions".to_string(), Value::Array(validated));
            }
        }
        format!("/v1/groups/{target}/messages")
    };

    let body_bytes = serde_json::to_vec(&Value::Object(payload))
        .map_err(|e| format!("failed to encode dsbot request payload: {e}"))?;

    let resp = send_loopback_http(
        config.dsbot_api_port,
        "POST",
        &path,
        token,
        idempotency_key,
        Some(&body_bytes),
        config,
    )?;

    let out = json!({
        "status_code": resp.status_code,
        "target_type": target_type,
        "target": target,
        "notify_route": notify_route,
        "response": resp.body_json,
    });
    serde_json::to_string(&out).map_err(|e| format!("failed to serialize output: {e}"))
}

pub fn pc_dsbot_run_status(args: &Value, config: &Config) -> Result<String, String> {
    let token = require_dsbot_enabled(config)?;

    let path = match args.get("run_id") {
        None | Some(Value::Null) => "/v1/runs".to_string(),
        Some(Value::String(id)) => {
            if !is_valid_run_id(id) {
                return Err(format!("invalid run_id: {id}"));
            }
            format!("/v1/runs/{id}")
        }
        _ => return Err("invalid run_id: expected string".to_string()),
    };

    let resp = send_loopback_http(
        config.dsbot_api_port,
        "GET",
        &path,
        token,
        None,
        None,
        config,
    )?;

    let out = json!({
        "status_code": resp.status_code,
        "response": resp.body_json,
    });
    serde_json::to_string(&out).map_err(|e| format!("failed to serialize output: {e}"))
}

pub fn pc_dsbot_run_cancel(args: &Value, config: &Config) -> Result<String, String> {
    let token = require_dsbot_enabled(config)?;

    let run_id = args
        .get("run_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required string argument: run_id".to_string())?;
    if !is_valid_run_id(run_id) {
        return Err(format!("invalid run_id: {run_id}"));
    }

    let path = format!("/v1/runs/{run_id}/cancel");
    let resp = send_loopback_http(
        config.dsbot_api_port,
        "POST",
        &path,
        token,
        None,
        Some(b"{}"),
        config,
    )?;

    let out = json!({
        "status_code": resp.status_code,
        "run_id": run_id,
        "response": resp.body_json,
    });
    serde_json::to_string(&out).map_err(|e| format!("failed to serialize output: {e}"))
}

struct LoopbackHttpResponse {
    status_code: u16,
    body_json: Value,
}

fn send_loopback_http(
    port: u16,
    method: &str,
    path: &str,
    bearer_token: &str,
    idempotency_key: Option<&str>,
    body: Option<&[u8]>,
    config: &Config,
) -> Result<LoopbackHttpResponse, String> {
    if port == 0 {
        return Err("invalid DS Bot Local API port: 0".to_string());
    }
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).map_err(|e| {
        redact_secrets(
            &format!("failed to connect to DS Bot Local API on 127.0.0.1:{port}: {e}"),
            config,
        )
    })?;
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Authorization: Bearer {bearer_token}\r\n\
         Accept: application/json\r\n\
         Connection: close\r\n"
    );
    if let Some(key) = idempotency_key {
        req.push_str(&format!("Idempotency-Key: {key}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        ));
    }
    req.push_str("\r\n");

    let mut wire = req.into_bytes();
    if let Some(b) = body {
        wire.extend_from_slice(b);
    }
    stream.write_all(&wire).map_err(|e| {
        redact_secrets(
            &format!("failed to write request to DS Bot Local API: {e}"),
            config,
        )
    })?;

    let mut raw_resp = Vec::new();
    let mut limited = stream.take((MAX_HTTP_RESPONSE_BYTES + 1) as u64);
    limited.read_to_end(&mut raw_resp).map_err(|e| {
        redact_secrets(
            &format!("failed to read response from DS Bot Local API: {e}"),
            config,
        )
    })?;
    if raw_resp.len() > MAX_HTTP_RESPONSE_BYTES {
        return Err(format!(
            "DS Bot Local API response exceeded {MAX_HTTP_RESPONSE_BYTES} bytes"
        ));
    }

    let (status_code, headers_str, raw_body) = parse_http_response(&raw_resp, config)?;
    let is_chunked = headers_str.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let decoded_body = if is_chunked {
        decode_chunked_body(raw_body, config)?
    } else {
        raw_body.to_vec()
    };

    let body_text = String::from_utf8_lossy(&decoded_body);
    let safe_body_text = redact_known_secrets(&body_text, config);

    if !(200..=299).contains(&status_code) {
        let snippet: String = redact_secrets(&safe_body_text, config)
            .chars()
            .take(512)
            .collect();
        return Err(format!(
            "DS Bot Local API returned HTTP {status_code}: {snippet}"
        ));
    }

    let body_json = if safe_body_text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&safe_body_text).unwrap_or(Value::String(safe_body_text))
    };

    Ok(LoopbackHttpResponse {
        status_code,
        body_json,
    })
}

fn parse_http_response<'a>(
    raw: &'a [u8],
    config: &Config,
) -> Result<(u16, String, &'a [u8]), String> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| redact_secrets("malformed HTTP response from DS Bot Local API", config))?;
    let header_bytes = &raw[..sep];
    let body_bytes = &raw[sep + 4..];
    let header_str = String::from_utf8_lossy(header_bytes).into_owned();
    let status_line = header_str
        .lines()
        .next()
        .ok_or_else(|| redact_secrets("empty HTTP status line from DS Bot Local API", config))?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            redact_secrets(&format!("invalid HTTP status line: {status_line}"), config)
        })?;
    Ok((status_code, header_str, body_bytes))
}

fn decode_chunked_body(mut data: &[u8], config: &Config) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = data.windows(2).position(|w| w == b"\r\n") else {
            return Err(redact_secrets(
                "malformed chunked HTTP body (missing size CRLF)",
                config,
            ));
        };
        let size_line = std::str::from_utf8(&data[..crlf])
            .map_err(|_| redact_secrets("malformed chunked HTTP size header", config))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16).map_err(|_| {
            redact_secrets(&format!("invalid chunked HTTP size: {size_hex}"), config)
        })?;
        data = &data[crlf + 2..];
        if chunk_size == 0 {
            break;
        }
        let chunk_end = chunk_size.checked_add(2).ok_or_else(|| {
            redact_secrets(&format!("chunked HTTP size overflow: {size_hex}"), config)
        })?;
        if data.len() < chunk_end {
            return Err(redact_secrets("truncated chunked HTTP body", config));
        }
        let new_len = out.len().checked_add(chunk_size).ok_or_else(|| {
            redact_secrets(
                &format!("chunked HTTP decoded size overflow: {size_hex}"),
                config,
            )
        })?;
        if new_len > MAX_HTTP_RESPONSE_BYTES {
            return Err(redact_secrets(
                &format!("decoded chunked response exceeded {MAX_HTTP_RESPONSE_BYTES} bytes"),
                config,
            ));
        }
        if &data[chunk_size..chunk_end] != b"\r\n" {
            return Err(redact_secrets("malformed chunked HTTP terminator", config));
        }
        out.extend_from_slice(&data[..chunk_size]);
        data = &data[chunk_end..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn dsbot_test_config(port: u16) -> Config {
        let mut cfg = Config::test_default();
        cfg.allow_actions = true;
        cfg.allow_dsbot_auto = true;
        cfg.dsbot_api_port = port;
        cfg.dsbot_api_token = Some("dsb_live_test_secret_token_123456".to_string());
        cfg.dsbot_bot_allowlist = default_dsbot_bot_allowlist();
        cfg.dsbot_group_allowlist = default_dsbot_group_allowlist();
        cfg
    }

    fn spawn_mock_server(response: &'static str) -> (u16, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let mut req_bytes = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        req_bytes.extend_from_slice(&buf[..n]);
                        if let Some(pos) = req_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                            let hdr = String::from_utf8_lossy(&req_bytes[..pos]);
                            let cl = hdr
                                .lines()
                                .find_map(|l| {
                                    let low = l.to_ascii_lowercase();
                                    low.strip_prefix("content-length:")
                                        .and_then(|v| v.trim().parse::<usize>().ok())
                                })
                                .unwrap_or(0);
                            if req_bytes.len() >= pos + 4 + cl {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            let req = String::from_utf8_lossy(&req_bytes).into_owned();
            stream.write_all(response.as_bytes()).expect("write resp");
            let _ = stream.shutdown(std::net::Shutdown::Write);
            req
        });
        (port, handle)
    }

    #[test]
    fn test_vault_keeper_always_forbidden_even_in_allowlist() {
        let parsed = parse_dsbot_allowlist(
            Some("local-builder,vault-keeper,VAULT-KEEPER,hub-librarian"),
            default_dsbot_bot_allowlist(),
            "PC_BRIDGE_DSBOT_BOT_ALLOWLIST",
        );
        assert_eq!(parsed, vec!["local-builder", "hub-librarian"]);

        let mut cfg = dsbot_test_config(17830);
        cfg.dsbot_bot_allowlist.push("vault-keeper".to_string());
        let err = pc_dsbot_run_start(
            &json!({"target_type": "bot", "target": "vault-keeper", "text": "hello"}),
            &cfg,
        )
        .unwrap_err();
        assert!(err.contains("forbidden dsbot target"), "got: {err}");
    }

    #[test]
    fn test_gates_and_token_validation() {
        let mut cfg = dsbot_test_config(17830);
        cfg.allow_actions = false;
        assert!(
            pc_dsbot_run_start(
                &json!({"target_type": "bot", "target": "local-builder", "text": "hi"}),
                &cfg
            )
            .unwrap_err()
            .contains("action disabled")
        );

        cfg.allow_actions = true;
        cfg.allow_dsbot_auto = false;
        assert!(
            pc_dsbot_run_start(
                &json!({"target_type": "bot", "target": "local-builder", "text": "hi"}),
                &cfg
            )
            .unwrap_err()
            .contains("PC_BRIDGE_ALLOW_DSBOT_AUTO")
        );

        cfg.allow_dsbot_auto = true;
        cfg.dsbot_api_token = None;
        assert!(
            pc_dsbot_run_start(
                &json!({"target_type": "bot", "target": "local-builder", "text": "hi"}),
                &cfg
            )
            .unwrap_err()
            .contains("PC_BRIDGE_DSBOT_API_TOKEN")
        );
    }

    #[test]
    fn test_unlisted_target_and_path_traversal_rejected() {
        let cfg = dsbot_test_config(17830);
        let err = pc_dsbot_run_start(
            &json!({"target_type": "bot", "target": "Chief", "text": "hi"}),
            &cfg,
        )
        .unwrap_err();
        assert!(err.contains("not in allowlist"), "got: {err}");

        let err2 = pc_dsbot_run_status(&json!({"run_id": "../bots"}), &cfg).unwrap_err();
        assert!(err2.contains("invalid run_id"), "got: {err2}");

        let err3 = pc_dsbot_run_cancel(&json!({"run_id": "abc/../../x"}), &cfg).unwrap_err();
        assert!(err3.contains("invalid run_id"), "got: {err3}");
    }

    #[test]
    fn test_dsbot_run_start_bot_loopback_roundtrip() {
        let (port, handle) = spawn_mock_server(
            "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: 39\r\n\r\n{\"runId\":\"run_abc123\",\"status\":\"queued\"}",
        );
        let cfg = dsbot_test_config(port);
        let out_str = pc_dsbot_run_start(
            &json!({
                "target_type": "bot",
                "target": "local-builder",
                "text": "check localhost:3000",
                "title": "UI check",
                "idempotency_key": "idem-001",
                "notify_route": "ui-check"
            }),
            &cfg,
        )
        .expect("dsbot_run_start should succeed");

        let req = handle.join().unwrap();
        assert!(req.starts_with("POST /v1/bots/local-builder/messages HTTP/1.1\r\n"));
        assert!(req.contains("Authorization: Bearer dsb_live_test_secret_token_123456\r\n"));
        assert!(req.contains("Idempotency-Key: idem-001\r\n"));
        assert!(req.contains("UI-CHECK"));
        assert!(req.contains("\"mode\":\"chat\""));

        let out: Value = serde_json::from_str(&out_str).unwrap();
        assert_eq!(out["status_code"], 202);
        assert_eq!(out["target"], "local-builder");
        assert_eq!(out["notify_route"], "UI-CHECK");
        assert_eq!(out["response"]["runId"], "run_abc123");
    }

    #[test]
    fn test_dsbot_run_start_group_with_mentions() {
        let (port, handle) = spawn_mock_server(
            "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: 21\r\n\r\n{\"runId\":\"run_grp_1\"}",
        );
        let cfg = dsbot_test_config(port);
        let out_str = pc_dsbot_run_start(
            &json!({
                "target_type": "group",
                "target": "dev-office",
                "text": "review design",
                "mentions": ["hub-librarian", "local-builder"]
            }),
            &cfg,
        )
        .expect("group send should succeed");

        let req = handle.join().unwrap();
        assert!(req.starts_with("POST /v1/groups/dev-office/messages HTTP/1.1\r\n"));
        assert!(req.contains("\"mentions\":[\"hub-librarian\",\"local-builder\"]"));
        let out: Value = serde_json::from_str(&out_str).unwrap();
        assert_eq!(out["response"]["runId"], "run_grp_1");
    }

    #[test]
    fn test_dsbot_run_status_chunked_and_cancel() {
        let (port, handle) = spawn_mock_server(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n1d\r\n{\"id\":\"run_1\",\"state\":\"done\"}\r\n0\r\n\r\n",
        );
        let cfg = dsbot_test_config(port);
        let out_str = pc_dsbot_run_status(&json!({"run_id": "run_1"}), &cfg).unwrap();
        let req = handle.join().unwrap();
        assert!(req.starts_with("GET /v1/runs/run_1 HTTP/1.1\r\n"));
        let out: Value = serde_json::from_str(&out_str).unwrap();
        assert_eq!(out["status_code"], 200);
        assert_eq!(out["response"]["state"], "done");

        let (port2, handle2) = spawn_mock_server(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 17\r\n\r\n{\"canceled\":true}",
        );
        let cfg2 = dsbot_test_config(port2);
        let out2_str = pc_dsbot_run_cancel(&json!({"run_id": "run_1"}), &cfg2).unwrap();
        let req2 = handle2.join().unwrap();
        assert!(req2.starts_with("POST /v1/runs/run_1/cancel HTTP/1.1\r\n"));
        let out2: Value = serde_json::from_str(&out2_str).unwrap();
        assert_eq!(out2["response"]["canceled"], true);
    }

    #[test]
    fn test_error_response_redacts_token() {
        let (port, _handle) = spawn_mock_server(
            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: 55\r\n\r\n{\"error\":\"bad token dsb_live_test_secret_token_123456\"}",
        );
        let cfg = dsbot_test_config(port);
        let err = pc_dsbot_run_status(&json!({}), &cfg).unwrap_err();
        assert!(err.contains("HTTP 401"), "got: {err}");
        assert!(
            !err.contains("dsb_live_test_secret_token_123456"),
            "token leaked in error: {err}"
        );
        assert!(err.contains("[REDACTED]"), "got: {err}");
    }

    #[test]
    fn test_short_dsbot_token_is_rejected_without_leaking() {
        let mut cfg = dsbot_test_config(17830);
        cfg.dsbot_api_token = Some("short77".to_string());
        let err = pc_dsbot_run_status(&json!({}), &cfg).unwrap_err();
        assert!(err.contains("at least 8"), "got: {err}");
        assert!(!err.contains("short77"), "short token leaked: {err}");
    }

    #[test]
    fn test_parse_http_response_errors_are_redacted() {
        let cfg = dsbot_test_config(17830);
        let token = cfg.dsbot_api_token.clone().unwrap();
        let raw = format!("HTTP/1.1 {token} OK\r\n\r\n");
        let err = parse_http_response(raw.as_bytes(), &cfg).unwrap_err();
        assert!(err.contains("invalid HTTP status line"), "got: {err}");
        assert!(!err.contains(&token), "token leaked in parse error: {err}");
        assert!(err.contains("[REDACTED]"), "got: {err}");
    }

    #[test]
    fn test_decode_chunked_body_errors_are_redacted() {
        let cfg = dsbot_test_config(17830);
        let token = cfg.dsbot_api_token.clone().unwrap();
        let raw = format!("{token}\r\n");
        let err = decode_chunked_body(raw.as_bytes(), &cfg).unwrap_err();
        assert!(err.contains("invalid chunked HTTP size"), "got: {err}");
        assert!(
            !err.contains(&token),
            "token leaked in chunked error: {err}"
        );
        assert!(err.contains("[REDACTED]"), "got: {err}");
    }

    #[test]
    fn test_decode_chunked_body_huge_hex_size_returns_error_without_panic() {
        let cfg = dsbot_test_config(17830);
        for hex in [
            format!("{:x}", usize::MAX),
            format!("{:x}", usize::MAX - 2),
            "ffffffffffffffffffffffff".to_string(),
        ] {
            let raw = format!("{hex}\r\n");
            let err = decode_chunked_body(raw.as_bytes(), &cfg).unwrap_err();
            assert!(
                err.contains("overflow") || err.contains("truncated") || err.contains("invalid"),
                "unexpected error for {hex}: {err}"
            );
        }
    }
}
