use crate::security::{Config, redact_known_secrets, redact_secrets, write_audit_log};
use crate::tools::{call_tool, removed_tool_migration_message, tool_definitions};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::time::Instant;

const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";
const SUPPORTED_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
const MAX_BATCH_SIZE: usize = 32;

pub enum McpOutcome {
    Json(Value),
    AcceptedEmpty,
}

pub fn handle_payload(body: &str, config: &Config) -> McpOutcome {
    let parsed: Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            let msg = redact_known_secrets(&format!("Parse error: {e}"), config);
            return McpOutcome::Json(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": msg }
            }));
        }
    };

    if let Value::Array(items) = parsed {
        if items.is_empty() {
            return McpOutcome::Json(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32600, "message": "Invalid Request: empty batch" }
            }));
        }
        if items.len() > MAX_BATCH_SIZE {
            return McpOutcome::Json(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {
                    "code": -32600,
                    "message": format!("Invalid Request: batch size exceeds limit ({MAX_BATCH_SIZE})")
                }
            }));
        }
        let mut replies = Vec::new();
        for item in items {
            if let Some(resp) = handle_single(item, config) {
                replies.push(resp);
            }
        }
        if replies.is_empty() {
            return McpOutcome::AcceptedEmpty;
        }
        return McpOutcome::Json(Value::Array(replies));
    }

    match handle_single(parsed, config) {
        Some(resp) => McpOutcome::Json(resp),
        None => McpOutcome::AcceptedEmpty,
    }
}

fn handle_single(msg: Value, config: &Config) -> Option<Value> {
    let obj = match msg.as_object() {
        Some(o) => o,
        None => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32600, "message": "Invalid Request" }
            }));
        }
    };

    let id = obj.get("id").cloned();
    let method = match obj.get("method").and_then(|v| v.as_str()) {
        Some(m) => m,
        None => {
            return id.map(|req_id| {
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32600, "message": "Invalid Request: missing method" }
                })
            });
        }
    };

    // Notifications have no "id"
    let req_id = id?;
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    let resp = match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or(DEFAULT_PROTOCOL_VERSION);
            let version = if SUPPORTED_VERSIONS.contains(&requested) {
                requested
            } else {
                DEFAULT_PROTOCOL_VERSION
            };
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": version,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "pc-bridge-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            })
        }
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {}
        }),
        "tools/list" => {
            let tools = tool_definitions(config.tool_policy());
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": { "tools": tools }
            })
        }
        "tools/call" => {
            let name = match params.get("name").and_then(|v| v.as_str()) {
                Some(n) => n,
                None => {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32602, "message": "Invalid params: missing tool name" }
                    }));
                }
            };
            let args = match params.get("arguments") {
                None | Some(Value::Null) => json!({}),
                Some(v @ Value::Object(_)) => v.clone(),
                Some(_) => {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32602, "message": "Invalid params: arguments must be an object" }
                    }));
                }
            };
            let arg_keys: Vec<String> = args
                .as_object()
                .map(|m| {
                    m.keys()
                        .cloned()
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect()
                })
                .unwrap_or_default();

            let policy = config.tool_policy();
            let allowed_names: BTreeSet<String> = tool_definitions(policy)
                .into_iter()
                .filter_map(|t| t.get("name").and_then(|v| v.as_str()).map(str::to_string))
                .collect();

            let started = Instant::now();
            if !allowed_names.contains(name) {
                let is_action_tool = !policy.allow_actions
                    && tool_definitions(policy.with_actions_enabled())
                        .iter()
                        .any(|t| t.get("name").and_then(|v| v.as_str()) == Some(name));
                let is_agy_tool = !policy.allow_agy_auto
                    && matches!(
                        name,
                        "pc.agy_run_start" | "pc.agy_run_status" | "pc.agy_run_cancel"
                    );
                let is_dsbot_tool = !policy.allow_dsbot_auto
                    && matches!(
                        name,
                        "pc.dsbot_run_start" | "pc.dsbot_run_status" | "pc.dsbot_run_cancel"
                    );
                let err_msg = if let Some(msg) = removed_tool_migration_message(name) {
                    format!("{name}: {msg}")
                } else if is_action_tool {
                    "action disabled (Phase 1)".to_string()
                } else if is_agy_tool {
                    crate::dsh_jobs::AGY_AUTO_DISABLED_ERROR.to_string()
                } else if is_dsbot_tool {
                    crate::tools::dsbot::DSBOT_AUTO_DISABLED_ERROR.to_string()
                } else {
                    format!("tool not allowed: {name}")
                };
                write_audit_log(
                    &config.audit_log_path,
                    name,
                    &arg_keys,
                    false,
                    started.elapsed().as_millis(),
                );
                let safe_err_msg = redact_known_secrets(&err_msg, config);
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32601, "message": safe_err_msg }
                }));
            }

            match call_tool(name, &args, config) {
                Ok(text) => {
                    let safe_text = redact_known_secrets(&text, config);
                    write_audit_log(
                        &config.audit_log_path,
                        name,
                        &arg_keys,
                        true,
                        started.elapsed().as_millis(),
                    );
                    json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{ "type": "text", "text": safe_text }],
                            "isError": false
                        }
                    })
                }
                Err(err_text) => {
                    let safe_err = redact_secrets(&err_text, config);
                    write_audit_log(
                        &config.audit_log_path,
                        name,
                        &arg_keys,
                        false,
                        started.elapsed().as_millis(),
                    );
                    json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{ "type": "text", "text": safe_err }],
                            "isError": true
                        }
                    })
                }
            }
        }
        _ => {
            let msg = redact_known_secrets(&format!("Method not found: {method}"), config);
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": { "code": -32601, "message": msg }
            })
        }
    };

    Some(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dsh_jobs::DANGER_FULL_ACCESS_DISABLED_ERROR;

    fn test_cfg() -> Config {
        Config {
            token: "tok-super-secret-value".to_string(),
            ..Config::test_default()
        }
    }

    #[test]
    fn test_initialize_and_tools_list() {
        let cfg = test_cfg();
        match handle_payload(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
            &cfg,
        ) {
            McpOutcome::Json(v) => {
                assert_eq!(v["result"]["protocolVersion"], "2025-03-26");
                assert_eq!(v["result"]["serverInfo"]["name"], "pc-bridge-mcp");
            }
            McpOutcome::AcceptedEmpty => panic!("expected json"),
        }

        // Unsupported version falls back to default.
        match handle_payload(
            r#"{"jsonrpc":"2.0","id":10,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#,
            &cfg,
        ) {
            McpOutcome::Json(v) => {
                assert_eq!(v["result"]["protocolVersion"], DEFAULT_PROTOCOL_VERSION);
            }
            McpOutcome::AcceptedEmpty => panic!("expected json"),
        }

        match handle_payload(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#, &cfg) {
            McpOutcome::Json(v) => {
                let tools = v["result"]["tools"].as_array().unwrap();
                assert_eq!(tools.len(), 16);
            }
            McpOutcome::AcceptedEmpty => panic!("expected json"),
        }
    }

    #[test]
    fn test_notification_returns_202() {
        let cfg = test_cfg();
        assert!(matches!(
            handle_payload(
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                &cfg
            ),
            McpOutcome::AcceptedEmpty
        ));
    }

    #[test]
    fn test_disallowed_tool_rejected() {
        let cfg = test_cfg();
        for tool in [
            "phone.open_url",
            "pc.dsh_run_start",
            "pc.dsh_run_status",
            "pc.dsh_run_cancel",
            "pc.trigger_sync_unit",
            "hub.log_event",
        ] {
            let payload = json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": tool, "arguments": {} }
            })
            .to_string();
            match handle_payload(&payload, &cfg) {
                McpOutcome::Json(v) => {
                    assert_eq!(v["error"]["code"], -32601);
                    assert!(v["error"]["message"].as_str().unwrap().contains("Phase 1"));
                }
                McpOutcome::AcceptedEmpty => panic!("expected error json"),
            }
        }
    }

    #[test]
    fn test_parse_error_batch_and_invalid_params() {
        let cfg = test_cfg();
        match handle_payload("{not-json", &cfg) {
            McpOutcome::Json(v) => assert_eq!(v["error"]["code"], -32700),
            McpOutcome::AcceptedEmpty => panic!("expected parse error"),
        }
        match handle_payload("[]", &cfg) {
            McpOutcome::Json(v) => assert_eq!(v["error"]["code"], -32600),
            McpOutcome::AcceptedEmpty => panic!("expected invalid request"),
        }
        match handle_payload(
            r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"}]"#,
            &cfg,
        ) {
            McpOutcome::Json(Value::Array(arr)) => {
                assert_eq!(arr.len(), 1);
                assert_eq!(arr[0]["id"], 1);
            }
            _ => panic!("expected batch array"),
        }
        match handle_payload(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{}}"#,
            &cfg,
        ) {
            McpOutcome::Json(v) => assert_eq!(v["error"]["code"], -32602),
            McpOutcome::AcceptedEmpty => panic!("expected invalid params"),
        }
        match handle_payload(
            r#"{"jsonrpc":"2.0","id":5,"method":"unknown/method"}"#,
            &cfg,
        ) {
            McpOutcome::Json(v) => assert_eq!(v["error"]["code"], -32601),
            McpOutcome::AcceptedEmpty => panic!("expected method not found"),
        }
    }

    #[test]
    fn test_tool_error_redacts_secrets() {
        let cfg = test_cfg();
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "pc.read_file",
                "arguments": { "path": "/tmp/nonexistent-tok-super-secret-value.txt" }
            }
        })
        .to_string();
        match handle_payload(&payload, &cfg) {
            McpOutcome::Json(v) => {
                assert_eq!(v["result"]["isError"], true);
                let text = v["result"]["content"][0]["text"].as_str().unwrap();
                assert!(!text.contains("tok-super-secret-value"));
                assert!(text.contains("[REDACTED]"));
            }
            McpOutcome::AcceptedEmpty => panic!("expected json"),
        }
    }

    #[test]
    fn test_tools_list_wires_actions_and_danger_policy() {
        let cfg_safe = Config {
            allow_actions: true,
            allow_danger_full_access: false,
            ..test_cfg()
        };
        match handle_payload(
            r#"{"jsonrpc":"2.0","id":20,"method":"tools/list"}"#,
            &cfg_safe,
        ) {
            McpOutcome::Json(v) => {
                let tools = v["result"]["tools"].as_array().unwrap();
                assert_eq!(tools.len(), 27);
                assert!(tools.iter().any(|t| t["name"] == "pc.trigger_sync_unit"));
                let start_tool = tools
                    .iter()
                    .find(|t| t["name"] == "pc.dsh_run_start")
                    .expect("pc.dsh_run_start must be listed when allow_actions=true");
                let modes = start_tool["inputSchema"]["properties"]["permission_mode"]["enum"]
                    .as_array()
                    .unwrap();
                assert_eq!(modes, &vec![json!("read-only"), json!("workspace-write")]);
            }
            McpOutcome::AcceptedEmpty => panic!("expected json"),
        }

        let cfg_danger = Config {
            allow_actions: true,
            allow_danger_full_access: true,
            ..test_cfg()
        };
        match handle_payload(
            r#"{"jsonrpc":"2.0","id":21,"method":"tools/list"}"#,
            &cfg_danger,
        ) {
            McpOutcome::Json(v) => {
                let tools = v["result"]["tools"].as_array().unwrap();
                let start_tool = tools
                    .iter()
                    .find(|t| t["name"] == "pc.dsh_run_start")
                    .unwrap();
                let modes = start_tool["inputSchema"]["properties"]["permission_mode"]["enum"]
                    .as_array()
                    .unwrap();
                assert_eq!(
                    modes,
                    &vec![
                        json!("read-only"),
                        json!("workspace-write"),
                        json!("danger-full-access")
                    ]
                );
            }
            McpOutcome::AcceptedEmpty => panic!("expected json"),
        }
    }

    #[test]
    fn test_tools_call_wires_dsh_run_status_and_danger_rejection() {
        let cfg = Config {
            allow_actions: true,
            allow_danger_full_access: false,
            ..test_cfg()
        };

        let status_payload = json!({
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": { "name": "pc.dsh_run_status", "arguments": {} }
        })
        .to_string();
        match handle_payload(&status_payload, &cfg) {
            McpOutcome::Json(v) => {
                assert_eq!(v["result"]["isError"], false);
                let text = v["result"]["content"][0]["text"].as_str().unwrap();
                let parsed: Value = serde_json::from_str(text).unwrap();
                assert!(parsed["jobs"].is_array());
            }
            McpOutcome::AcceptedEmpty => panic!("expected json"),
        }

        let danger_payload = json!({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "pc.dsh_run_start",
                "arguments": { "prompt": "hello", "permission_mode": "danger-full-access" }
            }
        })
        .to_string();
        match handle_payload(&danger_payload, &cfg) {
            McpOutcome::Json(v) => {
                assert_eq!(v["result"]["isError"], true);
                let text = v["result"]["content"][0]["text"].as_str().unwrap();
                assert_eq!(text, DANGER_FULL_ACCESS_DISABLED_ERROR);
            }
            McpOutcome::AcceptedEmpty => panic!("expected json"),
        }
    }

    #[test]
    fn test_unknown_tool_returns_not_allowed_error() {
        let cfg = test_cfg();
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 40,
            "method": "tools/call",
            "params": { "name": "pc.nonexistent_tool", "arguments": {} }
        })
        .to_string();
        match handle_payload(&payload, &cfg) {
            McpOutcome::Json(v) => {
                assert_eq!(v["error"]["code"], -32601);
                assert_eq!(
                    v["error"]["message"],
                    "tool not allowed: pc.nonexistent_tool"
                );
            }
            McpOutcome::AcceptedEmpty => panic!("expected error json"),
        }
    }

    #[test]
    fn test_removed_opencode_tool_returns_migration_message() {
        let cfg = Config {
            allow_actions: true,
            ..test_cfg()
        };
        match handle_payload(
            r#"{"jsonrpc":"2.0","id":30,"method":"tools/call","params":{"name":"pc.opencode_run_start","arguments":{"prompt":"hi"}}}"#,
            &cfg,
        ) {
            McpOutcome::Json(v) => {
                assert_eq!(v["error"]["code"], -32601);
                let msg = v["error"]["message"].as_str().unwrap();
                assert!(msg.contains("removed in v0.2.0"), "msg={msg}");
                assert!(msg.contains("pc.dsh_run_start"), "msg={msg}");
            }
            McpOutcome::AcceptedEmpty => panic!("expected json"),
        }
    }

    #[test]
    fn test_tool_success_output_redacts_known_bridge_token() {
        let tmp_dir =
            std::env::temp_dir().join(format!("pc-bridge-mcp-redact-ok-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let file_path = tmp_dir.join("sample.txt");
        let secret_tok = "mcp-output-boundary-secret-token";
        std::fs::write(
            &file_path,
            format!("bridge={secret_tok} api_key=doc_example"),
        )
        .unwrap();

        let cfg = Config {
            token: secret_tok.to_string(),
            allowed_roots: vec![std::fs::canonicalize(&tmp_dir).unwrap()],
            ..test_cfg()
        };
        let req = json!({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "pc.read_file",
                "arguments": { "path": file_path.display().to_string() }
            }
        })
        .to_string();
        match handle_payload(&req, &cfg) {
            McpOutcome::Json(v) => {
                assert_eq!(v["result"]["isError"], false);
                let text = v["result"]["content"][0]["text"].as_str().unwrap();
                assert!(!text.contains(secret_tok), "leaked bridge token: {text}");
                assert!(text.contains("[REDACTED]"), "missing redaction: {text}");
                assert!(
                    text.contains("api_key=doc_example"),
                    "corrupted non-secret doc example: {text}"
                );
            }
            McpOutcome::AcceptedEmpty => panic!("expected json"),
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_oversized_batch_rejected() {
        let cfg = test_cfg();
        let items: Vec<Value> = (0..=MAX_BATCH_SIZE)
            .map(|i| json!({"jsonrpc": "2.0", "id": i, "method": "ping"}))
            .collect();
        let payload = Value::Array(items).to_string();
        match handle_payload(&payload, &cfg) {
            McpOutcome::Json(v) => {
                assert_eq!(v["error"]["code"], -32600);
                assert!(
                    v["error"]["message"]
                        .as_str()
                        .unwrap()
                        .contains("batch size")
                );
            }
            McpOutcome::AcceptedEmpty => panic!("expected invalid request error"),
        }
    }

    #[test]
    fn test_agy_tools_gated_by_allow_agy_auto() {
        let cfg_off = Config {
            allow_actions: true,
            allow_agy_auto: false,
            ..test_cfg()
        };
        match handle_payload(
            r#"{"jsonrpc":"2.0","id":50,"method":"tools/list"}"#,
            &cfg_off,
        ) {
            McpOutcome::Json(v) => {
                let tools = v["result"]["tools"].as_array().unwrap();
                assert!(!tools.iter().any(|t| t["name"] == "pc.agy_run_start"));
                assert!(!tools.iter().any(|t| t["name"] == "pc.agy_run_status"));
                assert!(!tools.iter().any(|t| t["name"] == "pc.agy_run_cancel"));
            }
            McpOutcome::AcceptedEmpty => panic!("expected json"),
        }
        let call_off = json!({
            "jsonrpc": "2.0",
            "id": 51,
            "method": "tools/call",
            "params": { "name": "pc.agy_run_start", "arguments": { "prompt": "hi" } }
        })
        .to_string();
        match handle_payload(&call_off, &cfg_off) {
            McpOutcome::Json(v) => {
                assert_eq!(v["error"]["code"], -32601);
                assert_eq!(
                    v["error"]["message"],
                    crate::dsh_jobs::AGY_AUTO_DISABLED_ERROR
                );
            }
            McpOutcome::AcceptedEmpty => panic!("expected json"),
        }

        let cfg_on = Config {
            allow_actions: true,
            allow_agy_auto: true,
            ..test_cfg()
        };
        match handle_payload(
            r#"{"jsonrpc":"2.0","id":52,"method":"tools/list"}"#,
            &cfg_on,
        ) {
            McpOutcome::Json(v) => {
                let tools = v["result"]["tools"].as_array().unwrap();
                assert_eq!(tools.len(), 30);
                assert!(tools.iter().any(|t| t["name"] == "pc.agy_run_start"));
                assert!(tools.iter().any(|t| t["name"] == "pc.agy_run_status"));
                assert!(tools.iter().any(|t| t["name"] == "pc.agy_run_cancel"));
            }
            McpOutcome::AcceptedEmpty => panic!("expected json"),
        }
    }

    #[test]
    fn test_tools_call_rejects_non_object_arguments_and_redacts_jsonrpc_errors() {
        let cfg = test_cfg();
        let bad_args = json!({
            "jsonrpc": "2.0",
            "id": 60,
            "method": "tools/call",
            "params": { "name": "pc.system_status", "arguments": "not-an-object" }
        })
        .to_string();
        match handle_payload(&bad_args, &cfg) {
            McpOutcome::Json(v) => {
                assert_eq!(v["error"]["code"], -32602);
                assert!(v["error"]["message"].as_str().unwrap().contains("object"));
            }
            McpOutcome::AcceptedEmpty => panic!("expected invalid params error"),
        }

        let leak_method = json!({
            "jsonrpc": "2.0",
            "id": 61,
            "method": format!("unknown/{}", cfg.token)
        })
        .to_string();
        match handle_payload(&leak_method, &cfg) {
            McpOutcome::Json(v) => {
                assert_eq!(v["error"]["code"], -32601);
                let msg = v["error"]["message"].as_str().unwrap();
                assert!(!msg.contains(&cfg.token), "leaked token: {msg}");
                assert!(msg.contains("[REDACTED]"));
            }
            McpOutcome::AcceptedEmpty => panic!("expected method not found error"),
        }
    }
}
