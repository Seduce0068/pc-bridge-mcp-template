use crate::security::{Config, redact_secrets, write_audit_log};
use crate::tools::{call_tool, tool_definitions};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::time::Instant;

const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";
const SUPPORTED_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];

pub enum McpOutcome {
    Json(Value),
    AcceptedEmpty,
}

pub fn handle_payload(body: &str, config: &Config) -> McpOutcome {
    let parsed: Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return McpOutcome::Json(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": format!("Parse error: {e}") }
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
            let tools = tool_definitions(config.allow_actions, config.allow_danger_full_access);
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
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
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

            let allowed_names: BTreeSet<String> =
                tool_definitions(config.allow_actions, config.allow_danger_full_access)
                    .into_iter()
                    .filter_map(|t| t.get("name").and_then(|v| v.as_str()).map(str::to_string))
                    .collect();

            let started = Instant::now();
            if !allowed_names.contains(name) {
                let is_action_tool = !config.allow_actions
                    && tool_definitions(true, config.allow_danger_full_access)
                        .iter()
                        .any(|t| t.get("name").and_then(|v| v.as_str()) == Some(name));
                let err_msg = if is_action_tool {
                    "action disabled (Phase 1)".to_string()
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
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32601, "message": err_msg }
                }));
            }

            match call_tool(name, &args, config) {
                Ok(text) => {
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
                            "content": [{ "type": "text", "text": text }],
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
        _ => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": { "code": -32601, "message": format!("Method not found: {method}") }
        }),
    };

    Some(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn test_cfg() -> Config {
        Config {
            bind: "127.0.0.1:8088".to_string(),
            token: "tok-super-secret-value".to_string(),
            allowed_roots: vec![PathBuf::from("/tmp")],
            allow_actions: false,
            allow_danger_full_access: false,
            max_concurrent_dsh_jobs: 10,
            adb_model: "TEST-MODEL".to_string(),
            ha_url: "http://127.0.0.1:8123".to_string(),
            ha_token_file: PathBuf::from("/nonexistent"),
            ntfy_topic: None,
            audit_log_path: PathBuf::from("/tmp/pc-bridge-mcp-test-audit.jsonl"),
            hub_root: PathBuf::from("/tmp/pc-bridge-mcp-test-hub"),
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
                assert_eq!(tools.len(), 12);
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
        for tool in ["phone.open_url", "pc.dsh_run_start", "hub.log_event"] {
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
}
