use super::headers::{
    HEADER_MISMATCH_CODE, MAX_MCP_HEADER_VALUE_LEN, SchemaParamHeader,
    UNSUPPORTED_PROTOCOL_VERSION_CODE, decode_mcp_header_value, extract_schema_param_headers,
    is_modern_protocol_version, validate_param_headers_against_args,
};
use super::*;
use crate::dsh_jobs::DANGER_FULL_ACCESS_DISABLED_ERROR;
use serde_json::Map;
use std::collections::BTreeMap;

fn test_cfg() -> Config {
    Config {
        token: "tok-super-secret-value".to_string(),
        ..Config::test_default()
    }
}

fn modern_meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": MODERN_PROTOCOL_VERSION,
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {
            "name": "test-client",
            "version": "1.0"
        }
    })
}

fn modern_request(id: Value, method: &str, extra_params: Value) -> String {
    let mut params = match extra_params {
        Value::Object(map) => map,
        Value::Null => Map::new(),
        _ => panic!("modern_request params must be an object"),
    };
    params.insert("_meta".to_string(), modern_meta());
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": Value::Object(params)
    })
    .to_string()
}

fn modern_headers<'a>(method: &'a str, name: Option<&'a str>) -> HttpMcpHeaders<'a> {
    HttpMcpHeaders {
        protocol_version: Some(MODERN_PROTOCOL_VERSION),
        method: Some(method),
        name,
        param_headers: Vec::new(),
        duplicate_routing_header: None,
    }
}

fn response_json(resp: McpHttpResponse) -> Value {
    match resp.outcome {
        McpOutcome::Json(v) => v,
        McpOutcome::AcceptedEmpty => panic!("expected JSON response"),
    }
}

fn assert_header_error(resp: McpHttpResponse, status: u16, code: i64) -> Value {
    assert_eq!(resp.status, status);
    assert_eq!(resp.era, ProtocolEra::Modern20260728);
    match resp.outcome {
        McpOutcome::Json(v) => {
            assert_eq!(v["jsonrpc"], "2.0");
            assert_eq!(v["error"]["code"], code);
            v
        }
        McpOutcome::AcceptedEmpty => panic!("expected JSON error response"),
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

#[test]
fn test_modern_discover_tools_list_and_tools_call_shapes() {
    let cfg = Config {
        allow_actions: true,
        ..test_cfg()
    };

    let body = modern_request(json!(1), "server/discover", json!({}));
    let headers = modern_headers("server/discover", None);
    let resp = handle_http_payload(&body, &headers, &cfg);
    assert_eq!(resp.status, 200);
    assert_eq!(resp.era, ProtocolEra::Modern20260728);
    let v = response_json(resp);
    let result = &v["result"];
    assert_eq!(result["resultType"], "complete");
    assert_eq!(result["protocolVersion"], MODERN_PROTOCOL_VERSION);
    assert_eq!(
        result["supportedVersions"].as_array().unwrap(),
        &SUPPORTED_VERSIONS
            .iter()
            .map(|version| json!(version))
            .collect::<Vec<_>>()
    );
    assert_eq!(result["capabilities"]["tools"]["listChanged"], false);
    assert_eq!(result["ttlMs"], DISCOVER_TTL_MS);
    assert_eq!(result["cacheScope"], CACHE_SCOPE_PRIVATE);
    assert_eq!(
        result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "pc-bridge-mcp"
    );

    let body = modern_request(json!(2), "tools/list", json!({}));
    let headers = modern_headers("tools/list", None);
    let resp = handle_http_payload(&body, &headers, &cfg);
    assert_eq!(resp.status, 200);
    assert_eq!(resp.era, ProtocolEra::Modern20260728);
    let v = response_json(resp);
    let result = &v["result"];
    assert_eq!(result["resultType"], "complete");
    assert_eq!(result["ttlMs"], TOOLS_LIST_TTL_MS);
    assert_eq!(result["cacheScope"], CACHE_SCOPE_PRIVATE);
    assert_eq!(
        result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "pc-bridge-mcp"
    );
    assert_eq!(result["tools"].as_array().unwrap().len(), 27);

    let body = modern_request(
        json!(3),
        "tools/call",
        json!({"name": "pc.dsh_run_status", "arguments": {}}),
    );
    let headers = modern_headers("tools/call", Some("pc.dsh_run_status"));
    let resp = handle_http_payload(&body, &headers, &cfg);
    assert_eq!(resp.status, 200);
    assert_eq!(resp.era, ProtocolEra::Modern20260728);
    let v = response_json(resp);
    let result = &v["result"];
    assert_eq!(result["resultType"], "complete");
    assert_eq!(result["isError"], false);
    assert_eq!(
        result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "pc-bridge-mcp"
    );
    let text = result["content"][0]["text"].as_str().unwrap();
    let parsed: Value = serde_json::from_str(text).unwrap();
    assert!(parsed["jobs"].is_array());

    let legacy_call = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": { "name": "pc.dsh_run_status", "arguments": {} }
    })
    .to_string();
    match handle_payload(&legacy_call, &cfg) {
        McpOutcome::Json(v) => {
            assert!(v["result"].get("resultType").is_none());
            assert!(v["result"].get("_meta").is_none());
            assert_eq!(v["result"]["isError"], false);
        }
        McpOutcome::AcceptedEmpty => panic!("expected legacy tool result"),
    }
    match handle_payload(r#"{"jsonrpc":"2.0","id":5,"method":"tools/list"}"#, &cfg) {
        McpOutcome::Json(v) => {
            assert!(v["result"].get("resultType").is_none());
            assert!(v["result"].get("ttlMs").is_none());
            assert!(v["result"].get("cacheScope").is_none());
        }
        McpOutcome::AcceptedEmpty => panic!("expected legacy tools/list result"),
    }

    let legacy_discover = r#"{"jsonrpc":"2.0","id":6,"method":"server/discover"}"#;
    let resp = handle_http_payload(legacy_discover, &HttpMcpHeaders::default(), &cfg);
    assert_eq!(resp.status, 200);
    assert_eq!(resp.era, ProtocolEra::Modern20260728);
    let v = response_json(resp);
    assert_eq!(v["result"]["protocolVersion"], MODERN_PROTOCOL_VERSION);
}

#[test]
fn test_modern_header_validation_mismatches_return_32020() {
    let cfg = test_cfg();

    let discover_body = modern_request(json!(1), "server/discover", json!({}));
    let headers = HttpMcpHeaders {
        method: Some("server/discover"),
        ..HttpMcpHeaders::default()
    };
    assert_header_error(
        handle_http_payload(&discover_body, &headers, &cfg),
        400,
        HEADER_MISMATCH_CODE,
    );

    let tools_list_body = modern_request(json!(2), "tools/list", json!({}));
    let headers = HttpMcpHeaders {
        protocol_version: Some(MODERN_PROTOCOL_VERSION),
        ..HttpMcpHeaders::default()
    };
    assert_header_error(
        handle_http_payload(&tools_list_body, &headers, &cfg),
        400,
        HEADER_MISMATCH_CODE,
    );

    let headers = modern_headers("tools/call", None);
    assert_header_error(
        handle_http_payload(&tools_list_body, &headers, &cfg),
        400,
        HEADER_MISMATCH_CODE,
    );

    let headers = HttpMcpHeaders {
        protocol_version: Some("2025-06-18"),
        method: Some("tools/list"),
        ..HttpMcpHeaders::default()
    };
    let mismatch = assert_header_error(
        handle_http_payload(&tools_list_body, &headers, &cfg),
        400,
        HEADER_MISMATCH_CODE,
    );
    assert!(
        mismatch["error"]["message"]
            .as_str()
            .unwrap()
            .contains("protocolVersion")
    );

    let tools_call_body = modern_request(
        json!(3),
        "tools/call",
        json!({"name": "pc.dsh_run_status", "arguments": {}}),
    );
    let headers = modern_headers("tools/call", None);
    let missing_name = assert_header_error(
        handle_http_payload(&tools_call_body, &headers, &cfg),
        400,
        HEADER_MISMATCH_CODE,
    );
    assert!(
        missing_name["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Mcp-Name")
    );

    let headers = modern_headers("tools/call", Some("pc.other_tool"));
    assert_header_error(
        handle_http_payload(&tools_call_body, &headers, &cfg),
        400,
        HEADER_MISMATCH_CODE,
    );

    let headers = HttpMcpHeaders {
        protocol_version: Some(MODERN_PROTOCOL_VERSION),
        method: Some("tools/list"),
        duplicate_routing_header: Some("mcp-method"),
        ..HttpMcpHeaders::default()
    };
    let duplicate = assert_header_error(
        handle_http_payload(&tools_list_body, &headers, &cfg),
        400,
        HEADER_MISMATCH_CODE,
    );
    assert!(
        duplicate["error"]["message"]
            .as_str()
            .unwrap()
            .contains("duplicate")
    );

    let param_body = modern_request(
        json!(4),
        "tools/call",
        json!({
            "name": "pc.read_file",
            "arguments": {
                "path": "/tmp/pc-bridge-mcp-nonexistent-param-test-9f3a.txt"
            }
        }),
    );
    let mut headers = modern_headers("tools/call", Some("pc.read_file"));
    headers.param_headers = vec![("path", "/tmp/pc-bridge-mcp-other-param-test.txt")];
    let mismatch = assert_header_error(
        handle_http_payload(&param_body, &headers, &cfg),
        400,
        HEADER_MISMATCH_CODE,
    );
    assert!(
        mismatch["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Mcp-Param-path")
    );

    let mut headers = modern_headers("tools/call", Some("pc.read_file"));
    headers.param_headers = vec![("path", "=?base64?!!!!?=")];
    assert_header_error(
        handle_http_payload(&param_body, &headers, &cfg),
        400,
        HEADER_MISMATCH_CODE,
    );

    let mut headers = modern_headers("tools/call", Some("pc.read_file"));
    headers.param_headers = vec![("path", "/tmp/pc-bridge-mcp-nonexistent-param-test-9f3a.txt")];
    let resp = handle_http_payload(&param_body, &headers, &cfg);
    assert_eq!(resp.status, 200);
    assert_eq!(resp.era, ProtocolEra::Modern20260728);
    let v = response_json(resp);
    assert_eq!(v["result"]["resultType"], "complete");
    assert_eq!(v["result"]["isError"], true);

    let headers = HttpMcpHeaders {
        protocol_version: Some(""),
        method: Some("tools/list"),
        ..HttpMcpHeaders::default()
    };
    assert_header_error(
        handle_http_payload(&tools_list_body, &headers, &cfg),
        400,
        HEADER_MISMATCH_CODE,
    );

    let headers = HttpMcpHeaders {
        protocol_version: Some("2026-07-29"),
        method: Some("tools/list"),
        ..HttpMcpHeaders::default()
    };
    let unsupported = assert_header_error(
        handle_http_payload(&tools_list_body, &headers, &cfg),
        400,
        UNSUPPORTED_PROTOCOL_VERSION_CODE,
    );
    assert_eq!(
        unsupported["error"]["data"]["supported"]
            .as_array()
            .unwrap()
            .len(),
        SUPPORTED_VERSIONS.len()
    );
}

#[test]
fn test_modern_method_routing_and_errors() {
    let cfg = test_cfg();

    let headers = modern_headers("unknown/method", None);
    let body = modern_request(json!(1), "unknown/method", json!(null));
    let resp = handle_http_payload(&body, &headers, &cfg);
    assert_eq!(resp.status, 404);
    assert_eq!(resp.era, ProtocolEra::Modern20260728);
    let v = response_json(resp);
    assert_eq!(v["error"]["code"], -32601);

    let headers = modern_headers("initialize", None);
    let body = modern_request(
        json!(2),
        "initialize",
        json!({"protocolVersion": "2025-06-18"}),
    );
    let resp = handle_http_payload(&body, &headers, &cfg);
    assert_eq!(resp.status, 404);
    assert_eq!(resp.era, ProtocolEra::Modern20260728);
    let v = response_json(resp);
    assert_eq!(v["error"]["code"], -32601);
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("legacy-only")
    );

    let headers = modern_headers("ping", None);
    let body = modern_request(json!(3), "ping", json!(null));
    let resp = handle_http_payload(&body, &headers, &cfg);
    assert_eq!(resp.status, 404);
    let v = response_json(resp);
    assert_eq!(v["error"]["code"], -32601);

    let body = format!("[{}]", modern_request(json!(1), "tools/list", json!({})));
    let headers = modern_headers("tools/list", None);
    assert_header_error(
        handle_http_payload(&body, &headers, &cfg),
        400,
        HEADER_MISMATCH_CODE,
    );

    let headers = modern_headers("tools/list", None);
    let body = modern_request(json!(1.5), "tools/list", json!({}));
    let resp = handle_http_payload(&body, &headers, &cfg);
    assert_eq!(resp.status, 400);
    assert_eq!(resp.era, ProtocolEra::Modern20260728);
    let v = response_json(resp);
    assert_eq!(v["error"]["code"], -32600);

    let headers = modern_headers("tools/list", None);
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":"bad"}"#;
    let resp = handle_http_payload(body, &headers, &cfg);
    assert_eq!(resp.status, 400);
    let v = response_json(resp);
    assert_eq!(v["error"]["code"], -32602);
    assert!(v["error"]["message"].as_str().unwrap().contains("params"));

    let headers = modern_headers("tools/list", None);
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":"bad"}}"#;
    let resp = handle_http_payload(body, &headers, &cfg);
    assert_eq!(resp.status, 400);
    let v = response_json(resp);
    assert_eq!(v["error"]["code"], -32602);
    assert!(v["error"]["message"].as_str().unwrap().contains("_meta"));

    let headers = modern_headers("tools/list", None);
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": MODERN_PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities": "bad"
            }
        }
    })
    .to_string();
    let resp = handle_http_payload(&body, &headers, &cfg);
    assert_eq!(resp.status, 400);
    let v = response_json(resp);
    assert_eq!(v["error"]["code"], -32602);
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("clientCapabilities")
    );

    let headers = modern_headers("notifications/initialized", None);
    let body = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
        "params": { "_meta": modern_meta() }
    })
    .to_string();
    let resp = handle_http_payload(&body, &headers, &cfg);
    assert_eq!(resp.status, 202);
    assert_eq!(resp.era, ProtocolEra::Modern20260728);
    assert!(matches!(resp.outcome, McpOutcome::AcceptedEmpty));

    let headers = HttpMcpHeaders::default();
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"unknown/method"}"#;
    let resp = handle_http_payload(body, &headers, &cfg);
    assert_eq!(resp.status, 200);
    assert_eq!(resp.era, ProtocolEra::Legacy);
    let v = response_json(resp);
    assert_eq!(v["error"]["code"], -32601);
}

#[test]
fn test_protocol_version_and_header_value_helpers() {
    assert!(is_modern_protocol_version("2026-07-28"));
    assert!(is_modern_protocol_version("2026-07-29"));
    assert!(is_modern_protocol_version("2027-01-01"));
    assert!(!is_modern_protocol_version("2026-07-27"));
    assert!(!is_modern_protocol_version("2025-11-25"));
    assert!(!is_modern_protocol_version("2026-7-28"));
    assert!(!is_modern_protocol_version("2026-07-28x"));
    assert_eq!(SUPPORTED_VERSIONS[0], MODERN_PROTOCOL_VERSION);
    assert!(SUPPORTED_LEGACY_VERSIONS.contains(&"2025-11-25"));
    assert!(SUPPORTED_LEGACY_VERSIONS.contains(&"2025-06-18"));

    assert_eq!(decode_mcp_header_value("plain").unwrap(), "plain");
    assert_eq!(
        decode_mcp_header_value("=?base64?SGVsbG8=?=").unwrap(),
        "Hello"
    );
    assert!(decode_mcp_header_value("=?base64?!!!!?=").is_err());
    assert!(decode_mcp_header_value("=?base64?SGVsbG8?=").is_err());
    assert!(decode_mcp_header_value(&"a".repeat(MAX_MCP_HEADER_VALUE_LEN + 1)).is_err());
    assert!(decode_mcp_header_value("=\u{7f}").is_err());
}

#[test]
fn test_extract_schema_param_headers_and_validate_params() {
    let schema = json!({
        "type": "object",
        "properties": {
            "path": {"type": "string", "x-mcp-header": "Path"},
            "count": {"type": "integer", "x-mcp-header": "Count"},
            "flag": {"type": "boolean", "x-mcp-header": "Flag"},
            "nested": {
                "type": "object",
                "properties": {
                    "inner": {"type": "string", "x-mcp-header": "Inner"}
                }
            },
            "items": {"type": "array", "x-mcp-header": "IgnoredArray"},
            "bad": {"type": "string", "x-mcp-header": "bad name"}
        }
    });
    let specs = extract_schema_param_headers(&schema);
    assert_eq!(specs.len(), 4);
    let by_header: BTreeMap<&str, &SchemaParamHeader> = specs
        .iter()
        .map(|spec| (spec.header_lower.as_str(), spec))
        .collect();
    assert_eq!(by_header["path"].prop_type, "string");
    assert_eq!(by_header["count"].prop_type, "integer");
    assert_eq!(by_header["flag"].prop_type, "boolean");
    assert_eq!(by_header["inner"].path, vec!["nested", "inner"]);
    assert!(!by_header.contains_key("ignoredarray"));
    assert!(!by_header.contains_key("bad name"));

    let args = json!({
        "path": "/tmp/a.txt",
        "count": 7,
        "flag": true,
        "nested": {"inner": "value"}
    });
    let args_map = args.as_object().unwrap();
    let decoded = BTreeMap::from([
        ("path".to_string(), "/tmp/a.txt".to_string()),
        ("count".to_string(), "7".to_string()),
        ("flag".to_string(), "true".to_string()),
        ("inner".to_string(), "value".to_string()),
    ]);
    assert!(validate_param_headers_against_args(&decoded, &specs, args_map, true).is_ok());

    let mut mismatch = decoded.clone();
    mismatch.insert("path".to_string(), "/tmp/b.txt".to_string());
    assert!(
        validate_param_headers_against_args(&mismatch, &specs, args_map, true)
            .unwrap_err()
            .contains("Mcp-Param-path")
    );

    let mut bad_int = decoded.clone();
    bad_int.insert("count".to_string(), "7.5".to_string());
    assert!(
        validate_param_headers_against_args(&bad_int, &specs, args_map, true)
            .unwrap_err()
            .contains("Mcp-Param-count")
    );

    let mut missing_required = decoded.clone();
    missing_required.remove("path");
    assert!(
        validate_param_headers_against_args(&missing_required, &specs, args_map, true)
            .unwrap_err()
            .contains("missing required Mcp-Param-path")
    );
    assert!(
        validate_param_headers_against_args(&missing_required, &specs, args_map, false).is_ok()
    );

    let mut unexpected = decoded.clone();
    unexpected.insert("unknown".to_string(), "x".to_string());
    assert!(
        validate_param_headers_against_args(&unexpected, &specs, args_map, true)
            .unwrap_err()
            .contains("no matching body argument")
    );

    let null_path = json!({"path": null, "count": 7, "flag": true, "nested": {"inner": "value"}});
    let null_map = null_path.as_object().unwrap();
    let mut null_decoded = decoded.clone();
    null_decoded.remove("path");
    assert!(validate_param_headers_against_args(&null_decoded, &specs, null_map, true).is_ok());
    assert!(
        validate_param_headers_against_args(&decoded, &specs, null_map, true)
            .unwrap_err()
            .contains("omitted/null")
    );
}
