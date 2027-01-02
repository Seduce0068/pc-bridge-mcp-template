mod headers;
#[cfg(test)]
mod tests;

pub use headers::{
    DEFAULT_LEGACY_PROTOCOL_VERSION, HttpMcpHeaders, MODERN_PROTOCOL_VERSION, ProtocolEra,
    SUPPORTED_LEGACY_VERSIONS, SUPPORTED_VERSIONS, is_modern_protocol_version,
};

use crate::security::{Config, redact_known_secrets, redact_secrets, write_audit_log};
use crate::tools::{call_tool, removed_tool_migration_message, tool_definitions};
#[cfg(test)]
use headers::read_meta_protocol_version;
use headers::{HeaderValidationError, validate_http_mcp_request};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::time::Instant;

const DEFAULT_PROTOCOL_VERSION: &str = DEFAULT_LEGACY_PROTOCOL_VERSION;
const MAX_BATCH_SIZE: usize = 32;
pub const DISCOVER_TTL_MS: u64 = 300_000;
pub const TOOLS_LIST_TTL_MS: u64 = 300_000;
pub const CACHE_SCOPE_PRIVATE: &str = "private";

pub enum McpOutcome {
    Json(Value),
    AcceptedEmpty,
}

pub struct McpHttpResponse {
    pub status: u16,
    pub era: ProtocolEra,
    pub outcome: McpOutcome,
}

fn server_info_value() -> Value {
    json!({
        "name": "pc-bridge-mcp",
        "version": env!("CARGO_PKG_VERSION")
    })
}

fn modern_response_meta() -> Value {
    json!({
        "io.modelcontextprotocol/serverInfo": server_info_value()
    })
}

fn discover_result_value() -> Value {
    json!({
        "resultType": "complete",
        "protocolVersion": MODERN_PROTOCOL_VERSION,
        "supportedVersions": SUPPORTED_VERSIONS,
        "capabilities": {
            "tools": { "listChanged": false }
        },
        "_meta": modern_response_meta(),
        "ttlMs": DISCOVER_TTL_MS,
        "cacheScope": CACHE_SCOPE_PRIVATE
    })
}

pub fn handle_http_payload(
    body: &str,
    headers: &HttpMcpHeaders<'_>,
    config: &Config,
) -> McpHttpResponse {
    let validated = match validate_http_mcp_request(body, headers, config) {
        Ok(v) => v,
        Err(HeaderValidationError::Response { status, era, body }) => {
            return McpHttpResponse {
                status,
                era,
                outcome: McpOutcome::Json(body),
            };
        }
    };

    dispatch_parsed(validated.parsed, validated.era, config)
}

#[cfg(test)]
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

    let era = match read_meta_protocol_version(&parsed).and_then(Value::as_str) {
        Some(ver) if is_modern_protocol_version(ver) => ProtocolEra::Modern20260728,
        _ => ProtocolEra::Legacy,
    };

    dispatch_parsed(parsed, era, config).outcome
}

fn dispatch_parsed(parsed: Value, era: ProtocolEra, config: &Config) -> McpHttpResponse {
    if let Value::Array(items) = parsed {
        if items.is_empty() {
            return McpHttpResponse {
                status: 200,
                era,
                outcome: McpOutcome::Json(json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32600, "message": "Invalid Request: empty batch" }
                })),
            };
        }
        if items.len() > MAX_BATCH_SIZE {
            return McpHttpResponse {
                status: 200,
                era,
                outcome: McpOutcome::Json(json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32600,
                        "message": format!("Invalid Request: batch size exceeds limit ({MAX_BATCH_SIZE})")
                    }
                })),
            };
        }
        let mut replies = Vec::new();
        for item in items {
            if let Some((_, resp)) = handle_single(item, era, config) {
                replies.push(resp);
            }
        }
        if replies.is_empty() {
            return McpHttpResponse {
                status: 202,
                era,
                outcome: McpOutcome::AcceptedEmpty,
            };
        }
        return McpHttpResponse {
            status: 200,
            era,
            outcome: McpOutcome::Json(Value::Array(replies)),
        };
    }

    let is_discover = parsed
        .as_object()
        .and_then(|o| o.get("method"))
        .and_then(Value::as_str)
        == Some("server/discover");
    let response_era = if is_discover {
        ProtocolEra::Modern20260728
    } else {
        era
    };

    match handle_single(parsed, era, config) {
        Some((status, resp)) => McpHttpResponse {
            status,
            era: response_era,
            outcome: McpOutcome::Json(resp),
        },
        None => McpHttpResponse {
            status: 202,
            era: response_era,
            outcome: McpOutcome::AcceptedEmpty,
        },
    }
}

fn is_valid_modern_id(id: &Value) -> bool {
    match id {
        Value::String(_) => true,
        Value::Number(n) => n.is_i64() || n.is_u64(),
        _ => false,
    }
}

fn handle_single(msg: Value, era: ProtocolEra, config: &Config) -> Option<(u16, Value)> {
    let modern = era == ProtocolEra::Modern20260728;
    let obj = match msg.as_object() {
        Some(o) => o,
        None => {
            return Some((
                if modern { 400 } else { 200 },
                json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32600, "message": "Invalid Request" }
                }),
            ));
        }
    };

    let id = obj.get("id").cloned();
    let method = match obj.get("method").and_then(|v| v.as_str()) {
        Some(m) => m,
        None => {
            return id.map(|req_id| {
                (
                    if modern { 400 } else { 200 },
                    json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32600, "message": "Invalid Request: missing method" }
                    }),
                )
            });
        }
    };

    // Notifications have no "id"
    let req_id = id?;
    if modern && !is_valid_modern_id(&req_id) {
        return Some((
            400,
            json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32600, "message": "Invalid Request: id must be a string or integer" }
            }),
        ));
    }

    let params = match obj.get("params") {
        None | Some(Value::Null) => json!({}),
        Some(v @ Value::Object(_)) => v.clone(),
        Some(_) if modern => {
            return Some((
                400,
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32602, "message": "Invalid params: params must be an object" }
                }),
            ));
        }
        Some(v) => v.clone(),
    };

    if modern && let Some(meta) = params.get("_meta") {
        let Some(meta_obj) = meta.as_object() else {
            return Some((
                400,
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32602, "message": "Invalid params: _meta must be an object" }
                }),
            ));
        };
        if let Some(caps) = meta_obj.get("io.modelcontextprotocol/clientCapabilities")
            && !caps.is_object()
        {
            return Some((
                400,
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32602, "message": "Invalid params: clientCapabilities must be an object" }
                }),
            ));
        }
    }

    let (status, resp) = match method {
        "server/discover" => (
            200,
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": discover_result_value()
            }),
        ),
        "initialize" if !modern => {
            let requested = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or(DEFAULT_PROTOCOL_VERSION);
            let version = if SUPPORTED_LEGACY_VERSIONS.contains(&requested) {
                requested
            } else {
                DEFAULT_PROTOCOL_VERSION
            };
            (
                200,
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": version,
                        "capabilities": {
                            "tools": { "listChanged": false }
                        },
                        "serverInfo": server_info_value()
                    }
                }),
            )
        }
        "initialize" => (
            404,
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32601,
                    "message": format!(
                        "Method not found: initialize is legacy-only; use server/discover (supported versions: {})",
                        SUPPORTED_VERSIONS.join(", ")
                    )
                }
            }),
        ),
        "ping" if !modern => (
            200,
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {}
            }),
        ),
        "tools/list" => {
            let tools = tool_definitions(config.tool_policy(), config);
            let result = if modern {
                json!({
                    "resultType": "complete",
                    "tools": tools,
                    "ttlMs": TOOLS_LIST_TTL_MS,
                    "cacheScope": CACHE_SCOPE_PRIVATE,
                    "_meta": modern_response_meta()
                })
            } else {
                json!({ "tools": tools })
            };
            (
                200,
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": result
                }),
            )
        }
        "tools/call" => {
            let name = match params.get("name").and_then(|v| v.as_str()) {
                Some(n) => n,
                None => {
                    return Some((
                        if modern { 400 } else { 200 },
                        json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": { "code": -32602, "message": "Invalid params: missing tool name" }
                        }),
                    ));
                }
            };
            let args = match params.get("arguments") {
                None | Some(Value::Null) => json!({}),
                Some(v @ Value::Object(_)) => v.clone(),
                Some(_) => {
                    return Some((
                        if modern { 400 } else { 200 },
                        json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": { "code": -32602, "message": "Invalid params: arguments must be an object" }
                        }),
                    ));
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
            let allowed_names: BTreeSet<String> = tool_definitions(policy, config)
                .into_iter()
                .filter_map(|t| t.get("name").and_then(|v| v.as_str()).map(str::to_string))
                .collect();

            let started = Instant::now();
            if !allowed_names.contains(name) {
                let is_action_tool = !policy.allow_actions
                    && tool_definitions(policy.with_actions_enabled(), config)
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
                return Some((
                    200,
                    json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32601, "message": safe_err_msg }
                    }),
                ));
            }

            let build_tool_result = |text: String, is_error: bool| -> Value {
                if modern {
                    json!({
                        "resultType": "complete",
                        "content": [{ "type": "text", "text": text }],
                        "isError": is_error,
                        "_meta": modern_response_meta()
                    })
                } else {
                    json!({
                        "content": [{ "type": "text", "text": text }],
                        "isError": is_error
                    })
                }
            };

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
                    (
                        200,
                        json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": build_tool_result(safe_text, false)
                        }),
                    )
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
                    (
                        200,
                        json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": build_tool_result(safe_err, true)
                        }),
                    )
                }
            }
        }
        _ => {
            let msg = redact_known_secrets(&format!("Method not found: {method}"), config);
            (
                if modern { 404 } else { 200 },
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32601, "message": msg }
                }),
            )
        }
    };

    Some((status, resp))
}
