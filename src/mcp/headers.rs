use crate::security::{Config, redact_known_secrets};
use crate::tools::tool_definitions;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

pub const MODERN_PROTOCOL_VERSION: &str = "2026-07-28";
pub const DEFAULT_LEGACY_PROTOCOL_VERSION: &str = "2025-03-26";
pub const SUPPORTED_LEGACY_VERSIONS: &[&str] =
    &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
pub const SUPPORTED_VERSIONS: &[&str] = &[
    MODERN_PROTOCOL_VERSION,
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];

pub const HEADER_MISMATCH_CODE: i64 = -32020;
pub const UNSUPPORTED_PROTOCOL_VERSION_CODE: i64 = -32022;
pub const MAX_MCP_PARAM_HEADERS: usize = 64;
pub const MAX_MCP_HEADER_VALUE_LEN: usize = 8192;

const BASE64_SENTINEL_PREFIX: &str = "=?base64?";
const BASE64_SENTINEL_SUFFIX: &str = "?=";
const MAX_SAFE_INT: i64 = (1i64 << 53) - 1;
const MIN_SAFE_INT: i64 = -MAX_SAFE_INT;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolEra {
    Legacy,
    Modern20260728,
}

#[derive(Debug, Default)]
pub struct HttpMcpHeaders<'a> {
    pub protocol_version: Option<&'a str>,
    pub method: Option<&'a str>,
    pub name: Option<&'a str>,
    /// Pairs of `(lowercase_suffix_after_mcp_param_dash, raw_header_value)`.
    pub param_headers: Vec<(&'a str, &'a str)>,
    pub duplicate_routing_header: Option<&'a str>,
}

pub enum HeaderValidationError {
    Response {
        status: u16,
        era: ProtocolEra,
        body: Value,
    },
}

pub struct ValidatedHttpRequest {
    pub parsed: Value,
    pub era: ProtocolEra,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SchemaParamHeader {
    pub header_lower: String,
    pub path: Vec<String>,
    pub prop_type: String,
}

pub fn is_modern_protocol_version(version: &str) -> bool {
    let bytes = version.as_bytes();
    bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[8..10].iter().all(u8::is_ascii_digit)
        && version >= MODERN_PROTOCOL_VERSION
}

pub(crate) fn is_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

pub(crate) fn is_plain_header_value(s: &str) -> bool {
    s.bytes().all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
}

fn base64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub(crate) fn decode_standard_base64(input: &str) -> Result<Vec<u8>, &'static str> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length");
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let chunks = bytes.as_chunks::<4>().0;
    let last_chunk_idx = chunks.len() - 1;
    for (chunk_idx, chunk) in chunks.iter().enumerate() {
        let is_last = chunk_idx == last_chunk_idx;
        let Some(v0) = base64_val(chunk[0]) else {
            return Err("invalid base64 character");
        };
        let Some(v1) = base64_val(chunk[1]) else {
            return Err("invalid base64 character");
        };
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err("invalid base64 padding");
            }
            if (v1 & 0x0f) != 0 {
                return Err("non-canonical base64 padding bits");
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err("invalid base64 padding");
            }
            let Some(v2) = base64_val(chunk[2]) else {
                return Err("invalid base64 character");
            };
            if (v2 & 0x03) != 0 {
                return Err("non-canonical base64 padding bits");
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push(((v1 & 0x0f) << 4) | (v2 >> 2));
        } else {
            let Some(v2) = base64_val(chunk[2]) else {
                return Err("invalid base64 character");
            };
            let Some(v3) = base64_val(chunk[3]) else {
                return Err("invalid base64 character");
            };
            out.push((v0 << 2) | (v1 >> 4));
            out.push(((v1 & 0x0f) << 4) | (v2 >> 2));
            out.push(((v2 & 0x03) << 6) | v3);
        }
    }
    Ok(out)
}

pub(crate) fn decode_mcp_header_value(raw: &str) -> Result<String, &'static str> {
    if raw.len() > MAX_MCP_HEADER_VALUE_LEN || !is_plain_header_value(raw) {
        return Err("invalid header value characters or length");
    }
    if raw.starts_with(BASE64_SENTINEL_PREFIX) && raw.ends_with(BASE64_SENTINEL_SUFFIX) {
        if raw.len() < BASE64_SENTINEL_PREFIX.len() + BASE64_SENTINEL_SUFFIX.len() {
            return Err("malformed overlapping base64 sentinel");
        }
        let b64 = &raw[BASE64_SENTINEL_PREFIX.len()..raw.len() - BASE64_SENTINEL_SUFFIX.len()];
        let decoded_bytes = decode_standard_base64(b64)?;
        return String::from_utf8(decoded_bytes).map_err(|_| "invalid utf-8 in base64 sentinel");
    }
    Ok(raw.to_string())
}

fn expected_name_field(method: &str) -> Option<&'static str> {
    match method {
        "tools/call" | "prompts/get" => Some("name"),
        "resources/read" => Some("uri"),
        "tasks/get" | "tasks/update" | "tasks/cancel" => Some("taskId"),
        _ => None,
    }
}

pub(crate) fn read_meta_protocol_version(msg: &Value) -> Option<&Value> {
    msg.as_object()?
        .get("params")?
        .as_object()?
        .get("_meta")?
        .as_object()?
        .get("io.modelcontextprotocol/protocolVersion")
}

fn safe_req_id(parsed: Option<&Value>) -> Value {
    match parsed.and_then(|v| v.as_object()).and_then(|o| o.get("id")) {
        Some(v @ Value::String(_)) => v.clone(),
        Some(v @ Value::Number(_)) => v.clone(),
        _ => Value::Null,
    }
}

fn header_mismatch_response(
    id: Value,
    era: ProtocolEra,
    message: String,
    config: &Config,
) -> HeaderValidationError {
    let safe_msg = redact_known_secrets(&message, config);
    HeaderValidationError::Response {
        status: 400,
        era,
        body: json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": HEADER_MISMATCH_CODE,
                "message": safe_msg
            }
        }),
    }
}

fn unsupported_protocol_version_response(
    id: Value,
    era: ProtocolEra,
    requested: &str,
    config: &Config,
) -> HeaderValidationError {
    let safe_requested = redact_known_secrets(requested, config);
    HeaderValidationError::Response {
        status: 400,
        era,
        body: json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": UNSUPPORTED_PROTOCOL_VERSION_CODE,
                "message": "Unsupported protocol version",
                "data": {
                    "supported": SUPPORTED_VERSIONS,
                    "requested": safe_requested
                }
            }
        }),
    }
}

/// Extracts `x-mcp-header` annotations statically reachable via `properties` chains only
/// (per MCP 2026-07-28 Streamable HTTP §Custom Headers from Tool Parameters).
pub(crate) fn extract_schema_param_headers(input_schema: &Value) -> Vec<SchemaParamHeader> {
    let mut out = Vec::new();
    let mut seen = BTreeMap::new();
    let mut path = Vec::new();
    collect_schema_param_headers(input_schema, &mut path, &mut seen, &mut out);
    out
}

fn collect_schema_param_headers(
    schema: &Value,
    path: &mut Vec<String>,
    seen: &mut BTreeMap<String, ()>,
    out: &mut Vec<SchemaParamHeader>,
) {
    let Some(obj) = schema.as_object() else {
        return;
    };
    let Some(props) = obj.get("properties").and_then(Value::as_object) else {
        return;
    };
    for (prop_name, prop_schema) in props {
        let Some(prop_obj) = prop_schema.as_object() else {
            continue;
        };
        path.push(prop_name.clone());
        if let Some(hdr_name) = prop_obj.get("x-mcp-header").and_then(Value::as_str)
            && is_http_token(hdr_name)
            && let Some(prop_type) = prop_obj.get("type").and_then(Value::as_str)
            && matches!(prop_type, "string" | "integer" | "boolean")
        {
            let lower = hdr_name.to_ascii_lowercase();
            if seen.insert(lower.clone(), ()).is_none() {
                out.push(SchemaParamHeader {
                    header_lower: lower,
                    path: path.clone(),
                    prop_type: prop_type.to_string(),
                });
            }
        }
        if prop_obj.contains_key("properties") {
            collect_schema_param_headers(prop_schema, path, seen, out);
        }
        path.pop();
    }
}

fn json_number_to_safe_int(n: &serde_json::Number) -> Option<i64> {
    if let Some(i) = n.as_i64() {
        return (MIN_SAFE_INT..=MAX_SAFE_INT).contains(&i).then_some(i);
    }
    if let Some(u) = n.as_u64() {
        return (u <= MAX_SAFE_INT as u64).then_some(u as i64);
    }
    if let Some(f) = n.as_f64()
        && f.is_finite()
        && f.fract() == 0.0
        && f >= (MIN_SAFE_INT as f64)
        && f <= (MAX_SAFE_INT as f64)
    {
        return Some(f as i64);
    }
    None
}

fn parse_header_safe_int(raw: &str) -> Option<i64> {
    if raw.is_empty() {
        return None;
    }
    let (neg, unsigned) = match raw.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, raw),
    };
    let int_part = match unsigned.split_once('.') {
        Some((int_s, frac_s)) => {
            if frac_s.is_empty() || !frac_s.bytes().all(|b| b == b'0') {
                return None;
            }
            int_s
        }
        None => unsigned,
    };
    if int_part.is_empty()
        || !int_part.bytes().all(|b| b.is_ascii_digit())
        || (int_part.len() > 1 && int_part.starts_with('0'))
    {
        return None;
    }
    let mag = int_part.parse::<i64>().ok()?;
    let signed = if neg { mag.checked_neg()? } else { mag };
    (MIN_SAFE_INT..=MAX_SAFE_INT)
        .contains(&signed)
        .then_some(signed)
}

pub(crate) fn value_matches_param_header(
    body_val: &Value,
    decoded_header: &str,
    expected_type: Option<&str>,
) -> bool {
    match expected_type {
        Some("string") => body_val.as_str().is_some_and(|s| s == decoded_header),
        Some("boolean") => body_val
            .as_bool()
            .is_some_and(|b| decoded_header == if b { "true" } else { "false" }),
        Some("integer") => body_val
            .as_number()
            .and_then(json_number_to_safe_int)
            .zip(parse_header_safe_int(decoded_header))
            .is_some_and(|(a, b)| a == b),
        Some(_) => false,
        None => match body_val {
            Value::String(s) => s == decoded_header,
            Value::Bool(b) => decoded_header == if *b { "true" } else { "false" },
            Value::Number(n) => json_number_to_safe_int(n)
                .zip(parse_header_safe_int(decoded_header))
                .is_some_and(|(a, b)| a == b),
            _ => false,
        },
    }
}

fn lookup_path<'a>(args: &'a Map<String, Value>, path: &[String]) -> Option<&'a Value> {
    let (first, rest) = path.split_first()?;
    let mut current = args.get(first)?;
    for segment in rest {
        current = current.as_object()?.get(segment)?;
    }
    Some(current)
}

pub(crate) fn validate_param_headers_against_args(
    decoded_params: &BTreeMap<String, String>,
    schema_params: &[SchemaParamHeader],
    arguments: &Map<String, Value>,
    is_modern: bool,
) -> Result<(), String> {
    let mut matched_headers = BTreeMap::new();

    for spec in schema_params {
        let body_val = lookup_path(arguments, &spec.path).filter(|v| !v.is_null());
        match (body_val, decoded_params.get(&spec.header_lower)) {
            (Some(val), Some(hdr_val)) => {
                if !value_matches_param_header(val, hdr_val, Some(&spec.prop_type)) {
                    return Err(format!(
                        "Header mismatch: Mcp-Param-{} does not match body argument",
                        spec.header_lower
                    ));
                }
                matched_headers.insert(spec.header_lower.as_str(), ());
            }
            (Some(_), None) if is_modern => {
                return Err(format!(
                    "Header mismatch: missing required Mcp-Param-{} header",
                    spec.header_lower
                ));
            }
            (Some(_), None) => {}
            (None, Some(_)) => {
                return Err(format!(
                    "Header mismatch: unexpected Mcp-Param-{} header for omitted/null argument",
                    spec.header_lower
                ));
            }
            (None, None) => {}
        }
    }

    for (suffix_lower, hdr_val) in decoded_params {
        if matched_headers.contains_key(suffix_lower.as_str()) {
            continue;
        }
        let mut matches = arguments
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(suffix_lower));
        let Some((_, body_val)) = matches.next() else {
            return Err(format!(
                "Header mismatch: Mcp-Param-{suffix_lower} has no matching body argument"
            ));
        };
        if matches.next().is_some() {
            return Err(format!(
                "Header mismatch: Mcp-Param-{suffix_lower} is ambiguous against body arguments"
            ));
        }
        if !value_matches_param_header(body_val, hdr_val, None) {
            return Err(format!(
                "Header mismatch: Mcp-Param-{suffix_lower} does not match body argument"
            ));
        }
    }

    Ok(())
}

pub fn validate_http_mcp_request(
    body: &str,
    headers: &HttpMcpHeaders<'_>,
    config: &Config,
) -> Result<ValidatedHttpRequest, HeaderValidationError> {
    let header_is_modern = headers
        .protocol_version
        .is_some_and(is_modern_protocol_version);
    let has_routing_headers =
        headers.method.is_some() || headers.name.is_some() || !headers.param_headers.is_empty();

    if let Some(dup) = headers.duplicate_routing_header {
        let best_effort_id = serde_json::from_str::<Value>(body)
            .ok()
            .map(|v| safe_req_id(Some(&v)))
            .unwrap_or(Value::Null);
        let era = if header_is_modern {
            ProtocolEra::Modern20260728
        } else {
            ProtocolEra::Legacy
        };
        return Err(header_mismatch_response(
            best_effort_id,
            era,
            format!("Header mismatch: duplicate {dup} header"),
            config,
        ));
    }

    if body.trim().is_empty() && (header_is_modern || has_routing_headers) {
        let era = if header_is_modern {
            ProtocolEra::Modern20260728
        } else {
            ProtocolEra::Legacy
        };
        return Err(header_mismatch_response(
            Value::Null,
            era,
            "Header mismatch: MCP routing headers require a JSON-RPC body".to_string(),
            config,
        ));
    }

    let parsed: Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            let msg = redact_known_secrets(&format!("Parse error: {e}"), config);
            let (status, era) = if header_is_modern {
                (400, ProtocolEra::Modern20260728)
            } else {
                (200, ProtocolEra::Legacy)
            };
            return Err(HeaderValidationError::Response {
                status,
                era,
                body: json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": msg }
                }),
            });
        }
    };

    let req_id = safe_req_id(Some(&parsed));
    let (body_meta_proto_ver, body_is_modern) = match &parsed {
        Value::Array(items) => (
            None,
            items.iter().any(|item| {
                read_meta_protocol_version(item)
                    .and_then(Value::as_str)
                    .is_some_and(is_modern_protocol_version)
            }),
        ),
        _ => {
            let meta_ver = read_meta_protocol_version(&parsed);
            let modern = meta_ver
                .and_then(Value::as_str)
                .is_some_and(is_modern_protocol_version);
            (meta_ver, modern)
        }
    };

    let is_modern = header_is_modern || body_is_modern;
    let era = if is_modern {
        ProtocolEra::Modern20260728
    } else {
        ProtocolEra::Legacy
    };

    if let Some(proto_hdr) = headers.protocol_version
        && (proto_hdr.is_empty()
            || proto_hdr.len() > MAX_MCP_HEADER_VALUE_LEN
            || !is_plain_header_value(proto_hdr))
    {
        return Err(header_mismatch_response(
            req_id,
            era,
            "Header mismatch: invalid MCP-Protocol-Version header".to_string(),
            config,
        ));
    }

    if let Some(proto_hdr) = headers.protocol_version
        && !SUPPORTED_VERSIONS.contains(&proto_hdr)
    {
        return Err(unsupported_protocol_version_response(
            req_id, era, proto_hdr, config,
        ));
    }

    if headers.param_headers.len() > MAX_MCP_PARAM_HEADERS {
        return Err(header_mismatch_response(
            req_id,
            era,
            "Header mismatch: too many Mcp-Param-* headers".to_string(),
            config,
        ));
    }

    let mut decoded_params = BTreeMap::new();
    for (suffix, raw_val) in &headers.param_headers {
        if suffix.is_empty() || !is_http_token(suffix) {
            return Err(header_mismatch_response(
                req_id,
                era,
                "Header mismatch: invalid Mcp-Param-* header name".to_string(),
                config,
            ));
        }
        let decoded = decode_mcp_header_value(raw_val).map_err(|reason| {
            header_mismatch_response(
                req_id.clone(),
                era,
                format!("Header mismatch: invalid Mcp-Param-{suffix} value ({reason})"),
                config,
            )
        })?;
        let lower_suffix = suffix.to_ascii_lowercase();
        if decoded_params.insert(lower_suffix, decoded).is_some() {
            return Err(header_mismatch_response(
                req_id,
                era,
                format!("Header mismatch: duplicate Mcp-Param-{suffix} header"),
                config,
            ));
        }
    }

    if (is_modern || has_routing_headers) && !parsed.is_object() {
        return Err(header_mismatch_response(
            Value::Null,
            era,
            "Header mismatch: MCP routing headers require a single JSON-RPC object".to_string(),
            config,
        ));
    }

    if is_modern {
        let Some(proto_hdr) = headers.protocol_version else {
            return Err(header_mismatch_response(
                req_id,
                era,
                "Header mismatch: missing required MCP-Protocol-Version header".to_string(),
                config,
            ));
        };
        if let Some(meta_ver) = body_meta_proto_ver
            && meta_ver.as_str() != Some(proto_hdr)
        {
            return Err(header_mismatch_response(
                req_id,
                era,
                "Header mismatch: MCP-Protocol-Version header does not match body _meta protocolVersion"
                    .to_string(),
                config,
            ));
        }
        if headers.method.is_none() {
            return Err(header_mismatch_response(
                req_id,
                era,
                "Header mismatch: missing required Mcp-Method header".to_string(),
                config,
            ));
        }
        if let Some(body_method) = parsed.get("method").and_then(Value::as_str)
            && expected_name_field(body_method).is_some()
            && headers.name.is_none()
        {
            return Err(header_mismatch_response(
                req_id,
                era,
                format!("Header mismatch: missing required Mcp-Name header for {body_method}"),
                config,
            ));
        }
    } else if let (Some(proto_hdr), Some(meta_ver)) =
        (headers.protocol_version, body_meta_proto_ver)
        && meta_ver.as_str() != Some(proto_hdr)
    {
        return Err(header_mismatch_response(
            req_id,
            era,
            "Header mismatch: MCP-Protocol-Version header does not match body _meta protocolVersion"
                .to_string(),
            config,
        ));
    }

    if let Some(method_hdr) = headers.method {
        if method_hdr.is_empty()
            || method_hdr.len() > MAX_MCP_HEADER_VALUE_LEN
            || !is_plain_header_value(method_hdr)
        {
            return Err(header_mismatch_response(
                req_id,
                era,
                "Header mismatch: invalid Mcp-Method header value".to_string(),
                config,
            ));
        }
        if parsed.get("method").and_then(Value::as_str) != Some(method_hdr) {
            return Err(header_mismatch_response(
                req_id,
                era,
                "Header mismatch: Mcp-Method header does not match body method".to_string(),
                config,
            ));
        }
    }

    if let Some(name_hdr) = headers.name {
        let decoded_name = decode_mcp_header_value(name_hdr).map_err(|reason| {
            header_mismatch_response(
                req_id.clone(),
                era,
                format!("Header mismatch: invalid Mcp-Name header value ({reason})"),
                config,
            )
        })?;
        let Some(body_method) = parsed.get("method").and_then(Value::as_str) else {
            return Err(header_mismatch_response(
                req_id,
                era,
                "Header mismatch: unexpected Mcp-Name header without valid method".to_string(),
                config,
            ));
        };
        let Some(field) = expected_name_field(body_method) else {
            return Err(header_mismatch_response(
                req_id,
                era,
                "Header mismatch: unexpected Mcp-Name header for this method".to_string(),
                config,
            ));
        };
        let body_target = parsed
            .get("params")
            .and_then(Value::as_object)
            .and_then(|p| p.get(field))
            .and_then(Value::as_str);
        if body_target != Some(decoded_name.as_str()) {
            return Err(header_mismatch_response(
                req_id,
                era,
                "Header mismatch: Mcp-Name header does not match body target".to_string(),
                config,
            ));
        }
    }

    if let Some(obj) = parsed.as_object() {
        let body_method = obj.get("method").and_then(Value::as_str);
        if !decoded_params.is_empty() && body_method != Some("tools/call") {
            return Err(header_mismatch_response(
                req_id,
                era,
                "Header mismatch: unexpected Mcp-Param-* header for this method".to_string(),
                config,
            ));
        }
        if body_method == Some("tools/call") {
            let params_obj = obj.get("params").and_then(Value::as_object);
            let tool_name = params_obj
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str);
            let schema_params = tool_name
                .and_then(|name| {
                    tool_definitions(config.tool_policy(), config)
                        .into_iter()
                        .find(|t| t.get("name").and_then(Value::as_str) == Some(name))
                })
                .and_then(|t| t.get("inputSchema").cloned())
                .map(|schema| extract_schema_param_headers(&schema))
                .unwrap_or_default();

            if !decoded_params.is_empty() || (is_modern && !schema_params.is_empty()) {
                let empty_map = Map::new();
                let args_map = match params_obj.and_then(|p| p.get("arguments")) {
                    None | Some(Value::Null) => &empty_map,
                    Some(Value::Object(m)) => m,
                    Some(_) => {
                        return Err(header_mismatch_response(
                            req_id,
                            era,
                            "Header mismatch: Mcp-Param-* requires object arguments".to_string(),
                            config,
                        ));
                    }
                };
                if let Err(msg) = validate_param_headers_against_args(
                    &decoded_params,
                    &schema_params,
                    args_map,
                    is_modern,
                ) {
                    return Err(header_mismatch_response(req_id, era, msg, config));
                }
            }
        }
    }

    Ok(ValidatedHttpRequest { parsed, era })
}
