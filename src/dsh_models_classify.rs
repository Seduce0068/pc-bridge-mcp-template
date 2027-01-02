use super::{FailureCategory, FailureClassification};
use serde_json::{Map, Value};

/// Classify a DSH/provider failure from anchored error lines only.
///
/// Callers pass trusted provider/DSH stderr (never arbitrary job stdout), and
/// each line is matched only through anchored forms: `HTTP <status>` /
/// `status code: <status>` / `{"status":<status>}`, `dsh:`-prefixed lines, or
/// a provider error code at the start of the line. Raw stderr text and URLs
/// are never retained.
pub fn classify_dsh_failure(text: &str) -> Option<FailureClassification> {
    text.lines().find_map(classify_dsh_failure_line)
}

fn classify_dsh_failure_line(raw_line: &str) -> Option<FailureClassification> {
    let line = raw_line.trim();
    if line.is_empty() {
        return None;
    }
    let (rest, had_prefix) = strip_known_error_prefixes(line);
    let line_lower = line.to_ascii_lowercase();
    let rest_lower = rest.to_ascii_lowercase();

    let status = parse_anchored_status(rest).or_else(|| {
        if had_prefix {
            parse_status_token(&rest_lower)
        } else {
            None
        }
    });
    if let Some(status) = status
        && let Some(cls) = classification_from_status(status, &line_lower)
    {
        return Some(cls);
    }

    if let Some(value) = extract_json_object(rest)
        && let Some(cls) = classify_json_error(&value, &line_lower)
    {
        return Some(cls);
    }

    if is_leading_provider_code(&rest_lower)
        && let Some(cls) = classify_known_code_text(&rest_lower)
    {
        return Some(FailureClassification {
            category: cls.0,
            http_status: None,
            code: Some(cls.1),
        });
    }
    None
}

fn strip_known_error_prefixes(mut line: &str) -> (&str, bool) {
    let mut had_prefix = false;
    loop {
        let trimmed = line.trim_start();
        let lower = trimmed.to_ascii_lowercase();
        let prefix_len = ["dsh:", "error:", "fatal:", "warn:", "warning:"]
            .iter()
            .find(|prefix| lower.starts_with(**prefix))
            .map(|prefix| prefix.len());
        match prefix_len {
            Some(len) => {
                had_prefix = true;
                line = trimmed[len..].trim_start();
            }
            None => return (trimmed, had_prefix),
        }
    }
}

fn extract_json_object(text: &str) -> Option<Value> {
    let text = text.trim();
    if !text.starts_with('{') {
        return None;
    }
    let value: Value = serde_json::from_str(text).ok()?;
    value.is_object().then_some(value)
}

fn classify_json_error(value: &Value, line_lower: &str) -> Option<FailureClassification> {
    let obj = value.as_object()?;
    if let Some(status) = json_status(obj)
        && let Some(cls) = classification_from_status(status, line_lower)
    {
        return Some(cls);
    }
    let code = json_error_code(obj)?;
    let (category, static_code) = classify_known_code_text(&code)?;
    Some(FailureClassification {
        category,
        http_status: None,
        code: Some(static_code),
    })
}

fn parse_status_value(value: &Value) -> Option<u16> {
    let n = match value {
        Value::Number(num) => num.as_u64()?,
        Value::String(s) => s.trim().parse::<u64>().ok()?,
        _ => return None,
    };
    (100..=599).contains(&n).then_some(n as u16)
}

fn json_status(obj: &Map<String, Value>) -> Option<u16> {
    const KEYS: &[&str] = &[
        "status",
        "status_code",
        "statusCode",
        "http_status",
        "httpStatus",
    ];
    for key in KEYS {
        if let Some(status) = obj.get(*key).and_then(parse_status_value) {
            return Some(status);
        }
    }
    match obj.get("error") {
        Some(Value::Object(inner)) => KEYS
            .iter()
            .find_map(|key| inner.get(*key).and_then(parse_status_value)),
        Some(other) => parse_status_value(other),
        None => None,
    }
}

fn json_error_code(obj: &Map<String, Value>) -> Option<String> {
    fn pick(map: &Map<String, Value>) -> Option<String> {
        ["code", "error_code", "errorCode", "type", "reason"]
            .iter()
            .find_map(|key| map.get(*key).and_then(Value::as_str))
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
    }
    if let Some(code) = pick(obj) {
        return Some(code);
    }
    match obj.get("error") {
        Some(Value::Object(inner)) => pick(inner),
        Some(Value::String(err)) => {
            let code = err.trim().to_ascii_lowercase();
            (!code.is_empty()).then_some(code)
        }
        _ => None,
    }
}

fn parse_anchored_status(rest: &str) -> Option<u16> {
    let lower = rest.to_ascii_lowercase();
    let after = if let Some(after) = lower.strip_prefix("http/") {
        let ws = after.find(char::is_whitespace)?;
        after[ws..].trim_start()
    } else if let Some(after) = lower.strip_prefix("http ") {
        after.trim_start()
    } else {
        const PREFIXES: &[&str] = &[
            "status code:",
            "status code ",
            "status:",
            "status ",
            "code:",
            "code ",
            "quota:",
            "quota ",
            "error:",
            "error ",
            "http_status:",
            "http_status ",
            "httpstatus:",
            "httpstatus ",
        ];
        let after = PREFIXES
            .iter()
            .find_map(|prefix| lower.strip_prefix(prefix))?;
        after.trim_start()
    };
    parse_status_token(after)
}

fn parse_status_token(s: &str) -> Option<u16> {
    let bytes = s.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_digit()
        || !bytes[1].is_ascii_digit()
        || !bytes[2].is_ascii_digit()
    {
        return None;
    }
    if bytes
        .get(3)
        .is_some_and(|next| next.is_ascii_digit() || next.is_ascii_alphabetic())
    {
        return None;
    }
    let status: u16 = s[..3].parse().ok()?;
    (100..=599).contains(&status).then_some(status)
}

fn classification_from_status(status: u16, line_lower: &str) -> Option<FailureClassification> {
    match status {
        402 => Some(FailureClassification {
            category: FailureCategory::BillingRequired,
            http_status: Some(402),
            code: billing_code(line_lower),
        }),
        401 | 403 => Some(FailureClassification {
            category: FailureCategory::AuthError,
            http_status: Some(status),
            code: auth_code(line_lower, status),
        }),
        410 => Some(FailureClassification {
            category: FailureCategory::ModelUnavailable,
            http_status: Some(410),
            code: model_unavailable_code(line_lower),
        }),
        429 => Some(FailureClassification {
            category: FailureCategory::RateLimited,
            http_status: Some(429),
            code: Some("rate_limit"),
        }),
        _ => {
            let (category, code) = classify_known_code_text(line_lower)?;
            Some(FailureClassification {
                category,
                http_status: Some(status),
                code: Some(code),
            })
        }
    }
}

fn billing_code(line_lower: &str) -> Option<&'static str> {
    match (
        line_lower.contains("insufficient_balance"),
        line_lower.contains("first_recharge_required"),
    ) {
        (true, true) => Some("insufficient_balance/first_recharge_required"),
        (true, false) => Some("insufficient_balance"),
        (false, true) => Some("first_recharge_required"),
        (false, false)
            if line_lower.contains("payment_required")
                || line_lower.contains("payment required") =>
        {
            Some("payment_required")
        }
        _ => None,
    }
}

fn auth_code(line_lower: &str, status: u16) -> Option<&'static str> {
    if line_lower.contains("invalid_api_key") {
        Some("invalid_api_key")
    } else if line_lower.contains("authentication failed") {
        Some("authentication_failed")
    } else if status == 403 {
        Some("forbidden")
    } else {
        None
    }
}

fn model_unavailable_code(line_lower: &str) -> Option<&'static str> {
    if line_lower.contains("model_not_found") {
        Some("model_not_found")
    } else if line_lower.contains("deprecated") {
        Some("model_deprecated")
    } else if line_lower.contains("no such model") || line_lower.contains("no_such_model") {
        Some("no_such_model")
    } else {
        None
    }
}

const LEADING_PROVIDER_CODES: &[&str] = &[
    "insufficient_balance",
    "first_recharge_required",
    "payment_required",
    "payment required",
    "invalid_api_key",
    "authentication failed",
    "model_not_found",
    "model is deprecated",
    "model_deprecated",
    "no such model",
    "no_such_model",
    "too many requests",
    "rate limit",
    "rate_limit",
    "insufficient_quota",
    "quota exceeded",
    "quota exhausted",
    "out of quota",
    "usage limit",
    "credit balance",
];

fn is_leading_provider_code(rest_lower: &str) -> bool {
    LEADING_PROVIDER_CODES
        .iter()
        .any(|pattern| rest_lower.starts_with(pattern))
}

fn classify_known_code_text(lower: &str) -> Option<(FailureCategory, &'static str)> {
    if lower.contains("insufficient_balance") || lower.contains("first_recharge_required") {
        return Some((
            FailureCategory::BillingRequired,
            billing_code(lower).unwrap_or("insufficient_balance"),
        ));
    }
    if lower.contains("payment_required") || lower.contains("payment required") {
        return Some((FailureCategory::BillingRequired, "payment_required"));
    }
    if lower.contains("invalid_api_key") {
        return Some((FailureCategory::AuthError, "invalid_api_key"));
    }
    if lower.contains("authentication failed") {
        return Some((FailureCategory::AuthError, "authentication_failed"));
    }
    if lower.contains("model_not_found") {
        return Some((FailureCategory::ModelUnavailable, "model_not_found"));
    }
    if lower.contains("model is deprecated") || lower.contains("model_deprecated") {
        return Some((FailureCategory::ModelUnavailable, "model_deprecated"));
    }
    if lower.contains("no such model") || lower.contains("no_such_model") {
        return Some((FailureCategory::ModelUnavailable, "no_such_model"));
    }
    if lower.contains("rate limit")
        || lower.contains("rate_limit")
        || lower.contains("too many requests")
    {
        return Some((FailureCategory::RateLimited, "rate_limit"));
    }
    if lower.contains("insufficient_quota") {
        return Some((FailureCategory::QuotaExhausted, "insufficient_quota"));
    }
    if lower.contains("quota exceeded")
        || lower.contains("quota exhausted")
        || lower.contains("out of quota")
    {
        return Some((FailureCategory::QuotaExhausted, "quota_exceeded"));
    }
    if lower.contains("usage limit") {
        return Some((FailureCategory::QuotaExhausted, "usage_limit"));
    }
    if lower.contains("credit balance") {
        return Some((FailureCategory::QuotaExhausted, "credit_balance"));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{FailureCategory, FailureClassification, classify_dsh_failure};

    #[test]
    fn classifies_anchored_http_and_prefixed_statuses() {
        assert_eq!(
            classify_dsh_failure("dsh: 429 too many requests"),
            Some(FailureClassification {
                category: FailureCategory::RateLimited,
                http_status: Some(429),
                code: Some("rate_limit"),
            })
        );
        assert_eq!(
            classify_dsh_failure("error: status code: 401 unauthorized"),
            Some(FailureClassification {
                category: FailureCategory::AuthError,
                http_status: Some(401),
                code: None,
            })
        );
    }

    #[test]
    fn classifies_json_status_and_ignores_unanchored_noise() {
        assert_eq!(
            classify_dsh_failure(r#"{"error":{"message":"boom","type":"x"},"status":402}"#),
            Some(FailureClassification {
                category: FailureCategory::BillingRequired,
                http_status: Some(402),
                code: None,
            })
        );
        assert_eq!(
            classify_dsh_failure("random log mentioning 429 without anchor"),
            None
        );
        assert_eq!(classify_dsh_failure("   \n\t"), None);
    }

    #[test]
    fn classifies_leading_provider_codes_but_not_embedded_text() {
        assert_eq!(
            classify_dsh_failure("error: insufficient_quota: please top up"),
            Some(FailureClassification {
                category: FailureCategory::QuotaExhausted,
                http_status: None,
                code: Some("insufficient_quota"),
            })
        );
        assert_eq!(
            classify_dsh_failure("note: saw insufficient_quota in docs"),
            None
        );
    }
}
