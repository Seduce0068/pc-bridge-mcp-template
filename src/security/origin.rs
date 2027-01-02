#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalizedOrigin {
    pub scheme: &'static str,
    pub host: String,
    pub port: u16,
}

impl NormalizedOrigin {
    pub fn is_loopback(&self) -> bool {
        matches!(self.host.as_str(), "localhost" | "127.0.0.1" | "[::1]")
    }
}

const MAX_ORIGIN_LEN: usize = 512;

fn is_valid_origin_hostname(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    true
}

fn parse_origin_port(raw: &str) -> Option<u16> {
    if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = raw.parse::<u16>().ok()?;
    (port > 0).then_some(port)
}

/// Parses an HTTP `Origin` header (`http(s)://<host>[:<port>]`) into canonical
/// form (RFC 6454). Rejects `"null"`, paths, queries, fragments, userinfo,
/// wildcards, whitespace, non-ASCII/control bytes, and non-http(s) schemes.
pub fn parse_origin(raw: &str) -> Option<NormalizedOrigin> {
    if raw.is_empty()
        || raw.len() > MAX_ORIGIN_LEN
        || !raw.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return None;
    }
    let (scheme_raw, authority) = raw.split_once("://")?;
    let (scheme, default_port) = if scheme_raw.eq_ignore_ascii_case("http") {
        ("http", 80u16)
    } else if scheme_raw.eq_ignore_ascii_case("https") {
        ("https", 443u16)
    } else {
        return None;
    };
    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'))
    {
        return None;
    }

    let (host, port_opt) = if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']')?;
        let ipv6_str = &rest[..close];
        let ipv6: std::net::Ipv6Addr = ipv6_str.parse().ok()?;
        let after = &rest[close + 1..];
        let port = if after.is_empty() {
            None
        } else {
            let p = after.strip_prefix(':')?;
            Some(parse_origin_port(p)?)
        };
        (format!("[{ipv6}]"), port)
    } else {
        let (host_raw, port) = if let Some((h, p)) = authority.rsplit_once(':') {
            if h.contains(':') {
                return None;
            }
            (h, Some(parse_origin_port(p)?))
        } else {
            (authority, None)
        };
        if !is_valid_origin_hostname(host_raw) {
            return None;
        }
        (host_raw.to_ascii_lowercase(), port)
    };

    Some(NormalizedOrigin {
        scheme,
        host,
        port: port_opt.unwrap_or(default_port),
    })
}

/// Parses `PC_BRIDGE_ALLOWED_ORIGINS` (comma-separated origins).
///
/// - `None` (env unset): returns `None`, which enables the default loopback-only
///   origin allowlist (`http(s)://(localhost|127.0.0.1|[::1])[:port]`).
/// - `Some(raw)` (env explicitly set, including `""`): parses valid entries into
///   `Some(list)` and fails closed if empty or all entries are invalid.
pub fn parse_allowed_origins(raw: Option<&str>) -> Option<Vec<NormalizedOrigin>> {
    let raw = raw?;
    let mut list = Vec::new();
    for item in raw.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(origin) = parse_origin(trimmed) else {
            eprintln!("WARN: ignoring invalid PC_BRIDGE_ALLOWED_ORIGINS entry");
            continue;
        };
        if !list.contains(&origin) {
            list.push(origin);
        }
    }
    Some(list)
}

pub fn is_origin_allowed(origin: &str, allowed_origins: Option<&[NormalizedOrigin]>) -> bool {
    let Some(parsed) = parse_origin(origin) else {
        return false;
    };
    match allowed_origins {
        None => parsed.is_loopback(),
        Some(list) => list.iter().any(|allowed| allowed == &parsed),
    }
}
