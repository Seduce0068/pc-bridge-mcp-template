use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_MAX_CONCURRENT_DSH_JOBS: usize = 10;
pub const MIN_MAX_CONCURRENT_DSH_JOBS: usize = 1;
pub const MAX_MAX_CONCURRENT_DSH_JOBS: usize = 32;

#[derive(Clone, Debug)]
pub struct Config {
    pub bind: String,
    pub token: String,
    pub allowed_roots: Vec<PathBuf>,
    pub allow_actions: bool,
    pub allow_danger_full_access: bool,
    pub max_concurrent_dsh_jobs: usize,
    pub adb_model: String,
    pub ha_url: String,
    pub ha_token_file: PathBuf,
    pub ntfy_topic: Option<String>,
    pub audit_log_path: PathBuf,
    pub hub_root: PathBuf,
}

pub fn parse_max_concurrent_dsh_jobs(raw: Option<&str>) -> Result<usize, String> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(DEFAULT_MAX_CONCURRENT_DSH_JOBS);
    };
    let parsed = raw.parse::<usize>().map_err(|_| {
        format!(
            "PC_BRIDGE_MAX_CONCURRENT_DSH_JOBS must be an integer between {MIN_MAX_CONCURRENT_DSH_JOBS} and {MAX_MAX_CONCURRENT_DSH_JOBS}"
        )
    })?;
    if !(MIN_MAX_CONCURRENT_DSH_JOBS..=MAX_MAX_CONCURRENT_DSH_JOBS).contains(&parsed) {
        return Err(format!(
            "PC_BRIDGE_MAX_CONCURRENT_DSH_JOBS must be between {MIN_MAX_CONCURRENT_DSH_JOBS} and {MAX_MAX_CONCURRENT_DSH_JOBS}"
        ));
    }
    Ok(parsed)
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let home = home_dir()?;
        let bind = env::var("PC_BRIDGE_BIND").unwrap_or_else(|_| "127.0.0.1:8088".to_string());

        let token = if let Ok(path) = env::var("PC_BRIDGE_TOKEN_FILE") {
            fs::read_to_string(&path)
                .map_err(|e| format!("failed to read PC_BRIDGE_TOKEN_FILE ({path}): {e}"))?
                .trim()
                .to_string()
        } else if let Ok(val) = env::var("PC_BRIDGE_TOKEN") {
            val.trim().to_string()
        } else {
            let default_path = home.join(".config/cloudflare/pc-bridge-token");
            fs::read_to_string(&default_path)
                .map_err(|e| {
                    format!(
                        "failed to read default token file ({}): {e}",
                        default_path.display()
                    )
                })?
                .trim()
                .to_string()
        };

        if token.is_empty() {
            return Err("bridge token must not be empty".to_string());
        }

        let raw_roots: Vec<PathBuf> = match env::var("PC_BRIDGE_ALLOWED_ROOTS") {
            Ok(val) if !val.trim().is_empty() => val
                .split(':')
                .filter(|s| !s.trim().is_empty())
                .map(|s| expand_tilde(s.trim(), &home))
                .collect(),
            _ => {
                return Err(
                    "PC_BRIDGE_ALLOWED_ROOTS must be set (colon-separated directory paths)"
                        .to_string(),
                );
            }
        };

        let mut allowed_roots = Vec::new();
        for root in raw_roots {
            if let Ok(canon) = fs::canonicalize(&root) {
                allowed_roots.push(canon);
            }
        }
        if allowed_roots.is_empty() {
            return Err("no existing allowed roots could be canonicalized".to_string());
        }

        let allow_actions = matches!(
            env::var("PC_BRIDGE_ALLOW_ACTIONS").ok().as_deref(),
            Some("true") | Some("1")
        );
        let allow_danger_full_access = matches!(
            env::var("PC_BRIDGE_ALLOW_DANGER_FULL_ACCESS")
                .ok()
                .as_deref(),
            Some("true") | Some("1")
        );
        let max_concurrent_dsh_jobs = parse_max_concurrent_dsh_jobs(
            env::var("PC_BRIDGE_MAX_CONCURRENT_DSH_JOBS")
                .ok()
                .as_deref(),
        )?;
        let adb_model = env::var("PC_BRIDGE_ADB_MODEL")
            .unwrap_or_default()
            .trim()
            .to_string();
        let ha_url =
            env::var("PC_BRIDGE_HA_URL").unwrap_or_else(|_| "http://127.0.0.1:8123".to_string());
        let ha_token_file = match env::var("PC_BRIDGE_HA_TOKEN_FILE") {
            Ok(p) if !p.trim().is_empty() => expand_tilde(p.trim(), &home),
            _ => home.join(".config/homeassistant/muse-token"),
        };
        let ntfy_topic = env::var("NTFY_TOPIC")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                env::var("PC_BRIDGE_NTFY_TOPIC_FILE")
                    .ok()
                    .and_then(|p| fs::read_to_string(expand_tilde(p.trim(), &home)).ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });
        let audit_log_path = match env::var("PC_BRIDGE_AUDIT_LOG") {
            Ok(p) if !p.trim().is_empty() => expand_tilde(p.trim(), &home),
            _ => home.join(".local/share/pc-bridge-mcp/audit.jsonl"),
        };
        let hub_root = env::var("PC_BRIDGE_HUB_ROOT")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .map(|value| expand_tilde(&value, &home))
            .unwrap_or_else(|| home.join("agent-hub"));

        Ok(Self {
            bind,
            token,
            allowed_roots,
            allow_actions,
            allow_danger_full_access,
            max_concurrent_dsh_jobs,
            adb_model,
            ha_url,
            ha_token_file,
            ntfy_topic,
            audit_log_path,
            hub_root,
        })
    }
}

pub fn home_dir() -> Result<PathBuf, String> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| "HOME environment variable is not set".to_string())
}

pub fn expand_tilde(raw: &str, home: &Path) -> PathBuf {
    if raw == "~" {
        home.to_path_buf()
    } else if let Some(rest) = raw.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(raw)
    }
}

#[inline(never)]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff: usize = a.len() ^ b.len();
    for i in 0..max_len {
        let ba = if i < a.len() { a[i] } else { 0 };
        let bb = if i < b.len() { b[i] } else { 0 };
        diff |= usize::from(ba ^ bb);
    }
    diff == 0
}

/// Drops an incomplete trailing multi-byte UTF-8 sequence so byte-capped buffers
/// never end with a split character or stray replacement glyph.
pub fn trim_incomplete_utf8_tail(bytes: &[u8]) -> &[u8] {
    if bytes.is_empty() {
        return bytes;
    }
    let mut idx = bytes.len() - 1;
    let mut cont = 0usize;
    while (bytes[idx] & 0b1100_0000) == 0b1000_0000 {
        cont += 1;
        if idx == 0 || cont >= 3 {
            return bytes;
        }
        idx -= 1;
    }
    let lead = bytes[idx];
    let expected = if lead < 0x80 {
        1
    } else if (lead & 0b1110_0000) == 0b1100_0000 {
        2
    } else if (lead & 0b1111_0000) == 0b1110_0000 {
        3
    } else if (lead & 0b1111_1000) == 0b1111_0000 {
        4
    } else {
        return bytes;
    };
    if bytes.len() - idx < expected {
        &bytes[..idx]
    } else {
        bytes
    }
}

/// Masks known runtime secrets and common credential patterns in error messages.
pub fn redact_secrets(input: &str, config: &Config) -> String {
    let mut out = input.to_string();
    if config.token.len() >= 8 {
        out = out.replace(&config.token, "[REDACTED]");
    }
    if let Some(topic) = config.ntfy_topic.as_deref()
        && !topic.is_empty()
    {
        out = out.replace(
            &format!("https://ntfy.sh/{topic}"),
            "https://ntfy.sh/[REDACTED]",
        );
        if topic.len() >= 4 {
            out = out.replace(topic, "[REDACTED]");
        }
    }
    for prefix in [
        "bearer ",
        "x-bridge-token:",
        "token=",
        "api_key=",
        "apikey=",
        "password=",
        "secret=",
    ] {
        out = redact_ascii_prefix_values(&out, prefix);
    }
    out
}

fn redact_ascii_prefix_values(input: &str, ascii_prefix: &str) -> String {
    let plen = ascii_prefix.len();
    if input.len() < plen {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if input.is_char_boundary(i)
            && i + plen <= bytes.len()
            && input.is_char_boundary(i + plen)
            && input[i..i + plen].eq_ignore_ascii_case(ascii_prefix)
        {
            out.push_str(&input[i..i + plen]);
            let mut val_start = i + plen;
            while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'\t') {
                out.push(bytes[val_start] as char);
                val_start += 1;
            }
            let rest = &input[val_start..];
            let val_len = rest
                .char_indices()
                .find(|&(_, ch)| {
                    ch.is_whitespace()
                        || matches!(ch, '"' | '\'' | '&' | ',' | ';' | '}' | ')' | ']')
                })
                .map(|(idx, _)| idx)
                .unwrap_or(rest.len());
            if val_len > 0 {
                out.push_str("[REDACTED]");
                i = val_start + val_len;
            } else {
                i = val_start;
            }
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

pub fn is_sensitive_path(path: &Path) -> bool {
    let normalized = path.to_string_lossy().to_lowercase();
    for blocked_substr in [
        "/.config/cloudflare",
        "/.config/fnox",
        "/.config/homeassistant",
        "/.dsh/.credentials.yaml",
    ] {
        if normalized.contains(blocked_substr) {
            return true;
        }
    }

    for comp in path.components() {
        if let Component::Normal(os) = comp {
            let name = os.to_string_lossy().to_lowercase();
            if name == ".ssh"
                || name == ".cloudflared"
                || name == ".env"
                || name.starts_with(".env.")
                || name.ends_with(".env")
                || name.contains("secret")
                || name.contains("token")
                || name.contains("credential")
                || name == "auth.json"
                || name.ends_with(".pem")
                || name.ends_with(".key")
                || name.starts_with("id_rsa")
                || name.ends_with(".kdbx")
            {
                return true;
            }
        }
    }
    false
}

pub fn resolve_allowed_path(raw: &str, allowed_roots: &[PathBuf]) -> Result<PathBuf, String> {
    if raw.trim().is_empty() {
        return Err("path must not be empty".to_string());
    }
    if raw.contains('\0') {
        return Err("path must not contain NUL byte".to_string());
    }
    let home = home_dir()?;
    let candidate = expand_tilde(raw.trim(), &home);

    for comp in candidate.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(
                "access denied: parent directory traversal ('..') is not allowed".to_string(),
            );
        }
    }

    let canon = fs::canonicalize(&candidate)
        .map_err(|e| format!("failed to resolve path ({}): {e}", candidate.display()))?;

    if is_sensitive_path(&canon) {
        return Err("access denied: sensitive path".to_string());
    }

    if !allowed_roots.iter().any(|root| canon.starts_with(root)) {
        return Err("access denied: path outside allowed roots".to_string());
    }

    Ok(canon)
}

pub fn write_audit_log(
    audit_path: &Path,
    tool: &str,
    arg_keys: &[String],
    ok: bool,
    elapsed_ms: u128,
) {
    if let Some(parent) = audit_path.parent()
        && fs::create_dir_all(parent).is_ok()
    {
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let ts = format_utc_now();
    let entry = serde_json::json!({
        "ts": ts,
        "tool": tool,
        "arg_keys": arg_keys,
        "ok": ok,
        "elapsed_ms": elapsed_ms,
    });
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(audit_path)
    {
        let _ = writeln!(file, "{entry}");
    }
}

fn format_utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    // Howard Hinnant civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        env::temp_dir().join(format!("{prefix}-{uniq}-{seq}"))
    }

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq(b"abc123", b"abc123"));
        assert!(!constant_time_eq(b"abc123", b"abc124"));
        assert!(!constant_time_eq(b"abc123", b"abc12"));
        assert!(!constant_time_eq(b"", b"a"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn test_sensitive_path_detection() {
        assert!(is_sensitive_path(Path::new(
            "/home/tester/.cloudflared/token"
        )));
        assert!(is_sensitive_path(Path::new("/home/tester/proj/.env")));
        assert!(is_sensitive_path(Path::new("/home/tester/proj/.env.local")));
        assert!(is_sensitive_path(Path::new(
            "/home/tester/.config/opencode/secrets/gemini.key"
        )));
        assert!(is_sensitive_path(Path::new(
            "/home/tester/.dsh/.credentials.yaml"
        )));
        assert!(!is_sensitive_path(Path::new(
            "/home/tester/workspace/README.md"
        )));
    }

    #[test]
    fn test_resolve_allowed_path_guards() {
        let base = unique_temp_dir("pc-bridge-test");
        let allowed = base.join("allowed");
        let sibling_prefix = base.join("allowed2");
        let outside = base.join("outside");
        fs::create_dir_all(&allowed).unwrap();
        fs::create_dir_all(&sibling_prefix).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(allowed.join("ok.txt"), "hello").unwrap();
        fs::write(allowed.join(".env"), "SECRET=1").unwrap();
        fs::write(sibling_prefix.join("sibling.txt"), "sibling").unwrap();
        fs::write(outside.join("nope.txt"), "nope").unwrap();

        // Symlink inside allowed root pointing outside, and pointing to a sensitive file.
        symlink(outside.join("nope.txt"), allowed.join("escape-link.txt")).unwrap();
        symlink(allowed.join(".env"), allowed.join("secret-link.txt")).unwrap();
        symlink(allowed.join("ok.txt"), allowed.join("safe-link.txt")).unwrap();

        let roots = vec![fs::canonicalize(&allowed).unwrap()];
        assert!(resolve_allowed_path(&allowed.to_string_lossy(), &roots).is_ok());
        assert!(resolve_allowed_path(&allowed.join("ok.txt").to_string_lossy(), &roots).is_ok());
        assert!(
            resolve_allowed_path(&allowed.join("safe-link.txt").to_string_lossy(), &roots).is_ok()
        );
        assert!(resolve_allowed_path(&allowed.join(".env").to_string_lossy(), &roots).is_err());
        assert!(resolve_allowed_path(&outside.join("nope.txt").to_string_lossy(), &roots).is_err());
        assert!(
            resolve_allowed_path(
                &sibling_prefix.join("sibling.txt").to_string_lossy(),
                &roots
            )
            .is_err()
        );
        assert!(
            resolve_allowed_path(&allowed.join("escape-link.txt").to_string_lossy(), &roots)
                .is_err()
        );
        assert!(
            resolve_allowed_path(&allowed.join("secret-link.txt").to_string_lossy(), &roots)
                .is_err()
        );
        assert!(resolve_allowed_path("", &roots).is_err());
        assert!(resolve_allowed_path("   ", &roots).is_err());
        assert!(resolve_allowed_path("/tmp/foo\0bar", &roots).is_err());
        assert!(
            resolve_allowed_path(
                &format!("{}/../outside/nope.txt", allowed.display()),
                &roots
            )
            .is_err()
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_trim_incomplete_utf8_tail() {
        let s = "aあ😀";
        let bytes = s.as_bytes();
        // 'a' (1) + 'あ' (3) + '😀' (4) = 8 bytes
        assert_eq!(trim_incomplete_utf8_tail(&bytes[..0]), b"");
        assert_eq!(trim_incomplete_utf8_tail(&bytes[..1]), b"a");
        assert_eq!(trim_incomplete_utf8_tail(&bytes[..2]), b"a");
        assert_eq!(trim_incomplete_utf8_tail(&bytes[..3]), b"a");
        assert_eq!(trim_incomplete_utf8_tail(&bytes[..4]), "aあ".as_bytes());
        assert_eq!(trim_incomplete_utf8_tail(&bytes[..5]), "aあ".as_bytes());
        assert_eq!(trim_incomplete_utf8_tail(&bytes[..6]), "aあ".as_bytes());
        assert_eq!(trim_incomplete_utf8_tail(&bytes[..7]), "aあ".as_bytes());
        assert_eq!(trim_incomplete_utf8_tail(bytes), bytes);
    }

    #[test]
    fn test_redact_secrets() {
        let cfg = Config {
            bind: "127.0.0.1:8088".to_string(),
            token: "bridge-tok-99999999".to_string(),
            allowed_roots: vec![PathBuf::from("/tmp")],
            allow_actions: false,
            allow_danger_full_access: false,
            max_concurrent_dsh_jobs: DEFAULT_MAX_CONCURRENT_DSH_JOBS,
            adb_model: "TEST-MODEL".to_string(),
            ha_url: "http://127.0.0.1:8123".to_string(),
            ha_token_file: PathBuf::from("/nonexistent"),
            ntfy_topic: Some("private-topic-xyz".to_string()),
            audit_log_path: PathBuf::from("/tmp/audit.jsonl"),
            hub_root: PathBuf::from("/tmp/hub"),
        };

        let raw = "failed: Authorization: Bearer eyJhbGciOiJIUzI1NiJ9 token=abc123 \
                   X-Bridge-Token: bridge-tok-99999999 https://ntfy.sh/private-topic-xyz \
                   api_key=k_live_123 password=pw! 日本語メッセージ";
        let masked = redact_secrets(raw, &cfg);
        assert!(!masked.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!masked.contains("abc123"));
        assert!(!masked.contains("bridge-tok-99999999"));
        assert!(!masked.contains("private-topic-xyz"));
        assert!(!masked.contains("k_live_123"));
        assert!(!masked.contains("pw!"));
        assert!(masked.contains("[REDACTED]"));
        assert!(masked.contains("日本語メッセージ"));
    }

    #[test]
    fn test_expand_tilde() {
        let home = Path::new("/home/tester");
        assert_eq!(expand_tilde("~", home), PathBuf::from("/home/tester"));
        assert_eq!(
            expand_tilde("~/docs/a.txt", home),
            PathBuf::from("/home/tester/docs/a.txt")
        );
        assert_eq!(
            expand_tilde("~other/docs", home),
            PathBuf::from("~other/docs")
        );
        assert_eq!(expand_tilde("/tmp/x", home), PathBuf::from("/tmp/x"));
    }

    #[test]
    fn test_parse_max_concurrent_dsh_jobs() {
        assert_eq!(
            parse_max_concurrent_dsh_jobs(None).unwrap(),
            DEFAULT_MAX_CONCURRENT_DSH_JOBS
        );
        assert_eq!(
            parse_max_concurrent_dsh_jobs(Some("  ")).unwrap(),
            DEFAULT_MAX_CONCURRENT_DSH_JOBS
        );
        assert_eq!(parse_max_concurrent_dsh_jobs(Some("1")).unwrap(), 1);
        assert_eq!(parse_max_concurrent_dsh_jobs(Some("6")).unwrap(), 6);
        assert_eq!(parse_max_concurrent_dsh_jobs(Some("10")).unwrap(), 10);
        assert_eq!(parse_max_concurrent_dsh_jobs(Some("32")).unwrap(), 32);
        assert!(parse_max_concurrent_dsh_jobs(Some("0")).is_err());
        assert!(parse_max_concurrent_dsh_jobs(Some("33")).is_err());
        assert!(parse_max_concurrent_dsh_jobs(Some("abc")).is_err());
    }
}
