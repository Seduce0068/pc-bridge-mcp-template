use crate::security::is_sensitive_path;

fn strip_ansi_csi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            let _ = chars.next();
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn unquote_git_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if !(trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"')) {
        return trimmed.to_string();
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let bytes = inner.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'\\' => {
                    out.push(b'\\');
                    i += 2;
                }
                b'"' => {
                    out.push(b'"');
                    i += 2;
                }
                b'n' => {
                    out.push(b'\n');
                    i += 2;
                }
                b't' => {
                    out.push(b'\t');
                    i += 2;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 2;
                }
                b'0'..=b'7' if i + 3 < bytes.len() => {
                    if let Ok(s) = std::str::from_utf8(&bytes[i + 1..i + 4])
                        && let Ok(val) = u8::from_str_radix(s, 8)
                    {
                        out.push(val);
                        i += 4;
                        continue;
                    }
                    out.push(bytes[i + 1]);
                    i += 2;
                }
                other => {
                    out.push(other);
                    i += 2;
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn strip_git_ab_prefix(path: &str) -> &str {
    path.strip_prefix("a/")
        .or_else(|| path.strip_prefix("b/"))
        .unwrap_or(path)
}

fn tokenize_git_diff_pair(rest: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut chars = rest.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            let _ = chars.next();
            continue;
        }
        if ch == '"' {
            let mut tok = String::new();
            tok.push(chars.next().unwrap());
            let mut escaped = false;
            for c in chars.by_ref() {
                tok.push(c);
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    break;
                }
            }
            let unquoted = unquote_git_path(&tok);
            tokens.push(strip_git_ab_prefix(&unquoted).to_string());
        } else {
            let mut tok = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() {
                    break;
                }
                tok.push(chars.next().unwrap());
            }
            tokens.push(strip_git_ab_prefix(&tok).to_string());
        }
    }
    if let Some((left, right)) = rest.trim().split_once(" b/") {
        let left_clean = strip_git_ab_prefix(left.trim());
        let right_clean = right.trim();
        if !left_clean.is_empty() {
            tokens.push(left_clean.to_string());
        }
        if !right_clean.is_empty() {
            tokens.push(right_clean.to_string());
        }
    }
    tokens
}

fn extract_git_diff_header_paths(clean_line: &str) -> Option<Vec<String>> {
    let trimmed = clean_line.trim_end_matches(['\r', '\n']);
    if let Some(rest) = trimmed.strip_prefix("diff --git ") {
        return Some(tokenize_git_diff_pair(rest));
    }
    if let Some(rest) = trimmed
        .strip_prefix("diff --cc ")
        .or_else(|| trimmed.strip_prefix("diff --combined "))
    {
        let p = unquote_git_path(rest);
        return Some(vec![strip_git_ab_prefix(&p).to_string()]);
    }
    None
}

fn is_sensitive_repo_rel_path(repo: &std::path::Path, rel: &str) -> bool {
    let trimmed = rel.trim();
    if trimmed.is_empty() {
        return false;
    }
    is_sensitive_path(std::path::Path::new(trimmed)) || is_sensitive_path(&repo.join(trimmed))
}

pub(super) fn sanitize_git_stat(repo: &std::path::Path, raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.split_inclusive('\n') {
        let clean = strip_ansi_csi(line);
        let trimmed = clean.trim_end_matches(['\r', '\n']);
        let sensitive = if let Some((path_part, _)) = trimmed.split_once('|') {
            let candidate = unquote_git_path(path_part.trim());
            if let Some((before, after)) = candidate.split_once("=>") {
                let left = before.replace(['{', '}'], "");
                let right = after.replace(['{', '}'], "");
                is_sensitive_repo_rel_path(repo, &candidate)
                    || is_sensitive_repo_rel_path(repo, &left)
                    || is_sensitive_repo_rel_path(repo, &right)
            } else {
                is_sensitive_repo_rel_path(repo, &candidate)
            }
        } else {
            false
        };
        if sensitive {
            out.push_str(" [redacted sensitive file]\n");
        } else {
            out.push_str(&clean);
        }
    }
    out
}

pub(super) fn sanitize_git_diff(repo: &std::path::Path, raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut skipping = false;
    for line in raw.split_inclusive('\n') {
        let clean = strip_ansi_csi(line);
        if let Some(paths) = extract_git_diff_header_paths(&clean) {
            let sensitive = paths.iter().any(|p| is_sensitive_repo_rel_path(repo, p));
            if sensitive {
                skipping = true;
                out.push_str("[redacted sensitive diff]\n");
                continue;
            }
            skipping = false;
        }
        if !skipping {
            out.push_str(&clean);
        }
    }
    out
}
