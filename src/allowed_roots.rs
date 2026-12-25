use std::fs;
use std::path::PathBuf;

/// Canonicalizes configured allowed roots, reporting every rejected root through `warn`.
///
/// Fails closed when no root survives canonicalization, so a typo, unmounted path or
/// permission error cannot silently shrink the allowlist.
pub(crate) fn canonicalize_allowed_roots(
    raw_roots: &[PathBuf],
    mut warn: impl FnMut(&str),
) -> Result<Vec<PathBuf>, String> {
    let mut allowed_roots = Vec::with_capacity(raw_roots.len());
    let mut rejected = Vec::new();
    for root in raw_roots {
        match fs::canonicalize(root) {
            Ok(canon) => allowed_roots.push(canon),
            Err(err) => {
                warn(&format!(
                    "pc-bridge-mcp ignoring allowed root {}: {err}",
                    root.display()
                ));
                rejected.push(format!("{} ({err})", root.display()));
            }
        }
    }
    if allowed_roots.is_empty() {
        let detail = if rejected.is_empty() {
            "no directory paths were configured".to_string()
        } else {
            format!("all configured roots failed: {}", rejected.join("; "))
        };
        return Err(format!("PC_BRIDGE_ALLOWED_ROOTS is unusable: {detail}"));
    }
    Ok(allowed_roots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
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
    fn test_allowed_roots_warn_for_missing_and_keep_valid() {
        let base = unique_temp_dir("pc-bridge-allowed-roots");
        fs::create_dir_all(&base).unwrap();
        let missing = base.join("does-not-exist");
        let mut warnings = Vec::new();

        let roots =
            canonicalize_allowed_roots(&[missing.clone(), base.clone()], &mut |msg: &str| {
                warnings.push(msg.to_string())
            })
            .unwrap();

        assert_eq!(roots, vec![fs::canonicalize(&base).unwrap()]);
        assert_eq!(warnings.len(), 1, "warnings={warnings:?}");
        assert!(
            warnings[0].contains(&missing.display().to_string()),
            "warnings={warnings:?}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_allowed_roots_fail_closed_when_all_invalid() {
        let base = unique_temp_dir("pc-bridge-allowed-roots-none");
        let missing_a = base.join("a");
        let missing_b = base.join("b");
        let mut warnings = Vec::new();

        let err = canonicalize_allowed_roots(
            &[missing_a.clone(), missing_b.clone()],
            &mut |msg: &str| warnings.push(msg.to_string()),
        )
        .unwrap_err();

        assert!(err.contains(&missing_a.display().to_string()), "err={err}");
        assert!(err.contains(&missing_b.display().to_string()), "err={err}");
        assert_eq!(warnings.len(), 2, "warnings={warnings:?}");
    }

    #[test]
    fn test_allowed_roots_fail_closed_when_empty() {
        let err = canonicalize_allowed_roots(&[], &mut |_: &str| panic!("no warning expected"))
            .unwrap_err();
        assert!(err.contains("PC_BRIDGE_ALLOWED_ROOTS"), "err={err}");
    }
}
