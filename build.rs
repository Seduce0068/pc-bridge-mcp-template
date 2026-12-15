#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn sanitize_sha(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 40 {
        return None;
    }
    if trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn resolve_git_dirs() -> Option<(PathBuf, PathBuf)> {
    let dot_git = Path::new(".git");
    let git_dir = if dot_git.is_dir() {
        dot_git.to_path_buf()
    } else if dot_git.is_file() {
        let content = fs::read_to_string(dot_git).ok()?;
        let raw = content.trim().strip_prefix("gitdir:")?.trim();
        let path = PathBuf::from(raw);
        if path.is_absolute() {
            path
        } else {
            Path::new(".").join(path)
        }
    } else {
        return None;
    };

    let common_dir = match fs::read_to_string(git_dir.join("commondir")) {
        Ok(raw) if !raw.trim().is_empty() => {
            let p = PathBuf::from(raw.trim());
            if p.is_absolute() { p } else { git_dir.join(p) }
        }
        _ => git_dir.clone(),
    };

    Some((git_dir, common_dir))
}

fn emit_git_rerun_hints(git_dir: &Path, common_dir: &Path) {
    let head_path = git_dir.join("HEAD");
    println!("cargo:rerun-if-changed={}", head_path.display());
    if let Ok(head_content) = fs::read_to_string(&head_path)
        && let Some(ref_name) = head_content.trim().strip_prefix("ref:")
    {
        let ref_rel = ref_name.trim();
        if !ref_rel.is_empty() {
            // Emit rerun hints unconditionally (even if the loose ref does not
            // exist yet because it currently lives in packed-refs).
            let local_ref = git_dir.join(ref_rel);
            println!("cargo:rerun-if-changed={}", local_ref.display());
            let common_ref = common_dir.join(ref_rel);
            if common_ref != local_ref {
                println!("cargo:rerun-if-changed={}", common_ref.display());
            }
        }
    }
    let packed_refs = common_dir.join("packed-refs");
    println!("cargo:rerun-if-changed={}", packed_refs.display());
}

fn resolve_git_sha(has_local_git: bool) -> String {
    if let Ok(override_sha) = env::var("PC_BRIDGE_GIT_SHA")
        && let Some(clean) = sanitize_sha(&override_sha)
    {
        return clean;
    }

    if !has_local_git {
        return "unknown".to_string();
    }

    if let Ok(output) = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
        && output.status.success()
        && let Ok(text) = String::from_utf8(output.stdout)
        && let Some(clean) = sanitize_sha(&text)
    {
        return clean;
    }

    "unknown".to_string()
}

fn main() {
    println!("cargo:rerun-if-env-changed=PC_BRIDGE_GIT_SHA");
    let has_local_git = if let Some((git_dir, common_dir)) = resolve_git_dirs() {
        emit_git_rerun_hints(&git_dir, &common_dir);
        true
    } else {
        false
    };
    let sha = resolve_git_sha(has_local_git);
    println!("cargo:rustc-env=PC_BRIDGE_GIT_SHA={sha}");
}
