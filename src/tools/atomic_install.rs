use super::req_str;
use crate::security::{Config, home_dir, is_valid_binary_name, resolve_allowed_path};
use serde_json::Value;
#[cfg(target_os = "linux")]
use serde_json::json;
#[cfg(target_os = "linux")]
use std::fs;

#[cfg(target_os = "linux")]
const MAX_ATOMIC_INSTALL_BYTES: u64 = 128 * 1024 * 1024;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW_FLAG: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const O_NOFOLLOW_FLAG: i32 = 0o400000;
#[cfg(target_os = "linux")]
const O_NONBLOCK_FLAG: i32 = 0o4000;

#[cfg(target_os = "linux")]
static ATOMIC_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
#[cfg(target_os = "linux")]
static ATOMIC_INSTALL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(any(target_os = "linux", test))]
pub(super) fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{word:08x}");
    }
    out
}

#[cfg(target_os = "linux")]
fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn pc_atomic_install_binary(args: &Value, config: &Config) -> Result<String, String> {
    if !config.allow_actions {
        return Err("action disabled (Phase 1): set PC_BRIDGE_ALLOW_ACTIONS=true".to_string());
    }
    let raw_src = req_str(args, "src")?;
    let name = req_str(args, "name")?.trim();
    let expected_sha256 = args
        .get("expected_sha256")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if !is_valid_binary_name(name) {
        return Err("invalid binary name".to_string());
    }
    if !config.atomic_install_allowlist.iter().any(|v| v == name) {
        return Err(format!(
            "binary '{name}' is not in atomic_install_allowlist (allowed: {})",
            config.atomic_install_allowlist.join(", ")
        ));
    }

    let src = resolve_allowed_path(raw_src, &config.allowed_roots)?;
    let home = home_dir()?;
    let bin_dir = home.join(".local/bin");
    let backup_dir = home.join(".local/share/pc-bridge-mcp/backups");
    atomic_install_into_dirs(&src, name, &bin_dir, &backup_dir, expected_sha256)
}

#[cfg(target_os = "linux")]
fn verify_not_symlink_dir(dir: &std::path::Path) -> Result<(), String> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "refusing symlink or non-directory path: {}",
                    dir.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)
                .map_err(|err| format!("create_dir_all failed ({}): {err}", dir.display()))?;
            let meta = fs::symlink_metadata(dir)
                .map_err(|err| format!("symlink_metadata failed ({}): {err}", dir.display()))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "refusing symlink or non-directory path: {}",
                    dir.display()
                ));
            }
        }
        Err(e) => {
            return Err(format!("symlink_metadata failed ({}): {e}", dir.display()));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn atomic_install_into_dirs(
    src: &std::path::Path,
    name: &str,
    bin_dir: &std::path::Path,
    backup_dir: &std::path::Path,
    expected_sha256: Option<&str>,
) -> Result<String, String> {
    use std::io::{Read, Write};
    use std::os::unix::fs::OpenOptionsExt;

    if let Some(expected) = expected_sha256
        && !is_valid_sha256_hex(expected)
    {
        return Err("expected_sha256 must be a 64-character hex SHA-256 digest".to_string());
    }

    let _guard = ATOMIC_INSTALL_LOCK
        .lock()
        .map_err(|_| "atomic install lock poisoned".to_string())?;

    verify_not_symlink_dir(bin_dir)?;
    verify_not_symlink_dir(backup_dir)?;

    // Open src once with O_NOFOLLOW | O_NONBLOCK to prevent symlink-swap TOCTOU and FIFO blocking.
    let mut src_opts = fs::OpenOptions::new();
    src_opts.read(true);
    let src_flags = O_NOFOLLOW_FLAG | O_NONBLOCK_FLAG;
    if src_flags != 0 {
        src_opts.custom_flags(src_flags);
    }
    let src_file = src_opts
        .open(src)
        .map_err(|e| format!("open src failed (refusing symlinks): {e}"))?;
    let src_meta = src_file
        .metadata()
        .map_err(|e| format!("fstat src failed: {e}"))?;
    if !src_meta.is_file() {
        return Err("src must be a regular file".to_string());
    }
    if src_meta.len() == 0 || src_meta.len() > MAX_ATOMIC_INSTALL_BYTES {
        return Err(format!(
            "src size must be between 1 and {MAX_ATOMIC_INSTALL_BYTES} bytes"
        ));
    }

    let mut bytes = Vec::with_capacity(src_meta.len().min(MAX_ATOMIC_INSTALL_BYTES) as usize);
    src_file
        .take(MAX_ATOMIC_INSTALL_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read src failed: {e}"))?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_ATOMIC_INSTALL_BYTES {
        return Err(format!(
            "src size must be between 1 and {MAX_ATOMIC_INSTALL_BYTES} bytes"
        ));
    }

    let sha256 = sha256_hex(&bytes);
    if let Some(expected) = expected_sha256
        && !sha256.eq_ignore_ascii_case(expected)
    {
        return Err(format!(
            "sha256 mismatch: expected {expected}, got {sha256}"
        ));
    }

    let dest = bin_dir.join(name);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = ATOMIC_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    let backup_path = if let Ok(dest_meta) = fs::symlink_metadata(&dest) {
        if dest_meta.file_type().is_symlink() || !dest_meta.is_file() {
            return Err(format!(
                "refusing to replace symlink or non-regular destination: {}",
                dest.display()
            ));
        }
        let mut old_opts = fs::OpenOptions::new();
        old_opts.read(true);
        let old_flags = O_NOFOLLOW_FLAG | O_NONBLOCK_FLAG;
        if old_flags != 0 {
            old_opts.custom_flags(old_flags);
        }
        let mut old_file = old_opts
            .open(&dest)
            .map_err(|e| format!("open existing dest for backup failed: {e}"))?;
        let old_meta = old_file
            .metadata()
            .map_err(|e| format!("fstat existing dest failed: {e}"))?;
        if !old_meta.is_file() {
            return Err(format!(
                "refusing to replace symlink or non-regular destination: {}",
                dest.display()
            ));
        }
        let bp = backup_dir.join(format!("{name}.prev-{nanos}-{seq}"));
        let mut bk_opts = fs::OpenOptions::new();
        bk_opts.write(true).create_new(true).mode(0o755);
        if O_NOFOLLOW_FLAG != 0 {
            bk_opts.custom_flags(O_NOFOLLOW_FLAG);
        }
        let mut bk_file = bk_opts
            .open(&bp)
            .map_err(|e| format!("create backup failed: {e}"))?;
        if let Err(e) = std::io::copy(&mut old_file, &mut bk_file).and_then(|_| bk_file.sync_all())
        {
            let _ = fs::remove_file(&bp);
            return Err(format!("backup write/sync failed: {e}"));
        }
        if let Err(e) = fs::File::open(backup_dir).and_then(|d| d.sync_all()) {
            let _ = fs::remove_file(&bp);
            return Err(format!("backup dir fsync failed: {e}"));
        }
        Some(bp)
    } else {
        None
    };

    let tmp_path = bin_dir.join(format!(".{name}.new.{}-{nanos}-{seq}", std::process::id()));
    let write_res = (|| -> Result<(), String> {
        let mut tmp_opts = fs::OpenOptions::new();
        tmp_opts.write(true).create_new(true).mode(0o755);
        if O_NOFOLLOW_FLAG != 0 {
            tmp_opts.custom_flags(O_NOFOLLOW_FLAG);
        }
        let mut file = tmp_opts
            .open(&tmp_path)
            .map_err(|e| format!("create temp binary failed: {e}"))?;
        file.write_all(&bytes)
            .map_err(|e| format!("write temp binary failed: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("sync temp binary failed: {e}"))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        if let Some(ref bp) = backup_path {
            let _ = fs::remove_file(bp);
        }
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, &dest) {
        let _ = fs::remove_file(&tmp_path);
        if let Some(ref bp) = backup_path {
            let _ = fs::remove_file(bp);
        }
        return Err(format!("atomic rename failed: {err}"));
    }
    fs::File::open(bin_dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("bin dir fsync failed: {e}"))?;

    serde_json::to_string_pretty(&json!({
        "name": name,
        "src": src.display().to_string(),
        "dest": dest.display().to_string(),
        "backup": backup_path.as_ref().map(|p| p.display().to_string()),
        "bytes": bytes.len(),
        "sha256": sha256,
    }))
    .map_err(|e| e.to_string())
}

#[cfg(not(target_os = "linux"))]
pub(super) fn atomic_install_into_dirs(
    _src: &std::path::Path,
    _name: &str,
    _bin_dir: &std::path::Path,
    _backup_dir: &std::path::Path,
    _expected_sha256: Option<&str>,
) -> Result<String, String> {
    Err(
        "pc.atomic_install_binary is only supported on Linux (O_NOFOLLOW/O_NONBLOCK unavailable)"
            .to_string(),
    )
}

#[cfg(all(test, target_os = "linux"))]
mod linux_flag_tests {
    use super::*;

    #[test]
    fn linux_open_flags_are_nonzero_and_distinct() {
        assert_ne!(O_NOFOLLOW_FLAG, 0);
        assert_ne!(O_NONBLOCK_FLAG, 0);
        assert_eq!(O_NOFOLLOW_FLAG & O_NONBLOCK_FLAG, 0);
    }
}

#[cfg(all(test, not(target_os = "linux")))]
mod non_linux_tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn non_linux_atomic_install_fails_closed() {
        let err = atomic_install_into_dirs(
            Path::new("/nonexistent/src"),
            "policy-guard",
            Path::new("/nonexistent/bin"),
            Path::new("/nonexistent/backups"),
            None,
        )
        .expect_err("non-Linux atomic_install must fail closed");
        assert!(err.contains("only supported on Linux"), "err={err}");
    }
}
