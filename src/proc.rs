use crate::security::{scrubbed_command, trim_incomplete_utf8_tail};
use std::ffi::{OsStr, OsString};
use std::io::{ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const TIMEOUT_PIPE_REAP_GRACE: Duration = Duration::from_millis(200);
const GROUP_TERM_GRACE: Duration = Duration::from_millis(500);
const GROUP_KILL_REAP_GRACE: Duration = Duration::from_secs(1);
const DIAGNOSTIC_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TMPDIR",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "USER",
    "LOGNAME",
    "TZ",
];

type Captured = (String, bool);
type StdinWriter = (thread::JoinHandle<()>, mpsc::Receiver<()>);

fn is_diagnostic_env_allowed(key: &OsStr) -> bool {
    key.to_str()
        .is_some_and(|key| DIAGNOSTIC_ENV_ALLOWLIST.contains(&key))
}

fn diagnostic_command_with_env(
    program: &str,
    inherited_env: impl IntoIterator<Item = (OsString, OsString)>,
) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear();
    for (key, value) in inherited_env {
        if is_diagnostic_env_allowed(&key) {
            cmd.env(key, value);
        }
    }
    cmd
}

fn diagnostic_command(program: &str) -> Command {
    diagnostic_command_with_env(program, std::env::vars_os())
}

#[derive(Clone, Copy)]
enum CommandEnvPolicy {
    DiagnosticAllowlist,
    InheritedScrubbed,
}

#[derive(Debug)]
pub struct CmdOutput {
    pub status_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

fn read_capped<R: Read>(mut reader: R, max_bytes: usize) -> (String, bool) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut truncated = false;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() < max_bytes {
                    let take = (max_bytes - buf.len()).min(n);
                    buf.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let slice = if truncated {
        trim_incomplete_utf8_tail(&buf)
    } else {
        &buf
    };
    (String::from_utf8_lossy(slice).into_owned(), truncated)
}

// INVARIANT: child processes are spawned with process_group(0) on Unix, so the
// child pid is also its process-group id. Signalling `-pgid` therefore reaches
// the leader and every descendant that stayed in the group (grandchildren).
// Descendants that explicitly detach into a new session/group (e.g. `setsid`)
// are outside PGID containment and rely on systemd cgroup cleanup on stop.
// `unsafe` is forbidden in this crate, so group signalling goes through the
// external `kill` utility (procps-ng) instead of libc `killpg`.
#[cfg(unix)]
fn signal_process_group(pgid: i32, signal: &str) -> bool {
    if pgid <= 1 {
        return false;
    }
    for program in ["/bin/kill", "/usr/bin/kill"] {
        match diagnostic_command(program)
            .arg(format!("-{signal}"))
            .arg("--")
            .arg(format!("-{pgid}"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            Ok(status) => return status.success(),
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => {
                if signal != "0" {
                    eprintln!(
                        "WARN: pc-bridge-mcp failed to invoke {program} -{signal} -- -{pgid}: {e}; falling back to leader-only kill"
                    );
                }
                return false;
            }
        }
    }
    if signal != "0" {
        eprintln!(
            "WARN: pc-bridge-mcp could not find /bin/kill or /usr/bin/kill for -{signal} -- -{pgid}; falling back to leader-only kill"
        );
    }
    false
}

#[cfg(unix)]
fn process_group_alive(pgid: i32) -> bool {
    signal_process_group(pgid, "0")
}

fn wait_child_until(child: &mut Child, deadline: Instant) -> bool {
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => {
                if Instant::now() >= deadline {
                    return false;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return false,
        }
    }
}

/// Terminates the child process group and bounds the reap wait. Returns
/// `false` when the child could not be confirmed reaped before the deadline;
/// callers must keep leases/resources held in that case.
pub(crate) fn terminate_child_group(child: &mut Child) -> bool {
    #[cfg(unix)]
    {
        let pgid = i32::try_from(child.id()).unwrap_or(-1);
        if pgid > 1 && signal_process_group(pgid, "TERM") {
            let _ = wait_child_until(child, Instant::now() + GROUP_TERM_GRACE);
            // The leader may have died from TERM while a grandchild ignored
            // it, or the leader itself ignored TERM. Escalate the whole
            // group to KILL if anything in it is still alive.
            if process_group_alive(pgid) {
                let _ = signal_process_group(pgid, "KILL");
            }
            if wait_child_until(child, Instant::now() + GROUP_KILL_REAP_GRACE) {
                return true;
            }
            if matches!(child.try_wait(), Ok(Some(_))) {
                return true;
            }
            let _ = child.kill();
            if wait_child_until(child, Instant::now() + GROUP_KILL_REAP_GRACE) {
                return true;
            }
            eprintln!(
                "WARN: pc-bridge-mcp failed to reap child process group {pgid} within deadline"
            );
            return false;
        }
    }
    if matches!(child.try_wait(), Ok(Some(_))) {
        return true;
    }
    let _ = child.kill();
    if wait_child_until(child, Instant::now() + GROUP_KILL_REAP_GRACE) {
        return true;
    }
    eprintln!(
        "WARN: pc-bridge-mcp failed to reap child process {} within deadline",
        child.id()
    );
    false
}

pub fn run_command_with_timeout(
    prog: &str,
    args: &[&str],
    cwd: Option<&Path>,
    stdin_data: Option<&[u8]>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<CmdOutput, String> {
    run_command_with_timeout_env(prog, args, cwd, stdin_data, timeout, max_bytes, &[])
}

#[allow(clippy::too_many_arguments)]
pub fn run_command_with_timeout_env(
    prog: &str,
    args: &[&str],
    cwd: Option<&Path>,
    stdin_data: Option<&[u8]>,
    timeout: Duration,
    max_bytes: usize,
    envs: &[(&str, &str)],
) -> Result<CmdOutput, String> {
    run_command_with_timeout_env_policy(prog, args, cwd, stdin_data, timeout, max_bytes, envs, &[])
}

#[allow(clippy::too_many_arguments)]
pub fn run_command_with_timeout_env_policy(
    prog: &str,
    args: &[&str],
    cwd: Option<&Path>,
    stdin_data: Option<&[u8]>,
    timeout: Duration,
    max_bytes: usize,
    envs: &[(&str, &str)],
    remove_envs: &[&str],
) -> Result<CmdOutput, String> {
    run_command_with_timeout_inner(
        prog,
        args,
        cwd,
        stdin_data,
        timeout,
        max_bytes,
        envs,
        remove_envs,
        CommandEnvPolicy::DiagnosticAllowlist,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_command_with_timeout_inherited_env(
    prog: &str,
    args: &[&str],
    cwd: Option<&Path>,
    stdin_data: Option<&[u8]>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<CmdOutput, String> {
    run_command_with_timeout_inner(
        prog,
        args,
        cwd,
        stdin_data,
        timeout,
        max_bytes,
        &[],
        &[],
        CommandEnvPolicy::InheritedScrubbed,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_command_with_timeout_inner(
    prog: &str,
    args: &[&str],
    cwd: Option<&Path>,
    stdin_data: Option<&[u8]>,
    timeout: Duration,
    max_bytes: usize,
    envs: &[(&str, &str)],
    remove_envs: &[&str],
    env_policy: CommandEnvPolicy,
) -> Result<CmdOutput, String> {
    let mut cmd = match env_policy {
        CommandEnvPolicy::DiagnosticAllowlist => diagnostic_command(prog),
        CommandEnvPolicy::InheritedScrubbed => scrubbed_command(prog),
    };
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    for key in remove_envs {
        cmd.env_remove(key);
    }
    for (key, value) in envs {
        cmd.env(key, value);
    }
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    #[cfg(unix)]
    cmd.process_group(0);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn {prog}: {e}"))?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| format!("{prog}: stdout unavailable"))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| format!("{prog}: stderr unavailable"))?;

    let (tx_out, rx_out) = mpsc::channel();
    let t_out = thread::spawn(move || {
        let res = read_capped(stdout_pipe, max_bytes);
        let _ = tx_out.send(res);
    });
    let (tx_err, rx_err) = mpsc::channel();
    let t_err = thread::spawn(move || {
        let res = read_capped(stderr_pipe, max_bytes);
        let _ = tx_err.send(res);
    });

    let t_in = if let Some(data) = stdin_data
        && let Some(mut stdin) = child.stdin.take()
    {
        let owned = data.to_vec();
        let (tx_in, rx_in) = mpsc::channel();
        let handle = thread::spawn(move || {
            let _ = stdin.write_all(&owned);
            let _ = tx_in.send(());
        });
        Some((handle, rx_in))
    } else {
        None
    };

    let reap_pipes_bounded = |t_in: Option<StdinWriter>,
                              t_out: thread::JoinHandle<()>,
                              rx_out: mpsc::Receiver<Captured>,
                              t_err: thread::JoinHandle<()>,
                              rx_err: mpsc::Receiver<Captured>|
     -> (Option<Captured>, Option<Captured>) {
        let deadline = Instant::now() + TIMEOUT_PIPE_REAP_GRACE;
        if let Some((handle, rx_in)) = t_in {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rx_in.recv_timeout(rem).is_ok() {
                let _ = handle.join();
            }
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        let out = rx_out.recv_timeout(rem).ok();
        if out.is_some() {
            let _ = t_out.join();
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        let err = rx_err.recv_timeout(rem).ok();
        if err.is_some() {
            let _ = t_err.join();
        }
        (out, err)
    };

    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if started.elapsed() >= timeout {
                    terminate_child_group(&mut child);
                    let _ = reap_pipes_bounded(t_in, t_out, rx_out, t_err, rx_err);
                    let label = if timeout.as_secs() > 0 {
                        format!("{}s", timeout.as_secs())
                    } else {
                        format!("{}ms", timeout.as_millis())
                    };
                    return Err(format!("{prog} timed out after {label}"));
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(e) => {
                terminate_child_group(&mut child);
                let _ = reap_pipes_bounded(t_in, t_out, rx_out, t_err, rx_err);
                return Err(format!("wait failed for {prog}: {e}"));
            }
        }
    };

    // The leader has exited: remaining group members are orphans that may
    // still hold the pipe ends, so reap the group before collecting output.
    terminate_child_group(&mut child);
    let (out, err) = reap_pipes_bounded(t_in, t_out, rx_out, t_err, rx_err);
    let (stdout, stdout_truncated) = out.unwrap_or_default();
    let (stderr, stderr_truncated) = err.unwrap_or_default();

    Ok(CmdOutput {
        status_code: status.code().unwrap_or(-1),
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_read_capped_utf8_boundary_safety() {
        // "あいう" = 9 bytes (3 bytes each); cap at 4 bytes must keep "あ" without U+FFFD.
        let (out, truncated) = read_capped(Cursor::new("あいう".as_bytes()), 4);
        assert!(truncated);
        assert_eq!(out, "あ");
        assert!(!out.contains('\u{FFFD}'));

        // 4-byte emoji "😀😀" = 8 bytes; cap at 5 bytes must keep "😀".
        let (out, truncated) = read_capped(Cursor::new("😀😀".as_bytes()), 5);
        assert!(truncated);
        assert_eq!(out, "😀");

        // Exact fit does not truncate.
        let (out, truncated) = read_capped(Cursor::new("あいう".as_bytes()), 9);
        assert!(!truncated);
        assert_eq!(out, "あいう");
    }

    #[test]
    fn test_run_command_with_timeout_success_and_stdin() {
        let out = run_command_with_timeout(
            "/bin/sh",
            &["-c", "cat; echo err >&2"],
            None,
            Some("こんにちは".as_bytes()),
            Duration::from_secs(5),
            1024,
        )
        .unwrap();
        assert_eq!(out.status_code, 0);
        assert_eq!(out.stdout, "こんにちは");
        assert_eq!(out.stderr.trim(), "err");
        assert!(!out.stdout_truncated);
    }

    #[test]
    fn test_run_command_with_timeout_env_passes_explicit_variables() {
        let out = run_command_with_timeout_env(
            "/bin/sh",
            &["-c", "printf '%s' \"$GOOGLE_LOGTOSTDERR\""],
            None,
            None,
            Duration::from_secs(5),
            1024,
            &[("GOOGLE_LOGTOSTDERR", "1")],
        )
        .unwrap();
        assert_eq!(out.status_code, 0);
        assert_eq!(out.stdout, "1");
    }

    #[test]
    fn test_run_command_with_timeout_enforces_timeout() {
        let err = run_command_with_timeout(
            "/bin/sh",
            &["-c", "exec sleep 5"],
            None,
            None,
            Duration::from_millis(100),
            1024,
        )
        .unwrap_err();
        assert!(err.contains("timed out"));
    }

    #[test]
    fn test_run_command_with_timeout_nonzero_exit() {
        let out = run_command_with_timeout(
            "/bin/sh",
            &["-c", "echo fail >&2; exit 42"],
            None,
            None,
            Duration::from_secs(5),
            1024,
        )
        .unwrap();
        assert_eq!(out.status_code, 42);
        assert_eq!(out.stderr.trim(), "fail");
    }

    #[test]
    fn test_run_command_with_timeout_large_stdin_no_deadlock_and_respects_timeout() {
        let payload = vec![b'x'; 256 * 1024];
        let out = run_command_with_timeout(
            "/bin/sh",
            &["-c", "cat"],
            None,
            Some(&payload),
            Duration::from_secs(5),
            payload.len(),
        )
        .unwrap();
        assert_eq!(out.status_code, 0);
        assert_eq!(out.stdout.len(), payload.len());
        assert!(!out.stdout_truncated);

        let err = run_command_with_timeout(
            "/bin/sh",
            &["-c", "exec sleep 5"],
            None,
            Some(&payload),
            Duration::from_millis(100),
            1024,
        )
        .unwrap_err();
        assert!(err.contains("timed out"), "err={err}");
    }

    #[test]
    fn test_read_capped_retries_on_interrupted() {
        struct FlakyReader {
            interrupted_once: bool,
            inner: Cursor<&'static [u8]>,
        }
        impl Read for FlakyReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if !self.interrupted_once {
                    self.interrupted_once = true;
                    return Err(std::io::Error::new(ErrorKind::Interrupted, "EINTR"));
                }
                self.inner.read(buf)
            }
        }

        let reader = FlakyReader {
            interrupted_once: false,
            inner: Cursor::new(b"after-eintr"),
        };
        let (out, truncated) = read_capped(reader, 64);
        assert_eq!(out, "after-eintr");
        assert!(!truncated);
    }

    #[test]
    fn test_run_command_with_timeout_does_not_hang_when_grandchild_holds_pipe() {
        let started = Instant::now();
        let err = run_command_with_timeout(
            "/bin/sh",
            &["-c", "sleep 2 & wait"],
            None,
            None,
            Duration::from_millis(100),
            1024,
        )
        .unwrap_err();
        assert!(err.contains("timed out"), "err={err}");
        assert!(
            started.elapsed() < Duration::from_millis(1200),
            "timeout hung waiting on grandchild pipe: {:?}",
            started.elapsed()
        );
    }

    #[cfg(target_os = "linux")]
    fn pid_alive(pid: u32) -> bool {
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return false;
        };
        let Some(after_comm) = stat.rfind(')').and_then(|idx| stat.get(idx + 1..)) else {
            return false;
        };
        let Some(state) = after_comm.split_whitespace().next() else {
            return false;
        };
        !matches!(state, "Z" | "X" | "x")
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_success_path_reaps_grandchild_holding_pipe() {
        let dir = std::env::temp_dir().join(format!("pc-bridge-proc-pipe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pidfile = dir.join("grandchild.pid");
        let script = format!("sleep 30 & echo $! > {}; exit 0", pidfile.display());

        let started = Instant::now();
        let out = run_command_with_timeout(
            "/bin/sh",
            &["-c", &script],
            None,
            None,
            Duration::from_secs(5),
            1024,
        )
        .unwrap();
        assert_eq!(out.status_code, 0);
        assert!(
            started.elapsed() < Duration::from_millis(1200),
            "success path hung waiting on grandchild pipe: {:?}",
            started.elapsed()
        );

        let pid: u32 = std::fs::read_to_string(&pidfile)
            .expect("grandchild pid file")
            .trim()
            .parse()
            .expect("grandchild pid");
        let deadline = Instant::now() + Duration::from_secs(5);
        while pid_alive(pid) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(25));
        }
        let dead = !pid_alive(pid);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(dead, "grandchild {pid} survived the sync run");
    }

    #[test]
    fn test_run_command_with_timeout_env_policy_removes_env_and_tracks_stderr_truncation() {
        let out = run_command_with_timeout_env_policy(
            "/bin/sh",
            &[
                "-c",
                "printf 'path=%s proxy=%s' \"$PATH\" \"${HTTP_PROXY:-unset}\"; printf '0123456789abcdef' >&2",
            ],
            None,
            None,
            Duration::from_secs(5),
            8,
            &[("PATH", "/usr/bin:/bin")],
            &["HTTP_PROXY", "http_proxy"],
        )
        .unwrap();
        assert_eq!(out.status_code, 0);
        assert!(out.stdout_truncated);
        assert!(out.stderr_truncated);
        assert_eq!(out.stderr, "01234567");
    }

    #[test]
    fn test_diagnostic_command_allowlist_strips_secrets_and_preserves_runtime_env() {
        let mut cmd = diagnostic_command_with_env(
            "/bin/sh",
            [
                (
                    OsString::from("PATH"),
                    OsString::from("/allowed/bin:/usr/bin"),
                ),
                (OsString::from("HOME"), OsString::from("/allowed/home")),
                (OsString::from("LANG"), OsString::from("ja_JP.UTF-8")),
                (OsString::from("LC_ALL"), OsString::from("C.UTF-8")),
                (OsString::from("LC_CTYPE"), OsString::from("C.UTF-8")),
                (OsString::from("TERM"), OsString::from("xterm-256color")),
                (OsString::from("TMPDIR"), OsString::from("/tmp/allowed")),
                (
                    OsString::from("XDG_RUNTIME_DIR"),
                    OsString::from("/run/user/1000"),
                ),
                (
                    OsString::from("DBUS_SESSION_BUS_ADDRESS"),
                    OsString::from("unix:path=/run/user/1000/bus"),
                ),
                (OsString::from("USER"), OsString::from("tester")),
                (OsString::from("LOGNAME"), OsString::from("tester")),
                (OsString::from("TZ"), OsString::from("Asia/Tokyo")),
                (
                    OsString::from("OPENDESIGN_API_KEY"),
                    OsString::from("secret-opendesign"),
                ),
                (
                    OsString::from("CUSTOM_PROVIDER_API_KEY"),
                    OsString::from("secret-custom"),
                ),
                (
                    OsString::from("PC_BRIDGE_TOKEN"),
                    OsString::from("secret-bridge"),
                ),
                (
                    OsString::from("HTTP_PROXY"),
                    OsString::from("http://proxy.invalid"),
                ),
            ],
        );
        cmd.args([
            "-c",
            r#"printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s' "$PATH" "$HOME" "$LANG" "${LC_ALL:-}" "${TERM:-}" "${XDG_RUNTIME_DIR:-}" "${DBUS_SESSION_BUS_ADDRESS:-}" "${OPENDESIGN_API_KEY:-}" "${CUSTOM_PROVIDER_API_KEY:-}" "${HTTP_PROXY:-}""#,
        ]);

        let out = cmd.output().expect("spawn /bin/sh");
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "/allowed/bin:/usr/bin|/allowed/home|ja_JP.UTF-8|C.UTF-8|xterm-256color|/run/user/1000|unix:path=/run/user/1000/bus|||"
        );
    }

    #[test]
    fn test_run_command_with_timeout_env_policy_uses_diagnostic_allowlist() {
        let out = run_command_with_timeout_env_policy(
            "/bin/sh",
            &[
                "-c",
                r#"printf '%s|%s|%s|%s' "$PATH" "${HOME:-}" "${LANG:-}" "${OPENDESIGN_API_KEY:-unset}""#,
            ],
            None,
            None,
            Duration::from_secs(5),
            1024,
            &[("PATH", "/usr/bin:/bin"), ("LC_ALL", "C.UTF-8")],
            &[],
        )
        .unwrap();
        assert_eq!(out.status_code, 0);
        let expected_home = std::env::var("HOME").unwrap_or_default();
        let expected_lang = std::env::var("LANG").unwrap_or_default();
        assert_eq!(
            out.stdout,
            format!("/usr/bin:/bin|{expected_home}|{expected_lang}|unset")
        );

        let mut probe = diagnostic_command("env");
        let output = probe.output().expect("spawn env");
        let env_dump = String::from_utf8_lossy(&output.stdout);
        assert!(
            !env_dump
                .lines()
                .any(|line| line.starts_with("OPENDESIGN_API_KEY=")),
            "allowlisted env must not contain provider API keys"
        );
        assert!(
            env_dump.lines().any(|line| line.starts_with("PATH=")),
            "allowlisted env must preserve PATH"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_wait_child_until_deadline_returns_false_for_live_child() {
        let mut child = scrubbed_command("/bin/sh")
            .args(["-c", "exec sleep 30"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn live child");
        let started = Instant::now();
        let reaped = wait_child_until(&mut child, Instant::now() + Duration::from_millis(80));
        assert!(!reaped);
        assert!(
            started.elapsed() < Duration::from_millis(1200),
            "wait_child_until blocked past deadline: {:?}",
            started.elapsed()
        );
        let _ = child.kill();
        assert!(wait_child_until(
            &mut child,
            Instant::now() + Duration::from_secs(2)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn test_terminate_child_group_reaps_and_reports_success() {
        let mut child = scrubbed_command("/bin/sh")
            .args(["-c", "sleep 30"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn child group");
        assert!(terminate_child_group(&mut child));
    }
}
