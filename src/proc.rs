use crate::security::{scrubbed_command, trim_incomplete_utf8_tail};
use std::io::{ErrorKind, Read, Write};
use std::path::Path;
use std::process::Stdio;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const TIMEOUT_PIPE_REAP_GRACE: Duration = Duration::from_millis(200);

#[derive(Debug)]
pub struct CmdOutput {
    pub status_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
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

pub fn run_command_with_timeout(
    prog: &str,
    args: &[&str],
    cwd: Option<&Path>,
    stdin_data: Option<&[u8]>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<CmdOutput, String> {
    let mut cmd = scrubbed_command(prog);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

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

    let reap_pipes_bounded = |t_in: Option<(thread::JoinHandle<()>, mpsc::Receiver<()>)>,
                              t_out: thread::JoinHandle<()>,
                              rx_out: mpsc::Receiver<(String, bool)>,
                              t_err: thread::JoinHandle<()>,
                              rx_err: mpsc::Receiver<(String, bool)>| {
        let deadline = Instant::now() + TIMEOUT_PIPE_REAP_GRACE;
        if let Some((handle, rx_in)) = t_in {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rx_in.recv_timeout(rem).is_ok() {
                let _ = handle.join();
            }
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rx_out.recv_timeout(rem).is_ok() {
            let _ = t_out.join();
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rx_err.recv_timeout(rem).is_ok() {
            let _ = t_err.join();
        }
    };

    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if started.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    reap_pipes_bounded(t_in, t_out, rx_out, t_err, rx_err);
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
                let _ = child.kill();
                let _ = child.wait();
                reap_pipes_bounded(t_in, t_out, rx_out, t_err, rx_err);
                return Err(format!("wait failed for {prog}: {e}"));
            }
        }
    };

    if let Some((handle, _rx_in)) = t_in {
        let _ = handle.join();
    }
    let _ = t_out.join();
    let _ = t_err.join();
    let (stdout, stdout_truncated) = rx_out.try_recv().unwrap_or_else(|_| (String::new(), false));
    let (stderr, _) = rx_err.try_recv().unwrap_or_else(|_| (String::new(), false));

    Ok(CmdOutput {
        status_code: status.code().unwrap_or(-1),
        stdout,
        stderr,
        stdout_truncated,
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
}
