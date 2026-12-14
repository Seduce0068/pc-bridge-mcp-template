use crate::mcp::{McpOutcome, handle_payload};
use crate::security::{Config, constant_time_eq};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;

pub fn serve(config: Arc<Config>) -> Result<(), String> {
    let listener = TcpListener::bind(&config.bind)
        .map_err(|e| format!("failed to bind {}: {e}", config.bind))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("failed to set listener nonblocking: {e}"))?;

    // INVARIANT (unix): signal-hook flips `shutdown` on SIGTERM/SIGINT (safe
    // wrapper; this crate forbids unsafe). The accept loop polls the flag,
    // stops accepting, then cancels and reaps all running dsh jobs.
    let shutdown = Arc::new(AtomicBool::new(false));
    #[cfg(unix)]
    {
        for signal in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
            signal_hook::flag::register(signal, Arc::clone(&shutdown))
                .map_err(|e| format!("failed to register shutdown signal: {e}"))?;
        }
    }

    eprintln!("pc-bridge-mcp listening on http://{}", config.bind);

    loop {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let cfg = Arc::clone(&config);
                thread::spawn(move || {
                    let _ = stream.set_nonblocking(false);
                    handle_connection(stream, &cfg);
                });
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => {
                eprintln!("accept error: {e}");
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    let report = crate::dsh_jobs::shutdown_all_running_jobs(crate::dsh_jobs::SHUTDOWN_GRACE);
    if !report.still_running.is_empty() || report.remaining_in_flight_spawns > 0 {
        eprintln!(
            "WARN: pc-bridge-mcp shutdown grace elapsed: stopped={}/{}, still_running={:?}, in_flight_spawns={}",
            report.stopped,
            report.requested,
            report.still_running,
            report.remaining_in_flight_spawns
        );
    } else if report.requested > 0 {
        eprintln!(
            "pc-bridge-mcp stopped {}/{} running dsh job(s) on shutdown",
            report.stopped, report.requested
        );
    }
    Ok(())
}

struct HttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: String,
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        _ => "Error",
    }
}

fn read_request(stream: &mut TcpStream) -> Result<HttpRequest, (u16, &'static str)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let n = reader
        .read_line(&mut request_line)
        .map_err(|_| (400, "bad request"))?;
    if n == 0 {
        return Err((400, "empty request"));
    }

    let mut parts = request_line
        .trim_end_matches(['\r', '\n'])
        .split_whitespace();
    let method = parts.next().ok_or((400, "missing method"))?.to_string();
    let raw_target = parts.next().ok_or((400, "missing target"))?;
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_string();

    let mut headers = HashMap::new();
    let mut total_header_bytes = request_line.len();
    loop {
        let mut line = String::new();
        let read = reader
            .read_line(&mut line)
            .map_err(|_| (400, "header read error"))?;
        if read == 0 {
            break;
        }
        total_header_bytes += read;
        if total_header_bytes > MAX_HEADER_BYTES {
            return Err((431, "headers too large"));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let body_bytes = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        read_chunked(&mut reader)?
    } else if let Some(len_str) = headers.get("content-length") {
        let len = len_str
            .parse::<usize>()
            .map_err(|_| (400, "invalid content-length"))?;
        if len > MAX_BODY_BYTES {
            return Err((413, "payload too large"));
        }
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|_| (400, "incomplete body"))?;
        buf
    } else {
        Vec::new()
    };

    let body = String::from_utf8(body_bytes).map_err(|_| (400, "body must be utf-8"))?;
    Ok(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn read_chunked<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, (u16, &'static str)> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader
            .read_line(&mut size_line)
            .map_err(|_| (400, "invalid chunk"))?;
        if n == 0 {
            return Err((400, "unexpected eof in chunked body"));
        }
        let hex = size_line.trim().split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex, 16).map_err(|_| (400, "invalid chunk size"))?;
        if size == 0 {
            // Drain trailing headers/CRLF
            let mut tail = String::new();
            let _ = reader.read_line(&mut tail);
            break;
        }
        if out.len().saturating_add(size) > MAX_BODY_BYTES {
            return Err((413, "payload too large"));
        }
        let mut buf = vec![0u8; size];
        reader
            .read_exact(&mut buf)
            .map_err(|_| (400, "incomplete chunk"))?;
        out.extend_from_slice(&buf);
        let mut crlf = String::new();
        let _ = reader.read_line(&mut crlf);
    }
    Ok(out)
}

fn send_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    content_type: Option<&str>,
    body: &[u8],
) {
    let mut head = format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\n");
    if let Some(ct) = content_type {
        head.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let _ = stream.write_all(head.as_bytes());
    if !body.is_empty() {
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();
}

fn handle_connection(mut stream: TcpStream, config: &Config) {
    let req = match read_request(&mut stream) {
        Ok(r) => r,
        Err((code, msg)) => {
            let body = format!("{{\"error\":\"{msg}\"}}");
            send_response(
                &mut stream,
                code,
                reason_phrase(code),
                &[],
                Some("application/json"),
                body.as_bytes(),
            );
            return;
        }
    };

    if req.path == "/healthz" && req.method == "GET" {
        send_response(
            &mut stream,
            200,
            "OK",
            &[],
            Some("application/json"),
            br#"{"ok":true}"#,
        );
        return;
    }

    if req.path != "/mcp" {
        send_response(
            &mut stream,
            404,
            "Not Found",
            &[],
            Some("application/json"),
            br#"{"error":"not found"}"#,
        );
        return;
    }

    let provided = req
        .headers
        .get("x-bridge-token")
        .map(String::as_str)
        .unwrap_or("");
    if !constant_time_eq(provided.as_bytes(), config.token.as_bytes()) {
        send_response(
            &mut stream,
            401,
            "Unauthorized",
            &[],
            Some("application/json"),
            br#"{"error":"unauthorized"}"#,
        );
        return;
    }

    let session_id = req
        .headers
        .get("mcp-session-id")
        .map(String::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
        .unwrap_or("pc-bridge-session-1");

    match req.method.as_str() {
        "POST" => match handle_payload(&req.body, config) {
            McpOutcome::Json(val) => {
                let text = serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_string());
                send_response(
                    &mut stream,
                    200,
                    "OK",
                    &[("Mcp-Session-Id", session_id)],
                    Some("application/json"),
                    text.as_bytes(),
                );
            }
            McpOutcome::AcceptedEmpty => {
                send_response(
                    &mut stream,
                    202,
                    "Accepted",
                    &[("Mcp-Session-Id", session_id)],
                    None,
                    &[],
                );
            }
        },
        "DELETE" => {
            send_response(&mut stream, 204, "No Content", &[], None, &[]);
        }
        "GET" => {
            send_response(
                &mut stream,
                405,
                "Method Not Allowed",
                &[("Allow", "POST, DELETE")],
                Some("application/json"),
                br#"{"error":"method not allowed"}"#,
            );
        }
        _ => {
            send_response(
                &mut stream,
                405,
                "Method Not Allowed",
                &[("Allow", "POST, DELETE")],
                Some("application/json"),
                br#"{"error":"method not allowed"}"#,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::path::PathBuf;

    fn test_cfg() -> Config {
        Config {
            bind: "127.0.0.1:0".to_string(),
            token: "test-http-token-12345".to_string(),
            allowed_roots: vec![PathBuf::from("/tmp")],
            allow_actions: false,
            allow_danger_full_access: false,
            max_concurrent_dsh_jobs: 10,
            adb_model: "TEST-MODEL".to_string(),
            ha_url: "http://127.0.0.1:8123".to_string(),
            ha_token_file: PathBuf::from("/nonexistent"),
            ntfy_topic: None,
            audit_log_path: PathBuf::from("/tmp/pc-bridge-http-test-audit.jsonl"),
            hub_root: PathBuf::from("/tmp/pc-bridge-http-test-hub"),
        }
    }

    fn send_raw_http(cfg: &Config, raw_req: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg_clone = cfg.clone();
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            handle_connection(stream, &cfg_clone);
        });

        let mut client = TcpStream::connect(addr).unwrap();
        client.write_all(raw_req.as_bytes()).unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        handle.join().unwrap();
        resp
    }

    #[test]
    fn test_read_chunked_valid_and_errors() {
        let mut cur = Cursor::new(b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".as_slice());
        assert_eq!(read_chunked(&mut cur).unwrap(), b"hello world");

        let mut bad_hex = Cursor::new(b"zz\r\n".as_slice());
        assert_eq!(read_chunked(&mut bad_hex).unwrap_err().0, 400);

        let mut eof = Cursor::new(b"".as_slice());
        assert_eq!(read_chunked(&mut eof).unwrap_err().0, 400);

        // Huge hex chunk size must return 413 without overflowing out.len() + size.
        let mut overflow = Cursor::new(b"ffffffffffffffff\r\n".as_slice());
        assert_eq!(read_chunked(&mut overflow).unwrap_err().0, 413);
    }

    #[test]
    fn test_http_endpoints_and_auth() {
        let cfg = test_cfg();

        let health = send_raw_http(&cfg, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(health.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(health.ends_with(r#"{"ok":true}"#));

        let not_found = send_raw_http(&cfg, "GET /other HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(not_found.starts_with("HTTP/1.1 404 Not Found\r\n"));

        let unauth = send_raw_http(
            &cfg,
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: wrong\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized\r\n"));

        let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let ok = send_raw_http(
            &cfg,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: {}\r\nContent-Length: {}\r\n\r\n{}",
                cfg.token,
                body.len(),
                body
            ),
        );
        assert!(ok.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(ok.contains("\"result\":{}"));

        let del = send_raw_http(
            &cfg,
            &format!(
                "DELETE /mcp HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: {}\r\n\r\n",
                cfg.token
            ),
        );
        assert!(del.starts_with("HTTP/1.1 204 No Content\r\n"));

        let get_mcp = send_raw_http(
            &cfg,
            &format!(
                "GET /mcp HTTP/1.1\r\nHost: localhost\r\nX-Bridge-Token: {}\r\n\r\n",
                cfg.token
            ),
        );
        assert!(get_mcp.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));

        let too_large = send_raw_http(
            &cfg,
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9999999\r\n\r\n",
        );
        assert!(too_large.starts_with("HTTP/1.1 413 Payload Too Large\r\n"));
    }
}
