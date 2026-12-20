use super::{HA_CONNECT_TIMEOUT, MAX_HA_RESPONSE_BYTES, MAX_OUTPUT_BYTES, req_str};
use crate::proc::run_command_with_timeout;
use crate::security::{Config, redact_secrets};
use serde_json::{Value, json};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Debug)]
struct AdbDevice {
    serial: String,
    model: String,
    transport: String,
}

pub(super) fn normalize_model_name(s: &str) -> String {
    s.trim().replace('-', "_").to_ascii_lowercase()
}

fn find_target_adb_device(preferred_model: &str) -> Result<Option<AdbDevice>, String> {
    let out = run_command_with_timeout(
        "adb",
        &["devices", "-l"],
        None,
        None,
        Duration::from_secs(5),
        16 * 1024,
    )?;
    if out.status_code != 0 {
        return Err(format!("adb devices failed: {}", out.stderr.trim()));
    }

    let target_norm = normalize_model_name(preferred_model);
    let mut devices = Vec::new();
    for line in out.stdout.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 || parts[1] != "device" {
            continue;
        }
        let serial = parts[0].to_string();
        let model = parts
            .iter()
            .find_map(|p| p.strip_prefix("model:"))
            .unwrap_or("")
            .to_string();
        let transport = if serial.starts_with("emulator-") {
            "emulator".to_string()
        } else if serial.contains(':') {
            "wireless_adb".to_string()
        } else {
            "usb_adb".to_string()
        };
        devices.push(AdbDevice {
            serial,
            model,
            transport,
        });
    }

    if !target_norm.is_empty()
        && let Some(found) = devices
            .iter()
            .position(|d| !d.model.is_empty() && normalize_model_name(&d.model) == target_norm)
    {
        return Ok(Some(devices.remove(found)));
    }
    if let Some(found) = devices
        .iter()
        .position(|d| !d.serial.starts_with("emulator-"))
    {
        return Ok(Some(devices.remove(found)));
    }
    Ok(None)
}

pub(super) fn parse_ha_host_port(url: &str) -> Result<(String, u16), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| "only local http:// HA URL is supported".to_string())?;
    let host_port = rest.split('/').next().unwrap_or(rest);
    if host_port.is_empty() {
        return Err("HA host must not be empty".to_string());
    }
    if let Some((h, p)) = host_port.split_once(':') {
        if h.is_empty() {
            return Err("HA host must not be empty".to_string());
        }
        let port = p
            .parse::<u16>()
            .map_err(|_| "invalid HA port".to_string())?;
        if port == 0 {
            return Err("invalid HA port".to_string());
        }
        Ok((h.to_string(), port))
    } else {
        Ok((host_port.to_string(), 80))
    }
}

pub(super) fn validate_ha_token(raw: &str) -> Result<String, String> {
    let token = raw.trim();
    if token.is_empty() {
        return Err("HA token file is empty".to_string());
    }
    if token.chars().any(|c| c.is_control()) {
        return Err("HA token contains disallowed control characters".to_string());
    }
    Ok(token.to_string())
}

fn ha_http_request(
    config: &Config,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(u16, String), String> {
    let raw_token = fs::read_to_string(&config.ha_token_file)
        .map_err(|e| format!("failed to read HA token file: {e}"))?;
    let token = validate_ha_token(&raw_token)?;
    let (host, port) = parse_ha_host_port(&config.ha_url)?;
    let addr = format!("{host}:{port}");
    let sock_addrs: Vec<_> = addr
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve HA ({addr}): {e}"))?
        .collect();
    if sock_addrs.is_empty() {
        return Err(format!("failed to resolve HA ({addr}): no addresses"));
    }
    let mut last_err = None;
    let mut stream_opt = None;
    for sock_addr in sock_addrs {
        match TcpStream::connect_timeout(&sock_addr, HA_CONNECT_TIMEOUT) {
            Ok(s) => {
                stream_opt = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let mut stream = stream_opt.ok_or_else(|| {
        format!(
            "failed to connect HA ({addr}): {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no reachable address".to_string())
        )
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let payload = body.unwrap_or("");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n"
    );
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    req.push_str(payload);

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("HA write failed: {e}"))?;

    let mut resp = Vec::new();
    stream
        .take(MAX_HA_RESPONSE_BYTES + 1)
        .read_to_end(&mut resp)
        .map_err(|e| format!("HA read failed: {e}"))?;
    if resp.len() as u64 > MAX_HA_RESPONSE_BYTES {
        return Err(format!(
            "HA response exceeded {MAX_HA_RESPONSE_BYTES} byte safety cap"
        ));
    }
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, resp_body.to_string()))
}

fn ha_mobile_overview(config: &Config) -> (Vec<Value>, Vec<String>) {
    let mut mobile_entities = Vec::new();
    let mut notify_services = Vec::new();

    if let Ok((200, body)) = ha_http_request(config, "GET", "/api/states", None)
        && let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&body)
    {
        for item in items {
            let eid = item.get("entity_id").and_then(|v| v.as_str()).unwrap_or("");
            let low = eid.to_ascii_lowercase();
            if low.contains("sm_s948")
                || low.contains("s26")
                || low.contains("galaxy")
                || low.contains("mobile_app")
                || (low.starts_with("device_tracker.") && !low.contains("router"))
            {
                mobile_entities.push(json!({
                    "entity_id": eid,
                    "state": item.get("state").cloned().unwrap_or(Value::Null)
                }));
            }
        }
    }

    if let Ok((200, body)) = ha_http_request(config, "GET", "/api/services", None)
        && let Ok(Value::Array(domains)) = serde_json::from_str::<Value>(&body)
    {
        for dom in domains {
            if dom.get("domain").and_then(|v| v.as_str()) == Some("notify")
                && let Some(svcs) = dom.get("services").and_then(|v| v.as_object())
            {
                for k in svcs.keys() {
                    if k.starts_with("mobile_app_") {
                        notify_services.push(format!("notify.{k}"));
                    }
                }
            }
        }
    }

    (mobile_entities, notify_services)
}

pub(super) fn phone_status(config: &Config) -> Result<String, String> {
    let adb_dev = find_target_adb_device(&config.adb_model)?;
    let adb_info = if let Some(dev) = adb_dev {
        let batt = run_command_with_timeout(
            "adb",
            &["-s", &dev.serial, "shell", "dumpsys", "battery"],
            None,
            None,
            Duration::from_secs(6),
            8192,
        )
        .map(|o| {
            o.stdout
                .lines()
                .filter(|l| {
                    let t = l.trim();
                    t.starts_with("level:")
                        || t.starts_with("status:")
                        || t.starts_with("temperature:")
                        || t.starts_with("AC powered:")
                        || t.starts_with("USB powered:")
                        || t.starts_with("Wireless powered:")
                })
                .map(|l| l.trim().to_string())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

        let power = run_command_with_timeout(
            "adb",
            &["-s", &dev.serial, "shell", "dumpsys", "power"],
            None,
            None,
            Duration::from_secs(6),
            16 * 1024,
        )
        .map(|o| {
            o.stdout
                .lines()
                .filter(|l| l.contains("mWakefulness=") || l.contains("Display Power: state="))
                .take(4)
                .map(|l| l.trim().to_string())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

        let focus = run_command_with_timeout(
            "adb",
            &["-s", &dev.serial, "shell", "dumpsys", "window", "displays"],
            None,
            None,
            Duration::from_secs(6),
            32 * 1024,
        )
        .map(|o| {
            o.stdout
                .lines()
                .filter(|l| l.contains("mCurrentFocus") || l.contains("mFocusedApp"))
                .take(4)
                .map(|l| l.trim().to_string())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

        json!({
            "connected": true,
            "serial": dev.serial,
            "model": dev.model,
            "transport": dev.transport,
            "battery": batt,
            "power": power,
            "foreground": focus
        })
    } else {
        json!({
            "connected": false,
            "note": "No physical ADB device online on LAN (wireless ADB may be asleep or off-LAN)."
        })
    };

    let (ha_entities, ha_notify) = ha_mobile_overview(config);

    let out = json!({
        "adb": adb_info,
        "home_assistant": {
            "mobile_app_registered": !ha_entities.is_empty() || !ha_notify.is_empty(),
            "mobile_entities": ha_entities,
            "mobile_notify_services": ha_notify
        },
        "muse_android_node": "Muse natively exposes connected Android phone nodes (e.g. S26 Ultra) directly inside Muse."
    });
    serde_json::to_string_pretty(&out).map_err(|e| e.to_string())
}

pub(super) fn phone_list_files(args: &Value, config: &Config) -> Result<String, String> {
    let dir = req_str(args, "dir")?;
    if dir != "Download" && dir != "Documents" {
        return Err("dir must be 'Download' or 'Documents'".to_string());
    }
    let dev = find_target_adb_device(&config.adb_model)?
        .ok_or_else(|| "phone not connected via ADB on LAN".to_string())?;
    let target = format!("/sdcard/{dir}");
    let out = run_command_with_timeout(
        "adb",
        &["-s", &dev.serial, "shell", "ls", "-la", &target],
        None,
        None,
        Duration::from_secs(8),
        MAX_OUTPUT_BYTES,
    )?;
    if out.status_code != 0 {
        return Err(format!(
            "adb ls failed ({}): {}",
            out.status_code,
            out.stderr.trim()
        ));
    }

    let lines: Vec<&str> = out.stdout.lines().take(100).collect();
    let truncated = out.stdout.lines().count() > 100 || out.stdout_truncated;
    serde_json::to_string_pretty(&json!({
        "serial": dev.serial,
        "dir": target,
        "truncated": truncated,
        "entries": lines
    }))
    .map_err(|e| e.to_string())
}

pub(crate) fn send_phone_notification(
    config: &Config,
    title: &str,
    body: &str,
) -> Result<String, String> {
    phone_notify(&json!({ "title": title, "body": body }), config)
}

pub(super) fn phone_notify(args: &Value, config: &Config) -> Result<String, String> {
    let title = req_str(args, "title")?.trim();
    let body = req_str(args, "body")?.trim();
    if title.is_empty() || title.chars().count() > 100 {
        return Err("title must be 1..=100 characters".to_string());
    }
    if body.is_empty() || body.chars().count() > 500 {
        return Err("body must be 1..=500 characters".to_string());
    }

    let (_, ha_notify) = ha_mobile_overview(config);
    if let Some(svc) = ha_notify.first() {
        let svc_name = svc.strip_prefix("notify.").unwrap_or(svc);
        let payload = json!({ "title": title, "message": body }).to_string();
        let (code, resp) = ha_http_request(
            config,
            "POST",
            &format!("/api/services/notify/{svc_name}"),
            Some(&payload),
        )?;
        if (200..300).contains(&code) {
            return Ok(format!("sent via Home Assistant ({svc})"));
        }
        return Err(redact_secrets(
            &format!("HA notify ({svc}) returned HTTP {code}: {resp}"),
            config,
        ));
    }

    let Some(topic) = config.ntfy_topic.as_deref() else {
        return Err(
            "no HA mobile_app notify service registered and NTFY_TOPIC is not configured"
                .to_string(),
        );
    };
    if !topic
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("invalid NTFY_TOPIC format".to_string());
    }

    // Pass URL via stdin (-K -) so topic is not exposed in process arguments,
    // and use --data-raw so '@'-prefixed bodies never read local files.
    let curl_cfg = format!("url = \"https://ntfy.sh/{topic}\"\n");
    let header_title = format!("Title: {}", title.replace(['\r', '\n'], " "));
    let curl_args = ntfy_curl_args(&header_title, body);
    let out = run_command_with_timeout(
        "curl",
        &curl_args,
        None,
        Some(curl_cfg.as_bytes()),
        Duration::from_secs(12),
        4096,
    )?;
    if out.status_code != 0 {
        return Err(redact_secrets(
            &format!(
                "ntfy.sh send failed ({}): {}",
                out.status_code,
                out.stderr.trim()
            ),
            config,
        ));
    }
    Ok("sent via ntfy.sh fallback (HA mobile_app not yet registered)".to_string())
}

pub(super) fn ntfy_curl_args<'a>(header_title: &'a str, body: &'a str) -> [&'a str; 9] {
    [
        "-sS",
        "--max-time",
        "10",
        "-K",
        "-",
        "-H",
        header_title,
        "--data-raw",
        body,
    ]
}

pub(super) fn validate_and_quote_phone_url(raw: &str) -> Result<String, String> {
    let url = raw.trim();
    let Some(rest) = url.strip_prefix("https://") else {
        return Err("url must start with https:// and be <= 1024 chars".to_string());
    };
    if url.len() > 1024 || rest.is_empty() || rest.starts_with('/') {
        return Err("url must start with https:// and be <= 1024 chars".to_string());
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("url must not contain whitespace or control characters".to_string());
    }
    if url.chars().any(|c| {
        matches!(
            c,
            '\'' | '"' | '`' | '$' | '\\' | ';' | '|' | '<' | '>' | '(' | ')' | '{' | '}'
        )
    }) {
        return Err("url contains disallowed shell metacharacters".to_string());
    }
    // `adb shell` joins arguments and passes them to `/system/bin/sh -c` on Android.
    // Single-quoting guarantees characters like `&` in query strings remain literal.
    Ok(format!("'{url}'"))
}

pub(super) fn phone_open_url(args: &Value, config: &Config) -> Result<String, String> {
    if !config.allow_actions {
        return Err("action disabled (Phase 1)".to_string());
    }
    let quoted_url = validate_and_quote_phone_url(req_str(args, "url")?)?;

    let dev = find_target_adb_device(&config.adb_model)?
        .ok_or_else(|| "phone not connected via ADB on LAN".to_string())?;
    let out = run_command_with_timeout(
        "adb",
        &[
            "-s",
            &dev.serial,
            "shell",
            "am",
            "start",
            "-a",
            "android.intent.action.VIEW",
            "-d",
            &quoted_url,
        ],
        None,
        None,
        Duration::from_secs(8),
        4096,
    )?;
    if out.status_code != 0 {
        return Err(format!(
            "adb am start failed ({}): {}",
            out.status_code,
            out.stderr.trim()
        ));
    }
    Ok("URL opened on phone".to_string())
}
