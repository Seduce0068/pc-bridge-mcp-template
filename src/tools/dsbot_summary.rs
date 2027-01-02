//! DS Bot run summary fetch, bounded streaming readers, and sanitization.

#[path = "dsbot_summary_parser.rs"]
mod parser;
#[path = "dsbot_status.rs"]
mod status;

use crate::security::{Config, redact_known_secrets, redact_secrets};
use parser::DsbotSummaryJsonParser;
use serde_json::{Value, json};
use std::io::{Cursor, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::time::{Duration, Instant};

use super::{
    CONNECT_TIMEOUT, DSBOT_SUMMARY_CONNECT_TIMEOUT, DSBOT_SUMMARY_IO_TIMEOUT,
    DSBOT_SUMMARY_MAX_ERROR_CHARS, DSBOT_SUMMARY_MAX_HEADER_BYTES,
    DSBOT_SUMMARY_MAX_RESPONSE_BYTES, DSBOT_SUMMARY_MAX_RUNS, DSBOT_SUMMARY_TOTAL_TIMEOUT,
    IO_TIMEOUT, MAX_HTTP_RESPONSE_BYTES, contains_forbidden_dsbot_marker, is_valid_run_id,
};

pub(super) const DEFAULT_DSBOT_OUTPUT_TAIL_BYTES: usize = status::DEFAULT_DSBOT_OUTPUT_TAIL_BYTES;
pub(super) const MAX_DSBOT_OUTPUT_TAIL_BYTES: usize = status::MAX_DSBOT_OUTPUT_TAIL_BYTES;
pub(super) const DSBOT_STALE_QUEUED_THRESHOLD_SECS: u64 = 30 * 60;

pub(super) fn summarize_dsbot_run_status_body(
    config: &Config,
    body: &Value,
    now_unix_secs: u64,
) -> Value {
    status::summarize_dsbot_run_status_body(config, body, now_unix_secs)
}

pub(super) fn summarize_dsbot_single_run_with_output(
    config: &Config,
    body: &Value,
    now_unix_secs: u64,
    tail_bytes: usize,
) -> Value {
    status::summarize_dsbot_single_run_with_output(config, body, now_unix_secs, tail_bytes)
}

#[cfg(test)]
pub(crate) fn dsbot_summary_json_from_api_body(
    config: &Config,
    body: &str,
    now_unix_secs: u64,
) -> String {
    let mut parser = DsbotSummaryJsonParser::new(body.as_bytes());
    match parser.parse_envelope() {
        Ok(runs) => build_dsbot_summary_json(config, runs, now_unix_secs),
        Err(_) => dsbot_summary_unavailable_json("error"),
    }
}
pub(super) fn dsbot_summary_unavailable_json(reason: &str) -> String {
    json!({
        "status": "unavailable",
        "reason": reason,
        "running_count": 0,
        "runs": [],
    })
    .to_string()
}

#[derive(Clone, Copy)]
pub(super) struct DsbotSummaryLimits {
    pub(super) connect_timeout: Duration,
    pub(super) io_timeout: Duration,
    pub(super) total_timeout: Duration,
    pub(super) max_response_bytes: usize,
}

impl Default for DsbotSummaryLimits {
    fn default() -> Self {
        Self {
            connect_timeout: DSBOT_SUMMARY_CONNECT_TIMEOUT,
            io_timeout: DSBOT_SUMMARY_IO_TIMEOUT,
            total_timeout: DSBOT_SUMMARY_TOTAL_TIMEOUT,
            max_response_bytes: DSBOT_SUMMARY_MAX_RESPONSE_BYTES,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DsbotSummaryFailure {
    Unreachable,
    Timeout,
    ResponseTooLarge,
    Error,
}

impl DsbotSummaryFailure {
    pub(super) fn reason(self) -> &'static str {
        match self {
            Self::Unreachable => "unreachable",
            Self::Timeout => "timeout",
            Self::ResponseTooLarge => "response_too_large",
            Self::Error => "error",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DsbotSummaryParseError {
    Timeout,
    ResponseTooLarge,
    Malformed,
    Io,
}

#[derive(Debug, Default)]
struct RawDsbotTarget {
    kind: Option<String>,
    name: Option<String>,
    id: Option<String>,
}

#[derive(Debug, Default)]
pub(super) struct RawDsbotRun {
    run_id: Option<String>,
    target: RawDsbotTarget,
    mode: Option<String>,
    status: Option<String>,
    created_at: Option<String>,
    started_at: Option<String>,
    finished_at: Option<String>,
    error_code: Option<String>,
    error_message: Option<String>,
}

pub(super) fn fetch_dsbot_runs_summary(
    port: u16,
    token: &str,
    limits: DsbotSummaryLimits,
) -> Result<Vec<RawDsbotRun>, DsbotSummaryFailure> {
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    let started_at = Instant::now();
    let mut stream = match TcpStream::connect_timeout(&addr, limits.connect_timeout) {
        Ok(stream) => stream,
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ) =>
        {
            return Err(DsbotSummaryFailure::Timeout);
        }
        Err(_) => return Err(DsbotSummaryFailure::Unreachable),
    };
    let _ = stream.set_read_timeout(Some(limits.io_timeout));
    let _ = stream.set_write_timeout(Some(limits.io_timeout));
    let deadline = started_at + limits.total_timeout;

    let request = format!(
        "GET /v1/runs?limit={DSBOT_SUMMARY_MAX_RUNS} HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Authorization: Bearer {token}\r\n\
         Accept: application/json\r\n\
         Connection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(map_dsbot_summary_io_error)?;

    let mut raw_headers = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if Instant::now() >= deadline {
            return Err(DsbotSummaryFailure::Timeout);
        }
        let read = stream
            .read(&mut chunk)
            .map_err(map_dsbot_summary_io_error)?;
        if read == 0 {
            return Err(DsbotSummaryFailure::Error);
        }
        raw_headers.extend_from_slice(&chunk[..read]);
        if let Some(pos) = raw_headers.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw_headers.len() > DSBOT_SUMMARY_MAX_HEADER_BYTES {
            return Err(DsbotSummaryFailure::Error);
        }
    };
    let header_text =
        std::str::from_utf8(&raw_headers[..header_end]).map_err(|_| DsbotSummaryFailure::Error)?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().ok_or(DsbotSummaryFailure::Error)?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or(DsbotSummaryFailure::Error)?;
    if !(200..=299).contains(&status_code) {
        return Err(DsbotSummaryFailure::Error);
    }
    let is_chunked = lines.any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });

    let leftover = raw_headers[header_end..].to_vec();
    let raw_body = Cursor::new(leftover).chain(stream);
    let bounded = BoundedSummaryReader {
        inner: raw_body,
        remaining: limits.max_response_bytes,
        deadline,
    };
    let body: Box<dyn Read> = if is_chunked {
        Box::new(ChunkedSummaryReader::new(bounded))
    } else {
        Box::new(bounded)
    };
    let mut parser = DsbotSummaryJsonParser::new(body);
    parser.parse_envelope().map_err(|err| match err {
        DsbotSummaryParseError::Timeout => DsbotSummaryFailure::Timeout,
        DsbotSummaryParseError::ResponseTooLarge => DsbotSummaryFailure::ResponseTooLarge,
        DsbotSummaryParseError::Malformed | DsbotSummaryParseError::Io => {
            DsbotSummaryFailure::Error
        }
    })
}

fn map_dsbot_summary_io_error(err: std::io::Error) -> DsbotSummaryFailure {
    if matches!(
        err.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ) || err.to_string().contains("summary_timeout")
    {
        DsbotSummaryFailure::Timeout
    } else if err.to_string().contains("summary_size_limit") {
        DsbotSummaryFailure::ResponseTooLarge
    } else {
        DsbotSummaryFailure::Error
    }
}

struct BoundedSummaryReader<R: Read> {
    inner: R,
    remaining: usize,
    deadline: Instant,
}

impl<R: Read> Read for BoundedSummaryReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if Instant::now() >= self.deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "summary_timeout",
            ));
        }
        if self.remaining == 0 {
            return Err(std::io::Error::other("summary_size_limit"));
        }
        let max = buf.len().min(self.remaining);
        let read = self.inner.read(&mut buf[..max])?;
        self.remaining -= read;
        Ok(read)
    }
}

enum ChunkedSummaryState {
    Size,
    Data,
    DataCrlf,
    Done,
}

struct ChunkedSummaryReader<R: Read> {
    inner: R,
    remaining: usize,
    state: ChunkedSummaryState,
}

impl<R: Read> ChunkedSummaryReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            remaining: 0,
            state: ChunkedSummaryState::Size,
        }
    }

    fn read_byte(&mut self) -> std::io::Result<u8> {
        let mut buf = [0u8; 1];
        loop {
            match self.inner.read(&mut buf) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "truncated chunked response",
                    ));
                }
                Ok(_) => return Ok(buf[0]),
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
    }

    fn read_chunk_size(&mut self) -> std::io::Result<usize> {
        let mut line = Vec::with_capacity(16);
        loop {
            let byte = self.read_byte()?;
            if byte == b'\n' {
                break;
            }
            if byte != b'\r' {
                if line.len() >= 64 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "chunk size line too long",
                    ));
                }
                line.push(byte);
            }
        }
        let text = std::str::from_utf8(&line).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid chunk size")
        })?;
        let hex = text.split(';').next().unwrap_or("").trim();
        if hex.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "empty chunk size",
            ));
        }
        usize::from_str_radix(hex, 16)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid chunk size"))
    }
}

impl<R: Read> Read for ChunkedSummaryReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            match self.state {
                ChunkedSummaryState::Done => return Ok(0),
                ChunkedSummaryState::Size => {
                    let size = self.read_chunk_size()?;
                    if size == 0 {
                        self.state = ChunkedSummaryState::Done;
                        return Ok(0);
                    }
                    self.remaining = size;
                    self.state = ChunkedSummaryState::Data;
                }
                ChunkedSummaryState::Data => {
                    let take = buf.len().min(self.remaining);
                    let read = self.inner.read(&mut buf[..take])?;
                    if read == 0 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "truncated chunked response",
                        ));
                    }
                    self.remaining -= read;
                    if self.remaining == 0 {
                        self.state = ChunkedSummaryState::DataCrlf;
                    }
                    return Ok(read);
                }
                ChunkedSummaryState::DataCrlf => {
                    let cr = self.read_byte()?;
                    let lf = self.read_byte()?;
                    if cr != b'\r' || lf != b'\n' {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "malformed chunk terminator",
                        ));
                    }
                    self.state = ChunkedSummaryState::Size;
                }
            }
        }
    }
}

fn push_bounded(out: &mut Vec<u8>, bytes: &[u8], max_bytes: usize) {
    for byte in bytes {
        if out.len() >= max_bytes {
            return;
        }
        out.push(*byte);
    }
}

fn raw_run_contains_forbidden_marker(run: &RawDsbotRun) -> bool {
    [
        run.run_id.as_deref(),
        run.target.kind.as_deref(),
        run.target.name.as_deref(),
        run.target.id.as_deref(),
        run.mode.as_deref(),
        run.status.as_deref(),
        run.created_at.as_deref(),
        run.started_at.as_deref(),
        run.finished_at.as_deref(),
        run.error_code.as_deref(),
        run.error_message.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(contains_forbidden_dsbot_marker)
}

fn sanitize_dsbot_text(value: &str, max_chars: usize) -> String {
    let normalized: String = value
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    truncate_chars(normalized.trim(), max_chars)
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_string();
    }
    let mut out: String = value.chars().take(max_chars).collect();
    out.push_str("...");
    out
}

fn sanitize_dsbot_enum(raw: Option<&str>, allowed: &[&str]) -> String {
    let value = raw.unwrap_or("").trim().to_ascii_lowercase();
    if allowed.contains(&value.as_str()) {
        value
    } else {
        "unknown".to_string()
    }
}

fn dsbot_status_is_terminal(status: &str) -> bool {
    matches!(status, "completed" | "failed" | "stopped")
}

pub(super) fn build_dsbot_summary_json(
    config: &Config,
    raw_runs: Vec<RawDsbotRun>,
    now_unix_secs: u64,
) -> String {
    let mut runs = Vec::new();
    for raw in raw_runs {
        if let Some(run) = sanitize_dsbot_run(config, raw, now_unix_secs) {
            runs.push(run);
            if runs.len() >= DSBOT_SUMMARY_MAX_RUNS {
                break;
            }
        }
    }
    let running_count = runs
        .iter()
        .filter(|run| run["status"].as_str() == Some("running"))
        .count();
    json!({
        "status": "ok",
        "reason": Value::Null,
        "running_count": running_count,
        "runs": runs,
    })
    .to_string()
}

fn sanitize_dsbot_run(config: &Config, raw: RawDsbotRun, now_unix_secs: u64) -> Option<Value> {
    if raw_run_contains_forbidden_marker(&raw) {
        return None;
    }
    let run_id = raw.run_id.as_deref().map(str::trim).unwrap_or("");
    if !is_valid_run_id(run_id) || contains_forbidden_dsbot_marker(run_id) {
        return None;
    }
    let target_kind = sanitize_dsbot_enum(raw.target.kind.as_deref(), &["bot", "group"]);
    let target_name = sanitize_dsbot_text(raw.target.name.as_deref().unwrap_or("unknown"), 64);
    if target_name.is_empty() || contains_forbidden_dsbot_marker(&target_name) {
        return None;
    }
    let status = sanitize_dsbot_enum(
        raw.status.as_deref(),
        &[
            "queued",
            "running",
            "completed",
            "failed",
            "stopped",
            "needs_verification",
            "waiting_human",
        ],
    );
    let mode = sanitize_dsbot_enum(raw.mode.as_deref(), &["chat", "task"]);
    let created_at = normalize_dsbot_timestamp(raw.created_at.as_deref());
    let started_at = normalize_dsbot_timestamp(raw.started_at.as_deref());
    let finished_at = normalize_dsbot_timestamp(raw.finished_at.as_deref());
    let created_ms = created_at.as_deref().and_then(parse_dsbot_utc_timestamp_ms);
    let started_ms = started_at.as_deref().and_then(parse_dsbot_utc_timestamp_ms);
    let finished_ms = finished_at
        .as_deref()
        .and_then(parse_dsbot_utc_timestamp_ms);
    let now_ms = (now_unix_secs as i64).saturating_mul(1000);
    let elapsed_secs = if let (Some(start), Some(finish)) = (started_ms, finished_ms) {
        Some(((finish - start).max(0) / 1000) as u64)
    } else if let Some(start) = started_ms
        && !dsbot_status_is_terminal(&status)
    {
        Some(((now_ms - start).max(0) / 1000) as u64)
    } else {
        None
    };
    let stale_queued = status == "queued"
        && started_ms.is_none()
        && created_ms.is_some_and(|created| {
            ((now_ms - created).max(0) / 1000) as u64 >= DSBOT_STALE_QUEUED_THRESHOLD_SECS
        });
    let error = sanitize_dsbot_error(
        config,
        raw.error_code.as_deref(),
        raw.error_message.as_deref(),
    );
    if error
        .as_deref()
        .is_some_and(contains_forbidden_dsbot_marker)
    {
        return None;
    }
    Some(json!({
        "run_id": run_id,
        "target_kind": target_kind,
        "target_name": target_name,
        "status": status,
        "mode": mode,
        "created_at": created_at,
        "started_at": started_at,
        "finished_at": finished_at,
        "elapsed_secs": elapsed_secs,
        "stale_queued": stale_queued,
        "error": error,
    }))
}

fn sanitize_dsbot_error(
    config: &Config,
    code: Option<&str>,
    message: Option<&str>,
) -> Option<String> {
    let code = code.map(str::trim).filter(|s| !s.is_empty());
    let message = message.map(str::trim).filter(|s| !s.is_empty());
    let combined = match (code, message) {
        (Some(code), Some(message)) => format!("{code}: {message}"),
        (Some(code), None) => code.to_string(),
        (None, Some(message)) => message.to_string(),
        (None, None) => return None,
    };
    if contains_forbidden_dsbot_marker(&combined) {
        return None;
    }
    let redacted = redact_secrets(&combined, config);
    let normalized = sanitize_dsbot_text(&redacted, DSBOT_SUMMARY_MAX_ERROR_CHARS);
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

fn normalize_dsbot_timestamp(raw: Option<&str>) -> Option<String> {
    let value = raw?.trim();
    if value.len() > 32 || !value.is_ascii() {
        return None;
    }
    parse_dsbot_utc_timestamp_ms(value)?;
    Some(value.to_string())
}

fn parse_dsbot_utc_timestamp_ms(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year = parse_ascii_digits(&bytes[0..4])? as i64;
    let month = parse_ascii_digits(&bytes[5..7])? as i64;
    let day = parse_ascii_digits(&bytes[8..10])? as i64;
    let hour = parse_ascii_digits(&bytes[11..13])? as i64;
    let minute = parse_ascii_digits(&bytes[14..16])? as i64;
    let second = parse_ascii_digits(&bytes[17..19])? as i64;
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let mut idx = 19;
    let mut millis = 0i64;
    if bytes.get(idx) == Some(&b'.') {
        idx += 1;
        let start = idx;
        let mut frac_digits = 0;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            if frac_digits < 3 {
                millis = millis * 10 + i64::from(bytes[idx] - b'0');
                frac_digits += 1;
            }
            idx += 1;
        }
        if idx == start {
            return None;
        }
        while frac_digits < 3 {
            millis *= 10;
            frac_digits += 1;
        }
    }
    if bytes.get(idx) != Some(&b'Z') || idx + 1 != bytes.len() {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(((days * 86_400 + hour * 3_600 + minute * 60 + second) * 1_000) + millis)
}

fn parse_ascii_digits(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut value = 0u64;
    for byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u64::from(byte - b'0'))?;
    }
    Some(value)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = (month + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

pub(super) struct LoopbackHttpResponse {
    pub(super) status_code: u16,
    pub(super) body_json: Value,
}

pub(super) fn send_loopback_http(
    port: u16,
    method: &str,
    path: &str,
    bearer_token: &str,
    idempotency_key: Option<&str>,
    body: Option<&[u8]>,
    config: &Config,
) -> Result<LoopbackHttpResponse, String> {
    if port == 0 {
        return Err("invalid DS Bot Local API port: 0".to_string());
    }
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).map_err(|e| {
        redact_secrets(
            &format!("failed to connect to DS Bot Local API on 127.0.0.1:{port}: {e}"),
            config,
        )
    })?;
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Authorization: Bearer {bearer_token}\r\n\
         Accept: application/json\r\n\
         Connection: close\r\n"
    );
    if let Some(key) = idempotency_key {
        req.push_str(&format!("Idempotency-Key: {key}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        ));
    }
    req.push_str("\r\n");

    let mut wire = req.into_bytes();
    if let Some(b) = body {
        wire.extend_from_slice(b);
    }
    stream.write_all(&wire).map_err(|e| {
        redact_secrets(
            &format!("failed to write request to DS Bot Local API: {e}"),
            config,
        )
    })?;

    let mut raw_resp = Vec::new();
    let mut limited = stream.take((MAX_HTTP_RESPONSE_BYTES + 1) as u64);
    limited.read_to_end(&mut raw_resp).map_err(|e| {
        redact_secrets(
            &format!("failed to read response from DS Bot Local API: {e}"),
            config,
        )
    })?;
    if raw_resp.len() > MAX_HTTP_RESPONSE_BYTES {
        return Err(format!(
            "DS Bot Local API response exceeded {MAX_HTTP_RESPONSE_BYTES} bytes"
        ));
    }

    let (status_code, headers_str, raw_body) = parse_http_response(&raw_resp, config)?;
    let is_chunked = headers_str.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let decoded_body = if is_chunked {
        decode_chunked_body(raw_body, config)?
    } else {
        raw_body.to_vec()
    };

    let body_text = String::from_utf8_lossy(&decoded_body);
    let safe_body_text = redact_known_secrets(&body_text, config);

    if !(200..=299).contains(&status_code) {
        let snippet: String = redact_secrets(&safe_body_text, config)
            .chars()
            .take(512)
            .collect();
        return Err(format!(
            "DS Bot Local API returned HTTP {status_code}: {snippet}"
        ));
    }

    let body_json = if safe_body_text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&safe_body_text).unwrap_or(Value::String(safe_body_text))
    };

    Ok(LoopbackHttpResponse {
        status_code,
        body_json,
    })
}

pub(super) fn parse_http_response<'a>(
    raw: &'a [u8],
    config: &Config,
) -> Result<(u16, String, &'a [u8]), String> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| redact_secrets("malformed HTTP response from DS Bot Local API", config))?;
    let header_bytes = &raw[..sep];
    let body_bytes = &raw[sep + 4..];
    let header_str = String::from_utf8_lossy(header_bytes).into_owned();
    let status_line = header_str
        .lines()
        .next()
        .ok_or_else(|| redact_secrets("empty HTTP status line from DS Bot Local API", config))?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            redact_secrets(&format!("invalid HTTP status line: {status_line}"), config)
        })?;
    Ok((status_code, header_str, body_bytes))
}

pub(super) fn decode_chunked_body(mut data: &[u8], config: &Config) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = data.windows(2).position(|w| w == b"\r\n") else {
            return Err(redact_secrets(
                "malformed chunked HTTP body (missing size CRLF)",
                config,
            ));
        };
        let size_line = std::str::from_utf8(&data[..crlf])
            .map_err(|_| redact_secrets("malformed chunked HTTP size header", config))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16).map_err(|_| {
            redact_secrets(&format!("invalid chunked HTTP size: {size_hex}"), config)
        })?;
        data = &data[crlf + 2..];
        if chunk_size == 0 {
            break;
        }
        let chunk_end = chunk_size.checked_add(2).ok_or_else(|| {
            redact_secrets(&format!("chunked HTTP size overflow: {size_hex}"), config)
        })?;
        if data.len() < chunk_end {
            return Err(redact_secrets("truncated chunked HTTP body", config));
        }
        let new_len = out.len().checked_add(chunk_size).ok_or_else(|| {
            redact_secrets(
                &format!("chunked HTTP decoded size overflow: {size_hex}"),
                config,
            )
        })?;
        if new_len > MAX_HTTP_RESPONSE_BYTES {
            return Err(redact_secrets(
                &format!("decoded chunked response exceeded {MAX_HTTP_RESPONSE_BYTES} bytes"),
                config,
            ));
        }
        if &data[chunk_size..chunk_end] != b"\r\n" {
            return Err(redact_secrets("malformed chunked HTTP terminator", config));
        }
        out.extend_from_slice(&data[..chunk_size]);
        data = &data[chunk_end..];
    }
    Ok(out)
}
