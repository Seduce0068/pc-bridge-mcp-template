//! Bounded streaming JSON parser for DS Bot `/v1/runs` responses.

use std::io::{BufReader, Read};

use super::super::{
    DSBOT_SUMMARY_MAX_DEPTH, DSBOT_SUMMARY_MAX_RUNS, DSBOT_SUMMARY_MAX_STRING_BYTES,
};
use super::{
    DsbotSummaryParseError, RawDsbotRun, RawDsbotTarget, push_bounded,
    raw_run_contains_forbidden_marker,
};

pub(super) struct DsbotSummaryJsonParser<R: Read> {
    reader: BufReader<R>,
    peeked: Option<u8>,
}

impl<R: Read> DsbotSummaryJsonParser<R> {
    pub(super) fn new(reader: R) -> Self {
        Self {
            reader: BufReader::new(reader),
            peeked: None,
        }
    }

    fn read_raw_byte(&mut self) -> Result<Option<u8>, DsbotSummaryParseError> {
        let mut buf = [0u8; 1];
        loop {
            match self.reader.read(&mut buf) {
                Ok(0) => return Ok(None),
                Ok(_) => return Ok(Some(buf[0])),
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) || err.to_string().contains("summary_timeout")
                    {
                        return Err(DsbotSummaryParseError::Timeout);
                    }
                    if err.to_string().contains("summary_size_limit") {
                        return Err(DsbotSummaryParseError::ResponseTooLarge);
                    }
                    return Err(DsbotSummaryParseError::Io);
                }
            }
        }
    }

    fn peek(&mut self) -> Result<Option<u8>, DsbotSummaryParseError> {
        if self.peeked.is_none() {
            self.peeked = self.read_raw_byte()?;
        }
        Ok(self.peeked)
    }

    fn next_byte(&mut self) -> Result<Option<u8>, DsbotSummaryParseError> {
        match self.peeked.take() {
            Some(byte) => Ok(Some(byte)),
            None => self.read_raw_byte(),
        }
    }

    fn skip_ws(&mut self) -> Result<(), DsbotSummaryParseError> {
        while matches!(self.peek()?, Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.next_byte()?;
        }
        Ok(())
    }

    fn expect_literal(&mut self, literal: &[u8]) -> Result<(), DsbotSummaryParseError> {
        for expected in literal {
            match self.next_byte()? {
                Some(byte) if byte == *expected => {}
                _ => return Err(DsbotSummaryParseError::Malformed),
            }
        }
        Ok(())
    }

    fn read_hex4(&mut self) -> Result<u16, DsbotSummaryParseError> {
        let mut value = 0u16;
        for _ in 0..4 {
            let byte = self.next_byte()?.ok_or(DsbotSummaryParseError::Malformed)?;
            let digit = match byte {
                b'0'..=b'9' => u16::from(byte - b'0'),
                b'a'..=b'f' => u16::from(byte - b'a') + 10,
                b'A'..=b'F' => u16::from(byte - b'A') + 10,
                _ => return Err(DsbotSummaryParseError::Malformed),
            };
            value = (value << 4) | digit;
        }
        Ok(value)
    }

    fn parse_string(&mut self, max_bytes: usize) -> Result<String, DsbotSummaryParseError> {
        if self.next_byte()? != Some(b'"') {
            return Err(DsbotSummaryParseError::Malformed);
        }
        let mut out = Vec::new();
        loop {
            let byte = self.next_byte()?.ok_or(DsbotSummaryParseError::Malformed)?;
            match byte {
                b'"' => break,
                b'\\' => {
                    let escape = self.next_byte()?.ok_or(DsbotSummaryParseError::Malformed)?;
                    if escape == b'u' {
                        let code = self.read_hex4()?;
                        let ch = if (0xD800..=0xDBFF).contains(&code) {
                            if self.next_byte()? != Some(b'\\') || self.next_byte()? != Some(b'u') {
                                return Err(DsbotSummaryParseError::Malformed);
                            }
                            let low = self.read_hex4()?;
                            if (0xDC00..=0xDFFF).contains(&low) {
                                let combined = 0x10000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                char::from_u32(combined).unwrap_or('\u{FFFD}')
                            } else {
                                '\u{FFFD}'
                            }
                        } else {
                            char::from_u32(u32::from(code)).unwrap_or('\u{FFFD}')
                        };
                        let mut buf = [0u8; 4];
                        push_bounded(&mut out, ch.encode_utf8(&mut buf).as_bytes(), max_bytes);
                    } else {
                        let ch = match escape {
                            b'"' => '"',
                            b'\\' => '\\',
                            b'/' => '/',
                            b'b' => '\u{8}',
                            b'f' => '\u{c}',
                            b'n' => '\n',
                            b'r' => '\r',
                            b't' => '\t',
                            _ => return Err(DsbotSummaryParseError::Malformed),
                        };
                        let mut buf = [0u8; 4];
                        push_bounded(&mut out, ch.encode_utf8(&mut buf).as_bytes(), max_bytes);
                    }
                }
                0x00..=0x1f => return Err(DsbotSummaryParseError::Malformed),
                other => push_bounded(&mut out, &[other], max_bytes),
            }
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    fn skip_string_content(&mut self) -> Result<(), DsbotSummaryParseError> {
        loop {
            let byte = self.next_byte()?.ok_or(DsbotSummaryParseError::Malformed)?;
            match byte {
                b'"' => return Ok(()),
                b'\\' => {
                    let escape = self.next_byte()?.ok_or(DsbotSummaryParseError::Malformed)?;
                    if escape == b'u' {
                        for _ in 0..4 {
                            self.next_byte()?.ok_or(DsbotSummaryParseError::Malformed)?;
                        }
                    } else if !matches!(
                        escape,
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't'
                    ) {
                        return Err(DsbotSummaryParseError::Malformed);
                    }
                }
                0x00..=0x1f => return Err(DsbotSummaryParseError::Malformed),
                _ => {}
            }
        }
    }

    fn skip_number(&mut self) -> Result<(), DsbotSummaryParseError> {
        let mut consumed = false;
        while let Some(byte) = self.peek()? {
            if byte.is_ascii_digit() || matches!(byte, b'-' | b'+' | b'.' | b'e' | b'E') {
                self.next_byte()?;
                consumed = true;
            } else {
                break;
            }
        }
        if consumed {
            Ok(())
        } else {
            Err(DsbotSummaryParseError::Malformed)
        }
    }

    fn skip_value(&mut self, depth: usize) -> Result<(), DsbotSummaryParseError> {
        if depth > DSBOT_SUMMARY_MAX_DEPTH {
            return Err(DsbotSummaryParseError::Malformed);
        }
        self.skip_ws()?;
        match self.peek()?.ok_or(DsbotSummaryParseError::Malformed)? {
            b'"' => {
                self.next_byte()?;
                self.skip_string_content()
            }
            b'{' => {
                self.next_byte()?;
                self.skip_ws()?;
                if self.peek()? == Some(b'}') {
                    self.next_byte()?;
                    return Ok(());
                }
                loop {
                    self.skip_ws()?;
                    if self.next_byte()? != Some(b'"') {
                        return Err(DsbotSummaryParseError::Malformed);
                    }
                    self.skip_string_content()?;
                    self.skip_ws()?;
                    if self.next_byte()? != Some(b':') {
                        return Err(DsbotSummaryParseError::Malformed);
                    }
                    self.skip_value(depth + 1)?;
                    self.skip_ws()?;
                    match self.next_byte()? {
                        Some(b',') => continue,
                        Some(b'}') => return Ok(()),
                        _ => return Err(DsbotSummaryParseError::Malformed),
                    }
                }
            }
            b'[' => {
                self.next_byte()?;
                self.skip_ws()?;
                if self.peek()? == Some(b']') {
                    self.next_byte()?;
                    return Ok(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.skip_ws()?;
                    match self.next_byte()? {
                        Some(b',') => continue,
                        Some(b']') => return Ok(()),
                        _ => return Err(DsbotSummaryParseError::Malformed),
                    }
                }
            }
            b't' => self.expect_literal(b"true"),
            b'f' => self.expect_literal(b"false"),
            b'n' => self.expect_literal(b"null"),
            b'-' | b'0'..=b'9' => self.skip_number(),
            _ => Err(DsbotSummaryParseError::Malformed),
        }
    }

    fn parse_nullable_string(
        &mut self,
        max_bytes: usize,
    ) -> Result<Option<String>, DsbotSummaryParseError> {
        self.skip_ws()?;
        match self.peek()? {
            Some(b'"') => Ok(Some(self.parse_string(max_bytes)?)),
            Some(b'n') => {
                self.expect_literal(b"null")?;
                Ok(None)
            }
            Some(_) => {
                self.skip_value(1)?;
                Ok(None)
            }
            None => Err(DsbotSummaryParseError::Malformed),
        }
    }

    fn parse_target(&mut self) -> Result<RawDsbotTarget, DsbotSummaryParseError> {
        self.skip_ws()?;
        if self.peek()? == Some(b'n') {
            self.expect_literal(b"null")?;
            return Ok(RawDsbotTarget::default());
        }
        if self.next_byte()? != Some(b'{') {
            return Err(DsbotSummaryParseError::Malformed);
        }
        let mut target = RawDsbotTarget::default();
        self.skip_ws()?;
        if self.peek()? == Some(b'}') {
            self.next_byte()?;
            return Ok(target);
        }
        loop {
            self.skip_ws()?;
            let key = self.parse_string(64)?;
            self.skip_ws()?;
            if self.next_byte()? != Some(b':') {
                return Err(DsbotSummaryParseError::Malformed);
            }
            self.skip_ws()?;
            match key.as_str() {
                "kind" => target.kind = self.parse_nullable_string(64)?,
                "name" => target.name = self.parse_nullable_string(256)?,
                "id" => target.id = self.parse_nullable_string(256)?,
                _ => self.skip_value(1)?,
            }
            self.skip_ws()?;
            match self.next_byte()? {
                Some(b',') => continue,
                Some(b'}') => break,
                _ => return Err(DsbotSummaryParseError::Malformed),
            }
        }
        Ok(target)
    }

    fn parse_error_field(
        &mut self,
    ) -> Result<(Option<String>, Option<String>), DsbotSummaryParseError> {
        self.skip_ws()?;
        match self.peek()? {
            Some(b'n') => {
                self.expect_literal(b"null")?;
                Ok((None, None))
            }
            Some(b'"') => Ok((
                None,
                Some(self.parse_string(DSBOT_SUMMARY_MAX_STRING_BYTES)?),
            )),
            Some(b'{') => {
                self.next_byte()?;
                let mut code = None;
                let mut message = None;
                self.skip_ws()?;
                if self.peek()? == Some(b'}') {
                    self.next_byte()?;
                    return Ok((None, None));
                }
                loop {
                    self.skip_ws()?;
                    let key = self.parse_string(64)?;
                    self.skip_ws()?;
                    if self.next_byte()? != Some(b':') {
                        return Err(DsbotSummaryParseError::Malformed);
                    }
                    self.skip_ws()?;
                    match key.as_str() {
                        "code" => code = self.parse_nullable_string(128)?,
                        "message" => {
                            message = self.parse_nullable_string(DSBOT_SUMMARY_MAX_STRING_BYTES)?
                        }
                        _ => self.skip_value(1)?,
                    }
                    self.skip_ws()?;
                    match self.next_byte()? {
                        Some(b',') => continue,
                        Some(b'}') => break,
                        _ => return Err(DsbotSummaryParseError::Malformed),
                    }
                }
                Ok((code, message))
            }
            Some(_) => {
                self.skip_value(1)?;
                Ok((None, None))
            }
            None => Err(DsbotSummaryParseError::Malformed),
        }
    }

    fn parse_run(&mut self) -> Result<RawDsbotRun, DsbotSummaryParseError> {
        self.skip_ws()?;
        if self.next_byte()? != Some(b'{') {
            return Err(DsbotSummaryParseError::Malformed);
        }
        let mut run = RawDsbotRun::default();
        self.skip_ws()?;
        if self.peek()? == Some(b'}') {
            self.next_byte()?;
            return Ok(run);
        }
        loop {
            self.skip_ws()?;
            let key = self.parse_string(64)?;
            self.skip_ws()?;
            if self.next_byte()? != Some(b':') {
                return Err(DsbotSummaryParseError::Malformed);
            }
            self.skip_ws()?;
            match key.as_str() {
                "runId" => run.run_id = self.parse_nullable_string(256)?,
                "target" => run.target = self.parse_target()?,
                "mode" => run.mode = self.parse_nullable_string(64)?,
                "status" => run.status = self.parse_nullable_string(64)?,
                "createdAt" => run.created_at = self.parse_nullable_string(64)?,
                "startedAt" => run.started_at = self.parse_nullable_string(64)?,
                "finishedAt" => run.finished_at = self.parse_nullable_string(64)?,
                "error" => {
                    let (code, message) = self.parse_error_field()?;
                    run.error_code = code;
                    run.error_message = message;
                }
                _ => self.skip_value(1)?,
            }
            self.skip_ws()?;
            match self.next_byte()? {
                Some(b',') => continue,
                Some(b'}') => break,
                _ => return Err(DsbotSummaryParseError::Malformed),
            }
        }
        Ok(run)
    }

    fn parse_runs_array(
        &mut self,
        runs: &mut Vec<RawDsbotRun>,
    ) -> Result<bool, DsbotSummaryParseError> {
        self.skip_ws()?;
        if self.next_byte()? != Some(b'[') {
            return Err(DsbotSummaryParseError::Malformed);
        }
        self.skip_ws()?;
        if self.peek()? == Some(b']') {
            self.next_byte()?;
            return Ok(false);
        }
        loop {
            let run = self.parse_run()?;
            if !raw_run_contains_forbidden_marker(&run) {
                runs.push(run);
                if runs.len() >= DSBOT_SUMMARY_MAX_RUNS {
                    return Ok(true);
                }
            }
            self.skip_ws()?;
            match self.next_byte()? {
                Some(b',') => continue,
                Some(b']') => return Ok(false),
                _ => return Err(DsbotSummaryParseError::Malformed),
            }
        }
    }

    pub(super) fn parse_envelope(&mut self) -> Result<Vec<RawDsbotRun>, DsbotSummaryParseError> {
        self.skip_ws()?;
        if self.next_byte()? != Some(b'{') {
            return Err(DsbotSummaryParseError::Malformed);
        }
        let mut runs = Vec::new();
        self.skip_ws()?;
        if self.peek()? == Some(b'}') {
            self.next_byte()?;
            return Ok(runs);
        }
        loop {
            self.skip_ws()?;
            let key = self.parse_string(64)?;
            self.skip_ws()?;
            if self.next_byte()? != Some(b':') {
                return Err(DsbotSummaryParseError::Malformed);
            }
            self.skip_ws()?;
            if key == "runs" {
                if self.parse_runs_array(&mut runs)? {
                    return Ok(runs);
                }
            } else {
                self.skip_value(1)?;
            }
            self.skip_ws()?;
            match self.next_byte()? {
                Some(b',') => continue,
                Some(b'}') => break,
                _ => return Err(DsbotSummaryParseError::Malformed),
            }
        }
        Ok(runs)
    }
}
