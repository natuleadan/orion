//! Incremental zero-copy-span CSV scanner (`#![no_std]` + `alloc`).
//!
//! Accepts arbitrarily fragmented input slices (down to byte-at-a-time splits across
//! escaped quotes `""`, CRLF, and quoted newlines) within explicit byte and field bounds,
//! and integrates with [`crate::content_codec::sanitize_csv_cell`] against formula
//! injection.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Bounds enforced by [`CsvScanner`] per row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CsvLimits {
    /// Maximum raw bytes buffered for one CSV record.
    pub max_record_bytes: usize,
    /// Maximum fields permitted per CSV record.
    pub max_fields: usize,
}

impl Default for CsvLimits {
    fn default() -> Self {
        Self {
            max_record_bytes: 64 * 1024,
            max_fields: 512,
        }
    }
}

/// Error returned by [`CsvScanner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CsvScanError {
    /// A record exceeded [`CsvLimits::max_record_bytes`].
    RecordTooLarge,
    /// A record exceeded [`CsvLimits::max_fields`].
    TooManyFields,
    /// Unterminated quoted field at end-of-input or stray quote inside an unquoted field.
    InvalidQuoting,
    /// Record bytes are not valid UTF-8.
    InvalidUtf8,
}

impl fmt::Display for CsvScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RecordTooLarge => f.write_str("CSV record exceeds max_record_bytes"),
            Self::TooManyFields => f.write_str("CSV record exceeds max_fields"),
            Self::InvalidQuoting => f.write_str("malformed CSV quote syntax"),
            Self::InvalidUtf8 => f.write_str("CSV record is not valid UTF-8"),
        }
    }
}

impl core::error::Error for CsvScanError {}

/// Outcome yielded by [`CsvScanner::next_row`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CsvEvent {
    /// More input bytes are required via [`CsvScanner::push`] (or [`CsvScanner::finish`] at EOF).
    Incomplete,
    /// Decoded fields for one complete record.
    Record(Vec<String>),
    /// Stream finished cleanly after [`CsvScanner::finish`].
    Done,
}

/// Incremental bounded RFC 4180 CSV scanner.
#[derive(Debug, Clone)]
pub struct CsvScanner {
    delimiter: u8,
    limits: CsvLimits,
    buf: Vec<u8>,
    finished: bool,
}

impl CsvScanner {
    /// Creates a new comma-delimited scanner with `limits`.
    #[must_use]
    pub const fn new(limits: CsvLimits) -> Self {
        Self {
            delimiter: b',',
            limits,
            buf: Vec::new(),
            finished: false,
        }
    }

    /// Configures a custom single-byte field delimiter (e.g., `b'\t'` or `b';'`).
    #[must_use]
    pub const fn with_delimiter(mut self, delimiter: u8) -> Self {
        self.delimiter = delimiter;
        self
    }

    /// Appends raw wire bytes into the scanner buffer.
    ///
    /// # Errors
    ///
    /// Returns [`CsvScanError::RecordTooLarge`] if the pending buffer exceeds
    /// twice [`CsvLimits::max_record_bytes`] without a record terminator.
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), CsvScanError> {
        let cap = self.limits.max_record_bytes.saturating_mul(2).max(1);
        if self.buf.len().saturating_add(chunk.len()) > cap {
            return Err(CsvScanError::RecordTooLarge);
        }
        self.buf.extend_from_slice(chunk);
        Ok(())
    }

    /// Marks the input stream as finished so any trailing unterminated line is flushed.
    pub const fn finish(&mut self) {
        self.finished = true;
    }

    /// Advances the scanner by one row.
    ///
    /// # Errors
    ///
    /// Returns [`CsvScanError`] on malformed quotes, invalid UTF-8, or exceeded limits.
    pub fn next_row(&mut self) -> Result<CsvEvent, CsvScanError> {
        if self.buf.is_empty() {
            return Ok(if self.finished {
                CsvEvent::Done
            } else {
                CsvEvent::Incomplete
            });
        }
        let end_state = if self.finished { StreamEnd::Eof } else { StreamEnd::Open };
        let Some((record_end, consume_end)) = find_record_boundary(&self.buf, end_state)? else {
            if self.buf.len() > self.limits.max_record_bytes {
                return Err(CsvScanError::RecordTooLarge);
            }
            return Ok(CsvEvent::Incomplete);
        };
        if record_end > self.limits.max_record_bytes {
            return Err(CsvScanError::RecordTooLarge);
        }
        let raw_record = &self.buf[..record_end];
        let fields = parse_record(raw_record, self.delimiter, self.limits.max_fields)?;
        let _ = self.buf.drain(..consume_end);
        Ok(CsvEvent::Record(fields))
    }

    /// Convenience helper sanitizing every cell of a decoded row against CSV formula injection.
    #[must_use]
    pub fn sanitize_row(row: &[String]) -> Vec<String> {
        row.iter()
            .map(|cell| crate::content_codec::sanitize_csv_cell(cell))
            .collect()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamEnd {
    Open,
    Eof,
}

fn find_record_boundary(buf: &[u8], end: StreamEnd) -> Result<Option<(usize, usize)>, CsvScanError> {
    let finished = end == StreamEnd::Eof;
    let mut in_quotes = false;
    let mut i = 0_usize;
    while i < buf.len() {
        let b = buf[i];
        if in_quotes {
            if b == b'"' {
                if i + 1 < buf.len() {
                    if buf[i + 1] == b'"' {
                        i += 2;
                        continue;
                    }
                    in_quotes = false;
                    i += 1;
                    continue;
                }
                if finished {
                    in_quotes = false;
                    i += 1;
                    continue;
                }
                // Quote at end of chunk: wait for next byte to disambiguate `""` vs end-of-field.
                return Ok(None);
            }
            i += 1;
        } else if b == b'"' {
            in_quotes = true;
            i += 1;
        } else if b == b'\n' {
            let rec_end = if i > 0 && buf[i - 1] == b'\r' { i - 1 } else { i };
            return Ok(Some((rec_end, i + 1)));
        } else if b == b'\r' {
            if i + 1 < buf.len() {
                if buf[i + 1] == b'\n' {
                    return Ok(Some((i, i + 2)));
                }
                return Ok(Some((i, i + 1)));
            }
            if finished {
                return Ok(Some((i, i + 1)));
            }
            return Ok(None);
        } else {
            i += 1;
        }
    }
    if finished {
        if in_quotes {
            return Err(CsvScanError::InvalidQuoting);
        }
        return Ok(Some((buf.len(), buf.len())));
    }
    Ok(None)
}

fn parse_record(raw: &[u8], delimiter: u8, max_fields: usize) -> Result<Vec<String>, CsvScanError> {
    let text = core::str::from_utf8(raw).map_err(|_e| CsvScanError::InvalidUtf8)?;
    let bytes = text.as_bytes();
    let mut fields = Vec::new();
    let mut i = 0_usize;

    loop {
        if fields.len() >= max_fields {
            return Err(CsvScanError::TooManyFields);
        }
        let mut cell = String::new();
        if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let start = i;
            let mut closed = false;
            let mut segment_start = start;
            while i < bytes.len() {
                if bytes[i] == b'"' {
                    cell.push_str(&text[segment_start..i]);
                    if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                        cell.push('"');
                        i += 2;
                        segment_start = i;
                    } else {
                        i += 1;
                        closed = true;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            if !closed {
                return Err(CsvScanError::InvalidQuoting);
            }
            if i < bytes.len() && bytes[i] != delimiter {
                return Err(CsvScanError::InvalidQuoting);
            }
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != delimiter {
                if bytes[i] == b'"' {
                    return Err(CsvScanError::InvalidQuoting);
                }
                i += 1;
            }
            cell.push_str(&text[start..i]);
        }
        fields.push(cell);
        if i < bytes.len() && bytes[i] == delimiter {
            i += 1;
            continue;
        }
        break;
    }
    Ok(fields)
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use super::{CsvEvent, CsvLimits, CsvScanError, CsvScanner};

    #[test]
    fn handles_one_byte_splits_escaped_quotes_quoted_newlines_and_sanitization() {
        let input = b"name,note\r\n\"alice\",\"line1\n\"\"quoted\"\"\"\r\n\"=cmd\",\"ok\"";
        let mut scanner = CsvScanner::new(CsvLimits::default());
        let mut rows = Vec::new();
        for &byte in input {
            scanner.push(&[byte]).expect("push");
            while let CsvEvent::Record(row) = scanner.next_row().expect("step") {
                rows.push(row);
            }
        }
        scanner.finish();
        loop {
            match scanner.next_row().expect("drain") {
                CsvEvent::Record(row) => rows.push(row),
                CsvEvent::Done => break,
                CsvEvent::Incomplete => panic!("scanner returned Incomplete after finish"),
            }
        }
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1], alloc::vec!["alice", "line1\n\"quoted\""]);
        let safe = CsvScanner::sanitize_row(&rows[2]);
        assert_eq!(safe[0], "'=cmd");

        let mut capped = CsvScanner::new(CsvLimits {
            max_record_bytes: 8,
            max_fields: 2,
        });
        assert_eq!(
            capped.push(b"01234567890123456789"),
            Err(CsvScanError::RecordTooLarge)
        );
        // Regression: embedded newline must not bypass the buffer cap.
        assert_eq!(capped.push(b"\"a\nb\""), Ok(()));
        assert_eq!(
            capped.push(b"01234567890123456789"),
            Err(CsvScanError::RecordTooLarge)
        );
    }
}
