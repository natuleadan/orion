//! Sovereign `#![no_std]` value types: `Uuid`, `Timestamp`, and `Decimal`.

use core::fmt;
use core::str::FromStr;

use crate::error::{DomainError, ErrorKind};

/// RFC 9562 128-bit Universally Unique Identifier (`[u8; 16]`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Uuid([u8; 16]);

impl Uuid {
    /// The nil UUID (`00000000-0000-0000-0000-000000000000`).
    pub const NIL: Self = Self([0_u8; 16]);

    /// Constructs a `Uuid` from raw big-endian bytes.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns the underlying 16-byte representation.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Returns `true` if all 16 bytes are zero.
    pub const fn is_nil(&self) -> bool {
        let mut i = 0_usize;
        while i < 16 {
            if self.0[i] != 0 {
                return false;
            }
            i += 1;
        }
        true
    }

    /// Constructs an RFC 9562 version 4 (random) UUID from 16 entropy bytes.
    pub const fn new_v4_from_entropy(mut bytes: [u8; 16]) -> Self {
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Self(bytes)
    }

    /// Constructs an RFC 9562 version 7 (Unix epoch ms + random) UUID.
    ///
    /// Uses the lowest 48 bits of `unix_ts_ms` in big-endian order.
    pub const fn new_v7(unix_ts_ms: u64, rand: [u8; 10]) -> Self {
        let ts = unix_ts_ms.to_be_bytes();
        let mut b = [0_u8; 16];
        b[0] = ts[2];
        b[1] = ts[3];
        b[2] = ts[4];
        b[3] = ts[5];
        b[4] = ts[6];
        b[5] = ts[7];
        b[6] = (rand[0] & 0x0f) | 0x70;
        b[7] = rand[1];
        b[8] = (rand[2] & 0x3f) | 0x80;
        b[9] = rand[3];
        b[10] = rand[4];
        b[11] = rand[5];
        b[12] = rand[6];
        b[13] = rand[7];
        b[14] = rand[8];
        b[15] = rand[9];
        Self(b)
    }

    /// Returns the 4-bit version field from byte 6.
    pub const fn version(&self) -> u8 {
        self.0[6] >> 4
    }

    /// Returns `true` if the variant bits match RFC 9562 (`10xx`).
    pub const fn is_rfc9562_variant(&self) -> bool {
        (self.0[8] & 0xc0) == 0x80
    }

    /// Formats the UUID into a 36-byte lowercase hyphenated ASCII buffer.
    pub fn to_hyphenated_bytes(&self) -> [u8; 36] {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = [b'-'; 36];
        let mut bi = 0_usize;
        let mut oi = 0_usize;
        while bi < 16 {
            if oi == 8 || oi == 13 || oi == 18 || oi == 23 {
                oi += 1;
            }
            let byte = self.0[bi];
            out[oi] = HEX[usize::from(byte >> 4)];
            out[oi + 1] = HEX[usize::from(byte & 0x0f)];
            bi += 1;
            oi += 2;
        }
        out
    }

    /// Parses a 36-character hyphenated or 32-character compact hex UUID.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if the input length, hyphens, or hex digits are invalid.
    pub fn parse_str(input: &str) -> Result<Self, DomainError> {
        let bytes = input.as_bytes();
        let mut out = [0_u8; 16];
        if bytes.len() == 36 {
            if bytes[8] != b'-' || bytes[13] != b'-' || bytes[18] != b'-' || bytes[23] != b'-' {
                return Err(invalid_uuid_err());
            }
            let mut oi = 0_usize;
            let mut i = 0_usize;
            while i < 36 {
                if i == 8 || i == 13 || i == 18 || i == 23 {
                    i += 1;
                    continue;
                }
                let hi = hex_nibble(bytes[i])?;
                let lo = hex_nibble(bytes[i + 1])?;
                out[oi] = (hi << 4) | lo;
                oi += 1;
                i += 2;
            }
            return Ok(Self(out));
        }
        if bytes.len() == 32 {
            let mut oi = 0_usize;
            while oi < 16 {
                let hi = hex_nibble(bytes[oi * 2])?;
                let lo = hex_nibble(bytes[oi * 2 + 1])?;
                out[oi] = (hi << 4) | lo;
                oi += 1;
            }
            return Ok(Self(out));
        }
        Err(invalid_uuid_err())
    }
}

impl fmt::Debug for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let buf = self.to_hyphenated_bytes();
        let s = core::str::from_utf8(&buf).map_err(|_utf8_err| fmt::Error)?;
        f.write_str(s)
    }
}

impl FromStr for Uuid {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s)
    }
}

const fn invalid_uuid_err() -> DomainError {
    DomainError::new(
        ErrorKind::InvalidInput,
        "UUID_INVALID",
        "invalid RFC 9562 UUID string",
    )
}

const fn hex_nibble(b: u8) -> Result<u8, DomainError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(invalid_uuid_err()),
    }
}

/// UTC timestamp as `(seconds, nanos)` supporting RFC 3339 parsing and formatting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Timestamp {
    seconds: i64,
    nanos: u32,
}

impl Timestamp {
    /// Maximum valid nanosecond component (`999_999_999`).
    pub const MAX_NANOS: u32 = 999_999_999;
    /// Unix epoch (`1970-01-01T00:00:00Z`).
    pub const UNIX_EPOCH: Self = Self {
        seconds: 0,
        nanos: 0,
    };

    /// Constructs a validated [`Timestamp`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `nanos > 999_999_999`.
    pub const fn new(seconds: i64, nanos: u32) -> Result<Self, DomainError> {
        if nanos > Self::MAX_NANOS {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "TIMESTAMP_NANOS_INVALID",
                "nanoseconds must be less than 1_000_000_000",
            ));
        }
        Ok(Self { seconds, nanos })
    }

    /// Constructs a [`Timestamp`] from Unix epoch milliseconds.
    pub const fn from_unix_millis(ms: i64) -> Self {
        let secs = ms.div_euclid(1_000);
        let rem = ms.rem_euclid(1_000);
        #[expect(clippy::as_conversions, reason = "rem_euclid(1000) * 1_000_000 fits in u32")]
        #[expect(clippy::cast_sign_loss, reason = "rem_euclid(1000) is always in 0..1000")]
        #[expect(clippy::cast_possible_truncation, reason = "rem * 1_000_000 fits in u32")]
        let nanos = (rem * 1_000_000) as u32;
        Self {
            seconds: secs,
            nanos,
        }
    }

    /// Returns whole seconds since Unix epoch.
    pub const fn seconds(self) -> i64 {
        self.seconds
    }

    /// Returns sub-second nanoseconds (`0..=999_999_999`).
    pub const fn nanos(self) -> u32 {
        self.nanos
    }

    /// Converts to Unix epoch milliseconds, checking for `i64` overflow.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if milliseconds overflow `i64`.
    pub fn to_unix_millis(self) -> Result<i64, DomainError> {
        let Some(ms) = self.seconds.checked_mul(1_000) else {
            return Err(invalid_ts_err());
        };
        let sub = i64::from(self.nanos / 1_000_000);
        match ms.checked_add(sub) {
            Some(total) => Ok(total),
            None => Err(invalid_ts_err()),
        }
    }

    /// Parses an RFC 3339 UTC or offset timestamp (`YYYY-MM-DDTHH:MM:SS[.fffffffff](Z|+HH:MM|-HH:MM)`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if the format or calendar date is invalid.
    pub fn parse_rfc3339(input: &str) -> Result<Self, DomainError> {
        let b = input.as_bytes();
        if b.len() < 20 {
            return Err(invalid_ts_err());
        }
        if b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b't') || b[13] != b':' || b[16] != b':' {
            return Err(invalid_ts_err());
        }
        let year = parse_digits_i64(&b[0..4])?;
        let month = parse_digits_u32(&b[5..7])?;
        let day = parse_digits_u32(&b[8..10])?;
        let hour = parse_digits_u32(&b[11..13])?;
        let minute = parse_digits_u32(&b[14..16])?;
        let second = parse_digits_u32(&b[17..19])?;

        validate_ymd_hms(year, month, day, hour, minute, second)?;

        let mut idx = 19_usize;
        let mut nanos = 0_u32;
        if idx < b.len() && b[idx] == b'.' {
            idx += 1;
            let frac_start = idx;
            let mut factor = 100_000_000_u32;
            while idx < b.len() && b[idx].is_ascii_digit() {
                if factor > 0 {
                    nanos += u32::from(b[idx] - b'0') * factor;
                    factor /= 10;
                }
                idx += 1;
            }
            if idx == frac_start || idx - frac_start > 9 {
                return Err(invalid_ts_err());
            }
        }

        if idx >= b.len() {
            return Err(invalid_ts_err());
        }
        let tz_offset_secs: i64 = if (b[idx] == b'Z' || b[idx] == b'z') && idx + 1 == b.len() {
            0
        } else if (b[idx] == b'+' || b[idx] == b'-') && idx + 6 == b.len() && b[idx + 3] == b':' {
            let sign: i64 = if b[idx] == b'+' { 1 } else { -1 };
            let tz_h = parse_digits_u32(&b[idx + 1..idx + 3])?;
            let tz_m = parse_digits_u32(&b[idx + 4..idx + 6])?;
            if tz_h > 23 || tz_m > 59 {
                return Err(invalid_ts_err());
            }
            sign * (i64::from(tz_h) * 3_600 + i64::from(tz_m) * 60)
        } else {
            return Err(invalid_ts_err());
        };

        let days = days_from_civil(year, month, day);
        let secs = days
            .checked_mul(86_400)
            .and_then(|d| d.checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second)))
            .and_then(|s| s.checked_sub(tz_offset_secs))
            .ok_or_else(invalid_ts_err)?;

        Self::new(secs, nanos)
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let days = self.seconds.div_euclid(86_400);
        let rem = self.seconds.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        let hour = rem / 3_600;
        let minute = (rem % 3_600) / 60;
        let second = rem % 60;
        if !(0..=9999).contains(&year) {
            return Err(fmt::Error);
        }
        if self.nanos == 0 {
            write!(
                f,
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
            )
        } else {
            write!(
                f,
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{:09}Z",
                self.nanos
            )
        }
    }
}

impl FromStr for Timestamp {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_rfc3339(s)
    }
}

const fn invalid_ts_err() -> DomainError {
    DomainError::new(
        ErrorKind::InvalidInput,
        "TIMESTAMP_INVALID",
        "invalid RFC 3339 timestamp",
    )
}

fn parse_digits_u32(slice: &[u8]) -> Result<u32, DomainError> {
    let mut acc = 0_u32;
    for &c in slice {
        if !c.is_ascii_digit() {
            return Err(invalid_ts_err());
        }
        acc = acc * 10 + u32::from(c - b'0');
    }
    Ok(acc)
}

fn parse_digits_i64(slice: &[u8]) -> Result<i64, DomainError> {
    let mut acc = 0_i64;
    for &c in slice {
        if !c.is_ascii_digit() {
            return Err(invalid_ts_err());
        }
        acc = acc * 10 + i64::from(c - b'0');
    }
    Ok(acc)
}

const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn validate_ymd_hms(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Result<(), DomainError> {
    if month < 1 || month > 12 || day < 1 || hour > 23 || minute > 59 || second > 59 {
        return Err(invalid_ts_err());
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => return Err(invalid_ts_err()),
    };
    if day > max_day {
        return Err(invalid_ts_err());
    }
    Ok(())
}

// Howard Hinnant's civil-from-days / days-from-civil algorithm.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m_i64 = i64::from(m);
    let d_i64 = i64::from(d);
    let doy = (153 * (if m_i64 > 2 { m_i64 - 3 } else { m_i64 + 9 }) + 2) / 5 + d_i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    #[expect(clippy::as_conversions, reason = "m in 1..=12 and d in 1..=31 fit in u32")]
    #[expect(clippy::cast_sign_loss, reason = "m is 1..=12 and d is 1..=31")]
    #[expect(clippy::cast_possible_truncation, reason = "m and d fit in u32")]
    (y, m as u32, d as u32)
}

pub use crate::decimal::Decimal;
