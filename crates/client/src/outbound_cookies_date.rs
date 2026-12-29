//! Pure RFC 6265 §5.1.1 cookie `Expires` date parser (UTC epoch milliseconds).

/// Parses an HTTP / cookie `Expires` timestamp into Unix epoch milliseconds.
///
/// Follows the RFC 6265 §5.1.1 token algorithm: splits on cookie date
/// delimiters and extracts time (`HH:MM:SS`), day-of-month, month name, and
/// year regardless of ordering. Returns `None` on malformed dates or years
/// prior to 1601; timestamps before 1970-01-01 clamp to `0` (already expired).
#[must_use]
pub(crate) fn parse_cookie_expires_ms(input: &str) -> Option<u64> {
    let mut time_hms: Option<(u32, u32, u32)> = None;
    let mut day_of_month: Option<u32> = None;
    let mut month: Option<u32> = None;
    let mut year: Option<u32> = None;

    for token in input.split(is_cookie_date_delimiter).filter(|t| !t.is_empty()) {
        if time_hms.is_none()
            && let Some(hms) = parse_hms(token)
        {
            time_hms = Some(hms);
            continue;
        }
        if day_of_month.is_none()
            && let Some(day) = parse_day(token)
        {
            day_of_month = Some(day);
            continue;
        }
        if month.is_none()
            && let Some(mon) = parse_month(token)
        {
            month = Some(mon);
            continue;
        }
        if year.is_none()
            && let Some(yr) = parse_year(token)
        {
            year = Some(yr);
        }
    }

    let (hour, minute, second) = time_hms?;
    let day = day_of_month?;
    let mon = month?;
    let mut yr = year?;

    if (70..=99).contains(&yr) {
        yr += 1900;
    } else if yr <= 69 {
        yr += 2000;
    }
    if yr < 1601 || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    if day == 0 || day > days_in_month(yr, mon) {
        return None;
    }
    if yr < 1970 {
        return Some(0);
    }

    let days = days_since_unix_epoch(yr, mon, day)?;
    let secs = days
        .checked_mul(86_400)?
        .checked_add(u64::from(hour) * 3_600 + u64::from(minute) * 60 + u64::from(second))?;
    Some(secs.saturating_mul(1_000))
}

const fn is_cookie_date_delimiter(ch: char) -> bool {
    matches!(
        ch,
        '\u{0009}'
            | '\u{0020}'..='\u{002f}'
            | '\u{003b}'..='\u{0040}'
            | '\u{005b}'..='\u{0060}'
            | '\u{007b}'..='\u{007e}'
    )
}

fn parse_hms(token: &str) -> Option<(u32, u32, u32)> {
    let mut parts = token.split(':');
    let h_str = parts.next()?;
    let m_str = parts.next()?;
    let s_raw = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let s_digits: String = s_raw.chars().take_while(char::is_ascii_digit).collect();
    if !(1..=2).contains(&h_str.len())
        || !(1..=2).contains(&m_str.len())
        || !(1..=2).contains(&s_digits.len())
        || !h_str.bytes().all(|b| b.is_ascii_digit())
        || !m_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some((
        h_str.parse().ok()?,
        m_str.parse().ok()?,
        s_digits.parse().ok()?,
    ))
}

fn parse_day(token: &str) -> Option<u32> {
    let digits: String = token.chars().take_while(char::is_ascii_digit).collect();
    if !(1..=2).contains(&digits.len()) {
        return None;
    }
    let val: u32 = digits.parse().ok()?;
    (1..=31).contains(&val).then_some(val)
}

fn parse_month(token: &str) -> Option<u32> {
    if token.len() < 3 {
        return None;
    }
    let prefix = token.get(..3)?.to_ascii_lowercase();
    match prefix.as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

fn parse_year(token: &str) -> Option<u32> {
    let digits: String = token.chars().take_while(char::is_ascii_digit).collect();
    if !(2..=4).contains(&digits.len()) {
        return None;
    }
    digits.parse().ok()
}

const fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_since_unix_epoch(year: u32, month: u32, day: u32) -> Option<u64> {
    if year < 1970 || !(1..=12).contains(&month) || day == 0 {
        return None;
    }
    let mut total: u64 = 0;
    for y in 1970..year {
        total = total.checked_add(if is_leap_year(y) { 366 } else { 365 })?;
    }
    for m in 1..month {
        total = total.checked_add(u64::from(days_in_month(year, m)))?;
    }
    total.checked_add(u64::from(day - 1))
}

#[cfg(test)]
mod tests {
    use super::parse_cookie_expires_ms;

    #[test]
    fn parses_imf_fixdate_rfc850_and_asctime() {
        // 1970-01-01T00:00:00Z -> 0
        assert_eq!(parse_cookie_expires_ms("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        // 2026-01-01T00:00:00Z -> 1767225600 * 1000
        assert_eq!(
            parse_cookie_expires_ms("Thu, 01 Jan 2026 00:00:00 GMT"),
            Some(1_767_225_600_000)
        );
        // RFC 850 two-digit year
        assert_eq!(
            parse_cookie_expires_ms("Thursday, 01-Jan-26 00:00:00 GMT"),
            Some(1_767_225_600_000)
        );
        // asctime format
        assert_eq!(
            parse_cookie_expires_ms("Thu Jan  1 00:00:00 2026"),
            Some(1_767_225_600_000)
        );
    }

    #[test]
    fn rejects_invalid_dates_and_leap_non_leap_feb_29() {
        assert_eq!(parse_cookie_expires_ms("29 Feb 2025 00:00:00 GMT"), None);
        assert!(parse_cookie_expires_ms("29 Feb 2024 00:00:00 GMT").is_some());
        assert_eq!(parse_cookie_expires_ms("01 Jan 1600 00:00:00 GMT"), None);
        assert_eq!(parse_cookie_expires_ms("01 Jan 2026 24:00:00 GMT"), None);
        assert_eq!(parse_cookie_expires_ms("not a date"), None);
    }
}
