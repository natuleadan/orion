//! HTTP-date formatting, parsing and per-second response header cache.

#[cfg(any(feature = "resilience", test))]
use std::cell::RefCell;
#[cfg(any(feature = "resilience", test))]
use std::time::{SystemTime, UNIX_EPOCH};

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

fn month_number(name: &str) -> Option<u64> {
    match name {
        "Jan" => Some(1),
        "Feb" => Some(2),
        "Mar" => Some(3),
        "Apr" => Some(4),
        "May" => Some(5),
        "Jun" => Some(6),
        "Jul" => Some(7),
        "Aug" => Some(8),
        "Sep" => Some(9),
        "Oct" => Some(10),
        "Nov" => Some(11),
        "Dec" => Some(12),
        _ => None,
    }
}

fn parse_digits(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut value = 0_u64;
    for byte in bytes {
        value = value.checked_mul(10)?.checked_add(u64::from(byte - b'0'))?;
    }
    Some(value)
}

const fn is_leap(year: u64) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u64, month: u64) -> u64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Converts a validated civil date and time to Unix seconds (UTC).
fn to_epoch(year: u64, month: u64, day: u64, hour: u64, minute: u64, second: u64) -> Option<u64> {
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let second = second.min(59);
    let year_i = i64::try_from(year).ok()?;
    let adjusted_year = year_i - i64::from(month <= 2);
    let era = if adjusted_year >= 0 { adjusted_year } else { adjusted_year - 399 } / 400;
    let yoe = adjusted_year - era * 400;
    let month_i = i64::try_from(month).ok()?;
    let mp = month_i + if month_i > 2 { -3 } else { 9 };
    let day_i = i64::try_from(day).ok()?;
    let doy = (153 * mp + 2) / 5 + day_i - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    if days < 0 {
        return None;
    }
    let days = u64::try_from(days).ok()?;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

fn weekday_full_index(name: &str) -> Option<usize> {
    match name {
        "Sunday" => Some(0),
        "Monday" => Some(1),
        "Tuesday" => Some(2),
        "Wednesday" => Some(3),
        "Thursday" => Some(4),
        "Friday" => Some(5),
        "Saturday" => Some(6),
        _ => None,
    }
}

fn weekday_matches(name: &str, days: u64) -> bool {
    let index = usize::try_from((days + 4) % 7).unwrap_or(0);
    WEEKDAYS.get(index).is_some_and(|weekday| *weekday == name)
}

/// Parses an HTTP-date (`IMF-fixdate`, RFC 850 or asctime) into Unix seconds.
///
/// Returns `None` for malformed dates or timestamps before 1970.
#[must_use]
#[cfg(any(feature = "rest", test))]
pub(crate) fn parse_http_date(value: &str) -> Option<u64> {
    let bytes = value.as_bytes();
    if bytes.len() == 29 && bytes.get(3..5) == Some(b", ") && bytes.get(25..29) == Some(b" GMT") {
        let weekday = std::str::from_utf8(bytes.get(0..3)?).ok()?;
        let day = parse_digits(bytes.get(5..7)?)?;
        let month = month_number(std::str::from_utf8(bytes.get(8..11)?).ok()?)?;
        let year = parse_digits(bytes.get(12..16)?)?;
        if bytes.get(7) != Some(&b' ')
            || bytes.get(11) != Some(&b' ')
            || bytes.get(16) != Some(&b' ')
            || bytes.get(19) != Some(&b':')
            || bytes.get(22) != Some(&b':')
        {
            return None;
        }
        let hour = parse_digits(bytes.get(17..19)?)?;
        let minute = parse_digits(bytes.get(20..22)?)?;
        let second = parse_digits(bytes.get(23..25)?)?;
        let epoch = to_epoch(year, month, day, hour, minute, second)?;
        return weekday_matches(weekday, epoch / 86_400).then_some(epoch);
    }
    if let Some((weekday, rest)) = value.split_once(", ") {
        let weekday_index = weekday_full_index(weekday)?;
        let mut parts = rest.split(' ');
        let date = parts.next()?;
        let time = parts.next()?;
        if parts.next()? != "GMT" || parts.next().is_some() {
            return None;
        }
        let mut date_parts = date.split('-');
        let day_text = date_parts.next()?;
        let month = month_number(date_parts.next()?)?;
        let year_text = date_parts.next()?;
        if day_text.len() != 2 || year_text.len() != 2 || date_parts.next().is_some() {
            return None;
        }
        let day = parse_digits(day_text.as_bytes())?;
        let year_two = parse_digits(year_text.as_bytes())?;
        let year = if year_two >= 70 { 1900 + year_two } else { 2000 + year_two };
        let (hour, minute, second) = parse_time(time)?;
        let epoch = to_epoch(year, month, day, hour, minute, second)?;
        return (usize::try_from((epoch / 86_400 + 4) % 7).ok()? == weekday_index).then_some(epoch);
    }
    if bytes.len() == 24
        && bytes.get(3) == Some(&b' ')
        && bytes.get(7) == Some(&b' ')
        && bytes.get(10) == Some(&b' ')
        && bytes.get(19) == Some(&b' ')
    {
        let weekday = std::str::from_utf8(bytes.get(0..3)?).ok()?;
        let month = month_number(std::str::from_utf8(bytes.get(4..7)?).ok()?)?;
        let day_field = bytes.get(8..10)?;
        let day = if day_field.first() == Some(&b' ') {
            parse_digits(&day_field[1..])?
        } else {
            parse_digits(day_field)?
        };
        let time = std::str::from_utf8(bytes.get(11..19)?).ok()?;
        let year = parse_digits(bytes.get(20..24)?)?;
        let (hour, minute, second) = parse_time(time)?;
        let epoch = to_epoch(year, month, day, hour, minute, second)?;
        return weekday_matches(weekday, epoch / 86_400).then_some(epoch);
    }
    None
}

fn parse_time(time: &str) -> Option<(u64, u64, u64)> {
    let bytes = time.as_bytes();
    if bytes.len() != 8 || bytes[2] != b':' || bytes[5] != b':' {
        return None;
    }
    Some((parse_digits(&bytes[0..2])?, parse_digits(&bytes[3..5])?, parse_digits(&bytes[6..8])?))
}


const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// Formats Unix seconds as an RFC 7231 IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`).
pub(crate) fn format_http_date(epoch_secs: u64) -> String {
    let days = epoch_secs / 86_400;
    let secs_of_day = epoch_secs % 86_400;
    let weekday = WEEKDAYS[usize::try_from((days + 4) % 7).unwrap_or(0)];
    // Civil date from days since 1970-01-01 (proleptic Gregorian).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    format!(
        "{weekday}, {day:02} {} {year:04} {hour:02}:{minute:02}:{second:02} GMT",
        MONTHS[usize::try_from(month - 1).unwrap_or(0)]
    )
}

#[cfg(any(feature = "resilience", test))]
thread_local! {
    static DATE_CACHE: RefCell<(u64, String)> = const { RefCell::new((u64::MAX, String::new())) };
}

/// Runs `visit` with the current RFC 7231 date, cached per thread for one
/// wall-clock second. No lock is taken and nothing is cloned on a cache hit.
#[cfg(any(feature = "resilience", test))]
pub(crate) fn with_cached_http_date<R>(visit: impl FnOnce(&str) -> R) -> R {
    let epoch_secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs());
    DATE_CACHE.with(|cache| {
        let mut guard = cache.borrow_mut();
        if guard.0 != epoch_secs {
            *guard = (epoch_secs, format_http_date(epoch_secs));
        }
        visit(&guard.1)
    })
}

/// Returns the current RFC 7231 date, cached per thread for one wall-clock second.
#[cfg(any(feature = "resilience", test))]
#[cfg_attr(not(test), expect(dead_code, reason = "retained accessor over the callback cache; exercised by tests"))]
pub(crate) fn cached_http_date() -> String {
    with_cached_http_date(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::parse_http_date;

    #[test]
    fn parses_imf_fixdate_and_rejects_bad_calendar_dates() {
        assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0), "epoch");
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784_111_777), "classic sample");
        assert_eq!(parse_http_date("Thu, 29 Feb 2024 00:00:00 GMT"), Some(1_709_164_800), "leap day");
        assert_eq!(parse_http_date("Tue, 29 Feb 2000 00:00:00 GMT"), Some(951_782_400), "century leap");
        assert_eq!(parse_http_date("Mon, 01 Mar 2100 00:00:00 GMT"), Some(4_107_542_400), "non-leap century");
        assert_eq!(parse_http_date("Wed, 29 Feb 2100 00:00:00 GMT"), None, "2100 is not leap");
        assert_eq!(parse_http_date("Mon, 06 Nov 1994 08:49:37 GMT"), None, "weekday mismatch rejected");
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:37"), None, "missing GMT rejected");
        assert_eq!(parse_http_date("Sun, 06 Foo 1994 08:49:37 GMT"), None, "bad month rejected");
        assert_eq!(parse_http_date("Sun, 06XNovY1994 08:49:37 GMT"), None, "imf separators rejected");
        assert_eq!(parse_http_date("Sun NovX 6Y08:49:37 1994"), None, "asctime separators rejected");
    }

    #[test]
    fn parses_rfc850_and_asctime_dates() {
        assert_eq!(parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT"), Some(784_111_777), "rfc850");
        assert_eq!(parse_http_date("Monday, 06-Nov-94 08:49:37 GMT"), None, "rfc850 weekday mismatch");
        assert_eq!(parse_http_date("Sunday, 6-Nov-94 08:49:37 GMT"), None, "rfc850 day requires two digits");
        assert_eq!(parse_http_date("Wednesday, 06-Nov-24 08:49:37 GMT"), Some(1_730_882_977), "rfc850 20xx");
        assert_eq!(parse_http_date("Sun Nov  6 08:49:37 1994"), Some(784_111_777), "asctime single digit day");
        assert_eq!(parse_http_date("Wed Nov 16 08:49:37 1994"), Some(784_975_777), "asctime two digit day");
        assert_eq!(parse_http_date("not a date"), None, "garbage rejected");
    }

    #[test]
    fn cached_date_callback_matches_the_cloned_accessor() {
        let via_callback = super::with_cached_http_date(str::to_owned);
        assert_eq!(via_callback, super::cached_http_date(), "callback and clone agree within the second");
        assert!(via_callback.ends_with(" GMT"), "imf-fixdate shape: {via_callback}");
        assert_eq!(via_callback.len(), 29, "fixed-width imf-fixdate");
    }
}
