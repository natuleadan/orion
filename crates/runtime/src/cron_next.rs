//! Bitmask-compiled UTC cron schedule with direct calendar jumps (`next_after_utc`).
//!
//! Never steps minute-by-minute: advances year, month, day, hour, and minute directly
//! via bitmask `trailing_zeros()`, handles leap years (`Feb 29` skipping non-leap centuries),
//! supports `@hourly`/`@daily`/`@weekly`/`@monthly`/`@yearly` presets, `JAN-DEC`/`SUN-SAT`,
//! `dow == 7` as Sunday, and bounds searches to one full 400-year Gregorian cycle (`401` years).

use orion_contracts::{DomainError, ErrorKind};

const CRON_INPUT_BYTE_CAP: usize = 1_024;
const GREGORIAN_HORIZON_YEARS: i32 = 401;
const MILLIS_PER_MINUTE: i64 = 60_000;
const MILLIS_PER_DAY: i64 = 86_400_000;

/// Bit-packed UTC schedule compiled from a five-field cron specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CronMask {
    minutes: u64,
    hours: u32,
    days: u32,
    months: u16,
    weekdays: u8,
    dom_star: bool,
    dow_star: bool,
}

impl CronMask {
    /// Parses a 5-field cron expression or `@hourly`/`@daily`/`@weekly`/`@monthly`/`@yearly` preset.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] on malformed syntax, out-of-range fields,
    /// inputs exceeding 1024 bytes, or unreachable calendar dates (e.g. Feb 30/31).
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > CRON_INPUT_BYTE_CAP {
            return Err(cron_err("cron expression empty or exceeds maximum length"));
        }
        let expanded = match trimmed {
            "@hourly" => "0 * * * *",
            "@daily" | "@midnight" => "0 0 * * *",
            "@weekly" => "0 0 * * 0",
            "@monthly" => "0 0 1 * *",
            "@yearly" | "@annually" => "0 0 1 1 *",
            other => other,
        };
        let fields: Vec<&str> = expanded.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(cron_err("cron expression must have exactly five fields"));
        }
        let minutes = parse_field_u64(fields[0], 0, 59, FieldAlias::None)?;
        let hours_64 = parse_field_u64(fields[1], 0, 23, FieldAlias::None)?;
        let days_64 = parse_field_u64(fields[2], 1, 31, FieldAlias::None)?;
        let months_64 = parse_field_u64(fields[3], 1, 12, FieldAlias::Month)?;
        let weekdays_64 = parse_field_u64(fields[4], 0, 7, FieldAlias::Weekday)?;

        // Normalize Sunday (`7` -> bit `0`).
        let mut weekdays = u8::try_from(weekdays_64 & 0x7f).unwrap_or(0);
        if (weekdays_64 & (1_u64 << 7)) != 0 {
            weekdays |= 1;
        }
        let hours = u32::try_from(hours_64).unwrap_or(0);
        let days = u32::try_from(days_64).unwrap_or(0);
        let months = u16::try_from(months_64).unwrap_or(0);
        let dom_star = fields[2] == "*";
        let weekday_wildcard = fields[4] == "*";

        let mask = Self {
            minutes,
            hours,
            days,
            months,
            weekdays,
            dom_star,
            dow_star: weekday_wildcard,
        };
        if !mask.any_calendar_day_possible() {
            return Err(cron_err("cron expression matches no calendar date"));
        }
        Ok(mask)
    }

    /// Returns `true` if the UTC components match this compiled cron mask
    /// using standard Vixie DOM/DOW OR-when-both-restricted semantics.
    #[must_use]
    pub const fn matches_utc(self, minute: u32, hour: u32, dom: u32, month: u32, dow: u32) -> bool {
        if minute > 59 || hour > 23 || dom < 1 || dom > 31 || month < 1 || month > 12 {
            return false;
        }
        let dow_norm = if dow == 7 { 0 } else { dow };
        if dow_norm > 6 {
            return false;
        }
        let m_ok = (self.minutes & (1_u64 << minute)) != 0;
        let h_ok = (self.hours & (1_u32 << hour)) != 0;
        let mon_ok = (self.months & (1_u16 << month)) != 0;
        let d_ok = (self.days & (1_u32 << dom)) != 0;
        let w_ok = (self.weekdays & (1_u8 << dow_norm)) != 0;
        let day_match = if !self.dom_star && !self.dow_star {
            d_ok || w_ok
        } else {
            d_ok && w_ok
        };
        m_ok && h_ok && mon_ok && day_match
    }

    /// Computes the next matching UTC timestamp strictly after `after_millis` (Unix epoch ms)
    /// using direct bitmask calendar jumps bounded to 401 years.
    #[must_use]
    pub fn next_after_utc(self, after_millis: i64) -> Option<i64> {
        // Round strictly forward to the next whole minute boundary.
        let next_min_ms = after_millis
            .div_euclid(MILLIS_PER_MINUTE)
            .checked_add(1)?
            .checked_mul(MILLIS_PER_MINUTE)?;
        let days = next_min_ms.div_euclid(MILLIS_PER_DAY);
        let rem_ms = next_min_ms.rem_euclid(MILLIS_PER_DAY);
        let (mut year, mut month, mut day) = civil_from_days(days);
        let mut hour = u32::try_from(rem_ms / 3_600_000).ok()?;
        let mut minute = u32::try_from((rem_ms % 3_600_000) / MILLIS_PER_MINUTE).ok()?;

        let max_year = year.saturating_add(GREGORIAN_HORIZON_YEARS);
        let first_min = self.minutes.trailing_zeros();
        let first_hour = self.hours.trailing_zeros();
        let first_month = self.months.trailing_zeros();

        while year <= max_year {
            let Some(next_month) = next_set_bit_u16(self.months, month) else {
                year = year.checked_add(1)?;
                month = first_month;
                day = 1;
                hour = first_hour;
                minute = first_min;
                continue;
            };
            if next_month != month {
                month = next_month;
                day = 1;
                hour = first_hour;
                minute = first_min;
            }

            let max_dom = days_in_month(year, month);
            let Some(matched_day) = self.find_matching_day(year, month, day, max_dom) else {
                (year, month) = advance_month(year, month, first_month)?;
                day = 1;
                hour = first_hour;
                minute = first_min;
                continue;
            };
            if matched_day != day {
                day = matched_day;
                hour = first_hour;
                minute = first_min;
            }

            let Some(next_hour) = next_set_bit_u32(self.hours, hour) else {
                day += 1;
                hour = first_hour;
                minute = first_min;
                if day > max_dom {
                    (year, month) = advance_month(year, month, first_month)?;
                    day = 1;
                }
                continue;
            };
            if next_hour != hour {
                hour = next_hour;
                minute = first_min;
            }

            if let Some(next_min) = next_set_bit_u64(self.minutes, minute) {
                let day_epoch = days_from_civil(year, month, day);
                return day_epoch
                    .checked_mul(MILLIS_PER_DAY)?
                    .checked_add(i64::from(hour) * 3_600_000)?
                    .checked_add(i64::from(next_min) * MILLIS_PER_MINUTE);
            }
            hour += 1;
            minute = first_min;
            if hour > 23 {
                day += 1;
                hour = first_hour;
                if day > max_dom {
                    (year, month) = advance_month(year, month, first_month)?;
                    day = 1;
                }
            }
        }
        None
    }

    fn find_matching_day(self, year: i32, month: u32, start_day: u32, max_dom: u32) -> Option<u32> {
        let mut d = start_day;
        while d <= max_dom {
            let d_ok = (self.days & (1_u32 << d)) != 0;
            let dow = weekday_of(year, month, d);
            let w_ok = (self.weekdays & (1_u8 << dow)) != 0;
            let matches_day = if !self.dom_star && !self.dow_star {
                d_ok || w_ok
            } else {
                d_ok && w_ok
            };
            if matches_day {
                return Some(d);
            }
            d += 1;
        }
        None
    }

    fn any_calendar_day_possible(self) -> bool {
        if !self.dom_star && !self.dow_star {
            return true;
        }
        for month in 1..=12_u32 {
            if (self.months & (1_u16 << month)) == 0 {
                continue;
            }
            let max_d = match month {
                2 => 29,
                4 | 6 | 9 | 11 => 30,
                _ => 31,
            };
            for day in 1..=max_d {
                if (self.days & (1_u32 << day)) != 0 {
                    return true;
                }
            }
        }
        false
    }
}

#[derive(Debug, Clone, Copy)]
enum FieldAlias {
    None,
    Month,
    Weekday,
}

fn parse_field_u64(field: &str, min: u32, max: u32, alias: FieldAlias) -> Result<u64, DomainError> {
    if field.is_empty() {
        return Err(cron_err("empty cron field"));
    }
    let mut mask = 0_u64;
    for part in field.split(',') {
        if part.is_empty() {
            return Err(cron_err("empty item in cron list"));
        }
        let (range_part, step) = if let Some((lhs, rhs)) = part.split_once('/') {
            let s: u32 = rhs.parse().map_err(|_e| cron_err("invalid cron step"))?;
            if s == 0 {
                return Err(cron_err("cron step must be positive"));
            }
            (lhs, s)
        } else {
            (part, 1)
        };

        let (start, end) = if range_part == "*" {
            (min, max)
        } else if let Some((a, b)) = range_part.split_once('-') {
            let lo = parse_field_value(a, min, max, alias)?;
            let hi = parse_field_value(b, min, max, alias)?;
            if lo > hi {
                return Err(cron_err("inverted cron range"));
            }
            (lo, hi)
        } else {
            let single = parse_field_value(range_part, min, max, alias)?;
            if part.contains('/') {
                (single, max)
            } else {
                (single, single)
            }
        };

        let mut val = start;
        while val <= end {
            mask |= 1_u64 << val;
            val = val.saturating_add(step);
            if val == end && step > 0 {
                mask |= 1_u64 << val;
                break;
            }
        }
    }
    if mask == 0 {
        return Err(cron_err("cron field matches no values"));
    }
    Ok(mask)
}

fn parse_field_value(token: &str, min: u32, max: u32, alias: FieldAlias) -> Result<u32, DomainError> {
    if let Ok(num) = token.parse::<u32>() {
        if num < min || num > max {
            return Err(cron_err("cron value out of range"));
        }
        return Ok(num);
    }
    let upper = token.to_ascii_uppercase();
    let mapped = match alias {
        FieldAlias::Month => match upper.as_str() {
            "JAN" => Some(1),
            "FEB" => Some(2),
            "MAR" => Some(3),
            "APR" => Some(4),
            "MAY" => Some(5),
            "JUN" => Some(6),
            "JUL" => Some(7),
            "AUG" => Some(8),
            "SEP" => Some(9),
            "OCT" => Some(10),
            "NOV" => Some(11),
            "DEC" => Some(12),
            _ => None,
        },
        FieldAlias::Weekday => match upper.as_str() {
            "SUN" => Some(0),
            "MON" => Some(1),
            "TUE" => Some(2),
            "WED" => Some(3),
            "THU" => Some(4),
            "FRI" => Some(5),
            "SAT" => Some(6),
            _ => None,
        },
        FieldAlias::None => None,
    };
    mapped.ok_or_else(|| cron_err("unknown cron token"))
}

const fn next_set_bit_u64(mask: u64, from: u32) -> Option<u32> {
    if from >= 64 {
        return None;
    }
    let shifted = mask & (!0_u64 << from);
    if shifted == 0 { None } else { Some(shifted.trailing_zeros()) }
}

const fn next_set_bit_u32(mask: u32, from: u32) -> Option<u32> {
    if from >= 32 {
        return None;
    }
    let shifted = mask & (!0_u32 << from);
    if shifted == 0 { None } else { Some(shifted.trailing_zeros()) }
}

const fn next_set_bit_u16(mask: u16, from: u32) -> Option<u32> {
    if from >= 16 {
        return None;
    }
    let shifted = mask & (!0_u16 << from);
    if shifted == 0 { None } else { Some(shifted.trailing_zeros()) }
}

const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        2 => if is_leap_year(year) { 29 } else { 28 },
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Howard Hinnant civil-from-days algorithm returning `(year, month, day)`.
fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    (
        i32::try_from(year).unwrap_or(1970),
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

/// Howard Hinnant days-from-civil algorithm (days since 1970-01-01).
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn weekday_of(year: i32, month: u32, day: u32) -> u32 {
    let d = days_from_civil(year, month, day);
    u32::try_from((d + 4).rem_euclid(7)).unwrap_or(0)
}

const fn cron_err(message: &'static str) -> DomainError {
    DomainError::new(ErrorKind::InvalidInput, "CRON_INVALID", message)
}

const fn advance_month(year: i32, month: u32, first_month: u32) -> Option<(i32, u32)> {
    if month < 12 {
        Some((year, month + 1))
    } else {
        match year.checked_add(1) {
            Some(next_year) => Some((next_year, first_month)),
            None => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CronMask, MILLIS_PER_DAY, days_from_civil};

    #[test]
    fn leap_year_feb_29_jumps_directly_and_skips_non_leap_century_2100() {
        let mask = CronMask::parse("0 0 29 2 *").expect("feb 29 valid");
        let after_2024 = days_from_civil(2024, 3, 1) * MILLIS_PER_DAY;
        let next_2028 = mask.next_after_utc(after_2024).expect("2028-02-29");
        assert_eq!(next_2028, days_from_civil(2028, 2, 29) * MILLIS_PER_DAY);

        // Century year 2100 lacks Feb 29, so the jump lands directly on 2104-02-29.
        let after_2096 = days_from_civil(2096, 3, 1) * MILLIS_PER_DAY;
        let next_2104 = mask.next_after_utc(after_2096).expect("2104-02-29");
        assert_eq!(next_2104, days_from_civil(2104, 2, 29) * MILLIS_PER_DAY);
    }

    #[test]
    fn presets_aliases_dow_seven_and_month_end_work_correctly() {
        assert!(CronMask::parse("0 0 31 2 *").is_err(), "Feb 31 is unreachable");
        let jan_or_feb_31 = CronMask::parse("0 0 31 JAN,FEB *").expect("Jan 31 is reachable");
        let t0 = days_from_civil(2026, 2, 1) * MILLIS_PER_DAY;
        assert_eq!(
            jan_or_feb_31.next_after_utc(t0),
            Some(days_from_civil(2027, 1, 31) * MILLIS_PER_DAY)
        );

        let sunday = CronMask::parse("30 9 * * 7").expect("dow 7 = Sunday");
        assert!(sunday.matches_utc(30, 9, 1, 3, 0));
        let daily = CronMask::parse("@daily").expect("daily preset");
        assert_eq!(
            daily.next_after_utc(days_from_civil(2026, 5, 10) * MILLIS_PER_DAY),
            Some(days_from_civil(2026, 5, 11) * MILLIS_PER_DAY)
        );
    }
}
