//! Pure UTC cron matching, date decomposition, and observable corpus replay.

use crate::channels::CronExpr;

/// Acceptance class of one replayed cron seed.
///
/// # Examples
///
/// ```
/// use orion_runtime::cron::CronReplayOutcome;
///
/// assert_eq!(CronReplayOutcome::Parsed, CronReplayOutcome::Parsed);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "closed cron replay outcome set")]
pub enum CronReplayOutcome {
    /// The expression parses and is calendar-valid.
    Parsed,
    /// All fields are in range but the date is impossible.
    Impossible,
    /// A field is out of range, malformed, or uses a zero step.
    OutOfRange,
}

/// Observed outcome of one replayed corpus seed.
///
/// # Examples
///
/// ```
/// use orion_runtime::cron::{CronReplay, CronReplayOutcome, replay_cron};
///
/// let replay = replay_cron(b"0 0 31 2 *").expect("utf-8 seed");
/// assert_eq!(replay.outcome, CronReplayOutcome::Impossible);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub struct CronReplay {
    /// Classification of the seed.
    pub outcome: CronReplayOutcome,
}

/// Evaluates a UTC minute/hour/day/month/dow cron expression.
///
/// Day-of-month and day-of-week combine with AND, not the standard cron OR.
///
/// # Examples
///
/// ```
/// use orion_runtime::cron::cron_matches_utc;
///
/// assert!(cron_matches_utc("*/15 6 * * 1", 30, 6, 10, 3, 1));
/// assert!(!cron_matches_utc("*/15 6 * * 1", 10, 6, 10, 3, 1));
/// ```
pub fn cron_matches_utc(expr: &str, minute: u32, hour: u32, dom: u32, month: u32, dow: u32) -> bool {
    let fields: Vec<&str> = expr.split_whitespace().collect();
    if fields.len() != 5 {
        return false;
    }
    field_matches(fields[0], minute)
        && field_matches(fields[1], hour)
        && field_matches(fields[2], dom)
        && field_matches(fields[3], month)
        && field_matches(fields[4], dow)
}

/// Decomposes milliseconds since the Unix epoch into `(minute, hour, dom, month, dow)`.
///
/// # Examples
///
/// ```
/// use orion_runtime::cron::utc_components;
///
/// let (minute, hour, dom, month, dow) = utc_components(0);
/// assert_eq!((minute, hour, dom, month, dow), (0, 0, 1, 1, 4));
/// ```
pub fn utc_components(millis_since_epoch: u64) -> (u32, u32, u32, u32, u32) {
    let total_seconds = millis_since_epoch / 1_000;
    let minute = u32::try_from((total_seconds / 60) % 60).unwrap_or(0);
    let hour = u32::try_from((total_seconds / 3_600) % 24).unwrap_or(0);
    let days = i64::try_from(millis_since_epoch / 86_400_000).unwrap_or(i64::MAX);
    let (day, month) = civil_from_days(days);
    let dow = u32::try_from((days + 4).rem_euclid(7)).unwrap_or(0);
    (minute, hour, day, month, dow)
}

fn civil_from_days(days: i64) -> (u32, u32) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    (
        u32::try_from(day).unwrap_or(0),
        u32::try_from(month).unwrap_or(0),
    )
}

/// Replays one corpus seed and reports its cron classification.
///
/// Returns `None` for non-UTF-8 input.
///
/// # Examples
///
/// ```
/// use orion_runtime::cron::{CronReplayOutcome, replay_cron};
///
/// let replay = replay_cron(b"*/15 6 * * 1").expect("utf-8 seed");
/// assert_eq!(replay.outcome, CronReplayOutcome::Parsed);
/// assert_eq!(replay_cron(&[0xff]), None);
/// ```
pub fn replay_cron(data: &[u8]) -> Option<CronReplay> {
    let text = core::str::from_utf8(data).ok()?;
    Some(CronReplay {
        outcome: classify(text),
    })
}

fn classify(text: &str) -> CronReplayOutcome {
    let fields: Vec<&str> = text.split_whitespace().collect();
    if fields.len() != 5 {
        return CronReplayOutcome::OutOfRange;
    }
    let bounds = [(0_u32, 59_u32), (0, 23), (1, 31), (1, 12), (0, 6)];
    for (field, (low, high)) in fields.iter().zip(bounds) {
        if *field == "*" {
            continue;
        }
        for part in field.split(',') {
            let step = part.strip_prefix("*/");
            let pieces: Vec<&str> = if let Some(step) = step {
                vec![step]
            } else {
                part.split('-').collect()
            };
            for piece in pieces {
                match piece.parse::<u32>() {
                    Ok(value) if value < low || value > high || (step.is_some() && value == 0) => {
                        return CronReplayOutcome::OutOfRange;
                    }
                    Ok(_) => {}
                    Err(_) => return CronReplayOutcome::OutOfRange,
                }
            }
        }
    }
    match CronExpr::parse(text) {
        Ok(_) => CronReplayOutcome::Parsed,
        Err(_) => CronReplayOutcome::Impossible,
    }
}

fn field_matches(field: &str, value: u32) -> bool {
    if field == "*" {
        return true;
    }
    for part in field.split(',') {
        if let Some(step_str) = part.strip_prefix("*/")
            && let Ok(step) = step_str.parse::<u32>()
            && step > 0
            && value.is_multiple_of(step)
        {
            return true;
        }
        if let Some((start_s, end_s)) = part.split_once('-')
            && let (Ok(start), Ok(end)) = (start_s.parse::<u32>(), end_s.parse::<u32>())
            && value >= start
            && value <= end
        {
            return true;
        }
        if let Ok(exact) = part.parse::<u32>()
            && value == exact
        {
            return true;
        }
    }
    false
}
