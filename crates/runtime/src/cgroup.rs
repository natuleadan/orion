//! Linux cgroup limit discovery for capacity planning.

use std::path::Path;

/// Reads a cgroup limit file and parses it into bytes.
///
/// Accepts `max` as [`u64::MAX`], plain integers, and human sizes such as
/// `64 KiB`. Returns [`None`] when the file cannot be read or parsed.
#[must_use]
pub fn read_cgroup_limit(path: &Path) -> Option<u64> {
    let raw = std::fs::read_to_string(path).ok()?;
    parse_limit(&raw)
}

fn parse_limit(input: &str) -> Option<u64> {
    let text = input.trim();
    if text == "max" {
        return Some(u64::MAX);
    }
    if let Ok(raw) = text.parse::<u64>() {
        return Some(raw);
    }
    parse_sized(text)
}

fn parse_sized(input: &str) -> Option<u64> {
    let (number, unit) = input.split_once(char::is_whitespace)?;
    let value: u64 = number.parse().ok()?;
    let factor = match unit.trim() {
        "B" => 1_u64,
        "KiB" => 1_u64 << 10,
        "MiB" => 1_u64 << 20,
        "GiB" => 1_u64 << 30,
        _ => return None,
    };
    value.checked_mul(factor)
}
