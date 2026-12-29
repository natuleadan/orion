//! Strict Semantic Versioning 2.0.0 parser and comparator (`#![no_std]` + `alloc`).

use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;
use core::str::FromStr;

/// Error returned when parsing a [`SemVer`] or [`crate::semver_req::SemVerReq`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SemVerError {
    /// Input is empty or missing required `MAJOR.MINOR.PATCH` components.
    InvalidSyntax,
    /// Numeric identifier contains a leading zero or non-digit characters.
    InvalidNumber,
    /// Prerelease or build metadata contains empty or invalid identifiers.
    InvalidIdentifier,
    /// Version requirement exceeds the comparator limit.
    TooManyComparators,
}

impl fmt::Display for SemVerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSyntax => f.write_str("invalid semantic version syntax"),
            Self::InvalidNumber => f.write_str("invalid semantic version number"),
            Self::InvalidIdentifier => f.write_str("invalid prerelease or build identifier"),
            Self::TooManyComparators => f.write_str("version requirement exceeds comparator cap"),
        }
    }
}

impl core::error::Error for SemVerError {}

/// Parsed Semantic Version 2.0.0 (`MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]`).
///
/// [`SemVer::cmp_precedence`] follows `SemVer` 2.0.0 §11 strictly (ignoring build
/// metadata). [`Ord`] breaks precedence ties lexicographically by `build` so it
/// stays consistent with [`Eq`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    /// Major version component.
    pub major: u64,
    /// Minor version component.
    pub minor: u64,
    /// Patch version component.
    pub patch: u64,
    /// Dot-separated prerelease identifiers (empty if stable).
    pub prerelease: Vec<String>,
    /// Dot-separated build metadata identifiers (ignored in precedence).
    pub build: Vec<String>,
}

impl SemVer {
    /// Creates a stable `major.minor.patch` version without prerelease or build metadata.
    #[must_use]
    pub const fn new(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            major,
            minor,
            patch,
            prerelease: Vec::new(),
            build: Vec::new(),
        }
    }

    /// Returns `true` if this version carries prerelease identifiers.
    #[must_use]
    pub const fn is_prerelease(&self) -> bool {
        !self.prerelease.is_empty()
    }

    /// Decodes a `SemVer` 2.0.0 textual identifier.
    ///
    /// # Errors
    ///
    /// Returns [`SemVerError`] on syntax, leading-zero, or identifier violations.
    pub fn parse(input: &str) -> Result<Self, SemVerError> {
        if input.is_empty() {
            return Err(SemVerError::InvalidSyntax);
        }
        let (before_build, build_str) = match input.split_once('+') {
            Some((left, right)) => (left, Some(right)),
            None => (input, None),
        };
        let (core_str, pre_str) = match before_build.split_once('-') {
            Some((left, right)) => (left, Some(right)),
            None => (before_build, None),
        };
        let mut core_parts = core_str.split('.');
        let major = parse_numeric_core(core_parts.next().ok_or(SemVerError::InvalidSyntax)?)?;
        let minor = parse_numeric_core(core_parts.next().ok_or(SemVerError::InvalidSyntax)?)?;
        let patch = parse_numeric_core(core_parts.next().ok_or(SemVerError::InvalidSyntax)?)?;
        if core_parts.next().is_some() {
            return Err(SemVerError::InvalidSyntax);
        }

        let prerelease = match pre_str {
            Some(raw) => parse_prerelease_list(raw)?,
            None => Vec::new(),
        };
        let build = match build_str {
            Some(raw) => parse_build_list(raw)?,
            None => Vec::new(),
        };
        Ok(Self {
            major,
            minor,
            patch,
            prerelease,
            build,
        })
    }

    /// Orders two versions by `SemVer` 2.0.0 §11 precedence rules, disregarding build metadata.
    #[must_use]
    pub fn cmp_precedence(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| compare_prerelease(&self.prerelease, &other.prerelease))
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.cmp_precedence(other)
            .then_with(|| self.build.cmp(&other.build))
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl FromStr for SemVer {
    type Err = SemVerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.prerelease.is_empty() {
            f.write_str("-")?;
            for (idx, id) in self.prerelease.iter().enumerate() {
                if idx > 0 {
                    f.write_str(".")?;
                }
                f.write_str(id)?;
            }
        }
        if !self.build.is_empty() {
            f.write_str("+")?;
            for (idx, id) in self.build.iter().enumerate() {
                if idx > 0 {
                    f.write_str(".")?;
                }
                f.write_str(id)?;
            }
        }
        Ok(())
    }
}

pub(crate) fn parse_numeric_core(part: &str) -> Result<u64, SemVerError> {
    if part.is_empty()
        || (part.len() > 1 && part.starts_with('0'))
        || !part.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(SemVerError::InvalidNumber);
    }
    part.parse::<u64>().map_err(|_e| SemVerError::InvalidNumber)
}

fn parse_prerelease_list(raw: &str) -> Result<Vec<String>, SemVerError> {
    if raw.is_empty() {
        return Err(SemVerError::InvalidIdentifier);
    }
    let mut out = Vec::new();
    for id in raw.split('.') {
        if id.is_empty() || !is_ident_chars(id) {
            return Err(SemVerError::InvalidIdentifier);
        }
        if is_all_digits(id) && id.len() > 1 && id.starts_with('0') {
            return Err(SemVerError::InvalidNumber);
        }
        out.push(String::from(id));
    }
    Ok(out)
}

fn parse_build_list(raw: &str) -> Result<Vec<String>, SemVerError> {
    if raw.is_empty() {
        return Err(SemVerError::InvalidIdentifier);
    }
    let mut out = Vec::new();
    for id in raw.split('.') {
        if id.is_empty() || !is_ident_chars(id) {
            return Err(SemVerError::InvalidIdentifier);
        }
        out.push(String::from(id));
    }
    Ok(out)
}

fn is_ident_chars(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn is_all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn compare_prerelease(left: &[String], right: &[String]) -> Ordering {
    match (left.is_empty(), right.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => {
            for (a, b) in left.iter().zip(right.iter()) {
                let ord = compare_ident(a, b);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            left.len().cmp(&right.len())
        }
    }
}

fn compare_ident(a: &str, b: &str) -> Ordering {
    match (is_all_digits(a), is_all_digits(b)) {
        // Arbitrary-length numeric comparison without u64 overflow (no leading zeros guaranteed).
        (true, true) => a.len().cmp(&b.len()).then_with(|| a.cmp(b)),
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => a.cmp(b),
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use super::{SemVer, SemVerError};

    #[test]
    fn enforces_semver_2_0_syntax_and_precedence() {
        assert_eq!(SemVer::parse("01.2.3"), Err(SemVerError::InvalidNumber));
        assert_eq!(SemVer::parse("1.2.3-01"), Err(SemVerError::InvalidNumber));
        assert_eq!(SemVer::parse("1.2"), Err(SemVerError::InvalidSyntax));
        assert_eq!(SemVer::parse("1.2.3+"), Err(SemVerError::InvalidIdentifier));

        let ordered = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
        ];
        for pair in ordered.windows(2) {
            let a = SemVer::parse(pair[0]).expect("a");
            let b = SemVer::parse(pair[1]).expect("b");
            assert!(a < b, "{a} must be < {b}");
        }
        let b1 = SemVer::parse("1.0.0+build.1").expect("b1");
        let b2 = SemVer::parse("1.0.0+build.2").expect("b2");
        assert_eq!(b1.cmp_precedence(&b2), core::cmp::Ordering::Equal);
        assert_ne!(b1, b2);
        assert_eq!(b1.cmp(&b2), core::cmp::Ordering::Less);
        assert_eq!(b1.to_string(), "1.0.0+build.1");
    }
}
