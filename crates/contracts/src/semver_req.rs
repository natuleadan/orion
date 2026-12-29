//! Cargo-dialect semantic version requirements (`^`, `~`, `=`, `>`, `>=`, `<`, `<=`, `*`).

use alloc::vec::Vec;
use core::cmp::Ordering;
use core::str::FromStr;

use crate::semver::{SemVer, SemVerError, parse_numeric_core};

/// Maximum comma-separated comparators permitted in one [`SemVerReq`].
pub const MAX_SEMVER_COMPARATORS: usize = 32;

/// Comparison operator for a [`SemVerComparator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SemVerOp {
    /// Caret requirement (`^`): compatible updates.
    Caret,
    /// Tilde requirement (`~`): patch-level updates.
    Tilde,
    /// Exact match (`=`).
    Exact,
    /// Strictly greater than (`>`).
    Greater,
    /// Greater than or equal (`>=`).
    GreaterEq,
    /// Strictly less than (`<`).
    Less,
    /// Less than or equal (`<=`).
    LessEq,
    /// Wildcard (`*`).
    Wildcard,
}

/// Single version comparator inside a [`SemVerReq`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVerComparator {
    /// Comparison operator.
    pub op: SemVerOp,
    /// Major version component.
    pub major: u64,
    /// Optional minor component.
    pub minor: Option<u64>,
    /// Optional patch component.
    pub patch: Option<u64>,
    /// Optional prerelease floor (opt-in matching for prereleases).
    pub prerelease: Option<SemVer>,
}

/// Conjunction of up to [`MAX_SEMVER_COMPARATORS`] comparators (comma-separated).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVerReq {
    comparators: Vec<SemVerComparator>,
}

impl SemVerReq {
    /// Parses a comma-separated Cargo-style version requirement string.
    ///
    /// # Errors
    ///
    /// Returns [`SemVerError`] on malformed syntax or more than [`MAX_SEMVER_COMPARATORS`].
    pub fn parse(input: &str) -> Result<Self, SemVerError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(SemVerError::InvalidSyntax);
        }
        let mut comparators = Vec::new();
        for raw_part in trimmed.split(',') {
            if comparators.len() >= MAX_SEMVER_COMPARATORS {
                return Err(SemVerError::TooManyComparators);
            }
            comparators.push(parse_comparator(raw_part.trim())?);
        }
        Ok(Self { comparators })
    }

    /// Returns the parsed comparators.
    #[must_use]
    pub fn comparators(&self) -> &[SemVerComparator] {
        &self.comparators
    }

    /// Returns `true` when `version` satisfies all comparators (with Cargo's
    /// prerelease opt-in rule: a prerelease version only matches if at least one
    /// comparator targets the same `(major, minor, patch)` with a prerelease tag).
    #[must_use]
    pub fn matches(&self, version: &SemVer) -> bool {
        if !self.comparators.iter().all(|c| c.matches_core(version)) {
            return false;
        }
        if !version.is_prerelease() {
            return true;
        }
        self.comparators.iter().any(|c| {
            c.prerelease.as_ref().is_some_and(|pre| {
                pre.major == version.major
                    && pre.minor == version.minor
                    && pre.patch == version.patch
            })
        })
    }
}

impl FromStr for SemVerReq {
    type Err = SemVerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl SemVerComparator {
    fn matches_core(&self, ver: &SemVer) -> bool {
        let floor = self.prerelease.clone().unwrap_or_else(|| {
            SemVer::new(self.major, self.minor.unwrap_or(0), self.patch.unwrap_or(0))
        });
        match self.op {
            SemVerOp::Wildcard => true,
            SemVerOp::Exact => {
                if self.prerelease.is_some() {
                    ver.cmp_precedence(&floor) == Ordering::Equal
                } else {
                    ver.major == self.major
                        && self.minor.is_none_or(|m| ver.minor == m)
                        && self.patch.is_none_or(|p| ver.patch == p)
                }
            }
            SemVerOp::Greater => {
                if self.prerelease.is_some() || self.patch.is_some() {
                    ver.cmp_precedence(&floor) == Ordering::Greater
                } else if let Some(m) = self.minor {
                    ver.major > self.major || (ver.major == self.major && ver.minor > m)
                } else {
                    ver.major > self.major
                }
            }
            SemVerOp::GreaterEq => ver.cmp_precedence(&floor) != Ordering::Less,
            SemVerOp::Less => ver.cmp_precedence(&floor) == Ordering::Less,
            SemVerOp::LessEq => {
                if self.prerelease.is_some() || self.patch.is_some() {
                    ver.cmp_precedence(&floor) != Ordering::Greater
                } else if let Some(m) = self.minor {
                    ver.major < self.major || (ver.major == self.major && ver.minor <= m)
                } else {
                    ver.major <= self.major
                }
            }
            SemVerOp::Tilde => {
                if ver.cmp_precedence(&floor) == Ordering::Less {
                    return false;
                }
                match self.minor {
                    Some(m) => ver.major == self.major && ver.minor == m,
                    None => ver.major == self.major,
                }
            }
            SemVerOp::Caret => {
                if ver.cmp_precedence(&floor) == Ordering::Less {
                    return false;
                }
                if self.major > 0 {
                    ver.major == self.major
                } else if let Some(m) = self.minor {
                    if m > 0 {
                        ver.major == 0 && ver.minor == m
                    } else if let Some(p) = self.patch {
                        ver.major == 0 && ver.minor == 0 && ver.patch == p
                    } else {
                        ver.major == 0 && ver.minor == 0
                    }
                } else {
                    ver.major == 0
                }
            }
        }
    }
}

fn parse_comparator(raw: &str) -> Result<SemVerComparator, SemVerError> {
    if raw == "*" {
        return Ok(SemVerComparator {
            op: SemVerOp::Wildcard,
            major: 0,
            minor: None,
            patch: None,
            prerelease: None,
        });
    }
    let (op, rest) = if let Some(r) = raw.strip_prefix(">=") {
        (SemVerOp::GreaterEq, r)
    } else if let Some(r) = raw.strip_prefix("<=") {
        (SemVerOp::LessEq, r)
    } else if let Some(r) = raw.strip_prefix('>') {
        (SemVerOp::Greater, r)
    } else if let Some(r) = raw.strip_prefix('<') {
        (SemVerOp::Less, r)
    } else if let Some(r) = raw.strip_prefix('=') {
        (SemVerOp::Exact, r)
    } else if let Some(r) = raw.strip_prefix('~') {
        (SemVerOp::Tilde, r)
    } else if let Some(r) = raw.strip_prefix('^') {
        (SemVerOp::Caret, r)
    } else {
        (SemVerOp::Caret, raw)
    };
    let rest = rest.trim();
    if rest.contains('-') || rest.contains('+') {
        let full = SemVer::parse(rest)?;
        let major = full.major;
        let minor = full.minor;
        let patch = full.patch;
        return Ok(SemVerComparator {
            op,
            major,
            minor: Some(minor),
            patch: Some(patch),
            prerelease: full.is_prerelease().then_some(full),
        });
    }
    let mut parts = rest.split('.');
    let major = parse_numeric_core(parts.next().ok_or(SemVerError::InvalidSyntax)?)?;
    let minor = match parts.next() {
        Some("*") | None => None,
        Some(m) => Some(parse_numeric_core(m)?),
    };
    let patch = match parts.next() {
        Some("*") | None => None,
        Some(p) => Some(parse_numeric_core(p)?),
    };
    if parts.next().is_some() {
        return Err(SemVerError::InvalidSyntax);
    }
    Ok(SemVerComparator {
        op,
        major,
        minor,
        patch,
        prerelease: None,
    })
}

#[cfg(test)]
mod tests {
    use super::SemVerReq;
    use crate::semver::SemVer;

    #[test]
    fn caret_tilde_ranges_and_prerelease_opt_in() {
        let caret = SemVerReq::parse("^1.2.3").expect("caret");
        assert!(caret.matches(&SemVer::new(1, 2, 3)));
        assert!(caret.matches(&SemVer::new(1, 9, 0)));
        assert!(!caret.matches(&SemVer::new(2, 0, 0)));
        assert!(!caret.matches(&SemVer::parse("1.3.0-alpha.1").expect("pre")));

        let zero_caret = SemVerReq::parse("^0.2.3").expect("0.2");
        assert!(zero_caret.matches(&SemVer::new(0, 2, 9)));
        assert!(!zero_caret.matches(&SemVer::new(0, 3, 0)));

        let tilde = SemVerReq::parse("~1.2.3").expect("tilde");
        assert!(tilde.matches(&SemVer::new(1, 2, 9)));
        assert!(!tilde.matches(&SemVer::new(1, 3, 0)));

        let range = SemVerReq::parse(">=1.0.0, <2.0.0").expect("range");
        assert!(range.matches(&SemVer::new(1, 5, 0)));
        assert!(!range.matches(&SemVer::new(2, 0, 0)));

        let pre_req = SemVerReq::parse(">=1.0.0-alpha.1, <2.0.0").expect("pre req");
        assert!(pre_req.matches(&SemVer::parse("1.0.0-alpha.2").expect("a2")));

        // Regression: partial <= / > comparators and build-only metadata not opting into prereleases.
        let le_partial = SemVerReq::parse("<=1.2").expect("le");
        assert!(le_partial.matches(&SemVer::new(1, 2, 5)));
        assert!(!le_partial.matches(&SemVer::new(1, 3, 0)));
        let gt_partial = SemVerReq::parse(">1.2").expect("gt");
        assert!(!gt_partial.matches(&SemVer::new(1, 2, 5)));
        assert!(gt_partial.matches(&SemVer::new(1, 3, 0)));
        let build_only = SemVerReq::parse(">=1.2.3+build.1").expect("build");
        assert!(!build_only.matches(&SemVer::parse("1.2.3-alpha.1").expect("pre")));
    }
}
