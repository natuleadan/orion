//! Configuration provenance (`ConfigOrigin`) and redacted multi-error validation
//! reports (`ConfigReport`) (`#![no_std]` + `alloc`).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Origin layer that supplied a resolved configuration key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigOrigin {
    /// Built-in default value.
    Default,
    /// Base TOML configuration layer.
    BaseToml,
    /// Profile TOML configuration layer.
    ProfileToml,
    /// Parsed `.env` file at a 1-based line number.
    DotEnv {
        /// 1-based line number inside the `.env` file.
        line: usize,
    },
    /// Environment variable name (never stores the raw value).
    Env(String),
    /// Command-line override flag.
    Cli,
}

impl fmt::Display for ConfigOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Default => f.write_str("default"),
            Self::BaseToml => f.write_str("base.toml"),
            Self::ProfileToml => f.write_str("profile.toml"),
            Self::DotEnv { line } => write!(f, ".env:{line}"),
            Self::Env(var) => write!(f, "env:{var}"),
            Self::Cli => f.write_str("cli"),
        }
    }
}

/// Redacted validation issue for one configuration key (never echoes raw secret values).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigIssue {
    /// Canonical configuration key name.
    pub key: String,
    /// Layer that provided the offending value.
    pub origin: ConfigOrigin,
    /// Stable machine-readable diagnostic code.
    pub code: &'static str,
    /// Human-readable reason (must not include raw secret values).
    pub reason: String,
}

impl fmt::Display for ConfigIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} [{}] ({}): {}", self.key, self.origin, self.code, self.reason)
    }
}

/// Accumulated multi-error configuration validation report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigReport {
    issues: Vec<ConfigIssue>,
}

impl ConfigReport {
    /// Creates an empty report with zero issues.
    #[must_use]
    pub const fn new() -> Self {
        Self { issues: Vec::new() }
    }

    /// Appends a redacted validation issue.
    pub fn push(&mut self, issue: ConfigIssue) {
        self.issues.push(issue);
    }

    /// Returns `true` when zero issues were recorded.
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        self.issues.is_empty()
    }

    /// Returns all recorded issues in deterministic insertion order.
    #[must_use]
    pub fn issues(&self) -> &[ConfigIssue] {
        &self.issues
    }
}

impl fmt::Display for ConfigReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (idx, issue) in self.issues.iter().enumerate() {
            if idx > 0 {
                f.write_str("; ")?;
            }
            write!(f, "{issue}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::{String, ToString};
    use super::{ConfigIssue, ConfigOrigin, ConfigReport};

    #[test]
    fn accumulates_multiple_redacted_issues_with_provenance() {
        let mut report = ConfigReport::new();
        assert!(report.is_ok());
        report.push(ConfigIssue {
            key: String::from("db_password"),
            origin: ConfigOrigin::DotEnv { line: 4 },
            code: "CONFIG_REQUIRED",
            reason: String::from("must not be empty"),
        });
        report.push(ConfigIssue {
            key: String::from("max_connections"),
            origin: ConfigOrigin::Env(String::from("ORION_MAX_CONNECTIONS")),
            code: "CONFIG_RANGE",
            reason: String::from("must be >= 1"),
        });
        assert!(!report.is_ok());
        assert_eq!(report.issues().len(), 2);
        let rendered = report.to_string();
        assert!(rendered.contains("db_password [.env:4]"));
        assert!(rendered.contains("env:ORION_MAX_CONNECTIONS"));
    }
}
