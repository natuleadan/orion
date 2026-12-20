//! Typed severity levels for opt-in structured application logging.

use core::fmt;
use core::str::FromStr;

use crate::error::{DomainError, ErrorKind};

/// Ordered severity level for structured application log records.
///
/// # Examples
///
/// ```
/// use orion_contracts::LogLevel;
///
/// let parsed: LogLevel = "warn".parse()?;
/// assert!(parsed >= LogLevel::Info);
/// assert_eq!(parsed.as_str(), "warn");
/// # Ok::<(), orion_contracts::DomainError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[non_exhaustive]
pub enum LogLevel {
    /// Fine-grained execution trace diagnostic.
    Trace,
    /// Diagnostic detail useful during troubleshooting.
    Debug,
    /// Normal operational lifecycle milestone.
    #[default]
    Info,
    /// Recoverable anomaly or degraded condition.
    Warn,
    /// Failed operation requiring operator attention.
    Error,
    /// Terminal failure; the process is expected to stop after logging.
    Fatal,
    /// Unrecoverable condition logged immediately before panicking.
    Panic,
}

impl LogLevel {
    /// Returns the lowercase wire label for this severity level.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Fatal => "fatal",
            Self::Panic => "panic",
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for LogLevel {
    type Err = DomainError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        if raw.eq_ignore_ascii_case("trace") {
            Ok(Self::Trace)
        } else if raw.eq_ignore_ascii_case("debug") {
            Ok(Self::Debug)
        } else if raw.eq_ignore_ascii_case("info") {
            Ok(Self::Info)
        } else if raw.eq_ignore_ascii_case("warn") || raw.eq_ignore_ascii_case("warning") {
            Ok(Self::Warn)
        } else if raw.eq_ignore_ascii_case("error") {
            Ok(Self::Error)
        } else if raw.eq_ignore_ascii_case("fatal") {
            Ok(Self::Fatal)
        } else if raw.eq_ignore_ascii_case("panic") {
            Ok(Self::Panic)
        } else {
            Err(DomainError::new(
                ErrorKind::InvalidInput,
                "LOG_LEVEL_INVALID",
                "unknown application log level",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::LogLevel;

    #[test]
    fn levels_order_monotonically_and_parse_case_insensitively() {
        use core::fmt::Write as _;

        struct Buf([u8; 16], usize);
        impl core::fmt::Write for Buf {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let bytes = s.as_bytes();
                let end = self.1 + bytes.len();
                if end > self.0.len() {
                    return Err(core::fmt::Error);
                }
                self.0[self.1..end].copy_from_slice(bytes);
                self.1 = end;
                Ok(())
            }
        }

        assert!(LogLevel::Trace < LogLevel::Debug, "trace < debug");
        assert!(LogLevel::Debug < LogLevel::Info, "debug < info");
        assert!(LogLevel::Info < LogLevel::Warn, "info < warn");
        assert!(LogLevel::Warn < LogLevel::Error, "warn < error");
        assert_eq!("WARNING".parse::<LogLevel>().expect("warning alias"), LogLevel::Warn);
        assert_eq!("ERROR".parse::<LogLevel>().expect("uppercase error"), LogLevel::Error);
        assert_eq!("fatal".parse::<LogLevel>().expect("fatal"), LogLevel::Fatal);
        assert_eq!("panic".parse::<LogLevel>().expect("panic"), LogLevel::Panic);
        assert!(LogLevel::Error < LogLevel::Fatal && LogLevel::Fatal < LogLevel::Panic);
        let mut buf = Buf([0; 16], 0);
        write!(&mut buf, "{}", LogLevel::Info).expect("display formats info");
        assert_eq!(&buf.0[..buf.1], b"info", "display matches label");
        let err = "verbose".parse::<LogLevel>().expect_err("unknown level rejected");
        assert_eq!(err.code(), "LOG_LEVEL_INVALID", "stable error code");
    }
}
