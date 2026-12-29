//! CLI parsing and execution errors.

use std::fmt;

use orion_gen::GenError;

/// Errors produced by CLI parsing or execution.
#[non_exhaustive]
#[derive(Debug)]
pub enum CommandFailure {
    /// Missing or unknown command.
    UnknownCommand(String),
    /// Invalid CLI flag or argument.
    InvalidFlag(String),
    /// `doctor` reported security/posture findings.
    DoctorFindings(usize),
    /// Dry-run regeneration check detected drifted or missing files.
    RegenDrift(usize),
    /// Schema compatibility diff detected breaking changes.
    BreakingSchemaChanges(usize),
    /// Domain generator failure.
    Gen(GenError),
    /// Writer I/O failure.
    Io(std::io::Error),
}

impl fmt::Display for CommandFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownCommand(cmd) => write!(f, "unknown command: {cmd}"),
            Self::InvalidFlag(msg) => write!(f, "invalid argument: {msg}"),
            Self::DoctorFindings(n) => write!(f, "doctor reported {n} finding(s)"),
            Self::RegenDrift(n) => write!(f, "regeneration check detected {n} drifted file(s)"),
            Self::BreakingSchemaChanges(n) => write!(f, "schema diff detected {n} breaking change(s)"),
            Self::Gen(err) => write!(f, "{err}"),
            Self::Io(err) => write!(f, "output error: {err}"),
        }
    }
}

impl std::error::Error for CommandFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Gen(err) => Some(err),
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<GenError> for CommandFailure {
    fn from(err: GenError) -> Self {
        Self::Gen(err)
    }
}

impl From<std::io::Error> for CommandFailure {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}
