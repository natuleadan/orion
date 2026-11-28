//! Typed identity of the guard that stopped a request.

/// Which guard stopped a request, without sentinel strings.
///
/// Registered guards report [`GuardRef::Named`]; the two refusals that
/// happen outside any single guard have their own variants instead of
/// borrowed bracketed labels.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[expect(clippy::exhaustive_enums, reason = "three refusal origins")]
pub enum GuardRef {
    /// A registered guard denied access under this name.
    Named(String),
    /// The pipeline-wide guard denied access.
    Global,
    /// Dispatch refused the request before a guard could run.
    Dispatch,
}

impl GuardRef {
    /// Diagnostic label: the guard name, or the bracketed origin label
    /// (`<global>` / `<dispatch>`) for the guard-less refusals.
    #[must_use]
    pub fn as_name(&self) -> &str {
        match self {
            Self::Named(name) => name,
            Self::Global => "<global>",
            Self::Dispatch => "<dispatch>",
        }
    }
}

impl core::fmt::Display for GuardRef {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(self.as_name())
    }
}
