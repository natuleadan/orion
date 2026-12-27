//! Validated durable-scope group identifier shared across cooperating requests.

use orion_contracts::{DomainError, ErrorKind};

/// Maximum number of distinct durable scope groups retained concurrently.
pub const MAX_DURABLE_SCOPES: usize = 256;

/// Opaque identifier naming a shared durable scope group across requests.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DurableScopeId(String);

impl DurableScopeId {
    /// Creates a validated durable scope group identifier (1..=128 non-control characters).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`InvalidInput`) when `id` is empty, oversized,
    /// or contains control characters.
    pub fn new(id: impl Into<String>) -> Result<Self, DomainError> {
        let raw = id.into();
        if raw.is_empty()
            || raw.len() > 128
            || raw.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "DURABLE_SCOPE_INVALID",
                "durable scope id must be 1..=128 non-control characters",
            ));
        }
        Ok(Self(raw))
    }

    /// Returns the raw scope identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
