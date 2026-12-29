//! Opt-in control for per-request `OperationCall::metadata` population.

/// Controls whether inbound HTTP headers are materialized into `OperationCall::metadata`.
///
/// # Examples
///
/// ```
/// use orion_server::CallMetadataMode;
/// assert_eq!(CallMetadataMode::default(), CallMetadataMode::Full);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum CallMetadataMode {
    /// Populates `http.header.*` and query metadata for every request (default).
    #[default]
    Full,
    /// Skips allocating `http.header.*` metadata entries when invokers do not read them.
    Minimal,
}
