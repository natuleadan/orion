//! Operational TOML configuration with live, validate-before-apply reload.

use std::path::Path;

use orion_codec::toml::{OsEnvSource, TomlValue, check_plaintext_secrets, expand_env_vars, parse_toml};
use orion_contracts::{DomainError, ErrorKind};

use crate::reload::{ReloadOutcome, ReloadSource, Reloadable};

/// Operational settings that may change without restarting the process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationalConfig {
    max_connections: usize,
    max_concurrent_requests: usize,
    rate_limit_per_minute: u32,
    disabled_features: Vec<String>,
    cors_origins: Vec<String>,
}

impl OperationalConfig {
    /// Builds a validated configuration, rejecting non-positive limits.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when any limit is zero.
    pub fn try_new(
        max_connections: usize,
        max_concurrent_requests: usize,
        rate_limit_per_minute: u32,
        disabled_features: Vec<String>,
        cors_origins: Vec<String>,
    ) -> Result<Self, DomainError> {
        if max_connections == 0 || max_concurrent_requests == 0 || rate_limit_per_minute == 0 {
            return Err(config_failure("CONFIG_NON_POSITIVE_LIMIT"));
        }
        Ok(Self {
            max_connections,
            max_concurrent_requests,
            rate_limit_per_minute,
            disabled_features,
            cors_origins,
        })
    }

    /// Returns the socket ceiling.
    pub const fn max_connections(&self) -> usize {
        self.max_connections
    }

    /// Returns the in-flight request ceiling.
    pub const fn max_concurrent_requests(&self) -> usize {
        self.max_concurrent_requests
    }

    /// Returns the per-minute rate limit.
    pub const fn rate_limit_per_minute(&self) -> u32 {
        self.rate_limit_per_minute
    }

    /// Returns the disabled feature names.
    pub fn disabled_features(&self) -> &[String] {
        &self.disabled_features
    }

    /// Returns the allowed CORS origins.
    pub fn cors_origins(&self) -> &[String] {
        &self.cors_origins
    }

    /// Returns a copy with a different disabled-feature list.
    #[must_use]
    pub fn with_disabled_features(mut self, features: Vec<String>) -> Self {
        self.disabled_features = features;
        self
    }
}

impl Default for OperationalConfig {
    fn default() -> Self {
        Self {
            max_connections: 1_024,
            max_concurrent_requests: 256,
            rate_limit_per_minute: 600,
            disabled_features: Vec::new(),
            cors_origins: Vec::new(),
        }
    }
}

fn config_failure(code: &'static str) -> DomainError {
    DomainError::new(ErrorKind::InvalidInput, code, "operational config rejected")
}

fn positive<T>(value: &TomlValue, code: &'static str) -> Result<T, DomainError>
where
    T: TryFrom<i64>,
{
    match value {
        TomlValue::Integer(raw) if *raw > 0 => T::try_from(*raw).map_err(|_err| config_failure(code)),
        _ => Err(config_failure(code)),
    }
}

fn strings(value: &TomlValue, code: &'static str) -> Result<Vec<String>, DomainError> {
    match value {
        TomlValue::Array(items) => items
            .iter()
            .map(|item| match item {
                TomlValue::String(s) => Ok(s.clone()),
                _ => Err(config_failure(code)),
            })
            .collect(),
        _ => Err(config_failure(code)),
    }
}

/// Parses and validates an operational TOML document.
///
/// # Errors
///
/// Returns [`DomainError`] on syntax errors, invalid values or plaintext secrets.
pub fn parse_operational_config(input: &str) -> Result<OperationalConfig, DomainError> {
    let expanded = expand_env_vars(input, &OsEnvSource).map_err(|_err| config_failure("CONFIG_EXPAND"))?;
    let table = parse_toml(&expanded).map_err(|_err| config_failure("CONFIG_PARSE"))?;
    check_plaintext_secrets(&table).map_err(|_err| config_failure("CONFIG_PLAINTEXT_SECRET"))?;
    let defaults = OperationalConfig::default();
    let max_connections = table
        .get("max_connections")
        .map(|value| positive(value, "CONFIG_MAX_CONNECTIONS"))
        .transpose()?
        .unwrap_or(defaults.max_connections());
    let max_concurrent_requests = table
        .get("max_concurrent_requests")
        .map(|value| positive(value, "CONFIG_MAX_REQUESTS"))
        .transpose()?
        .unwrap_or(defaults.max_concurrent_requests());
    let rate_limit_per_minute = table
        .get("rate_limit_per_minute")
        .map(|value| positive(value, "CONFIG_RATE_LIMIT"))
        .transpose()?
        .unwrap_or(defaults.rate_limit_per_minute());
    let disabled_features = table
        .get("disabled_features")
        .map(|value| strings(value, "CONFIG_DISABLED_FEATURES"))
        .transpose()?
        .unwrap_or_default();
    let cors_origins = table
        .get("cors_origins")
        .map(|value| strings(value, "CONFIG_CORS_ORIGINS"))
        .transpose()?
        .unwrap_or_default();
    OperationalConfig::try_new(
        max_connections,
        max_concurrent_requests,
        rate_limit_per_minute,
        disabled_features,
        cors_origins,
    )
}

/// Reads and validates operational TOML from disk on each reload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileConfigSource {
    path: std::path::PathBuf,
}

impl FileConfigSource {
    /// Creates a source for `path`.
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_owned(),
        }
    }
}

impl ReloadSource<OperationalConfig> for FileConfigSource {
    fn load(&mut self) -> Result<OperationalConfig, DomainError> {
        let bytes = std::fs::read_to_string(&self.path)
            .map_err(|_err| config_failure("CONFIG_READ"))?;
        parse_operational_config(&bytes)
    }
}

/// Feature gate that switches guarded operations to `403` in live config.
#[derive(Debug, Clone)]
pub struct FlagGateGuard {
    config: Reloadable<OperationalConfig>,
}

impl FlagGateGuard {
    /// Creates a gate from an initial configuration.
    pub fn new(initial: OperationalConfig) -> Self {
        Self {
            config: Reloadable::new(initial, 0),
        }
    }

    /// Returns whether `feature` is currently enabled.
    pub fn is_enabled(&self, feature: &str) -> bool {
        self.config
            .with(|config| !config.disabled_features.iter().any(|f| f == feature))
    }

    /// Validates and publishes a replacement configuration.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the replacement is rejected.
    pub fn reload(&self, candidate: OperationalConfig) -> Result<ReloadOutcome, DomainError> {
        self.config.apply(|_| Ok(candidate))
    }

    /// Returns the live configuration snapshot.
    pub fn config(&self) -> OperationalConfig {
        self.config.get()
    }

}

/// Drives TOML reload signals into a live feature gate until cancellation.
///
/// # Errors
///
/// Returns [`DomainError`] when the source or the gate rejects a candidate.
pub async fn run_config_reload_loop(
    mut source: FileConfigSource,
    gate: &FlagGateGuard,
    cancellation: orion_contracts::CancellationToken,
) -> Result<(), DomainError> {
    let mut signals = crate::reload::SignalReceiver::new();
    loop {
        tokio::select! {
            signal = signals.recv() => {
                match signal {
                    crate::reload::ReloadSignal::Hangup => {
                        apply_config_candidate(&mut source, gate)?;
                    }
                    _ => return Ok(()),
                }
            }
            () = wait_cancelled(&cancellation) => return Ok(()),
        }
    }
}

/// Loads a candidate from `source` and publishes it through `gate`.
///
/// # Errors
///
/// Returns [`DomainError`] when the source or gate rejects the candidate.
pub fn apply_config_candidate(
    source: &mut FileConfigSource,
    gate: &FlagGateGuard,
) -> Result<ReloadOutcome, DomainError> {
    let candidate = source.load()?;
    gate.reload(candidate)
}

async fn wait_cancelled(token: &orion_contracts::CancellationToken) {
    while !token.is_cancelled() {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

#[cfg(feature = "resilience")]
impl crate::pipeline::RouteGuard for FlagGateGuard {
    fn authorize(&self, _subject: Option<&str>, permission: &str) -> Result<(), DomainError> {
        if self.is_enabled(permission) {
            Ok(())
        } else {
            Err(DomainError::new(
                ErrorKind::Forbidden,
                "FEATURE_DISABLED",
                "feature is disabled by operational config",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = "max_connections = 32\nmax_concurrent_requests = 8\nrate_limit_per_minute = 120\ndisabled_features = [\"beta\", \"legacy\"]\ncors_origins = [\"https://app.example.com\"]\n";

    #[test]
    fn parses_valid_operational_toml() {
        let config = parse_operational_config(VALID).expect("valid");
        assert_eq!(config.max_connections(), 32);
        assert_eq!(config.max_concurrent_requests(), 8);
        assert_eq!(config.rate_limit_per_minute(), 120);
        assert_eq!(config.disabled_features(), ["beta", "legacy"]);
    }

    #[test]
    fn defaults_are_applied_when_keys_are_absent() {
        let config = parse_operational_config("max_connections = 4\n").expect("valid");
        assert_eq!(config.max_connections(), 4);
        assert_eq!(config.rate_limit_per_minute(), 600);
    }

    #[test]
    fn try_new_rejects_non_positive_limits() {
        let config = OperationalConfig::try_new(0, 1, 1, Vec::new(), Vec::new());
        assert!(config.is_err());
        assert!(OperationalConfig::try_new(4, 4, 4, Vec::new(), Vec::new()).is_ok());
    }

    #[test]
    fn rejects_zero_and_negative_limits() {
        assert!(parse_operational_config("max_connections = 0\n").is_err());
        assert!(parse_operational_config("max_concurrent_requests = -1\n").is_err());
    }

    #[test]
    fn rejects_plaintext_secrets() {
        assert!(parse_operational_config("api_token = \"literal\"\n").is_err());
    }

    #[test]
    fn flag_gate_switches_live() {
        let gate = FlagGateGuard::new(parse_operational_config(VALID).expect("valid"));
        assert!(!gate.is_enabled("beta"));
        assert!(gate.is_enabled("stable"));
        let replacement = gate
            .config()
            .with_disabled_features(Vec::new());
        gate.reload(replacement).expect("applied");
        assert!(gate.is_enabled("beta"));
    }

    #[test]
    fn signal_loop_composes_file_source_and_gate() {
        let path = std::env::temp_dir().join("orion-operational-config-test.toml");
        std::fs::write(&path, VALID).expect("write config");
        let gate = FlagGateGuard::new(parse_operational_config(VALID).expect("valid"));
        let cancellation = orion_contracts::CancellationToken::new();
        cancellation.cancel();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime
            .block_on(run_config_reload_loop(FileConfigSource::new(&path), &gate, cancellation))
            .expect("exits");
        assert!(!gate.is_enabled("beta"));

        let changed = "max_connections = 32\nmax_concurrent_requests = 8\nrate_limit_per_minute = 120\ncors_origins = []\n";
        std::fs::write(&path, changed).expect("write changed config");
        let mut source = FileConfigSource::new(&path);
        let outcome = apply_config_candidate(&mut source, &gate).expect("applied");
        assert_eq!(outcome, ReloadOutcome::Applied);
        assert!(gate.is_enabled("beta"));
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(feature = "resilience")]
    #[test]
    fn guard_hook_denies_disabled_feature() {
        use crate::pipeline::RouteGuard;
        let gate = FlagGateGuard::new(parse_operational_config(VALID).expect("valid"));
        let denied = gate.authorize(None, "beta").expect_err("denied");
        assert_eq!(denied.kind(), ErrorKind::Forbidden);
        assert_eq!(denied.kind().http_status(), 403);
        assert_eq!(denied.code(), "FEATURE_DISABLED");
        assert!(gate.authorize(None, "stable").is_ok());
    }
}
