//! Operational TOML configuration with live, validate-before-apply reload.

use std::collections::BTreeMap;
use std::path::Path;

use orion_codec::toml::{OsEnvSource, TomlValue};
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
    trusted_proxies: Vec<String>,
    log_level: String,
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
        trusted_proxies: Vec<String>,
        log_level: String,
    ) -> Result<Self, DomainError> {
        if max_connections == 0 || max_concurrent_requests == 0 || rate_limit_per_minute == 0 {
            return Err(config_failure("CONFIG_NON_POSITIVE_LIMIT"));
        }
        if !matches!(
            log_level.as_str(),
            "trace" | "debug" | "info" | "warn" | "error"
        ) {
            return Err(config_failure("CONFIG_LOG_LEVEL"));
        }
        Ok(Self {
            max_connections,
            max_concurrent_requests,
            rate_limit_per_minute,
            disabled_features,
            cors_origins,
            trusted_proxies,
            log_level,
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

    /// Returns trusted proxy CIDRs.
    pub fn trusted_proxies(&self) -> &[String] {
        &self.trusted_proxies
    }

    /// Renders the seven effective (already validated) field values as
    /// one JSON object for the admin `/_config` surface. Never reads the
    /// process environment.
    #[must_use]
    pub fn render_effective_json(&self) -> String {
        fn quoted_list(values: &[String]) -> String {
            let mut out = String::from("[");
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(&orion_security::escape_json_string(value));
                out.push('"');
            }
            out.push(']');
            out
        }
        format!(
            "{{\"max_connections\":{},\"max_concurrent_requests\":{},\"rate_limit_per_minute\":{},\"disabled_features\":{},\"cors_origins\":{},\"trusted_proxies\":{},\"log_level\":\"{}\"}}",
            self.max_connections,
            self.max_concurrent_requests,
            self.rate_limit_per_minute,
            quoted_list(&self.disabled_features),
            quoted_list(&self.cors_origins),
            quoted_list(&self.trusted_proxies),
            orion_security::escape_json_string(&self.log_level),
        )
    }

    /// Returns the log level.
    #[must_use]
    pub fn log_level(&self) -> &str {
        &self.log_level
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
            trusted_proxies: Vec::new(),
            log_level: String::from("info"),
        }
    }
}

pub(crate) fn config_failure(code: &'static str) -> DomainError {
    DomainError::new(ErrorKind::InvalidInput, code, "operational config rejected")
}

pub(crate) fn positive<T>(value: &TomlValue, code: &'static str) -> Result<T, DomainError>
where
    T: TryFrom<i64>,
{
    match value {
        TomlValue::Integer(raw) if *raw > 0 => T::try_from(*raw).map_err(|_err| config_failure(code)),
        _ => Err(config_failure(code)),
    }
}

pub(crate) fn strings(value: &TomlValue, code: &'static str) -> Result<Vec<String>, DomainError> {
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
    crate::config_resolve::parse_operational_config_with(input, &OsEnvSource, &BTreeMap::new())
}

/// Reads and validates operational TOML from disk on each reload.
///
/// Optionally layers a profile TOML file (tolerated when missing on disk)
/// and custom environment-variable prefixes over the base file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileConfigSource {
    path: std::path::PathBuf,
    profile_path: Option<std::path::PathBuf>,
    env_prefixes: Option<Vec<String>>,
}

impl FileConfigSource {
    /// Creates a source for `path` using the default `ORION_` env prefix.
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_owned(),
            profile_path: None,
            env_prefixes: None,
        }
    }

    /// Layers an optional profile TOML file over the base file.
    ///
    /// When the profile file does not exist on disk (`NotFound`), loading
    /// proceeds cleanly with the base file alone.
    #[must_use]
    pub fn with_profile_path(mut self, path: impl AsRef<Path>) -> Self {
        self.profile_path = Some(path.as_ref().to_owned());
        self
    }

    /// Overrides the environment-variable prefix list (empty disables env overrides).
    #[must_use]
    pub fn with_env_prefixes(mut self, prefixes: Vec<String>) -> Self {
        self.env_prefixes = Some(prefixes);
        self
    }
}

impl ReloadSource<OperationalConfig> for FileConfigSource {
    fn load(&mut self) -> Result<OperationalConfig, DomainError> {
        let base = std::fs::read_to_string(&self.path)
            .map_err(|_err| config_failure("CONFIG_READ"))?;
        let overlay = match &self.profile_path {
            Some(path) => match std::fs::read_to_string(path) {
                Ok(text) => Some(text),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(_) => return Err(config_failure("CONFIG_READ")),
            },
            None => None,
        };
        let prefix_refs: Vec<&str> = match &self.env_prefixes {
            Some(list) => list.iter().map(String::as_str).collect(),
            None => vec!["ORION_"],
        };
        let cli = BTreeMap::new();
        match overlay {
            Some(profile_doc) => crate::config_resolve::parse_operational_config_with_documents_and_prefixes(
                &base,
                &profile_doc,
                &OsEnvSource,
                &cli,
                &prefix_refs,
            ),
            None => crate::config_resolve::parse_operational_config_with_prefixes(
                &base,
                &OsEnvSource,
                &cli,
                &prefix_refs,
            ),
        }
    }
}

type ConfigObserver = std::sync::Arc<dyn Fn(&OperationalConfig) + Send + Sync>;

/// Feature gate that switches guarded operations to `403` in live config.
#[derive(Clone)]
pub struct FlagGateGuard {
    config: Reloadable<OperationalConfig>,
    allowed_features: Option<std::collections::BTreeSet<String>>,
    rejected_reloads: std::sync::Arc<std::sync::atomic::AtomicU64>,
    subscribers: std::sync::Arc<std::sync::Mutex<Vec<ConfigObserver>>>,
}

impl std::fmt::Debug for FlagGateGuard {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FlagGateGuard")
            .field("config", &self.config)
            .field("allowed_features", &self.allowed_features)
            .field("rejected_reloads", &self.rejected_reloads)
            .finish_non_exhaustive()
    }
}

impl FlagGateGuard {
    /// Creates a gate from an initial configuration (open unless listed in `disabled_features`).
    pub fn new(initial: OperationalConfig) -> Self {
        Self {
            config: Reloadable::new(initial, 0),
            allowed_features: None,
            rejected_reloads: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            subscribers: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    /// Creates a fail-closed allowlist gate: unknown features remain disabled even if absent from `disabled_features`.
    pub fn allowlist<I, S>(initial: OperationalConfig, allowed: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            config: Reloadable::new(initial, 0),
            allowed_features: Some(allowed.into_iter().map(Into::into).collect()),
            rejected_reloads: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            subscribers: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    /// Registers a subscriber notified whenever a replacement configuration is applied.
    pub fn subscribe(&self, observer: impl Fn(&OperationalConfig) + Send + Sync + 'static) {
        if let Ok(mut list) = self.subscribers.lock() {
            list.push(std::sync::Arc::new(observer));
        }
    }

    /// Returns whether `feature` is currently enabled.
    pub fn is_enabled(&self, feature: &str) -> bool {
        if let Some(ref allowed) = self.allowed_features
            && !allowed.contains(feature)
        {
            return false;
        }
        self.config
            .with(|config| !config.disabled_features.iter().any(|f| f == feature))
    }

    /// Returns how many invalid reload candidates were rejected while keeping the live config intact.
    #[must_use]
    pub fn rejected_reloads(&self) -> u64 {
        self.rejected_reloads.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(crate) fn record_rejection(&self) {
        self.rejected_reloads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Validates and publishes a replacement configuration.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the replacement is rejected.
    pub fn reload(&self, candidate: OperationalConfig) -> Result<ReloadOutcome, DomainError> {
        let applied = candidate.clone();
        let outcome = self.config.apply(|_| Ok(candidate))?;
        if outcome == ReloadOutcome::Applied {
            let listeners = self
                .subscribers
                .lock()
                .map(|list| list.clone())
                .unwrap_or_default();
            for listener in listeners {
                listener(&applied);
            }
        }
        Ok(outcome)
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
                        if apply_config_candidate(&mut source, gate).is_err() {
                            gate.record_rejection();
                        }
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
    token.wait().await;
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
#[path = "config_reload_tests.rs"]
mod tests;
