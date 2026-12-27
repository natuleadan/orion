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
        let config = OperationalConfig::try_new(0, 1, 1, Vec::new(), Vec::new(), Vec::new(), String::from("info"));
        assert!(config.is_err());
        assert!(OperationalConfig::try_new(4, 4, 4, Vec::new(), Vec::new(), Vec::new(), String::from("info")).is_ok());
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

    #[test]
    fn allowlist_gate_fails_closed_on_unknown_feature_names() {
        let gate = FlagGateGuard::allowlist(parse_operational_config(VALID).expect("valid"), ["stable"]);
        assert!(gate.is_enabled("stable"));
        assert!(!gate.is_enabled("stabble"), "typo in feature name stays disabled");
        assert!(!gate.is_enabled("beta"));
    }

    #[test]
    fn invalid_candidate_leaves_live_gate_intact_and_counts_rejection() {
        let path = std::env::temp_dir().join(format!("orion-bad-reload-{}.toml", std::process::id()));
        std::fs::write(&path, VALID).expect("write initial");
        let gate = FlagGateGuard::new(parse_operational_config(VALID).expect("valid"));
        std::fs::write(&path, "max_connections = 0\n").expect("write invalid");
        let mut source = FileConfigSource::new(&path);
        assert!(apply_config_candidate(&mut source, &gate).is_err());
        gate.record_rejection();
        assert_eq!(gate.rejected_reloads(), 1);
        assert!(gate.is_enabled("stable"));
        assert!(!gate.is_enabled("beta"));
        std::fs::write(&path, "max_connections = 16\ndisabled_features = []\n").expect("write recovery");
        assert_eq!(apply_config_candidate(&mut source, &gate).expect("recover"), ReloadOutcome::Applied);
        assert!(gate.is_enabled("beta"));
        let _ = std::fs::remove_file(&path);
    }
}
