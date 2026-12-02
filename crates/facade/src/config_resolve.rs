//! Layered operational config parsing and validate-before-apply reload.

use std::collections::BTreeMap;

use orion_codec::toml::{TomlValue, check_plaintext_secrets, expand_env_vars, parse_toml};
use orion_codec::toml_config::reject_unknown_keys;
use orion_contracts::DomainError;
use orion_runtime::config::merge_operational_layers;

use crate::config_reload::{FlagGateGuard, OperationalConfig, config_failure, positive, strings};
use crate::reload::ReloadOutcome;

const OPERATIONAL_KEYS: &[&str] = &[
    "max_connections",
    "max_concurrent_requests",
    "rate_limit_per_minute",
    "disabled_features",
    "cors_origins",
    "trusted_proxies",
    "log_level",
];

fn defaults_table() -> BTreeMap<String, TomlValue> {
    let defaults = OperationalConfig::default();
    let mut table = BTreeMap::new();
    table.insert(
        String::from("max_connections"),
        TomlValue::Integer(i64::try_from(defaults.max_connections()).unwrap_or(i64::MAX)),
    );
    table.insert(
        String::from("max_concurrent_requests"),
        TomlValue::Integer(i64::try_from(defaults.max_concurrent_requests()).unwrap_or(i64::MAX)),
    );
    table.insert(
        String::from("rate_limit_per_minute"),
        TomlValue::Integer(i64::from(defaults.rate_limit_per_minute())),
    );
    table.insert(String::from("disabled_features"), TomlValue::Array(Vec::new()));
    table.insert(String::from("cors_origins"), TomlValue::Array(Vec::new()));
    table.insert(String::from("trusted_proxies"), TomlValue::Array(Vec::new()));
    table.insert(
        String::from("log_level"),
        TomlValue::String(String::from("info")),
    );
    table
}

/// Parses an operational document with injectable environment and CLI layers.
///
/// The plaintext-secret guard inspects raw values before expansion; unknown
/// keys are rejected after expansion so that references are resolved first.
///
/// # Errors
///
/// Returns [`DomainError`] on syntax, secret, unknown-key, or limit failures.
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use std::collections::BTreeMap;
/// use orion_codec::MapEnvSource;
/// use orion_facade::config_resolve::parse_operational_config_with;
///
/// let env = MapEnvSource::new();
/// let cli = BTreeMap::new();
/// let config = parse_operational_config_with("max_connections = 32", &env, &cli)?;
/// assert_eq!(config.max_connections(), 32);
/// # Ok(())
/// # }
/// ```
pub fn parse_operational_config_with(
    input: &str,
    env: &dyn orion_codec::toml::EnvSource,
    cli: &BTreeMap<String, TomlValue>,
) -> Result<OperationalConfig, DomainError> {
    let raw = parse_toml(input).map_err(|_err| config_failure("CONFIG_PARSE"))?;
    check_plaintext_secrets(&raw).map_err(|_err| config_failure("CONFIG_PLAINTEXT_SECRET"))?;
    let expanded = expand_env_vars(input, env).map_err(|_err| config_failure("CONFIG_EXPAND"))?;
    let profile = parse_toml(&expanded).map_err(|_err| config_failure("CONFIG_PARSE"))?;
    reject_unknown_keys(&profile, OPERATIONAL_KEYS)
        .map_err(|_err| config_failure("CONFIG_UNKNOWN_KEY"))?;
    let effective = merge_operational_layers(&defaults_table(), &profile, cli, env, OPERATIONAL_KEYS);
    let defaults = OperationalConfig::default();

    let max_connections: usize = effective
        .get("max_connections")
        .map(|value| positive(value, "CONFIG_MAX_CONNECTIONS"))
        .transpose()?
        .unwrap_or(defaults.max_connections());
    let max_concurrent_requests: usize = effective
        .get("max_concurrent_requests")
        .map(|value| positive(value, "CONFIG_MAX_REQUESTS"))
        .transpose()?
        .unwrap_or(defaults.max_concurrent_requests());
    let rate_limit_per_minute: u32 = effective
        .get("rate_limit_per_minute")
        .map(|value| positive(value, "CONFIG_RATE_LIMIT"))
        .transpose()?
        .unwrap_or(defaults.rate_limit_per_minute());
    let disabled_features = effective
        .get("disabled_features")
        .map(|value| strings(value, "CONFIG_DISABLED_FEATURES"))
        .transpose()?
        .unwrap_or_default();
    let cors_origins = effective
        .get("cors_origins")
        .map(|value| strings(value, "CONFIG_CORS_ORIGINS"))
        .transpose()?
        .unwrap_or_default();
    let trusted_proxies = effective
        .get("trusted_proxies")
        .map(|value| strings(value, "CONFIG_TRUSTED_PROXIES"))
        .transpose()?
        .unwrap_or_default();
    let log_level = effective
        .get("log_level")
        .map(|value| match value {
            TomlValue::String(level) => Ok(level.clone()),
            _ => Err(config_failure("CONFIG_LOG_LEVEL")),
        })
        .transpose()?
        .unwrap_or_else(|| defaults.log_level().to_string());

    OperationalConfig::try_new(
        max_connections,
        max_concurrent_requests,
        rate_limit_per_minute,
        disabled_features,
        cors_origins,
        trusted_proxies,
        log_level,
    )
}

impl FlagGateGuard {
    /// Validates a TOML document before publishing it to the live gate.
    ///
    /// A rejected document leaves the current configuration unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the candidate is rejected.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_facade::{FlagGateGuard, OperationalConfig};
    ///
    /// let gate = FlagGateGuard::new(OperationalConfig::default());
    /// assert!(gate.reload_from_toml("max_connections = 32").is_ok());
    /// assert_eq!(gate.config().max_connections(), 32);
    /// ```
    pub fn reload_from_toml(&self, input: &str) -> Result<ReloadOutcome, DomainError> {
        let candidate =
            parse_operational_config_with(input, &orion_codec::toml::OsEnvSource, &BTreeMap::new())?;
        self.reload(candidate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use orion_codec::MapEnvSource;

    #[test]
    fn cli_and_environment_override_the_profile() {
        let mut env = MapEnvSource::new();
        env.insert("ORION_MAX_CONNECTIONS", "48");
        let mut cli = BTreeMap::new();
        cli.insert(String::from("max_connections"), TomlValue::Integer(64));
        let config = parse_operational_config_with(
            "max_connections = 32\n",
            &env,
            &cli,
        )
        .expect("valid");
        assert_eq!(config.max_connections(), 64);
    }

    #[test]
    fn environment_overrides_the_profile_when_cli_is_absent() {
        let mut env = MapEnvSource::new();
        env.insert("ORION_MAX_CONNECTIONS", "48");
        let cli = BTreeMap::new();
        let config = parse_operational_config_with(
            "max_connections = 32\n",
            &env,
            &cli,
        )
        .expect("valid");
        assert_eq!(config.max_connections(), 48);
    }

    #[test]
    fn malformed_environment_value_fails_closed() {
        let mut env = MapEnvSource::new();
        env.insert("ORION_MAX_CONNECTIONS", "not-a-number");
        let cli = BTreeMap::new();
        let err = parse_operational_config_with(
            "max_connections = 32\n",
            &env,
            &cli,
        )
        .expect_err("rejected");
        assert_eq!(err.code(), "CONFIG_MAX_CONNECTIONS");
    }

        #[test]
    fn trusted_proxies_and_log_level_roundtrip_with_validation() {
        use std::collections::BTreeMap;
        let env = orion_codec::toml::MapEnvSource::default();
        let cli = BTreeMap::new();
        let cfg = parse_operational_config_with(
            "trusted_proxies = [\"10.0.0.0/8\"]\nlog_level = \"debug\"",
            &env,
            &cli,
        )
        .expect("params");
        assert_eq!(cfg.trusted_proxies(), &["10.0.0.0/8".to_string()]);
        assert_eq!(cfg.log_level(), "debug");
        assert!(parse_operational_config_with("log_level = \"verbose\"", &env, &cli).is_err());
    }

    #[test]
    fn rejects_unknown_non_sensitive_keys() {
        let env = MapEnvSource::new();
        let cli = BTreeMap::new();
        let err = parse_operational_config_with(
            "unexpected_flag = 1\n",
            &env,
            &cli,
        )
        .expect_err("rejected");
        assert_eq!(err.code(), "CONFIG_UNKNOWN_KEY");
    }

    #[test]
    fn plaintext_guard_runs_before_expansion_and_allowlist() {
        let env = MapEnvSource::new();
        let cli = BTreeMap::new();
        let literal = parse_operational_config_with(
            "api_token = \"literal\"\n",
            &env,
            &cli,
        )
        .expect_err("literal secret");
        assert_eq!(literal.code(), "CONFIG_PLAINTEXT_SECRET");

        let mut bound = MapEnvSource::new();
        bound.insert("ORION_API_TOKEN", "literal");
        let reference = parse_operational_config_with(
            "api_token = \"${ORION_API_TOKEN}\"\n",
            &bound,
            &cli,
        )
        .expect_err("unknown key after expansion");
        assert_eq!(reference.code(), "CONFIG_UNKNOWN_KEY");
    }

    #[test]
    fn corrupt_candidate_preserves_the_live_config() {
        let empty_env = MapEnvSource::new();
        let gate = FlagGateGuard::new(
            parse_operational_config_with(
                "max_connections = 32\n",
                &empty_env,
                &BTreeMap::new(),
            )
            .expect("initial"),
        );
        assert!(parse_operational_config_with(
            "max_connections = [broken\n",
            &empty_env,
            &BTreeMap::new(),
        )
        .is_err());
        let rejected = gate.reload_from_toml("max_connections = [broken\n");
        assert!(rejected.is_err());
        assert_eq!(gate.config().max_connections(), 32);
    }
}
