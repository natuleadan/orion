//! Layered operational config parsing and validate-before-apply reload.

use std::collections::BTreeMap;

use orion_codec::toml::{TomlValue, check_plaintext_secrets, expand_env_vars, parse_toml};
use orion_codec::toml_config::reject_unknown_keys;
use orion_contracts::DomainError;
use orion_runtime::config::merge_operational_layers_with_prefixes;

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
    parse_operational_config_with_prefixes(input, env, cli, &["ORION_"])
}

/// Parses an operational TOML document resolving environment values
/// through ordered `prefixes` (first hit wins per key). An empty
/// `prefixes` slice disables the environment layer.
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
/// use orion_facade::config_resolve::parse_operational_config_with_prefixes;
///
/// let mut env = MapEnvSource::new();
/// env.insert("APP_MAX_CONNECTIONS", "48");
/// let cli = BTreeMap::new();
/// let config =
///     parse_operational_config_with_prefixes("max_connections = 32", &env, &cli, &["APP_"])?;
/// assert_eq!(config.max_connections(), 48);
/// # Ok(())
/// # }
/// ```
pub fn parse_operational_config_with_prefixes(
    input: &str,
    env: &dyn orion_codec::toml::EnvSource,
    cli: &BTreeMap<String, TomlValue>,
    prefixes: &[&str],
) -> Result<OperationalConfig, DomainError> {
    let profile = guarded_toml_profile(input, env)?;
    operational_config_from_profile(&profile, env, cli, prefixes)
}

/// Parses and guards one TOML operational document.
fn guarded_toml_profile(
    input: &str,
    env: &dyn orion_codec::toml::EnvSource,
) -> Result<BTreeMap<String, TomlValue>, DomainError> {
    let raw = parse_toml(input).map_err(|_err| config_failure("CONFIG_PARSE"))?;
    check_plaintext_secrets(&raw).map_err(|_err| config_failure("CONFIG_PLAINTEXT_SECRET"))?;
    let expanded = expand_env_vars(input, env).map_err(|_err| config_failure("CONFIG_EXPAND"))?;
    let profile = parse_toml(&expanded).map_err(|_err| config_failure("CONFIG_PARSE"))?;
    reject_unknown_keys(&profile, OPERATIONAL_KEYS)
        .map_err(|_err| config_failure("CONFIG_UNKNOWN_KEY"))?;
    Ok(profile)
}

/// Parses a base TOML document plus an overlay, then layers env and CLI.
///
/// Each document passes the plaintext-secret guard and the
/// unknown-key rejection on its own before merging; the overlay
/// wins per key over the base, then environment and CLI layers
/// apply exactly as for a single document.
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
/// use orion_facade::config_resolve::parse_operational_config_with_documents;
///
/// let env = MapEnvSource::new();
/// let cli = BTreeMap::new();
/// let config = parse_operational_config_with_documents(
///     "max_connections = 16\nlog_level = \"debug\"\n",
///     "max_connections = 32\n",
///     &env,
///     &cli,
/// )?;
/// assert_eq!(config.max_connections(), 32);
/// assert_eq!(config.log_level(), "debug");
/// # Ok(())
/// # }
/// ```
pub fn parse_operational_config_with_documents(
    base: &str,
    overlay: &str,
    env: &dyn orion_codec::toml::EnvSource,
    cli: &BTreeMap<String, TomlValue>,
) -> Result<OperationalConfig, DomainError> {
    parse_operational_config_with_documents_and_prefixes(base, overlay, env, cli, &["ORION_"])
}

/// Parses base plus overlay TOML documents resolving env through
/// ordered `prefixes` (first hit wins per key).
///
/// # Errors
///
/// Returns [`DomainError`] on syntax, secret, unknown-key, or limit failures.
pub fn parse_operational_config_with_documents_and_prefixes(
    base: &str,
    overlay: &str,
    env: &dyn orion_codec::toml::EnvSource,
    cli: &BTreeMap<String, TomlValue>,
    prefixes: &[&str],
) -> Result<OperationalConfig, DomainError> {
    let mut merged = guarded_toml_profile(base, env)?;
    merged.extend(guarded_toml_profile(overlay, env)?);
    operational_config_from_profile(&merged, env, cli, prefixes)
}

/// Parses an operational JSON document with the same layering and guards.
///
/// The plaintext-secret guard inspects the raw converted table before
/// expansion; unknown keys are rejected after expansion. Environment
/// and CLI layers override the JSON profile exactly as for TOML.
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
/// use orion_facade::config_resolve::parse_operational_config_json_with;
///
/// let env = MapEnvSource::new();
/// let cli = BTreeMap::new();
/// let config = parse_operational_config_json_with(
///     r#"{"max_connections": 32}"#,
///     &env,
///     &cli,
/// )?;
/// assert_eq!(config.max_connections(), 32);
/// # Ok(())
/// # }
/// ```
pub fn parse_operational_config_json_with(
    input: &str,
    env: &dyn orion_codec::toml::EnvSource,
    cli: &BTreeMap<String, TomlValue>,
) -> Result<OperationalConfig, DomainError> {
    parse_operational_config_json_with_prefixes(input, env, cli, &["ORION_"])
}

/// Parses an operational JSON document resolving env through ordered prefixes.
///
/// An empty `prefixes` slice disables the environment layer.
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
/// use orion_facade::config_resolve::parse_operational_config_json_with_prefixes;
///
/// let mut env = MapEnvSource::new();
/// env.insert("APP_MAX_CONNECTIONS", "48");
/// let cli = BTreeMap::new();
/// let config = parse_operational_config_json_with_prefixes(
///     r#"{"max_connections": 32}"#,
///     &env,
///     &cli,
///     &["APP_"],
/// )?;
/// assert_eq!(config.max_connections(), 48);
/// # Ok(())
/// # }
/// ```
pub fn parse_operational_config_json_with_prefixes(
    input: &str,
    env: &dyn orion_codec::toml::EnvSource,
    cli: &BTreeMap<String, TomlValue>,
    prefixes: &[&str],
) -> Result<OperationalConfig, DomainError> {
    let profile = guarded_json_profile(input, env)?;
    operational_config_from_profile(&profile, env, cli, prefixes)
}

/// Parses and guards one JSON operational document.
fn guarded_json_profile(
    input: &str,
    env: &dyn orion_codec::toml::EnvSource,
) -> Result<BTreeMap<String, TomlValue>, DomainError> {
    let raw_json =
        orion_codec::parse_json(input).map_err(|_err| config_failure("CONFIG_PARSE"))?;
    let raw_table =
        json_object_table(&raw_json).ok_or_else(|| config_failure("CONFIG_PARSE"))?;
    check_plaintext_secrets(&raw_table)
        .map_err(|_err| config_failure("CONFIG_PLAINTEXT_SECRET"))?;
    let expanded = expand_env_vars(input, env).map_err(|_err| config_failure("CONFIG_EXPAND"))?;
    let profile_json =
        orion_codec::parse_json(&expanded).map_err(|_err| config_failure("CONFIG_PARSE"))?;
    let profile =
        json_object_table(&profile_json).ok_or_else(|| config_failure("CONFIG_PARSE"))?;
    reject_unknown_keys(&profile, OPERATIONAL_KEYS)
        .map_err(|_err| config_failure("CONFIG_UNKNOWN_KEY"))?;
    Ok(profile)
}

/// Parses a base JSON document plus an overlay, then layers env and CLI.
///
/// Each document passes the plaintext-secret guard and the
/// unknown-key rejection on its own before merging; the overlay
/// wins per key over the base.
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
/// use orion_facade::config_resolve::parse_operational_config_json_with_documents;
///
/// let env = MapEnvSource::new();
/// let cli = BTreeMap::new();
/// let config = parse_operational_config_json_with_documents(
///     r#"{"max_connections": 16, "log_level": "debug"}"#,
///     r#"{"max_connections": 32}"#,
///     &env,
///     &cli,
/// )?;
/// assert_eq!(config.max_connections(), 32);
/// assert_eq!(config.log_level(), "debug");
/// # Ok(())
/// # }
/// ```
pub fn parse_operational_config_json_with_documents(
    base: &str,
    overlay: &str,
    env: &dyn orion_codec::toml::EnvSource,
    cli: &BTreeMap<String, TomlValue>,
) -> Result<OperationalConfig, DomainError> {
    parse_operational_config_json_with_documents_and_prefixes(base, overlay, env, cli, &["ORION_"])
}

/// Parses base plus overlay JSON documents resolving env through
/// ordered `prefixes` (first hit wins per key).
///
/// # Errors
///
/// Returns [`DomainError`] on syntax, secret, unknown-key, or limit failures.
pub fn parse_operational_config_json_with_documents_and_prefixes(
    base: &str,
    overlay: &str,
    env: &dyn orion_codec::toml::EnvSource,
    cli: &BTreeMap<String, TomlValue>,
    prefixes: &[&str],
) -> Result<OperationalConfig, DomainError> {
    let mut merged = guarded_json_profile(base, env)?;
    merged.extend(guarded_json_profile(overlay, env)?);
    operational_config_from_profile(&merged, env, cli, prefixes)
}

fn json_object_table(
    value: &orion_codec::JsonValue,
) -> Option<BTreeMap<String, TomlValue>> {
    let orion_codec::JsonValue::Object(map) = value else {
        return None;
    };
    let mut out = BTreeMap::new();
    for (key, item) in map {
        out.insert(key.clone(), json_to_toml(item)?);
    }
    Some(out)
}

fn json_to_toml(value: &orion_codec::JsonValue) -> Option<TomlValue> {
    match value {
        // Nulls and floats reject conversion outright (fail-closed):
        // silently dropping a key would bypass both the plaintext
        // guard and unknown-key rejection downstream.
        orion_codec::JsonValue::Null | orion_codec::JsonValue::Float(_) => None,
        orion_codec::JsonValue::Bool(flag) => Some(TomlValue::Boolean(*flag)),
        orion_codec::JsonValue::Integer(number) => Some(TomlValue::Integer(*number)),
        orion_codec::JsonValue::RawNumber(lexeme) => lexeme.parse::<i64>().ok().map(TomlValue::Integer),
        orion_codec::JsonValue::String(text) => Some(TomlValue::String(text.clone())),
        orion_codec::JsonValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(json_to_toml(item)?);
            }
            Some(TomlValue::Array(out))
        }
        orion_codec::JsonValue::Object(map) => {
            let mut out = BTreeMap::new();
            for (key, item) in map {
                if let Some(converted) = json_to_toml(item) {
                    out.insert(key.clone(), converted);
                }
            }
            Some(TomlValue::Table(out))
        }
    }
}

fn operational_config_from_profile(
    profile: &BTreeMap<String, TomlValue>,
    env: &dyn orion_codec::toml::EnvSource,
    cli: &BTreeMap<String, TomlValue>,
    prefixes: &[&str],
) -> Result<OperationalConfig, DomainError> {
    let effective = merge_operational_layers_with_prefixes(
        &defaults_table(),
        profile,
        cli,
        env,
        OPERATIONAL_KEYS,
        prefixes,
    );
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
    use super::json_to_toml;
    use orion_codec::JsonValue;
    use orion_codec::toml::TomlValue;

    #[test]
    fn raw_number_converts_only_when_it_fits_i64() {
        let small = JsonValue::RawNumber(String::from("42"));
        assert_eq!(json_to_toml(&small), Some(TomlValue::Integer(42)), "in-range raw lexeme converts");
        let huge = JsonValue::RawNumber(String::from("9223372036854775808"));
        assert_eq!(json_to_toml(&huge), None, "out-of-i64 raw lexeme fails closed");
    }
}
