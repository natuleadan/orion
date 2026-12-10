//! Operational TOML allowlists, layer resolution, and observable corpus replay.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;

use crate::error::CodecError;
use crate::toml::{
    EnvSource, MapEnvSource, TomlValue, expand_env_vars, parse_byte_size, parse_toml,
    parse_toml_value,
};

/// Rejects table keys outside an explicit allowlist.
///
/// # Errors
///
/// Returns [`CodecError::UnknownKey`] when a key is not in the allowlist.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use orion_codec::{TomlValue, toml_config::reject_unknown_keys};
///
/// let mut table = BTreeMap::new();
/// table.insert(String::from("max_connections"), TomlValue::Integer(32));
/// assert!(reject_unknown_keys(&table, &["max_connections"]).is_ok());
/// assert!(reject_unknown_keys(&table, &[]).is_err());
/// ```
pub fn reject_unknown_keys(
    table: &BTreeMap<String, TomlValue>,
    allowed: &[&str],
) -> Result<(), CodecError> {
    for key in table.keys() {
        if !allowed.iter().any(|name| name == key) {
            return Err(CodecError::UnknownKey);
        }
    }
    Ok(())
}

/// Resolves one configuration key through CLI, prefixed environment, and profile layers.
///
/// The caller supplies the base layer as a fallback when this returns `None`.
/// Environment values use `ORION_` plus the uppercase key; malformed values become
/// strings so the consuming validator rejects them instead of skipping the layer.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use orion_codec::{MapEnvSource, TomlValue, toml_config::resolve_operational_value};
///
/// let mut env = MapEnvSource::new();
/// env.insert("ORION_MAX_CONNECTIONS", "32");
/// let profile = BTreeMap::new();
/// let cli = BTreeMap::new();
/// let value = resolve_operational_value("max_connections", &profile, &env, &cli);
/// assert_eq!(value, Some(TomlValue::Integer(32)));
/// ```
pub fn resolve_operational_value(
    key: &str,
    profile: &BTreeMap<String, TomlValue>,
    env: &dyn EnvSource,
    cli: &BTreeMap<String, TomlValue>,
) -> Option<TomlValue> {
    resolve_operational_value_with_prefixes(key, profile, env, cli, &["ORION_"])
}

/// Resolves one key through CLI, ordered environment prefixes, and profile.
///
/// Prefixes are tried in declaration order; the first environment hit
/// wins. Each prefix is concatenated verbatim with the uppercase key
/// (for example `ORION_` or `APP_`). An empty `prefixes` slice
/// disables the environment layer entirely.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use orion_codec::{
///     MapEnvSource, TomlValue, toml_config::resolve_operational_value_with_prefixes,
/// };
///
/// let mut env = MapEnvSource::new();
/// env.insert("APP_MAX_CONNECTIONS", "48");
/// let value = resolve_operational_value_with_prefixes(
///     "max_connections",
///     &BTreeMap::new(),
///     &env,
///     &BTreeMap::new(),
///     &["APP_"],
/// );
/// assert_eq!(value, Some(TomlValue::Integer(48)));
/// ```
pub fn resolve_operational_value_with_prefixes(
    key: &str,
    profile: &BTreeMap<String, TomlValue>,
    env: &dyn EnvSource,
    cli: &BTreeMap<String, TomlValue>,
    prefixes: &[&str],
) -> Option<TomlValue> {
    if let Some(value) = cli.get(key) {
        return Some(value.clone());
    }
    for prefix in prefixes {
        let env_key = format!("{prefix}{}", key.to_ascii_uppercase());
        if let Some(raw) = env.get(&env_key) {
            return Some(match parse_toml_value(&raw) {
                Ok(value) => value,
                Err(_) => TomlValue::String(raw),
            });
        }
    }
    profile.get(key).cloned()
}

/// Parses a cgroup-style limit into bytes, accepting `max` as `u64::MAX`.
///
/// The result is a byte count and is not converted into a signed TOML integer.
///
/// # Examples
///
/// ```
/// use orion_codec::toml_config::parse_cgroup_limit;
///
/// assert_eq!(parse_cgroup_limit("max"), Some(u64::MAX));
/// assert_eq!(parse_cgroup_limit("64 KiB"), Some(65_536));
/// assert_eq!(parse_cgroup_limit("broken"), None);
/// ```
pub fn parse_cgroup_limit(input: &str) -> Option<u64> {
    let text = input.trim();
    if text == "max" {
        return Some(u64::MAX);
    }
    if let Ok(raw) = text.parse::<u64>() {
        return Some(raw);
    }
    parse_byte_size(text).ok()
}

/// Acceptance state of one parser during corpus replay.
///
/// # Examples
///
/// ```
/// use orion_codec::toml_config::ParserOutcome;
///
/// assert_eq!(ParserOutcome::Accepted, ParserOutcome::Accepted);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "closed replay outcome set")]
pub enum ParserOutcome {
    /// The parser accepted the seed.
    Accepted,
    /// The parser rejected the seed.
    Rejected,
}

/// Observable outcomes of one replayed TOML corpus seed.
///
/// # Examples
///
/// ```
/// use orion_codec::toml_config::{ParserOutcome, replay_toml};
///
/// let outcome = replay_toml(b"mem = \"64 KiB\"").expect("utf-8 seed");
/// assert_eq!(outcome.parsed, ParserOutcome::Accepted);
/// assert_eq!(outcome.expanded, ParserOutcome::Accepted);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayOutcome {
    /// Whether the seed parses as a TOML table.
    pub parsed: ParserOutcome,
    /// Whether the seed parses as a byte size.
    pub sized: ParserOutcome,
    /// Whether the seed parses as a cgroup-style limit.
    pub cgroup: ParserOutcome,
    /// Whether variable expansion accepts the seed.
    pub expanded: ParserOutcome,
}

/// Replays one corpus seed and returns per-parser outcomes instead of discarding them.
///
/// # Errors
///
/// Returns [`CodecError::InvalidUtf8`] when the seed is not UTF-8.
///
/// # Examples
///
/// ```
/// use orion_codec::toml_config::replay_toml;
///
/// use orion_codec::toml_config::ParserOutcome;
///
/// let outcome = replay_toml(b"broken = ${A").expect("utf-8 seed");
/// assert_eq!(outcome.expanded, ParserOutcome::Rejected);
/// ```
pub fn replay_toml(input: &[u8]) -> Result<ReplayOutcome, CodecError> {
    let text = core::str::from_utf8(input).map_err(|_err| CodecError::InvalidUtf8)?;
    let env = MapEnvSource::new();
    let outcome = |accepted: bool| {
        if accepted {
            ParserOutcome::Accepted
        } else {
            ParserOutcome::Rejected
        }
    };
    Ok(ReplayOutcome {
        parsed: outcome(parse_toml(text).is_ok()),
        sized: outcome(parse_byte_size(text).is_ok()),
        cgroup: outcome(parse_cgroup_limit(text).is_some()),
        expanded: outcome(expand_env_vars(text, &env).is_ok()),
    })
}
