//! Layered operational configuration assembly for the TOML reader.

use std::collections::BTreeMap;

use orion_codec::toml::{EnvSource, TomlValue};
use orion_codec::toml_config::resolve_operational_value_with_prefixes;

/// Merges base, profile, prefixed environment, and CLI layers into one table.
///
/// CLI wins over environment, environment over profile, and profile over base.
/// Keys are resolved in the order supplied by the caller, which keeps the
/// result deterministic and free of hidden iteration order.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use orion_codec::{MapEnvSource, TomlValue};
/// use orion_runtime::config::merge_operational_layers;
///
/// let mut cli = BTreeMap::new();
/// cli.insert(String::from("max_connections"), TomlValue::Integer(64));
/// let base = BTreeMap::new();
/// let profile = BTreeMap::new();
/// let env = MapEnvSource::new();
/// let merged = merge_operational_layers(&base, &profile, &cli, &env, &["max_connections"]);
/// assert_eq!(merged.get("max_connections"), Some(&TomlValue::Integer(64)));
/// ```
pub fn merge_operational_layers(
    base: &BTreeMap<String, TomlValue>,
    profile: &BTreeMap<String, TomlValue>,
    cli: &BTreeMap<String, TomlValue>,
    env: &dyn EnvSource,
    keys: &[&str],
) -> BTreeMap<String, TomlValue> {
    merge_operational_layers_with_prefixes(base, profile, cli, env, keys, &["ORION_"])
}

/// Merges layers resolving environment values through ordered prefixes.
///
/// See [`merge_operational_layers`] for precedence; prefixes are
/// tried in declaration order and the first environment hit wins. An
/// empty `prefixes` slice disables the environment layer.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use orion_codec::{MapEnvSource, TomlValue};
/// use orion_runtime::config::merge_operational_layers_with_prefixes;
///
/// let mut env = MapEnvSource::new();
/// env.insert("APP_MAX_CONNECTIONS", "48");
/// let merged = merge_operational_layers_with_prefixes(
///     &BTreeMap::new(),
///     &BTreeMap::new(),
///     &BTreeMap::new(),
///     &env,
///     &["max_connections"],
///     &["APP_"],
/// );
/// assert_eq!(merged.get("max_connections"), Some(&TomlValue::Integer(48)));
/// ```
#[must_use]
pub fn merge_operational_layers_with_prefixes(
    base: &BTreeMap<String, TomlValue>,
    profile: &BTreeMap<String, TomlValue>,
    cli: &BTreeMap<String, TomlValue>,
    env: &dyn EnvSource,
    keys: &[&str],
    prefixes: &[&str],
) -> BTreeMap<String, TomlValue> {
    let mut merged = base.clone();
    for key in keys {
        if let Some(value) = resolve_operational_value_with_prefixes(key, profile, env, cli, prefixes) {
            merged.insert((*key).to_string(), value);
        }
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;
    use orion_codec::MapEnvSource;

    #[test]
    fn cli_wins_over_environment_profile_and_base() {
        let mut base = BTreeMap::new();
        base.insert(String::from("max_connections"), TomlValue::Integer(16));
        let mut profile = BTreeMap::new();
        profile.insert(String::from("max_connections"), TomlValue::Integer(32));
        let mut env = MapEnvSource::new();
        env.insert("ORION_MAX_CONNECTIONS", "48");
        let mut cli = BTreeMap::new();
        cli.insert(String::from("max_connections"), TomlValue::Integer(64));
        let merged = merge_operational_layers(
            &base,
            &profile,
            &cli,
            &env,
            &["max_connections"],
        );
        assert_eq!(merged.get("max_connections"), Some(&TomlValue::Integer(64)));
    }

    #[test]
    fn environment_wins_over_profile_and_base() {
        let mut base = BTreeMap::new();
        base.insert(String::from("max_connections"), TomlValue::Integer(16));
        let mut profile = BTreeMap::new();
        profile.insert(String::from("max_connections"), TomlValue::Integer(32));
        let mut env = MapEnvSource::new();
        env.insert("ORION_MAX_CONNECTIONS", "48");
        let cli = BTreeMap::new();
        let merged = merge_operational_layers(
            &base,
            &profile,
            &cli,
            &env,
            &["max_connections"],
        );
        assert_eq!(merged.get("max_connections"), Some(&TomlValue::Integer(48)));
    }

    #[test]
    fn malformed_environment_value_is_preserved_as_string() {
        let base = BTreeMap::new();
        let profile = BTreeMap::new();
        let mut env = MapEnvSource::new();
        env.insert("ORION_MAX_CONNECTIONS", "not-a-number");
        let cli = BTreeMap::new();
        let merged = merge_operational_layers(
            &base,
            &profile,
            &cli,
            &env,
            &["max_connections"],
        );
        assert_eq!(
            merged.get("max_connections"),
            Some(&TomlValue::String(String::from("not-a-number")))
        );
    }
}
