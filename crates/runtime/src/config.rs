//! Layered operational configuration assembly for the TOML reader.

use std::collections::BTreeMap;

use orion_codec::config_origin::ConfigOrigin;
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

/// Merges operational configuration layers while recording the [`ConfigOrigin`]
/// that supplied each resolved key (CLI > Env > Profile > Base).
#[must_use]
pub fn merge_operational_layers_with_provenance(
    base: &BTreeMap<String, TomlValue>,
    profile: &BTreeMap<String, TomlValue>,
    cli: &BTreeMap<String, TomlValue>,
    env: &dyn EnvSource,
    keys: &[&str],
    prefixes: &[&str],
) -> (BTreeMap<String, TomlValue>, BTreeMap<String, ConfigOrigin>) {
    let mut merged = base.clone();
    let mut origins: BTreeMap<String, ConfigOrigin> = base
        .keys()
        .map(|k| (k.clone(), ConfigOrigin::BaseToml))
        .collect();
    for key in keys {
        if let Some(val) = cli.get(*key) {
            merged.insert((*key).to_string(), val.clone());
            origins.insert((*key).to_string(), ConfigOrigin::Cli);
            continue;
        }
        let upper = key.to_ascii_uppercase();
        let mut matched_env = false;
        for prefix in prefixes {
            let var_name = format!("{prefix}{upper}");
            if env.get(&var_name).is_some()
                && let Some(val) =
                    resolve_operational_value_with_prefixes(key, profile, env, cli, &[prefix])
            {
                merged.insert((*key).to_string(), val);
                origins.insert((*key).to_string(), ConfigOrigin::Env(var_name));
                matched_env = true;
                break;
            }
        }
        if matched_env {
            continue;
        }
        if let Some(val) = profile.get(*key) {
            merged.insert((*key).to_string(), val.clone());
            origins.insert((*key).to_string(), ConfigOrigin::ProfileToml);
        }
    }
    (merged, origins)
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

    #[test]
    fn provenance_reports_cli_env_profile_and_base_origins() {
        let mut base = BTreeMap::new();
        base.insert(String::from("k_base"), TomlValue::Integer(1));
        base.insert(String::from("k_prof"), TomlValue::Integer(1));
        base.insert(String::from("k_env"), TomlValue::Integer(1));
        base.insert(String::from("k_cli"), TomlValue::Integer(1));

        let mut profile = BTreeMap::new();
        profile.insert(String::from("k_prof"), TomlValue::Integer(2));
        profile.insert(String::from("k_env"), TomlValue::Integer(2));
        profile.insert(String::from("k_cli"), TomlValue::Integer(2));

        let mut env = MapEnvSource::new();
        env.insert("APP_K_ENV", "3");
        env.insert("APP_K_CLI", "3");

        let mut cli = BTreeMap::new();
        cli.insert(String::from("k_cli"), TomlValue::Integer(4));

        let (merged, origins) = merge_operational_layers_with_provenance(
            &base,
            &profile,
            &cli,
            &env,
            &["k_base", "k_prof", "k_env", "k_cli"],
            &["APP_"],
        );
        assert_eq!(merged.get("k_base"), Some(&TomlValue::Integer(1)));
        assert_eq!(merged.get("k_prof"), Some(&TomlValue::Integer(2)));
        assert_eq!(merged.get("k_env"), Some(&TomlValue::Integer(3)));
        assert_eq!(merged.get("k_cli"), Some(&TomlValue::Integer(4)));
        assert_eq!(origins.get("k_base"), Some(&ConfigOrigin::BaseToml));
        assert_eq!(origins.get("k_prof"), Some(&ConfigOrigin::ProfileToml));
        assert_eq!(origins.get("k_env"), Some(&ConfigOrigin::Env(String::from("APP_K_ENV"))));
        assert_eq!(origins.get("k_cli"), Some(&ConfigOrigin::Cli));
    }
}
