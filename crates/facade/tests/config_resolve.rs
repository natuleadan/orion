//! Layered operational config: precedence, prefixes, JSON layer, guards.

use std::collections::BTreeMap;

use orion_codec::MapEnvSource;
use orion_codec::toml::TomlValue;
use orion_facade::{
    FlagGateGuard, parse_operational_config_json_with,
    parse_operational_config_json_with_documents, parse_operational_config_with,
    parse_operational_config_with_documents, parse_operational_config_with_prefixes,
};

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

#[test]
fn ordered_prefixes_first_hit_wins_over_profile() {
    let mut env = MapEnvSource::new();
    env.insert("APP_MAX_CONNECTIONS", "48");
    env.insert("ORION_MAX_CONNECTIONS", "56");
    let cli = BTreeMap::new();

    let app_first = parse_operational_config_with_prefixes(
        "max_connections = 32\n",
        &env,
        &cli,
        &["APP_", "ORION_"],
    )
    .expect("valid");
    assert_eq!(app_first.max_connections(), 48, "first declared prefix wins");

    let orion_first = parse_operational_config_with_prefixes(
        "max_connections = 32\n",
        &env,
        &cli,
        &["ORION_", "APP_"],
    )
    .expect("valid");
    assert_eq!(orion_first.max_connections(), 56, "reversing prefix order reverses the winner");

    let no_env_layer = parse_operational_config_with_prefixes(
        "max_connections = 32\n",
        &env,
        &cli,
        &[],
    )
    .expect("valid");
    assert_eq!(
        no_env_layer.max_connections(),
        32,
        "empty prefix list disables the environment layer; profile wins"
    );
}

#[test]
fn json_layer_merges_guards_and_rejects_unknown_keys() {
    let mut env = MapEnvSource::new();
    env.insert("ORION_MAX_CONNECTIONS", "48");
    let cli = BTreeMap::new();

    let config = parse_operational_config_json_with(
        r#"{"max_connections": 32, "log_level": "debug"}"#,
        &env,
        &cli,
    )
    .expect("valid json profile");
    assert_eq!(config.max_connections(), 48, "environment overrides the JSON profile");
    assert_eq!(config.log_level(), "debug");

    let unknown = parse_operational_config_json_with(r#"{"nope": 1}"#, &env, &cli)
        .expect_err("unknown json key");
    assert_eq!(unknown.code(), "CONFIG_UNKNOWN_KEY");

    let secret = parse_operational_config_json_with(r#"{"api_token": "literal"}"#, &env, &cli)
        .expect_err("literal secret in json");
    assert_eq!(secret.code(), "CONFIG_PLAINTEXT_SECRET");

    let malformed = parse_operational_config_json_with("{broken", &env, &cli)
        .expect_err("malformed json");
    assert_eq!(malformed.code(), "CONFIG_PARSE");

    let non_object = parse_operational_config_json_with("[1,2]", &env, &cli)
        .expect_err("non-object json profile");
    assert_eq!(non_object.code(), "CONFIG_PARSE");

    // Nulls and floats fail closed at conversion instead of being
    // silently dropped past the secret and unknown-key guards.
    for (label, document) in [
        ("null known key", r#"{"max_connections": null}"#),
        ("null unknown key", r#"{"nope": null}"#),
        ("float in string array", r#"{"cors_origins": [1.5]}"#),
        ("float scalar", r#"{"max_connections": 1.5}"#),
    ] {
        let rejected = parse_operational_config_json_with(document, &env, &cli)
            .expect_err(label);
        assert_eq!(rejected.code(), "CONFIG_PARSE", "{label} rejects at conversion");
    }
}

#[test]
fn overlay_document_wins_per_key_and_base_fills_the_rest() {
    let env = MapEnvSource::new();
    let cli = BTreeMap::new();
    let config = parse_operational_config_with_documents(
        "max_connections = 16\nlog_level = \"debug\"\nrate_limit_per_minute = 30\n",
        "max_connections = 32\n",
        &env,
        &cli,
    )
    .expect("base plus overlay");
    assert_eq!(config.max_connections(), 32, "overlay wins per key");
    assert_eq!(config.log_level(), "debug", "base fills keys the overlay omits");
    assert_eq!(config.rate_limit_per_minute(), 30, "base second key survives");

    let mut env = MapEnvSource::new();
    env.insert("ORION_MAX_CONNECTIONS", "48");
    let config = parse_operational_config_with_documents(
        "max_connections = 16\n",
        "max_connections = 32\n",
        &env,
        &cli,
    )
    .expect("env over both documents");
    assert_eq!(config.max_connections(), 48, "environment layer still wins over both documents");
}

#[test]
fn each_document_is_guarded_before_merging() {
    let env = MapEnvSource::new();
    let cli = BTreeMap::new();
    let unknown_base = parse_operational_config_with_documents(
        "max_connections = 16\nunknown_key = 1\n",
        "max_connections = 32\n",
        &env,
        &cli,
    )
    .expect_err("unknown key in base rejected");
    assert_eq!(unknown_base.code(), "CONFIG_UNKNOWN_KEY");

    let unknown_overlay = parse_operational_config_with_documents(
        "max_connections = 16\n",
        "surprise_key = 2\n",
        &env,
        &cli,
    )
    .expect_err("unknown key in overlay rejected");
    assert_eq!(unknown_overlay.code(), "CONFIG_UNKNOWN_KEY");

    let secret_overlay = parse_operational_config_with_documents(
        "max_connections = 16\n",
        "api_token = \"literal\"\n",
        &env,
        &cli,
    )
    .expect_err("plaintext secret in overlay rejected");
    assert_eq!(secret_overlay.code(), "CONFIG_PLAINTEXT_SECRET");
}

#[test]
fn json_documents_merge_overlay_wins() {
    let env = MapEnvSource::new();
    let cli = BTreeMap::new();
    let config = parse_operational_config_json_with_documents(
        r#"{"max_connections": 16, "log_level": "debug"}"#,
        r#"{"max_connections": 32}"#,
        &env,
        &cli,
    )
    .expect("base plus overlay json");
    assert_eq!(config.max_connections(), 32, "json overlay wins per key");
    assert_eq!(config.log_level(), "debug", "json base fills the rest");

    let secret_base = parse_operational_config_json_with_documents(
        r#"{"api_token": "literal"}"#,
        r#"{"max_connections": 32}"#,
        &env,
        &cli,
    )
    .expect_err("plaintext secret in json base rejected");
    assert_eq!(secret_base.code(), "CONFIG_PLAINTEXT_SECRET");
}
