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
    let err = parse_operational_config("api_token = \"super-secret-value-99\"\n").expect_err("secret rejected");
    assert!(!err.message().contains("super-secret-value-99"), "error never leaks secret value");
}

#[test]
fn file_config_source_layers_optional_profile_and_tolerates_missing() {
    let pid = std::process::id();
    let base = std::env::temp_dir().join(format!("orion-base-{pid}.toml"));
    let profile = std::env::temp_dir().join(format!("orion-profile-{pid}.toml"));
    let missing = std::env::temp_dir().join(format!("orion-missing-{pid}.toml"));
    let _ = std::fs::remove_file(&missing);
    std::fs::write(&base, "max_connections = 16\nrate_limit_per_minute = 90\n").expect("write base");

    let mut without_profile = FileConfigSource::new(&base)
        .with_profile_path(&missing)
        .with_env_prefixes(Vec::new());
    let loaded = without_profile.load().expect("missing profile tolerated");
    assert_eq!(loaded.max_connections(), 16);
    assert_eq!(loaded.rate_limit_per_minute(), 90);

    std::fs::write(&profile, "max_connections = 64\n").expect("write profile");
    let mut with_profile = FileConfigSource::new(&base)
        .with_profile_path(&profile)
        .with_env_prefixes(Vec::new());
    let layered = with_profile.load().expect("profile layered");
    assert_eq!(layered.max_connections(), 64, "profile overrides base");
    assert_eq!(layered.rate_limit_per_minute(), 90, "unset keys inherit from base");

    let _ = std::fs::remove_file(&base);
    let _ = std::fs::remove_file(&profile);
}

#[test]
fn flag_gate_switches_live() {
    let gate = FlagGateGuard::new(parse_operational_config(VALID).expect("valid"));
    assert!(!gate.is_enabled("beta"));
    assert!(gate.is_enabled("stable"));
    let replacement = gate.config().with_disabled_features(Vec::new());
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
