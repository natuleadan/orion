//! Drift guards for `orion-server` feature inventory and `apps/cli` subcommands.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn declared_server_features(manifest: &str) -> BTreeSet<String> {
    let mut features = BTreeSet::new();
    let mut in_features = false;
    for raw in manifest.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            in_features = line == "[features]";
            continue;
        }
        if !in_features || line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((name, _)) = line.split_once('=') {
            features.insert(name.trim().to_owned());
        }
    }
    features
}

#[test]
fn server_features_are_covered_by_profiles_or_auxiliary_inventory() {
    let root = workspace_root();
    let server_toml =
        fs::read_to_string(root.join("crates/server/Cargo.toml")).expect("server manifest");
    let policy_rs =
        fs::read_to_string(root.join("crates/xtask/src/policy/mod.rs")).expect("policy source");

    let declared = declared_server_features(&server_toml);
    let auxiliary: BTreeSet<&str> = [
        "default",
        "crypto",
        "data",
        "h2c",
        "http3",
        "openapi",
        "outbound-http",
        "outbound-sse",
        "outbound-wss",
        "outbound-grpc",
        "profiling",
        "reuse-port",
        "rpc-batch",
        "serverless",
        "socket-keepalive",
        "test-util",
        "toml-config",
        "wire-gateway",
    ]
    .into_iter()
    .collect();

    let mut unmapped = Vec::new();
    for feature in &declared {
        let quoted = format!("\"{feature}\"");
        if !auxiliary.contains(feature.as_str()) && !policy_rs.contains(&quoted) {
            unmapped.push(feature.clone());
        }
    }
    assert!(
        unmapped.is_empty(),
        "server features missing from CONSUMER_PROFILES or auxiliary inventory: {unmapped:?}"
    );
}

#[test]
fn server_default_keeps_client_and_compression_opt_in() {
    let root = workspace_root();
    let server_toml =
        fs::read_to_string(root.join("crates/server/Cargo.toml")).expect("server manifest");

    let mut section = "";
    let mut saw_empty_default = false;
    let mut saw_client = false;
    let mut saw_codec = false;
    for raw in server_toml.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            section = line;
            continue;
        }
        if section == "[features]" && line.starts_with("default ") {
            assert_eq!(line, "default = []", "orion-server default feature must stay empty");
            saw_empty_default = true;
        }
        if section != "[dependencies]" {
            continue;
        }
        if line.starts_with("natuleadan-orion-client ") {
            assert!(
                line.contains("optional = true"),
                "orion-client must remain optional in orion-server"
            );
            saw_client = true;
        }
        if line.starts_with("natuleadan-orion-codec ") {
            assert!(
                !line.contains("\"compression\""),
                "codec compression must stay opt-in outside server default dependencies"
            );
            saw_codec = true;
        }
    }
    assert!(saw_empty_default, "missing default = [] entry in crates/server/Cargo.toml");
    assert!(saw_client, "missing natuleadan-orion-client entry in crates/server/Cargo.toml");
    assert!(saw_codec, "missing natuleadan-orion-codec entry in crates/server/Cargo.toml");
}

#[test]
fn cli_dispatched_subcommands_match_closed_inventory() {
    let root = workspace_root();
    let cli_lib = fs::read_to_string(root.join("apps/cli/src/lib.rs")).expect("cli lib");

    let expected: BTreeSet<&str> = [
        "start", "routes", "openapi", "proto", "graph", "doctor", "metrics", "version", "gen",
        "regen", "schema-diff", "model", "docker", "kube", "cronjob",
    ]
    .into_iter()
    .collect();

    let start = cli_lib.find("let parsed = match cmd {").expect("match cmd block");
    let end = cli_lib[start..].find("other =>").expect("fallback arm");
    let block = &cli_lib[start..start + end];

    let mut observed = BTreeSet::new();
    for line in block.lines() {
        let trimmed = line.trim();
        if let Some((lhs, _)) = trimmed.split_once("=>") {
            for arm in lhs.split('|') {
                let token = arm.trim();
                if let Some(name) = token.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                    observed.insert(name);
                }
            }
        }
    }
    assert_eq!(observed, expected, "CLI subcommands drifted from closed inventory");
}
