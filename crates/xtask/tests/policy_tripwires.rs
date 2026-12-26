//! Anti-duplication check for stream backpressure policy ownership.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const QUOTA: &str = include_str!("../../resilience/src/quota.rs");
const RUNTIME_LIB: &str = include_str!("../../runtime/src/lib.rs");
const CHANNELS: &str = include_str!("../../runtime/src/channels.rs");
const EMBEDDED_LIB: &str = include_str!("../../embedded/src/lib.rs");
const GRPC_LIB: &str = include_str!("../../transport-grpc/src/lib.rs");
const GATEWAY_CORPUS_TEST: &str = include_str!("../../transport-grpc/tests/gateway_inmemory.rs");

#[test]
fn stream_backpressure_lives_only_in_resilience() {
    assert!(
        QUOTA.contains("StreamBackpressure"),
        "resilience must own StreamBackpressure"
    );
    assert!(
        !RUNTIME_LIB.contains("StreamBackpressure"),
        "runtime must not re-export StreamBackpressure"
    );
    assert!(
        !CHANNELS.contains("StreamBackpressure"),
        "runtime queue policy must stay distinct from stream backpressure"
    );
    assert!(
        CHANNELS.contains("QueuePolicy"),
        "runtime must keep its own QueuePolicy"
    );
}

#[test]
fn facade_gated_dependencies_are_optional() {
    let manifest = fs::read_to_string(workspace_root().join("crates/facade/Cargo.toml"))
        .expect("facade Cargo.toml");
    let gated: Vec<&str> = manifest
        .lines()
        .filter(|line| line.contains("dep:"))
        .flat_map(|line| line.split("dep:").skip(1))
        .map(|rest| rest.trim().split(['"', ',', ']']).next().unwrap_or("").trim())
        .filter(|name| name.starts_with("natuleadan-orion-"))
        .collect();
    assert!(!gated.is_empty(), "facade must declare opt-in dependencies");
    for name in gated {
        let declaration = manifest
            .lines()
            .find(|line| line.trim_start().starts_with(&format!("{name} =")))
            .unwrap_or_else(|| panic!("missing dependency declaration for {name}"));
        assert!(
            declaration.contains("optional = true"),
            "facade dependency {name} must stay optional"
        );
    }
}

#[test]
fn facade_public_api_does_not_leak_transport_types() {
    let forbidden = ["tokio::", "hyper::", "rustls::", "miniz_oxide::", "quinn::", "h3::"];
    let dir = workspace_root().join("crates/facade/src");
    let mut checked = 0_usize;
    for entry in fs::read_dir(dir).expect("facade src") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
            continue;
        }
        let source = fs::read_to_string(&path).expect("source");
        for line in source.lines() {
            let trimmed = line.trim();
            let is_public = trimmed.starts_with("pub use ")
                || trimmed.contains("pub fn ")
                || trimmed.contains("pub struct ")
                || trimmed.contains("pub enum ")
                || trimmed.contains("pub trait ");
            if !is_public {
                continue;
            }
            checked += 1;
            // UDS peer credentials require tokio::net::UnixStream (port contract).
            if trimmed.contains("extract_unix_peer_credentials") {
                continue;
            }
            for type_name in forbidden {
                assert!(
                    !trimmed.contains(type_name),
                    "public API in {} leaks {type_name}: {trimmed}",
                    path.display()
                );
            }
        }
    }
    assert!(checked > 0, "public API scan must inspect real signatures");
}

/// Direct `orion-*` dependencies of `orion-facade`, parsed from the manifest.
fn facade_direct_orion_deps(manifest: &str) -> Vec<String> {
    let mut in_dependencies = false;
    let mut deps = Vec::new();
    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_dependencies = trimmed == "[dependencies]";
            continue;
        }
        if !in_dependencies
            || !trimmed.starts_with("natuleadan-orion-")
            || trimmed.contains("optional = true")
        {
            continue;
        }
        let name = trimmed.split([' ', '=']).next().unwrap_or("");
        deps.push(String::from(name));
    }
    deps
}

#[test]
fn facade_direct_dependencies_respect_pay_for_what_you_use() {
    let manifest = fs::read_to_string(workspace_root().join("crates/facade/Cargo.toml"))
        .expect("facade Cargo.toml");
    let direct = facade_direct_orion_deps(&manifest);
    // Seven of the eight documented facade dependencies; crypto is the documented exception.
    let forbidden = [
        "natuleadan-orion-wire",
        "natuleadan-orion-embedded",
        "natuleadan-orion-transport-wss",
        "natuleadan-orion-transport-grpc",
        "natuleadan-orion-transport-h3",
        "natuleadan-orion-data",
        "natuleadan-orion-auth",
    ];
    for name in forbidden {
        assert!(
            !direct.iter().any(|dep| dep == name),
            "facade must not depend directly on {name}"
        );
    }
    assert!(
        direct.iter().any(|dep| dep == "natuleadan-orion-crypto"),
        "facade requires the documented orion-crypto exception"
    );
}

#[test]
fn consumer_profiles_respect_anti_olla() {
    let manifest = fs::read_to_string(workspace_root().join("crates/facade/Cargo.toml"))
        .expect("facade Cargo.toml");
    let policy = fs::read_to_string(workspace_root().join("crates/xtask/src/policy/mod.rs"))
        .expect("policy/mod.rs");
    let features = facade_feature_map(&manifest);
    let web_tokens = profile_tokens(&policy, "server-rest");
    let web = expand_features(&features, &web_tokens);
    assert!(web.contains("rest"), "server-rest must enable rest");
    for dep in [
        "natuleadan-orion-wire",
        "natuleadan-orion-embedded",
        "natuleadan-orion-transport-wss",
        "natuleadan-orion-transport-grpc",
        "natuleadan-orion-transport-h3",
        "natuleadan-orion-data",
        "natuleadan-orion-auth",
    ] {
        assert!(
            !web.contains(dep),
            "server-rest must not transitively enable {dep}"
        );
    }
    let full_tokens = profile_tokens(&policy, "server-full");
    let full = expand_features(&features, &full_tokens);
    for feature in ["rest-formats", "wss", "grpc", "udp", "mcp", "tls", "uds"] {
        assert!(
            full.contains(feature),
            "server-full profile must enable {feature}"
        );
    }
    let sa_tokens = profile_tokens(&policy, "server-auth");
    let standalone = expand_features(&features, &sa_tokens);
    for feature in ["auth", "rest", "resilience"] {
        assert!(
            standalone.contains(feature),
            "server-auth profile must enable {feature}"
        );
    }
    for dep in [
        "natuleadan-orion-wire",
        "natuleadan-orion-embedded",
        "natuleadan-orion-transport-wss",
        "natuleadan-orion-transport-grpc",
        "natuleadan-orion-transport-h3",
        "natuleadan-orion-data",
    ] {
        assert!(
            !standalone.contains(dep),
            "server-auth must not transitively enable {dep}"
        );
    }
    let embedded_tokens = profile_tokens(&policy, "mcu-core-riscv");
    assert_eq!(
        embedded_tokens.len(),
        3,
        "mcu-core-riscv must enable no features (name, package, target only)"
    );
    assert!(
        embedded_tokens.contains(&String::from("natuleadan-orion-embedded")),
        "mcu-core-riscv must target the orion-embedded package"
    );
}

fn facade_feature_map(manifest: &str) -> BTreeMap<String, Vec<String>> {
    let mut in_features = false;
    let mut map = BTreeMap::new();
    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_features = trimmed == "[features]";
            continue;
        }
        if !in_features {
            continue;
        }
        let Some((name, value)) = trimmed.split_once('=') else {
            continue;
        };
        let refs = value
            .trim()
            .trim_matches(['[', ']'])
            .split(',')
            .filter_map(|token| {
                let token = token.trim().trim_matches('"');
                let dep = token.strip_prefix("dep:").unwrap_or(token);
                (!dep.is_empty()).then(|| String::from(dep.split('/').next().unwrap_or(dep)))
            })
            .collect();
        map.insert(String::from(name.trim()), refs);
    }
    map
}

fn expand_features(
    features: &BTreeMap<String, Vec<String>>,
    seeds: &[String],
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut stack: Vec<String> = seeds.to_vec();
    while let Some(feature) = stack.pop() {
        if !out.insert(feature.clone()) {
            continue;
        }
        if let Some(refs) = features.get(&feature) {
            for reference in refs {
                if features.contains_key(reference) {
                    stack.push(reference.clone());
                } else {
                    out.insert(reference.clone());
                }
            }
        }
    }
    out
}

fn profile_tokens(policy: &str, profile: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut active = false;
    let mut lines = 0_usize;
    for line in policy.lines() {
        if line.contains(&format!("name: \"{profile}\"")) {
            active = true;
        }
        if !active {
            continue;
        }
        for part in line.split('"').skip(1).step_by(2) {
            tokens.push(String::from(part));
        }
        lines += 1;
        if lines >= 10 || line.contains("],") {
            break;
        }
    }
    tokens
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

#[test]
fn embedded_decode_uses_the_replay_port() {
    assert!(
        EMBEDDED_LIB.contains("decode_with_replay("),
        "embedded receive path must call Envelope::decode_with_replay"
    );
    assert!(
        !EMBEDDED_LIB.contains("check_and_record(env.correlation_id)"),
        "manual replay recording must not duplicate decode_with_replay"
    );
}

#[test]
fn gateway_fuzz_corpus_replay_is_frozen() {
    assert!(
        GATEWAY_CORPUS_TEST.contains("fuzz_parse_gateway(&bytes)"),
        "gateway corpus replay must invoke the fuzz entry"
    );
    assert!(
        GATEWAY_CORPUS_TEST.contains("assert_eq!(seeds.len(), 3,"),
        "gateway corpus must be exactly three frozen seeds"
    );
}

#[test]
fn gateway_fuzz_entry_exercises_both_translation_directions() {
    assert!(
        GRPC_LIB.contains("translate_tlv_to_json(data, &SCHEMA)"),
        "gateway fuzz must exercise TLV -> JSON"
    );
    assert!(
        GRPC_LIB.contains("translate_json_to_tlv(data, &SCHEMA)"),
        "gateway fuzz must exercise JSON -> TLV"
    );
}

/// SHA-1 stays single-owner: only TOTP (RFC 6238 HMAC-SHA1), the RFC 6455
/// `Sec-WebSocket-Accept` derivation, and the crypto fuzz harness may name it.
/// Any new call site changes the enumerated set and fails this test.
#[test]
fn sha1_call_sites_are_totp_and_websocket_only() {
    let owner = fs::read_to_string(workspace_root().join("crates/crypto/src/rfc_compat.rs"))
        .expect("rfc_compat source");
    assert!(owner.contains("pub struct Sha1Hasher"), "single sha1 owner");
    assert!(owner.contains("pub fn sha1"), "single sha1 entry");
    let allowed: BTreeMap<&str, usize> = BTreeMap::from([
        ("crates/auth/src/session.rs", 4),
        ("crates/transport-wss/src/codec.rs", 2),
        ("crates/crypto/src/aead.rs", 1),
        ("crates/crypto/tests/aead_vectors.rs", 3),
    ]);
    let mut found: BTreeMap<String, usize> = BTreeMap::new();
    collect_sha1_hits(&workspace_root().join("crates"), &mut found);
    assert_eq!(found.len(), allowed.len(), "no new sha1 files: {found:?}");
    for (file, count) in &allowed {
        assert_eq!(
            found.get(*file),
            Some(count),
            "pinned sha1 count for {file}"
        );
    }
}

fn collect_sha1_hits(dir: &Path, found: &mut BTreeMap<String, usize>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_sha1_hits(&path, found);
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let Ok(source) = fs::read_to_string(&path) else {
            continue;
        };
        let rel = path
            .strip_prefix(workspace_root())
            .unwrap_or(&path)
            .display()
            .to_string()
            .replace('\\', "/");
        if rel == "crates/crypto/src/rfc_compat.rs" {
            continue;
        }
        // The check names sha1 in its own allowlist; those strings are
        // policy text, not call sites.
        if rel == "crates/xtask/tests/policy_tripwires.rs" {
            continue;
        }
        let mut count = 0;
        for line in source.lines() {
            let code = line.split("//").next().unwrap_or("").replace("hmac_sha1", "");
            count += code.matches("sha1").count() + code.matches("Sha1").count();
        }
        if count > 0 {
            found.insert(rel, count);
        }
    }
}
