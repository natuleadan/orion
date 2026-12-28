//! Multi-target typecheck gate including `no_std` target verification without a cross-linker.

use std::path::Path;
use std::process::Command;

use crate::workspace::{self, CrateProfile, WorkspaceMember};

const EXPECTED_NO_STD_CRATES: usize = 11;
const WASM_TARGET: &str = "wasm32-unknown-unknown";
const EMBEDDED_TARGETS: &[&str] = &[
    "riscv32imc-unknown-none-elf",
    "thumbv7em-none-eabihf",
];
const WSS_WASM_FEATURES: &[&str] = &["--no-default-features", "--features", "alloc"];

pub(crate) fn run(root: &Path) -> bool {
    if !run_host_typecheck(root) {
        return false;
    }
    if !check_adapters_wss_minimal(root) {
        return false;
    }

    let members = match workspace::discover_members(root) {
        Ok(m) => m,
        Err(err) => {
            println!("FAIL typecheck: {err}");
            return false;
        }
    };

    let no_std_crates: Vec<&WorkspaceMember> = members
        .iter()
        .filter(|m| m.has_lib && m.profile != CrateProfile::StdOnly)
        .collect();

    if no_std_crates.len() != EXPECTED_NO_STD_CRATES {
        println!(
            "FAIL typecheck: expected {EXPECTED_NO_STD_CRATES} no_std crates, found {}",
            no_std_crates.len()
        );
        return false;
    }

    let installed = match workspace::installed_targets(root) {
        Ok(targets) => targets,
        Err(err) => {
            println!("FAIL typecheck: {err}");
            return false;
        }
    };

    if !installed.iter().any(|t| t == WASM_TARGET) {
        println!("FAIL typecheck: required target '{WASM_TARGET}' is not installed");
        return false;
    }
    for member in &no_std_crates {
        if !check_no_std_target(root, member, WASM_TARGET) {
            return false;
        }
    }

    for target in EMBEDDED_TARGETS {
        if !installed.iter().any(|t| t == target) {
            println!("FAIL typecheck: required target '{target}' is not installed");
            return false;
        }
        for member in &no_std_crates {
            if !check_no_std_target(root, member, target) {
                return false;
            }
        }
    }

    if !check_feature_matrix(root) {
        return false;
    }
    if !check_pq_off_has_no_cost(root) {
        return false;
    }

    println!(
        "PASS typecheck ({} no_std crates + 3 cross targets + PQ matrix verified)",
        no_std_crates.len()
    );
    true
}

fn check_feature_matrix(root: &Path) -> bool {
    let checks: &[(&str, &str, &[&str])] = &[
        (
            "natuleadan-orion-data",
            "riscv32imc-unknown-none-elf",
            &["--no-default-features"],
        ),
        (
            "natuleadan-orion-data",
            "thumbv7em-none-eabihf",
            &["--no-default-features", "--features", "alloc"],
        ),
        (
            "natuleadan-orion-data",
            "wasm32-unknown-unknown",
            &["--no-default-features", "--features", "alloc"],
        ),
        (
            "natuleadan-orion-wire",
            "riscv32imc-unknown-none-elf",
            &["--no-default-features", "--features", "alloc,hmac"],
        ),
        (
            "natuleadan-orion-codec",
            "thumbv7em-none-eabihf",
            &["--no-default-features", "--features", "alloc,compression"],
        ),
        (
            "natuleadan-orion-codec",
            "wasm32-unknown-unknown",
            &["--no-default-features", "--features", "alloc,sse-decode"],
        ),
        (
            "natuleadan-orion-transport-wss",
            "wasm32-unknown-unknown",
            WSS_WASM_FEATURES,
        ),
        (
            "natuleadan-orion-pq",
            "wasm32-unknown-unknown",
            &["--no-default-features", "--features", "alloc"],
        ),
        (
            "natuleadan-orion-pq",
            "riscv32imc-unknown-none-elf",
            &["--no-default-features"],
        ),
        (
            "natuleadan-orion-pq",
            "thumbv7em-none-eabihf",
            &["--no-default-features", "--features", "alloc"],
        ),
        (
            "natuleadan-orion-wire",
            "wasm32-unknown-unknown",
            &["--no-default-features", "--features", "pq"],
        ),
        (
            "natuleadan-orion-wire",
            "riscv32imc-unknown-none-elf",
            &["--no-default-features", "--features", "pq"],
        ),
        (
            "natuleadan-orion-wire",
            "thumbv7em-none-eabihf",
            &["--no-default-features", "--features", "pq"],
        ),
    ];

    for &(pkg, target, extra) in checks {
        let mut args = vec!["check", "--locked", "-p", pkg, "--lib", "--target", target];
        args.extend_from_slice(extra);
        let out = Command::new("cargo").args(&args).env_remove("RUSTFLAGS").env_remove("CARGO_ENCODED_RUSTFLAGS").current_dir(root).output();
        match out {
            Ok(res) if res.status.success() => {}
            Ok(res) => {
                println!("FAIL typecheck ({pkg} {extra:?} on {target})");
                let stderr = String::from_utf8_lossy(&res.stderr);
                if !stderr.trim().is_empty() {
                    println!("{}", stderr.trim());
                }
                return false;
            }
            Err(err) => {
                println!("FAIL typecheck ({pkg} on {target}): {err}");
                return false;
            }
        }
    }
    true
}

/// Verifies that disabling `pq` removes the PQ crate from the normal dependency graph.
fn check_pq_off_has_no_cost(root: &Path) -> bool {
    let graph = |features: &str| {
        Command::new("cargo")
            .env_remove("RUSTFLAGS").env_remove("CARGO_ENCODED_RUSTFLAGS")
            .args([
                "tree",
                "--locked",
                "-e",
                "normal",
                "-p",
                "natuleadan-orion-wire",
                "--no-default-features",
                "--features",
                features,
            ])
            .current_dir(root)
            .output()
    };
    match graph("alloc,hmac") {
        Ok(res) if res.status.success() => {
            if String::from_utf8_lossy(&res.stdout).contains("natuleadan-orion-pq") {
                println!("FAIL typecheck: orion-pq present while pq feature is off");
                return false;
            }
        }
        Ok(res) => {
            println!("FAIL typecheck (cargo tree with pq off)");
            println!("{}", String::from_utf8_lossy(&res.stderr).trim());
            return false;
        }
        Err(err) => {
            println!("FAIL typecheck (cargo tree with pq off): {err}");
            return false;
        }
    }
    match graph("alloc,hmac,pq") {
        Ok(res) if res.status.success() => {
            if !String::from_utf8_lossy(&res.stdout).contains("natuleadan-orion-pq") {
                println!("FAIL typecheck: orion-pq missing while pq feature is on");
                return false;
            }
        }
        Ok(res) => {
            println!("FAIL typecheck (cargo tree with pq on)");
            println!("{}", String::from_utf8_lossy(&res.stderr).trim());
            return false;
        }
        Err(err) => {
            println!("FAIL typecheck (cargo tree with pq on): {err}");
            return false;
        }
    }
    println!("PASS typecheck (orion-pq absent with pq off, present with pq on)");
    true
}

fn run_host_typecheck(root: &Path) -> bool {
    let out = Command::new("cargo")
        .env_remove("RUSTFLAGS").env_remove("CARGO_ENCODED_RUSTFLAGS")
        .args(["check", "--locked", "--workspace", "--all-targets"])
        .current_dir(root)
        .output();

    match out {
        Ok(res) if res.status.success() => true,
        Ok(res) => {
            println!("FAIL typecheck");
            let stdout = String::from_utf8_lossy(&res.stdout);
            let stderr = String::from_utf8_lossy(&res.stderr);
            if !stdout.trim().is_empty() {
                println!("{}", stdout.trim());
            }
            if !stderr.trim().is_empty() {
                println!("{}", stderr.trim());
            }
            false
        }
        Err(err) => {
            println!("FAIL typecheck: {err}");
            false
        }
    }
}

fn check_adapters_wss_minimal(root: &Path) -> bool {
    let out = Command::new("cargo")
        .env_remove("RUSTFLAGS").env_remove("CARGO_ENCODED_RUSTFLAGS")
        .args([
            "check",
            "--locked",
            "-p",
            "natuleadan-orion-adapters",
            "--no-default-features",
            "--features",
            "wss",
        ])
        .current_dir(root)
        .output();
    match out {
        Ok(res) if res.status.success() => true,
        Ok(res) => {
            println!("FAIL typecheck (orion-adapters --features wss)");
            let stderr = String::from_utf8_lossy(&res.stderr);
            if !stderr.trim().is_empty() {
                println!("{}", stderr.trim());
            }
            false
        }
        Err(err) => {
            println!("FAIL typecheck (orion-adapters --features wss): {err}");
            false
        }
    }
}

fn check_no_std_target(root: &Path, member: &WorkspaceMember, target: &str) -> bool {
    let mut args = vec!["check", "--locked", "-p", &member.name, "--lib", "--target", target];
    if member.profile == CrateProfile::NoStdWithDefaultStd {
        args.push("--no-default-features");
    }

    let out = Command::new("cargo")
        .env_remove("RUSTFLAGS").env_remove("CARGO_ENCODED_RUSTFLAGS")
        .args(&args)
        .current_dir(root)
        .output();

    match out {
        Ok(res) if res.status.success() => true,
        Ok(res) => {
            println!("FAIL typecheck ({} on {target})", member.name);
            let stderr = String::from_utf8_lossy(&res.stderr);
            if !stderr.trim().is_empty() {
                println!("{}", stderr.trim());
            }
            false
        }
        Err(err) => {
            println!("FAIL typecheck ({} on {target}): {err}", member.name);
            false
        }
    }
}

/// Returns feature names declared in the server manifest, excluding `default`.
pub(crate) fn declared_features(manifest: &str) -> Vec<String> {
    let mut in_features = false;
    let mut entries = Vec::new();
    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_features = trimmed.split('#').next().unwrap_or_default().trim() == "[features]";
            continue;
        }
        if in_features
            && let Some((key, _)) = trimmed.split_once('=')
        {
            let key = key.trim();
            if !key.is_empty() && key != "default" && !key.starts_with('#') {
                entries.push(key.to_owned());
            }
        }
    }
    entries
}

/// Checks that every declared server feature compiles alone with defaults off.
pub(crate) fn check_each_feature_alone(root: &Path) -> bool {
    let Ok(manifest) = std::fs::read_to_string(root.join("crates/server/Cargo.toml")) else {
        println!("FAIL feature-alone: server manifest unreadable");
        return false;
    };
    let features = declared_features(&manifest);
    if features.is_empty() {
        println!("FAIL feature-alone: no features discovered");
        return false;
    }
    let mut ok = true;
    for feature in features {
        let result = Command::new("cargo")
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .args([
                "check",
                "--locked",
                "-p",
                "natuleadan-orion-server",
                "--no-default-features",
                "--features",
                &feature,
            ])
            .current_dir(root)
            .output();
        match result {
            Ok(res) if res.status.success() => {}
            Ok(res) => {
                println!("FAIL feature-alone: {feature}");
                let stderr = String::from_utf8_lossy(&res.stderr);
                if !stderr.trim().is_empty() {
                    println!("{}", stderr.trim());
                }
                ok = false;
            }
            Err(err) => {
                println!("FAIL feature-alone: {feature}: {err}");
                ok = false;
            }
        }
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::{WSS_WASM_FEATURES, declared_features};

    #[test]
    fn server_declared_features_are_all_discovered_for_single_flag_checks() {
        let features = declared_features(include_str!("../../server/Cargo.toml"));
        assert_eq!(features.len(), 27, "every non-default server feature is discovered");
        assert!(features.contains(&"profiling".to_owned()));
        assert!(features.contains(&"socket-keepalive".to_owned()));
        assert!(!features.contains(&"default".to_owned()));
    }

    #[test]
    fn wss_wasm_gate_names_alloc_feature() {
        assert!(
            WSS_WASM_FEATURES.contains(&"alloc"),
            "wasm gate must compile WssFrameCodec with alloc"
        );
        assert!(WSS_WASM_FEATURES.contains(&"--no-default-features"));
    }
}
