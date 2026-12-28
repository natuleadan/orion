//! Utility crates stay `no_std` with opt-in `std` and bounded collections.

use std::fs;
use std::path::{Path, PathBuf};

const UTILITY_CRATES: &[&str] = &[
    "contracts",
    "crypto",
    "pq",
    "codec",
    "auth",
    "security",
    "resilience",
    "wire",
];

const PURE_TIER_CRATES: &[&str] = &[
    "contracts",
    "crypto",
    "pq",
    "codec",
    "auth",
    "security",
    "resilience",
    "wire",
    "data",
];

const FORBIDDEN_IO_DEPS: &[&str] = &[
    "tokio",
    "hyper",
    "quinn",
    "h3",
    "h3-quinn",
    "rustls",
    "tokio-rustls",
    "socket2",
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn collect_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn utility_crates_keep_std_opt_in() {
    let root = workspace_root();
    let workspace = fs::read_to_string(root.join("Cargo.toml")).expect("root manifest");
    let members = workspace
        .lines()
        .find(|line| line.trim_start().starts_with("members = ["))
        .expect("workspace members");
    for name in UTILITY_CRATES {
        let member = format!("crates/{name}");
        assert!(members.contains(&member), "{member} must be a workspace member");
        let manifest = fs::read_to_string(root.join(&member).join("Cargo.toml")).expect("crate manifest");
        let default = manifest
            .lines()
            .find(|line| line.trim_start().starts_with("default = "))
            .expect("default features");
        assert!(
            !default.contains("\"std\""),
            "{member} default features must not include std"
        );
        let lib = fs::read_to_string(root.join(&member).join("src/lib.rs")).expect("crate lib");
        assert!(lib.contains("#![no_std]"), "{member} must be no_std");
    }
}

#[test]
fn utility_crates_avoid_unbounded_hash_maps() {
    let root = workspace_root();
    for name in UTILITY_CRATES {
        let mut files = Vec::new();
        collect_sources(&root.join("crates").join(name).join("src"), &mut files);
        for path in files {
            let source = fs::read_to_string(&path).expect("read source");
            for (index, line) in source.lines().enumerate() {
                assert!(
                    !line.contains("HashMap"),
                    "{}:{}: no_std utility must not use HashMap",
                    path.display(),
                    index + 1
                );
            }
        }
    }
}

#[test]
fn portable_counter_declares_availability_gate() {
    let root = workspace_root();
    let context = fs::read_to_string(root.join("crates/contracts/src/context.rs")).expect("context");
    let counter = context.find("pub struct PortableAtomicU64").expect("portable counter");
    let gate = context[..counter]
        .lines()
        .rev()
        .find(|line| line.trim_start().starts_with("#[cfg("))
        .expect("portable counter gate");
    assert!(
        gate.contains("target_has_atomic") && gate.contains("feature = \"std\""),
        "portable counter must declare its availability gate"
    );
}

#[test]
fn pure_tier_crates_forbid_io_and_runtime_dependencies() {
    let root = workspace_root();
    for name in PURE_TIER_CRATES {
        let manifest = fs::read_to_string(root.join("crates").join(name).join("Cargo.toml"))
            .expect("crate manifest");
        let mut in_deps = false;
        for (index, raw) in manifest.lines().enumerate() {
            let line = raw.trim();
            if line.starts_with('[') {
                in_deps = line == "[dependencies]"
                    || line == "[build-dependencies]"
                    || (line.starts_with("[target.")
                        && (line.ends_with(".dependencies]") || line.ends_with(".build-dependencies]")));
                continue;
            }
            if !in_deps || line.is_empty() || line.starts_with('#') {
                continue;
            }
            let dep_name = line.split('=').next().map_or("", str::trim);
            assert!(
                !FORBIDDEN_IO_DEPS.contains(&dep_name),
                "crates/{name}/Cargo.toml:{}: pure tier crate must not depend on `{dep_name}`",
                index + 1
            );
        }
    }
}

#[test]
fn pure_tier_crates_forbid_ambient_fs_net_and_wall_clock() {
    let root = workspace_root();
    let forbidden = ["std::fs::", "std::net::Tcp", "std::net::Udp", "SystemTime::now"];
    for name in PURE_TIER_CRATES {
        let mut files = Vec::new();
        collect_sources(&root.join("crates").join(name).join("src"), &mut files);
        for path in files {
            let source = fs::read_to_string(&path).expect("read source");
            for (index, line) in source.lines().enumerate() {
                for token in forbidden {
                    assert!(
                        !line.contains(token),
                        "{}:{}: pure tier crate must not call `{token}`",
                        path.display(),
                        index + 1
                    );
                }
            }
        }
    }
}
