//! Output ports are defined centrally and implemented in outer crates.

use std::fs;
use std::path::{Path, PathBuf};

const PORTS: &[&str] = &[
    "UnitOfWork",
    "DistributedLockPort",
    "HealthProbe",
    "ErrorTranslator",
    "CacheStore",
    "RateLimitStore",
    "SessionVaultPort",
    "OutboundHttpPort",
];

const IMPLEMENTED_OUTSIDE: &[&str] = &[
    "UnitOfWork",
    "HealthProbe",
    "ErrorTranslator",
    "CacheStore",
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

fn is_impl_of(line: &str, port: &str) -> bool {
    let trimmed = line.trim_start();
    if !trimmed.starts_with("impl") {
        return false;
    }
    trimmed
        .split_once("for")
        .is_some_and(|(before, _)| before.contains(port))
}

#[test]
fn contracts_defines_ports_without_implementing_them() {
    let root = workspace_root();
    let mut files = Vec::new();
    collect_sources(&root.join("crates/contracts/src"), &mut files);
    assert!(!files.is_empty(), "contracts sources must be present");
    for path in files {
        let source = fs::read_to_string(&path).expect("read source");
        for (index, line) in source.lines().enumerate() {
            for port in PORTS {
                assert!(
                    !is_impl_of(line, port),
                    "{}:{}: {} must be implemented outside contracts",
                    path.display(),
                    index + 1,
                    port
                );
            }
        }
    }
}

#[test]
fn implemented_ports_have_an_outer_implementation() {
    let root = workspace_root();
    let mut files = Vec::new();
    let Ok(entries) = fs::read_dir(root.join("crates")) else {
        panic!("crates directory must be present");
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() && name != "contracts" && name != "lint-fixture" {
            collect_sources(&path.join("src"), &mut files);
        }
    }
    for port in IMPLEMENTED_OUTSIDE {
        let found = files.iter().any(|path| {
            fs::read_to_string(path)
                .unwrap_or_default()
                .lines()
                .any(|line| is_impl_of(line, port))
        });
        assert!(found, "{port} needs an implementation outside contracts");
    }
}
