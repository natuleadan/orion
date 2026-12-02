//! Dependency direction and ownership of the public conversion surface.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const OWNED_SYMBOLS: &[&str] = &[
    "RecordEncode",
    "RecordDecode",
    "Encoder",
    "Decoder",
    "DecodedStr",
    "SchemaDescriptor",
    "Patch",
    "define_dto",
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
            if path.file_name().is_some_and(|name| name == "target") {
                continue;
            }
            collect_sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn defines_symbol(line: &str, symbol: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.starts_with("///") || trimmed.starts_with("//!") || trimmed.starts_with("use ") {
        return false;
    }
    let definition = ["pub trait ", "pub struct ", "pub enum ", "pub type ", "macro_rules! "]
        .iter()
        .any(|prefix| {
            let rest = trimmed.strip_prefix(prefix).unwrap_or("");
            rest.starts_with(symbol)
                && rest[symbol.len()..]
                    .chars()
                    .next()
                    .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_')
        });
    if definition {
        return true;
    }
    trimmed
        .strip_prefix("pub use ")
        .is_some_and(|tail| {
            tail.trim_end_matches(';')
                .split([',', '{', '}', ':'])
                .map(str::trim)
                .any(|part| part == symbol)
        })
}

fn source_files_excluding(root: &Path, excluded: &str) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if let Ok(entries) = fs::read_dir(root.join("crates")) {
        for entry in entries.flatten() {
            let path = entry.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if path.is_dir() && name != "lint-fixture" && name != excluded {
                collect_sources(&path.join("src"), &mut files);
            }
        }
    }
    files
}

fn source_files(root: &Path) -> Vec<PathBuf> {
    source_files_excluding(root, "")
}

#[test]
fn conversion_surface_is_defined_only_in_contracts() {
    let root = workspace_root();
    let files = source_files(&root);
    assert!(!files.is_empty(), "crate sources must be present");
    let mut found = BTreeSet::new();
    for path in files {
        let source = fs::read_to_string(&path).expect("read source");
        for (index, line) in source.lines().enumerate() {
            for symbol in OWNED_SYMBOLS {
                if defines_symbol(line, symbol) {
                    assert!(
                        path.starts_with(root.join("crates/contracts/src")),
                        "{}:{}: {} must be defined in contracts",
                        path.display(),
                        index + 1,
                        symbol
                    );
                    found.insert(*symbol);
                }
            }
        }
    }
    for symbol in OWNED_SYMBOLS {
        assert!(found.contains(symbol), "{symbol} must be defined in contracts");
    }
}

#[test]
fn request_response_traits_stay_outside_the_core() {
    let root = workspace_root();
    for path in source_files_excluding(&root, "transport-rest") {
        let source = fs::read_to_string(&path).expect("read source");
        for (index, line) in source.lines().enumerate() {
            for symbol in ["RequestExtractor", "IntoResponse"] {
                assert!(
                    !defines_symbol(line, symbol),
                    "{}:{}: {} must not be defined in the core",
                    path.display(),
                    index + 1,
                    symbol
                );
            }
        }
    }
}

#[test]
fn orion_dependencies_map_to_a_declared_tier() {
    let root = workspace_root();
    let architecture = fs::read_to_string(root.join("crates/xtask/tests/architecture.rs"))
        .expect("architecture test");
    let start = architecture.find("fn crate_tier").expect("tier table");
    let end = architecture[start..].find("_ => None").expect("tier table end") + start;
    let table = &architecture[start..end];
    let mut tiers: BTreeSet<String> = table
        .split('"')
        .skip(1)
        .step_by(2)
        .filter(|name| name.starts_with("orion-") || *name == "xtask")
        .map(str::to_owned)
        .collect();
    tiers.insert(String::from("orion-cli"));

    let mut manifests = Vec::new();
    for base in ["crates", "apps"] {
        if let Ok(entries) = fs::read_dir(root.join(base)) {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if path.is_dir() && name != "lint-fixture" {
                    let manifest = path.join("Cargo.toml");
                    if manifest.is_file() {
                        manifests.push(manifest);
                    }
                }
            }
        }
    }
    for manifest in manifests {
        let source = fs::read_to_string(&manifest).expect("read manifest");
        let rel = manifest.strip_prefix(&root).expect("under workspace").display();
        let mut section = "";
        for (index, line) in source.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with('[') {
                section = trimmed;
                continue;
            }
            if section != "[dependencies]" {
                continue;
            }
            let key = line.split('=').next().unwrap_or("").trim();
            assert!(
                !key.starts_with("orion-") || tiers.contains(key),
                "{rel}:{}: dependency {key} has no declared tier",
                index + 1
            );
        }
    }
}
