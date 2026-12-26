//! Transport and facade layers must not contain persistence or business rules.

use std::fs;
use std::path::{Path, PathBuf};

const PERSISTENCE_TOKENS: &[&str] = &[
    "orion_data::",
    "UnitOfWork",
    "DriverPort",
    "orion_facade::data",
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn transport_dirs(root: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let Ok(entries) = fs::read_dir(root.join("crates")) else {
        return dirs;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir()
            && path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("transport-"))
        {
            dirs.push(path);
        }
    }
    dirs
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
fn facade_data_feature_names_optional_dependency() {
    let root = workspace_root();
    let manifest = fs::read_to_string(root.join("crates/facade/Cargo.toml")).expect("facade manifest");
    let feature = manifest
        .lines()
        .find(|line| line.trim_start().starts_with("data = ["))
        .expect("data feature");
    assert!(
        feature.contains("dep:natuleadan-orion-data"),
        "facade feature 'data' must name dep:natuleadan-orion-data"
    );
}

#[test]
fn transport_crates_have_no_persistence_dependency() {
    let root = workspace_root();
    let dirs = transport_dirs(&root);
    assert!(!dirs.is_empty(), "workspace must declare transport crates");
    for dir in dirs {
        let manifest = fs::read_to_string(dir.join("Cargo.toml")).expect("transport manifest");
        for line in manifest.lines() {
            assert!(
                !line.trim_start().starts_with("natuleadan-orion-data"),
                "{} must not depend on the data layer",
                dir.display()
            );
        }
    }
}

#[test]
fn transport_sources_have_no_persistence_imports() {
    let root = workspace_root();
    let facade_lib = fs::read_to_string(root.join("crates/facade/src/lib.rs")).expect("facade lib");
    let lines: Vec<&str> = facade_lib.lines().collect();
    let start = lines
        .iter()
        .position(|line| line.contains("#[cfg(feature = \"data\")]"))
        .expect("gated data block");
    let end = lines
        .iter()
        .skip(start + 1)
        .position(|line| line.trim() == "}")
        .expect("gated block end")
        + start
        + 1;
    let block = lines[start..=end].join("\n");
    assert!(
        block.contains("pub use orion_data::"),
        "gated data block must be a re-export"
    );
    assert!(
        !block.contains("fn ") && !block.contains("impl ") && !block.contains("struct "),
        "gated data block must contain no implementation"
    );

    for (index, line) in lines.iter().enumerate() {
        if (start..=end).contains(&index) {
            continue;
        }
        for token in PERSISTENCE_TOKENS {
            assert!(
                !line.contains(token),
                "crates/facade/src/lib.rs:{}: transport layer must not contain {token}",
                index + 1
            );
        }
    }

    let mut dirs = vec![root.join("crates/facade/src")];
    dirs.extend(transport_dirs(&root).into_iter().map(|dir| dir.join("src")));
    for dir in dirs {
        let mut files = Vec::new();
        collect_sources(&dir, &mut files);
        if dir.ends_with("facade/src") {
            files.retain(|path| path.file_name().is_some_and(|name| name != "lib.rs"));
        }
        for path in files {
            let source = fs::read_to_string(&path).expect("read source");
            for (index, line) in source.lines().enumerate() {
                for token in PERSISTENCE_TOKENS {
                    assert!(
                        !line.contains(token),
                        "{}:{}: transport layer must not contain {token}",
                        path.display(),
                        index + 1
                    );
                }
            }
        }
    }
}
