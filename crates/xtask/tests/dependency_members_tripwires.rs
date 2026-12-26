//! Every orion-* dependency must be a declared workspace member.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const DEP_SECTIONS: &[&str] = &[
    "[dependencies]",
    "[dev-dependencies]",
    "[build-dependencies]",
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn collect_manifests(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path
                .file_name()
                .is_some_and(|name| name == "target" || name == "lint-fixture")
            {
                continue;
            }
            collect_manifests(&path, out);
        } else if path.file_name().is_some_and(|name| name == "Cargo.toml") {
            out.push(path);
        }
    }
}

#[test]
fn orion_dependencies_have_declared_members() {
    let root = workspace_root();
    let workspace = fs::read_to_string(root.join("Cargo.toml")).expect("root manifest");
    let members = workspace
        .lines()
        .find(|line| line.trim_start().starts_with("members = ["))
        .expect("workspace members");
    let mut declared: BTreeSet<String> = BTreeSet::new();
    for member in members.split('"').skip(1).step_by(2) {
        let manifest = fs::read_to_string(root.join(member).join("Cargo.toml"))
            .expect("member manifest");
        let name = manifest
            .lines()
            .find(|line| line.trim_start().starts_with("name = "))
            .and_then(|line| line.split('"').nth(1))
            .expect("package name");
        declared.insert(name.to_owned());
    }
    declared.insert(String::from("xtask"));
    declared.insert(String::from("natuleadan-orion-cli"));

    let mut manifests = vec![root.join("Cargo.toml")];
    for dir in ["crates", "apps"] {
        collect_manifests(&root.join(dir), &mut manifests);
    }
    for path in manifests {
        let source = fs::read_to_string(&path).expect("read manifest");
        let rel = path
            .strip_prefix(&root)
            .expect("file under workspace")
            .display()
            .to_string();
        let mut section = "";
        for (index, line) in source.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with('[') {
                section = trimmed;
                continue;
            }
            if !DEP_SECTIONS.contains(&section) {
                continue;
            }
            let key = line.split('=').next().unwrap_or("").trim();
            assert!(
                !key.starts_with("natuleadan-orion-") || declared.contains(key),
                "{rel}:{}: undeclared member dependency: {key}",
                index + 1
            );
        }
    }
}
