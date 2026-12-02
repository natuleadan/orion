//! Public API rules stay enforced by small, generic source checks.

use std::fs;
use std::path::{Path, PathBuf};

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

const SELF: &str = "api_surface_tripwires.rs";

fn source_files_excluding(root: &Path, excluded: &str) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for base in ["crates", "apps", "fuzz"] {
        collect_sources(&root.join(base), &mut files);
    }
    files.retain(|path| path.file_name().is_some_and(|name| name != excluded));
    files
}

fn source_files(root: &Path) -> Vec<PathBuf> {
    source_files_excluding(root, "")
}

#[test]
fn workspace_declares_current_edition() {
    let root = workspace_root();
    let manifest = fs::read_to_string(root.join("Cargo.toml")).expect("root manifest");
    let package = manifest.find("[workspace.package]").expect("workspace package");
    let next = manifest[package + 1..]
        .find("\n[")
        .map_or(manifest.len(), |offset| package + 1 + offset);
    let section = &manifest[package..next];
    assert!(
        section.contains("edition = \"2024\""),
        "workspace package must declare edition 2024"
    );
}

#[test]
fn sources_never_mutate_process_environment() {
    let root = workspace_root();
    let all = source_files(&root);
    let self_files: Vec<&PathBuf> = all
        .iter()
        .filter(|path| path.file_name().is_some_and(|name| name == SELF))
        .collect();
    assert_eq!(
        self_files.len(),
        1,
        "detector must exclude exactly its own source file"
    );
    for path in source_files_excluding(&root, SELF) {
        let source = fs::read_to_string(&path).expect("read source");
        for (index, line) in source.lines().enumerate() {
            assert!(
                !line.contains("std::env::set_var"),
                "{}:{}: process environment must stay immutable",
                path.display(),
                index + 1
            );
        }
    }
}

#[test]
fn closed_algebraic_enum_keeps_its_suppression() {
    let root = workspace_root();
    let patch = fs::read_to_string(root.join("crates/contracts/src/patch.rs")).expect("patch");
    let lines: Vec<&str> = patch.lines().collect();
    let at = lines
        .iter()
        .position(|line| line.trim_start().starts_with("pub enum Patch<T>"))
        .expect("patch enum");
    let previous = lines[..at]
        .iter()
        .rev()
        .find(|line| !line.trim().is_empty())
        .expect("patch attribute");
    assert!(
        previous.contains("#[expect(clippy::exhaustive_enums")
            && previous.contains("reason = \"closed algebraic domain type\""),
        "Patch must keep its documented closed-domain suppression"
    );
}

#[test]
fn wire_flags_stay_private_and_cast_free() {
    let root = workspace_root();
    let protocol =
        fs::read_to_string(root.join("crates/contracts/src/protocol.rs")).expect("protocol");
    assert!(
        protocol.contains("pub struct WireFlags(u8);"),
        "WireFlags must keep its private byte field"
    );
    assert!(
        !protocol.contains("pub struct WireFlags(pub u8)"),
        "WireFlags byte field must stay private"
    );
    let start = protocol.find("impl WireFlags {").expect("wire flags impl");
    let open = start + "impl WireFlags".len();
    let mut depth = 0_usize;
    let mut end = protocol.len();
    for (offset, ch) in protocol[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    end = open + offset;
                    break;
                }
            }
            _ => {}
        }
    }
    let body = &protocol[open..end];
    for (index, line) in body.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("///") || trimmed.starts_with("//!") {
            continue;
        }
        assert!(
            !line.contains(" as "),
            "WireFlags implementation must not cast with `as` at block line {}",
            index + 1
        );
    }
}

#[test]
fn public_signatures_avoid_owned_reference_parameters() {
    let root = workspace_root();
    for path in source_files(&root) {
        let source = fs::read_to_string(&path).expect("read source");
        let mut offset = 0_usize;
        while let Some(found) = source[offset..].find("pub fn ") {
            let start = offset + found;
            let tail = &source[start..];
            let stop = tail
                .find(['{', ';'])
                .expect("function signature terminator");
            let signature = &tail[..stop];
            for token in ["&String", "&Vec<"] {
                assert!(
                    !signature.contains(token),
                    "{}:{}: public signature must not use {token}",
                    path.display(),
                    source[..start].lines().count() + 1
                );
            }
            offset = start + stop + 1;
        }
    }
}
