//! Pipeline stage order and validation gate ownership checks.

use std::fs;
use std::path::{Path, PathBuf};

const SELF: &str = "hook_boundary_tripwires.rs";

const GATE_TOKENS: &[&str] = &["hygiene::check(", "notices::run(", "run_gate("];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn enum_body(source: &str, name: &str) -> String {
    let marker = format!("pub enum {name} {{");
    let at = source.find(&marker).expect("enum declaration");
    let open = at + marker.len() - 1;
    let mut depth = 0_usize;
    for (offset, ch) in source[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return source[open + 1..open + offset].to_owned();
                }
            }
            _ => {}
        }
    }
    panic!("unterminated enum body");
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

#[test]
fn application_stages_keep_their_canonical_order() {
    let root = workspace_root();
    let source = fs::read_to_string(root.join("crates/runtime/src/lifecycle.rs")).expect("lifecycle");
    let body = enum_body(&source, "PipelineStage");
    let mut stages: Vec<(String, u8)> = Vec::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("///") || trimmed.starts_with("//!") {
            continue;
        }
        if let Some((name, value)) = trimmed.split_once(" = ") {
            let discriminant = value.trim_end_matches(',');
            if let Ok(number) = discriminant.parse::<u8>() {
                stages.push((name.trim().to_owned(), number));
            }
        }
    }
    stages.retain(|(_, number)| (3..=6).contains(number));
    assert_eq!(
        stages,
        [
            (String::from("Auth"), 3),
            (String::from("AccessGate"), 4),
            (String::from("Resilience"), 5),
            (String::from("Handler"), 6),
        ],
        "application stages must keep their canonical order"
    );
}

#[test]
fn validation_gates_live_only_in_the_xtask_crate() {
    let root = workspace_root();
    let mut files = Vec::new();
    collect_sources(&root.join("crates"), &mut files);
    let excluded: Vec<&PathBuf> = files
        .iter()
        .filter(|path| path.file_name().is_some_and(|name| name == SELF))
        .collect();
    assert_eq!(
        excluded.len(),
        1,
        "detector must exclude exactly its own source file"
    );
    let allowed = root.join("crates/xtask/src");
    for path in files {
        if path.file_name().is_some_and(|name| name == SELF) {
            continue;
        }
        let source = fs::read_to_string(&path).expect("read source");
        for (index, line) in source.lines().enumerate() {
            for token in GATE_TOKENS {
                assert!(
                    !line.contains(token) || path.starts_with(&allowed),
                    "{}:{}: {} belongs in the xtask crate",
                    path.display(),
                    index + 1,
                    token
                );
            }
        }
    }
}
