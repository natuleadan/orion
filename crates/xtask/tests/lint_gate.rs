//! Structural checks for the `lint-check` auto-verification gate.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const MAIN_SRC: &str = include_str!("../src/main.rs");
const LINT_CHECK_SRC: &str = include_str!("../src/lint_check.rs");
const FIXTURE_SRC: &str = include_str!("../../lint-fixture/src/lib.rs");
const FIXTURE_MANIFEST: &str = include_str!("../../lint-fixture/Cargo.toml");
const CANONICAL_LINTS: &str = include_str!("../../../lints/lints.toml");

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn canonical_lints() -> BTreeSet<String> {
    let start = LINT_CHECK_SRC
        .find("const EXPECTED_FIRES: &[&str] = &[")
        .expect("EXPECTED_FIRES declaration");
    let body = &LINT_CHECK_SRC[start..];
    let end = body.find("];").expect("EXPECTED_FIRES terminator");
    body[..end]
        .split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

fn demo_markers() -> Vec<String> {
    let mut markers = Vec::new();
    for source in [FIXTURE_SRC, FIXTURE_MANIFEST] {
        for line in source.lines() {
            let trimmed = line.trim();
            if let Some(name) = trimmed
                .strip_prefix("// demo:")
                .or_else(|| trimmed.strip_prefix("# demo:"))
            {
                markers.push(name.trim().to_owned());
            }
        }
    }
    markers
}

fn lint_section_pairs(text: &str) -> BTreeSet<String> {
    let mut pairs = BTreeSet::new();
    let mut in_lints = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            in_lints = line.starts_with("[lints.");
            continue;
        }
        if in_lints
            && !line.is_empty()
            && !line.starts_with('#')
            && let Some((name, level)) = line.split_once('=')
        {
            pairs.insert(format!("{} = {}", name.trim(), level.trim()));
        }
    }
    pairs
}

#[test]
fn demo_markers_cover_each_canonical_lint_exactly_once() {
    let expected = canonical_lints();
    assert_eq!(expected.len(), 56, "canonical demo table must have 56 lints");
    let markers = demo_markers();
    assert_eq!(markers.len(), 56, "fixture must carry 56 demo markers");
    let unique: BTreeSet<&str> = markers.iter().map(String::as_str).collect();
    assert_eq!(unique.len(), markers.len(), "demo markers must be unique");
    let expected_refs: BTreeSet<&str> = expected.iter().map(String::as_str).collect();
    assert_eq!(unique, expected_refs, "markers must match EXPECTED_FIRES");
}

#[test]
fn lint_check_is_wired_into_gates_one_and_four() {
    let needle = "lint_check::check_inner(root)";
    let calls = MAIN_SRC.matches(needle).count();
    assert_eq!(calls, 2, "lint-check must run in gate 1 and gate 4");
    let first = MAIN_SRC.find(needle).expect("gate 1 call");
    let second = MAIN_SRC[first + needle.len()..]
        .find(needle)
        .expect("gate 4 call")
        + first
        + needle.len();
    assert!(MAIN_SRC[..first].contains("fn cmd_validate"), "gate 1 site");
    assert!(
        MAIN_SRC[..second].contains("fn run_integration_and_corpus_gate"),
        "gate 4 site"
    );
}

#[test]
fn no_formatter_invocation_in_hooks_or_ci() {
    let root = workspace_root();
    let sources = [
        (root.join(".githooks/pre-commit"), ".githooks/pre-commit"),
        (
            root.join(".github/workflows/validate.yml"),
            ".github/workflows/validate.yml",
        ),
    ];
    let forbidden = [
        "cargo fmt",
        "rustfmt",
        "prettier",
        "biome",
        "gofmt",
        "ruff format",
    ];
    for (path, label) in sources {
        let content = fs::read_to_string(&path).unwrap_or_default();
        for token in forbidden {
            assert!(
                !content.contains(token),
                "{label} must not invoke formatter '{token}'"
            );
        }
    }
}

#[test]
fn fixture_forbids_unsafe_and_mirrors_the_canonical_table() {
    assert!(
        FIXTURE_MANIFEST.contains("unsafe_code = \"forbid\""),
        "fixture must forbid unsafe"
    );
    assert_eq!(
        lint_section_pairs(CANONICAL_LINTS),
        lint_section_pairs(FIXTURE_MANIFEST),
        "fixture lint table must mirror the canonical lints.toml"
    );
}
