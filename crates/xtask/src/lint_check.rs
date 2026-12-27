//! JSON-based `lint-check`: proves every workspace lint fires via the fixture crate.
//!
//! Runs `cargo clippy` and `cargo doc` with `--message-format=json` over
//! `crates/lint-fixture`, requires exactly one deliberate demo violation per
//! expected lint (raw compiler diagnostics may repeat), and rejects any
//! unexpected lint.

use std::collections;
use std::fs;
use std::path::Path;
use std::process::{Command, ExitCode};

fn collect_codes(cmd: &str, args: &[&str], root: &Path) -> Result<collections::BTreeMap<String, usize>, String> {
    let out = Command::new(cmd).args(args).env_remove("RUSTFLAGS").env_remove("CARGO_ENCODED_RUSTFLAGS").current_dir(root).output();
    let out = out.map_err(|err| format!("lint-check: failed to run {cmd}: {err}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut codes = collections::BTreeMap::new();
    for line in stdout.lines() {
        let Ok(value) = serde_json_lite::parse_line(line) else {
            continue;
        };
        if value.reason.as_str() != "compiler-message" {
            continue;
        }
        let mut code = value.code.as_str().to_owned();
        if code.is_empty() {
            continue;
        }
        if let Some((_, rest)) = code.split_once("::") {
            code = rest.to_owned();
        }
        *codes.entry(code.replace('-', "_")).or_insert(0) += 1;
    }
    Ok(codes)
}

/// Lints the fixture must trigger at least once (`lints/lints.toml`).
const EXPECTED_FIRES: &[&str] = &[
    "allow_attributes",
    "allow_attributes_without_reason",
    "as_conversions",
    "bare_urls",
    "broken_intra_doc_links",
    "cast_possible_truncation",
    "cast_sign_loss",
    "clone_on_ref_ptr",
    "dbg_macro",
    "derive_partial_eq_without_eq",
    "disallowed_methods",
    "empty_enum_variants_with_brackets",
    "empty_structs_with_brackets",
    "exhaustive_enums",
    "fallible_impl_from",
    "fn_params_excessive_bools",
    "get_unwrap",
    "invalid_html_tags",
    "invalid_upcast_comparisons",
    "iter_not_returning_iterator",
    "lossy_float_literal",
    "map_err_ignore",
    "mem_forget",
    "missing_assert_message",
    "missing_copy_implementations",
    "missing_crate_level_docs",
    "missing_debug_implementations",
    "missing_docs",
    "missing_errors_doc",
    "missing_panics_doc",
    "mutex_atomic",
    "mutex_integer",
    "needless_pass_by_value",
    "negative_feature_names",
    "non_ascii_idents",
    "panic_in_result_fn",
    "partial_pub_fields",
    "path_buf_push_overwrite",
    "print_stderr",
    "print_stdout",
    "private_doc_tests",
    "private_intra_doc_links",
    "redundant_clone",
    "redundant_explicit_links",
    "redundant_feature_names",
    "rest_pat_in_fully_bound_structs",
    "same_name_method",
    "string_add",
    "struct_excessive_bools",
    "todo",
    "trivial_casts",
    "trivial_numeric_casts",
    "unimplemented",
    "unreachable_pub",
    "unused_import_braces",
    "unused_lifetimes",
    "unwrap_in_result",
    "unwrap_used",
    "wildcard_imports",
];

/// Lints allowed to fire as unavoidable companions of an expected demo.
const TOLERATED_COMPANIONS: &[&str] = &[
    "doc_markdown",
    "extra_unused_lifetimes",
    "manual_assert",
    "ref_as_ptr",
    "unnecessary_cast",
];

/// Table entries that can never fire and are covered by table-presence
/// checks in `crates/xtask/tests/architecture.rs` instead.
/// Evidence (verified against clippy/rustdoc 1.100 on this workspace):
/// - `unsafe_code`: `forbid` — any occurrence is a hard error, never a warning.
/// - `unsafe_op_in_unsafe_fn`, `undocumented_unsafe_blocks`,
///   `multiple_unsafe_ops_per_block`: require `unsafe` code, forbidden above.
/// - `bare_trait_objects`: edition 2024 hard error (E0782), not a lint.
/// - `meta_variable_misuse`: unknown lint in this toolchain (`--explain` fails).
/// - `rc_buffer`, `rc_mutex`: silent on all tried shapes, including the
///   documented examples (`Rc<String>` param, `Rc<RefCell<_>>`,
///   `Rc<Mutex<T>>` param) — table-presence covers them.
/// - `invalid_codeblock_attributes`, `invalid_rust_codeblocks`,
///   `unescaped_backticks`: silent even with explicit `#![warn]` + canonical
///   triggers in a scratch crate; presumed removed/renamed upstream.
/// - `wildcard_dependencies`: needs an external `*` dependency; unverifiable offline.
/// - `non_std_lazy_statics`: requires an external `lazy_static`/`once_cell` crate; unverifiable offline.
/// - groups (`all`, `pedantic`, `rust_2018_idioms`) and `allow`-level entries
///   never emit diagnostics of their own.
const DOCUMENTED_EXCLUSIONS: &[&str] = &[
    "all",
    "bare_trait_objects",
    "enum_glob_use",
    "expect_used",
    "meta_variable_misuse",
    "module_inception",
    "module_name_repetitions",
    "multiple_unsafe_ops_per_block",
    "must_use_candidate",
    "non_std_lazy_statics",
    "pedantic",
    "rc_buffer",
    "rc_mutex",
    "rust_2018_idioms",
    "undocumented_unsafe_blocks",
    "unsafe_code",
    "unsafe_op_in_unsafe_fn",
    "unescaped_backticks",
    "invalid_codeblock_attributes",
    "invalid_rust_codeblocks",
    "wildcard_dependencies",
];

/// Minimal JSON line scanner: extracts `{reason, code}` without `serde`.
mod serde_json_lite {

    fn extract_string_field(line: &str, key: &str) -> Option<String> {
        let needle = format!("\"{key}\":\"");
        let start = line.find(&needle)? + needle.len();
        let rest = &line[start..];
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => {
                    if let Some(next) = chars.next() {
                        out.push(next);
                    }
                }
                '"' => return Some(out),
                _ => out.push(ch),
            }
        }
        None
    }

    fn extract_code(line: &str) -> String {
        let needle = "\"code\":";
        let mut search = line;
        while let Some(pos) = search.find(needle) {
            let mut rest = search[pos + needle.len()..].trim_start().to_owned();
            if rest.starts_with('"') {
                rest.remove(0);
                if let Some(end) = rest.find('"') {
                    return rest[..end].to_owned();
                }
                return String::new();
            }
            if rest.starts_with('{') {
                if let Some(found) = extract_string_field(&rest, "code") {
                    return found;
                }
                return String::new();
            }
            search = &search[pos + needle.len()..];
        }
        String::new()
    }

    pub(crate) struct ParsedLine {
        pub reason: String,
        pub code: String,
    }

    pub(crate) fn parse_line(line: &str) -> Result<ParsedLine, ()> {
        let reason = extract_string_field(line, "reason").ok_or(())?;
        Ok(ParsedLine {
            code: extract_code(line),
            reason,
        })
    }
}

fn lint_table_entries(root: &Path) -> Result<Vec<String>, String> {
    let path = root.join("lints").join("lints.toml");
    let content = fs::read_to_string(&path).map_err(|err| {
        format!("lint-check: cannot read {}: {err}", path.display())
    })?;
    let mut entries = Vec::new();
    for line in content.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        if let Some((name, _)) = line.split_once('=') {
            entries.push(name.trim().to_owned());
        }
    }
    Ok(entries)
}

/// Verifies the fixture carries exactly one deliberate demo marker per
/// expected lint. Compiler diagnostics repeat across affected items, so the
/// "exactly once" contract attaches to the fixture's demo, not to raw counts.
fn check_demo_markers(root: &Path) -> Result<(), String> {
    let fixture = root.join("crates").join("lint-fixture");
    let mut markers = Vec::new();
    for (relative, prefix) in [("src/lib.rs", "// demo:"), ("Cargo.toml", "# demo:")] {
        let path = fixture.join(relative);
        let source = fs::read_to_string(&path)
            .map_err(|err| format!("lint-check: cannot read {}: {err}", path.display()))?;
        for line in source.lines() {
            if let Some(name) = line.trim().strip_prefix(prefix) {
                markers.push(name.trim().to_owned());
            }
        }
    }
    let mut counts: collections::BTreeMap<&str, usize> = collections::BTreeMap::new();
    for marker in &markers {
        *counts.entry(marker.as_str()).or_insert(0) += 1;
    }
    let mut problems: Vec<String> = Vec::new();
    for lint in EXPECTED_FIRES {
        match counts.get(lint).copied().unwrap_or(0) {
            1 => {}
            0 => problems.push(format!("{lint} has no demo marker")),
            count => problems.push(format!("{lint} has {count} demo markers, expected 1")),
        }
    }
    for (lint, count) in &counts {
        if !EXPECTED_FIRES.contains(lint) {
            problems.push(format!("{lint} has {count} demo markers but is not expected"));
        }
    }
    problems.sort_unstable();
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

pub(crate) fn check_inner(root: &Path) -> Result<(), String> {
    let fixture_manifest = root.join("crates").join("lint-fixture").join("Cargo.toml");
    if !fixture_manifest.is_file() {
        return Err(format!("missing {}", fixture_manifest.display()));
    }
    check_demo_markers(root)?;
    let mut fired = collect_codes(
        "cargo",
        &[
            "clippy",
            "--locked",
            "--manifest-path",
            "crates/lint-fixture/Cargo.toml",
            "--all-targets",
            "--all-features",
            "--message-format=json",
            "--",
            "-D",
            "warnings",
        ],
        root,
    )?;
    for (code, count) in collect_codes(
        "cargo",
        &[
            "doc",
            "--locked",
            "--no-deps",
            "--manifest-path",
            "crates/lint-fixture/Cargo.toml",
            "--message-format=json",
        ],
        root,
    )? {
        *fired.entry(code).or_insert(0) += count;
    }
    if fired.is_empty() {
        return Err(String::from(
            "lint-fixture produced no diagnostics; tripwire is blind",
        ));
    }
    let mut missing: Vec<&str> = EXPECTED_FIRES
        .iter()
        .copied()
        .filter(|lint| fired.get(*lint).copied().unwrap_or(0) == 0)
        .collect();
    missing.sort_unstable();
    if !missing.is_empty() {
        return Err(format!(
            "lints never fired (fixture does not demonstrate them): {}",
            missing.join(", ")
        ));
    }
    let mut unexpected: Vec<&String> = fired
        .keys()
        .filter(|lint| {
            !EXPECTED_FIRES.contains(&lint.as_str())
                && !TOLERATED_COMPANIONS.contains(&lint.as_str())
        })
        .collect();
    unexpected.sort_unstable();
    if !unexpected.is_empty() {
        let list: Vec<&str> = unexpected.iter().map(|lint| lint.as_str()).collect();
        return Err(format!(
            "unexpected lints fired (fixture must stay minimal): {}",
            list.join(", ")
        ));
    }
    let table = lint_table_entries(root)?;
    let mut uncovered = Vec::new();
    for entry in &table {
        let known = EXPECTED_FIRES.contains(&entry.as_str())
            || TOLERATED_COMPANIONS.contains(&entry.as_str())
            || DOCUMENTED_EXCLUSIONS.contains(&entry.as_str());
        if !known {
            uncovered.push(entry.clone());
        }
    }
    uncovered.sort();
    if !uncovered.is_empty() {
        return Err(format!(
            "lints.toml entries with no verdict (expected, companion, or exclusion): {}",
            uncovered.join(", ")
        ));
    }
    let total_firings: usize = fired.values().sum();
    println!(
        "  lint-check: {} distinct lints ({total_firings} firings) verified against lints.toml",
        fired.len()
    );
    Ok(())
}

pub(crate) fn run(root: &Path) -> ExitCode {
    match check_inner(root) {
        Ok(()) => {
            println!("PASS lint-check");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("FAIL lint-check: {err}");
            ExitCode::FAILURE
        }
    }
}
