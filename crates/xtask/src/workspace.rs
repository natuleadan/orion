//! Dynamic workspace member and test corpus discovery.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// `no_std` support profile inferred from a crate's `src/lib.rs` and `Cargo.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CrateProfile {
 /// Crate requires `std` (no `#![no_std]` attribute in `src/lib.rs`).
    StdOnly,
 /// Crate is `#![no_std]` without `"std"` in default features.
    NoStdPure,
 /// Crate is `#![no_std]` (or `cfg_attr(not(feature = "std"), no_std)`) with `"std"` in default features.
    NoStdWithDefaultStd,
}

/// Metadata for one workspace member crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkspaceMember {
 /// Cargo package name.
    pub(crate) name: String,
 /// Directory containing the crate's `Cargo.toml`.
    pub(crate) crate_dir: PathBuf,
 /// Whether the crate has a library target (`src/lib.rs`).
    pub(crate) has_lib: bool,
 /// Inferred `no_std` profile for multi-target checking.
    pub(crate) profile: CrateProfile,
}

/// Discovers all workspace member crates dynamically via `cargo metadata --no-deps`.
pub(crate) fn discover_members(root: &Path) -> Result<Vec<WorkspaceMember>, String> {
    let out = Command::new("cargo")
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .current_dir(root)
        .output()
        .map_err(|err| format!("failed to run cargo metadata: {err}"))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("cargo metadata failed: {}", stderr.trim()));
    }

    let raw = String::from_utf8_lossy(&out.stdout);
    Ok(parse_metadata_members(&raw))
}

/// Queries `rustup target list --installed` for locally available target triples.
pub(crate) fn installed_targets(root: &Path) -> Result<Vec<String>, String> {
    let out = Command::new("rustup")
        .args(["target", "list", "--installed"])
        .current_dir(root)
        .output()
        .map_err(|err| format!("failed to run rustup target list: {err}"))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("rustup target list failed: {}", stderr.trim()));
    }

    let raw = String::from_utf8_lossy(&out.stdout);
    Ok(raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect())
}

/// Discovers `tests/corpus` directories across all workspace members.
pub(crate) fn discover_corpus_dirs(members: &[WorkspaceMember]) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for member in members {
        let corpus_root = member.crate_dir.join("tests").join("corpus");
        if corpus_root.is_dir() {
            dirs.push(corpus_root);
        }
    }
    dirs.sort();
    dirs
}

fn parse_metadata_members(metadata_json: &str) -> Vec<WorkspaceMember> {
    let mut members = Vec::new();
    let Some(packages) = metadata_json.split_once("\"packages\":") else {
        return members;
    };
    for object in split_top_level_objects(packages.1) {
        let (Some(name), Some(manifest_path)) = (
            top_level_str_field(&object, "name"),
            top_level_str_field(&object, "manifest_path"),
        ) else {
            continue;
        };
        let Some(crate_dir) = Path::new(&manifest_path).parent().map(Path::to_path_buf) else {
            continue;
        };
        let lib_rs = crate_dir.join("src").join("lib.rs");
        let has_lib = lib_rs.is_file();
        let profile = if has_lib {
            detect_profile(&crate_dir, &lib_rs)
        } else {
            CrateProfile::StdOnly
        };
        members.push(WorkspaceMember {
            name,
            crate_dir,
            has_lib,
            profile,
        });
    }
    members.sort_by(|a, b| a.name.cmp(&b.name));
    members
}

/// Splits a JSON array body into its top-level `{...}` objects.
///
/// Tracks brace depth while respecting strings and escapes, so nested
/// objects (dependencies, targets, features) never leak into the result.
/// Dependency entries such as `{"name":"spin", ...}` live inside the
/// enclosing package object and are therefore never returned on their own.
fn split_top_level_objects(array_json: &str) -> Vec<String> {
    let bytes = array_json.as_bytes();
    let mut objects = Vec::new();
    let mut depth = 0_usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut start: Option<usize> = None;
    let mut i = 0;
    // Skip to the opening `[` of the array, if present.
    while i < bytes.len() && bytes[i] != b'[' && bytes[i] != b'{' {
        i += 1;
    }
    // Consume a leading array bracket so only `{...}` objects are tracked.
    if i < bytes.len() && bytes[i] == b'[' {
        i += 1;
    }
    while i < bytes.len() {
        let byte = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
        } else if byte == b'"' {
            in_string = true;
        } else if byte == b'{' {
            if depth == 0 {
                start = Some(i);
            }
            depth += 1;
        } else if byte == b'}' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                if let Some(s) = start.take() {
                    if let Ok(object) = std::str::from_utf8(&bytes[s..=i]) {
                        objects.push(object.to_string());
                    }
                }
            }
        } else if byte == b']' && depth == 0 {
            break;
        }
        i += 1;
    }
    objects
}

/// Reads a top-level string field of a JSON object (depth-aware).
///
/// Only fields at depth 1 qualify, so nested `"name"` keys inside
/// `dependencies` or `targets` arrays are ignored.
fn top_level_str_field(object: &str, key: &str) -> Option<String> {
    let bytes = object.as_bytes();
    let mut depth = 0_usize;
    let mut i = 0;
    // Each iteration either consumes one structural byte or one full string.
    while i < bytes.len() {
        let byte = bytes[i];
        match byte {
            b'"' => {
                // A string starts here; capture it, then decide key vs value.
                let (text, next) = read_json_string(bytes, i)?;
                i = next;
                if depth == 1 {
                    let mut j = next;
                    while j < bytes.len() && is_json_ws(bytes[j]) {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b':' && text == key {
                        return read_json_string_value(bytes, j + 1);
                    }
                }
            }
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    None
}

/// Reads `"..."` starting at `i` (which must point at the opening quote).
/// Returns the unescaped text and the index just past the closing quote.
fn read_json_string(bytes: &[u8], i: usize) -> Option<(String, usize)> {
    debug_assert_eq!(
        bytes.get(i),
        Some(&b'"'),
        "string reader must start at an opening quote"
    );
    let mut text = String::new();
    let mut j = i + 1;
    while j < bytes.len() {
        let byte = bytes[j];
        if byte == b'\\' && j + 1 < bytes.len() {
            let unescaped = match bytes[j + 1] {
                b'n' => '\n',
                b't' => '\t',
                b'r' => '\r',
                other => char::from_u32(u32::from(other)).unwrap_or(char::REPLACEMENT_CHARACTER),
            };
            text.push(unescaped);
            j += 2;
        } else if byte == b'"' {
            return Some((text, j + 1));
        } else {
            text.push(char::from_u32(u32::from(byte)).unwrap_or(char::REPLACEMENT_CHARACTER));
            j += 1;
        }
    }
    None
}

/// Reads a JSON string value starting at or after `i` (skips whitespace first).
fn read_json_string_value(bytes: &[u8], i: usize) -> Option<String> {
    let mut j = i;
    while j < bytes.len() && is_json_ws(bytes[j]) {
        j += 1;
    }
    if j < bytes.len() && bytes[j] == b'"' {
        read_json_string(bytes, j).map(|(text, _)| text)
    } else {
        None
    }
}

fn is_json_ws(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

fn detect_profile(crate_dir: &Path, lib_rs: &Path) -> CrateProfile {
    let Ok(lib_src) = fs::read_to_string(lib_rs) else {
        return CrateProfile::StdOnly;
    };
    if !has_no_std_attr(&lib_src) {
        return CrateProfile::StdOnly;
    }
    let cargo_toml = fs::read_to_string(crate_dir.join("Cargo.toml")).unwrap_or_default();
    if has_default_std_feature(&cargo_toml) {
        CrateProfile::NoStdWithDefaultStd
    } else {
        CrateProfile::NoStdPure
    }
}

fn has_no_std_attr(lib_src: &str) -> bool {
    lib_src.lines().any(|line| {
        let trimmed = line.trim();
        !trimmed.starts_with("//")
            && (trimmed.contains("#![no_std]")
                || (trimmed.contains("#![cfg_attr(") && trimmed.contains("no_std")))
    })
}

fn has_default_std_feature(cargo_toml: &str) -> bool {
    let mut in_features = false;
    for line in cargo_toml.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_features = trimmed == "[features]";
            continue;
        }
        if in_features
            && let Some(rest) = trimmed.strip_prefix("default")
            && rest.trim_start().starts_with('=')
            && rest.contains("\"std\"")
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::{CrateProfile, has_default_std_feature, has_no_std_attr, parse_metadata_members};

    #[test]
    fn detects_no_std_attributes() {
        assert!(has_no_std_attr("#![no_std]\npub fn ok() {}"));
        assert!(has_no_std_attr(
            "#![cfg_attr(not(feature = \"std\"), no_std)]"
        ));
        assert!(!has_no_std_attr("// #![no_std]\npub fn ok() {}"));
        assert!(!has_no_std_attr("pub fn ok() {}"));
    }

    #[test]
    fn detects_default_std_feature() {
        let with_std = "[package]\nname = \"a\"\n[features]\ndefault = [\"std\"]\nstd = []\n";
        assert!(has_default_std_feature(with_std));

        let without_std = "[package]\nname = \"a\"\n[features]\ndefault = []\nstd = []\n";
        assert!(!has_default_std_feature(without_std));
    }

    #[test]
    fn parses_members_from_metadata_json() {
        let sample = r#"{"packages":[{"name":"orion-reference","manifest_path":"/tmp/crates/reference/Cargo.toml"},{"name":"xtask","manifest_path":"/tmp/crates/xtask/Cargo.toml"}]}"#;
        let members = parse_metadata_members(sample);
        assert_eq!(members.len(), 2, "expected two parsed workspace members");
        assert_eq!(members[0].name, "orion-reference");
        assert_eq!(members[0].profile, CrateProfile::StdOnly);
        assert_eq!(members[1].name, "xtask");
    }

    #[test]
    fn ignores_dependency_entries_that_share_package_names() {
        let sample = concat!(
            r#"{"packages":[{"name":"orion-data","manifest_path":"/tmp/crates/data/Cargo.toml", "#,
            r#""dependencies":[{"name":"spin","req":"=0.9.9"},{"name":"serde","req":"^1"}], "#,
            r#""targets":[{"name":"orion_data","src_path":"/tmp/crates/data/src/lib.rs"}]}]}"#,
        );
        let members = parse_metadata_members(sample);
        assert_eq!(members.len(), 1, "dependency entries must not become members");
        assert_eq!(members[0].name, "orion-data");
        assert!(
            !members.iter().any(|member| member.name == "spin"),
            "registry dependency leaked into workspace members"
        );
    }
}
