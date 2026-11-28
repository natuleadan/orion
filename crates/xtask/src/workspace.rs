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
    for chunk in metadata_json.split("{\"name\":\"").skip(1) {
        let Some((name, rest)) = chunk.split_once('"') else {
            continue;
        };
        let Some(manifest_path) = extract_str_field(rest, "manifest_path") else {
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
            name: name.to_string(),
            crate_dir,
            has_lib,
            profile,
        });
    }
    members.sort_by(|a, b| a.name.cmp(&b.name));
    members
}

fn extract_str_field(json_fragment: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let (_, after) = json_fragment.split_once(&needle)?;
    let (val, _) = after.split_once('"')?;
    Some(val.replace("\\/", "/"))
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
}
