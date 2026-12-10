//! Manifest-parsing helpers shared by the architecture checks.

use std::fs;
use std::path::{Path, PathBuf};

pub(crate) fn parse_dependencies(manifest: &str) -> Vec<(String, bool, String)> {
    let mut deps = Vec::new();
    let mut in_deps = false;
    for raw_line in manifest.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            in_deps = line == "[dependencies]"
                || (line.starts_with("[target.") && line.ends_with(".dependencies]"));
            continue;
        }
        if !in_deps {
            continue;
        }
        if let Some((key, rest)) = line.split_once('=') {
            let dep_name = key.trim().trim_matches('"').to_owned();
            let is_optional = rest.contains("optional = true");
            deps.push((dep_name, is_optional, rest.trim().to_owned()));
        }
    }
    deps
}
pub(crate) fn parse_all_dependency_names(manifest: &str) -> Vec<String> {
    let mut deps = Vec::new();
    let mut in_deps = false;
    for raw_line in manifest.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            in_deps = line == "[dependencies]"
                || line == "[dev-dependencies]"
                || line == "[build-dependencies]"
                || (line.starts_with("[target.") && line.ends_with(".dependencies]"))
                || (line.starts_with("[target.") && line.ends_with("-dependencies]"));
            continue;
        }
        if in_deps && let Some((key, _rest)) = line.split_once('=') {
            deps.push(key.trim().trim_matches('"').to_owned());
        }
    }
    deps
}

pub(crate) fn parse_package_name(manifest: &str) -> Option<String> {
    let mut in_pkg = false;
    for raw_line in manifest.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_pkg = line == "[package]";
            continue;
        }
        if in_pkg
            && let Some((key, val)) = line.split_once('=')
            && key.trim() == "name"
        {
            return Some(val.trim().trim_matches('"').to_owned());
        }
    }
    None
}
pub(crate) fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}
