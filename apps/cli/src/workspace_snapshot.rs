//! Derives a live inspection snapshot from Cargo workspace manifests.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use crate::{CommandFailure, InspectionSnapshot, ModuleNode, default_workspace_snapshot};

const MAX_MANIFEST_BYTES: usize = 65_536;
const MAX_MANIFEST_BYTES_U64: u64 = 65_536;

fn read_bounded(path: &Path) -> Result<String, CommandFailure> {
    let mut bytes = Vec::new();
    fs::File::open(path)?.take(MAX_MANIFEST_BYTES_U64).read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_MANIFEST_BYTES)]).into_owned())
}

fn strip_comment(line: &str) -> &str {
    line.split('#').next().unwrap_or_default()
}

fn section_of(line: &str) -> Option<&str> {
    strip_comment(line).trim().strip_prefix('[')?.split_once(']').map(|(name, _)| name.trim())
}

fn quoted_value(line: &str) -> Option<&str> {
    let (_, rest) = strip_comment(line).split_once('=')?;
    let value = rest.trim();
    value.strip_prefix('"')?.split_once('"').map(|(inner, _)| inner)
}

fn normalize(path: &Path) -> String {
    let mut parts: Vec<String> = Vec::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                parts.pop();
            }
            Component::Normal(segment) => parts.push(segment.to_string_lossy().into_owned()),
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
        }
    }
    parts.join("/")
}

fn collect_members(body: &str, members: &mut Vec<String>) -> bool {
    let (fragment, closed) = match body.find(']') {
        Some(end) => (&body[..end], true),
        None => (body, false),
    };
    for token in fragment.split(',') {
        let member = token.trim().trim_matches('"').trim();
        if !member.is_empty() {
            members.push(member.to_owned());
        }
    }
    closed
}

fn parse_members(text: &str) -> Vec<String> {
    let mut in_workspace = false;
    let mut in_members = false;
    let mut members = Vec::new();
    for line in text.lines() {
        if let Some(section) = section_of(line) {
            in_workspace = section == "workspace";
            in_members = false;
            continue;
        }
        let clean = strip_comment(line).trim();
        if clean.is_empty() {
            continue;
        }
        if in_members {
            in_members = !collect_members(clean, &mut members);
        } else if in_workspace
            && clean.starts_with("members")
            && let Some(start) = clean.find('[')
        {
            in_members = !collect_members(&clean[start + 1..], &mut members);
        }
    }
    members
}

fn dependency_path(line: &str) -> Option<&str> {
    let (_, rhs) = line.split_once('=')?;
    let table = rhs.trim_start().strip_prefix('{').unwrap_or(rhs);
    for entry in table.split(',') {
        let Some((key, value)) = entry.split_once('=') else {
            continue;
        };
        if key.trim().trim_matches('"') == "path" {
            let value = value.trim();
            return value.strip_prefix('"')?.split_once('"').map(|(inner, _)| inner);
        }
    }
    None
}

fn parse_member(text: &str) -> Option<(String, Vec<String>)> {
    let mut section = String::new();
    let mut name = None;
    let mut paths: Vec<String> = Vec::new();
    for line in text.lines() {
        let clean = strip_comment(line).trim();
        if let Some(found) = section_of(line) {
            found.clone_into(&mut section);
            continue;
        }
        if clean.is_empty() {
            continue;
        }
        if section == "package" && name.is_none() {
            if clean.starts_with("name") && let Some(value) = quoted_value(line) {
                name = Some(value.to_owned());
            }
        } else if section.starts_with("dependencies")
            && let Some(value) = dependency_path(clean)
            && !paths.iter().any(|known| known == value)
        {
            paths.push(value.to_owned());
        }
    }
    name.map(|name| (name, paths))
}

/// Builds an [`InspectionSnapshot`] reflecting the live workspace at `root`.
///
/// Module names and dependency edges both use each member's `[package].name`,
/// resolved through declared `path` dependencies without prefix assumptions.
/// Returns empty `modules` when the manifest has no `[workspace]` members;
/// callers should fall back to [`default_workspace_snapshot`] in that case.
///
/// # Errors
///
/// Returns [`CommandFailure::Io`] when the root manifest cannot be read.
pub fn workspace_snapshot(root: &Path) -> Result<InspectionSnapshot, CommandFailure> {
    let mut snapshot = default_workspace_snapshot();
    let members = parse_members(&read_bounded(&root.join("Cargo.toml"))?);
    let mut declared: Vec<(PathBuf, String, Vec<String>)> = Vec::new();
    let mut path_to_name: BTreeMap<String, String> = BTreeMap::new();
    for member in &members {
        let dir = root.join(member);
        let Ok(text) = read_bounded(&dir.join("Cargo.toml")) else {
            continue;
        };
        let Some((name, paths)) = parse_member(&text) else {
            continue;
        };
        path_to_name.insert(normalize(&dir), name.clone());
        declared.push((dir, name, paths));
    }
    let mut modules: Vec<ModuleNode> = Vec::new();
    for (dir, name, paths) in declared {
        let mut deps: Vec<String> = Vec::new();
        for path in paths {
            let target = normalize(&dir.join(path));
            if let Some(dep_name) = path_to_name.get(&target)
                && dep_name != &name
                && !deps.contains(dep_name)
            {
                deps.push(dep_name.clone());
            }
        }
        modules.push(ModuleNode { name, deps });
    }
    modules.sort_by(|left, right| left.name.cmp(&right.name));
    snapshot.modules = modules;
    Ok(snapshot)
}
