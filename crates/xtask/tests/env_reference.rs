//! Closed environment reference check: every direct environment
//! read in product crates must be a registered variable name.
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

/// Operational names derived from the facade `OPERATIONAL_KEYS` (prefix `ORION_`).
const REGISTERED_OPERATIONAL: &[&str] = &[
    "ORION_CORS_ORIGINS",
    "ORION_DISABLED_FEATURES",
    "ORION_LOG_LEVEL",
    "ORION_MAX_CONNECTIONS",
    "ORION_MAX_CONCURRENT_REQUESTS",
    "ORION_RATE_LIMIT_PER_MINUTE",
    "ORION_TRUSTED_PROXIES",
];

/// Direct reads outside the operational layer, registered one by one.
const EXTRA_REGISTERED: &[&str] = &[
    "ORION_ASSET_SIGNING_SECRET",
    "ORION_PQ_SEED",
    "ORION_PROP_SEED",
    "XTASK_SLOW_LOG",
    // Generated consumer-side storage templates (gen ready-resources),
    // not product environment reads: the selector and cloud starting
    // point emitted into consumer projects.
    "BLOB_BACKEND",
    "STORAGE_BUCKET",
    "STORAGE_ENDPOINT",
    // Serverless runtime HTTP polling endpoint read by the serverless loop.
    "ORION_SERVERLESS_RUNTIME_API",
];

fn operational_keys(root: &Path) -> Vec<String> {
    let text = fs::read_to_string(root.join("crates/server/src/config_resolve.rs"))
        .expect("config_resolve.rs reads");
    let start = text.find("const OPERATIONAL_KEYS").expect("operational keys const");
    let rest = &text[start..];
    let end = rest.find("];").expect("operational keys close");
    rest[..end]
        .split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

fn literal_env_reads(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    for needle in ["env::var(\"", "env::var_os(\""] {
        for (offset, _) in text.match_indices(needle) {
            let tail = &text[offset + needle.len()..];
            if let Some(close) = tail.find('"') {
                names.push(tail[..close].to_owned());
            }
        }
    }
    if text.contains("env::vars(") {
        names.push(String::from("<whole-environment iteration>"));
    }
    names
}

#[test]
fn environment_reads_stay_inside_the_closed_reference() {
    let root = workspace_root();

    let derived: BTreeSet<String> = operational_keys(&root)
        .iter()
        .map(|key| format!("ORION_{}", key.to_uppercase()))
        .collect();
    let registered: BTreeSet<String> =
        REGISTERED_OPERATIONAL.iter().map(|name| (*name).to_owned()).collect();
    assert_eq!(derived, registered, "operational reference must mirror OPERATIONAL_KEYS");

    let allowed: BTreeSet<String> = registered
        .into_iter()
        .chain(EXTRA_REGISTERED.iter().map(|name| (*name).to_owned()))
        .collect();

    let mut files = Vec::new();
    for dir_name in ["crates", "apps"] {
        let base_dir = root.join(dir_name);
        if let Ok(entries) = fs::read_dir(&base_dir) {
            for entry in entries.flatten() {
                collect_rs_files(&entry.path().join("src"), &mut files);
            }
        }
    }

    let mut offenders = Vec::new();
    for file in &files {
        let text = fs::read_to_string(file).expect("src reads");
        for name in literal_env_reads(&text) {
            if !allowed.contains(&name) {
                offenders.push(format!("{}: {name}", file.display()));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "unregistered environment reads (register them in the reference first): {}",
        offenders.join(", ")
    );
}
