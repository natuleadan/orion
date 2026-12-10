//! Sovereignty checks: external identity/authorization products
//! connect only through core ports; their brands stay consumer-side.

use std::fs;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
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

#[test]
fn external_auth_providers_stay_out_of_the_core() {
    // Fragments keep this file itself grep-clean while banning full brands.
    let frag = |a: &str, b: &str| format!("{a}{b}");
    let forbidden = [
        frag("open", "fga"),
        frag("zita", "del"),
        frag("ke", "to"),
        frag("pass", "port"),
        frag("hy", "dra"),
        frag("kra", "tos"),
    ];
    let root = workspace_root();
    for container in [root.join("crates"), root.join("apps")] {
        let Ok(entries) = fs::read_dir(&container) else { continue };
        for entry in entries.flatten() {
            let crate_dir = entry.path();
            if !crate_dir.is_dir() || entry.file_name() == "lint-fixture" {
                continue;
            }
            let mut files = Vec::new();
            collect_rs_files(&crate_dir.join("src"), &mut files);
            collect_rs_files(&crate_dir.join("tests"), &mut files);
            let manifest = crate_dir.join("Cargo.toml");
            if manifest.exists() {
                files.push(manifest);
            }
            assert!(
                !files.is_empty(),
                "frontier tripwire scanned zero files under {}",
                crate_dir.display()
            );
            for file in files {
                let src = fs::read_to_string(&file)
                    .unwrap_or_else(|e| panic!("read {}: {e}", file.display()))
                    .to_lowercase();
                for brand in &forbidden {
                    assert!(
                        !src.contains(brand.as_str()),
                        "external provider brand '{brand}' forbidden in {}",
                        file.display()
                    );
                }
            }
        }
    }
}
