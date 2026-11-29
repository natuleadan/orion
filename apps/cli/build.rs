//! Build-time metadata injection for the Orion CLI.
//!
//! Emits the Rust release, the short Git revision, and the enabled Cargo features
//! so `orion version` reports verifiable build metadata without runtime process spawn.

fn main() {
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    println!("cargo:rerun-if-env-changed=RUSTC");
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_CLI");
    let compiler = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
    let rustc = std::process::Command::new(compiler)
        .arg("-Vv")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix("release:").map(|value| value.trim().to_owned()))
        })
        .unwrap_or_else(|| "unknown".to_owned());
    println!("cargo:rustc-env=ORION_RUSTC_VERSION={rustc}");

    let sha = std::process::Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "unknown".to_owned());
    println!("cargo:rustc-env=ORION_GIT_SHA={sha}");

    let mut features = Vec::new();
    for (key, _) in std::env::vars() {
        if let Some(name) = key.strip_prefix("CARGO_FEATURE_") {
            features.push(name.to_ascii_lowercase());
        }
    }
    features.sort_unstable();
    println!("cargo:rustc-env=ORION_FEATURES={}", features.join(","));
}
