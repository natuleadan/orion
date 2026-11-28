//! Multi-target typecheck gate including `no_std` target verification without a cross-linker.

use std::path::Path;
use std::process::Command;

use crate::workspace::{self, CrateProfile, WorkspaceMember};

const WASM_TARGET: &str = "wasm32-unknown-unknown";
const EMBEDDED_TARGETS: &[&str] = &[
    "riscv32imc-unknown-none-elf",
    "thumbv7em-none-eabihf",
];

pub(crate) fn run(root: &Path) -> bool {
    if !run_host_typecheck(root) {
        return false;
    }

    let members = match workspace::discover_members(root) {
        Ok(m) => m,
        Err(err) => {
            println!("FAIL typecheck: {err}");
            return false;
        }
    };

    let no_std_crates: Vec<&WorkspaceMember> = members
        .iter()
        .filter(|m| m.has_lib && m.profile != CrateProfile::StdOnly)
        .collect();

    if no_std_crates.is_empty() {
        println!("PASS typecheck (0 no_std crates)");
        return true;
    }

    let installed = match workspace::installed_targets(root) {
        Ok(targets) => targets,
        Err(err) => {
            println!("FAIL typecheck: {err}");
            return false;
        }
    };

    if installed.iter().any(|t| t == WASM_TARGET) {
        for member in &no_std_crates {
            if !check_no_std_target(root, member, WASM_TARGET) {
                return false;
            }
        }
    } else {
        println!("  note: target '{WASM_TARGET}' not installed locally; skipping");
    }

    for target in EMBEDDED_TARGETS {
        if installed.iter().any(|t| t == target) {
            for member in &no_std_crates {
                if !check_no_std_target(root, member, target) {
                    return false;
                }
            }
        }
    }

    println!(
        "PASS typecheck ({} no_std crates checked)",
        no_std_crates.len()
    );
    true
}

fn run_host_typecheck(root: &Path) -> bool {
    let out = Command::new("cargo")
        .args(["check", "--workspace", "--all-targets"])
        .current_dir(root)
        .output();

    match out {
        Ok(res) if res.status.success() => true,
        Ok(res) => {
            println!("FAIL typecheck");
            let stdout = String::from_utf8_lossy(&res.stdout);
            let stderr = String::from_utf8_lossy(&res.stderr);
            if !stdout.trim().is_empty() {
                println!("{}", stdout.trim());
            }
            if !stderr.trim().is_empty() {
                println!("{}", stderr.trim());
            }
            false
        }
        Err(err) => {
            println!("FAIL typecheck: {err}");
            false
        }
    }
}

fn check_no_std_target(root: &Path, member: &WorkspaceMember, target: &str) -> bool {
    let mut args = vec!["check", "-p", &member.name, "--lib", "--target", target];
    if member.profile == CrateProfile::NoStdWithDefaultStd {
        args.push("--no-default-features");
    }

    let out = Command::new("cargo")
        .args(&args)
        .current_dir(root)
        .output();

    match out {
        Ok(res) if res.status.success() => true,
        Ok(res) => {
            println!("FAIL typecheck ({} on {target})", member.name);
            let stderr = String::from_utf8_lossy(&res.stderr);
            if !stderr.trim().is_empty() {
                println!("{}", stderr.trim());
            }
            false
        }
        Err(err) => {
            println!("FAIL typecheck ({} on {target}): {err}", member.name);
            false
        }
    }
}
