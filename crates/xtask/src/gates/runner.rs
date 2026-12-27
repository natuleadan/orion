//! Gate execution engine shared by validation and profile checks.

use std::path::Path;
use std::process::Command;

/// One external command executed as part of a validation gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Step<'a> {
    /// Executable name.
    pub(crate) cmd: &'a str,
    /// Command arguments.
    pub(crate) args: &'a [&'a str],
    /// Environment overrides.
    pub(crate) envs: &'a [(&'a str, &'a str)],
}

/// Runs every step in order, emitting one `PASS`/`FAIL` line for the gate.
pub(crate) fn run(name: &str, steps: &[Step<'_>], root: &Path) -> bool {
    for step in steps {
        let out = Command::new(step.cmd)
            .args(step.args)
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .envs(step.envs.iter().copied())
            .current_dir(root)
            .output();
        match out {
            Ok(res) if res.status.success() => {}
            Ok(res) => {
                println!("FAIL {name}");
                let stderr = String::from_utf8_lossy(&res.stderr);
                let stdout = String::from_utf8_lossy(&res.stdout);
                if !stdout.trim().is_empty() {
                    println!("{}", stdout.trim());
                }
                if !stderr.trim().is_empty() {
                    println!("{}", stderr.trim());
                }
                return false;
            }
            Err(err) => {
                println!("FAIL {name}: {err}");
                return false;
            }
        }
    }
    println!("PASS {name}");
    true
}
