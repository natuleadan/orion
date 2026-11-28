//! Pure Rust repository automation and validation runner.

#![expect(clippy::print_stdout, reason = "xtask CLI prints gate validation output to stdout")]
#![expect(clippy::print_stderr, reason = "xtask CLI prints diagnostic errors to stderr")]

mod commit;
mod hygiene;
mod lint_check;
mod notices;
mod release;
mod typecheck;
mod workspace;

use notices::NoticesMode;
use release::ReleaseMode;

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// One external command executed as part of a validation gate.
struct Step<'a> {
    cmd: &'a str,
    args: &'a [&'a str],
    envs: &'a [(&'a str, &'a str)],
}

fn repo_root() -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    PathBuf::from(manifest_dir)
        .parent()
        .and_then(|p| p.parent())
        .map_or_else(|| PathBuf::from("."), PathBuf::from)
}

fn run_gate(name: &str, steps: &[Step<'_>], root: &Path) -> bool {
    for step in steps {
        let out = Command::new(step.cmd)
            .args(step.args)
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

fn cmd_validate(root: &Path) -> ExitCode {
    let lint_ok = run_gate(
        "lint",
        &[
            Step {
                cmd: "cargo",
                args: &[
                    "clippy",
                    "--workspace",
                    "--all-targets",
                    "--all-features",
                    "--",
                    "-D",
                    "warnings",
                ],
                envs: &[],
            },
            Step {
                cmd: "cargo",
                args: &["doc", "--workspace", "--no-deps", "--all-features"],
                envs: &[("RUSTDOCFLAGS", "-D warnings")],
            },
        ],
        root,
    ) && match lint_check::check_inner(root) {
        Ok(()) => {
            println!("PASS lint-check");
            true
        }
        Err(err) => {
            println!("FAIL lint-check: {err}");
            false
        }
    };
    let typecheck_ok = typecheck::run(root);
    let unit_ok = run_gate(
        "unit tests",
        &[
            Step {
                cmd: "cargo",
                args: &["test", "--workspace", "--lib"],
                envs: &[],
            },
            Step {
                cmd: "cargo",
                args: &["test", "--workspace", "--doc"],
                envs: &[],
            },
        ],
        root,
    );
    let integration_ok = run_integration_and_corpus_gate(root);
    let cooldown_ok = run_cooldown_gate(root);
    let checks = [
        lint_ok,
        typecheck_ok,
        unit_ok,
        integration_ok,
        cooldown_ok,
        hygiene::check(root),
        notices::run(root, NoticesMode::Check),
        release::run(root, ReleaseMode::Check, None),
    ];

    let passed = checks.iter().filter(|ok| **ok).count();
    let failed = checks.len() - passed;
    println!("TOTAL PASS={passed} FAIL={failed}");
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run_cooldown_gate(root: &Path) -> bool {
    let dep_path = root.join(".github/dependabot.yml");
    let dep_ok = std::fs::read_to_string(&dep_path)
        .is_ok_and(|s| s.contains("default-days: 3"));
    if !dep_ok {
        println!("FAIL cooldown: .github/dependabot.yml missing 'default-days: 3'");
        return false;
    }
    run_gate(
        "cooldown",
        &[Step {
            cmd: "cargo",
            args: &[
                "--config",
                "resolver.min-publish-age=\"3 days\"",
                "check",
                "--workspace",
            ],
            envs: &[],
        }],
        root,
    )
}

fn run_integration_and_corpus_gate(root: &Path) -> bool {
    let Ok(members) = workspace::discover_members(root) else {
        println!("FAIL integration and architecture tests: workspace discovery failed");
        return false;
    };
    let corpus_count = workspace::discover_corpus_dirs(&members).len();
    if corpus_count < 11 {
        println!("FAIL integration and architecture tests: expected >= 11 corpus dirs, found {corpus_count}");
        return false;
    }
    let lint_still_ok = lint_check::check_inner(root).is_ok();
    if !lint_still_ok {
        println!("FAIL integration and architecture tests: lint-check verification failed");
        return false;
    }
    let passed = run_gate(
        "integration and architecture tests",
        &[Step {
            cmd: "cargo",
            args: &["test", "--workspace", "--test", "*", "--all-features"],
            envs: &[],
        }],
        root,
    );
    if passed {
        println!("  corpus directories discovered: {corpus_count}");
    }
    passed
}

fn cmd_lint_check(root: &Path) -> ExitCode {
    lint_check::run(root)
}

fn main() -> ExitCode {
    let root = repo_root();
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("validate") => cmd_validate(&root),
        Some("lint-check") => cmd_lint_check(&root),
        Some("hygiene") => {
            if hygiene::check(&root) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Some("commit-check") => commit::run(&root, &args[1..]),
        Some("notices") => {
            let mode = if args.iter().any(|a| a == "--check") {
                NoticesMode::Check
            } else {
                NoticesMode::Write
            };
            if notices::run(&root, mode) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Some("release") => {
            let mode = if args.iter().any(|a| a == "--apply") {
                ReleaseMode::Apply
            } else if args.iter().any(|a| a == "--check") {
                ReleaseMode::Check
            } else {
                ReleaseMode::Status
            };
            let notes_path = args
                .windows(2)
                .find(|w| w[0] == "--notes")
                .map(|w| PathBuf::from(&w[1]));
            if release::run(&root, mode, notes_path.as_deref()) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        _ => {
            eprintln!(
                "Usage: cargo xtask <validate|lint-check|commit-check|notices [--check]|release [--check|--apply|--notes <path>]>"
            );
            ExitCode::FAILURE
        }
    }
}
