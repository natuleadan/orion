//! Pure Rust repository automation and validation runner.

#![expect(clippy::print_stdout, reason = "xtask CLI prints gate validation output to stdout")]
#![expect(clippy::print_stderr, reason = "xtask CLI prints diagnostic errors to stderr")]

mod bench_http;
mod commit;
mod extended;
mod gates;
mod hygiene;
mod lint_check;
mod notices;
mod policy;
mod release;
mod typecheck;
mod workspace;

use gates::{Step, run as run_gate};
use notices::NoticesMode;
use release::ReleaseMode;

use std::env;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn repo_root() -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    PathBuf::from(manifest_dir)
        .parent()
        .and_then(|p| p.parent())
        .map_or_else(|| PathBuf::from("."), PathBuf::from)
}

fn bitacora_stamp() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or_else(|_| "unknown".to_owned(), |elapsed| format!("{}s", elapsed.as_secs()))
}

fn append_bitacora(path: &Path, line: &str) {
    let result = OpenOptions::new().create(true).append(true).open(path);
    if let Ok(mut file) = result {
        let _ = file.write_all(line.as_bytes());
    }
}

fn cmd_slow(root: &Path) -> ExitCode {
    let log = env::var_os("XTASK_SLOW_LOG")
        .map_or_else(|| root.join("target/xtask-slow.log"), PathBuf::from);
    if let Some(parent) = log.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(
        &log,
        format!("INICIO {} :: cargo xtask slow\n", bitacora_stamp()),
    );
    let done = Arc::new(AtomicBool::new(false));
    let watch_done = Arc::clone(&done);
    let watch_log = log.clone();
    let watcher = thread::spawn(move || {
        while !watch_done.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_secs(30));
            if watch_done.load(Ordering::Relaxed) {
                break;
            }
            append_bitacora(
                &watch_log,
                &format!("PROGRESO {} :: slow checks still running\n", bitacora_stamp()),
            );
        }
    });
    let ok = extended::slow(root)
        && run_gate(
            "release check",
            &[Step {
                cmd: "cargo",
                args: &["check", "--locked", "--workspace", "--all-targets", "--release"],
                envs: &[],
            }],
            root,
        );
    done.store(true, Ordering::Relaxed);
    let _ = watcher.join();
    let code = i32::from(!ok);
    append_bitacora(&log, &format!("FIN={code} {}\n", bitacora_stamp()));
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn cmd_validate(root: &Path) -> ExitCode {
    let lint_ok = run_gate(
        "lint",
        &[
            Step {
                cmd: "cargo",
                args: &[
                    "clippy",
                    "--locked",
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
                args: &["doc", "--locked", "--workspace", "--no-deps", "--all-features"],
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
                args: &["test", "--locked", "--workspace", "--lib"],
                envs: &[],
            },
            Step {
                cmd: "cargo",
                args: &["test", "--locked", "--workspace", "--doc"],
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
                "registry.global-min-publish-age=\"3 days\"",
                "check",
                "--locked",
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
    if corpus_count < 14 {
        println!("FAIL integration and architecture tests: expected >= 14 corpus dirs, found {corpus_count}");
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
            args: &["test", "--locked", "--workspace", "--test", "*", "--all-features"],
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

fn run_extended(root: &Path, command: &str) -> Option<ExitCode> {
    let ok = match command {
        "coverage" => extended::coverage(root),
        "miri" => extended::miri(root),
        "supply" => extended::supply(root),
        "fuzz" => extended::fuzz(root),
        "mutants" => extended::mutants(root),
        "bench" => extended::bench(root),
        "release-check" => run_gate(
            "release check",
            &[Step {
                cmd: "cargo",
                args: &["check", "--locked", "--workspace", "--all-targets", "--release"],
                envs: &[],
            }],
            root,
        ),
        "bench-http" => bench_http::bench_http(root),
        _ => return None,
    };
    Some(if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE })
}

fn main() -> ExitCode {
    let root = repo_root();
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("validate") => cmd_validate(&root),
        Some("lint-check") => cmd_lint_check(&root),
        Some("profiles") => {
            if gates::run_profiles(&root, &policy::CONSUMER_PROFILES) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Some("hygiene") => {
            if hygiene::check(&root) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Some("commit-check") => commit::run(&root, &args[1..]),
        Some("feature-alone") => {
            if typecheck::check_each_feature_alone(&root) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Some("slow") => cmd_slow(&root),
        Some(cmd @ ("coverage" | "miri" | "supply" | "fuzz" | "mutants" | "bench" | "release-check" | "bench-http")) => {
            match run_extended(&root, cmd) {
                Some(code) => code,
                None => ExitCode::FAILURE,
            }
        }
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
                "Usage: cargo xtask <validate|lint-check|hygiene|profiles|feature-alone|slow|coverage|miri|supply|fuzz|mutants|bench|release-check|bench-http|commit-check|notices [--check]|release [--check|--apply|--notes <path>]>"
            );
            ExitCode::FAILURE
        }
    }
}
