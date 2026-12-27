//! Orion CLI binary entrypoint.

mod panic_hook;

use std::env;
use std::io::{self, Write};
use std::process::ExitCode;

use orion_cli::{default_workspace_snapshot, execute, parse_args};

fn main() -> ExitCode {
    panic_hook::install_oom_safe_panic_hook();
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let refs: Vec<&str> = raw_args.iter().map(String::as_str).collect();
    let (cmd, format) = match parse_args(&refs) {
        Ok(parsed) => parsed,
        Err(err) => {
            let mut stderr = io::stderr().lock();
            let _ = writeln!(stderr, "error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let snapshot = default_workspace_snapshot();
    let mut stdout = io::stdout().lock();
    if let Err(err) = execute(&cmd, format, &snapshot, &mut stdout) {
        let mut stderr = io::stderr().lock();
        let _ = writeln!(stderr, "error: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
