//! Orion CLI binary entrypoint.

mod panic_hook;

use std::env;
use std::path::Path;
use std::io::{self, Write};
use std::process::ExitCode;

use orion_cli::{CommandFailure, default_workspace_snapshot, execute, parse_args, workspace_snapshot};

const EXIT_USAGE: u8 = 2;
const EXIT_IO: u8 = 3;

fn classify_write_error(err: &io::Error) -> ExitCode {
    if err.kind() == io::ErrorKind::BrokenPipe {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_IO)
    }
}

fn run_with_writers<W1: Write, W2: Write>(
    args: &[&str],
    stdout: &mut W1,
    stderr: &mut W2,
) -> ExitCode {
    let (cmd, format) = match parse_args(args) {
        Ok(parsed) => parsed,
        Err(err) => {
            let _ = writeln!(stderr, "error: {err}");
            let _ = stderr.flush();
            return ExitCode::from(EXIT_USAGE);
        }
    };

    let snapshot = workspace_snapshot(Path::new("."))
        .ok()
        .filter(|derived| !derived.modules.is_empty())
        .unwrap_or_else(default_workspace_snapshot);
    match execute(&cmd, format, &snapshot, stdout) {
        Ok(()) => match stdout.flush() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                let code = classify_write_error(&err);
                if code != ExitCode::SUCCESS {
                    let _ = writeln!(stderr, "error: stdout flush failed: {err}");
                    let _ = stderr.flush();
                }
                code
            }
        },
        Err(CommandFailure::Io(err)) => {
            let code = classify_write_error(&err);
            if code != ExitCode::SUCCESS {
                let _ = writeln!(stderr, "error: {err}");
                let _ = stderr.flush();
            }
            code
        }
        Err(err) => {
            let _ = writeln!(stderr, "error: {err}");
            let _ = stderr.flush();
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    panic_hook::install_oom_safe_panic_hook();
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let refs: Vec<&str> = raw_args.iter().map(String::as_str).collect();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run_with_writers(&refs, &mut stdout, &mut stderr)
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};
    use std::process::ExitCode;

    use super::{EXIT_IO, EXIT_USAGE, run_with_writers};

    struct FailingWriter(io::ErrorKind);
    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(self.0, "simulated write error"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(self.0, "simulated flush error"))
        }
    }

    #[test]
    fn broken_pipe_exits_cleanly_while_disk_full_and_usage_return_distinct_codes() {
        let mut stderr = Vec::new();
        let mut pipe = FailingWriter(io::ErrorKind::BrokenPipe);
        assert_eq!(run_with_writers(&["version"], &mut pipe, &mut stderr), ExitCode::SUCCESS);

        let mut disk_full = FailingWriter(io::ErrorKind::WriteZero);
        assert_eq!(
            run_with_writers(&["version"], &mut disk_full, &mut stderr),
            ExitCode::from(EXIT_IO)
        );

        let mut out = Vec::new();
        assert_eq!(
            run_with_writers(&["--unknown-flag"], &mut out, &mut stderr),
            ExitCode::from(EXIT_USAGE)
        );
    }
}
