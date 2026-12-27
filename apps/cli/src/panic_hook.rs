//! OOM-safe panic hook for the CLI binary avoiding recursive allocation on panic.

use std::io::Write as _;
use std::sync::atomic::{AtomicU32, Ordering};

const BACKTRACE_HEADROOM_BYTES: usize = 64 * 1024;
static PANIC_EMITTED: AtomicU32 = AtomicU32::new(0);

/// Returns `true` when enough heap headroom exists to safely format a full backtrace.
pub(crate) fn has_backtrace_headroom(bytes: usize) -> bool {
    let mut probe = Vec::<u8>::new();
    probe.try_reserve_exact(bytes).is_ok()
}

/// Installs an OOM-safe panic hook that avoids deadlocking standard backtrace
/// formatting when heap memory is exhausted.
pub(crate) fn install_oom_safe_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if PANIC_EMITTED
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        if has_backtrace_headroom(BACKTRACE_HEADROOM_BYTES) {
            previous(info);
        } else {
            let mut stderr = std::io::stderr().lock();
            let _ = stderr.write_all(b"fatal: panic under low memory; re-run with higher memory limit\n");
        }
    }));
}

#[cfg(test)]
mod tests {
    use super::{BACKTRACE_HEADROOM_BYTES, has_backtrace_headroom};

    #[test]
    fn headroom_probe_succeeds_for_normal_budget() {
        assert!(has_backtrace_headroom(BACKTRACE_HEADROOM_BYTES));
    }
}
