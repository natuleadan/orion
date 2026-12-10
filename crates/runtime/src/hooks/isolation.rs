//! Panic isolation and per-hook deadline windows for lifecycle dispatch.

use std::panic::{AssertUnwindSafe, catch_unwind};

use orion_contracts::MonotonicClockPort;

use crate::lifecycle::LifecycleHook;

use super::{HookRegistry, SHUTDOWN_HOOKS};

/// Fault class recorded when an isolated observer did not complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "fixed shutdown fault classes")]
pub enum HookFault {
    /// The observer body panicked.
    Panic,
    /// The per-hook deadline expired before the observer ran.
    Timeout,
}

/// One observer failure bound to the hook that produced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookFailure {
    /// Hook being dispatched when the fault occurred.
    pub hook: LifecycleHook,
    /// Fault class observed.
    pub fault: HookFault,
}

/// Observers that ran and faults that were contained during isolated dispatch.
#[derive(Debug, Default)]
pub struct IsolationReport {
    fired: Vec<(&'static str, LifecycleHook)>,
    failures: Vec<HookFailure>,
}

impl IsolationReport {
    /// Returns the identifiers of observers that completed.
    #[must_use]
    pub fn fired(&self) -> &[(&'static str, LifecycleHook)] {
        &self.fired
    }

    /// Returns the contained faults in dispatch order.
    #[must_use]
    pub fn failures(&self) -> &[HookFailure] {
        &self.failures
    }
}

impl HookRegistry {
    /// Emits one hook with a fresh deadline and panic containment per observer.
    #[must_use]
    pub fn emit_isolated(
        &self,
        hook: &LifecycleHook,
        timeout_ms: u64,
        clock: &dyn MonotonicClockPort,
    ) -> IsolationReport {
        let deadline = clock.now_ms().saturating_add(timeout_ms);
        let mut report = IsolationReport::default();
        let mut timed_out = false;
        for (id, subscribed, observer) in &self.observers {
            if !super::same_hook(subscribed, hook) {
                continue;
            }
            if timed_out || (timeout_ms > 0 && clock.now_ms() >= deadline) {
                report.failures.push(HookFailure { hook: hook.clone(), fault: HookFault::Timeout });
                timed_out = true;
                continue;
            }
            let outcome = catch_unwind(AssertUnwindSafe(|| observer(hook.clone())));
            match outcome {
                Ok(()) => report.fired.push((*id, hook.clone())),
                Err(_) => report.failures.push(HookFailure { hook: hook.clone(), fault: HookFault::Panic }),
            }
        }
        report
    }

    /// Emits the full shutdown sequence, isolating every hook independently.
    ///
    /// A timeout or panic in one hook never prevents later hooks, including
    /// [`LifecycleHook::AfterShutdown`], from being dispatched.
    #[must_use]
    pub fn shutdown_isolated(
        &self,
        timeout_ms: u64,
        clock: &dyn MonotonicClockPort,
    ) -> IsolationReport {
        let mut report = IsolationReport::default();
        for hook in SHUTDOWN_HOOKS {
            let part = self.emit_isolated(&hook, timeout_ms, clock);
            report.fired.extend(part.fired);
            report.failures.extend(part.failures);
        }
        report
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::Mutex;

    use orion_contracts::test_util::AtomicClock;

    use super::*;

    #[test]
    fn early_faults_leave_other_destructors_and_after_shutdown_intact() {
        let clock = Arc::new(AtomicClock::new(0));
        let late_clock = Arc::clone(&clock);
        let seen: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        let mut registry = HookRegistry::new();

        let seen_slow = Arc::clone(&seen);
        registry.subscribe("slow-ready", LifecycleHook::BeforeShutdown, move |_| {
            late_clock.advance_ms(50);
            seen_slow.lock().expect("observer lock").push("slow-ready");
        });
        let seen_skipped = Arc::clone(&seen);
        registry.subscribe("skipped-ready", LifecycleHook::BeforeShutdown, move |_| {
            seen_skipped.lock().expect("observer lock").push("skipped-ready");
        });
        let seen_destroy = Arc::clone(&seen);
        registry.subscribe("destroy-ok", LifecycleHook::OnModuleDestroy, move |_| {
            seen_destroy.lock().expect("observer lock").push("destroy-ok");
        });
        registry.subscribe("destroy-panic", LifecycleHook::OnModuleDestroy, |_| {
            panic!("isolated destructor failure");
        });
        let seen_app = Arc::clone(&seen);
        registry.subscribe("app", LifecycleHook::OnAppShutdown, move |_| {
            seen_app.lock().expect("observer lock").push("app");
        });
        let seen_after = Arc::clone(&seen);
        registry.subscribe("after", LifecycleHook::AfterShutdown, move |_| {
            seen_after.lock().expect("observer lock").push("after");
        });

        let report = registry.shutdown_isolated(10, clock.as_ref());
        let ran = seen.lock().expect("test lock").clone();
        assert!(ran.contains(&"slow-ready"), "first observer still runs");
        assert!(!ran.contains(&"skipped-ready"), "expired observer is skipped");
        assert!(ran.contains(&"destroy-ok"), "sibling destructor still runs");
        assert!(ran.contains(&"app"), "app shutdown still runs");
        assert!(ran.contains(&"after"), "after shutdown always runs");
        assert!(report.failures().contains(&HookFailure {
            hook: LifecycleHook::BeforeShutdown,
            fault: HookFault::Timeout,
        }), "timeout must be recorded");
        assert!(report.failures().contains(&HookFailure {
            hook: LifecycleHook::OnModuleDestroy,
            fault: HookFault::Panic,
        }), "panic must be recorded and contained");
        let after_count = report
            .fired()
            .iter()
            .filter(|(_, hook)| *hook == LifecycleHook::AfterShutdown)
            .count();
        assert_eq!(after_count, 1, "after hook fires once");
    }
}
