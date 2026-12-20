//! Panic isolation and per-hook deadline windows for lifecycle dispatch.

use std::panic::{AssertUnwindSafe, catch_unwind};

use orion_contracts::MonotonicClockPort;

use crate::lifecycle::LifecycleEvent;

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
    pub hook: LifecycleEvent,
    /// Fault class observed.
    pub fault: HookFault,
}

/// Observers that ran and faults that were contained during isolated dispatch.
#[derive(Debug, Clone, Default)]
pub struct IsolationReport {
    fired: Vec<(&'static str, LifecycleEvent)>,
    failures: Vec<HookFailure>,
}

impl IsolationReport {
    /// Returns the identifiers of observers that completed.
    #[must_use]
    pub fn fired(&self) -> &[(&'static str, LifecycleEvent)] {
        &self.fired
    }

    /// Returns the contained faults in dispatch order.
    #[must_use]
    pub fn failures(&self) -> &[HookFailure] {
        &self.failures
    }
}

/// Monotonic clock over `std::time::Instant` for isolated dispatch deadlines.
#[derive(Debug, Clone, Copy)]
pub struct SystemClock {
    origin: std::time::Instant,
}

impl SystemClock {
    /// Creates a clock starting at the current instant.
    #[must_use]
    pub fn new() -> Self {
        Self { origin: std::time::Instant::now() }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonotonicClockPort for SystemClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

impl HookRegistry {
    /// Emits one hook with a fresh deadline and panic containment per observer.
    #[must_use]
    pub fn emit_isolated(
        &self,
        hook: &LifecycleEvent,
        timeout_ms: u64,
        clock: &dyn MonotonicClockPort,
    ) -> IsolationReport {
        self.emit_event_isolated(&super::HookEvent::new(hook.clone()), timeout_ms, clock)
    }

    /// Emits one [`super::HookEvent`] with deadline and panic containment per observer.
    #[must_use]
    pub fn emit_event_isolated(
        &self,
        event: &super::HookEvent,
        timeout_ms: u64,
        clock: &dyn MonotonicClockPort,
    ) -> IsolationReport {
        let hook = event.hook();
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
        for (id, subscribed, observer) in &self.event_observers {
            if !super::same_hook(subscribed, hook) {
                continue;
            }
            if timed_out || (timeout_ms > 0 && clock.now_ms() >= deadline) {
                report.failures.push(HookFailure { hook: hook.clone(), fault: HookFault::Timeout });
                timed_out = true;
                continue;
            }
            let outcome = catch_unwind(AssertUnwindSafe(|| observer(event)));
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
    /// [`LifecycleEvent::ShutdownComplete`], from being dispatched.
    #[must_use]
    pub fn shutdown_isolated(
        &self,
        timeout_ms: u64,
        clock: &dyn MonotonicClockPort,
    ) -> IsolationReport {
        self.shutdown_isolated_inner(timeout_ms, clock, None)
    }

    /// Emits the full shutdown sequence like [`Self::shutdown_isolated`],
    /// attaching `error_code` (when present) to the `ShutdownComplete`
    /// event so observers can see the terminal failure code exactly
    /// once.
    #[must_use]
    pub fn shutdown_isolated_with_error(
        &self,
        timeout_ms: u64,
        clock: &dyn MonotonicClockPort,
        error_code: Option<&str>,
    ) -> IsolationReport {
        self.shutdown_isolated_inner(timeout_ms, clock, error_code)
    }

    fn shutdown_isolated_inner(
        &self,
        timeout_ms: u64,
        clock: &dyn MonotonicClockPort,
        error_code: Option<&str>,
    ) -> IsolationReport {
        let mut report = IsolationReport::default();
        for hook in SHUTDOWN_HOOKS {
            if hook == LifecycleEvent::PreShutdown
                && self.pre_shutdown_emitted.swap(true, core::sync::atomic::Ordering::Relaxed)
            {
                continue;
            }
            let code_once = error_code.filter(|_| {
                !(hook == LifecycleEvent::ShutdownComplete && self.shutdown_complete_error_emitted.swap(true, core::sync::atomic::Ordering::Relaxed))
            });
            let part = if hook == LifecycleEvent::ShutdownComplete
                && let Some(code) = code_once
            {
                let event = super::HookEvent::new(hook).with_error_code(code);
                self.emit_event_isolated(&event, timeout_ms, clock)
            } else {
                self.emit_isolated(&hook, timeout_ms, clock)
            };
            report.fired.extend(part.fired);
            report.failures.extend(part.failures);
        }
        self.merge_into_last_shutdown_report(report.clone());
        report
    }

    /// Merges one isolated emission report into the stored shutdown report.
    pub(crate) fn merge_into_last_shutdown_report(&self, part: IsolationReport) {
        if let Ok(mut slot) = self.last_shutdown_report.lock() {
            match slot.as_mut() {
                Some(stored) => {
                    stored.fired.extend(part.fired);
                    stored.failures.extend(part.failures);
                }
                None => *slot = Some(part),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::Mutex;

    use orion_contracts::test_util::AtomicClock;

    use super::*;

    #[test]
    fn shutdown_error_code_attaches_once_to_shutdown_complete() {
        let clock = Arc::new(AtomicClock::new(0));
        let codes: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let mut registry = HookRegistry::new();
        let seen = Arc::clone(&codes);
        registry.subscribe_event("after", LifecycleEvent::ShutdownComplete, move |event: &crate::hooks::HookEvent| {
            seen.lock().expect("lock").push(event.error_code().map(String::from));
        });
        let registry = Arc::new(registry);
        let _ = registry.shutdown_isolated_with_error(10, clock.as_ref(), Some("APP_BOOM"));
        let _ = registry.shutdown_isolated_with_error(10, clock.as_ref(), Some("APP_BOOM_AGAIN"));
        let codes = codes.lock().expect("lock").clone();
        assert_eq!(codes, vec![Some(String::from("APP_BOOM")), None], "error code attaches exactly once");
    }

    #[test]
    fn early_faults_leave_other_destructors_and_shutdown_complete_intact() {
        let clock = Arc::new(AtomicClock::new(0));
        let late_clock = Arc::clone(&clock);
        let seen: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        let mut registry = HookRegistry::new();

        let seen_slow = Arc::clone(&seen);
        registry.subscribe("slow-ready", LifecycleEvent::PreShutdown, move |_| {
            late_clock.advance_ms(50);
            seen_slow.lock().expect("observer lock").push("slow-ready");
        });
        let seen_skipped = Arc::clone(&seen);
        registry.subscribe("skipped-ready", LifecycleEvent::PreShutdown, move |_| {
            seen_skipped.lock().expect("observer lock").push("skipped-ready");
        });
        let seen_destroy = Arc::clone(&seen);
        registry.subscribe("destroy-ok", LifecycleEvent::ModuleTeardown, move |_| {
            seen_destroy.lock().expect("observer lock").push("destroy-ok");
        });
        registry.subscribe("destroy-panic", LifecycleEvent::ModuleTeardown, |_| {
            panic!("isolated destructor failure");
        });
        let seen_app = Arc::clone(&seen);
        registry.subscribe("app", LifecycleEvent::ApplicationStopped, move |_| {
            seen_app.lock().expect("observer lock").push("app");
        });
        let seen_after = Arc::clone(&seen);
        registry.subscribe("after", LifecycleEvent::ShutdownComplete, move |_| {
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
            hook: LifecycleEvent::PreShutdown,
            fault: HookFault::Timeout,
        }), "timeout must be recorded");
        assert!(report.failures().contains(&HookFailure {
            hook: LifecycleEvent::ModuleTeardown,
            fault: HookFault::Panic,
        }), "panic must be recorded and contained");
        let after_count = report
            .fired()
            .iter()
            .filter(|(_, hook)| *hook == LifecycleEvent::ShutdownComplete)
            .count();
        assert_eq!(after_count, 1, "after hook fires once");
    }

    #[test]
    fn pre_ready_hooks_are_the_startup_prefix_without_ready() {
        use crate::hooks::{PRE_READY_STARTUP_HOOKS, STARTUP_HOOKS};
        assert_eq!(PRE_READY_STARTUP_HOOKS.len(), 4, "four pre-ready startup hooks");
        assert_eq!(
            &PRE_READY_STARTUP_HOOKS[..],
            &STARTUP_HOOKS[..4],
            "pre-ready sequence is the startup prefix"
        );
        assert!(
            !PRE_READY_STARTUP_HOOKS.contains(&LifecycleEvent::ListenerReady),
            "pre-ready sequence excludes server-ready"
        );
    }

    #[test]
    fn system_clock_never_goes_backwards() {
        let clock = SystemClock::new();
        let first = clock.now_ms();
        let second = clock.now_ms();
        assert!(second >= first, "monotonic reads do not decrease: {first} -> {second}");
    }

    #[test]
    fn listener_ready_and_pre_shutdown_emit_once_across_entry_points() {
        let mut registry = HookRegistry::new();
        let ready_count = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let seen_ready = Arc::clone(&ready_count);
        registry.subscribe("ready", LifecycleEvent::ListenerReady, move |_| {
            seen_ready.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        });
        let before_count = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let seen_before = Arc::clone(&before_count);
        registry.subscribe("before", LifecycleEvent::PreShutdown, move |_| {
            seen_before.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        });

        assert!(registry.emit_listener_ready_once(), "first ready emission fires");
        assert!(!registry.emit_listener_ready_once(), "second ready emission is suppressed");
        registry.startup();
        assert_eq!(ready_count.load(std::sync::atomic::Ordering::Relaxed), 1, "startup does not re-emit ready");

        assert!(registry.emit_pre_shutdown_once(), "first before-shutdown emission fires");
        assert!(!registry.emit_pre_shutdown_once(), "second before-shutdown emission is suppressed");
        registry.shutdown();
        assert_eq!(
            before_count.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "shutdown sequence does not re-emit before-shutdown"
        );
    }

    #[test]
    fn once_emissions_contain_observer_panics_and_record_them() {
        let mut registry = HookRegistry::new();
        registry.subscribe("ready-panic", LifecycleEvent::ListenerReady, |_| {
            panic!("ready observer failed");
        });
        registry.subscribe("before-panic", LifecycleEvent::PreShutdown, |_| {
            panic!("before-shutdown observer failed");
        });
        assert!(registry.emit_listener_ready_once(), "ready emission claimed despite panic");
        assert!(registry.emit_pre_shutdown_once(), "before-shutdown emission claimed despite panic");
        let report = registry.last_shutdown_report().expect("faults recorded");
        assert!(report.failures().contains(&HookFailure {
            hook: LifecycleEvent::ListenerReady,
            fault: HookFault::Panic,
        }), "ready panic contained and recorded");
        assert!(report.failures().contains(&HookFailure {
            hook: LifecycleEvent::PreShutdown,
            fault: HookFault::Panic,
        }), "before-shutdown panic contained and recorded");
    }

    #[test]
    fn isolated_shutdown_stores_its_report_and_reads_the_configured_timeout() {
        let mut registry = HookRegistry::new();
        registry.set_shutdown_timeout_ms(25);
        assert_eq!(registry.shutdown_timeout_ms(), 25, "configured timeout reads back");
        registry.subscribe("destroy-panic", LifecycleEvent::ModuleTeardown, |_| {
            panic!("destroy observer failed");
        });
        let report = registry.shutdown_isolated(registry.shutdown_timeout_ms(), &SystemClock::new());
        assert!(report.failures().contains(&HookFailure {
            hook: LifecycleEvent::ModuleTeardown,
            fault: HookFault::Panic,
        }), "panic is contained in the returned report");
        let stored = registry.last_shutdown_report().expect("report stored");
        assert_eq!(stored.failures(), report.failures(), "stored report matches the returned one");
    }
}
