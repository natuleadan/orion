//! Pluggable retry-decision predicates shared by every retry loop.
//!
//! Each loop keeps its historical failure signal (transport kind,
//! HTTP status, or callback outcome); the predicate only decides
//! whether that signal retries. Explicit policies remain the
//! caller's consent: idempotency gating is an opt-in wrapper, never
//! a silent default.

use alloc::sync::Arc;

use orion_contracts::ErrorKind;

/// Idempotency class of the call being retried, supplied by the
/// caller that knows the method (the predicate layer never parses
/// method tokens itself).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RetryMethodClass {
    /// The method may be replayed safely (`GET`, `PUT`, …).
    Idempotent,
    /// Replaying may duplicate effects (`POST`, `PATCH`, …) unless
    /// an idempotency lease protects the call.
    NonIdempotent,
    /// The caller does not know or does not declare a method.
    Unknown,
}

/// The failure signal one attempt produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RetrySignal {
    /// The attempt failed before any response (transport kind).
    Transport(ErrorKind),
    /// The attempt completed with this HTTP status.
    Status(u16),
}

/// Everything a predicate may inspect for one failed attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryContext {
    /// Failure signal of the attempt.
    pub signal: RetrySignal,
    /// Idempotency class of the call.
    pub method_class: RetryMethodClass,
}

/// Decides whether a failed attempt is retried.
pub trait RetryPredicate: Send + Sync {
    /// Returns `true` when another attempt should be made.
    fn should_retry(&self, context: &RetryContext) -> bool;
}

/// Shared predicate handle used by retry loops.
pub type RetryPredicateFn = Arc<dyn RetryPredicate>;

impl<F> RetryPredicate for F
where
    F: Fn(&RetryContext) -> bool + Send + Sync,
{
    fn should_retry(&self, context: &RetryContext) -> bool {
        self(context)
    }
}

struct IdempotentOnly(RetryPredicateFn);

impl RetryPredicate for IdempotentOnly {
    fn should_retry(&self, context: &RetryContext) -> bool {
        context.method_class == RetryMethodClass::Idempotent && self.0.should_retry(context)
    }
}

/// Predicate for outbound transport failures: retries only
/// `Unavailable` and `Timeout` transport kinds.
#[must_use]
pub fn transport_kinds_predicate() -> RetryPredicateFn {
    Arc::new(|context: &RetryContext| {
        matches!(context.signal, RetrySignal::Transport(ErrorKind::Unavailable | ErrorKind::Timeout))
    })
}

/// Predicate for status-driven loops: retries `408`, `429` and
/// `5xx` responses, never transport failures.
#[must_use]
pub fn server_status_predicate() -> RetryPredicateFn {
    Arc::new(|context: &RetryContext| {
        matches!(context.signal, RetrySignal::Status(status) if status == 408 || status == 429 || status >= 500)
    })
}

/// Predicate for handler-side loops: retries `5xx` error signals
/// only (the historical pipeline signal).
#[must_use]
pub fn server_error_status_predicate() -> RetryPredicateFn {
    Arc::new(|context: &RetryContext| {
        matches!(context.signal, RetrySignal::Status(status) if status >= 500)
    })
}

/// Predicate that retries every failure signal.
#[must_use]
pub fn any_failure_predicate() -> RetryPredicateFn {
    Arc::new(|_context: &RetryContext| true)
}

/// Wraps `inner` so retries happen only for idempotent calls.
#[must_use]
pub fn idempotent_only(inner: RetryPredicateFn) -> RetryPredicateFn {
    Arc::new(IdempotentOnly(inner))
}

/// Classifies a method token (case-insensitive) for retry gating:
/// safe and PUT/DELETE/QUERY methods are idempotent, POST/PATCH
/// are not, and anything else is unknown.
#[must_use]
pub fn method_class_for(method: &str) -> RetryMethodClass {
    if ["GET", "HEAD", "OPTIONS", "TRACE", "QUERY", "PUT", "DELETE"].iter().any(|known| method.eq_ignore_ascii_case(known)) {
        RetryMethodClass::Idempotent
    } else if ["POST", "PATCH"].iter().any(|known| method.eq_ignore_ascii_case(known)) {
        RetryMethodClass::NonIdempotent
    } else {
        RetryMethodClass::Unknown
    }
}
