//! Typed boolean guard combinators (`AllGuard`, `AnyGuard`, `ExceptGuard`).

use std::sync::Arc;

use orion_contracts::{DomainError, ErrorKind};

use super::RouteGuard;

/// Whether an [`ExceptGuard`] applies or bypasses its inner guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GuardExemption {
    /// Enforce the inner guard.
    Apply,
    /// Skip the inner guard for this request.
    Bypass,
}

/// Fail-closed short-circuit AND combinator over a list of [`RouteGuard`]s.
pub struct AllGuard {
    guards: Vec<Arc<dyn RouteGuard>>,
}

impl std::fmt::Debug for AllGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AllGuard").field("count", &self.guards.len()).finish()
    }
}

impl AllGuard {
    /// Creates an `AllGuard`; an empty list fails closed.
    #[must_use]
    pub const fn new(guards: Vec<Arc<dyn RouteGuard>>) -> Self {
        Self { guards }
    }
}

impl RouteGuard for AllGuard {
    fn authorize(&self, subject: Option<&str>, permission: &str) -> Result<(), DomainError> {
        if self.guards.is_empty() {
            return Err(DomainError::new(
                ErrorKind::Forbidden,
                "EMPTY_GUARD_COMBINATOR",
                "guard combinator has no guards",
            ));
        }
        for guard in &self.guards {
            guard.authorize(subject, permission)?;
        }
        Ok(())
    }
}

/// Fail-closed short-circuit OR combinator over a list of [`RouteGuard`]s.
pub struct AnyGuard {
    guards: Vec<Arc<dyn RouteGuard>>,
}

impl std::fmt::Debug for AnyGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyGuard").field("count", &self.guards.len()).finish()
    }
}

impl AnyGuard {
    /// Creates an `AnyGuard`; an empty list fails closed.
    #[must_use]
    pub const fn new(guards: Vec<Arc<dyn RouteGuard>>) -> Self {
        Self { guards }
    }
}

impl RouteGuard for AnyGuard {
    fn authorize(&self, subject: Option<&str>, permission: &str) -> Result<(), DomainError> {
        let mut last_err = DomainError::new(
            ErrorKind::Forbidden,
            "EMPTY_GUARD_COMBINATOR",
            "guard combinator has no guards",
        );
        for guard in &self.guards {
            match guard.authorize(subject, permission) {
                Ok(()) => return Ok(()),
                Err(err) => last_err = err,
            }
        }
        Err(last_err)
    }
}

/// Predicate wrapper that selectively bypasses an inner [`RouteGuard`].
pub struct ExceptGuard<P>
where
    P: Fn(Option<&str>, &str) -> GuardExemption + Send + Sync,
{
    inner: Arc<dyn RouteGuard>,
    predicate: P,
}

impl<P> std::fmt::Debug for ExceptGuard<P>
where
    P: Fn(Option<&str>, &str) -> GuardExemption + Send + Sync,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExceptGuard").finish_non_exhaustive()
    }
}

impl<P> ExceptGuard<P>
where
    P: Fn(Option<&str>, &str) -> GuardExemption + Send + Sync,
{
    /// Wraps `inner`, skipping it whenever `predicate` returns [`GuardExemption::Bypass`].
    #[must_use]
    pub fn new(inner: Arc<dyn RouteGuard>, predicate: P) -> Self {
        Self { inner, predicate }
    }
}

impl<P> RouteGuard for ExceptGuard<P>
where
    P: Fn(Option<&str>, &str) -> GuardExemption + Send + Sync,
{
    fn authorize(&self, subject: Option<&str>, permission: &str) -> Result<(), DomainError> {
        match (self.predicate)(subject, permission) {
            GuardExemption::Bypass => Ok(()),
            GuardExemption::Apply => self.inner.authorize(subject, permission),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AllGuard, AnyGuard, ExceptGuard, GuardExemption};
    use crate::pipeline::RouteGuard;
    use orion_contracts::{DomainError, ErrorKind};
    use std::sync::Arc;

    struct AllowGuard;
    impl RouteGuard for AllowGuard {
        fn authorize(&self, _s: Option<&str>, _p: &str) -> Result<(), DomainError> { Ok(()) }
    }

    struct DenyGuard;
    impl RouteGuard for DenyGuard {
        fn authorize(&self, _s: Option<&str>, _p: &str) -> Result<(), DomainError> {
            Err(DomainError::new(ErrorKind::Forbidden, "DENIED", "denied"))
        }
    }

    #[test]
    fn guard_combinators_enforce_fail_closed_boolean_semantics() {
        assert!(AllGuard::new(Vec::new()).authorize(None, "op").is_err());
        assert!(AnyGuard::new(Vec::new()).authorize(None, "op").is_err());
        assert!(AllGuard::new(vec![Arc::new(AllowGuard), Arc::new(DenyGuard)]).authorize(None, "op").is_err());
        assert!(AllGuard::new(vec![Arc::new(AllowGuard), Arc::new(AllowGuard)]).authorize(None, "op").is_ok());
        assert!(AnyGuard::new(vec![Arc::new(DenyGuard), Arc::new(AllowGuard)]).authorize(None, "op").is_ok());
        let except = ExceptGuard::new(Arc::new(DenyGuard), |_s, p| {
            if p == "GET /healthz" { GuardExemption::Bypass } else { GuardExemption::Apply }
        });
        assert!(except.authorize(None, "GET /healthz").is_ok());
        assert!(except.authorize(None, "POST /admin").is_err());
    }
}
