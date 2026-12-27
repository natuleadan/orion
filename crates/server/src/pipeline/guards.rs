//! Named route-guard resolution for the authorization stage.

use std::sync::Arc;

use orion_contracts::{CallContext, DomainError, ErrorKind};

use crate::route_policies::RoutePolicy;

use super::Pipeline;
use orion_runtime::{GuardRef, HookRegistry, LifecycleEvent};

struct ClosureGuard<F>
where
    F: Fn(Option<&str>, &str) -> Result<(), DomainError> + Send + Sync,
{
    guard: F,
}

impl<F> RouteGuard for ClosureGuard<F>
where
    F: Fn(Option<&str>, &str) -> Result<(), DomainError> + Send + Sync,
{
    fn authorize(&self, subject: Option<&str>, permission: &str) -> Result<(), DomainError> {
        (self.guard)(subject, permission)
    }
}

impl Pipeline {
    /// Runs the route's named guards in declaration order.
    ///
    /// An unregistered name fails closed; a denial keeps the guard's
    /// kind and code, names the denying guard, and drops the guard's
    /// own message text so subject data cannot leak through it.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Internal`] for unregistered guards, or the
    /// denying guard's error with its name prefixed.
    pub(super) fn check_named_guards(
        &self,
        ctx: &CallContext,
        route: Option<(&str, &RoutePolicy)>,
        subject: Option<&str>,
        operation: &str,
    ) -> Result<(), DomainError> {
        let Some((_, policy)) = route else {
            return Ok(());
        };
        for name in policy.guards {
            let Some(guard) = self.participant_named_guard(name) else {
                return Err(DomainError::with_owned_message(
                    ErrorKind::Internal,
                    "GUARD_NOT_REGISTERED",
                    format!("route guard is not registered: {name}"),
                ));
            };
            let guard_outcome = match super::panic_guard::catch_sync("guard-hook", self.panic_sink(), || {
                guard.authorize_ctx(ctx, subject, operation)
            }) {
                Ok(result) => result,
                Err(panic_error) => Err(panic_error),
            };
            if let Err(error) = guard_outcome {
                if error.kind() == ErrorKind::Forbidden {
                    self.emit_access_refused(name);
                }
                let message = format!("guard {name} refused this route");
                return Err(DomainError::with_owned_message(
                    error.kind(),
                    error.code(),
                    message,
                ));
            }
        }
        Ok(())
    }
}

/// Authorization hook used by stage 4.
///
/// Guards receive the immutable call context (tenant, correlation,
/// cancellation, consistency, projection role) alongside subject
/// and operation via [`RouteGuard::authorize_ctx`]; the plain
/// `authorize` remains for subject-only guards and is the default
/// delegation target.
pub trait RouteGuard: Send + Sync {
    /// Checks `permission` for an optional authenticated subject.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Forbidden`) when the subject lacks permission.
    fn authorize(&self, subject: Option<&str>, permission: &str) -> Result<(), DomainError>;

    /// Checks `permission` with the full call context available.
    ///
    /// The default implementation delegates to
    /// [`RouteGuard::authorize`]; context-aware guards override this.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Forbidden`) when the subject lacks permission.
    fn authorize_ctx(
        &self,
        _ctx: &CallContext,
        subject: Option<&str>,
        permission: &str,
    ) -> Result<(), DomainError> {
        self.authorize(subject, permission)
    }
}

impl Pipeline {
    /// Sets the authorization hook for stage 4.
    #[must_use]
    pub fn with_guard(mut self, guard: Box<dyn RouteGuard>) -> Self {
        self.register_participant(super::Participant::Guard(guard));
        self
    }
    /// Registers a named guard resolvable from route guard lists.
    ///
    /// Route guards run after the global stage-4 guard, in
    /// declaration order; a route naming an unregistered guard fails
    /// closed. Re-registering a name replaces the previous guard.
    /// Guards receive the full [`CallContext`] via
    /// [`RouteGuard::authorize_ctx`].
    #[must_use]
    pub fn with_named_guard(
        mut self,
        name: impl Into<String>,
        guard: Arc<dyn RouteGuard>,
    ) -> Self {
        self.register_participant(super::Participant::NamedGuard { name: name.into(), guard });
        self
    }
    /// Registers a named guard from a closure (the `guard_fn` sugar).
    ///
    /// The closure receives the optional authenticated subject and the
    /// permission string; `Err` denies with that error preserved.
    #[must_use]
    pub fn with_guard_fn<F>(mut self, name: impl Into<String>, guard: F) -> Self
    where
        F: Fn(Option<&str>, &str) -> Result<(), DomainError> + Send + Sync + 'static,
    {
        self.register_participant(super::Participant::NamedGuard { name: name.into(), guard: Arc::new(ClosureGuard { guard }) });
        self
    }

    /// Installs the lifecycle hook registry receiving typed
    /// `AccessRefused { guard }` emissions from guard denials.
    #[must_use]
    pub fn with_lifecycle_hooks(
        mut self,
        hooks: std::sync::Arc<HookRegistry>,
    ) -> Self {
        self.lifecycle_hooks = Some(hooks);
        self
    }

    pub(crate) fn with_lifecycle_hooks_opt(
        mut self,
        hooks: Option<std::sync::Arc<HookRegistry>>,
    ) -> Self {
        if hooks.is_some() {
            self.lifecycle_hooks = hooks;
        }
        self
    }

    pub(crate) fn with_access_refused_flag(
        mut self,
        flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        self.access_refused_flag = Some(flag);
        self
    }

    pub(crate) fn emit_access_refused(&self, guard: &str) {
        if let Some(flag) = &self.access_refused_flag {
            flag.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        if let Some(hooks) = &self.lifecycle_hooks {
            let reference = match guard {
                "<global>" => GuardRef::Global,
                "<dispatch>" => GuardRef::Dispatch,
                name => GuardRef::Named(name.to_owned()),
            };
            hooks.emit(&LifecycleEvent::AccessRefused { guard: reference });
        }
    }

}

#[cfg(test)]
mod tests {
    use orion_contracts::{
        CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind, ProjectionRole,
        ReadConsistency, TenantScope, Uuid,
    };

    use super::super::Pipeline;
    use crate::route_policies::RoutePolicy;

    fn context() -> CallContext {
        CallContext::new(
            TenantScope::Global,
            CorrelationId::new(Uuid::from_bytes([0; 16])),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Public,
        )
    }

    #[test]
    fn guard_fn_denies_and_allows_through_named_resolution() {
        static DENY: &[&str] = &["deny_me"];
        static ALLOW: &[&str] = &["allow_me"];
        let pipeline = Pipeline::new()
            .with_guard_fn("deny_me", |_subject, _permission| {
                Err(DomainError::new(ErrorKind::Forbidden, "NOPE", "nope"))
            })
            .with_guard_fn("allow_me", |_subject, _permission| Ok(()));
        let denied = RoutePolicy::new().with_guards(DENY);
        let error = pipeline
            .check_named_guards(&context(), Some(("/x", &denied)), Some("u1"), "op")
            .expect_err("closure denial propagates");
        assert_eq!(error.code(), "NOPE", "guard error kind and code are preserved");
        let allowed = RoutePolicy::new().with_guards(ALLOW);
        assert!(
            pipeline.check_named_guards(&context(), Some(("/x", &allowed)), Some("u1"), "op").is_ok(),
            "closure allow passes"
        );
    }
}
