//! Named route-guard resolution for the authorization stage.

use std::sync::Arc;

use orion_contracts::{CallContext, DomainError, ErrorKind};

use crate::route_policies::RoutePolicy;

use super::Pipeline;
use orion_runtime::{HookRegistry, LifecycleHook};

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
            let Some(guard) = self.named_guards.get(*name) else {
                return Err(DomainError::with_owned_message(
                    ErrorKind::Internal,
                    "GUARD_NOT_REGISTERED",
                    format!("route guard is not registered: {name}"),
                ));
            };
            if let Err(error) = guard.authorize_ctx(ctx, subject, operation) {
                if error.kind() == ErrorKind::Forbidden {
                    self.emit_guard_denied(name);
                }
                let message = format!("{name}: route guard denied access");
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
        self.guard = Some(guard);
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
        self.named_guards.insert(name.into(), guard);
        self
    }
    /// Installs the lifecycle hook registry receiving typed
    /// `OnGuardDenied { guard }` emissions from guard denials.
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

    pub(crate) fn with_guard_denied_flag(
        mut self,
        flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        self.guard_denied_flag = Some(flag);
        self
    }

    pub(crate) fn emit_guard_denied(&self, guard: &str) {
        if let Some(flag) = &self.guard_denied_flag {
            flag.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        if let Some(hooks) = &self.lifecycle_hooks {
            hooks.emit(&LifecycleHook::OnGuardDenied { guard: guard.to_owned() });
        }
    }

}
