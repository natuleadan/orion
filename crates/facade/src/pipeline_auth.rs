//! Feature-gated adapters wiring `orion-auth` policies into the operation pipeline.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_auth::{AccessFailure, AuthRouter, RoleHierarchy};
use orion_contracts::{CallContext, DomainError, ErrorKind};

use crate::pipeline::{AuthHook, AuthIdentity, RouteGuard};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Exposes an [`AuthRouter`] as an [`AuthHook`].
#[derive(Debug)]
pub struct RouterAuthHook {
    router: AuthRouter,
}

impl RouterAuthHook {
    /// Wraps an [`AuthRouter`].
    #[must_use]
    pub const fn new(router: AuthRouter) -> Self {
        Self { router }
    }
}

impl AuthHook for RouterAuthHook {
    fn authenticate(&self, headers: &BTreeMap<String, String>) -> Result<Option<String>, DomainError> {
        Ok(self.authenticate_identity(headers)?.map(|id| id.subject))
    }

    fn authenticate_identity(
        &self,
        headers: &BTreeMap<String, String>,
    ) -> Result<Option<AuthIdentity>, DomainError> {
        let bearer = headers
            .get("authorization")
            .and_then(|v| v.strip_prefix("Bearer "));
        let cookie = headers.get("cookie").map(String::as_str);
        let api_key = headers.get("x-api-key").map(String::as_str);
        let internal = headers.get("x-internal-token").map(String::as_str);
        let basic = headers
            .get("authorization")
            .map(String::as_str)
            .filter(|v| v.starts_with("Basic "));
        match self.router.authenticate_with_basic(bearer, cookie, api_key, internal, None, basic, now_unix()) {
            Ok(principal) => Ok(Some(AuthIdentity {
                subject: principal.subject_id,
                tenant_id: principal.tenant_id,
                roles: principal.roles,
            })),
            Err(AccessFailure::Unauthorized)
                if bearer.is_none()
                    && cookie.is_none()
                    && api_key.is_none()
                    && internal.is_none()
                    && basic.is_none() =>
            {
                Ok(None)
            }
            Err(err) => Err(err.into()),
        }
    }

    fn require_mfa_step_up(
        &self,
        headers: &BTreeMap<String, String>,
        subject: &str,
        now_unix: u64,
        max_age_secs: u64,
    ) -> Result<(), DomainError> {
        let step_up = headers.get("x-mfa-token").map(String::as_str);
        self.router
            .require_mfa_step_up(step_up, subject, now_unix, max_age_secs)
            .map_err(DomainError::from)
    }
}

/// Exposes a [`RoleHierarchy`] as a [`RouteGuard`].
///
/// Roles come from [`CallContext::authenticated_roles`] (populated from token
/// or key claims) plus any static subject-to-role bindings registered via
/// [`Self::with_subject_roles`]. An arbitrary subject identifier is never
/// treated as a role name on its own.
#[derive(Debug)]
pub struct RoleRouteGuard {
    roles: RoleHierarchy,
    subject_roles: BTreeMap<String, Vec<String>>,
}

impl RoleRouteGuard {
    /// Wraps a [`RoleHierarchy`].
    #[must_use]
    pub const fn new(roles: RoleHierarchy) -> Self {
        Self {
            roles,
            subject_roles: BTreeMap::new(),
        }
    }

    /// Assigns authorization roles to `subject` for principals without token role claims.
    #[must_use]
    pub fn with_subject_roles(mut self, subject: impl Into<String>, roles: Vec<String>) -> Self {
        self.subject_roles.insert(subject.into(), roles);
        self
    }

    fn check_roles(&self, assigned: &[String], subject: Option<&str>, permission: &str) -> Result<(), DomainError> {
        let Some(sub) = subject else {
            return Err(DomainError::new(
                ErrorKind::Unauthorized,
                "PIPELINE_AUTH_REQUIRED",
                "authentication required for guarded operation",
            ));
        };
        let now = now_unix();
        let allowed_by_ctx = assigned
            .iter()
            .any(|role| self.roles.is_allowed(role, permission, now));
        let allowed_by_map = self
            .subject_roles
            .get(sub)
            .is_some_and(|roles| roles.iter().any(|role| self.roles.is_allowed(role, permission, now)));
        if allowed_by_ctx || allowed_by_map {
            Ok(())
        } else {
            Err(DomainError::new(
                ErrorKind::Forbidden,
                "PIPELINE_PERMISSION_DENIED",
                "subject lacks required permission",
            ))
        }
    }
}

impl RouteGuard for RoleRouteGuard {
    fn authorize(&self, subject: Option<&str>, permission: &str) -> Result<(), DomainError> {
        self.check_roles(&[], subject, permission)
    }

    fn authorize_ctx(
        &self,
        ctx: &CallContext,
        subject: Option<&str>,
        permission: &str,
    ) -> Result<(), DomainError> {
        self.check_roles(ctx.authenticated_roles(), subject, permission)
    }
}
