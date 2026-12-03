//! Feature-gated adapters wiring `orion-auth` policies into the operation pipeline.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_auth::{AccessFailure, AuthRouter, RoleHierarchy};
use orion_contracts::{DomainError, ErrorKind};

use crate::pipeline::{AuthHook, RouteGuard};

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
        let bearer = headers
            .get("authorization")
            .and_then(|v| v.strip_prefix("Bearer "));
        let cookie = headers.get("cookie").map(String::as_str);
        let api_key = headers.get("x-api-key").map(String::as_str);
        let internal = headers.get("x-internal-token").map(String::as_str);
        match self.router.authenticate(bearer, cookie, api_key, internal, None, now_unix()) {
            Ok(principal) => Ok(Some(principal.subject_id)),
            Err(AccessFailure::Unauthorized)
                if bearer.is_none()
                    && cookie.is_none()
                    && api_key.is_none()
                    && internal.is_none() =>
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
#[derive(Debug)]
pub struct RoleRouteGuard {
    roles: RoleHierarchy,
}

impl RoleRouteGuard {
    /// Wraps a [`RoleHierarchy`].
    #[must_use]
    pub const fn new(roles: RoleHierarchy) -> Self {
        Self { roles }
    }
}

impl RouteGuard for RoleRouteGuard {
    fn authorize(&self, subject: Option<&str>, permission: &str) -> Result<(), DomainError> {
        let Some(role) = subject else {
            return Err(DomainError::new(
                ErrorKind::Unauthorized,
                "PIPELINE_AUTH_REQUIRED",
                "authentication required for guarded operation",
            ));
        };
        if self.roles.is_allowed(role, permission, now_unix()) {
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
