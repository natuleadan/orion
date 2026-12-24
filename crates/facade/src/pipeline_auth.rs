//! Feature-gated adapters wiring `orion-auth` policies into the operation pipeline.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_auth::{AccessFailure, AuthRouter, RoleHierarchy};
use orion_contracts::{CallContext, DomainError, ErrorKind};

use crate::pipeline::{AuthHook, AuthIdentity, CredentialTransport, RouteGuard};

/// Extracts the token from an `Authorization` value whose scheme is
/// `Bearer`, matched case-insensitively (RFC 7235 schemes are
/// case-insensitive; a case-sensitive strip silently downgrades
/// `bearer ...` to anonymous). Returns the remainder after the first
/// space, verbatim.
pub(crate) fn bearer_scheme_token(value: &str) -> Option<&str> {
    orion_auth::parse_bearer_token(value)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Whether a credential for the mode's scheme is present but malformed
    /// (Bearer with no token, or an empty `X-API-Key`). Only consulted on
    /// router error/anonymous outcomes; legacy mode never fires.
    pub(crate) fn presented_malformed(
        headers: &BTreeMap<String, String>,
        mode: crate::route_policies::AuthChallengeMode,
    ) -> bool {
        use crate::route_policies::AuthChallengeMode;
        match mode {
            AuthChallengeMode::PresentedBasicOnly => false,
            AuthChallengeMode::BearerRealm => headers.get("authorization").is_some_and(|value| {
                let trimmed = value.trim();
                let bearer_scheme = trimmed.split_once(' ').map_or_else(
                    || trimmed.eq_ignore_ascii_case("bearer"),
                    |(scheme, _rest)| scheme.eq_ignore_ascii_case("bearer"),
                );
                bearer_scheme && orion_auth::parse_bearer_token(value).is_none()
            }),
            AuthChallengeMode::ApiKeyRealm => headers
                .get("x-api-key")
                .is_some_and(|value| value.trim().is_empty()),
        }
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
            .and_then(|v| bearer_scheme_token(v));
        let cookie = headers.get("cookie").map(String::as_str);
        let api_key = headers.get("x-api-key").map(String::as_str);
        let internal = headers.get("x-internal-token").map(String::as_str);
        let basic = headers
            .get("authorization")
            .map(String::as_str)
            .filter(|v| v.split_once(' ').is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("basic")));
        match self.router.authenticate_with_basic(bearer, cookie, api_key, internal, None, basic, now_unix()) {
            Ok(principal) => {
                let transport = match principal.source {
                    orion_auth::CredentialSource::Query => CredentialTransport::QueryTicket,
                    orion_auth::CredentialSource::Cookie => CredentialTransport::Cookie,
                    _ => CredentialTransport::Header,
                };
                Ok(Some(AuthIdentity {
                    subject: principal.subject_id,
                    tenant_id: principal.tenant_id,
                    roles: principal.roles,
                    transport,
                }))
            }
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
