//! Tenant resolution guard that never trusts an external tenant header.
//!
//! [`TenantGuard`] honors `X-Tenant-Id` only for explicitly authorized roles.
//! Ordinary callers keep the tenant bound to their token, so a submitted
//! header cannot escalate them into another tenant.

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};

use orion_contracts::{TenantScope, Uuid};

use crate::error::AccessFailure;

use super::{AuthPrincipal, AuthRouter};

/// Canonical name of the external tenant header.
pub const TENANT_HEADER: &str = "x-tenant-id";

/// A validated tenant identifier ready for [`CallContext`](orion_contracts::CallContext).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TenantId(Uuid);

impl TenantId {
    /// Parses a tenant identifier from a header or token value.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::InvalidInput`] when `value` is not a UUID.
    pub fn parse(value: &str) -> Result<Self, AccessFailure> {
        value.parse::<Self>()
    }

    /// Returns the tenant scope used when building a call context.
    #[must_use]
    pub const fn scope(self) -> TenantScope {
        TenantScope::Tenant(self.0)
    }

    /// Returns the canonical hyphenated identifier.
    #[must_use]
    pub fn as_string(&self) -> String {
        self.0.to_string()
    }
}

impl core::fmt::Display for TenantId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.as_string())
    }
}

impl core::str::FromStr for TenantId {
    type Err = AccessFailure;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(s).map(Self).map_err(|_e| AccessFailure::InvalidInput)
    }
}

/// Resolves the effective tenant from a trusted token value and a header.
#[derive(Debug, Clone, Default)]
pub struct TenantGuard {
    authorized_roles: BTreeSet<String>,
}

impl TenantGuard {
    /// Creates a guard honoring the header only for `authorized_roles`.
    pub fn new(authorized_roles: &[&str]) -> Self {
        Self {
            authorized_roles: authorized_roles
                .iter()
                .map(|role| String::from(*role))
                .collect(),
        }
    }

    /// Returns `true` when any presented role may select a tenant explicitly.
    #[must_use]
    pub fn is_authorized(&self, roles: &[&str]) -> bool {
        roles.iter().any(|role| self.authorized_roles.contains(*role))
    }

    /// Resolves the effective tenant from trusted and submitted values.
    ///
    /// The submitted header is ignored unless a role authorizes the override.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::InvalidInput`] when either value is not a UUID.
    pub fn resolve(
        &self,
        trusted: Option<&str>,
        submitted: Option<&str>,
        roles: &[&str],
    ) -> Result<Option<TenantId>, AccessFailure> {
        let bound = trusted.map(TenantId::parse).transpose()?;
        let Some(header) = submitted else {
            return Ok(bound);
        };
        if !self.is_authorized(roles) {
            return Ok(bound);
        }
        Ok(Some(TenantId::parse(header)?))
    }

    /// Rejects an explicit cross-tenant header from an unauthorized caller.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::Forbidden`] when `submitted` names a different
    /// tenant than the trusted binding and no role authorizes the switch.
    /// Returns [`AccessFailure::InvalidInput`] on a malformed header value.
    pub fn ensure_same_tenant(
        &self,
        trusted: Option<&str>,
        submitted: Option<&str>,
        roles: &[&str],
    ) -> Result<(), AccessFailure> {
        let Some(header) = submitted else {
            return Ok(());
        };
        if self.is_authorized(roles) {
            TenantId::parse(header)?;
            return Ok(());
        }
        let Some(bound) = trusted else {
            return Err(AccessFailure::Forbidden);
        };
        if TenantId::parse(header)? != TenantId::parse(bound)? {
            return Err(AccessFailure::Forbidden);
        }
        Ok(())
    }
}

impl AuthRouter {
    /// Attaches a [`TenantGuard`] used by tenant resolution.
    #[must_use]
    pub fn with_tenant_guard(mut self, guard: TenantGuard) -> Self {
        self.tenant_guard = guard;
        self
    }

    /// Returns the configured tenant guard.
    #[must_use]
    pub const fn tenant_guard(&self) -> &TenantGuard {
        &self.tenant_guard
    }

    /// Resolves a tenant scope from a trusted value, a header, and roles.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::InvalidInput`] on a malformed tenant value.
    pub fn resolve_tenant(
        &self,
        trusted: Option<&str>,
        submitted: Option<&str>,
        roles: &[&str],
    ) -> Result<Option<TenantScope>, AccessFailure> {
        let resolved = self.tenant_guard.resolve(trusted, submitted, roles)?;
        Ok(resolved.map(TenantId::scope))
    }

    /// Resolves the tenant scope bound to `principal` against `X-Tenant-Id`.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::InvalidInput`] on a malformed tenant value.
    pub fn resolve_principal_tenant(
        &self,
        principal: &AuthPrincipal,
        submitted: Option<&str>,
        roles: &[&str],
    ) -> Result<Option<TenantScope>, AccessFailure> {
        self.resolve_tenant(principal.tenant_id.as_deref(), submitted, roles)
    }

    /// Blocks an explicit cross-tenant header from an unauthorized caller.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::Forbidden`] on cross-tenant access and
    /// [`AccessFailure::InvalidInput`] on a malformed header.
    pub fn ensure_principal_tenant(
        &self,
        principal: &AuthPrincipal,
        submitted: Option<&str>,
        roles: &[&str],
    ) -> Result<(), AccessFailure> {
        self.tenant_guard
            .ensure_same_tenant(principal.tenant_id.as_deref(), submitted, roles)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::router::CredentialSource;

    const TENANT_A: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const TENANT_B: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

    fn principal(tenant: Option<&str>) -> AuthPrincipal {
        AuthPrincipal {
            subject_id: String::from("user-1"),
            tenant_id: tenant.map(String::from),
            roles: alloc::vec::Vec::new(),
            source: CredentialSource::Bearer,
            requires_csrf: false,
        }
    }

    #[test]
    fn external_header_is_ignored_without_authorized_role() {
        let router = AuthRouter::new(vec![CredentialSource::Bearer]);
        let principal = principal(Some(TENANT_A));
        let scope = router
            .resolve_principal_tenant(&principal, Some(TENANT_B), &[])
            .expect("header is ignored, not trusted");
        assert_eq!(scope, Some(TenantId::parse(TENANT_A).expect("valid uuid").scope()));
    }

    #[test]
    fn authorized_role_can_select_tenant() {
        let router = AuthRouter::new(vec![CredentialSource::Bearer])
            .with_tenant_guard(TenantGuard::new(&["tenant_admin"]));
        let principal = principal(Some(TENANT_A));
        let scope = router
            .resolve_principal_tenant(&principal, Some(TENANT_B), &["tenant_admin"])
            .expect("authorized override");
        assert_eq!(scope, Some(TenantId::parse(TENANT_B).expect("valid uuid").scope()));
    }

    #[test]
    fn cross_tenant_header_is_blocked_and_rejected() {
        let router = AuthRouter::new(vec![CredentialSource::Bearer]);
        let principal = principal(Some(TENANT_A));
        assert_eq!(
            router.ensure_principal_tenant(&principal, Some(TENANT_B), &[]),
            Err(AccessFailure::Forbidden)
        );
        assert_eq!(
            router.ensure_principal_tenant(&principal, Some(TENANT_A), &[]),
            Ok(())
        );
    }

    #[test]
    fn global_principal_header_is_ignored_without_role() {
        let router = AuthRouter::new(vec![CredentialSource::Bearer]);
        let principal = principal(None);
        let scope = router
            .resolve_principal_tenant(&principal, Some(TENANT_B), &[])
            .expect("no tenant binding");
        assert_eq!(scope, None);
        assert_eq!(
            router.ensure_principal_tenant(&principal, Some(TENANT_B), &[]),
            Err(AccessFailure::Forbidden)
        );
    }

    #[test]
    fn malformed_header_is_rejected() {
        let router = AuthRouter::new(vec![CredentialSource::Bearer])
            .with_tenant_guard(TenantGuard::new(&["tenant_admin"]));
        assert_eq!(
            router.resolve_tenant(Some(TENANT_A), Some("not-a-uuid"), &["tenant_admin"]),
            Err(AccessFailure::InvalidInput)
        );
        assert!(!TenantGuard::default().is_authorized(&["tenant_admin"]));
    }
}
