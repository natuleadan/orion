//! Resolved post-authentication identity and effective context builder.

use orion_contracts::{CallContext, ProjectionRole, TenantScope, Uuid};

/// Authenticated principal identity resolved by [`crate::AuthHook`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthIdentity {
    /// Subject identifier.
    pub subject: String,
    /// Optional tenant identifier.
    pub tenant_id: Option<String>,
    /// Assigned authorization roles.
    pub roles: Vec<String>,
}

impl AuthIdentity {
    /// Creates an identity carrying a subject identifier.
    #[must_use]
    pub fn new(subject: impl Into<String>) -> Self {
        Self {
            subject: subject.into(),
            tenant_id: None,
            roles: Vec::new(),
        }
    }

    /// Attaches a tenant identifier.
    #[must_use]
    pub fn with_tenant(mut self, tenant_id: impl Into<String>) -> Self {
        self.tenant_id = Some(tenant_id.into());
        self
    }

    /// Attaches authorization roles.
    #[must_use]
    pub fn with_roles(mut self, roles: Vec<String>) -> Self {
        self.roles = roles;
        self
    }
}

/// Whether an authentication hook is configured on the pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthPresence {
    Configured,
    Absent,
}

/// Builds the post-auth [`CallContext`] used for guards, handler, and egress projection.
pub(crate) fn effective_call_context(
    base: &CallContext,
    presence: AuthPresence,
    identity: Option<&AuthIdentity>,
) -> CallContext {
    match identity {
        Some(id) => {
            let mut principal = orion_contracts::AuthPrincipal::new(id.subject.clone())
                .with_roles(id.roles.clone());
            if let Some(tid) = id.tenant_id.as_deref() {
                principal = principal.with_claim("tenant_id", tid);
            }
            let mut ctx = base.clone().with_principal(principal);
            if let Some(tid) = id.tenant_id.as_deref()
                && let Ok(uuid) = Uuid::parse_str(tid)
            {
                ctx = ctx.with_tenant(TenantScope::Tenant(uuid));
            }
            let role = resolve_projection_role(&id.roles);
            ctx.with_role(role)
        }
        None => match presence {
            AuthPresence::Configured => base.clone().with_role(ProjectionRole::Public),
            AuthPresence::Absent => base.clone(),
        },
    }
}

fn resolve_projection_role(roles: &[String]) -> ProjectionRole {
    if roles.iter().any(|role| role.eq_ignore_ascii_case("admin")) {
        ProjectionRole::Admin
    } else if roles
        .iter()
        .any(|role| role.eq_ignore_ascii_case("operator"))
    {
        ProjectionRole::Operator
    } else {
        ProjectionRole::Authenticated
    }
}
