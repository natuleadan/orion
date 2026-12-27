//! Resolved post-authentication identity and effective context builder.

use std::collections::BTreeMap;

use orion_contracts::{CallContext, DomainError, ErrorKind, ProjectionRole, TenantScope, Uuid};

use crate::pipeline_request::PipelineRequest;

/// How the credential that produced an identity was presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum CredentialTransport {
    /// Authorization header or other header-carried credential (default).
    #[default]
    Header,
    /// Cookie-carried credential.
    Cookie,
    /// URL-carried short-lived ticket credential.
    QueryTicket,
}

/// Authenticated principal identity resolved by [`crate::AuthHook`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthIdentity {
    /// Subject identifier.
    pub subject: String,
    /// Optional tenant identifier.
    pub tenant_id: Option<String>,
    /// Assigned authorization roles.
    pub roles: Vec<String>,
    /// How the credential was presented.
    pub transport: CredentialTransport,
}

impl AuthIdentity {
    /// Creates an identity carrying a subject identifier.
    #[must_use]
    pub fn new(subject: impl Into<String>) -> Self {
        Self {
            subject: subject.into(),
            tenant_id: None,
            roles: Vec::new(),
            transport: CredentialTransport::Header,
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

    /// Attaches how the credential was presented.
    #[must_use]
    pub fn with_transport(mut self, transport: CredentialTransport) -> Self {
        self.transport = transport;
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

/// Authenticates one request against a per-route JWT issuer (rotation aware).
#[cfg(feature = "auth")]
pub(super) fn authenticate_with_issuer(
    issuer: &orion_auth::TokenIssuer,
    req: &PipelineRequest<'_>,
    now_ms: u64,
) -> Result<Option<AuthIdentity>, DomainError> {
    let denied = || DomainError::new(ErrorKind::Unauthorized, "PIPELINE_DENIED", "request denied by policy");
    let header = req.headers().get("authorization").ok_or_else(denied)?;
    let token = header
        .split_once(' ')
        .and_then(|(scheme, rest)| scheme.eq_ignore_ascii_case("Bearer").then_some(rest.trim()))
        .filter(|token| !token.is_empty())
        .ok_or_else(denied)?;
    let claims = issuer.verify(token, "access", now_ms / 1_000).map_err(|_err| denied())?;
    let mut identity = AuthIdentity::new(claims.sub);
    if let Some(tenant) = claims.tenant_id {
        identity = identity.with_tenant(tenant);
    }
    identity = identity.with_roles(claims.roles);
    Ok(Some(identity))
}

/// Extracts the `csrf_token` cookie value, if present.
pub(super) fn csrf_cookie(headers: &BTreeMap<String, String>) -> Option<&str> {
    headers.get("cookie").and_then(|jar| {
        jar.split(';').find_map(|pair| {
            let (name, value) = pair.split_once('=')?;
            if name.trim() == "csrf_token" {
                Some(value.trim())
            } else {
                None
            }
        })
    })
}
