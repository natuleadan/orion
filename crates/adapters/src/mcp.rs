//! MCP security guards: `Origin`, `AllowedHosts`, `Mcp-Session-Id`, `ToolPolicy`, and JSON-RPC 2.0.

use orion_contracts::{DomainError, ErrorKind, PeerCredentials, UnknownFieldsPolicy};
use orion_security::AllowedHosts;

use orion_mux::peer_auth::UdsPeerPolicy;

/// MCP per-tool access mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "binary tool access mode")]
pub enum ToolAccess {
 /// Only read-only tool calls are allowed.
    ReadOnly,
 /// Read and write tool calls are allowed.
    ReadWrite,
}

/// MCP tool call kind evaluated against [`ToolPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "binary tool call kind")]
pub enum ToolCallKind {
 /// Read-only tool call.
    Read,
 /// Mutating tool call.
    Write,
}

/// MCP per-tool policy: role gate, read-only flag, and payload cap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolPolicy {
 /// Required caller role (`None` allows any authenticated role).
    pub required_role: Option<String>,
 /// Tool access mode.
    pub access: ToolAccess,
 /// Maximum accepted tool payload in bytes (`u64`).
    pub max_payload_bytes: u64,
    /// Policy for unknown fields in tool arguments.
    pub unknown_fields: UnknownFieldsPolicy,
    /// Declared call kind (default `Write`; never inferred from the tool name).
    pub call_kind: ToolCallKind,
    /// Optional human-readable description emitted by `tools/list`.
    pub description: Option<String>,
}

impl ToolPolicy {
 /// Creates a [`ToolPolicy`].
    pub fn new(
        required_role: Option<impl Into<String>>,
        access: ToolAccess,
        max_payload_bytes: u64,
    ) -> Self {
        Self {
            required_role: required_role.map(Into::into),
            access,
            max_payload_bytes,
            unknown_fields: UnknownFieldsPolicy::Reject,
            call_kind: ToolCallKind::Write,
            description: None,
        }
    }

    /// Marks this tool as read-only in access and declared call kind.
    #[must_use]
    pub fn with_readonly_tool(mut self) -> Self {
        self.access = ToolAccess::ReadOnly;
        self.call_kind = ToolCallKind::Read;
        self
    }

    /// Declares the tool call kind explicitly.
    #[must_use]
    pub const fn with_tool_kind(mut self, call_kind: ToolCallKind) -> Self {
        self.call_kind = call_kind;
        self
    }

    /// Sets the tool description emitted by `tools/list`.
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

 /// Replaces the unknown-field policy for this tool.
    #[must_use]
    pub fn with_unknown_fields(mut self, policy: UnknownFieldsPolicy) -> Self {
        self.unknown_fields = policy;
        self
    }

 /// Validates a tool call against role, mutability, and payload cap.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] (`Forbidden`) on role mismatch or write call
 /// against a read-only tool, and (`InvalidInput`) on oversized payload.
    pub fn check(
        &self,
        caller_role: Option<&str>,
        kind: ToolCallKind,
        payload_len: u64,
    ) -> Result<(), DomainError> {
        if let Some(required) = self.required_role.as_deref() {
            let ok = caller_role.is_some_and(|r| r == required);
            if !ok {
                return Err(DomainError::new(
                    ErrorKind::Forbidden,
                    "MCP_TOOL_ROLE_DENIED",
                    "tool requires a different role",
                ));
            }
        }
        if self.access == ToolAccess::ReadOnly && kind == ToolCallKind::Write {
            return Err(DomainError::new(
                ErrorKind::Forbidden,
                "MCP_TOOL_READ_ONLY",
                "tool is read-only",
            ));
        }
        if payload_len > self.max_payload_bytes {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "MCP_TOOL_PAYLOAD_TOO_LARGE",
                "tool payload exceeds limit",
            ));
        }
        Ok(())
    }
}

/// MCP origin, `Host` (anti-DNS-rebinding), `Mcp-Session-Id`, and batch `DoS` guard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpOriginGuard {
    allowed_origins: Vec<String>,
    allowed_hosts: Option<AllowedHosts>,
    max_batch_size: usize,
    peer_policy: Option<UdsPeerPolicy>,
}

impl McpOriginGuard {
 /// Creates an [`McpOriginGuard`] with explicit allowed `Origin` values.
    pub fn new(allowed_origins: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            allowed_origins: allowed_origins.into_iter().map(Into::into).collect(),
            allowed_hosts: None,
            max_batch_size: 16,
            peer_policy: None,
        }
    }

 /// Configures an [`AllowedHosts`] anti-DNS-rebinding guard for `Host` validation.
    #[must_use]
    pub fn with_allowed_hosts(mut self, hosts: AllowedHosts) -> Self {
        self.allowed_hosts = Some(hosts);
        self
    }

 /// Sets the maximum JSON-RPC batch size allowed per request.
    #[must_use]
    pub const fn with_max_batch_size(mut self, max_batch_size: usize) -> Self {
        self.max_batch_size = max_batch_size;
        self
    }

 /// Configures Unix socket peer authorization for this guard.
    #[must_use]
    pub fn with_peer_policy(mut self, policy: UdsPeerPolicy) -> Self {
        self.peer_policy = Some(policy);
        self
    }

 /// Authorizes a Unix socket peer against the configured policy.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] (`Unauthorized`) when no policy is configured or
 /// the peer is not allowlisted.
    pub fn validate_peer(&self, peer: &PeerCredentials) -> Result<(), DomainError> {
        match &self.peer_policy {
            Some(policy) => policy.authorize(peer),
            None => Err(DomainError::new(
                ErrorKind::Unauthorized,
                "UDS_PEER_POLICY_MISSING",
                "unix peer policy is not configured",
            )),
        }
    }

 /// Validates an MCP request `Origin` header against the allowlist (`403` if missing/untrusted).
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] (`Forbidden`) on missing or untrusted `Origin`.
    pub fn validate_origin(&self, origin: Option<&str>) -> Result<(), DomainError> {
        let Some(orig) = origin else {
            return Err(DomainError::new(
                ErrorKind::Forbidden,
                "MCP_ORIGIN_MISSING",
                "origin header required for MCP endpoint",
            ));
        };
        if self.allowed_origins.iter().any(|a| a.eq_ignore_ascii_case(orig)) {
            Ok(())
        } else {
            Err(DomainError::new(
                ErrorKind::Forbidden,
                "MCP_ORIGIN_FORBIDDEN",
                "untrusted MCP origin rejected",
            ))
        }
    }

 /// Validates `Host`, `Origin`, `Mcp-Session-Id`, and batch size for an MCP call.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] on untrusted `Host`, untrusted `Origin`, session mismatch, or batch `DoS`.
    pub fn validate_request(
        &self,
        host: Option<&str>,
        origin: Option<&str>,
        expected_session_id: Option<&str>,
        presented_session_id: Option<&str>,
        batch_len: usize,
    ) -> Result<(), DomainError> {
        self.validate_origin(origin)?;
        if let Some(ref hosts) = self.allowed_hosts {
            let h = host.ok_or_else(|| {
                DomainError::new(ErrorKind::Forbidden, "MCP_HOST_MISSING", "missing host")
            })?;
            hosts.validate(h).map_err(DomainError::from)?;
        }
        if let Some(expected) = expected_session_id
            && presented_session_id != Some(expected)
        {
            return Err(DomainError::new(
                ErrorKind::Forbidden,
                "MCP_SESSION_MISMATCH",
                "invalid Mcp-Session-Id header",
            ));
        }
        if batch_len > self.max_batch_size {
            return Err(DomainError::new(
                ErrorKind::RateLimited,
                "MCP_BATCH_LIMIT",
                "json-rpc batch exceeds limit",
            ));
        }
        Ok(())
    }
}

/// JSON-RPC 2.0 error codes (`-32700`..`-32603`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "canonical JSON-RPC 2.0 error codes")]
pub enum JsonRpcErrorCode {
 /// `-32700` Parse error.
    ParseError = -32_700,
 /// `-32600` Invalid request.
    InvalidRequest = -32_600,
 /// `-32601` Method not found.
    MethodNotFound = -32_601,
 /// `-32602` Invalid params.
    InvalidParams = -32_602,
 /// `-32603` Internal error.
    InternalError = -32_603,
}

/// Evaluates whether a JSON-RPC message is a notification (absent `id` -> no response body).
pub const fn is_jsonrpc_notification(id: Option<&str>) -> bool {
    id.is_none()
}
