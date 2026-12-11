//! Ready-resource template texts.

pub(super) const AUTH_MOD_RS: &str = r"//! Ready-made authentication module (bearer JWT starting point).

pub mod dto;
pub mod guard;
pub mod service;

/// Builds the bearer router around `issuer`.
pub fn router(issuer: orion_auth::TokenIssuer) -> orion_auth::AuthRouter {
    orion_auth::AuthRouter::new(vec![orion_auth::CredentialSource::Bearer]).with_issuer(issuer)
}
";

pub(super) const AUTH_SERVICE_RS: &str = r"//! Authentication service delegating to the bearer router.

use std::sync::Arc;

use orion_auth::{AuthPrincipal, AuthRouter};

/// Authentication service over a shared [`AuthRouter`].
pub struct IdentityService {
    router: Arc<AuthRouter>,
}

impl IdentityService {
    /// Creates a service over `router`.
    #[must_use]
    pub fn new(router: Arc<AuthRouter>) -> Self {
        Self { router }
    }

    /// Authenticates a bearer token at `now_ms` (unix seconds).
    pub fn authenticate_bearer(&self, token: &str, now_ms: u64) -> Result<AuthPrincipal, orion_auth::AccessFailure> {
        self.router.authenticate(Some(token), None, None, None, None, now_ms)
    }
}
";

pub(super) const AUTH_ACCESS_GUARD_RS: &str = r#"//! Role guard for the ready-made authentication module.

use orion_contracts::{DomainError, ErrorKind};

/// Guard requiring one of the granted role labels.
#[derive(Debug, Clone)]
pub struct AccessRuleGuard {
    roles: Vec<String>,
}

impl AccessRuleGuard {
    /// Creates a guard granting `roles`.
    #[must_use]
    pub fn new(roles: &[&str]) -> Self {
        Self { roles: roles.iter().map(|role| (*role).to_owned()).collect() }
    }

    /// Allows the call only when `role` is granted.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Forbidden`) when the role is not granted.
    pub fn authorize_role(&self, role: &str) -> Result<(), DomainError> {
        if self.roles.iter().any(|granted| granted == role) {
            Ok(())
        } else {
            Err(DomainError::new(ErrorKind::Forbidden, "ROLE_NOT_GRANTED", "role not granted"))
        }
    }
}
"#;

pub(super) const AUTH_DTO_RS: &str = r"//! DTOs for the ready-made authentication module.

/// Login credentials payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialChallenge {
    /// Account identifier.
    pub username: String,
    /// Password text (never log this type).
    pub password: String,
}

/// Issued token response payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialExchange {
    /// Bearer access token.
    pub access_token: String,
    /// Authenticated subject.
    pub subject: String,
}
";

pub(super) const FILE_UPLOAD_MOD_RS: &str = r"//! Ready-made file upload module (local filesystem starting point).

pub mod service;
";

pub(super) const FILE_UPLOAD_SERVICE_RS: &str = r#"//! Upload service writing named files under one directory.

use std::path::{Path, PathBuf};

use orion_contracts::{DomainError, ErrorKind};

/// Local-filesystem upload service.
#[derive(Debug, Clone)]
pub struct BlobTransferService {
    dir: PathBuf,
}

impl BlobTransferService {
    /// Creates a service storing files under `dir`.
    #[must_use]
    pub fn new(dir: impl AsRef<Path>) -> Self {
        Self { dir: dir.as_ref().to_path_buf() }
    }

    /// Stores `bytes` under a safe `name` and returns the written path.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when `name` is unsafe or the write fails.
    pub fn save(&self, name: &str, bytes: &[u8]) -> Result<PathBuf, DomainError> {
        if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
            return Err(DomainError::new(ErrorKind::InvalidInput, "UPLOAD_NAME_INVALID", "unsafe upload name"));
        }
        std::fs::create_dir_all(&self.dir)
            .map_err(|_| DomainError::new(ErrorKind::Internal, "UPLOAD_DIR_FAILED", "upload directory unavailable"))?;
        let target = self.dir.join(name);
        std::fs::write(&target, bytes)
            .map_err(|_| DomainError::new(ErrorKind::Internal, "UPLOAD_WRITE_FAILED", "upload write failed"))?;
        Ok(target)
    }
}
"#;

pub(super) const MAIL_DISPATCH_RS: &str = r"//! Ready-made email module over the `EmailPort` contract.

pub mod service;
";

pub(super) const MAIL_DELIVERY_RS: &str = r"//! Email service delegating delivery to an [`EmailPort`](orion_contracts::EmailPort).

use std::sync::Arc;

use orion_contracts::{DomainError, EmailMessage, EmailPort};

/// Email service over a shared [`EmailPort`].
pub struct MailDeliveryService {
    sender: Arc<dyn EmailPort>,
}

impl MailDeliveryService {
    /// Creates a service over `sender`.
    #[must_use]
    pub fn new(sender: Arc<dyn EmailPort>) -> Self {
        Self { sender }
    }

    /// Sends one plain-text message.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the port cannot accept the message.
    pub async fn send(&self, to: &str, subject: &str, body: &str) -> Result<(), DomainError> {
        self.sender
            .send(EmailMessage { to: to.to_owned(), subject: subject.to_owned(), body: body.to_owned() })
            .await
    }
}
";
