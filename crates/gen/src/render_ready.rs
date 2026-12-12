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
    pub fn verify_bearer_credential(&self, token: &str, now_ms: u64) -> Result<AuthPrincipal, orion_auth::AccessFailure> {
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
    pub fn permit_role(&self, role: &str) -> Result<(), DomainError> {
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
    pub bearer_value: String,
    /// Authenticated subject.
    pub subject: String,
}
";

pub(super) const FILE_UPLOAD_MOD_RS: &str = r"//! Ready-made file upload module (local filesystem starting point).

pub mod service;
pub mod storage;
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

pub(super) const STORAGE_MOD_RS: &str = r#"//! Generic storage adapter trait with environment-selected backend.
//!
//! The framework core stays storage-agnostic: this generated module
//! is the consumer-side starting point. `BLOB_BACKEND=cloud`
//! selects the cloud starting point; anything else selects the
//! local filesystem adapter.

pub mod cloud;
pub mod local;

use orion_contracts::{BoxFuture, DomainError};

/// Backend-neutral byte storage.
pub trait BlobStorePort: Send + Sync {
    /// Stores `bytes` under `key`, replacing any previous content.
    fn upload<'a>(&'a self, key: &'a str, bytes: &'a [u8]) -> BoxFuture<'a, Result<(), DomainError>>;
    /// Fetches the bytes stored under `key`.
    fn download<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Vec<u8>, DomainError>>;
    /// Removes `key` if present.
    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), DomainError>>;
    /// Returns a temporary access URL for `key`, when supported.
    fn signed_link<'a>(
        &'a self,
        key: &'a str,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<String, DomainError>>;
}

/// Creates the adapter selected by `BLOB_BACKEND` under `dir`.
pub fn open_blob_store(dir: &std::path::Path) -> Box<dyn BlobStorePort> {
    match std::env::var("BLOB_BACKEND").as_deref() {
        Ok("cloud") => Box::new(cloud::RemoteBlobStore::from_env()),
        _ => Box::new(local::LocalBlobStore::new(dir)),
    }
}
"#;

pub(super) const STORAGE_LOCAL_RS: &str = r#"//! Local filesystem storage adapter.

use std::path::{Path, PathBuf};

use orion_contracts::{BoxFuture, DomainError, ErrorKind};

use super::BlobStorePort;

/// Filesystem-backed storage adapter rooted at one directory.
#[derive(Debug, Clone)]
pub struct LocalBlobStore {
    dir: PathBuf,
}

impl LocalBlobStore {
    /// Creates an adapter storing files under `dir`.
    #[must_use]
    pub fn new(dir: impl AsRef<Path>) -> Self {
        Self { dir: dir.as_ref().to_path_buf() }
    }

    fn safe_path(&self, key: &str) -> Result<PathBuf, DomainError> {
        if key.is_empty() || key.contains('/') || key.contains('\\') || key.contains("..") {
            return Err(DomainError::new(ErrorKind::InvalidInput, "STORAGE_KEY_INVALID", "unsafe storage key"));
        }
        Ok(self.dir.join(key))
    }
}

impl BlobStorePort for LocalBlobStore {
    fn upload<'a>(&'a self, key: &'a str, bytes: &'a [u8]) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            let target = self.safe_path(key)?;
            std::fs::create_dir_all(&self.dir).map_err(|_| {
                DomainError::new(ErrorKind::Internal, "STORAGE_DIR_FAILED", "storage directory unavailable")
            })?;
            std::fs::write(&target, bytes).map_err(|_| {
                DomainError::new(ErrorKind::Internal, "STORAGE_WRITE_FAILED", "storage write failed")
            })
        })
    }

    fn download<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Vec<u8>, DomainError>> {
        Box::pin(async move {
            let target = self.safe_path(key)?;
            std::fs::read(&target).map_err(|_| {
                DomainError::new(ErrorKind::Internal, "STORAGE_READ_FAILED", "storage read failed")
            })
        })
    }

    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            let target = self.safe_path(key)?;
            match std::fs::remove_file(&target) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(_) => Err(DomainError::new(ErrorKind::Internal, "STORAGE_DELETE_FAILED", "storage delete failed")),
            }
        })
    }

    fn signed_link<'a>(&'a self, _key: &'a str, _ttl_secs: u64) -> BoxFuture<'a, Result<String, DomainError>> {
        Box::pin(async move {
            Err(DomainError::new(ErrorKind::Internal, "STORAGE_PRESIGN_UNSUPPORTED", "local adapter does not issue presigned urls"))
        })
    }
}
"#;

pub(super) const STORAGE_CLOUD_RS: &str = r#"//! Cloud storage starting point.
//!
//! Wire your provider transport and request signing here (for
//! example your provider SDK, added as a dependency of this
//! consumer project). The framework core ships no cloud SDK;
//! every operation currently reports this starting point.

use orion_contracts::{BoxFuture, DomainError, ErrorKind};

use super::BlobStorePort;

/// Endpoint/bucket addressed cloud storage starting point.
#[derive(Debug, Clone)]
pub struct RemoteBlobStore {
    endpoint: String,
    bucket: String,
}

impl RemoteBlobStore {
    /// Builds an adapter from `STORAGE_ENDPOINT` / `STORAGE_BUCKET`.
    #[must_use]
    pub fn from_env() -> Self {
        Self {
            endpoint: std::env::var("STORAGE_ENDPOINT").unwrap_or_else(|_| String::from("http://localhost:9000")),
            bucket: std::env::var("STORAGE_BUCKET").unwrap_or_else(|_| String::from("assets")),
        }
    }

    fn pending<T>() -> Result<T, DomainError> {
        Err(DomainError::new(ErrorKind::Internal, "STORAGE_CLOUD_TEMPLATE", "cloud adapter starting point: wire provider transport and signing"))
    }
}

impl BlobStorePort for RemoteBlobStore {
    fn upload<'a>(&'a self, _key: &'a str, _bytes: &'a [u8]) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move { Self::pending() })
    }

    fn download<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<Vec<u8>, DomainError>> {
        Box::pin(async move { Self::pending() })
    }

    fn delete<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move { Self::pending() })
    }

    fn signed_link<'a>(&'a self, _key: &'a str, _ttl_secs: u64) -> BoxFuture<'a, Result<String, DomainError>> {
        Box::pin(async move { Self::pending() })
    }
}
"#;

pub(super) const MAIL_DISPATCH_RS: &str = r"//! Ready-made email module over the `MailTransportPort` contract.

pub mod service;
";

pub(super) const MAIL_DELIVERY_RS: &str = r"//! Email service delegating delivery to an [`MailTransportPort`](orion_contracts::MailTransportPort).

use std::sync::Arc;

use orion_contracts::{DomainError, EmailMessage, MailTransportPort};

/// Email service over a shared [`MailTransportPort`].
pub struct MailDeliveryService {
    sender: Arc<dyn MailTransportPort>,
}

impl MailDeliveryService {
    /// Creates a service over `sender`.
    #[must_use]
    pub fn new(sender: Arc<dyn MailTransportPort>) -> Self {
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
