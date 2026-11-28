//! Domain error taxonomy and inline `Result` extension helpers.

use core::fmt;

#[cfg(feature = "alloc")]
use alloc::borrow::Cow;

/// Canonical error classification aligned with transport status mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
 /// Malformed or out-of-range input (`400`/`422`).
    InvalidInput,
 /// Missing or invalid authentication (`401`).
    Unauthorized,
 /// Authenticated principal lacks permission (`403`).
    Forbidden,
 /// HTTP method or CRUD operation disabled (`405`).
    MethodNotAllowed,
 /// Requested resource does not exist (`404`).
    NotFound,
 /// Uniqueness conflict (`409`).
    AlreadyExists,
 /// State conflict (`409`).
    Conflict,
 /// Quota or rate limit exceeded (`429`).
    RateLimited,
 /// Downstream or transient unavailability (`503`).
    Unavailable,
 /// Operation timed out (`504`).
    Timeout,
 /// Operation was cancelled (`499`/`503`).
    Cancelled,
 /// Internal invariant failure (`500`).
    Internal,
}

impl ErrorKind {
 /// Maps the error kind to a canonical HTTP status code.
    pub const fn http_status(self) -> u16 {
        match self {
            Self::InvalidInput => 422,
            Self::Unauthorized => 401,
            Self::Forbidden => 403,
            Self::MethodNotAllowed => 405,
            Self::NotFound => 404,
            Self::AlreadyExists | Self::Conflict => 409,
            Self::RateLimited => 429,
            Self::Unavailable | Self::Cancelled => 503,
            Self::Timeout => 504,
            Self::Internal => 500,
        }
    }
}

/// Owned or static error message without heap requirement in `core` mode.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorText {
 /// Static string slice available in `core` mode.
    Static(&'static str),
 /// Heap-allocated string available when `alloc` is enabled.
    #[cfg(feature = "alloc")]
    Owned(Cow<'static, str>),
}

impl ErrorText {
 /// Returns the underlying string slice.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Static(s) => s,
            #[cfg(feature = "alloc")]
            Self::Owned(s) => s.as_ref(),
        }
    }
}

impl fmt::Display for ErrorText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured domain error shared across all Orion crates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainError {
    kind: ErrorKind,
    code: &'static str,
    message: ErrorText,
}

impl DomainError {
 /// Creates a new [`DomainError`] with static code and message.
    pub const fn new(kind: ErrorKind, code: &'static str, message: &'static str) -> Self {
        Self {
            kind,
            code,
            message: ErrorText::Static(message),
        }
    }

 /// Creates a new [`DomainError`] with an allocated message.
    #[cfg(feature = "alloc")]
    pub fn with_owned_message(
        kind: ErrorKind,
        code: &'static str,
        message: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            kind,
            code,
            message: ErrorText::Owned(message.into()),
        }
    }

 /// Returns the error classification.
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

 /// Returns the stable machine-readable error code.
    pub const fn code(&self) -> &'static str {
        self.code
    }

 /// Returns the human-readable error message.
    pub fn message(&self) -> &str {
        self.message.as_str()
    }
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

#[cfg(feature = "std")]
impl std::error::Error for DomainError {}

/// Zero-dependency inline error transformation helpers on `Result<T, DomainError>`.
pub trait DomainErrorExt<T> {
 /// Remaps a [`DomainError`] inline without requiring a verbose `match`.
 ///
 /// # Errors
 ///
 /// Returns the transformed [`DomainError`] if `self` is `Err`.
    fn map_domain<F>(self, f: F) -> Result<T, DomainError>
    where
        F: FnOnce(DomainError) -> DomainError;

 /// Filters a [`DomainError`] with a predicate, replacing non-matching errors.
 ///
 /// # Errors
 ///
 /// Returns the original error if `predicate(&err)` is `true`, or `fallback(err)` otherwise.
    fn with_filter<P, F>(self, predicate: P, fallback: F) -> Result<T, DomainError>
    where
        P: FnOnce(&DomainError) -> bool,
        F: FnOnce(DomainError) -> DomainError;
}

impl<T> DomainErrorExt<T> for Result<T, DomainError> {
    fn map_domain<F>(self, f: F) -> Result<T, DomainError>
    where
        F: FnOnce(DomainError) -> DomainError,
    {
        self.map_err(f)
    }

    fn with_filter<P, F>(self, predicate: P, fallback: F) -> Result<T, DomainError>
    where
        P: FnOnce(&DomainError) -> bool,
        F: FnOnce(DomainError) -> DomainError,
    {
        match self {
            Ok(v) => Ok(v),
            Err(e) => {
                if predicate(&e) {
                    Err(e)
                } else {
                    Err(fallback(e))
                }
            }
        }
    }
}
