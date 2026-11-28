//! Zero-dependency input validation constraints and decoded string wrappers.

use crate::error::{DomainError, ErrorKind};
use crate::limits::MaxBytes;

/// Structured validation failure for a single field or value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidationFailure {
    /// Machine-readable constraint code.
    pub code: &'static str,
    /// Human-readable failure reason.
    pub message: &'static str,
}

impl ValidationFailure {
    /// Converts this validation failure into a [`DomainError`].
    pub const fn into_domain_error(self) -> DomainError {
        DomainError::new(ErrorKind::InvalidInput, self.code, self.message)
    }
}

/// Anti-ReDoS declarative validation constraint without regex engines.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum Constraint {
    /// Inclusive UTF-8 byte length bounds.
    Length {
        /// Minimum allowed byte length.
        min: u64,
        /// Maximum allowed byte length.
        max: u64,
    },
    /// Inclusive signed 64-bit integer range.
    RangeI64 {
        /// Minimum allowed value.
        min: i64,
        /// Maximum allowed value.
        max: i64,
    },
    /// Inclusive unsigned 64-bit integer range.
    RangeU64 {
        /// Minimum allowed value.
        min: u64,
        /// Maximum allowed value.
        max: u64,
    },
    /// Basic structural email check (`local@domain.tld`, no whitespace or controls).
    Email,
    /// Basic URI scheme check (`scheme://host`, ASCII printable, no whitespace).
    Uri,
    /// Printable ASCII characters only (`0x20..=0x7e`).
    Ascii,
    /// ASCII alphanumeric characters only (`0-9`, `A-Z`, `a-z`).
    Alphanumeric,
    /// Must start with the given prefix.
    Prefix(&'static str),
    /// Must end with the given suffix.
    Suffix(&'static str),
    /// Must contain the given substring.
    Contains(&'static str),
    /// Must contain at least one non-whitespace character.
    NonBlank,
    /// Marker indicating nested DTO validation is required.
    Nested,
    /// Custom pure validation function.
    Custom(fn(&str) -> Result<(), ValidationFailure>),
}

impl PartialEq for Constraint {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Length { min: a1, max: a2 }, Self::Length { min: b1, max: b2 })
            | (Self::RangeU64 { min: a1, max: a2 }, Self::RangeU64 { min: b1, max: b2 }) => {
                a1 == b1 && a2 == b2
            }
            (Self::RangeI64 { min: a1, max: a2 }, Self::RangeI64 { min: b1, max: b2 }) => {
                a1 == b1 && a2 == b2
            }
            (Self::Email, Self::Email)
            | (Self::Uri, Self::Uri)
            | (Self::Ascii, Self::Ascii)
            | (Self::Alphanumeric, Self::Alphanumeric)
            | (Self::NonBlank, Self::NonBlank)
            | (Self::Nested, Self::Nested) => true,
            (Self::Prefix(a), Self::Prefix(b))
            | (Self::Suffix(a), Self::Suffix(b))
            | (Self::Contains(a), Self::Contains(b)) => a == b,
            (Self::Custom(a), Self::Custom(b)) => core::ptr::fn_addr_eq(*a, *b),
            _ => false,
        }
    }
}

impl Eq for Constraint {}

impl Constraint {
    /// Validates a string value against this constraint.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationFailure`] if the value violates the constraint.
    pub fn validate_str(&self, value: &str) -> Result<(), ValidationFailure> {
        match self {
            Self::Length { min, max } => {
                let len = u64::try_from(value.len()).unwrap_or(u64::MAX);
                if len < *min || len > *max {
                    return Err(ValidationFailure {
                        code: "CONSTRAINT_LENGTH",
                        message: "string length out of bounds",
                    });
                }
                Ok(())
            }
            Self::Email => validate_email(value),
            Self::Uri => validate_uri(value),
            Self::Ascii => {
                if value.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
                    Ok(())
                } else {
                    Err(ValidationFailure {
                        code: "CONSTRAINT_ASCII",
                        message: "value must contain only printable ASCII",
                    })
                }
            }
            Self::Alphanumeric => {
                if value.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    Ok(())
                } else {
                    Err(ValidationFailure {
                        code: "CONSTRAINT_ALPHANUMERIC",
                        message: "value must be ASCII alphanumeric",
                    })
                }
            }
            Self::Prefix(prefix) => {
                if value.starts_with(prefix) {
                    Ok(())
                } else {
                    Err(ValidationFailure {
                        code: "CONSTRAINT_PREFIX",
                        message: "value missing required prefix",
                    })
                }
            }
            Self::Suffix(suffix) => {
                if value.ends_with(suffix) {
                    Ok(())
                } else {
                    Err(ValidationFailure {
                        code: "CONSTRAINT_SUFFIX",
                        message: "value missing required suffix",
                    })
                }
            }
            Self::Contains(needle) => {
                if value.contains(needle) {
                    Ok(())
                } else {
                    Err(ValidationFailure {
                        code: "CONSTRAINT_CONTAINS",
                        message: "value missing required substring",
                    })
                }
            }
            Self::NonBlank => {
                if value.trim().is_empty() {
                    Err(ValidationFailure {
                        code: "CONSTRAINT_NON_BLANK",
                        message: "value must not be blank",
                    })
                } else {
                    Ok(())
                }
            }
            Self::Custom(f) => f(value),
            Self::RangeI64 { .. } | Self::RangeU64 { .. } | Self::Nested => Ok(()),
        }
    }

    /// Validates a signed 64-bit integer against range constraints.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationFailure`] if `value` is outside `RangeI64`.
    pub const fn validate_i64(&self, value: i64) -> Result<(), ValidationFailure> {
        if let Self::RangeI64 { min, max } = *self
            && (value < min || value > max)
        {
            return Err(ValidationFailure {
                code: "CONSTRAINT_RANGE_I64",
                message: "integer value out of bounds",
            });
        }
        Ok(())
    }

    /// Validates an unsigned 64-bit integer against range constraints.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationFailure`] if `value` is outside `RangeU64`.
    pub const fn validate_u64(&self, value: u64) -> Result<(), ValidationFailure> {
        if let Self::RangeU64 { min, max } = *self
            && (value < min || value > max)
        {
            return Err(ValidationFailure {
                code: "CONSTRAINT_RANGE_U64",
                message: "unsigned integer value out of bounds",
            });
        }
        Ok(())
    }
}

fn validate_email(value: &str) -> Result<(), ValidationFailure> {
    if value.len() > 254 || value.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(ValidationFailure {
            code: "CONSTRAINT_EMAIL",
            message: "invalid email format",
        });
    }
    let Some((local, domain)) = value.split_once('@') else {
        return Err(ValidationFailure {
            code: "CONSTRAINT_EMAIL",
            message: "email missing '@' separator",
        });
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
    {
        return Err(ValidationFailure {
            code: "CONSTRAINT_EMAIL",
            message: "invalid email local or domain part",
        });
    }
    Ok(())
}

fn validate_uri(value: &str) -> Result<(), ValidationFailure> {
    if value.is_empty() || value.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(ValidationFailure {
            code: "CONSTRAINT_URI",
            message: "invalid URI characters",
        });
    }
    let Some((scheme, rest)) = value.split_once("://") else {
        return Err(ValidationFailure {
            code: "CONSTRAINT_URI",
            message: "URI missing scheme separator",
        });
    };
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
        || rest.is_empty()
    {
        return Err(ValidationFailure {
            code: "CONSTRAINT_URI",
            message: "invalid URI scheme or authority",
        });
    }
    Ok(())
}

/// Trimmed, non-empty, length-bounded, and constraint-checked borrowed string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DecodedStr<'a>(&'a str);

impl<'a> DecodedStr<'a> {
    /// Trims `raw`, rejects empty or whitespace-only inputs, enforces `max_bytes`,
    /// and validates all provided `constraints`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] with [`ErrorKind::InvalidInput`] on any violation.
    pub fn parse(
        raw: &'a str,
        max_bytes: MaxBytes,
        constraints: &[Constraint],
    ) -> Result<Self, DomainError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "DECODED_STR_EMPTY",
                "string must not be empty or whitespace-only",
            ));
        }
        let len = u64::try_from(trimmed.len()).unwrap_or(u64::MAX);
        max_bytes.check(len)?;
        for constraint in constraints {
            constraint
                .validate_str(trimmed)
                .map_err(ValidationFailure::into_domain_error)?;
        }
        Ok(Self(trimmed))
    }

    /// Returns the validated, trimmed string slice.
    pub const fn as_str(&self) -> &'a str {
        self.0
    }
}

impl AsRef<str> for DecodedStr<'_> {
    fn as_ref(&self) -> &str {
        self.0
    }
}
