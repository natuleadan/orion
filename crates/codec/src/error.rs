//! Error types for `orion-codec`.

use core::fmt;

use orion_contracts::{DomainError, ErrorKind};

/// Errors produced during encoding, decoding, or bounded decompression.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CodecError {
 /// Input is not valid UTF-8.
    InvalidUtf8,
 /// Input exceeds configured byte or nesting limits.
    SizeLimitExceeded,
 /// JSON syntax or surrogate pair is invalid.
    InvalidJson,
 /// Duplicate object key encountered while strict mode is enabled.
    DuplicateKey,
 /// Non-finite floating point value (`NaN` or `Infinity`).
    NonFiniteNumber,
 /// TOML syntax or size literal is invalid.
    InvalidToml,
 /// Recursive or malformed `${VAR}` environment expansion.
    RecursiveEnvVar,
 /// Required `${VAR}` environment variable is missing.
    MissingEnvVar,
 /// Plaintext secret detected in operational configuration.
    PlaintextSecret,
 /// Configuration key outside the operational allowlist.
    UnknownKey,
 /// Malformed SSE event frame or oversized event buffer.
    InvalidSseFrame,
 /// Compressed payload is corrupt or exceeds the anti-bomb output cap.
    DecompressionBomb,
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 input"),
            Self::SizeLimitExceeded => f.write_str("codec size or depth limit exceeded"),
            Self::InvalidJson => f.write_str("invalid JSON payload"),
            Self::DuplicateKey => f.write_str("duplicate JSON object key"),
            Self::NonFiniteNumber => f.write_str("non-finite floating point number"),
            Self::InvalidToml => f.write_str("invalid TOML configuration"),
            Self::RecursiveEnvVar => f.write_str("recursive or invalid environment variable reference"),
            Self::MissingEnvVar => f.write_str("missing required environment variable"),
            Self::PlaintextSecret => f.write_str("plaintext secret forbidden in configuration"),
            Self::UnknownKey => f.write_str("unknown configuration key"),
            Self::InvalidSseFrame => f.write_str("invalid or oversized SSE frame"),
            Self::DecompressionBomb => f.write_str("corrupt or oversized compressed payload"),
        }
    }
}

impl core::error::Error for CodecError {}

impl From<CodecError> for DomainError {
    fn from(err: CodecError) -> Self {
        let (kind, code, msg) = match err {
            CodecError::InvalidUtf8 => (ErrorKind::InvalidInput, "CODEC_UTF8", "invalid UTF-8 input"),
            CodecError::SizeLimitExceeded => {
                (ErrorKind::InvalidInput, "CODEC_LIMIT", "codec size or depth limit exceeded")
            }
            CodecError::InvalidJson => (ErrorKind::InvalidInput, "CODEC_JSON", "invalid JSON payload"),
            CodecError::DuplicateKey => {
                (ErrorKind::InvalidInput, "CODEC_DUPLICATE_KEY", "duplicate JSON object key")
            }
            CodecError::NonFiniteNumber => {
                (ErrorKind::InvalidInput, "CODEC_NON_FINITE", "non-finite floating point number")
            }
            CodecError::InvalidToml => (ErrorKind::InvalidInput, "CODEC_TOML", "invalid TOML configuration"),
            CodecError::RecursiveEnvVar => {
                (ErrorKind::InvalidInput, "CODEC_ENV_RECURSION", "recursive environment variable")
            }
            CodecError::MissingEnvVar => {
                (ErrorKind::InvalidInput, "CODEC_ENV_MISSING", "missing required environment variable")
            }
            CodecError::PlaintextSecret => {
                (ErrorKind::InvalidInput, "CODEC_PLAINTEXT_SECRET", "plaintext secret forbidden")
            }
            CodecError::UnknownKey => {
                (ErrorKind::InvalidInput, "CONFIG_UNKNOWN_KEY", "unknown configuration key")
            }
            CodecError::InvalidSseFrame => {
                (ErrorKind::InvalidInput, "CODEC_SSE_FRAME", "invalid SSE frame")
            }
            CodecError::DecompressionBomb => {
                (ErrorKind::InvalidInput, "CODEC_DECOMPRESSION_BOMB", "decompression limit exceeded")
            }
        };
        Self::new(kind, code, msg)
    }
}

#[cfg(test)]
mod tests {
    use super::CodecError;

    #[test]
    fn codec_error_implements_core_error_unconditionally() {
        fn assert_core_error<T: core::error::Error>() {}
        assert_core_error::<CodecError>();
    }
}
