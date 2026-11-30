//! Composable path and query parameter pipes.

use core::marker::PhantomData;

use orion_contracts::{ParamKind, Uuid};

use crate::error::RestError;

/// Supported parameter conversions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "closed parameter pipe taxonomy")]
pub enum ValueTransformKind {
    /// Decimal integer.
    ParseInt,
    /// Boolean literal.
    ParseBool,
    /// RFC 9562 UUID.
    ParseUuid,
    /// Fallback when the input is empty.
    DefaultValue,
    /// Whitespace trimming.
    Trim,
}

impl From<ValueTransformKind> for ParamKind {
    fn from(kind: ValueTransformKind) -> Self {
        match kind {
            ValueTransformKind::ParseInt => Self::ParseInt,
            ValueTransformKind::ParseBool => Self::ParseBool,
            ValueTransformKind::ParseUuid => Self::ParseUuid,
            ValueTransformKind::DefaultValue => Self::DefaultValue,
            ValueTransformKind::Trim => Self::Trim,
        }
    }
}

/// Converts raw input `T` into a validated value `U`.
#[derive(Debug, Clone, Copy)]
pub struct ValueTransformer<T, U> {
    kind: ValueTransformKind,
    convert: fn(&str) -> Result<U, RestError>,
    default: Option<U>,
    source: PhantomData<T>,
}

impl<T, U> ValueTransformer<T, U>
where
    U: Clone,
{
    fn new(kind: ValueTransformKind, convert: fn(&str) -> Result<U, RestError>) -> Self {
        Self {
            kind,
            convert,
            default: None,
            source: PhantomData,
        }
    }

    /// Returns the configured conversion kind.
    #[must_use]
    pub const fn kind(&self) -> ValueTransformKind {
        self.kind
    }

    /// Returns the layer-neutral projection of this conversion.
    #[must_use]
    pub const fn as_param_kind(&self) -> ParamKind {
        match self.kind {
            ValueTransformKind::ParseInt => ParamKind::ParseInt,
            ValueTransformKind::ParseBool => ParamKind::ParseBool,
            ValueTransformKind::ParseUuid => ParamKind::ParseUuid,
            ValueTransformKind::DefaultValue => ParamKind::DefaultValue,
            ValueTransformKind::Trim => ParamKind::Trim,
        }
    }

    /// Supplies a fallback for empty inputs.
    #[must_use]
    pub fn with_default(mut self, default: U) -> Self {
        self.default = Some(default);
        self
    }

    /// Parses `raw`, applying trimming and the configured conversion.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] when the value is invalid.
    pub fn parse(&self, raw: &str) -> Result<U, RestError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            if let Some(ref default) = self.default {
                return Ok(default.clone());
            }
            return Err(RestError::BadRequest("empty parameter"));
        }
        (self.convert)(trimmed)
    }
}

/// Integer parameter pipe.
#[must_use]
pub fn parse_int<T>() -> ValueTransformer<T, i64> {
    ValueTransformer::new(ValueTransformKind::ParseInt, |raw| {
        raw.parse::<i64>()
            .map_err(|_e| RestError::BadRequest("invalid integer parameter"))
    })
}

/// Boolean parameter pipe.
#[must_use]
pub fn parse_bool<T>() -> ValueTransformer<T, bool> {
    ValueTransformer::new(ValueTransformKind::ParseBool, |raw| match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(RestError::BadRequest("invalid boolean parameter")),
    })
}

/// UUID parameter pipe.
#[must_use]
pub fn parse_uuid<T>() -> ValueTransformer<T, Uuid> {
    ValueTransformer::new(ValueTransformKind::ParseUuid, |raw| {
        Uuid::parse_str(raw).map_err(|_e| RestError::BadRequest("invalid uuid parameter"))
    })
}

/// Trimming string pipe.
#[must_use]
pub fn trim<T>() -> ValueTransformer<T, String> {
    ValueTransformer::new(ValueTransformKind::Trim, |raw| Ok(String::from(raw)))
}

/// Default-value pipe for `i64`.
#[must_use]
pub fn with_default<T>(fallback: i64) -> ValueTransformer<T, i64> {
    parse_int::<T>().with_default(fallback)
}

#[cfg(test)]
mod tests {
    use super::{parse_bool, parse_int, parse_uuid, trim, with_default};

    #[test]
    fn parameter_pipes_apply_all_five_variants() {
        assert_eq!(parse_int::<&str>().parse(" 42 ").ok(), Some(42));
        assert_eq!(parse_bool::<&str>().parse("true").ok(), Some(true));
        assert!(parse_uuid::<&str>().parse("not-a-uuid").is_err());
        assert_eq!(trim::<&str>().parse("  hi ").ok(), Some(String::from("hi")));
        assert_eq!(with_default::<&str>(7).parse("").ok(), Some(7));
        assert_eq!(
            parse_int::<&str>().as_param_kind(),
            orion_contracts::ParamKind::ParseInt
        );
    }
}
