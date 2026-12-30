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
    /// Finite IEEE-754 float.
    ParseFloat,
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
            ValueTransformKind::ParseFloat => Self::ParseFloat,
            ValueTransformKind::DefaultValue => Self::DefaultValue,
            ValueTransformKind::Trim => Self::Trim,
        }
    }
}

/// Trait implemented by single and chained parameter pipes.
pub trait ValueTransform {
    /// Produced typed value.
    type Output;

    /// Parses and transforms raw input text into [`Self::Output`].
    ///
    /// # Errors
    ///
    /// Returns [`RestError`] if any conversion stage rejects the input.
    fn apply(&self, raw: &str) -> Result<Self::Output, RestError>;
}

/// Composable multi-stage parameter pipe produced by [`ValueTransformer::and_then`].
#[derive(Debug, Clone, Copy)]
pub struct ChainedValueTransformers<P, F, O> {
    prior: P,
    next: F,
    output: PhantomData<fn() -> O>,
}

impl<P, F, O> ChainedValueTransformers<P, F, O>
where
    P: ValueTransform,
    F: Fn(P::Output) -> Result<O, RestError>,
{
    /// Appends another fallible transformation or validation stage.
    #[must_use]
    pub const fn and_then<O2, F2>(self, next: F2) -> ChainedValueTransformers<Self, F2, O2>
    where
        F2: Fn(O) -> Result<O2, RestError>,
    {
        ChainedValueTransformers {
            prior: self,
            next,
            output: PhantomData,
        }
    }

    /// Evaluates the full pipe chain on `raw`.
    ///
    /// # Errors
    ///
    /// Returns [`RestError`] from the first failing stage.
    pub fn parse(&self, raw: &str) -> Result<O, RestError> {
        let mid = self.prior.apply(raw)?;
        (self.next)(mid)
    }
}

impl<P, F, O> ValueTransform for ChainedValueTransformers<P, F, O>
where
    P: ValueTransform,
    F: Fn(P::Output) -> Result<O, RestError>,
{
    type Output = O;

    fn apply(&self, raw: &str) -> Result<Self::Output, RestError> {
        self.parse(raw)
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
            ValueTransformKind::ParseFloat => ParamKind::ParseFloat,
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

    /// Chains a fallible transformation or validation stage after this pipe.
    #[must_use]
    pub const fn and_then<O, F>(self, next: F) -> ChainedValueTransformers<Self, F, O>
    where
        F: Fn(U) -> Result<O, RestError>,
    {
        ChainedValueTransformers {
            prior: self,
            next,
            output: PhantomData,
        }
    }
}

impl<T, U: Clone> ValueTransform for ValueTransformer<T, U> {
    type Output = U;

    fn apply(&self, raw: &str) -> Result<Self::Output, RestError> {
        self.parse(raw)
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
    ValueTransformer::new(ValueTransformKind::ParseBool, |raw| {
        if raw.eq_ignore_ascii_case("true") {
            Ok(true)
        } else if raw.eq_ignore_ascii_case("false") {
            Ok(false)
        } else {
            Err(RestError::BadRequest("invalid boolean parameter"))
        }
    })
}

/// UUID parameter pipe.
#[must_use]
pub fn parse_uuid<T>() -> ValueTransformer<T, Uuid> {
    ValueTransformer::new(ValueTransformKind::ParseUuid, |raw| {
        Uuid::parse_str(raw).map_err(|_e| RestError::BadRequest("invalid uuid parameter"))
    })
}

/// Finite float parameter pipe (rejects `inf`/`nan` spellings).
#[must_use]
pub fn parse_float<T>() -> ValueTransformer<T, f64> {
    ValueTransformer::new(ValueTransformKind::ParseFloat, |raw| {
        let value: f64 = raw.parse().map_err(|_e| RestError::BadRequest("invalid float parameter"))?;
        if value.is_finite() {
            Ok(value)
        } else {
            Err(RestError::BadRequest("invalid float parameter"))
        }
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

/// Parses a bounded delimited list (e.g. `"1,2,3"`), rejecting inputs exceeding `max_items`.
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] if item count exceeds `max_items` or any element fails `item_parser`.
pub fn parse_array<T, F>(
    raw: &str,
    delimiter: char,
    max_items: usize,
    item_parser: F,
) -> Result<Vec<T>, RestError>
where
    F: Fn(&str) -> Result<T, RestError>,
{
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let cap = max_items.max(1);
    let mut out = Vec::new();
    for part in trimmed.split(delimiter) {
        if out.len() >= cap {
            return Err(RestError::BadRequest("array parameter exceeds maximum items"));
        }
        out.push(item_parser(part.trim())?);
    }
    Ok(out)
}

/// Validates that `raw` (trimmed, case-sensitive) matches one of `allowed` canonical variants.
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] when `raw` is not in `allowed`.
pub fn parse_enum<'a>(raw: &str, allowed: &[&'a str]) -> Result<&'a str, RestError> {
    let trimmed = raw.trim();
    allowed
        .iter()
        .copied()
        .find(|candidate| *candidate == trimmed)
        .ok_or(RestError::BadRequest("invalid enum parameter"))
}

#[cfg(test)]
mod tests {
    use super::{
        RestError, ValueTransform, parse_array, parse_bool, parse_enum, parse_float, parse_int,
        parse_uuid, trim, with_default,
    };

    #[test]
    fn parameter_pipes_apply_all_five_variants() {
        assert_eq!(parse_int::<&str>().parse(" 42 ").ok(), Some(42));
        assert_eq!(parse_bool::<&str>().parse("true").ok(), Some(true));
        assert_eq!(parse_bool::<&str>().parse("FALSE").ok(), Some(false));
        assert!(parse_bool::<&str>().parse("yes").is_err());
        assert!(parse_uuid::<&str>().parse("not-a-uuid").is_err());
        assert_eq!(parse_float::<&str>().parse("1.5").ok(), Some(1.5));
        assert!(parse_float::<&str>().parse("inf").is_err(), "non-finite rejected");
        assert!(parse_float::<&str>().parse("nan").is_err(), "nan rejected");
        assert_eq!(parse_float::<&str>().as_param_kind(), orion_contracts::ParamKind::ParseFloat);
        assert_eq!(trim::<&str>().parse("  hi ").ok(), Some(String::from("hi")));
        assert_eq!(with_default::<&str>(7).parse("").ok(), Some(7));
        assert_eq!(
            parse_int::<&str>().as_param_kind(),
            orion_contracts::ParamKind::ParseInt
        );

        let bounded_port = parse_int::<&str>()
            .and_then(|val| u16::try_from(val).map_err(|_e| RestError::BadRequest("out of range")))
            .and_then(|port| if port >= 1024 { Ok(port) } else { Err(RestError::BadRequest("privileged")) });
        assert_eq!(bounded_port.apply(" 8080 "), Ok(8080));
        assert_eq!(bounded_port.apply("80"), Err(RestError::BadRequest("privileged")));
        assert_eq!(bounded_port.apply("abc"), Err(RestError::BadRequest("invalid integer parameter")));

        assert_eq!(
            parse_array("10, 20, 30", ',', 4, |s| parse_int::<&str>().apply(s)),
            Ok(vec![10, 20, 30])
        );
        assert!(parse_array("1,2,3", ',', 2, |s| parse_int::<&str>().apply(s)).is_err());
        assert_eq!(parse_enum(" active ", &["active", "paused"]), Ok("active"));
        assert!(parse_enum("deleted", &["active", "paused"]).is_err());
    }
}
