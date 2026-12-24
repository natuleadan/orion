//! Typed JSON body extraction with consumer-defined validation.
//!
//! [`ValidatedBody`] converts the buffered request body into a
//! consumer type through `TryFrom<JsonValue>` and then runs the
//! type's [`Validate`] rules, so binding and validation compose in
//! one step without proc-macros: the consumer writes both impls
//! by hand over the plain JSON value tree.

use core::fmt::Display;
use core::marker::PhantomData;

use orion_codec::{JsonValue, parse_json};
use orion_contracts::{DomainError, ErrorKind};

use crate::extract::SharedBody;

/// Consumer validation rules for a typed request body.
///
/// # Errors
///
/// Implementations return the [`DomainError`] the caller reports
/// when a rule fails; the error kind and code are the consumer's
/// choice.
pub trait Validate {
    /// Checks this value against the consumer's rules.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when any rule fails.
    fn validate(&self) -> Result<(), DomainError>;
}

/// Extractor binding a JSON body to `T` and validating the result.
///
/// # Examples
///
/// ```
/// use orion_codec::JsonValue;
/// use orion_contracts::{DomainError, ErrorKind};
/// use orion_transport_rest::extract::SharedBody;
/// use orion_transport_rest::validated_body::{Validate, ValidatedBody};
/// use orion_transport_rest::{HttpMethod, HttpRequest};
///
/// #[derive(Debug, PartialEq, Eq)]
/// struct CreateItem { name: String }
///
/// impl TryFrom<JsonValue> for CreateItem {
///     type Error = String;
///     fn try_from(value: JsonValue) -> Result<Self, String> {
///         match value {
///             JsonValue::Object(fields) => match fields.get("name") {
///                 Some(JsonValue::String(name)) => Ok(Self { name: name.clone() }),
///                 _ => Err(String::from("name must be a string")),
///             },
///             _ => Err(String::from("body must be an object")),
///         }
///     }
/// }
///
/// impl Validate for CreateItem {
///     fn validate(&self) -> Result<(), DomainError> {
///         if self.name.trim().is_empty() {
///             Err(DomainError::new(ErrorKind::InvalidInput, "NAME_BLANK", "name must not be blank"))
///         } else {
///             Ok(())
///         }
///     }
/// }
///
/// let request = HttpRequest::new(HttpMethod::Post, "/items", "", &[], br#"{"name":"amy"}"#, 0);
/// let body = SharedBody::from_request(&request);
/// let item = ValidatedBody::<CreateItem>::new().extract(&body).expect("valid body");
/// assert_eq!(item.name, "amy");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedBody<T> {
    marker: PhantomData<fn() -> T>,
}

impl<T> ValidatedBody<T> {
    /// Creates an extractor for bodies bound to `T`.
    #[must_use]
    pub const fn new() -> Self {
        Self { marker: PhantomData }
    }
}

impl<T> Default for ValidatedBody<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> ValidatedBody<T>
where
    T: TryFrom<JsonValue> + Validate,
    T::Error: Display,
{
    /// Parses, binds, and validates the shared body.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] with code `VALIDATION_BODY_JSON`
    /// when the body is not valid JSON, `VALIDATION_BODY_TYPED`
    /// when it does not convert into `T`, or the consumer's own
    /// error from [`Validate::validate`].
    pub fn extract(&self, body: &SharedBody) -> Result<T, DomainError> {
        let text = core::str::from_utf8(body.raw_bytes()).map_err(|_err| {
            DomainError::new(ErrorKind::InvalidInput, "VALIDATION_BODY_JSON", "request body is not valid JSON")
        })?;
        let value = parse_json(text.trim()).map_err(|_err| {
            DomainError::new(ErrorKind::InvalidInput, "VALIDATION_BODY_JSON", "request body is not valid JSON")
        })?;
        let typed = T::try_from(value).map_err(|err| {
            DomainError::with_owned_message(ErrorKind::InvalidInput, "VALIDATION_BODY_TYPED", err.to_string())
        })?;
        typed.validate()?;
        Ok(typed)
    }
}

#[cfg(test)]
mod tests {
    use orion_codec::JsonValue;
    use orion_contracts::{DomainError, ErrorKind};
    use crate::{HttpMethod, HttpRequest};

    use super::{Validate, ValidatedBody};
    use crate::extract::SharedBody;

    #[derive(Debug, PartialEq, Eq)]
    struct CreateOrder {
        quantity: u64,
    }

    impl TryFrom<JsonValue> for CreateOrder {
        type Error = String;

        fn try_from(value: JsonValue) -> Result<Self, String> {
            match value {
                JsonValue::Object(fields) => match fields.get("quantity") {
                    Some(JsonValue::Integer(n)) if *n >= 0 => Ok(Self { quantity: u64::try_from(*n).unwrap_or(0) }),
                    _ => Err(String::from("quantity must be a non-negative integer")),
                },
                _ => Err(String::from("body must be an object")),
            }
        }
    }

    impl Validate for CreateOrder {
        fn validate(&self) -> Result<(), DomainError> {
            if (1..=10).contains(&self.quantity) {
                Ok(())
            } else {
                Err(DomainError::new(ErrorKind::InvalidInput, "QUANTITY_RANGE", "quantity must be between 1 and 10"))
            }
        }
    }

    fn body_of(text: &str) -> SharedBody {
        let request = HttpRequest::new(HttpMethod::Post, "/orders", "", &[], text.as_bytes(), 0);
        SharedBody::from_request(&request)
    }

    #[test]
    fn binds_typed_value_and_runs_rules() {
        let extractor = ValidatedBody::<CreateOrder>::new();
        let ok = extractor.extract(&body_of(r#"{"quantity":3}"#)).expect("valid order");
        assert_eq!(ok, CreateOrder { quantity: 3 });
        let ruled = extractor.extract(&body_of(r#"{"quantity":99}"#)).expect_err("rule rejects");
        assert_eq!(ruled.code(), "QUANTITY_RANGE");
    }

    #[test]
    fn distinguishes_parse_binding_and_rule_failures() {
        let extractor = ValidatedBody::<CreateOrder>::new();
        assert_eq!(extractor.extract(&body_of("not json")).expect_err("parse").code(), "VALIDATION_BODY_JSON");
        assert_eq!(extractor.extract(&body_of(r#"{"quantity":"3"}"#)).expect_err("binding").code(), "VALIDATION_BODY_TYPED");
        assert_eq!(extractor.extract(&body_of("[1,2]")).expect_err("shape").code(), "VALIDATION_BODY_TYPED");
        assert_eq!(extractor.extract(&body_of("{}")).expect_err("missing").code(), "VALIDATION_BODY_TYPED");
    }
}
