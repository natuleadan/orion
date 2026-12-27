//! Assertion adapters over [`HarnessResponse`] for harness tests.
//!
//! The helpers follow the house style of the existing header
//! assertions: they return `Err(DomainError)` with a stable
//! `HARNESS_*` code instead of panicking, so a harness test can
//! mix them with `?` or assert on the failure itself.

use std::collections::BTreeMap;

use orion_codec::json::{JsonValue, parse_json};
use orion_contracts::{DomainError, ErrorKind};

use crate::harness::HarnessResponse;

/// Typed conversion from a strict `orion-codec` [`JsonValue`] without `serde`.
pub trait FromJsonValue: Sized {
    /// Decodes a value of `Self` from `value`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`InvalidInput`, `HARNESS_JSON_TYPE`) when the shape mismatches.
    fn from_json(value: &JsonValue) -> Result<Self, DomainError>;
}

fn json_type_err(msg: &'static str) -> DomainError {
    DomainError::new(ErrorKind::InvalidInput, "HARNESS_JSON_TYPE", msg)
}

impl FromJsonValue for JsonValue {
    fn from_json(value: &JsonValue) -> Result<Self, DomainError> {
        Ok(value.clone())
    }
}

impl FromJsonValue for String {
    fn from_json(value: &JsonValue) -> Result<Self, DomainError> {
        match value {
            JsonValue::String(s) => Ok(s.clone()),
            _ => Err(json_type_err("expected json string")),
        }
    }
}

impl FromJsonValue for i64 {
    fn from_json(value: &JsonValue) -> Result<Self, DomainError> {
        value.as_i64().ok_or_else(|| json_type_err("expected json integer"))
    }
}

impl FromJsonValue for u64 {
    fn from_json(value: &JsonValue) -> Result<Self, DomainError> {
        value.as_u64().ok_or_else(|| json_type_err("expected non-negative json integer"))
    }
}

impl FromJsonValue for bool {
    fn from_json(value: &JsonValue) -> Result<Self, DomainError> {
        match value {
            JsonValue::Bool(b) => Ok(*b),
            _ => Err(json_type_err("expected json bool")),
        }
    }
}

impl<T: FromJsonValue> FromJsonValue for Vec<T> {
    fn from_json(value: &JsonValue) -> Result<Self, DomainError> {
        let JsonValue::Array(items) = value else {
            return Err(json_type_err("expected json array"));
        };
        items.iter().map(T::from_json).collect()
    }
}

impl<T: FromJsonValue> FromJsonValue for BTreeMap<String, T> {
    fn from_json(value: &JsonValue) -> Result<Self, DomainError> {
        let JsonValue::Object(map) = value else {
            return Err(json_type_err("expected json object"));
        };
        let mut out = Self::new();
        for (k, v) in map {
            out.insert(k.clone(), T::from_json(v)?);
        }
        Ok(out)
    }
}

impl HarnessResponse {
    /// Checks the status line against `expected`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`InvalidInput`, `HARNESS_STATUS_MISMATCH`)
    /// if the code we got is not the code we wanted.
    pub fn status_matches(&self, expected: u16) -> Result<(), DomainError> {
        if self.status != expected {
            return Err(DomainError::with_owned_message(
                ErrorKind::InvalidInput,
                "HARNESS_STATUS_MISMATCH",
                format!("expected status {expected} but got {}", self.status),
            ));
        }
        Ok(())
    }

    /// Checks that header `name` (any letter case) holds exactly `expected`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`InvalidInput`, `HARNESS_HEADER_MISMATCH`)
    /// if that header is absent or carries a different value.
    pub fn header_matches(&self, name: &str, expected: &str) -> Result<(), DomainError> {
        let lower = name.to_ascii_lowercase();
        match self.headers.get(&lower) {
            Some(actual) if actual == expected => Ok(()),
            Some(actual) => Err(DomainError::with_owned_message(
                ErrorKind::InvalidInput,
                "HARNESS_HEADER_MISMATCH",
                format!("header {lower} expected {expected} but got {actual}"),
            )),
            None => Err(DomainError::with_owned_message(
                ErrorKind::InvalidInput,
                "HARNESS_HEADER_MISMATCH",
                format!("header {lower} expected {expected} but missing"),
            )),
        }
    }

    /// Asserts the body contains `needle` as text.
    ///
    /// The body is decoded lossily, which is sufficient for test
    /// assertions over textual payloads.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`InvalidInput`, `HARNESS_BODY_MISSING`)
    /// when the needle does not appear in the body.
    pub fn body_has_fragment(&self, needle: &str) -> Result<(), DomainError> {
        let text = String::from_utf8_lossy(&self.body);
        if text.contains(needle) {
            return Ok(());
        }
        Err(DomainError::with_owned_message(
            ErrorKind::InvalidInput,
            "HARNESS_BODY_MISSING",
            format!("response body does not contain {needle:?}"),
        ))
    }

    /// Compares the decoded body with `expected_json` as parsed JSON values.
    ///
    /// Both sides are parsed with the strict `orion-codec` parser,
    /// so object key order is irrelevant while numbers compare by
    /// parsed form (`1` and `1.0` are different values).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`InvalidInput`, `HARNESS_JSON_INVALID`)
    /// if either text fails to parse as JSON, or
    /// (`InvalidInput`, `HARNESS_JSON_MISMATCH`) when the parsed
    /// values are unequal.
    pub fn json_body_matches(&self, expected_json: &str) -> Result<(), DomainError> {
        let actual = self.parse_body_json()?;
        let expected = parse_json(expected_json).map_err(|_error| {
            DomainError::new(ErrorKind::InvalidInput, "HARNESS_JSON_INVALID", "expected value is not valid json")
        })?;
        if actual != expected {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "HARNESS_JSON_MISMATCH",
                "response body json differs from expected value",
            ));
        }
        Ok(())
    }

    /// Checks the error envelope's `code` member against `expected`.
    ///
    /// Expects an RFC 9457 shaped body (`{"code": "...", ...}`) as
    /// produced by the framework error envelope.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`InvalidInput`, `HARNESS_JSON_INVALID`)
    /// if the body does not decode to a JSON object, or
    /// (`InvalidInput`, `HARNESS_ERROR_CODE_MISMATCH`) when its
    /// `code` member holds something else (or is missing).
    pub fn error_code_matches(&self, expected: &str) -> Result<(), DomainError> {
        let parsed = self.parse_body_json()?;
        let actual = match &parsed {
            JsonValue::Object(fields) => match fields.get("code") {
                Some(JsonValue::String(code)) => Some(code.as_str()),
                _ => None,
            },
            _ => None,
        };
        if actual == Some(expected) {
            return Ok(());
        }
        Err(DomainError::with_owned_message(
            ErrorKind::InvalidInput,
            "HARNESS_ERROR_CODE_MISMATCH",
            format!("expected error code {expected} but got {}", actual.unwrap_or("<missing>")),
        ))
    }

    /// Parses the response body as a [`JsonValue`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`InvalidInput`, `HARNESS_JSON_INVALID`) on invalid UTF-8 or JSON.
    pub fn body_json_value(&self) -> Result<JsonValue, DomainError> {
        self.parse_body_json()
    }

    /// Decodes the response body into `T` via [`FromJsonValue`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when parsing fails or the JSON shape mismatches `T`.
    pub fn body_as_json<T: FromJsonValue>(&self) -> Result<T, DomainError> {
        let value = self.parse_body_json()?;
        T::from_json(&value)
    }

    /// Asserts that the response body decodes as `T` and equals `expected`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`HARNESS_JSON_INVALID`, `HARNESS_JSON_TYPE`, or
    /// `HARNESS_JSON_MISMATCH`).
    pub fn json_body_typed_matches<T: FromJsonValue + PartialEq>(&self, expected: &T) -> Result<(), DomainError> {
        let actual: T = self.body_as_json()?;
        if &actual != expected {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "HARNESS_JSON_MISMATCH",
                "decoded response json differs from expected value",
            ));
        }
        Ok(())
    }

    fn parse_body_json(&self) -> Result<JsonValue, DomainError> {
        let text = std::str::from_utf8(&self.body).map_err(|_error| {
            DomainError::new(ErrorKind::InvalidInput, "HARNESS_JSON_INVALID", "response body is not valid utf-8")
        })?;
        parse_json(text).map_err(|_error| {
            DomainError::new(ErrorKind::InvalidInput, "HARNESS_JSON_INVALID", "response body is not valid json")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::FromJsonValue;
    use orion_codec::JsonValue;

    #[test]
    fn raw_number_extracts_to_i64_and_u64() {
        let big = JsonValue::RawNumber(String::from("18446744073709551615"));
        assert_eq!(u64::from_json(&big), Ok(u64::MAX), "u64 extracts raw lexeme at max");
        assert!(i64::from_json(&big).is_err(), "i64 rejects raw lexeme above its max");
        let below = JsonValue::RawNumber(String::from("-9223372036854775809"));
        assert!(i64::from_json(&below).is_err(), "i64 rejects raw lexeme below its min");
        let small = JsonValue::RawNumber(String::from("42"));
        assert_eq!(i64::from_json(&small), Ok(42), "in-range raw lexeme extracts to i64");
    }
}
