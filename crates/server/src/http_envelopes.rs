//! HTTP response helpers emitting validated pagination envelopes and headers.

use std::collections::BTreeMap;

use orion_codec::{JsonValue, parse_json};
use orion_contracts::{CursorEnvelope, DomainError, ErrorKind, OperationOutput, PageEnvelope};

fn validate_items_array(items_json_array: &str) -> Result<(), DomainError> {
    let parsed = parse_json(items_json_array).map_err(|_err| {
        DomainError::new(
            ErrorKind::InvalidInput,
            "PAGE_ITEMS_JSON_INVALID",
            "paginated items payload must be valid JSON",
        )
    })?;
    if !matches!(parsed, JsonValue::Array(_)) {
        return Err(DomainError::new(
            ErrorKind::InvalidInput,
            "PAGE_ITEMS_NOT_ARRAY",
            "paginated items payload must be a JSON array",
        ));
    }
    Ok(())
}

/// Builds a canonical `200 OK` JSON response wrapping an offset [`PageEnvelope`].
///
/// Emits `content-type: application/json`, `x-total-count`, `x-page-offset`,
/// and `x-page-limit` headers alongside `{"items":...,"meta":{...}}`.
///
/// # Errors
///
/// Returns [`DomainError`] (`InvalidInput`) when `items_json_array` is not a valid JSON array.
pub fn page_response<T>(
    envelope: &PageEnvelope<'_, T>,
    items_json_array: &str,
) -> Result<OperationOutput, DomainError> {
    validate_items_array(items_json_array)?;
    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("content-type"), String::from("application/json"));
    metadata.insert(String::from("x-total-count"), envelope.total().to_string());
    metadata.insert(String::from("x-page-offset"), envelope.offset().to_string());
    metadata.insert(String::from("x-page-limit"), envelope.limit().to_string());
    Ok(OperationOutput {
        status: 200,
        payload: envelope.to_json_with_items(items_json_array).into_bytes(),
        metadata,
    })
}

/// Builds a canonical `200 OK` JSON response wrapping a [`CursorEnvelope`].
///
/// Emits `content-type: application/json`, `x-page-limit`, and `x-next-cursor`
/// (when present) alongside `{"items":...,"meta":{...}}`.
///
/// # Errors
///
/// Returns [`DomainError`] (`InvalidInput`) when `items_json_array` is not a valid JSON array.
pub fn cursor_page_response<T>(
    envelope: &CursorEnvelope<'_, T>,
    items_json_array: &str,
) -> Result<OperationOutput, DomainError> {
    validate_items_array(items_json_array)?;
    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("content-type"), String::from("application/json"));
    metadata.insert(String::from("x-page-limit"), envelope.limit().to_string());
    if let Some(cursor) = envelope.next_cursor() {
        metadata.insert(
            String::from("x-next-cursor"),
            orion_security::HeaderSanitize::sanitize_component(cursor),
        );
    }
    Ok(OperationOutput {
        status: 200,
        payload: envelope.to_json_with_items(items_json_array).into_bytes(),
        metadata,
    })
}
