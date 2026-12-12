//! Driver value and dialect types shared by the port and adapters.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

/// Typed scalar value exchanged with a [`super::DriverPort`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DataValue {
    /// Null value.
    Null,
    /// Boolean value.
    Bool(bool),
    /// Signed 64-bit integer.
    I64(i64),
    /// Fixed-point decimal (`value`, `scale`).
    Decimal(i128, u8),
    /// UTF-8 text.
    Text(String),
    /// Opaque byte buffer.
    Bytes(Vec<u8>),
    /// 128-bit UUID bytes.
    Uuid([u8; 16]),
    /// Unix timestamp in milliseconds.
    Timestamp(i64),
}

/// A single row returned by [`super::DriverPort::execute_query`].
pub type DriverRow = BTreeMap<String, DataValue>;


/// Returns the text value of `column`, if present and textual.
#[must_use]
pub fn row_text<'a>(row: &'a DriverRow, column: &str) -> Option<&'a str> {
    match row.get(column) {
        Some(DataValue::Text(text)) => Some(text.as_str()),
        _ => None,
    }
}

/// Returns the integer value of `column`, if present and integral.
#[must_use]
pub fn row_i64(row: &DriverRow, column: &str) -> Option<i64> {
    match row.get(column) {
        Some(DataValue::I64(number)) => Some(*number),
        _ => None,
    }
}

/// Returns the boolean value of `column`, if present and boolean.
#[must_use]
pub fn row_bool(row: &DriverRow, column: &str) -> Option<bool> {
    match row.get(column) {
        Some(DataValue::Bool(flag)) => Some(*flag),
        _ => None,
    }
}

/// Returns the byte value of `column`, if present and textual or binary.
#[must_use]
pub fn row_bytes<'a>(row: &'a DriverRow, column: &str) -> Option<&'a [u8]> {
    match row.get(column) {
        Some(DataValue::Bytes(bytes)) => Some(bytes.as_slice()),
        Some(DataValue::Text(text)) => Some(text.as_bytes()),
        _ => None,
    }
}

/// Returns the UUID bytes of `column`, if present and a UUID value.
#[must_use]
pub fn row_uuid(row: &DriverRow, column: &str) -> Option<[u8; 16]> {
    match row.get(column) {
        Some(DataValue::Uuid(bytes)) => Some(*bytes),
        _ => None,
    }
}

/// Returns the millisecond timestamp of `column`, if present and temporal.
#[must_use]
pub fn row_timestamp_ms(row: &DriverRow, column: &str) -> Option<i64> {
    match row.get(column) {
        Some(DataValue::Timestamp(ms)) => Some(*ms),
        Some(DataValue::I64(number)) => Some(*number),
        _ => None,
    }
}

/// SQL dialect placeholder style a driver binds parameters with.
///
/// The typed helper never renders SQL; the marker is a capability
/// adapters publish so compositions can assert dialect parity and
/// equivalence suites can run the same operations over drivers
/// with different markers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DialectMarker {
    /// `?` positional placeholders.
    Question,
    /// `$1`, `$2`, ... numbered placeholders.
    Numbered,
    /// Named placeholders (`:name` style rendering is adapter-owned).
    Named,
}

