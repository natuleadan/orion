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

