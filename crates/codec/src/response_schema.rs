//! Opt-in response schema validation keyed by `(status, media_type)` (`no_std` + `alloc`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use orion_contracts::schema::SchemaDescriptor;

use crate::error::CodecError;
use crate::json::parse_json;
use crate::validate::validate_json;

/// Enforcement mode for outbound response schema validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ResponseSchemaMode {
    /// Only validate when a matching `(status, media_type)` schema is registered.
    #[default]
    Permissive,
    /// Reject responses whose `(status, media_type)` has no registered schema or fails validation.
    FailClosed,
}

/// Registry mapping `(HTTP status, lowercase media_type)` to static [`SchemaDescriptor`] contracts.
#[derive(Debug, Clone, Default)]
pub struct ResponseSchemaRegistry {
    schemas: BTreeMap<(u16, String), &'static SchemaDescriptor>,
}

impl ResponseSchemaRegistry {
    /// Creates an empty response schema registry.
    #[must_use]
    pub const fn new() -> Self {
        Self { schemas: BTreeMap::new() }
    }

    /// Registers `schema` for `(status, media_type)` (normalized lowercase `type/subtype`).
    #[must_use]
    pub fn register(
        mut self,
        status: u16,
        media_type: &str,
        schema: &'static SchemaDescriptor,
    ) -> Self {
        let bare = normalize_media_key(media_type);
        self.schemas.insert((status, bare), schema);
        self
    }

    /// Returns `true` when no response schemas are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.schemas.is_empty()
    }

    /// Validates `body` for `(status, media_type)` under `mode`.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError::InvalidUtf8`] or [`CodecError::InvalidJson`] when `FailClosed`
    /// has no matching schema or when JSON parsing / schema validation fails.
    pub fn validate_response(
        &self,
        mode: ResponseSchemaMode,
        status: u16,
        media_type: &str,
        body: &[u8],
    ) -> Result<(), CodecError> {
        let bare = normalize_media_key(media_type);
        let Some(&descriptor) = self.schemas.get(&(status, bare)) else {
            return match mode {
                ResponseSchemaMode::Permissive => Ok(()),
                ResponseSchemaMode::FailClosed => Err(CodecError::InvalidJson),
            };
        };
        let text = core::str::from_utf8(body).map_err(|_e| CodecError::InvalidUtf8)?;
        let value = parse_json(text)?;
        validate_json(&value, descriptor).map_err(|_e| CodecError::InvalidJson)?;
        Ok(())
    }
}

/// Normalizes all field names in a header [`SchemaDescriptor`] to ASCII lowercase.
#[must_use]
pub fn normalize_header_schema_names(descriptor: &SchemaDescriptor) -> Vec<String> {
    descriptor
        .fields
        .iter()
        .map(|field| field.name.to_ascii_lowercase())
        .collect()
}

fn normalize_media_key(raw: &str) -> String {
    raw.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::{ResponseSchemaMode, ResponseSchemaRegistry, normalize_header_schema_names};
    use alloc::string::String;
    use orion_contracts::schema::{
        FieldDescriptor, Presence, PrimitiveKind, SchemaDescriptor, SchemaNode, Sensitivity,
        UnknownFieldsPolicy,
    };
    use orion_contracts::ProjectionRole;

    static INT_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::I64);
    static STR_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);

    static USER_SCHEMA: SchemaDescriptor = SchemaDescriptor {
        name: "User",
        unknown_fields: UnknownFieldsPolicy::Reject,
        fields: &[FieldDescriptor {
            name: "id",
            alias: None,
            schema: &INT_NODE,
            presence: Presence::Required,
            default_value: None,
            sensitivity: Sensitivity::Normal,
            min_role: ProjectionRole::Public,
            constraints: &[],
        }],
    };

    static HEADER_SCHEMA: SchemaDescriptor = SchemaDescriptor {
        name: "Headers",
        unknown_fields: UnknownFieldsPolicy::Reject,
        fields: &[FieldDescriptor {
            name: "X-Request-Id",
            alias: None,
            schema: &STR_NODE,
            presence: Presence::Required,
            default_value: None,
            sensitivity: Sensitivity::Normal,
            min_role: ProjectionRole::Public,
            constraints: &[],
        }],
    };

    #[test]
    fn fail_closed_rejects_unregistered_and_invalid_responses() {
        let reg = ResponseSchemaRegistry::new().register(200, "Application/JSON", &USER_SCHEMA);
        assert!(reg.validate_response(ResponseSchemaMode::FailClosed, 200, "application/json; charset=utf-8", br#"{"id":1}"#).is_ok());
        assert!(reg.validate_response(ResponseSchemaMode::FailClosed, 200, "application/json", br#"{"id":"bad"}"#).is_err());
        assert!(reg.validate_response(ResponseSchemaMode::FailClosed, 201, "application/json", b"{}").is_err());
        assert!(reg.validate_response(ResponseSchemaMode::Permissive, 201, "application/json", b"{}").is_ok());
        assert_eq!(normalize_header_schema_names(&HEADER_SCHEMA), alloc::vec![String::from("x-request-id")]);
    }
}
