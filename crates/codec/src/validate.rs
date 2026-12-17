//! Schema-driven validation of decoded JSON and string maps.
//!
//! [`validate_json`] walks a [`JsonValue`] against its
//! [`SchemaDescriptor`]: presence, declarative [`Constraint`]s, and
//! real nested recursion through object, sequence, map, and enum
//! payload schemas. Failures are `422` [`DomainError`]s whose message
//! carries the JSON-ish path (`$.profile.gov_id`, `$.items[2]`).
//! [`validate_str_map`] applies the same catalog to flat text maps
//! (query/form values): string constraints run verbatim, ranges parse
//! from text, and nested schemas reject present values because text
//! maps cannot express them.
//!
//! Constraint kinds match by value shape: string constraints measure
//! scalar text (numbers and booleans via their text representation,
//! and `Custom` receives that representation), range constraints
//! require JSON integers (or parseable text in string maps), and
//! mismatched kinds are `VALIDATION_TYPE` errors. A present `null`
//! on an `Option`/`Patch` field skips constraints entirely.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use orion_contracts::{
    Constraint, DomainError, ErrorKind, FieldDescriptor, Presence, PrimitiveKind, SchemaDescriptor,
    SchemaNode, UnknownFieldsPolicy, Uuid, ValidationFailure,
};

use crate::json::JsonValue;

fn failure(path: &str, code: &'static str, message: &str) -> DomainError {
    DomainError::with_owned_message(
        ErrorKind::InvalidInput,
        code, alloc::format!("{path}: {message}"),
    )
}

fn constraint_failure(path: &str, failure: &ValidationFailure) -> DomainError {
    DomainError::with_owned_message(
        ErrorKind::InvalidInput,
        failure.code, alloc::format!("{path}: {}", failure.message),
    )
}

fn type_failure(path: &str, expected: &str) -> DomainError {
    failure(path, "VALIDATION_TYPE", &alloc::format!("expected {expected}"))
}

/// Validates a JSON value against a root DTO schema.
///
/// # Errors
///
/// Returns a `422` [`DomainError`] on the first violation: missing
/// required fields, constraint failures, type mismatches, unknown
/// fields under [`UnknownFieldsPolicy::Reject`], or enum shape errors.
///
/// # Examples
///
/// ```
/// use orion_codec::validate::validate_json;
/// use orion_codec::parse_json;
/// use orion_contracts::{
///     FieldDescriptor, Presence, PrimitiveKind, SchemaDescriptor, SchemaNode, Sensitivity,
///     UnknownFieldsPolicy,
/// };
///
/// static STR: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
/// static FIELDS: &[FieldDescriptor] = &[FieldDescriptor {
///     name: "name",
///     alias: None,
///     schema: &STR,
///     presence: Presence::Required,
///     sensitivity: Sensitivity::Normal,
///     constraints: &[orion_contracts::Constraint::NonBlank],
///     default_value: None,
///     min_role: orion_contracts::ProjectionRole::Public,
/// }];
/// static DTO: SchemaDescriptor = SchemaDescriptor {
///     name: "Account",
///     unknown_fields: UnknownFieldsPolicy::Reject,
///     fields: FIELDS,
/// };
///
/// let valid = parse_json(r#"{"name":"amy"}"#).expect("valid json");
/// assert!(validate_json(&valid, &DTO).is_ok());
/// let blank = parse_json(r#"{"name":" "}"#).expect("valid json");
/// assert_eq!(validate_json(&blank, &DTO).expect_err("blank rejected").code(), "CONSTRAINT_NON_BLANK");
/// ```
pub fn validate_json(value: &JsonValue, schema: &SchemaDescriptor) -> Result<(), DomainError> {
    match value {
        JsonValue::Object(map) => validate_object(map, schema, "$"),
        _ => Err(type_failure("$", "object")),
    }
}

fn field_key<'a>(map: &'a BTreeMap<String, JsonValue>, field: &FieldDescriptor) -> Option<&'a str> {
    if map.contains_key(field.name) {
        return Some(field.name);
    }
    field.alias.filter(|alias| map.contains_key(*alias))
}

fn validate_object(map: &BTreeMap<String, JsonValue>, schema: &SchemaDescriptor, path: &str) -> Result<(), DomainError> {
    for field in schema.fields {
        match field_key(map, field) {
            Some(key) => validate_field(&map[key], field, &alloc::format!("{path}.{key}"))?,
            None if matches!(field.presence, Presence::Required) => {
                return Err(failure(path, "VALIDATION_REQUIRED", &alloc::format!("{} is required", field.name)));
            }
            None => {}
        }
    }
    if matches!(schema.unknown_fields, UnknownFieldsPolicy::Reject) {
        for key in map.keys() {
            let declared = schema.fields.iter().any(|field| field.name == key.as_str() || field.alias == Some(key.as_str()));
            if !declared {
                return Err(failure(&alloc::format!("{path}.{key}"), "VALIDATION_UNKNOWN_FIELD", &alloc::format!("{key} is not declared")));
            }
        }
    }
    Ok(())
}

fn validate_field(value: &JsonValue, field: &FieldDescriptor, path: &str) -> Result<(), DomainError> {
    // A present null on an Option/Patch field is a legitimate absent
    // value: constraints describe present values, so they skip it.
    let nullable_null = matches!(value, JsonValue::Null)
        && matches!(field.schema, SchemaNode::Option(_) | SchemaNode::Patch(_));
    if !nullable_null {
        for constraint in field.constraints {
            validate_constraint_json(constraint, value, path)?;
        }
    }
    validate_node(value, field.schema, path)
}

fn scalar_text(value: &JsonValue) -> Option<String> {
    match value {
        JsonValue::String(text) => Some(text.clone()),
        JsonValue::Integer(number) => Some(number.to_string()),
        JsonValue::Float(number) => Some(number.to_string()),
        JsonValue::RawNumber(lexeme) => Some(lexeme.clone()),
        JsonValue::Bool(flag) => Some(flag.to_string()),
        JsonValue::Null | JsonValue::Array(_) | JsonValue::Object(_) => None,
    }
}

fn validate_constraint_json(constraint: &Constraint, value: &JsonValue, path: &str) -> Result<(), DomainError> {
    match constraint {
        Constraint::Nested => Ok(()),
        Constraint::RangeI64 { .. } => match value {
            JsonValue::Integer(number) => {
                constraint.validate_i64(*number).map_err(|f| constraint_failure(path, &f))
            }
            _ => Err(type_failure(path, "integer for range constraint")),
        },
        Constraint::RangeU64 { .. } => match value {
            JsonValue::Integer(number) if *number >= 0 => constraint
                .validate_u64(u64::try_from(*number).unwrap_or(u64::MAX))
                .map_err(|f| constraint_failure(path, &f)),
            JsonValue::Integer(_) => {
                Err(failure(path, "CONSTRAINT_RANGE_U64", "unsigned integer value out of bounds"))
            }
            JsonValue::RawNumber(lexeme) => match lexeme.parse::<u64>() {
                Ok(number) => constraint.validate_u64(number).map_err(|f| constraint_failure(path, &f)),
                Err(_) => Err(failure(path, "CONSTRAINT_RANGE_U64", "unsigned integer value out of bounds")),
            },
            _ => Err(type_failure(path, "unsigned integer for range constraint")),
        },
        _ => match scalar_text(value) {
            Some(text) => constraint.validate_str(&text).map_err(|f| constraint_failure(path, &f)),
            None => Err(type_failure(path, "scalar for string constraint")),
        },
    }
}

fn validate_node(value: &JsonValue, node: &SchemaNode, path: &str) -> Result<(), DomainError> {
    match node {
        SchemaNode::Primitive(kind) => validate_primitive(value, *kind, path),
        SchemaNode::Option(inner) | SchemaNode::Patch(inner) => {
            if matches!(value, JsonValue::Null) {
                Ok(())
            } else {
                validate_node(value, inner, path)
            }
        }
        SchemaNode::Sequence(inner) => match value {
            JsonValue::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    validate_node(item, inner, &alloc::format!("{path}[{index}]"))?;
                }
                Ok(())
            }
            _ => Err(type_failure(path, "array")),
        },
        SchemaNode::Map(_, value_node) => match value {
            JsonValue::Object(map) => {
                for (key, item) in map {
                    validate_node(item, value_node, &alloc::format!("{path}[{key}]"))?;
                }
                Ok(())
            }
            _ => Err(type_failure(path, "object")),
        },
        SchemaNode::Object(descriptor) => match value {
            JsonValue::Object(map) => validate_object(map, descriptor, path),
            _ => Err(type_failure(path, "object")),
        },
        SchemaNode::Enum(variants) => validate_enum(value, variants, path),
        _ => Err(failure(path, "VALIDATION_TYPE", "unsupported schema node")),
    }
}

fn validate_enum(
    value: &JsonValue,
    variants: &[orion_contracts::VariantDescriptor],
    path: &str,
) -> Result<(), DomainError> {
    match value {
        JsonValue::Object(map) if map.len() == 1 => {
            let (key, payload) = map.iter().next().expect("single entry checked");
            let Some(variant) = variants.iter().find(|v| v.name == key.as_str()) else {
                return Err(failure(path, "VALIDATION_ENUM", &alloc::format!("unknown variant {key}")));
            };
            match variant.payload {
                Some(node) => validate_node(payload, node, &alloc::format!("{path}.{key}")),
                None if matches!(payload, JsonValue::Null) => Ok(()),
                None => Err(type_failure(path, "null payload for unit variant")),
            }
        }
        JsonValue::String(name) => {
            let unit = variants
                .iter()
                .any(|v| v.name == name.as_str() && v.payload.is_none());
            if unit {
                Ok(())
            } else {
                Err(failure(path, "VALIDATION_ENUM", &alloc::format!("unknown variant {name}")))
            }
        }
        _ => Err(type_failure(path, "enum value")),
    }
}

fn validate_raw_number(lexeme: &str, kind: PrimitiveKind, path: &str) -> Result<(), DomainError> {
    let ok = match kind {
        PrimitiveKind::U64 => lexeme.parse::<u64>().is_ok(),
        PrimitiveKind::F64 => lexeme.parse::<f64>().is_ok_and(f64::is_finite),
        _ => false,
    };
    if ok { Ok(()) } else { Err(type_failure(path, "number")) }
}

fn validate_primitive(value: &JsonValue, kind: PrimitiveKind, path: &str) -> Result<(), DomainError> {
    if let JsonValue::RawNumber(lexeme) = value {
        return validate_raw_number(lexeme, kind, path);
    }
    match kind {
        PrimitiveKind::Str | PrimitiveKind::Bytes | PrimitiveKind::Timestamp => match value {
            JsonValue::String(_) => Ok(()),
            _ => Err(type_failure(path, "string")),
        },
        PrimitiveKind::Uuid => match value {
            JsonValue::String(text) if Uuid::parse_str(text).is_ok() => Ok(()),
            JsonValue::String(_) => {
                Err(failure(path, "VALIDATION_TYPE", "invalid uuid"))
            }
            _ => Err(type_failure(path, "uuid string")),
        },
        PrimitiveKind::Bool => match value {
            JsonValue::Bool(_) => Ok(()),
            _ => Err(type_failure(path, "boolean")),
        },
        PrimitiveKind::I32 => match value {
            JsonValue::Integer(n) if i32::try_from(*n).is_ok() => Ok(()),
            JsonValue::Integer(_) => Err(failure(path, "VALIDATION_TYPE", "i32 out of range")),
            _ => Err(type_failure(path, "i32 integer")),
        },
        PrimitiveKind::I64 => match value {
            JsonValue::Integer(_) => Ok(()),
            _ => Err(type_failure(path, "i64 integer")),
        },
        PrimitiveKind::U32 => match value {
            JsonValue::Integer(n) if u32::try_from(*n).is_ok() => Ok(()),
            JsonValue::Integer(_) => Err(failure(path, "VALIDATION_TYPE", "u32 out of range")),
            _ => Err(type_failure(path, "u32 integer")),
        },
        PrimitiveKind::U64 => match value {
            JsonValue::Integer(n) if *n >= 0 => Ok(()),
            JsonValue::Integer(_) => Err(failure(path, "VALIDATION_TYPE", "u64 out of range")),
            _ => Err(type_failure(path, "u64 integer")),
        },
        PrimitiveKind::F64 => match value {
            JsonValue::Integer(_) | JsonValue::Float(_) => Ok(()),
            _ => Err(type_failure(path, "number")),
        },
        PrimitiveKind::Decimal => match value {
            JsonValue::String(text) => match text.parse::<f64>() {
                Ok(number) if number.is_finite() => Ok(()),
                _ => Err(type_failure(path, "decimal string")),
            },
            _ => Err(type_failure(path, "decimal string")),
        },
        _ => Err(failure(path, "VALIDATION_TYPE", "unsupported primitive kind")),
    }
}

/// Validates flat text pairs (query/form) against a root DTO schema.
///
/// Values are text-native: string constraints run verbatim, integer
/// ranges parse from text, and present values for nested schemas
/// (object/sequence/map/enum nodes) reject as type errors because a
/// flat text map cannot express them. Duplicate keys keep the first
/// occurrence.
///
/// # Errors
///
/// Returns a `422` [`DomainError`] on the first violation, with the
/// same codes as [`validate_json`].
///
/// # Examples
///
/// ```
/// use orion_codec::validate::validate_str_map;
/// use orion_contracts::{
///     Constraint, FieldDescriptor, Presence, PrimitiveKind, ProjectionRole, SchemaDescriptor,
///     SchemaNode, Sensitivity, UnknownFieldsPolicy,
/// };
///
/// static I64: SchemaNode = SchemaNode::Primitive(PrimitiveKind::I64);
/// static FIELDS: &[FieldDescriptor] = &[FieldDescriptor {
///     name: "age",
///     alias: None,
///     schema: &I64,
///     presence: Presence::Required,
///     sensitivity: Sensitivity::Normal,
///     constraints: &[Constraint::RangeI64 { min: 0, max: 150 }],
///     default_value: None,
///     min_role: ProjectionRole::Public,
/// }];
/// static DTO: SchemaDescriptor = SchemaDescriptor {
///     name: "Flat",
///     unknown_fields: UnknownFieldsPolicy::Reject,
///     fields: FIELDS,
/// };
///
/// assert!(validate_str_map([("age", "30")], &DTO).is_ok());
/// assert!(validate_str_map([("age", "999")], &DTO).is_err());
/// ```
pub fn validate_str_map<'a>(
    pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
    schema: &SchemaDescriptor,
) -> Result<(), DomainError> {
    let mut map: BTreeMap<&str, &str> = BTreeMap::new();
    for (key, value) in pairs {
        map.entry(key).or_insert(value);
    }
    for field in schema.fields {
        let present = map
            .get(field.name)
            .or_else(|| field.alias.and_then(|alias| map.get(alias)));
        match present {
            Some(text) => {
                let path = alloc::format!("$.{}", field.name);
                for constraint in field.constraints {
                    validate_constraint_text(constraint, text, &path)?;
                }
                validate_text_node(text, field.schema, &path)?;
            }
            None if matches!(field.presence, Presence::Required) => {
                return Err(failure(
                    "$",
                    "VALIDATION_REQUIRED", &alloc::format!("{} is required", field.name),
                ));
            }
            None => {}
        }
    }
    if matches!(schema.unknown_fields, UnknownFieldsPolicy::Reject) {
        for key in map.keys() {
            let declared = schema
                .fields
                .iter()
                .any(|field| field.name == *key || field.alias == Some(*key));
            if !declared {
                return Err(failure(
                    &alloc::format!("$.{key}"),
                    "VALIDATION_UNKNOWN_FIELD", &alloc::format!("{key} is not declared"),
                ));
            }
        }
    }
    Ok(())
}

/// Parses query/form pairs strictly: percent-decodes (`+` is a space) and rejects duplicate decoded keys.
/// # Errors
/// Returns `VALIDATION_DUPLICATE_PARAM` / `VALIDATION_ENCODING`.
pub fn parse_pairs_strict(raw: &str) -> Result<Vec<(String, String)>, DomainError> {
    let mut seen = BTreeSet::new();
    let mut pairs = Vec::new();
    for pair in raw.split('&').filter(|part| !part.is_empty()) {
        let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = decode_pair_component(raw_key)?;
        let value = decode_pair_component(raw_value)?;
        if !seen.insert(key.clone()) { return Err(failure("$", "VALIDATION_DUPLICATE_PARAM", "duplicate query parameter rejected")); }
        pairs.push((key, value));
    }
    Ok(pairs)
}

fn decode_pair_component(raw: &str) -> Result<String, DomainError> {
    let encoding = || failure("$", "VALIDATION_ENCODING", "malformed percent escape");
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let (Some(hi), Some(lo)) = (bytes.get(i + 1).and_then(|b| hex_pair_value(*b)), bytes.get(i + 2).and_then(|b| hex_pair_value(*b))) else { return Err(encoding()) };
                out.push(hi * 16 + lo);
                i += 3;
            }
            b'+' => { out.push(b' '); i += 1; }
            byte => { out.push(byte); i += 1; }
        }
    }
    String::from_utf8(out).map_err(|_err| failure("$", "VALIDATION_ENCODING", "invalid utf-8 parameter"))
}

fn hex_pair_value(byte: u8) -> Option<u8> {
    match byte { b'0'..=b'9' => Some(byte - b'0'), b'a'..=b'f' => Some(byte - b'a' + 10), b'A'..=b'F' => Some(byte - b'A' + 10), _ => None }
}

fn validate_constraint_text(
    constraint: &Constraint,
    text: &str,
    path: &str,
) -> Result<(), DomainError> {
    match constraint {
        Constraint::Nested => Ok(()),
        Constraint::RangeI64 { .. } => {
            let parsed: i64 = text.parse().map_err(|_err| {
                failure(path, "CONSTRAINT_RANGE_I64", "value is not a valid integer")
            })?;
            constraint.validate_i64(parsed).map_err(|f| constraint_failure(path, &f))
        }
        Constraint::RangeU64 { .. } => {
            let parsed: u64 = text.parse().map_err(|_err| {
                failure(path, "CONSTRAINT_RANGE_U64", "value is not a valid integer")
            })?;
            constraint.validate_u64(parsed).map_err(|f| constraint_failure(path, &f))
        }
        _ => constraint.validate_str(text).map_err(|f| constraint_failure(path, &f)),
    }
}

fn validate_text_node(text: &str, node: &SchemaNode, path: &str) -> Result<(), DomainError> {
    match node {
        SchemaNode::Primitive(kind) => match kind {
            PrimitiveKind::Uuid => Uuid::parse_str(text)
                .map(|_| ())
                .map_err(|_err| failure(path, "VALIDATION_TYPE", "invalid uuid")),
            PrimitiveKind::Bool => match text {
                "true" | "false" => Ok(()),
                _ => Err(type_failure(path, "boolean text")),
            },
            PrimitiveKind::I32 => text
                .parse::<i32>()
                .map(|_| ())
                .map_err(|_err| type_failure(path, "i32 integer text")),
            PrimitiveKind::I64 => text
                .parse::<i64>()
                .map(|_| ())
                .map_err(|_err| type_failure(path, "integer text")),
            PrimitiveKind::U32 => text
                .parse::<u32>()
                .map(|_| ())
                .map_err(|_err| type_failure(path, "u32 integer text")),
            PrimitiveKind::U64 => text
                .parse::<u64>()
                .map(|_| ())
                .map_err(|_err| type_failure(path, "unsigned integer text")),
            PrimitiveKind::Decimal => match text.parse::<f64>() {
                Ok(number) if number.is_finite() => Ok(()),
                _ => Err(type_failure(path, "decimal text")),
            },
            PrimitiveKind::F64 => match text.parse::<f64>() {
                Ok(number) if number.is_finite() => Ok(()),
                _ => Err(type_failure(path, "finite number text")),
            },
            _ => Ok(()),
        },
        SchemaNode::Option(inner) | SchemaNode::Patch(inner) => validate_text_node(text, inner, path),
        _ => Err(failure(
            path,
            "VALIDATION_TYPE", "nested values are not supported in string maps",
        )),
    }
}
