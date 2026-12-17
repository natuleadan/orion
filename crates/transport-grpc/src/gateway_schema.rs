//! Schema-guided TLV <-> JSON payload translation for the gRPC wire gateway.

use std::collections::BTreeMap;
use std::string::String;
use std::vec::Vec;

use orion_codec::{JsonValue, parse_json, to_json_string};
use orion_contracts::{PrimitiveKind, SchemaDescriptor, SchemaNode, UnknownFieldsPolicy};
use orion_wire::{
    TlvWireType, WireError, decode_varint_u32, decode_varint_u64, encode_varint_u64,
    validate_tlv_utf8_string,
};

use crate::GrpcStatus;

/// Translates a wire TLV payload into canonical JSON using a shared [`SchemaDescriptor`].
///
/// # Errors
///
/// Returns [`GrpcStatus::InvalidArgument`] on malformed TLV, unknown fields when
/// [`UnknownFieldsPolicy::Reject`] is configured, or non-UTF-8 strings.
pub fn translate_tlv_to_json(
    tlv: &[u8],
    schema: &SchemaDescriptor,
) -> Result<Vec<u8>, GrpcStatus> {
    let fields_out = decode_fields_to_map(tlv, schema)?;
    let json = to_json_string(&JsonValue::Object(fields_out)).map_err(|_e| GrpcStatus::Internal)?;
    Ok(json.into_bytes())
}

/// Translates a JSON object into a compact wire TLV payload guided by [`SchemaDescriptor`].
///
/// # Errors
///
/// Returns [`GrpcStatus::InvalidArgument`] on malformed JSON, unknown keys under
/// [`UnknownFieldsPolicy::Reject`], or encoding overflow.
fn decode_fields_to_map(
    mut tlv: &[u8],
    schema: &SchemaDescriptor,
) -> Result<BTreeMap<String, JsonValue>, GrpcStatus> {
    let mut fields_out: BTreeMap<String, JsonValue> = BTreeMap::new();
    while !tlv.is_empty() {
        let (tag, tag_len) = decode_varint_u32(tlv).map_err(|_e| GrpcStatus::InvalidArgument)?;
        tlv = &tlv[tag_len..];
        let field_num = tag >> 3;
        let wire_type = TlvWireType::from_u8(u8::try_from(tag & 0x07).unwrap_or(7))
            .map_err(|_e| GrpcStatus::InvalidArgument)?;
        let idx = usize::try_from(field_num.saturating_sub(1)).unwrap_or(usize::MAX);
        let desc = schema.fields.get(idx);
        if desc.is_none() && schema.unknown_fields == UnknownFieldsPolicy::Reject {
            return Err(GrpcStatus::InvalidArgument);
        }
        let val_json = match wire_type {
            TlvWireType::Varint => {
                let (v, used) = decode_varint_u64(tlv).map_err(|_e| GrpcStatus::InvalidArgument)?;
                tlv = &tlv[used..];
                if is_bool_schema(desc.map(|d| *d.schema)) {
                    JsonValue::Bool(v != 0)
                } else {
                    JsonValue::Integer(i64::try_from(v).unwrap_or(i64::MAX))
                }
            }
            TlvWireType::Fixed64 => {
                if tlv.len() < 8 {
                    return Err(GrpcStatus::InvalidArgument);
                }
                let mut arr = [0_u8; 8];
                arr.copy_from_slice(&tlv[..8]);
                tlv = &tlv[8..];
                if is_float_schema(desc.map(|d| *d.schema)) {
                    finite_float(f64::from_bits(u64::from_le_bytes(arr)))?
                } else {
                    JsonValue::Integer(i64::try_from(u64::from_le_bytes(arr)).unwrap_or(i64::MAX))
                }
            }
            TlvWireType::Fixed32 => {
                if tlv.len() < 4 {
                    return Err(GrpcStatus::InvalidArgument);
                }
                let mut arr = [0_u8; 4];
                arr.copy_from_slice(&tlv[..4]);
                tlv = &tlv[4..];
                JsonValue::Integer(i64::from(u32::from_le_bytes(arr)))
            }
            TlvWireType::LengthDelimited => {
                let (len_u32, lused) =
                    decode_varint_u32(tlv).map_err(|_e| GrpcStatus::InvalidArgument)?;
                tlv = &tlv[lused..];
                let flen = usize::try_from(len_u32).map_err(|_e| GrpcStatus::InvalidArgument)?;
                if tlv.len() < flen {
                    return Err(GrpcStatus::InvalidArgument);
                }
                let payload = &tlv[..flen];
                tlv = &tlv[flen..];
                match desc.map(|d| *d.schema) {
                    Some(SchemaNode::Primitive(PrimitiveKind::Bytes | PrimitiveKind::Uuid)) => {
                        JsonValue::String(hex_encode(payload))
                    }
                    Some(SchemaNode::Option(inner)) if flen == 0 => {
                        let _ = inner;
                        JsonValue::Null
                    }
                    Some(SchemaNode::Sequence(_)) => {
                        let text = validate_tlv_utf8_string(payload)
                            .map_err(|_e| GrpcStatus::InvalidArgument)?;
                        JsonValue::String(String::from(text))
                    }
                    Some(SchemaNode::Object(sub)) => {
                        JsonValue::Object(decode_fields_to_map(payload, sub)?)
                    }
                    _ => {
                        let text = validate_tlv_utf8_string(payload)
                            .map_err(|_e| GrpcStatus::InvalidArgument)?;
                        JsonValue::String(String::from(text))
                    }
                }
            }
        };
        if let Some(d) = desc {
            insert_field(&mut fields_out, d.name, val_json);
        }
    }
    Ok(fields_out)
}

/// Translates a JSON object into a compact wire TLV payload guided by [`SchemaDescriptor`].
///
/// # Errors
///
/// Returns [`GrpcStatus::InvalidArgument`] on malformed JSON, unknown keys under
/// [`UnknownFieldsPolicy::Reject`], or encoding overflow.
pub fn translate_json_to_tlv(
    json: &[u8],
    schema: &SchemaDescriptor,
) -> Result<Vec<u8>, GrpcStatus> {
    let text = core::str::from_utf8(json).map_err(|_e| GrpcStatus::InvalidArgument)?;
    let val = parse_json(text).map_err(|_e| GrpcStatus::InvalidArgument)?;
    let JsonValue::Object(entries) = val else {
        return Err(GrpcStatus::InvalidArgument);
    };

    encode_fields_to_vec(entries, schema)
}

fn encode_fields_to_vec(
    entries: BTreeMap<String, JsonValue>,
    schema: &SchemaDescriptor,
) -> Result<Vec<u8>, GrpcStatus> {
    let mut out = Vec::new();
    let mut scratch = [0_u8; 16];
    for (k, v) in entries {
        let Some((pos, desc)) = schema
            .fields
            .iter()
            .enumerate()
            .find(|(_, f)| f.name == k.as_str())
        else {
            if schema.unknown_fields == UnknownFieldsPolicy::Reject {
                return Err(GrpcStatus::InvalidArgument);
            }
            continue;
        };
        let field_num = u64::try_from(pos + 1).map_err(|_e| GrpcStatus::InvalidArgument)?;
        match (desc.schema, v) {
            (SchemaNode::Primitive(PrimitiveKind::Str), JsonValue::String(s)) => {
                encode_tag_and_bytes(field_num, s.as_bytes(), &mut scratch, &mut out)?;
            }
            (SchemaNode::Primitive(PrimitiveKind::Bool), JsonValue::Bool(b)) => {
                let tag = field_num << 3;
                push_varint(tag, &mut scratch, &mut out)?;
                push_varint(u64::from(b), &mut scratch, &mut out)?;
            }
            (
                SchemaNode::Primitive(
                    PrimitiveKind::I32 | PrimitiveKind::I64 | PrimitiveKind::U32 | PrimitiveKind::U64,
                ),
                JsonValue::Integer(n),
            ) => {
                let tag = field_num << 3;
                push_varint(tag, &mut scratch, &mut out)?;
                let u = u64::try_from(n).map_err(|_e| GrpcStatus::InvalidArgument)?;
                push_varint(u, &mut scratch, &mut out)?;
            }
            (SchemaNode::Primitive(PrimitiveKind::F64), JsonValue::Float(f)) => {
                if !f.is_finite() {
                    return Err(GrpcStatus::InvalidArgument);
                }
                push_varint((field_num << 3) | 1, &mut scratch, &mut out)?;
                out.extend_from_slice(&f.to_bits().to_le_bytes());
            }
            (
                SchemaNode::Primitive(
                    PrimitiveKind::I32 | PrimitiveKind::I64 | PrimitiveKind::U32 | PrimitiveKind::U64,
                ),
                JsonValue::RawNumber(lexeme),
            ) => {
                let u: u64 = lexeme.parse().map_err(|_e| GrpcStatus::InvalidArgument)?;
                push_varint(field_num << 3, &mut scratch, &mut out)?;
                push_varint(u, &mut scratch, &mut out)?;
            }
            (SchemaNode::Primitive(PrimitiveKind::F64), JsonValue::RawNumber(lexeme)) => {
                let f: f64 = lexeme.parse().map_err(|_e| GrpcStatus::InvalidArgument)?;
                if !f.is_finite() {
                    return Err(GrpcStatus::InvalidArgument);
                }
                push_varint((field_num << 3) | 1, &mut scratch, &mut out)?;
                out.extend_from_slice(&f.to_bits().to_le_bytes());
            }
            (SchemaNode::Primitive(PrimitiveKind::Bytes), JsonValue::String(s)) => {
                let bytes = hex_decode(&s)?;
                encode_tag_and_bytes(field_num, &bytes, &mut scratch, &mut out)?;
            }
            (SchemaNode::Sequence(_), JsonValue::Array(items)) => {
                for item in items {
                    let JsonValue::String(s) = item else {
                        return Err(GrpcStatus::InvalidArgument);
                    };
                    encode_tag_and_bytes(field_num, s.as_bytes(), &mut scratch, &mut out)?;
                }
            }
            (SchemaNode::Option(_), JsonValue::Null) => {}
            (SchemaNode::Object(sub), JsonValue::Object(map)) => {
                let nested = encode_fields_to_vec(map, sub)?;
                encode_tag_and_bytes(field_num, &nested, &mut scratch, &mut out)?;
            }
            _ => return Err(GrpcStatus::InvalidArgument),
        }
    }
    Ok(out)
}

fn is_bool_schema(schema: Option<SchemaNode>) -> bool {
    matches!(schema, Some(SchemaNode::Primitive(PrimitiveKind::Bool)))
}

fn is_float_schema(schema: Option<SchemaNode>) -> bool {
    matches!(schema, Some(SchemaNode::Primitive(PrimitiveKind::F64)))
        || matches!(schema, Some(SchemaNode::Option(inner)) if matches!(*inner, SchemaNode::Primitive(PrimitiveKind::F64)))
}

fn finite_float(value: f64) -> Result<JsonValue, GrpcStatus> {
    if value.is_finite() {
        Ok(JsonValue::Float(value))
    } else {
        Err(GrpcStatus::InvalidArgument)
    }
}

fn insert_field(
    fields: &mut BTreeMap<String, JsonValue>,
    name: &str,
    value: JsonValue,
) {
    if let Some(JsonValue::Array(items)) = fields.get_mut(name) {
        items.push(value);
    } else if let Some(existing) = fields.get_mut(name) {
        let previous = core::mem::replace(existing, JsonValue::Null);
        *existing = JsonValue::Array(vec![previous, value]);
    } else {
        fields.insert(String::from(name), value);
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

fn hex_decode(text: &str) -> Result<Vec<u8>, GrpcStatus> {
    if !text.len().is_multiple_of(2) {
        return Err(GrpcStatus::InvalidArgument);
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let chars: Vec<char> = text.chars().collect();
    for pair in chars.as_chunks::<2>().0 {
        let hi = pair[0]
            .to_digit(16)
            .ok_or(GrpcStatus::InvalidArgument)?;
        let lo = pair[1]
            .to_digit(16)
            .ok_or(GrpcStatus::InvalidArgument)?;
        let byte = u8::try_from((hi << 4) | lo).map_err(|_e| GrpcStatus::InvalidArgument)?;
        out.push(byte);
    }
    Ok(out)
}

fn push_varint(val: u64, scratch: &mut [u8; 16], out: &mut Vec<u8>) -> Result<(), GrpcStatus> {
    let n = encode_varint_u64(val, scratch).map_err(|e| match e {
        WireError::BufferTooSmall { .. } => GrpcStatus::ResourceExhausted,
        _ => GrpcStatus::InvalidArgument,
    })?;
    out.extend_from_slice(&scratch[..n]);
    Ok(())
}

fn encode_tag_and_bytes(
    field_num: u64,
    bytes: &[u8],
    scratch: &mut [u8; 16],
    out: &mut Vec<u8>,
) -> Result<(), GrpcStatus> {
    let tag = (field_num << 3) | 2_u64;
    push_varint(tag, scratch, out)?;
    let len_u64 = u64::try_from(bytes.len()).map_err(|_e| GrpcStatus::ResourceExhausted)?;
    push_varint(len_u64, scratch, out)?;
    out.extend_from_slice(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use orion_contracts::{
        FieldDescriptor, Presence, PrimitiveKind, ProjectionRole, SchemaDescriptor, SchemaNode,
        Sensitivity, UnknownFieldsPolicy,
    };

    use super::translate_json_to_tlv;

    static U64_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::U64);
    static F64_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::F64);
    static FIELDS: &[FieldDescriptor] = &[
        FieldDescriptor {
            name: "big", alias: None, schema: &U64_NODE, presence: Presence::Required,
            sensitivity: Sensitivity::Normal, constraints: &[],
            default_value: None, min_role: ProjectionRole::Public,
        },
        FieldDescriptor {
            name: "ratio", alias: None, schema: &F64_NODE, presence: Presence::Required,
            sensitivity: Sensitivity::Normal, constraints: &[],
            default_value: None, min_role: ProjectionRole::Public,
        },
    ];
    static DTO: SchemaDescriptor = SchemaDescriptor {
        name: "Numbers",
        unknown_fields: UnknownFieldsPolicy::Reject,
        fields: FIELDS,
    };

    #[test]
    fn raw_number_encodes_for_u64_and_f64_fields() {
        let encoded = translate_json_to_tlv(br#"{"big":18446744073709551615,"ratio":9223372036854775808}"#, &DTO)
            .expect("raw numbers encode");
        let expected: Vec<u8> = vec![
            0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01,
            0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xE0, 0x43,
        ];
        assert_eq!(encoded, expected, "exact TLV bytes for u64::MAX varint and 2^63 f64 bits");
        assert!(translate_json_to_tlv(br#"{"big":-5,"ratio":1}"#, &DTO).is_err(), "negative raw rejected for u64 field");
    }
}
