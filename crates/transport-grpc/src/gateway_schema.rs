//! Schema-guided TLV <-> JSON payload translation for the gRPC wire gateway.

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
/// `UnknownFieldsPolicy::Reject` is configured, or non-UTF-8 strings.
pub fn translate_tlv_to_json(
    mut tlv: &[u8],
    schema: &SchemaDescriptor,
) -> Result<Vec<u8>, GrpcStatus> {
    let mut fields_out = Vec::new();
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
                if desc.is_some_and(|d| matches!(d.schema, SchemaNode::Primitive(PrimitiveKind::Bool)))
                {
                    if v == 0 {
                        String::from("false")
                    } else {
                        String::from("true")
                    }
                } else {
                    v.to_string()
                }
            }
            TlvWireType::Fixed64 => {
                if tlv.len() < 8 {
                    return Err(GrpcStatus::InvalidArgument);
                }
                let mut arr = [0_u8; 8];
                arr.copy_from_slice(&tlv[..8]);
                tlv = &tlv[8..];
                u64::from_le_bytes(arr).to_string()
            }
            TlvWireType::Fixed32 => {
                if tlv.len() < 4 {
                    return Err(GrpcStatus::InvalidArgument);
                }
                let mut arr = [0_u8; 4];
                arr.copy_from_slice(&tlv[..4]);
                tlv = &tlv[4..];
                u32::from_le_bytes(arr).to_string()
            }
            TlvWireType::LengthDelimited => {
                let (len_u32, lused) =
                    decode_varint_u32(tlv).map_err(|_e| GrpcStatus::InvalidArgument)?;
                tlv = &tlv[lused..];
                let flen = usize::try_from(len_u32).map_err(|_e| GrpcStatus::InvalidArgument)?;
                if tlv.len() < flen {
                    return Err(GrpcStatus::InvalidArgument);
                }
                let s = validate_tlv_utf8_string(&tlv[..flen])
                    .map_err(|_e| GrpcStatus::InvalidArgument)?;
                tlv = &tlv[flen..];
                to_json_string(&JsonValue::String(String::from(s)))
                    .map_err(|_e| GrpcStatus::Internal)?
            }
        };

        if let Some(d) = desc {
            let key = to_json_string(&JsonValue::String(String::from(d.name)))
                .map_err(|_e| GrpcStatus::Internal)?;
            fields_out.push(format!("{key}:{val_json}"));
        }
    }
    Ok(format!("{{{}}}", fields_out.join(",")).into_bytes())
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
                    PrimitiveKind::I32
                    | PrimitiveKind::I64
                    | PrimitiveKind::U32
                    | PrimitiveKind::U64,
                ),
                JsonValue::Integer(n),
            ) => {
                let tag = field_num << 3;
                push_varint(tag, &mut scratch, &mut out)?;
                let u = u64::try_from(n).map_err(|_e| GrpcStatus::InvalidArgument)?;
                push_varint(u, &mut scratch, &mut out)?;
            }
            _ => return Err(GrpcStatus::InvalidArgument),
        }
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
