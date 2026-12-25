//! Protobuf wire subset for the ext-authz `Check` RPC (see [`crate::ext_authz`]).

use crate::ext_authz::{ExtAuthzDecision, ExtAuthzHttpRequest};
use crate::status::GrpcStatus;

fn invalid_argument() -> GrpcStatus {
    GrpcStatus::InvalidArgument
}

fn read_varint(data: &[u8], pos: &mut usize) -> Result<u64, GrpcStatus> {
    let mut value: u64 = 0;
    let mut shift = 0_u32;
    loop {
        let byte = *data.get(*pos).ok_or_else(invalid_argument)?;
        *pos += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
        if shift > 63 {
            return Err(invalid_argument());
        }
    }
}

fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = u8::try_from(value & 0x7f).unwrap_or(0x7f);
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn write_tag(out: &mut Vec<u8>, field: u64, wire: u64) {
    write_varint(out, (field << 3) | wire);
}

fn write_len_field(out: &mut Vec<u8>, field: u64, bytes: &[u8]) {
    write_tag(out, field, 2);
    write_varint(out, u64::try_from(bytes.len()).unwrap_or(u64::MAX));
    out.extend_from_slice(bytes);
}

fn write_str_field(out: &mut Vec<u8>, field: u64, value: &str) {
    if !value.is_empty() {
        write_len_field(out, field, value.as_bytes());
    }
}

fn write_varint_field(out: &mut Vec<u8>, field: u64, value: u64) {
    write_tag(out, field, 0);
    write_varint(out, value);
}

/// Reads one length-delimited payload after its tag.
fn read_len_field<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8], GrpcStatus> {
    let Ok(len) = usize::try_from(read_varint(data, pos)?) else {
        return Err(invalid_argument());
    };
    let end = pos.checked_add(len).ok_or_else(invalid_argument)?;
    let slice = data.get(*pos..end).ok_or_else(invalid_argument)?;
    *pos = end;
    Ok(slice)
}

fn read_str_field(data: &[u8], pos: &mut usize) -> Result<String, GrpcStatus> {
    let bytes = read_len_field(data, pos)?;
    match String::from_utf8(bytes.to_vec()) {
        Ok(s) => Ok(s),
        Err(_) => Err(invalid_argument()),
    }
}

/// Skips one field value of the given wire type.
fn skip_field(data: &[u8], pos: &mut usize, wire: u64) -> Result<(), GrpcStatus> {
    match wire {
        0 => {
            read_varint(data, pos)?;
        }
        1 => {
            *pos = pos.checked_add(8).ok_or_else(invalid_argument)?;
        }
        2 => {
            read_len_field(data, pos)?;
        }
        5 => {
            *pos = pos.checked_add(4).ok_or_else(invalid_argument)?;
        }
        _ => return Err(invalid_argument()),
    }
    if *pos > data.len() {
        return Err(invalid_argument());
    }
    Ok(())
}

/// Encodes one check request carrying `http`.
#[must_use]
pub fn encode_check_request(http: &ExtAuthzHttpRequest) -> Vec<u8> {
    let mut inner = Vec::new();
    write_str_field(&mut inner, 1, &http.id);
    write_str_field(&mut inner, 2, &http.method);
    for (key, value) in &http.headers {
        let mut entry = Vec::new();
        write_len_field(&mut entry, 1, key.as_bytes());
        write_len_field(&mut entry, 2, value.as_bytes());
        write_len_field(&mut inner, 3, &entry);
    }
    write_str_field(&mut inner, 4, &http.path);
    write_str_field(&mut inner, 5, &http.host);
    write_str_field(&mut inner, 6, &http.scheme);
    let mut request = Vec::new();
    write_len_field(&mut request, 2, &inner);
    let mut attributes = Vec::new();
    write_len_field(&mut attributes, 4, &request);
    let mut out = Vec::new();
    write_len_field(&mut out, 1, &attributes);
    out
}

/// Decodes the HTTP attributes of one check request.
///
/// # Errors
///
/// Returns [`GrpcStatus::InvalidArgument`] on truncated or mistyped wire data.
pub fn decode_check_request(data: &[u8]) -> Result<ExtAuthzHttpRequest, GrpcStatus> {
    let mut http = ExtAuthzHttpRequest::default();
    let mut pos = 0_usize;
    while pos < data.len() {
        let tag = read_varint(data, &mut pos)?;
        if tag >> 3 == 1 && tag & 7 == 2 {
            let attributes = read_len_field(data, &mut pos)?;
            decode_attributes(attributes, &mut http)?;
        } else {
            skip_field(data, &mut pos, tag & 7)?;
        }
    }
    Ok(http)
}

fn decode_attributes(data: &[u8], http: &mut ExtAuthzHttpRequest) -> Result<(), GrpcStatus> {
    let mut pos = 0_usize;
    while pos < data.len() {
        let tag = read_varint(data, &mut pos)?;
        if tag >> 3 == 4 && tag & 7 == 2 {
            decode_request(read_len_field(data, &mut pos)?, http)?;
        } else {
            skip_field(data, &mut pos, tag & 7)?;
        }
    }
    Ok(())
}

fn decode_request(data: &[u8], http: &mut ExtAuthzHttpRequest) -> Result<(), GrpcStatus> {
    let mut pos = 0_usize;
    while pos < data.len() {
        let tag = read_varint(data, &mut pos)?;
        if tag >> 3 == 2 && tag & 7 == 2 {
            decode_http_request(read_len_field(data, &mut pos)?, http)?;
        } else {
            skip_field(data, &mut pos, tag & 7)?;
        }
    }
    Ok(())
}

fn decode_http_request(data: &[u8], http: &mut ExtAuthzHttpRequest) -> Result<(), GrpcStatus> {
    let mut pos = 0_usize;
    while pos < data.len() {
        let tag = read_varint(data, &mut pos)?;
        match (tag >> 3, tag & 7) {
            (1, 2) => http.id = read_str_field(data, &mut pos)?,
            (2, 2) => http.method = read_str_field(data, &mut pos)?,
            (3, 2) => {
                let entry = read_len_field(data, &mut pos)?;
                if let Some(pair) = decode_header_entry(entry)? {
                    http.headers.push(pair);
                }
            }
            (4, 2) => http.path = read_str_field(data, &mut pos)?,
            (5, 2) => http.host = read_str_field(data, &mut pos)?,
            (6, 2) => http.scheme = read_str_field(data, &mut pos)?,
            _ => skip_field(data, &mut pos, tag & 7)?,
        }
    }
    Ok(())
}

fn decode_header_entry(data: &[u8]) -> Result<Option<(String, String)>, GrpcStatus> {
    let (mut key, mut value) = (String::new(), String::new());
    let mut pos = 0_usize;
    while pos < data.len() {
        let tag = read_varint(data, &mut pos)?;
        match (tag >> 3, tag & 7) {
            (1, 2) => key = read_str_field(data, &mut pos)?,
            (2, 2) => value = read_str_field(data, &mut pos)?,
            _ => skip_field(data, &mut pos, tag & 7)?,
        }
    }
    Ok(if key.is_empty() { None } else { Some((key.to_ascii_lowercase(), value)) })
}

fn encode_header_option(out: &mut Vec<u8>, field: u64, key: &str, value: &str) {
    let mut header = Vec::new();
    write_len_field(&mut header, 1, key.as_bytes());
    write_len_field(&mut header, 2, value.as_bytes());
    let mut option = Vec::new();
    write_len_field(&mut option, 1, &header);
    write_len_field(out, field, &option);
}

/// Encodes one authorization decision as a check response.
#[must_use]
pub fn encode_check_response(decision: &ExtAuthzDecision) -> Vec<u8> {
    let mut out = Vec::new();
    match decision {
        ExtAuthzDecision::Allow { headers_to_add, headers_to_remove } => {
            let mut status = Vec::new();
            write_varint_field(&mut status, 1, 0);
            write_len_field(&mut out, 1, &status);
            let mut ok = Vec::new();
            for (key, value) in headers_to_add {
                encode_header_option(&mut ok, 2, key, value);
            }
            for name in headers_to_remove {
                write_str_field(&mut ok, 5, name);
            }
            write_len_field(&mut out, 3, &ok);
        }
        ExtAuthzDecision::Deny { grpc_code, message, http_status, body, headers_to_add } => {
            let mut status = Vec::new();
            write_varint_field(&mut status, 1, u64::try_from(*grpc_code).unwrap_or(0));
            write_str_field(&mut status, 2, message);
            write_len_field(&mut out, 1, &status);
            let mut denied = Vec::new();
            write_varint_field(&mut denied, 1, u64::from(*http_status));
            for (key, value) in headers_to_add {
                encode_header_option(&mut denied, 2, key, value);
            }
            write_str_field(&mut denied, 3, body);
            write_len_field(&mut out, 2, &denied);
        }
    }
    out
}

/// Decodes a check response back into a decision.
///
/// # Errors
///
/// Returns [`GrpcStatus::InvalidArgument`] on truncated or mistyped wire data.
pub fn decode_check_response(data: &[u8]) -> Result<ExtAuthzDecision, GrpcStatus> {
    let mut grpc_code: i64 = 0;
    let mut message = String::new();
    let mut decision: Option<ExtAuthzDecision> = None;
    let mut pos = 0_usize;
    while pos < data.len() {
        let tag = read_varint(data, &mut pos)?;
        match (tag >> 3, tag & 7) {
            (1, 2) => {
                let status = read_len_field(data, &mut pos)?;
                (grpc_code, message) = decode_rpc_status(status)?;
            }
            (2, 2) => {
                let denied = read_len_field(data, &mut pos)?;
                decision = Some(decode_denied(denied, grpc_code, &message)?);
            }
            (3, 2) => {
                let ok = read_len_field(data, &mut pos)?;
                decision = Some(decode_ok(ok)?);
            }
            _ => skip_field(data, &mut pos, tag & 7)?,
        }
    }
    Ok(decision.unwrap_or(ExtAuthzDecision::Allow { headers_to_add: Vec::new(), headers_to_remove: Vec::new() }))
}

fn decode_rpc_status(data: &[u8]) -> Result<(i64, String), GrpcStatus> {
    let (mut code, mut message) = (0_i64, String::new());
    let mut pos = 0_usize;
    while pos < data.len() {
        let tag = read_varint(data, &mut pos)?;
        match (tag >> 3, tag & 7) {
            (1, 0) => code = i64::try_from(read_varint(data, &mut pos)?).unwrap_or(0),
            (2, 2) => message = read_str_field(data, &mut pos)?,
            _ => skip_field(data, &mut pos, tag & 7)?,
        }
    }
    Ok((code, message))
}

fn decode_header_options(data: &[u8], field: u64) -> Result<Vec<(String, String)>, GrpcStatus> {
    let mut headers = Vec::new();
    let mut pos = 0_usize;
    while pos < data.len() {
        let tag = read_varint(data, &mut pos)?;
        if tag >> 3 == field && tag & 7 == 2 {
            let option = read_len_field(data, &mut pos)?;
            if let Some(pair) = decode_header_option(option)? {
                headers.push(pair);
            }
        } else {
            skip_field(data, &mut pos, tag & 7)?;
        }
    }
    Ok(headers)
}

fn decode_header_option(data: &[u8]) -> Result<Option<(String, String)>, GrpcStatus> {
    let mut found = None;
    let mut pos = 0_usize;
    while pos < data.len() {
        let tag = read_varint(data, &mut pos)?;
        if tag >> 3 == 1 && tag & 7 == 2 {
            let header = read_len_field(data, &mut pos)?;
            found = decode_header_entry(header)?;
        } else {
            skip_field(data, &mut pos, tag & 7)?;
        }
    }
    Ok(found)
}

fn decode_denied(data: &[u8], grpc_code: i64, message: &str) -> Result<ExtAuthzDecision, GrpcStatus> {
    let (mut http_status, mut body) = (403_u16, String::new());
    let mut pos = 0_usize;
    while pos < data.len() {
        let tag = read_varint(data, &mut pos)?;
        match (tag >> 3, tag & 7) {
            (1, 0) => http_status = u16::try_from(read_varint(data, &mut pos)?).unwrap_or(403),
            (3, 2) => body = read_str_field(data, &mut pos)?,
            _ => skip_field(data, &mut pos, tag & 7)?,
        }
    }
    Ok(ExtAuthzDecision::Deny {
        grpc_code: i32::try_from(grpc_code).unwrap_or(7),
        message: message.to_string(),
        http_status,
        body,
        headers_to_add: decode_header_options(data, 2)?,
    })
}

fn decode_ok(data: &[u8]) -> Result<ExtAuthzDecision, GrpcStatus> {
    let headers_to_add = decode_header_options(data, 2)?;
    let mut headers_to_remove = Vec::new();
    let mut pos = 0_usize;
    while pos < data.len() {
        let tag = read_varint(data, &mut pos)?;
        if tag >> 3 == 5 && tag & 7 == 2 {
            headers_to_remove.push(read_str_field(data, &mut pos)?);
        } else {
            skip_field(data, &mut pos, tag & 7)?;
        }
    }
    Ok(ExtAuthzDecision::Allow { headers_to_add, headers_to_remove })
}

