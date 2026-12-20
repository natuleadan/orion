//! Stored response envelope: versioned binary layout for cache entries.

use orion_contracts::OperationOutput;

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

pub(crate) const ENVELOPE_VERSION: u8 = 1;

pub(crate) fn encode_output(output: &OperationOutput) -> Option<Vec<u8>> {
    let count = u16::try_from(output.metadata.len()).ok()?;
    let mut bytes = Vec::with_capacity(5usize.saturating_add(output.payload.len()));
    bytes.push(ENVELOPE_VERSION);
    bytes.extend_from_slice(&output.status.to_be_bytes());
    bytes.extend_from_slice(&count.to_be_bytes());
    for (key, value) in &output.metadata {
        let key_len = u16::try_from(key.len()).ok()?;
        let value_len = u16::try_from(value.len()).ok()?;
        bytes.extend_from_slice(&key_len.to_be_bytes());
        bytes.extend_from_slice(key.as_bytes());
        bytes.extend_from_slice(&value_len.to_be_bytes());
        bytes.extend_from_slice(value.as_bytes());
    }
    bytes.extend_from_slice(&output.payload);
    Some(bytes)
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<(u16, usize)> {
    let head = bytes.get(offset..offset.saturating_add(2))?;
    let (pair, _) = head.split_first_chunk::<2>()?;
    Some((u16::from_be_bytes(*pair), offset.saturating_add(2)))
}

pub(crate) fn decode_output(bytes: &[u8]) -> Option<OperationOutput> {
    let (version, rest) = bytes.split_first()?;
    if *version != ENVELOPE_VERSION {
        return None;
    }
    let (status, used) = read_u16(rest, 0)?;
    if status >= 400 {
        return None;
    }
    let (count, mut offset) = read_u16(rest, used)?;
    let mut metadata = std::collections::BTreeMap::new();
    for _ in 0..count {
        let (key_len, next) = read_u16(rest, offset)?;
        offset = next;
        let key_end = offset.saturating_add(usize::from(key_len));
        let key = core::str::from_utf8(rest.get(offset..key_end)?).ok()?;
        offset = key_end;
        let (value_len, next) = read_u16(rest, offset)?;
        offset = next;
        let value_end = offset.saturating_add(usize::from(value_len));
        let value = core::str::from_utf8(rest.get(offset..value_end)?).ok()?;
        offset = value_end;
        metadata.insert(String::from(key), String::from(value));
    }
    Some(OperationOutput {
        status,
        payload: rest.get(offset..)?.to_vec(),
        metadata,
    })
}

