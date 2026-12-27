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

pub(crate) const ENVELOPE_VERSION: u8 = 2;

/// Milliseconds since the Unix epoch at envelope creation.
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |dur| u64::try_from(dur.as_millis()).unwrap_or(u64::MAX))
}

pub(crate) fn encode_output(output: &OperationOutput) -> Option<Vec<u8>> {
    let count = u16::try_from(output.metadata.len()).ok()?;
    let mut bytes = Vec::with_capacity(13usize.saturating_add(output.payload.len()));
    bytes.push(ENVELOPE_VERSION);
    bytes.extend_from_slice(&now_ms().to_be_bytes());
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

#[cfg(test)]
pub(crate) fn decode_output(bytes: &[u8]) -> Option<OperationOutput> {
    decode_output_with_age(bytes).map(|(output, _age_secs)| output)
}

/// Decodes an envelope plus its age in whole seconds (`None` age
/// for legacy version-1 entries without a store timestamp).
pub(crate) fn decode_output_with_age(bytes: &[u8]) -> Option<(OperationOutput, Option<u64>)> {
    let (version, rest) = bytes.split_first()?;
    let (stored_ms, used) = match *version {
        2 => {
            let head = rest.get(..8)?;
            let (raw, _) = head.split_first_chunk::<8>()?;
            (u64::from_be_bytes(*raw), 8usize)
        }
        1 => (0u64, 0usize),
        _ => return None,
    };
    let age_secs = (stored_ms > 0).then(|| now_ms().saturating_sub(stored_ms) / 1000);
    let (status, used) = read_u16(rest, used)?;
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
    Some((OperationOutput {
        status,
        payload: rest.get(offset..)?.to_vec(),
        metadata,
    }, age_secs))
}

