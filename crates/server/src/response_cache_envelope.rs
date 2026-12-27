//! Stored response envelope: versioned binary layout for cache entries.

use std::sync::atomic::{AtomicU64, Ordering};

use orion_contracts::OperationOutput;

/// Differentiated integrity and persistence counters for cached envelopes.
#[derive(Debug, Default)]
pub(super) struct CacheIntegrityCounters {
    corrupt_reads: AtomicU64,
    write_failures: AtomicU64,
}

impl CacheIntegrityCounters {
    /// Increments the count of cached envelopes that failed integrity checks.
    pub(super) fn record_corrupt_read(&self) {
        self.corrupt_reads.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the count of cache store write failures.
    pub(super) fn record_write_failure(&self) {
        self.write_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Total cached envelopes rejected for failing integrity verification.
    #[must_use]
    pub(super) fn corrupt_reads(&self) -> u64 {
        self.corrupt_reads.load(Ordering::Relaxed)
    }

    /// Total failed writes to the underlying cache store.
    #[must_use]
    pub(super) fn write_failures(&self) -> u64 {
        self.write_failures.load(Ordering::Relaxed)
    }
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

pub(crate) const ENVELOPE_VERSION: u8 = 3;

/// Milliseconds since the Unix epoch at envelope creation.
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |dur| u64::try_from(dur.as_millis()).unwrap_or(u64::MAX))
}

fn integrity_tag(body: &[u8]) -> [u8; 8] {
    let digest = orion_crypto::sha256(body);
    [
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]
}

pub(crate) fn encode_output(output: &OperationOutput) -> Option<Vec<u8>> {
    let count = u16::try_from(output.metadata.len()).ok()?;
    let mut bytes = Vec::with_capacity(21usize.saturating_add(output.payload.len()));
    bytes.push(ENVELOPE_VERSION);
    bytes.extend_from_slice(&[0_u8; 8]);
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
    let tag = integrity_tag(&bytes[9..]);
    bytes[1..9].copy_from_slice(&tag);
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
/// for legacy version-1 entries without a store timestamp). Version-3
/// envelopes verify an 8-byte SHA-256 integrity tag so corrupted cache
/// entries fall through cleanly to the handler instead of serving bad data.
pub(crate) fn decode_output_with_age(bytes: &[u8]) -> Option<(OperationOutput, Option<u64>)> {
    let (version, rest) = bytes.split_first()?;
    let (stored_ms, used) = match *version {
        3 => {
            let tag_slice = rest.get(..8)?;
            let body = rest.get(8..)?;
            let expected = integrity_tag(body);
            if !orion_crypto::ct_eq(tag_slice, &expected) {
                return None;
            }
            let head = body.get(..8)?;
            let (raw, _) = head.split_first_chunk::<8>()?;
            (u64::from_be_bytes(*raw), 16usize)
        }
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use orion_contracts::OperationOutput;

    use super::{decode_output, decode_output_with_age, encode_output};

    #[test]
    fn v3_envelope_roundtrips_and_rejects_bit_flip_corruption() {
        let mut metadata = BTreeMap::new();
        metadata.insert(String::from("content-type"), String::from("application/json"));
        let output = OperationOutput {
            status: 200,
            payload: b"{\"ok\":true}".to_vec(),
            metadata,
        };
        let mut encoded = encode_output(&output).expect("encode v3");
        assert_eq!(encoded[0], 3);
        let (decoded, age) = decode_output_with_age(&encoded).expect("decode v3");
        assert_eq!(decoded.payload, output.payload);
        assert!(age.is_some());

        let last = encoded.len() - 1;
        encoded[last] ^= 0x01;
        assert!(decode_output(&encoded).is_none(), "corrupted v3 entry must fall through");
    }
}

