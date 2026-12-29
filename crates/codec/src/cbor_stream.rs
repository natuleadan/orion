//! Incremental bounded CBOR stream decoder and native CBOR regression tests.

use alloc::vec::Vec;

use super::{CborError, CborLimits, CborValue, decode_one};

/// Incremental bounded CBOR stream decoder handling arbitrary chunk splits.
#[derive(Debug, Clone)]
pub struct CborStreamDecoder {
    limits: CborLimits,
    buf: Vec<u8>,
}

impl CborStreamDecoder {
    /// Creates a new stream decoder with `limits`.
    #[must_use]
    pub const fn new(limits: CborLimits) -> Self {
        Self {
            limits,
            buf: Vec::new(),
        }
    }

    /// Appends raw bytes into the staging buffer.
    ///
    /// # Errors
    ///
    /// Returns [`CborError::LimitExceeded`] if buffer size exceeds `limits.max_bytes`.
    pub fn try_push(&mut self, chunk: &[u8]) -> Result<(), CborError> {
        if self.buf.len().saturating_add(chunk.len()) > self.limits.max_bytes {
            return Err(CborError::LimitExceeded);
        }
        self.buf.extend_from_slice(chunk);
        Ok(())
    }

    /// Attempts to decode the next complete CBOR item from the buffer.
    ///
    /// Returns `Ok(None)` when more bytes are needed.
    ///
    /// # Errors
    ///
    /// Returns [`CborError`] on malformed CBOR or exceeded limits.
    pub fn next_item(&mut self) -> Result<Option<CborValue>, CborError> {
        if self.buf.is_empty() {
            return Ok(None);
        }
        let mut pos = 0_usize;
        let mut items = 0_usize;
        match decode_one(&self.buf, &mut pos, 0, &mut items, self.limits) {
            Ok(val) => {
                let _ = self.buf.drain(..pos);
                Ok(Some(val))
            }
            Err(CborError::Truncated) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Verifies that no trailing partial item remains at end-of-stream.
    ///
    /// # Errors
    ///
    /// Returns [`CborError::Truncated`] if unconsumed bytes remain.
    pub const fn finish(&self) -> Result<(), CborError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(CborError::Truncated)
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use super::CborStreamDecoder;
    use crate::cbor_native::{
        CborError, CborLimits, CborValue, decode_cbor_native, encode_cbor_deterministic,
    };

    #[test]
    fn rfc8949_appendix_a_deterministic_encoding_bomb_and_streaming() {
        assert_eq!(encode_cbor_deterministic(&CborValue::Float(1.5)).expect("1.5"), [0xf9, 0x3e, 0x00]);
        assert_eq!(encode_cbor_deterministic(&CborValue::Float(f64::NAN)).expect("nan"), [0xf9, 0x7e, 0x00]);
        assert_eq!(encode_cbor_deterministic(&CborValue::Negative(-100)).expect("-100"), [0x38, 0x63]);

        assert_eq!(
            decode_cbor_native(&[0x9a, 0xff, 0xff, 0xff, 0xff], CborLimits::default()),
            Err(CborError::LimitExceeded)
        );

        let dup_map = CborValue::Map(alloc::vec![
            (CborValue::Unsigned(1), CborValue::Null),
            (CborValue::Unsigned(1), CborValue::Bool(true)),
        ]);
        assert_eq!(encode_cbor_deterministic(&dup_map), Err(CborError::DuplicateMapKey));

        let payload = CborValue::Tag(
            1,
            Box::new(CborValue::Map(alloc::vec![(
                CborValue::Bytes(alloc::vec![0xaa, 0xbb]),
                CborValue::Unsigned(42),
            )])),
        );
        let wire = encode_cbor_deterministic(&payload).expect("encode");
        let mut stream = CborStreamDecoder::new(CborLimits::default());
        let mut decoded = None;
        for &b in &wire {
            stream.try_push(&[b]).expect("push");
            if let Some(item) = stream.next_item().expect("step") {
                decoded = Some(item);
            }
        }
        stream.finish().expect("clean eof");
        assert_eq!(decoded, Some(payload));
    }
}
