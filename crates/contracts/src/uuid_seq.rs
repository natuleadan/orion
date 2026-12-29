//! Monotonic RFC 9562 §6.2 `UUIDv7` sequence generator (`#![no_std]`, zero alloc).

use crate::types::Uuid;

impl Uuid {
    /// Returns the next strictly greater RFC 9562 version 7 UUID using Method 2
    /// monotonic counter increment (RFC 9562 §6.2).
    ///
    /// Increments the 74-bit `rand_a || rand_b` field; on overflow of all 74 bits,
    /// carries into the 48-bit `unix_ts_ms` timestamp and resets the random field
    /// to zero, always preserving version `7` and RFC 9562 variant bits (`10xx`).
    #[must_use]
    pub const fn after_v7(&self) -> Self {
        let mut b = *self.as_bytes();
        // Increment 62-bit rand_b (bytes 8..16, top 2 bits of byte 8 are variant 0b10).
        let mut carry = 1_u16;
        let mut idx = 15_usize;
        while idx >= 9 {
            let sum = u16::from_be_bytes([0, b[idx]]) + carry;
            b[idx] = sum.to_le_bytes()[0];
            carry = sum >> 8;
            idx -= 1;
        }
        let b8_low = u16::from_be_bytes([0, b[8] & 0x3f]) + carry;
        b[8] = (b8_low.to_le_bytes()[0] & 0x3f) | 0x80;
        carry = b8_low >> 6;

        // Increment 12-bit rand_a (byte 7 + low nibble of byte 6).
        let b7 = u16::from_be_bytes([0, b[7]]) + carry;
        b[7] = b7.to_le_bytes()[0];
        carry = b7 >> 8;

        let b6_low = u16::from_be_bytes([0, b[6] & 0x0f]) + carry;
        b[6] = (b6_low.to_le_bytes()[0] & 0x0f) | 0x70;
        carry = b6_low >> 4;

        // Carry into 48-bit big-endian unix_ts_ms (bytes 0..6).
        if carry > 0 {
            let mut ts_idx = 5_usize;
            loop {
                let sum = u16::from_be_bytes([0, b[ts_idx]]) + carry;
                b[ts_idx] = sum.to_le_bytes()[0];
                carry = sum >> 8;
                if ts_idx == 0 || carry == 0 {
                    break;
                }
                ts_idx -= 1;
            }
        }
        Self::from_bytes(b)
    }
}

/// Stateful monotonic RFC 9562 `UUIDv7` generator resilient to intra-millisecond
/// bursts and backwards clock adjustments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UuidV7Sequence {
    last: Uuid,
}

impl UuidV7Sequence {
    /// Creates a new sequence initialized at [`Uuid::NIL`].
    #[must_use]
    pub const fn new() -> Self {
        Self { last: Uuid::NIL }
    }

    /// Creates a sequence continuing strictly after `last`.
    #[must_use]
    pub const fn with_last(last: Uuid) -> Self {
        Self { last }
    }

    /// Returns the most recently emitted UUID.
    #[must_use]
    pub const fn last(&self) -> Uuid {
        self.last
    }

    /// Produces the next strictly increasing `UUIDv7` for `(unix_ts_ms, rand)`.
    ///
    /// If the candidate constructed from `(unix_ts_ms, rand)` is lexicographically
    /// greater than [`Self::last`], it is used directly; otherwise [`Uuid::after_v7`]
    /// advances the previous value monotonically.
    pub fn next(&mut self, unix_ts_ms: u64, rand: [u8; 10]) -> Uuid {
        let candidate = Uuid::new_v7(unix_ts_ms, rand);
        let emitted = if candidate > self.last {
            candidate
        } else {
            self.last.after_v7()
        };
        self.last = emitted;
        emitted
    }
}

#[cfg(test)]
mod tests {
    use super::UuidV7Sequence;
    use crate::types::Uuid;

    #[test]
    fn sequence_stays_strictly_monotonic_intra_ms_and_on_clock_rollback() {
        let mut seq = UuidV7Sequence::new();
        let mut prev = Uuid::NIL;
        for _ in 0..10_000 {
            let id = seq.next(1_700_000_000_000, [0x11; 10]);
            assert!(id > prev, "intra-ms UUIDv7 must strictly increase");
            assert_eq!(id.version(), 7);
            assert!(id.is_rfc9562_variant());
            prev = id;
        }
        // Simulated clock rollback by 60 seconds still produces a greater ID.
        let rollback = seq.next(1_699_999_940_000, [0x00; 10]);
        assert!(rollback > prev);
        assert_eq!(rollback.version(), 7);
        assert!(rollback.is_rfc9562_variant());
    }

    #[test]
    fn after_v7_carries_from_74_bit_random_into_timestamp() {
        let max_rand = Uuid::new_v7(0x0000_0001_0000, [0xff; 10]);
        let next = max_rand.after_v7();
        assert!(next > max_rand);
        assert_eq!(next.version(), 7);
        assert!(next.is_rfc9562_variant());
        let expected_next_ts = Uuid::new_v7(0x0000_0001_0001, [0x00; 10]);
        assert_eq!(next, expected_next_ts);
    }
}
