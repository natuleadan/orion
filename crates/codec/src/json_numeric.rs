//! Central numeric accessors for [`JsonValue`] numbers.
//!
//! Integer accessors accept the dedicated integer variant and a raw
//! lexeme that parses into range; an integral finite float also
//! converts. Everything else (non-numeric variants, fractional or
//! out-of-range numbers, overflowing lexemes) yields `None` instead
//! of a lossy truncation.

use crate::json::JsonValue;

impl JsonValue {
    /// Returns the value as `i64` when it is an integer in range.
    ///
    /// ```
    /// use orion_codec::JsonValue;
    ///
    /// assert_eq!(JsonValue::Integer(-7).as_i64(), Some(-7));
    /// let two = 2.0_f64;
    /// assert_eq!(JsonValue::Float(two).as_i64(), Some(2));
    /// let two_and_half = 2.5_f64;
    /// assert_eq!(JsonValue::Float(two_and_half).as_i64(), None);
    /// assert_eq!(JsonValue::String(String::from("7")).as_i64(), None);
    /// ```
    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Integer(n) => Some(*n),
            JsonValue::RawNumber(lexeme) => lexeme.parse::<i64>().ok(),
            JsonValue::Float(f) => integral_i64(*f),
            _ => None,
        }
    }

    /// Returns the value as `u64` when it is a non-negative integer in range.
    ///
    /// ```
    /// use orion_codec::JsonValue;
    ///
    /// assert_eq!(JsonValue::Integer(42).as_u64(), Some(42));
    /// assert_eq!(JsonValue::Integer(-1).as_u64(), None);
    /// assert_eq!(JsonValue::RawNumber(String::from("18446744073709551615")).as_u64(), Some(u64::MAX));
    /// ```
    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Integer(n) => u64::try_from(*n).ok(),
            JsonValue::RawNumber(lexeme) => lexeme.parse::<u64>().ok(),
            JsonValue::Float(f) => integral_u64(*f),
            _ => None,
        }
    }

    /// Returns the value as `f64` when it is a finite number.
    ///
    /// ```
    /// use orion_codec::JsonValue;
    ///
    /// let three = 3.0_f64;
    /// assert_eq!(JsonValue::Integer(3).as_f64(), Some(three));
    /// let half = 1.5_f64;
    /// assert_eq!(JsonValue::Float(half).as_f64(), Some(half));
    /// assert_eq!(JsonValue::Bool(true).as_f64(), None);
    /// ```
    #[must_use]
    #[expect(clippy::cast_precision_loss, clippy::as_conversions, reason = "integer to float is the documented accessor widening")]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            JsonValue::Integer(n) => Some(*n as f64),
            JsonValue::Float(f) if f.is_finite() => Some(*f),
            JsonValue::RawNumber(lexeme) => lexeme.parse::<f64>().ok().filter(|f| f.is_finite()),
            _ => None,
        }
    }
}

#[expect(clippy::cast_precision_loss, clippy::cast_possible_truncation, clippy::as_conversions, reason = "bounds-checked integral float conversion")]
fn integral_i64(f: f64) -> Option<i64> {
    if f.is_finite() && f % 1.0 == 0.0 && f >= i64::MIN as f64 && f < -(i64::MIN as f64) {
        Some(f as i64)
    } else {
        None
    }
}

#[expect(clippy::cast_precision_loss, clippy::as_conversions, clippy::float_cmp, reason = "bounds-checked integral float conversion with roundtrip check")]
fn integral_u64(f: f64) -> Option<u64> {
    // `u64::MAX as f64` rounds to 2^64, so the exclusive bound rejects that edge.
    if !(f.is_finite() && f % 1.0 == 0.0 && (0.0..u64::MAX as f64).contains(&f)) {
        return None;
    }
    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss, reason = "range-checked integral float conversion")]
    let value = f as u64;
    (value as f64 == f).then_some(value)
}

#[cfg(test)]
mod tests {
    use alloc::string::String;

    use super::JsonValue;

    #[test]
    fn integer_accessors_cover_raw_and_integral_float_forms() {
        assert_eq!(JsonValue::Integer(-5).as_i64(), Some(-5));
        assert_eq!(JsonValue::Integer(-5).as_u64(), None);
        assert_eq!(JsonValue::RawNumber(String::from("9223372036854775807")).as_i64(), Some(i64::MAX));
        assert_eq!(JsonValue::RawNumber(String::from("18446744073709551615")).as_i64(), None, "raw lexeme above i64 stays out");
        assert_eq!(JsonValue::RawNumber(String::from("-5")).as_u64(), None);
        assert_eq!(JsonValue::Float(3.0).as_u64(), Some(3));
        assert_eq!(JsonValue::Float(-3.0).as_u64(), None);
        assert_eq!(JsonValue::Float(3.5).as_i64(), None, "fractional float never truncates");
        assert_eq!(JsonValue::Float(f64::NAN).as_i64(), None);
        assert_eq!(JsonValue::Float(f64::INFINITY).as_f64(), None);
        assert_eq!(JsonValue::Null.as_f64(), None);
        assert_eq!(JsonValue::Float(1e30).as_i64(), None, "out-of-range float rejected");
    }
}
