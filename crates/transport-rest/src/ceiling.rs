//! Bounded or unlimited response ceiling.

/// Configured response ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "binary ceiling policy")]
pub enum ResponseCeiling {
    /// Strict byte cap.
    Bytes(u64),
    /// Explicitly unbounded for a trusted route or role.
    Unlimited,
}

/// Typed `MaxResponseBytes` policy with an explicit unlimited option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaxResponseBytes {
    ceiling: ResponseCeiling,
}

impl MaxResponseBytes {
    /// Creates a strict byte ceiling.
    #[must_use]
    pub const fn strict(bytes: u64) -> Self {
        Self {
            ceiling: ResponseCeiling::Bytes(bytes),
        }
    }

    /// Creates an unlimited ceiling.
    #[must_use]
    pub const fn unlimited() -> Self {
        Self {
            ceiling: ResponseCeiling::Unlimited,
        }
    }

    /// Returns the configured ceiling kind.
    #[must_use]
    pub const fn ceiling(&self) -> ResponseCeiling {
        self.ceiling
    }

    /// Returns the effective `u64` cap (`u64::MAX` when unlimited).
    #[must_use]
    pub const fn cap(self) -> u64 {
        match self.ceiling {
            ResponseCeiling::Bytes(bytes) => bytes,
            ResponseCeiling::Unlimited => u64::MAX,
        }
    }

    /// Reports whether `len` is within the ceiling.
    #[must_use]
    pub const fn allows(self, len: u64) -> bool {
        len <= self.cap()
    }
}

#[cfg(test)]
mod tests {
    use super::{MaxResponseBytes, ResponseCeiling};

    #[test]
    fn strict_and_unlimited_ceilings_are_distinct() {
        let strict = MaxResponseBytes::strict(4);
        assert_eq!(strict.ceiling(), ResponseCeiling::Bytes(4));
        assert!(strict.allows(4));
        assert!(!strict.allows(5));
        let unlimited = MaxResponseBytes::unlimited();
        assert!(unlimited.allows(u64::MAX));
    }
}
