//! Compression effort policy independent of the underlying deflate backend.

/// Compression effort level for `gzip` encoding (`1` fastest ..= `9` smallest).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum CompressionLevel {
    /// Fastest compression (`level 1`).
    Fast,
    /// Balanced default compression (`level 6`).
    #[default]
    Default,
    /// Maximum compression ratio (`level 9`).
    Best,
    /// Explicit level clamped to `1..=9`.
    Custom(u8),
}

impl CompressionLevel {
    /// Converts this policy into a deflate effort level in `1..=9`.
    #[must_use]
    pub const fn to_level(self) -> u8 {
        match self {
            Self::Fast => 1,
            Self::Default => 6,
            Self::Best => 9,
            Self::Custom(level) => {
                if level < 1 {
                    1
                } else if level > 9 {
                    9
                } else {
                    level
                }
            }
        }
    }
}
