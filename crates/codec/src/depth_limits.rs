//! Configurable nesting ceilings for the binary decoders.

/// Configurable nesting ceiling for the binary decoders
/// (`CBOR`, `MessagePack`, and `XML` each honor it through their
/// `decode_*_with_limits` entry points; the plain `decode_*`
/// entry points keep the default below).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DepthLimits {
    /// Maximum nesting depth accepted while decoding.
    pub max_depth: usize,
}

impl Default for DepthLimits {
    fn default() -> Self {
        Self { max_depth: 256 }
    }
}

