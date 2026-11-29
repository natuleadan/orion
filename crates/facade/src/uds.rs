//! Unix domain socket support with explicit platform capability reporting.

/// Whether this build can bind a Unix domain socket listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(clippy::exhaustive_enums, reason = "binary platform capability")]
pub enum UnixBindingSupport {
    /// Unix domain sockets are available.
    Supported,
    /// The target platform has no Unix domain sockets.
    UnsupportedPlatform,
}

/// Reports Unix domain socket capability for the current target.
#[must_use]
pub const fn binding_support() -> UnixBindingSupport {
    if cfg!(unix) {
        UnixBindingSupport::Supported
    } else {
        UnixBindingSupport::UnsupportedPlatform
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_report_is_consistent_with_cfg() {
        assert_eq!(
            binding_support() == UnixBindingSupport::Supported,
            cfg!(unix)
        );
    }
}
