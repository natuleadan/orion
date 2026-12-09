//! Gateway rejection reasons with a deterministic translation to gRPC statuses.

use core::fmt;

use crate::GrpcStatus;

/// Closed set of gateway rejection reasons surfaced at the transport boundary.
///
/// Every reason carries a stable numeric code and a fixed mapping to
/// [`GrpcStatus`], so reject paths cannot invent ad-hoc statuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum GatewayRejectCode {
    /// Registered operation lookup failed.
    G07,
    /// Cancellation frame reached an active correlation slot.
    G09,
    /// In-flight multiplexing capacity was exhausted.
    G11,
    /// Streaming credit budget was exhausted.
    G12,
    /// Inbound message exceeded the accepted payload size.
    G14,
}

impl GatewayRejectCode {
    /// Returns the stable numeric code of this rejection reason.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::G07 => 7,
            Self::G09 => 9,
            Self::G11 => 11,
            Self::G12 => 12,
            Self::G14 => 14,
        }
    }

    /// Returns the lowercase diagnostic label of this rejection reason.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::G07 => "operation not registered",
            Self::G09 => "cancellation crossed slot",
            Self::G11 => "multiplexing capacity exhausted",
            Self::G12 => "streaming credits exhausted",
            Self::G14 => "message payload too large",
        }
    }

    /// Maps this rejection reason to its deterministic gRPC status.
    #[must_use]
    pub const fn status(self) -> GrpcStatus {
        match self {
            Self::G07 => GrpcStatus::InvalidArgument,
            Self::G09 => GrpcStatus::Cancelled,
            Self::G11 | Self::G12 | Self::G14 => GrpcStatus::ResourceExhausted,
        }
    }
}

impl From<GatewayRejectCode> for GrpcStatus {
    fn from(reason: GatewayRejectCode) -> Self {
        reason.status()
    }
}

impl fmt::Display for GatewayRejectCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

#[cfg(test)]
mod tests {
    use orion_contracts::Priority;

    use super::GatewayRejectCode;
    use crate::GrpcStatus;
    use crate::gateway::{CreditFlowController, GatewayMux};

    const TABLE: [(GatewayRejectCode, u8, GrpcStatus); 5] = [
        (GatewayRejectCode::G07, 7, GrpcStatus::InvalidArgument),
        (GatewayRejectCode::G09, 9, GrpcStatus::Cancelled),
        (GatewayRejectCode::G11, 11, GrpcStatus::ResourceExhausted),
        (GatewayRejectCode::G12, 12, GrpcStatus::ResourceExhausted),
        (GatewayRejectCode::G14, 14, GrpcStatus::ResourceExhausted),
    ];

    #[test]
    fn reject_codes_map_to_stable_statuses() {
        for (reason, number, status) in TABLE {
            assert_eq!(reason.code(), number, "numeric code for {reason:?}");
            assert_eq!(reason.status(), status, "status for {reason:?}");
            assert_eq!(
                GrpcStatus::from(reason),
                status,
                "conversion for {reason:?}"
            );
        }
    }

    #[test]
    fn reject_labels_are_lowercase_and_distinct() {
        for (reason, _, _) in TABLE {
            let label = reason.label();
            assert_eq!(
                label,
                label.to_ascii_lowercase(),
                "lowercase label for {reason:?}"
            );
            assert_eq!(reason.to_string(), label, "display label for {reason:?}");
        }
        assert_ne!(
            GatewayRejectCode::G11.label(),
            GatewayRejectCode::G12.label(),
            "distinct reject reasons keep distinct labels"
        );
    }

    #[test]
    fn gateway_rejection_sites_use_declared_codes() {
        let mut mux = GatewayMux::new(0);
        assert_eq!(
            mux.admit(1, Priority::Normal),
            Err(GatewayRejectCode::G11.status()),
            "mux saturation keeps the declared code"
        );
        let mut credits = CreditFlowController::new(0, 4);
        assert_eq!(
            credits.consume(1),
            Err(GatewayRejectCode::G12.status()),
            "credit exhaustion keeps the declared code"
        );
    }
}
