//! Shared policy for the consumer profiles validated in CI.

/// A downstream consumption profile expressed with real crate features.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) struct ConsumerProfile {
    /// Stable profile name used by CI and gate output.
    pub(crate) name: &'static str,
    /// Consumed package.
    pub(crate) package: &'static str,
    /// Feature set enabled for this profile.
    pub(crate) features: &'static [&'static str],
}

/// The consumer profiles declared by the analysis, including PQ consumers.
pub(crate) const CONSUMER_PROFILES: [ConsumerProfile; 8] = [
    ConsumerProfile {
        name: "web-minimal",
        package: "orion-facade",
        features: &["rest"],
    },
    ConsumerProfile {
        name: "standalone-auth",
        package: "orion-facade",
        features: &["auth", "rest", "resilience"],
    },
    ConsumerProfile {
        name: "esp32-baremetal",
        package: "orion-embedded",
        features: &[],
    },
    ConsumerProfile {
        name: "full-mux",
        package: "orion-facade",
        features: &[
            "rest-formats",
            "wss",
            "grpc",
            "udp",
            "mcp",
            "tls",
            "uds",
        ],
    },
    ConsumerProfile {
        name: "esp32-pq",
        package: "orion-pq",
        features: &[],
    },
    ConsumerProfile {
        name: "edge-pq-wire",
        package: "orion-wire",
        features: &["pq"],
    },
    ConsumerProfile {
        name: "web-pq",
        package: "orion-pq",
        features: &["alloc"],
    },
    ConsumerProfile {
        name: "server-pq",
        package: "orion-pq",
        features: &["std"],
    },
];
