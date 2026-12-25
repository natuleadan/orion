//! Transport parity profiles derived from the canonical capability matrix.

use orion_resilience::{Bulkhead, TripGate, GIB_PER_SEC, IdempotencyGuard, RateLimiter};
use orion_runtime::PipelineStage;

use crate::admission::ConnectionAdmission;
use crate::pipeline::Pipeline;
use crate::transport_quotas::UniformQuota;

/// Transport family whose parity is verified by the pipeline profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TransportFamily {
    /// HTTP/1.1 and HTTP/2 REST.
    Rest,
    /// RFC 6455 WebSocket over TCP or H2.
    Wss,
    /// gRPC over HTTP/2.
    Grpc,
    /// Server-sent events over HTTP.
    Sse,
    /// HTTP/3 over QUIC.
    H3,
    /// UDP datagram transport.
    Udp,
    /// `no_std` embedded binary transport.
    Embedded,
}

impl TransportFamily {
    /// Returns the canonical name used in parity reports.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Rest => "rest",
            Self::Wss => "wss",
            Self::Grpc => "grpc",
            Self::Sse => "sse",
            Self::H3 => "h3",
            Self::Udp => "udp",
            Self::Embedded => "embedded",
        }
    }

    /// Returns the maximum accepted request or frame payload.
    pub const fn max_payload_bytes(self) -> u64 {
        match self {
            Self::Rest => REST_MAX_PAYLOAD_BYTES,
            Self::Wss => WSS_MAX_PAYLOAD_BYTES,
            Self::Grpc => GRPC_MAX_PAYLOAD_BYTES,
            Self::Sse => SSE_MAX_PAYLOAD_BYTES,
            Self::H3 => H3_MAX_PAYLOAD_BYTES,
            Self::Udp => UDP_MAX_PAYLOAD_BYTES,
            Self::Embedded => EMBEDDED_MAX_PAYLOAD_BYTES,
        }
    }

    /// Returns whether the transport validates `Origin` on the upgrade.
    pub const fn requires_origin_check(self) -> bool {
        matches!(self, Self::Rest | Self::Wss)
    }

    /// Reports whether credentials travel in per-call metadata.
    pub const fn advertises_call_metadata(self) -> bool {
        matches!(self, Self::Grpc)
    }

    /// Returns whether the transport supports idempotency digests.
    pub const fn supports_idempotency(self) -> bool {
        !matches!(self, Self::Embedded)
    }

    /// Returns the minimum MTU for datagram-oriented profiles.
    pub const fn min_mtu(self) -> usize {
        match self {
            Self::Embedded => 256,
            _ => 1_200,
        }
    }
}

/// Centralized policy constants (single source of truth for ceilings).
pub const REST_MAX_PAYLOAD_BYTES: u64 = 1024 * 1024;
/// WSS frame payload ceiling.
pub const WSS_MAX_PAYLOAD_BYTES: u64 = 64 * 1024;
/// gRPC message payload ceiling.
pub const GRPC_MAX_PAYLOAD_BYTES: u64 = 4 * 1024 * 1024;
/// SSE event payload ceiling.
pub const SSE_MAX_PAYLOAD_BYTES: u64 = 1024 * 1024;
/// HTTP/3 frame payload ceiling.
pub const H3_MAX_PAYLOAD_BYTES: u64 = 4 * 1024 * 1024;
/// UDP datagram payload ceiling.
pub const UDP_MAX_PAYLOAD_BYTES: u64 = 64 * 1024;
/// Embedded frame payload ceiling.
pub const EMBEDDED_MAX_PAYLOAD_BYTES: u64 = 4 * 1024;
/// Consecutive failures before the breaker opens.
pub const BREAKER_FAILURE_THRESHOLD: u32 = 3;
/// Breaker half-open retry delay in milliseconds.
pub const BREAKER_RESET_TIMEOUT_MS: u64 = 30_000;
/// Rate-limit and idempotency window in milliseconds.
pub const POLICY_WINDOW_MS: u64 = 60_000;

/// Concrete pipeline settings for one transport family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportProfile {
    family: TransportFamily,
    max_payload_bytes: u64,
    max_connections: usize,
    in_flight: usize,
    rate_limit: u32,
    allowed_origins: Vec<String>,
    uniform_quota: UniformQuota, pub(crate) breaker_failure_threshold: u32, pub(crate) breaker_reset_timeout_ms: u64, pub(crate) policy_window_ms: u64,
}

impl TransportProfile {
    /// Builds the canonical profile for `family`.
    #[must_use]
    pub const fn for_family(family: TransportFamily) -> Self {
        let (max_connections, in_flight, rate_limit) = match family {
            TransportFamily::Rest => (1_024, 256, 600),
            TransportFamily::Wss => (512, 128, 300),
            TransportFamily::Grpc => (256, 64, 1_200),
            TransportFamily::Sse => (768, 192, 600),
            TransportFamily::H3 => (384, 96, 300),
            TransportFamily::Udp => (128, 32, 1_200),
            TransportFamily::Embedded => (1, 1, 0),
        };
        Self {
            family,
            max_payload_bytes: family.max_payload_bytes(),
            max_connections,
            in_flight,
            rate_limit,
            allowed_origins: Vec::new(),
            uniform_quota: UniformQuota::new(family.max_payload_bytes(), GIB_PER_SEC, family.max_payload_bytes()), breaker_failure_threshold: BREAKER_FAILURE_THRESHOLD, breaker_reset_timeout_ms: BREAKER_RESET_TIMEOUT_MS, policy_window_ms: POLICY_WINDOW_MS,
        }
    }

    /// Returns the uniform quota triple shared by this family.
    #[must_use]
    pub const fn uniform_quota(&self) -> UniformQuota {
        self.uniform_quota
    }

    /// Sets the origins accepted by the edge stage.
    #[must_use] pub fn with_origins(mut self, origins: Vec<String>) -> Self { self.allowed_origins = origins; self }

    /// Replaces the payload ceiling (and rebuilds the quota from it).
    #[must_use] pub fn with_max_payload_bytes(mut self, max: u64) -> Self { self.max_payload_bytes = max; self.uniform_quota = UniformQuota::new(max, GIB_PER_SEC, max); self }
    /// Replaces the socket connection ceiling.
    #[must_use] pub fn with_max_connections(mut self, max: usize) -> Self { self.max_connections = max; self }
    /// Replaces the in-flight request ceiling.
    #[must_use] pub fn with_in_flight(mut self, max: usize) -> Self { self.in_flight = max; self }
    /// Replaces the per-window rate limit (`0` disables it in `configure`).
    #[must_use] pub fn with_rate_limit(mut self, rate: u32) -> Self { self.rate_limit = rate; self }
    /// Replaces the breaker failure threshold (default 3).
    #[must_use] pub fn with_breaker_failure_threshold(mut self, threshold: u32) -> Self { self.breaker_failure_threshold = threshold.max(1); self }
    /// Replaces the breaker reset timeout in milliseconds (default 30s).
    #[must_use] pub fn with_breaker_reset_timeout_ms(mut self, ms: u64) -> Self { self.breaker_reset_timeout_ms = ms; self }
    /// Replaces the shared policy window in milliseconds (default 60s).
    #[must_use] pub fn with_policy_window_ms(mut self, ms: u64) -> Self { self.policy_window_ms = ms.max(1); self }

    /// Builds the orthogonal socket/request admission controller.
    #[must_use]
    pub fn admission(&self) -> ConnectionAdmission {
        ConnectionAdmission::new(self.max_connections, self.in_flight.max(1))
    }

    /// Returns the transport family.
    pub const fn family(&self) -> TransportFamily {
        self.family
    }

    /// Returns the payload ceiling.
    pub const fn max_payload_bytes(&self) -> u64 { self.max_payload_bytes }

    /// Returns the socket ceiling.
    pub const fn max_connections(&self) -> usize { self.max_connections }

    /// Returns the in-flight request ceiling.
    pub const fn in_flight(&self) -> usize { self.in_flight }

    /// Returns the per-window rate limit.
    pub const fn rate_limit(&self) -> u32 { self.rate_limit }

    /// Applies this profile to a pipeline using Sans-IO policies.
    #[must_use]
    pub fn configure(&self, mut pipeline: Pipeline) -> Pipeline {
        pipeline = pipeline
            .with_uniform_quota(self.uniform_quota)
            .with_max_body_bytes(self.max_payload_bytes)
            .with_bulkhead(Bulkhead::new(self.in_flight.max(1)))
            .with_breaker(TripGate::new(self.breaker_failure_threshold, self.breaker_reset_timeout_ms));
        if self.rate_limit > 0 {
            pipeline = pipeline.with_pre_rate_limit(RateLimiter::new(self.rate_limit, self.policy_window_ms));
        }
        if self.family.supports_idempotency() {
            pipeline = pipeline.with_idempotency(IdempotencyGuard::new(self.policy_window_ms));
        }
        if !self.allowed_origins.is_empty() {
            pipeline = pipeline.with_allowed_origins(self.allowed_origins.clone());
        }
        pipeline
    }
}

/// Verifies that a pipeline execution includes the stages required for parity.
#[must_use]
pub fn has_parity_stages(stages: &[PipelineStage]) -> bool {
    let required = [
        PipelineStage::Ingress,
        PipelineStage::Security,
        PipelineStage::Auth,
        PipelineStage::AccessGate,
        PipelineStage::Resilience,
        PipelineStage::Handler,
        PipelineStage::Egress,
    ];
    required.iter().all(|stage| stages.contains(stage))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAMILIES: [TransportFamily; 7] = [
        TransportFamily::Rest,
        TransportFamily::Wss,
        TransportFamily::Grpc,
        TransportFamily::Sse,
        TransportFamily::H3,
        TransportFamily::Udp,
        TransportFamily::Embedded,
    ];

    #[test]
    fn all_families_have_a_canonical_profile() {
        for family in FAMILIES {
            let profile = TransportProfile::for_family(family);
            assert_eq!(profile.family(), family);
            assert!(
                profile.max_payload_bytes() >= u64::try_from(family.min_mtu()).unwrap_or(u64::MAX)
            );
            assert!(profile.in_flight() >= 1);
        }
    }

    #[test]
    fn payload_limits_match_the_matrix() {
        assert_eq!(TransportProfile::for_family(TransportFamily::Grpc).max_payload_bytes(), 4 * 1024 * 1024);
        assert_eq!(TransportProfile::for_family(TransportFamily::Wss).max_payload_bytes(), 64 * 1024);
        assert_eq!(TransportProfile::for_family(TransportFamily::Embedded).max_payload_bytes(), 4 * 1024);
    }

    #[test]
    fn origin_and_metadata_rules_are_orthogonal() {
        assert!(TransportFamily::Rest.requires_origin_check());
        assert!(TransportFamily::Wss.requires_origin_check());
        assert!(!TransportFamily::Grpc.requires_origin_check());
        assert!(TransportFamily::Grpc.advertises_call_metadata());
        assert!(!TransportFamily::Rest.advertises_call_metadata());
    }

    #[test]
    fn embedded_disables_rate_limit_and_idempotency() {
        let profile = TransportProfile::for_family(TransportFamily::Embedded);
        assert_eq!(profile.rate_limit(), 0);
        assert!(!TransportFamily::Embedded.supports_idempotency());
        assert!(TransportFamily::Rest.supports_idempotency());
    }

    #[test]
    fn profiles_enforce_their_payload_ceiling() {
        use std::collections::BTreeMap;

        use orion_contracts::{
            BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
            OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency,
            TenantScope, Uuid,
        };
        use tokio::runtime::Builder;

        #[derive(Debug)]
        struct Echo;

        impl OperationInvoker for Echo {
            fn invoke<'a>(
                &'a self,
                _ctx: &'a CallContext,
                call: OperationCall,
            ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
                Box::pin(async move {
                    Ok(OperationOutput {
                        status: 200,
                        payload: call.payload,
                        metadata: BTreeMap::new(),
                    })
                })
            }
        }

        let rt = Builder::new_current_thread().enable_all().build().expect("runtime");
        rt.block_on(async {
            let profile = TransportProfile::for_family(TransportFamily::Rest);
            let mut pipeline = profile.configure(Pipeline::new());
            let ctx = CallContext::new(
                TenantScope::Global,
                CorrelationId::new(Uuid::from_bytes([4; 16])),
                CancellationToken::new(),
                ReadConsistency::Primary,
                ProjectionRole::Public,
            );
            let call = OperationCall {
                operation: String::from("orders.create"),
                payload: Vec::new(),
                metadata: BTreeMap::new(),
            };
            let oversized = BTreeMap::from([(
                String::from("content-length"),
                String::from("999999999"),
            )]);
            let request = crate::PipelineRequest::new(
                &ctx,
                &call,
                &Echo,
                &oversized,
                "POST",
                "/orders",
            )
            .with_host("localhost");
            let err = pipeline.invoke(request).await.expect_err("too large");
            assert_eq!(err.kind(), ErrorKind::PayloadTooLarge);
        });
    }

    #[test]
    fn parity_check_requires_all_seven_stages() {
        let all = [
            PipelineStage::Ingress,
            PipelineStage::Security,
            PipelineStage::Auth,
            PipelineStage::AccessGate,
            PipelineStage::Resilience,
            PipelineStage::Handler,
            PipelineStage::Egress,
        ];
        assert!(has_parity_stages(&all));
        assert!(!has_parity_stages(&all[..6]));
    }

    #[test]
    fn origin_allowlist_is_enforced_at_the_edge() {
        use std::collections::BTreeMap;

        use orion_contracts::{
            BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
            OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency,
            TenantScope, Uuid,
        };
        use tokio::runtime::Builder;

        #[derive(Debug)]
        struct Echo;
        impl OperationInvoker for Echo {
            fn invoke<'a>(
                &'a self,
                _ctx: &'a CallContext,
                call: OperationCall,
            ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
                Box::pin(async move {
                    Ok(OperationOutput {
                        status: 200,
                        payload: call.payload,
                        metadata: BTreeMap::new(),
                    })
                })
            }
        }

        let rt = Builder::new_current_thread().enable_all().build().expect("runtime");
        rt.block_on(async {
            let profile = TransportProfile::for_family(TransportFamily::Wss)
                .with_origins(vec![String::from("https://app.example.com")]);
            let mut pipeline = profile.configure(Pipeline::new());
            let ctx = CallContext::new(
                TenantScope::Global,
                CorrelationId::new(Uuid::from_bytes([5; 16])),
                CancellationToken::new(),
                ReadConsistency::Primary,
                ProjectionRole::Public,
            );
            let call = OperationCall {
                operation: String::from("orders.create"),
                payload: Vec::new(),
                metadata: BTreeMap::new(),
            };
            let hostile = BTreeMap::from([(
                String::from("origin"),
                String::from("https://evil.example.org"),
            )]);
            let request =
                crate::PipelineRequest::new(&ctx, &call, &Echo, &hostile, "POST", "/orders")
                    .with_host("localhost");
            let err = pipeline.invoke(request).await.expect_err("origin rejected");
            assert_eq!(err.kind(), ErrorKind::Forbidden);
            assert_eq!(err.code(), "EDGE_ORIGIN_FORBIDDEN");
        });
    }

    #[test]
    fn idempotent_profile_replays_without_handler() {
        use std::collections::BTreeMap;

        use orion_contracts::{
            BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, OperationCall,
            OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
        };
        use tokio::runtime::Builder;

        #[derive(Debug)]
        struct Echo;
        impl OperationInvoker for Echo {
            fn invoke<'a>(
                &'a self,
                _ctx: &'a CallContext,
                call: OperationCall,
            ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
                Box::pin(async move {
                    Ok(OperationOutput {
                        status: 200,
                        payload: call.payload,
                        metadata: BTreeMap::new(),
                    })
                })
            }
        }

        let rt = Builder::new_current_thread().enable_all().build().expect("runtime");
        rt.block_on(async {
            let profile = TransportProfile::for_family(TransportFamily::Rest);
            let mut pipeline = profile.configure(Pipeline::new());
            let ctx = CallContext::new(
                TenantScope::Global,
                CorrelationId::new(Uuid::from_bytes([6; 16])),
                CancellationToken::new(),
                ReadConsistency::Primary,
                ProjectionRole::Public,
            );
            let call = OperationCall {
                operation: String::from("orders.create"),
                payload: b"same".to_vec(),
                metadata: BTreeMap::new(),
            };
            let headers = BTreeMap::from([(
                String::from("idempotency-key"),
                String::from("profile-1"),
            )]);
            let first =
                crate::PipelineRequest::new(&ctx, &call, &Echo, &headers, "POST", "/orders");
            let out = pipeline.invoke(first).await.expect("first");
            assert_eq!(out.payload, b"same");
            let second =
                crate::PipelineRequest::new(&ctx, &call, &Echo, &headers, "POST", "/orders");
            let replay = pipeline.invoke(second).await.expect("replay");
            assert_eq!(replay.payload, b"same");
            assert!(!pipeline.stages().contains(&PipelineStage::Handler));
        });
    }

    #[test]
    fn wss_profile_is_bounded_and_origin_aware() {
        let profile = TransportProfile::for_family(TransportFamily::Wss);
        assert_eq!(profile.max_payload_bytes(), 64 * 1024);
        assert!(profile.in_flight() <= 128);
        assert!(profile.rate_limit() > 0);
        assert!(TransportFamily::Wss.requires_origin_check());
        let _configured = profile.configure(Pipeline::new());
        let admission = profile.admission();
        let _socket = admission.accept().expect("wss socket admission");
        let with_origins = profile.with_origins(vec![String::from("https://app.example.test")]);
        assert_eq!(
            with_origins.allowed_origins,
            vec![String::from("https://app.example.test")]
        );
    }

    #[test]
    fn admission_limits_are_orthogonal_per_profile() {
        let profile = TransportProfile::for_family(TransportFamily::Embedded);
        let admission = profile.admission();
        let socket = admission.accept().expect("socket");
        let request = admission.start_request().expect("request");
        assert!(admission.accept().is_err());
        assert!(admission.start_request().is_err());
        drop(socket);
        drop(request);
        assert!(admission.accept().is_ok());
        assert!(admission.start_request().is_ok());
    }
}
