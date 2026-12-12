//! Ergonomic facade, `ProtocolMux`, SSRF-guarded outbound clients, UDS peer credentials, and isolated `TestHarness`.

/// Opt-in post-quantum SDK surface, present only with the `pq` feature.
///
/// Consumers needing the full parameter set can depend on `orion_pq`
/// directly; this module is the curated zero-cost entry point.
#[cfg(feature = "pq")]
pub mod pq {
    pub use orion_pq::kem::{MlKem1024, MlKem512};
    pub use orion_pq::ml_kem::MlKem768;
    pub use orion_pq::slh_dsa::{
        SlhDsaSha2_128f, SlhDsaSha2_128s, SlhDsaShake128f, SlhDsaShake128s,
    };
    pub use orion_pq::xwing::MlKem768XWing;
    pub use orion_pq::{
        MlDsa44, MlDsa65, MlDsa87, PqError, X25519PublicKey, X25519SecretKey, wipe_bytes,
    };

    /// Builds a traffic session only after the peer's handshake signature verifies.
    ///
    /// # Errors
    ///
    /// Returns [`orion_auth::AccessFailure`] when the signature or key is invalid;
    /// no session is produced on failure.
    #[cfg(feature = "auth")]
    pub fn authenticated_session(
        peer_public_key: &[u8],
        transcript: &[u8; 32],
        signature: &[u8],
        keys: &orion_wire::SessionKeys,
        role: orion_wire::SessionRole,
        clock: &dyn orion_contracts::MonotonicClockPort,
        lifetime_ms: u64,
    ) -> Result<orion_wire::PqSession, orion_auth::AccessFailure> {
        orion_auth::verify_handshake(peer_public_key, transcript, signature)?;
        let session_id = orion_wire::session_id(transcript);
        Ok(orion_wire::PqSession::from_handshake(keys, role, clock, lifetime_ms, session_id))
    }

    /// Failure modes of the composed post-quantum conductor.
    #[cfg(feature = "auth")]
    #[derive(Debug)]
    #[non_exhaustive]
    pub enum ConductorError {
        /// The wire handshake failed before authentication.
        Handshake(orion_wire::WireError),
        /// The peer signature did not match the handshake transcript.
        Auth(orion_auth::AccessFailure),
    }

    #[cfg(feature = "auth")]
    impl core::fmt::Display for ConductorError {
        fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self {
                Self::Handshake(error) => write!(formatter, "wire handshake failed: {error}"),
                Self::Auth(error) => write!(formatter, "peer authentication failed: {error}"),
            }
        }
    }

    #[cfg(feature = "auth")]
    impl std::error::Error for ConductorError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                Self::Handshake(error) => Some(error),
                Self::Auth(error) => Some(error),
            }
        }
    }

    #[cfg(feature = "auth")]
    impl From<orion_wire::WireError> for ConductorError {
        fn from(error: orion_wire::WireError) -> Self {
            Self::Handshake(error)
        }
    }

    #[cfg(feature = "auth")]
    impl From<orion_auth::AccessFailure> for ConductorError {
        fn from(error: orion_auth::AccessFailure) -> Self {
            Self::Auth(error)
        }
    }

    /// Composes the wire handshake, transcript authentication and session setup.
    #[cfg(feature = "auth")]
    #[derive(Debug, Clone, Copy)]
    pub struct PqConductor<'a> {
        policy: orion_wire::HandshakePolicy<'a>,
        config: orion_wire::PqSessionConfig,
    }

    #[cfg(feature = "auth")]
    impl<'a> PqConductor<'a> {
        /// Creates a conductor from a handshake policy and session config.
        #[must_use]
        pub const fn new(
            policy: orion_wire::HandshakePolicy<'a>,
            config: orion_wire::PqSessionConfig,
        ) -> Self {
            Self { policy, config }
        }

        /// Returns the handshake policy used by this conductor.
        #[must_use]
        pub const fn policy(&self) -> &orion_wire::HandshakePolicy<'a> {
            &self.policy
        }

        /// Responds to a client hello after applying the policy checks.
        ///
        /// # Errors
        /// Returns [`ConductorError::Handshake`] on cookie, version or KEM failure.
        pub fn respond(
            &self,
            hello: &orion_wire::ClientHello,
            entropy: &mut dyn orion_pq::traits::EntropySource,
        ) -> Result<(orion_wire::ServerHello, orion_wire::SessionKeys), ConductorError> {
            Ok(orion_wire::respond_with_policy(hello, entropy, self.policy)?)
        }

        /// Finishes the handshake, authenticates the transcript and opens a session.
        ///
        /// # Errors
        /// Returns [`ConductorError::Handshake`] on handshake failure or
        /// [`ConductorError::Auth`] when the peer signature is invalid.
        #[expect(clippy::too_many_arguments, reason = "explicit handshake, auth and session inputs")]
        pub fn finish(
            &self,
            state: &orion_wire::ClientState,
            hello: &orion_wire::ClientHello,
            reply: &orion_wire::ServerHello,
            peer_public_key: &[u8],
            signature: &[u8],
            clock: &dyn orion_contracts::MonotonicClockPort,
            lifetime_ms: u64,
        ) -> Result<(orion_wire::PqSession, Option<orion_wire::ClientConfirm>), ConductorError> {
            let outcome = orion_wire::finish_with_policy(state, hello, reply, self.policy)?;
            let transcript = orion_wire::transcript_hash(hello, reply);
            orion_auth::verify_handshake(peer_public_key, &transcript, signature)?;
            let session = orion_wire::PqSession::from_handshake_with_config(
                &outcome.keys,
                orion_wire::SessionRole::Client,
                clock,
                lifetime_ms,
                orion_wire::session_id(&transcript),
                self.config,
            );
            Ok((session, outcome.confirmation))
        }
    }
}

#[cfg(all(test, feature = "pq", feature = "auth"))]
mod pq_auth_tests {
    use super::pq::authenticated_session;
    use orion_contracts::MonotonicClockPort;
    use orion_pq::fake::CounterEntropy;
    use orion_pq::traits::PqSignature;
    use orion_pq::MlDsa65;
    use orion_wire::{SessionKeys, SessionRole, SessionState};

    struct Clock;

    impl MonotonicClockPort for Clock {
        fn now_ms(&self) -> u64 {
            10
        }
    }

    #[test]
    fn session_requires_a_valid_peer_signature() {
        let mut entropy = CounterEntropy::new(31);
        let mut secret = [0_u8; MlDsa65::SECRET_KEY_LEN];
        let mut public = [0_u8; MlDsa65::PUBLIC_KEY_LEN];
        MlDsa65::generate(&mut entropy, &mut secret, &mut public).expect("keygen");
        let transcript = [7_u8; 32];
        let mut signature = [0_u8; MlDsa65::SIGNATURE_LEN];
        orion_auth::sign_handshake(&secret, &transcript, &mut signature).expect("sign");

        let keys = SessionKeys {
            client_to_server: [1_u8; 32],
            server_to_client: [2_u8; 32],
        };
        let session = authenticated_session(
            &public,
            &transcript,
            &signature,
            &keys,
            SessionRole::Client,
            &Clock,
            1_000,
        )
        .expect("authenticated session");
        assert_eq!(session.state(), SessionState::Active, "verified peer gets a session");

        let mut forged = signature;
        forged[0] ^= 1;
        let attempt = authenticated_session(
            &public,
            &transcript,
            &forged,
            &keys,
            SessionRole::Client,
            &Clock,
            1_000,
        );
        assert!(attempt.is_err(), "spoofed peer is rejected");

        let wrong_identity = [3_u8; MlDsa65::PUBLIC_KEY_LEN];
        let attempt = authenticated_session(
            &wrong_identity,
            &transcript,
            &signature,
            &keys,
            SessionRole::Client,
            &Clock,
            1_000,
        );
        assert!(attempt.is_err(), "wrong identity is rejected");
    }
}

pub mod admission;
#[cfg(feature = "auth")]
pub mod auth_audit;
#[cfg(feature = "resilience")]
pub mod app_signal; pub mod audit_bridge; pub mod bidi_session;
#[cfg(feature = "resilience")]
pub mod builder;
pub mod client;
pub(crate) mod client_fetch;
pub mod request_descriptor;
pub mod dns_guard;
pub mod header_sanitize;
#[cfg(feature = "toml-config")]
pub mod config_reload;
#[cfg(feature = "toml-config")]
pub mod config_resolve;
pub mod app_reload;
#[cfg(feature = "rest-formats")]
pub mod formats;
#[cfg(feature = "rest-formats")]
mod version_negotiation;
#[cfg(feature = "data")]
pub mod data {
    //! Opt-in data-layer contracts, unit-of-work, ledger, and outbox re-exports.
    pub use orion_data::{
        CrudOperation, CrudPolicy, CursorRequest, DataValue, DriverKind, DriverPort, DriverRow,
        FilterExpr, FilterOp, InMemoryDriver, InMemoryLedger, InMemoryOutbox,
        InMemoryUnitOfWork, OutboxContract, OutboxRecord, OutboxStatus, Projection, QuerySpec,
        SortDirection, SortSpec, StandardErrorTranslator, TableContract, sign_cursor,
        verify_cursor,
    };
}
#[cfg(feature = "http3")]
pub mod h3_adapter;
#[cfg(feature = "wire-gateway")]
pub mod gateway;
pub mod harness;
mod harness_redirect;
mod harness_response;
#[cfg(feature = "resilience")]
pub(crate) mod http_drain;
#[cfg(feature = "resilience")]
pub(crate) mod http_dispatch;
#[cfg(feature = "resilience")]
pub(crate) mod http_targets;
#[cfg(all(feature = "resilience", feature = "rest"))]
pub(crate) mod http_redirect;
pub mod http_probe;
#[cfg(feature = "resilience")]
pub mod http_server;
#[cfg(all(feature = "resilience", feature = "rest", feature = "tls"))]
pub mod https_server;
pub mod mcp;
#[cfg(feature = "mcp")]
pub mod mcp_adapter;
#[cfg(all(feature = "mcp", feature = "resilience"))]
mod mcp_wiring;
#[cfg(feature = "resilience")]
mod http_adapters;
pub mod mux;
pub mod mux_dispatch;
pub mod mux_guard;
#[cfg(feature = "udp")]
pub mod mux_udp;
pub mod peer_auth;
#[cfg(feature = "uds")]
pub mod uds;
pub(crate) mod http_util;
#[cfg(feature = "resilience")]
pub mod request_hooks;
#[cfg(all(feature = "uds", unix))]
pub mod uds_server;
#[cfg(all(feature = "rest", feature = "tls"))]
pub mod tls_wiring;
#[cfg(feature = "resilience")]
pub mod transport_profile;
#[cfg(feature = "resilience")]
pub mod transport_quotas;
#[cfg(feature = "resilience")]
pub mod pipeline;
#[cfg(feature = "resilience")] pub mod scoped_providers;
#[cfg(feature = "resilience")] pub use scoped_providers::ScopedProviderRegistry;
#[cfg(feature = "resilience")]
pub mod pipeline_edge;
#[cfg(all(test, feature = "resilience"))]
mod pipeline_edge_tests;
#[cfg(all(test, feature = "resilience"))]
mod http_server_tests;
#[cfg(feature = "resilience")]
pub mod pipeline_hooks;
#[cfg(feature = "resilience")]
pub mod interceptor;
pub mod job_routes;
#[cfg(feature = "resilience")]
pub mod body_encryption;
#[cfg(feature = "resilience")]
pub mod response_cache;
#[cfg(feature = "openapi")]
pub mod openapi_adapter;
#[cfg(feature = "openapi")]
pub mod openapi_derive;
#[cfg(feature = "resilience")]
pub mod pipeline_request;
#[cfg(all(feature = "resilience", feature = "auth"))]
pub mod pipeline_auth;
#[cfg(feature = "auth")]
pub mod remote_auth;
pub mod outbound;
pub mod deterministic;
pub mod reload;
pub mod server_config;
#[cfg(feature = "resilience")]
pub mod shared;
pub mod test_client;
pub mod harness_stub;
pub mod harness_request;
pub mod udp;
pub mod webhook_ingress;
#[cfg(feature = "resilience")]
pub mod webhook_dispatch;
#[cfg(any(feature = "wss", feature = "grpc"))]
pub mod wire_session;
#[cfg(feature = "wss")]
pub mod wss_gateway;
#[cfg(all(test, feature = "wss"))]
mod wss_upgrade_tests;
#[cfg(feature = "resilience")]
pub(crate) mod app;
#[cfg(feature = "resilience")]
pub(crate) mod access_log;
#[cfg(feature = "resilience")]
pub mod server_span;
#[cfg(feature = "resilience")]
pub use server_span::{SpanRuntime, export_user_span, user_span, with_user_span, with_user_span_async};
#[cfg(feature = "resilience")]
pub mod observability;
#[cfg(feature = "resilience")]
pub mod file_log_sink;
#[cfg(feature = "resilience")] pub mod health_probes;
#[cfg(feature = "serverless")]
pub mod serverless;
#[cfg(feature = "serverless")]
pub mod serverless_runtime;
#[cfg(all(test, feature = "resilience"))]
mod access_log_tests;
#[cfg(all(test, feature = "resilience"))]
mod observability_tests;
#[cfg(all(test, feature = "resilience"))]
mod server_span_tests;
mod http_metrics;
pub mod route_policies;
pub use route_policies::HttpsPolicy;

pub use admission::{ConnectionAdmission, ConnectionGuard, ProviderVitals, RequestGuard};
pub use bidi_session::{BidiCarrier, BidiSession};
#[cfg(feature = "resilience")]
pub use app::App;
#[cfg(feature = "resilience")]
pub use builder::AppBuilder;
pub use server_config::{BindAddress, StartMode};
pub use audit_bridge::AuditBridge;
#[cfg(feature = "auth")]
pub use auth_audit::record_auth_failure;
pub use dns_guard::validate_resolved;
pub use header_sanitize::sanitize_inbound_headers;
pub use webhook_ingress::{VerifiedWebhook, verify_ingress, verify_webhook_http};
#[cfg(feature = "resilience")]
pub use webhook_dispatch::{Backoff, DispatchOutcome, RetryClass, WebhookDispatcher, classify_status};
pub use peer_auth::UdsPeerPolicy;
#[cfg(feature = "wss")]
pub use wss_gateway::{WssGateway, WssUpgrade};
#[cfg(all(unix, feature = "uds"))]
pub use client::extract_unix_peer_credentials;
#[cfg(feature = "outbound-sse")]
pub use outbound::SseClient;
pub use client::{ClientTarget, ClientTlsConfig, OutboundHttpClient};
pub use request_descriptor::{OutboundVerb, RequestDescriptor};
pub use outbound::PinConfig;
#[cfg(feature = "rest-formats")]
pub use formats::dispatch_formats;
#[cfg(feature = "toml-config")]
pub use config_reload::{
    FlagGateGuard, FileConfigSource, OperationalConfig, apply_config_candidate,
    parse_operational_config, run_config_reload_loop,
};
#[cfg(feature = "toml-config")]
pub use config_resolve::{
    parse_operational_config_json_with, parse_operational_config_json_with_documents, parse_operational_config_json_with_documents_and_prefixes, parse_operational_config_json_with_prefixes,
    parse_operational_config_with, parse_operational_config_with_documents, parse_operational_config_with_documents_and_prefixes, parse_operational_config_with_prefixes,
};
#[cfg(feature = "http3")]
pub use h3_adapter::H3ProtocolAdapter;
#[cfg(feature = "wire-gateway")]
pub use gateway::{GatewayOperation, GrpcStatus, WireGateway, gateway_rest_to_tlv, gateway_tlv_to_rest, translate_json_to_tlv, translate_tlv_to_json};
#[cfg(feature = "resilience")]
pub use http_probe::readiness_report;
pub use harness::{EventRecorder, HarnessRedirectPolicy, HarnessResponse, PolicyMatrix, TestHarness, TestMesh, TokenForger};
mod http_version;
pub use http_version::HttpTransportVersion;
#[cfg(feature = "resilience")]
pub use http_server::{
    HttpRequest, read_request, serve_admin, write_response,
};
#[cfg(all(feature = "resilience", feature = "rest", feature = "tls"))]
pub use https_server::serve_https;
#[cfg(feature = "resilience")]
pub use request_hooks::{ErrorRecoveryChain, GuardOutcome, dispatch_with_hooks};
pub use route_policies::RoutePolicies;
#[cfg(feature = "resilience")]
pub use route_policies::{CsrfEnforcement, RouteInventoryEntry, RoutePolicy, RouteTable};
pub use mcp::{
    JsonRpcErrorCode, McpOriginGuard, ToolAccess, ToolCallKind, ToolPolicy,
    is_jsonrpc_notification,
};
#[cfg(feature = "mcp")]
pub use mcp_adapter::{EchoToolHandler, McpAdapter, McpResult, ToolHandler, fuzz_parse_mcp};
pub use mux::{
    adapter_boot_order, adapter_shutdown_order, fuzz_parse_mux, sniff_preface,
    DatagramProtocolAdapter, DetectedProtocol, HttpAdapterResponse,
    HttpProtocolAdapter, IncrementalSniffer, MatchPriority, PrefixedIo, ProbeScope, ProbeState,
    ProtocolMux,
    SniffDecision, StreamProtocolAdapter, StreamResponse,
};
pub use mux::invoke_operation_pipeline;
pub use mux_guard::{GoAwayFrame, RapidResetGuard};
#[cfg(feature = "udp")]
pub use mux_udp::UdpEchoAdapter;
#[cfg(feature = "resilience")]
pub use transport_profile::{
    H3_MAX_PAYLOAD_BYTES, SSE_MAX_PAYLOAD_BYTES, UDP_MAX_PAYLOAD_BYTES, TransportFamily,
    TransportProfile, has_parity_stages,
};
#[cfg(feature = "resilience")]
pub use transport_quotas::UniformQuota;
#[cfg(feature = "uds")]
pub use uds::{UnixBindingSupport, binding_support};
#[cfg(all(feature = "rest", feature = "tls"))]
pub use tls_wiring::{PemReloadSource, TlsReloadBridge, run_tls_reload_loop};
#[cfg(all(feature = "rest", feature = "tls"))]
pub use orion_transport_rest::{ServerTlsConfig, TlsMinVersion};
#[cfg(all(feature = "resilience", feature = "auth"))]
pub use pipeline_auth::{RoleRouteGuard, RouterAuthHook};
#[cfg(feature = "auth")]
pub use remote_auth::{RemoteJwksProvider, RemoteOAuthIntrospector};
#[cfg(feature = "resilience")]
pub use pipeline::{AuthHook, AuthIdentity, RouteGuard, Pipeline};
#[cfg(feature = "resilience")]
pub use interceptor::{InvocationInterceptor, ErrorRecoverer, InterceptDecision, intercept_both_fn, intercept_fn};
pub use job_routes::JobRoutes;
#[cfg(feature = "resilience")]
pub use body_encryption::{BodyEncryption, SealingErrorRecoverer};
#[cfg(feature = "resilience")]
pub use response_cache::ResponseCache;
#[cfg(feature = "openapi")]
pub use openapi_adapter::{NEUTRAL_UI_HTML, OpenApiAdapter, OPENAPI_JSON_PATH, OPENAPI_UI_PATH};
#[cfg(feature = "resilience")]
pub use pipeline_hooks::StageHook;
#[cfg(feature = "resilience")]
pub use pipeline_request::PipelineRequest;
pub use reload::{
    fn_source, invalid_reload, run_reload_loop, FnReloadSource, ReloadOutcome, ReloadSignal,
    ReloadSource, Reloadable, SignalReceiver,
};
pub use server_config::{HostSettings, ServerListener, ServerTimeouts, TlsPaths};
pub use deterministic::order_jobs_for_tick;
pub use test_client::TestClient;
pub use harness_stub::{RecordedCall, StubInvoker};
pub use harness_request::HarnessRequest;
#[cfg(feature = "udp")]
pub use mux_udp::UdpGuardedAdapter;
pub use udp::UdpAntiAmplificationGuard;
#[cfg(any(feature = "wss", feature = "grpc"))]
pub use wire_session::{DecodesWireFrames, WireSession, WireSignal};
#[cfg(feature = "grpc")]
pub use wire_session::GrpcWireDecoder;
#[cfg(feature = "wss")]
pub use wire_session::WssWireDecoder;
