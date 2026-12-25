//! Opt-in wire gateway: bridges `orion-wire` COBS/CRC frames to gRPC with schema translation,
//! multiplexing backpressure, credit-based streaming, and deadline propagation.

use std::collections::{BTreeMap, VecDeque};

use orion_contracts::{CancellationToken, MonotonicClockPort, Priority, ProtocolVersion};

use crate::frame::validate_grpc_metadata_with_limit;
use crate::{DEFAULT_INTERCEPTOR_CHAIN, GrpcInterceptorChain};
use orion_wire::{
    Envelope, FeedOutcome, FrameClass, FramingMode, Reassembler, WireStatus, append_crc32c,
    cobs_decode, cobs_encode, verify_crc32c,
};

use crate::GrpcStatus;

mod reject;
pub use reject::GatewayRejectCode;
/// Maximum metadata headers forwarded across the gateway boundary.
pub const MAX_GATEWAY_HEADERS: usize = 16;
/// Maximum combined byte size of forwarded gateway headers.
pub const MAX_GATEWAY_HEADER_BYTES: usize = 1_024;
/// Default in-flight correlation capacity of a [`WireGateway`].
pub const DEFAULT_GATEWAY_MAX_IN_FLIGHT: usize = 16;

/// Gateway operation descriptor registered in [`WireGateway`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayOperation {
 /// Logical gRPC path (e.g. `"/orion.v1.Echo/Ping"`).
    pub grpc_path: String,
 /// Maximum device MTU payload size for downlink responses.
    pub device_mtu: usize,
}

/// Request metadata forwarded from the wire envelope into a gRPC handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayCallMeta {
 /// Logical gRPC path.
    pub grpc_path: String,
 /// Propagated scheduling priority (`Priority::Emergency` preemption).
    pub priority: Priority,
 /// Formatted `grpc-timeout` header value (e.g. `"250m"`), if a deadline was set.
    pub grpc_timeout: Option<String>,
 /// Filtered allowlisted headers.
    pub headers: Vec<(String, String)>,
}

/// Bounded correlation-ID multiplexing table enforcing in-flight backpressure.
#[derive(Debug, Clone)]
pub struct GatewayMux {
    max_in_flight: usize,
    in_flight: BTreeMap<u64, Priority>,
    pending_order: VecDeque<u64>,
    admissions: u64,
}

impl GatewayMux {
 /// Creates a [`GatewayMux`] with strict `max_in_flight` stream capacity.
    pub const fn new(max_in_flight: usize) -> Self {
        Self {
            max_in_flight,
            in_flight: BTreeMap::new(),
            pending_order: VecDeque::new(),
            admissions: 0,
        }
    }

 /// Registers an active `correlation_id`, rejecting non-emergency overflow with `ResourceExhausted`.
 ///
 /// # Errors
 ///
 /// Returns [`GrpcStatus::ResourceExhausted`] when full (unless preempting for `Emergency`).
    pub fn admit(&mut self, correlation_id: u64, priority: Priority) -> Result<(), GrpcStatus> {
        if self.in_flight.contains_key(&correlation_id) {
            return Ok(());
        }
        if self.in_flight.len() >= self.max_in_flight {
            if priority == Priority::Emergency
                && let Some(evict_id) = self
                    .pending_order
                    .iter()
                    .copied()
                    .find(|id| self.in_flight.get(id).is_some_and(|p| *p < Priority::Emergency))
            {
                self.in_flight.remove(&evict_id);
                self.pending_order.retain(|id| *id != evict_id);
            } else {
                return Err(GatewayRejectCode::G11.status());
            }
        }
        self.in_flight.insert(correlation_id, priority);
        self.pending_order.push_back(correlation_id);
        self.admissions = self.admissions.saturating_add(1);
        Ok(())
    }

 /// Completes and removes `correlation_id` from the active multiplexing table.
    pub fn complete(&mut self, correlation_id: u64) {
        self.in_flight.remove(&correlation_id);
        self.pending_order.retain(|id| *id != correlation_id);
    }

 /// Returns the number of active in-flight multiplexed streams.
    pub fn active_count(&self) -> usize {
        self.in_flight.len()
    }

 /// Returns successfully admitted IDs; retransmissions reuse an existing slot.
    pub const fn admissions(&self) -> u64 {
        self.admissions
    }
}

/// Credit-based bounded flow controller for wire <-> gRPC streaming chunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreditFlowController {
    available_credits: u32,
    max_credits: u32,
}

impl CreditFlowController {
 /// Creates a [`CreditFlowController`] initialized with `initial_credits` and cap `max_credits`.
    pub const fn new(initial_credits: u32, max_credits: u32) -> Self {
        let clamped = if initial_credits > max_credits {
            max_credits
        } else {
            initial_credits
        };
        Self {
            available_credits: clamped,
            max_credits,
        }
    }

 /// Consumes `count` streaming credits, returning `ResourceExhausted` when exhausted.
 ///
 /// # Errors
 ///
 /// Returns [`GrpcStatus::ResourceExhausted`] if `count > available_credits`.
    pub const fn consume(&mut self, count: u32) -> Result<(), GrpcStatus> {
        if count > self.available_credits {
            return Err(GatewayRejectCode::G12.status());
        }
        self.available_credits -= count;
        Ok(())
    }

 /// Grants `count` streaming credits, saturating at `max_credits`.
    pub const fn refill(&mut self, count: u32) {
        let next = self.available_credits.saturating_add(count);
        self.available_credits = if next > self.max_credits {
            self.max_credits
        } else {
            next
        };
    }

 /// Returns remaining available credits.
    pub const fn available(&self) -> u32 {
        self.available_credits
    }
}

/// In-memory `wire` <-> `gRPC` gateway.
#[derive(Debug)]
pub struct WireGateway {
    routes: BTreeMap<(u32, u32), GatewayOperation>,
    allowed_headers: Vec<String>,
    min_proto: ProtocolVersion,
    reassembler: Reassembler,
    rx_buf: Vec<u8>,
    interceptor_chain: &'static GrpcInterceptorChain<'static>,
    mux: GatewayMux,
    credits: Option<CreditFlowController>, max_message_bytes: usize, max_gateway_headers: usize, max_gateway_header_bytes: usize, max_bin_metadata_bytes: usize,
}

impl WireGateway {
 /// Creates a [`WireGateway`] with device `rx_cap` and `min_proto` anti-rollback.
    pub fn new(rx_cap: usize, min_proto: ProtocolVersion) -> Self {
        Self {
            routes: BTreeMap::new(),
            allowed_headers: vec![String::from("x-request-id"), String::from("x-tenant-id")],
            min_proto,
            reassembler: Reassembler::new(FramingMode::SentinelDelimited),
            rx_buf: vec![0_u8; rx_cap],
            interceptor_chain: &DEFAULT_INTERCEPTOR_CHAIN,
            mux: GatewayMux::new(DEFAULT_GATEWAY_MAX_IN_FLIGHT),
            credits: None, max_message_bytes: crate::DEFAULT_MAX_GRPC_MESSAGE_BYTES, max_gateway_headers: MAX_GATEWAY_HEADERS, max_gateway_header_bytes: MAX_GATEWAY_HEADER_BYTES, max_bin_metadata_bytes: crate::MAX_BIN_METADATA_BYTES,
        }
    }

    /// Replaces the interceptor chain applied before each gRPC handler call.
    #[must_use] pub const fn with_interceptor_chain(mut self, chain: &'static GrpcInterceptorChain<'static>) -> Self { self.interceptor_chain = chain; self }
    /// Sets the maximum accepted gRPC message bytes (default 4 MiB).
    #[must_use] pub const fn with_max_message_bytes(mut self, max: usize) -> Self { self.max_message_bytes = max; self }
    /// Sets the retained inbound header count cap (default 16).
    #[must_use] pub const fn with_max_gateway_headers(mut self, max: usize) -> Self { self.max_gateway_headers = max; self }
    /// Sets the retained inbound header byte cap (default 1024).
    #[must_use] pub const fn with_max_gateway_header_bytes(mut self, max: usize) -> Self { self.max_gateway_header_bytes = max; self }
    /// Sets the accepted binary metadata byte cap (default 8192).
    #[must_use] pub const fn with_max_bin_metadata_bytes(mut self, max: usize) -> Self { self.max_bin_metadata_bytes = max; self }

    /// Replaces the in-flight multiplexer used by the uplink path.
    #[must_use]
    pub fn with_mux(mut self, max_in_flight: usize) -> Self {
        self.mux = GatewayMux::new(max_in_flight);
        self
    }

    /// Enables credit-based flow control: one credit per ready uplink frame.
    #[must_use]
    pub const fn with_credit_flow(mut self, initial: u32, max: u32) -> Self {
        self.credits = Some(CreditFlowController::new(initial, max));
        self
    }

    /// Returns the number of active in-flight correlation IDs.
    pub fn active_count(&self) -> usize {
        self.mux.active_count()
    }

    /// Returns successfully admitted IDs; retransmissions reuse an existing slot.
    pub const fn admissions(&self) -> u64 {
        self.mux.admissions()
    }

    /// Returns remaining credits when credit flow control is enabled.
    pub fn available_credits(&self) -> Option<u32> {
        self.credits.map(|flow| flow.available())
    }

 /// Registers `(service_id, method_id)` -> [`GatewayOperation`].
    pub fn register_op(&mut self, service_id: u32, method_id: u32, op: GatewayOperation) {
        self.routes.insert((service_id, method_id), op);
    }

 /// Maps all 17 [`WireStatus`] codes (`0..=16`) to [`GrpcStatus`] without lossy collapse.
    pub const fn map_wire_to_grpc(status: WireStatus) -> GrpcStatus {
        match status {
            WireStatus::Ok => GrpcStatus::Ok,
            WireStatus::Cancelled => GrpcStatus::Cancelled,
            WireStatus::InvalidArgument => GrpcStatus::InvalidArgument,
            WireStatus::DeadlineExceeded => GrpcStatus::DeadlineExceeded,
            WireStatus::NotFound => GrpcStatus::NotFound,
            WireStatus::AlreadyExists => GrpcStatus::AlreadyExists,
            WireStatus::PermissionDenied => GrpcStatus::PermissionDenied,
            WireStatus::ResourceExhausted => GrpcStatus::ResourceExhausted,
            WireStatus::FailedPrecondition => GrpcStatus::FailedPrecondition,
            WireStatus::Aborted => GrpcStatus::Aborted,
            WireStatus::OutOfRange => GrpcStatus::OutOfRange,
            WireStatus::Unimplemented => GrpcStatus::Unimplemented,
            WireStatus::Internal => GrpcStatus::Internal,
            WireStatus::Unavailable => GrpcStatus::Unavailable,
            WireStatus::DataLoss => GrpcStatus::DataLoss,
            WireStatus::Unauthenticated => GrpcStatus::Unauthenticated,
            _ => GrpcStatus::Unknown,
        }
    }

 /// Maps all 17 [`GrpcStatus`] codes (`0..=16`) back to [`WireStatus`] bidirectionally.
    pub const fn map_grpc_to_wire(status: GrpcStatus) -> WireStatus {
        match status {
            GrpcStatus::Ok => WireStatus::Ok,
            GrpcStatus::Cancelled => WireStatus::Cancelled,
            GrpcStatus::Unknown => WireStatus::Unknown,
            GrpcStatus::InvalidArgument => WireStatus::InvalidArgument,
            GrpcStatus::DeadlineExceeded => WireStatus::DeadlineExceeded,
            GrpcStatus::NotFound => WireStatus::NotFound,
            GrpcStatus::AlreadyExists => WireStatus::AlreadyExists,
            GrpcStatus::PermissionDenied => WireStatus::PermissionDenied,
            GrpcStatus::ResourceExhausted => WireStatus::ResourceExhausted,
            GrpcStatus::FailedPrecondition => WireStatus::FailedPrecondition,
            GrpcStatus::Aborted => WireStatus::Aborted,
            GrpcStatus::OutOfRange => WireStatus::OutOfRange,
            GrpcStatus::Unimplemented => WireStatus::Unimplemented,
            GrpcStatus::Internal => WireStatus::Internal,
            GrpcStatus::Unavailable => WireStatus::Unavailable,
            GrpcStatus::DataLoss => WireStatus::DataLoss,
            GrpcStatus::Unauthenticated => WireStatus::Unauthenticated,
        }
    }

 /// Filters outbound/inbound metadata against the header whitelist, enforcing count and byte caps.
    pub fn filter_metadata(&self, headers: &[(String, String)]) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut bytes = 0_usize;
        for (k, v) in headers {
            let lower = k.to_ascii_lowercase();
            if !self.allowed_headers.iter().any(|a| a == &lower) {
                continue;
            }
            let added = k.len().saturating_add(v.len());
            if out.len() >= self.max_gateway_headers
                || bytes.saturating_add(added) > self.max_gateway_header_bytes
            {
                break;
            }
            bytes += added;
            out.push((k.clone(), v.clone()));
        }
        out
    }

 /// Truncates a UTF-8 diagnostic message cleanly on char boundaries.
    pub fn truncate_utf8_safe(msg: &str, max_bytes: usize) -> &str {
        if msg.len() <= max_bytes {
            return msg;
        }
        let mut idx = max_bytes;
        while idx > 0 && !msg.is_char_boundary(idx) {
            idx -= 1;
        }
        &msg[..idx]
    }

 /// Processes an uplink COBS+CRC chunk with elapsed millisecond counter.
 ///
 /// # Errors
 ///
 /// Returns [`GrpcStatus`] on framing, lookup, deadline, or MTU violations.
    pub fn process_uplink_chunk<F>(
        &mut self,
        chunk: &[u8],
        elapsed_ms: u32,
        handler: F,
    ) -> Result<Option<Vec<u8>>, GrpcStatus>
    where
        F: FnOnce(&str, &[u8]) -> Result<Vec<u8>, GrpcStatus>,
    {
        let clock = FixedElapsedClock {
            now_ms: u64::from(elapsed_ms),
        };
        self.process_uplink_with_clock(chunk, &clock, 0, &[], None, |meta, payload| {
            handler(&meta.grpc_path, payload)
        })
    }

    /// Processes an uplink frame with clock, headers, mux and credit flow control.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcStatus`] on framing, lookup, deadline, cancellation, admission, credit or MTU violations.
    pub fn process_uplink_with_clock<F>(
        &mut self,
        chunk: &[u8],
        clock: &dyn MonotonicClockPort,
        sent_ms: u64,
        inbound_headers: &[(String, String)],
        cancel_token: Option<&CancellationToken>,
        handler: F,
    ) -> Result<Option<Vec<u8>>, GrpcStatus>
    where
        F: FnOnce(&GatewayCallMeta, &[u8]) -> Result<Vec<u8>, GrpcStatus>,
    {
        let pairs: Vec<(&str, &[u8])> = inbound_headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_bytes()))
            .collect();
        validate_grpc_metadata_with_limit(&pairs, self.max_bin_metadata_bytes)?;

        let outcome = self
            .reassembler
            .feed(chunk, &mut self.rx_buf)
            .map_err(|_e| GrpcStatus::ResourceExhausted)?;
        let FeedOutcome::FrameReady { frame_len, .. } = outcome else {
            return Ok(None);
        };

        let mut scratch = vec![0_u8; self.rx_buf.len()];
        let raw_len = cobs_decode(&self.rx_buf[..frame_len], &mut scratch)
            .inspect_err(|_e| self.reassembler.release())
            .map_err(|_e| GrpcStatus::InvalidArgument)?;
        self.reassembler.release();

        let data = verify_crc32c(&scratch[..raw_len]).map_err(|_e| GrpcStatus::InvalidArgument)?;
        let env = Envelope::decode(data, self.min_proto)
            .map_err(|_e| GrpcStatus::InvalidArgument)?;

        self.mux.admit(env.correlation_id, env.priority)?;
        self.dispatch_frame(&env, clock, sent_ms, inbound_headers, cancel_token, handler)
    }

    /// Dispatches a frame, releasing mux and credit on every return path.
    fn dispatch_frame<F>(
        &mut self,
        env: &Envelope<'_>,
        clock: &dyn MonotonicClockPort,
        sent_ms: u64,
        inbound_headers: &[(String, String)],
        cancel_token: Option<&CancellationToken>,
        handler: F,
    ) -> Result<Option<Vec<u8>>, GrpcStatus>
    where
        F: FnOnce(&GatewayCallMeta, &[u8]) -> Result<Vec<u8>, GrpcStatus>,
    {
        let correlation_id = env.correlation_id;
        let mut credit_taken = false;
        let outcome = (|| -> Result<Option<Vec<u8>>, GrpcStatus> {
            if env.class == FrameClass::Cancel {
                if let Some(tok) = cancel_token {
                    tok.cancel();
                }
                return Err(GatewayRejectCode::G09.status());
            }
            if env.is_stale_with_clock(clock, sent_ms) {
                return Err(GrpcStatus::DeadlineExceeded);
            }

            let op = self
                .routes
                .get(&(env.service_id, env.method_id))
                .ok_or(GatewayRejectCode::G07.status())?;

            if env.payload.len() > self.max_message_bytes {
                return Err(GatewayRejectCode::G14.status());
            }

            let grpc_timeout = if env.deadline_ms > 0 {
                let elapsed = clock.now_ms().saturating_sub(sent_ms);
                let rem = env.deadline_ms.saturating_sub(elapsed);
                if rem > 0 {
                    Some(format!("{rem}m"))
                } else {
                    None
                }
            } else {
                None
            };
            let mut meta = GatewayCallMeta {
                grpc_path: op.grpc_path.clone(),
                priority: env.priority,
                grpc_timeout,
                headers: self.filter_metadata(inbound_headers),
            };
            let mut headers: BTreeMap<String, String> = meta.headers.iter().cloned().collect();
            self.interceptor_chain.apply(&meta.grpc_path, &mut headers)?;
            meta.headers = headers.into_iter().collect();

            if let Some(credits) = &mut self.credits {
                credits.consume(1)?;
                credit_taken = true;
            }

            let (resp_status, resp_body) = match handler(&meta, env.payload) {
                Ok(body) => {
                    if body.len() > op.device_mtu {
                        return Err(GrpcStatus::ResourceExhausted);
                    }
                    (WireStatus::Ok, body)
                }
                Err(status) => {
                    let msg = status.to_string();
                    let diag = Self::truncate_utf8_safe(&msg, op.device_mtu);
                    (Self::map_grpc_to_wire(status), diag.as_bytes().to_vec())
                }
            };

            let resp_env = Envelope {
                version: Envelope::VERSION_1,
                class: FrameClass::Response,
                priority: env.priority,
                extra_flags: env.extra_flags,
                status: resp_status,
                correlation_id: env.correlation_id,
                service_id: env.service_id,
                method_id: env.method_id,
                deadline_ms: 0,
                proto_version: ProtocolVersion::CURRENT,
                payload: &resp_body,
            };
            let mut raw_resp = vec![0_u8; Envelope::HEADER_LEN + 4 + resp_body.len()];
            let n = resp_env
                .encode(&mut raw_resp)
                .map_err(|_e| GrpcStatus::Internal)?;
            let raw_len = append_crc32c(&mut raw_resp, n).map_err(|_e| GrpcStatus::Internal)?;
            let cobs_cap = raw_len + raw_len / 254 + 2;
            let mut cobs_out = vec![0_u8; cobs_cap];
            let cobs_len = cobs_encode(&raw_resp[..raw_len], &mut cobs_out)
                .map_err(|_e| GrpcStatus::Internal)?;
            cobs_out[cobs_len] = 0x00;
            cobs_out.truncate(cobs_len + 1);
            Ok(Some(cobs_out))
        })();
        self.mux.complete(correlation_id);
        if credit_taken && let Some(credits) = &mut self.credits {
            credits.refill(1);
        }
        outcome
    }
}

struct FixedElapsedClock {
    now_ms: u64,
}

impl MonotonicClockPort for FixedElapsedClock {
    fn now_ms(&self) -> u64 {
        self.now_ms
    }
}
