//! Opt-in `wire-gateway`: bridges `orion-wire` COBS/CRC frames to gRPC.

use std::collections::BTreeMap;

use orion_contracts::ProtocolVersion;
use orion_wire::{
    Envelope, FeedOutcome, FrameClass, FramingMode, Reassembler, WireStatus, cobs_decode,
    cobs_encode, crc32c,
};

use crate::GrpcStatus;

/// Gateway operation descriptor registered in [`WireGateway`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayOperation {
    /// Logical gRPC path (e.g. `"/orion.v1.Echo/Ping"`).
    pub grpc_path: String,
 /// Maximum device MTU payload size for downlink responses.
    pub device_mtu: usize,
}

/// In-memory `wire` ↔ `gRPC` gateway.
#[derive(Debug)]
pub struct WireGateway {
    routes: BTreeMap<(u32, u32), GatewayOperation>,
    allowed_headers: Vec<String>,
    min_proto: ProtocolVersion,
    reassembler: Reassembler,
    rx_buf: Vec<u8>,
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
        }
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

 /// Filters outbound/inbound metadata against the header whitelist.
    pub fn filter_metadata(&self, headers: &[(String, String)]) -> Vec<(String, String)> {
        headers
            .iter()
            .filter(|(k, _)| {
                let lower = k.to_ascii_lowercase();
                self.allowed_headers.iter().any(|a| a == &lower)
            })
            .cloned()
            .collect()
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

 /// Processes an uplink COBS+CRC chunk, translating to a 5-byte gRPC frame.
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

        if raw_len < 34 {
            return Err(GrpcStatus::InvalidArgument);
        }
        let data_len = raw_len - 4;
        let expected_crc = u32::from_le_bytes([
            scratch[data_len],
            scratch[data_len + 1],
            scratch[data_len + 2],
            scratch[data_len + 3],
        ]);
        if crc32c(&scratch[..data_len]) != expected_crc {
            return Err(GrpcStatus::InvalidArgument);
        }

        let env = Envelope::decode(&scratch[..data_len], self.min_proto)
            .map_err(|_e| GrpcStatus::InvalidArgument)?;

        if env.class == FrameClass::Cancel {
            return Err(GrpcStatus::Cancelled);
        }
        if env.deadline_ms > 0 && elapsed_ms >= env.deadline_ms {
            return Err(GrpcStatus::DeadlineExceeded);
        }

        let op = self
            .routes
            .get(&(env.service_id, env.method_id))
            .ok_or(GrpcStatus::InvalidArgument)?;

        if env.payload.len() > crate::DEFAULT_MAX_GRPC_MESSAGE_BYTES {
            return Err(GrpcStatus::ResourceExhausted);
        }
        let resp_body = handler(&op.grpc_path, env.payload)?;
        if resp_body.len() > op.device_mtu {
            return Err(GrpcStatus::ResourceExhausted);
        }

        // Re-encapsulate downlink response into COBS+CRC wire frame preserving priority.
        let resp_env = Envelope {
            version: Envelope::VERSION_1,
            class: FrameClass::Response,
            priority: env.priority,
            status: WireStatus::Ok,
            correlation_id: env.correlation_id,
            service_id: env.service_id,
            method_id: env.method_id,
            deadline_ms: 0,
            proto_version: ProtocolVersion::CURRENT,
            payload: &resp_body,
        };
        let mut raw_resp = vec![0_u8; 34 + resp_body.len()];
        let n = resp_env
            .encode(&mut raw_resp)
            .map_err(|_e| GrpcStatus::Internal)?;
        let crc = crc32c(&raw_resp[..n]);
        raw_resp[n..n + 4].copy_from_slice(&crc.to_le_bytes());

        let raw_len = n + 4;
        let cobs_cap = raw_len + raw_len / 254 + 2;
        let mut cobs_out = vec![0_u8; cobs_cap];
        let cobs_len = cobs_encode(&raw_resp[..raw_len], &mut cobs_out)
            .map_err(|_e| GrpcStatus::Internal)?;
        cobs_out[cobs_len] = 0x00;
        cobs_out.truncate(cobs_len + 1);
        Ok(Some(cobs_out))
    }
}
