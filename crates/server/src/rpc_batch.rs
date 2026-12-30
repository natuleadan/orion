//! Progressive `application/jsonl` RPC batch dispatcher with `207 Multi-Status` and late-stream `500` fallback.

use std::collections::BTreeMap;

use orion_codec::json::JsonValue;
use orion_codec::jsonl::{
    JsonlBatchEncoder, JsonlBatchFrame, JsonlBatchLimits, JsonlBatchSlot,
};
use orion_contracts::{DomainError, ErrorKind, OperationOutput};

/// Computes the aggregate HTTP status code for a batch response.
///
/// Empty slices return `200`, uniform statuses return that status, and mixed statuses return `207`.
#[must_use]
pub fn batch_http_status(statuses: &[u16]) -> u16 {
    let Some((&first, rest)) = statuses.split_first() else {
        return 200;
    };
    if rest.iter().all(|&s| s == first) {
        first
    } else {
        207
    }
}

/// Configuration for [`RpcBatchDispatcher`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RpcBatchConfig {
    /// Maximum items accepted in a single batch request.
    pub max_items: usize,
    /// Wire framing limits for progressive JSONL records.
    pub limits: JsonlBatchLimits,
}

impl Default for RpcBatchConfig {
    fn default() -> Self {
        Self {
            max_items: 64,
            limits: JsonlBatchLimits::default(),
        }
    }
}

/// Outcome of a single item in an RPC batch (either immediate or deferred stream).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum RpcBatchItemOutcome {
    /// Resolved before the HTTP response head is emitted.
    Immediate {
        /// Per-item HTTP status code.
        status: u16,
        /// Resolved JSON payload.
        value: JsonValue,
    },
    /// Deferred stream whose chunks/errors are written after the HTTP head.
    Deferred {
        /// Unique deferred stream identifier within the batch.
        stream_id: u32,
        /// Initial HTTP status contributed to the aggregate head status (typically `200`).
        head_status: u16,
        /// Ordered chunk/error outcomes emitted after the `head` frame.
        chunks: Vec<Result<JsonValue, DomainError>>,
    },
}

/// Renders progressive `application/jsonl` batch responses with redacted late-stream `500` records.
#[derive(Debug, Clone, Copy, Default)]
pub struct RpcBatchDispatcher {
    config: RpcBatchConfig,
}

impl RpcBatchDispatcher {
    /// Creates a dispatcher with `config`.
    #[must_use]
    pub const fn new(config: RpcBatchConfig) -> Self {
        Self { config }
    }

    /// Encodes `outcomes` into an `application/jsonl` [`OperationOutput`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`BadRequest`) if `outcomes` is empty or exceeds `max_items`.
    pub fn encode_batch(
        &self,
        outcomes: &[RpcBatchItemOutcome],
    ) -> Result<OperationOutput, DomainError> {
        if outcomes.is_empty() || outcomes.len() > self.config.max_items {
            return Err(DomainError::new(
                ErrorKind::BadRequest,
                "RPC_BATCH_SIZE_INVALID",
                "rpc batch must be non-empty and within max_items",
            ));
        }

        let mut statuses = Vec::with_capacity(outcomes.len());
        let mut head_slots = Vec::with_capacity(outcomes.len());
        let mut seen_streams = std::collections::BTreeSet::new();
        for outcome in outcomes {
            match outcome {
                RpcBatchItemOutcome::Immediate { status, value } => {
                    statuses.push(*status);
                    head_slots.push(JsonlBatchSlot::Value(value.clone()));
                }
                RpcBatchItemOutcome::Deferred {
                    stream_id,
                    head_status,
                    ..
                } => {
                    if !seen_streams.insert(*stream_id)
                        || seen_streams.len() > self.config.limits.max_open_streams
                    {
                        return Err(DomainError::new(
                            ErrorKind::BadRequest,
                            "RPC_BATCH_STREAM_INVALID",
                            "duplicate stream_id or max_open_streams exceeded in rpc batch",
                        ));
                    }
                    statuses.push(*head_status);
                    head_slots.push(JsonlBatchSlot::Deferred {
                        stream_id: *stream_id,
                    });
                }
            }
        }

        let mut wire = String::new();
        let map_enc = |_err| {
            DomainError::new(
                ErrorKind::Internal,
                "RPC_BATCH_ENCODE_FAILED",
                "failed to encode rpc batch frame",
            )
        };
        wire.push_str(
            &JsonlBatchEncoder::encode_frame(&JsonlBatchFrame::Head { items: head_slots })
                .map_err(map_enc)?,
        );

        for outcome in outcomes {
            if let RpcBatchItemOutcome::Deferred {
                stream_id, chunks, ..
            } = outcome
            {
                encode_deferred_frames(*stream_id, chunks, &mut wire, &map_enc)?;
            }
        }

        let mut metadata = BTreeMap::new();
        metadata.insert(
            String::from("content-type"),
            String::from("application/jsonl"),
        );
        Ok(OperationOutput {
            status: batch_http_status(&statuses),
            payload: wire.into_bytes(),
            metadata,
        })
    }
}

fn encode_deferred_frames(
    stream_id: u32,
    chunks: &[Result<JsonValue, DomainError>],
    wire: &mut String,
    map_enc: &impl Fn(orion_codec::CodecError) -> DomainError,
) -> Result<(), DomainError> {
    let mut failed = false;
    for item in chunks {
        match item {
            Ok(val) => {
                wire.push_str(
                    &JsonlBatchEncoder::encode_frame(&JsonlBatchFrame::Chunk {
                        stream_id,
                        value: val.clone(),
                    })
                    .map_err(map_enc)?,
                );
            }
            Err(err) => {
                let (status, code, message) = sanitize_late_stream_error(err);
                wire.push_str(
                    &JsonlBatchEncoder::encode_frame(&JsonlBatchFrame::Error {
                        stream_id,
                        status,
                        code,
                        message,
                    })
                    .map_err(map_enc)?,
                );
                failed = true;
                break;
            }
        }
    }
    if !failed {
        wire.push_str(
            &JsonlBatchEncoder::encode_frame(&JsonlBatchFrame::End { stream_id })
                .map_err(map_enc)?,
        );
    }
    Ok(())
}

fn sanitize_late_stream_error(err: &DomainError) -> (u16, String, String) {
    let (class, code, msg) = err.rpc_sanitized();
    let status = match class {
        orion_contracts::RpcErrorClass::Internal => 500,
        _ => err.kind().http_status(),
    };
    (status, String::from(code), String::from(msg))
}

#[cfg(test)]
mod tests {
    use super::{RpcBatchConfig, RpcBatchDispatcher, RpcBatchItemOutcome, batch_http_status};
    use orion_codec::json::JsonValue;
    use orion_codec::jsonl::{JsonlBatchDecoder, JsonlBatchFrame, JsonlBatchLimits};
    use orion_contracts::{DomainError, ErrorKind};

    #[test]
    fn computes_aggregate_status_and_emits_redacted_late_stream_500() {
        assert_eq!(batch_http_status(&[]), 200);
        assert_eq!(batch_http_status(&[201, 201]), 201);
        assert_eq!(batch_http_status(&[200, 404]), 207);

        let dispatcher = RpcBatchDispatcher::new(RpcBatchConfig::default());
        assert!(dispatcher.encode_batch(&[]).is_err(), "empty batch rejected");

        let output = dispatcher
            .encode_batch(&[
                RpcBatchItemOutcome::Immediate {
                    status: 201,
                    value: JsonValue::Integer(42),
                },
                RpcBatchItemOutcome::Deferred {
                    stream_id: 1,
                    head_status: 200,
                    chunks: vec![
                        Ok(JsonValue::String(String::from("ok-chunk"))),
                        Err(DomainError::new(
                            ErrorKind::Internal,
                            "DB_PANIC",
                            "postgres password leaked",
                        )),
                    ],
                },
            ])
            .expect("encoded");

        assert_eq!(output.status, 207);
        assert_eq!(
            output.metadata.get("content-type").map(String::as_str),
            Some("application/jsonl")
        );
        let mut dec = JsonlBatchDecoder::new(JsonlBatchLimits::default());
        let frames = dec.push(&output.payload).expect("valid jsonl");
        assert_eq!(frames.len(), 3);
        match &frames[2] {
            JsonlBatchFrame::Error {
                stream_id,
                status,
                code,
                message,
            } => {
                assert_eq!(*stream_id, 1);
                assert_eq!(*status, 500);
                assert_eq!(code, "INTERNAL_ERROR");
                assert_eq!(message, "internal error");
            }
            other => panic!("expected late error frame, got {other:?}"),
        }
    }
}
