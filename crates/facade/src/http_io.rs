//! Bounded socket I/O helpers enforcing `ServerTimeouts` on HTTP/1.1 paths.

use crate::http_server::HttpRequest;

mod head;
pub(crate) mod read;
mod timer;
pub(crate) mod write;
mod write_case;
mod write_small;
mod write_sweep;

pub(crate) use head::validate_header_line_borrowed;
pub(crate) use read::{
    ReadOptions, read_into_buffer, read_request_buffered_with_continue,
    read_request_default, read_request_with_timeouts,
};
pub(crate) use timer::HeaderTimer;
pub(crate) use crate::http_date::with_cached_http_date;
#[cfg(test)]
pub(crate) use crate::http_date::format_http_date;
pub(crate) use write::{
    ResponseBodyMode, ResponseVersion, ResponseWriteOptions, WRITE_CHUNK_SIZE,
    format_response_head_styled, format_response_head_styled_omitting,
    write_response_with_timeouts,
    write_response_with_version, write_response_with_version_scratch,
};
#[cfg(feature = "h2c")]
#[cfg(test)]
pub(crate) use write::write_response_with_disposition;
pub(crate) use write::status_forbids_body;

#[cfg(test)]
pub(crate) use read::{find_header_end, read_request_buffered_with_limits};
#[cfg(test)]
pub(crate) use write::{format_response_head, format_response_head_for};

/// Socket disposition after writing an HTTP/1.1 response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnectionDisposition {
    /// Keep the socket open for subsequent requests.
    KeepAlive,
    /// Emit `connection: close` and half-close the write stream.
    Close,
}

/// Request position on a persistent HTTP/1.1 socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestSlot {
    /// First request on the accepted socket (`read_header_ms` idle budget).
    Initial,
    /// Subsequent keep-alive request (`idle_keepalive_ms` idle budget).
    Subsequent,
}

/// Outcome of reading the next request from a persistent socket buffer.
#[derive(Debug)]
pub(crate) enum ReadRequestOutcome {
    /// Parsed request head and bounded body.
    Request(HttpRequest),
    /// Clean EOF or idle keep-alive expiration on a subsequent request slot.
    Eof,
}

#[cfg(test)]
#[path = "http_io_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "http_wire_contract_tests.rs"]
mod wire_contract_tests;

#[cfg(test)]
#[path = "http_strict_tests.rs"]
mod strict_tests;
