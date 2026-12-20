//! Live HTTP/1.1 streaming loop for [`crate::sse_hub::SseHub`] subscriptions.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Duration;

use orion_contracts::{CancellationToken, DomainError};
use orion_security::HeaderSanitize;
use orion_transport_rest::sse::SSE_PING;
use tokio::io::AsyncWriteExt;

use crate::http_dispatch::internal;
use crate::http_server::wait_cancelled;
use crate::http_version::TransportSecurity;
use crate::server_config::ServerTimeouts;
use crate::sse_hub::SseSubscription;

/// Streams an open `text/event-stream` response until client close or cancellation.
///
/// Returns total bytes written for observability accounting.
///
/// # Errors
///
/// Returns [`DomainError`] if writing the initial response head fails or times out.
pub(crate) async fn serve_sse_stream<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    mut subscription: SseSubscription,
    extra: &BTreeMap<String, String>,
    security: TransportSecurity,
    timeouts: ServerTimeouts,
    policy_headers: &[(String, String)],
    cancellation: CancellationToken,
) -> Result<u64, DomainError> {
    let mut head = String::from(
        "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncache-control: no-store\r\nconnection: close\r\nx-accel-buffering: no\r\n",
    );
    if !extra.keys().any(|name| name.eq_ignore_ascii_case("date")) {
        let _ = crate::http_io::with_cached_http_date(|date| write!(head, "date: {date}\r\n"));
    }
    let defaults = orion_security::SecurityHeadersPolicy { hsts_max_age_secs: matches!(security, TransportSecurity::Tls).then_some(31_536_000), ..orion_security::SecurityHeadersPolicy::default() };
    let rendered_owned: Vec<(String, String)>;
    let rendered: &[(String, String)] = if policy_headers.is_empty() { rendered_owned = defaults.render_headers(); &rendered_owned } else { policy_headers };
    for (sec_name, sec_value) in rendered {
        if extra.keys().any(|name| name.eq_ignore_ascii_case(sec_name)) {
            continue;
        }
        let _ = write!(
            head,
            "{}: {}\r\n",
            sec_name.to_ascii_lowercase(),
            HeaderSanitize::sanitize_component(sec_value)
        );
    }
    for (name, value) in extra {
        if name.eq_ignore_ascii_case("content-type")
            || name.eq_ignore_ascii_case("cache-control")
            || name.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        let _ = write!(
            head,
            "{}: {}\r\n",
            HeaderSanitize::sanitize_component(name),
            HeaderSanitize::sanitize_component(value)
        );
    }
    head.push_str("\r\n");

    let write_budget = Duration::from_millis(timeouts.write_chunk_ms.max(1));
    tokio::time::timeout(write_budget, stream.write_all(head.as_bytes()))
        .await
        .map_err(|_elapsed| internal("sse head write timeout"))?
        .map_err(|_err| internal("sse head write failed"))?;
    tokio::time::timeout(write_budget, stream.flush())
        .await
        .map_err(|_elapsed| internal("sse head flush timeout"))?
        .map_err(|_err| internal("sse head flush failed"))?;

    let mut written_bytes = 0_u64;
    if let Some(retry_ms) = subscription.retry_ms {
        let frame = format!("retry: {retry_ms}\n\n");
        if write_frame(stream, frame.as_bytes(), write_budget).await.is_err() {
            return Ok(written_bytes);
        }
        written_bytes = written_bytes.saturating_add(u64::try_from(frame.len()).unwrap_or(u64::MAX));
    }
    for frame in subscription.replay_frames.drain(..) {
        if write_frame(stream, frame.as_bytes(), write_budget).await.is_err() {
            return Ok(written_bytes);
        }
        written_bytes = written_bytes.saturating_add(u64::try_from(frame.len()).unwrap_or(u64::MAX));
    }

    let ping_interval = subscription
        .heartbeat
        .interval_ms()
        .map(Duration::from_millis);
    loop {
        tokio::select! {
            maybe_frame = subscription.receiver.recv() => {
                match maybe_frame {
                    Some(frame) => {
                        if write_frame(stream, frame.as_bytes(), write_budget).await.is_err() {
                            break;
                        }
                        written_bytes = written_bytes.saturating_add(u64::try_from(frame.len()).unwrap_or(u64::MAX));
                    }
                    None => break,
                }
            }
            () = async {
                match ping_interval {
                    Some(interval) => tokio::time::sleep(interval).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                if write_frame(stream, SSE_PING.as_bytes(), write_budget).await.is_err() {
                    break;
                }
                written_bytes = written_bytes.saturating_add(u64::try_from(SSE_PING.len()).unwrap_or(u64::MAX));
            }
            () = wait_cancelled(&cancellation) => {
                break;
            }
        }
    }
    let _ = stream.shutdown().await;
    Ok(written_bytes)
}

async fn write_frame<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    bytes: &[u8],
    write_budget: Duration,
) -> Result<(), ()> {
    tokio::time::timeout(write_budget, stream.write_all(bytes))
        .await
        .map_err(|_elapsed| ())?
        .map_err(|_err| ())?;
    tokio::time::timeout(write_budget, stream.flush())
        .await
        .map_err(|_elapsed| ())?
        .map_err(|_err| ())
}
