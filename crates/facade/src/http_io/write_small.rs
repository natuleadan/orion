//! Single-deadline writer for small responses (write plus flush/shutdown).

use std::io::IoSlice;
use std::time::Duration;

use orion_contracts::DomainError;
use tokio::io::AsyncWriteExt;

use crate::http_dispatch::internal;

use super::ConnectionDisposition;

pub(super) async fn write_small_response<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    head: &str,
    effective_body: &[u8],
    disposition: ConnectionDisposition,
    write_budget: Duration,
) -> Result<(), DomainError> {
    let mut owned_slices = [IoSlice::new(head.as_bytes()), IoSlice::new(effective_body)];
    let mut slices: &mut [IoSlice<'_>] = &mut owned_slices;
    let total = head.len() + effective_body.len();
    let mut written = 0_usize;
    let deadline = tokio::time::Instant::now() + write_budget;
    let phase = std::sync::atomic::AtomicU8::new(0);
    let write_all = async {
        while written < total {
            let n = stream.write_vectored(slices).await.map_err(|_err| internal("write failed"))?;
            if n == 0 || n > total - written {
                return Err(internal("write failed"));
            }
            written += n;
            IoSlice::advance_slices(&mut slices, n);
        }
        match disposition {
            ConnectionDisposition::KeepAlive => {
                phase.store(1, std::sync::atomic::Ordering::Relaxed);
                stream.flush().await.map_err(|_err| internal("flush failed"))?;
            }
            ConnectionDisposition::Close => {
                phase.store(2, std::sync::atomic::Ordering::Relaxed);
                stream.shutdown().await.map_err(|_err| internal("shutdown failed"))?;
            }
        }
        Ok::<(), DomainError>(())
    };
    tokio::time::timeout_at(deadline, write_all).await.map_err(|_elapsed| {
        internal(match phase.load(std::sync::atomic::Ordering::Relaxed) {
            1 => "flush timeout",
            2 => "shutdown timeout",
            _ => "write timeout",
        })
    })??;
    Ok(())
}
