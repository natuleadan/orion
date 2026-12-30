//! Peer-disconnect detection for aborting in-flight requests and emitting `RequestAborted`.

use std::sync::Arc;

use orion_contracts::CancellationToken;
use orion_runtime::HookRegistry;
use tokio::io::AsyncReadExt as _;

/// Resolves when `stream` hits EOF or a read error (indicating peer disconnect mid-request).
pub(crate) async fn wait_peer_disconnect<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) {
    let mut probe = [0_u8; 1];
    loop {
        match stream.read(&mut probe).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

/// Cancels `request_cancel` and emits [`orion_runtime::LifecycleEvent::RequestAborted`].
pub(crate) fn notify_peer_aborted(
    request_cancel: &CancellationToken,
    hooks: Option<&Arc<HookRegistry>>,
    request_id: Option<&str>,
) {
    request_cancel.cancel();
    crate::request_hooks::emit_request_aborted(hooks, request_id);
}

#[cfg(test)]
mod tests {
    use super::{notify_peer_aborted, wait_peer_disconnect};
    use orion_contracts::CancellationToken;
    use orion_runtime::{HookRegistry, LifecycleEvent};
    use std::sync::{Arc, Mutex};

    #[test]
    fn peer_disconnect_cancels_request_and_emits_request_aborted() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(async {
            let (client, mut server) = tokio::io::duplex(64);
            drop(client);
            wait_peer_disconnect(&mut server).await;
            let cancel = CancellationToken::new();
            let mut registry = HookRegistry::new();
            let seen: Arc<Mutex<Vec<LifecycleEvent>>> = Arc::new(Mutex::new(Vec::new()));
            let seen_c = Arc::clone(&seen);
            registry.subscribe("abort-test", LifecycleEvent::RequestAborted, move |ev| {
                seen_c.lock().expect("lock").push(ev);
            });
            let hooks = Arc::new(registry);
            notify_peer_aborted(&cancel, Some(&hooks), Some("req-abort-1"));
            assert!(cancel.is_cancelled(), "child request token cancelled");
            assert!(
                seen.lock().expect("lock").contains(&LifecycleEvent::RequestAborted),
                "RequestAborted lifecycle event emitted"
            );
        });
    }
}
