//! Real stream/datagram dispatch and route metadata for [`ProtocolMux`].

use orion_contracts::{DomainError, ErrorKind};

use crate::mux::{
    MatchPriority, ProtocolMux, SniffDecision, StreamResponse,
};

/// One declared HTTP route in a mux inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxRouteEntry {
    /// Declared HTTP method of the route.
    pub method: String,
    /// Declared path template of the route.
    pub path: String,
}

impl ProtocolMux {
    /// Dispatches a stream preface to the first adapter that owns it.
    pub fn dispatch_stream(&self, prefix: &[u8]) -> Option<Result<StreamResponse, DomainError>> {
        self.dispatch_stream_h2(prefix, 0, 0)
    }

    /// Records an HTTP/2 `RST_STREAM` frame observed on the wire.
    pub fn observe_h2_frame(&self, frame: &[u8], now_ms: u64) -> Option<DomainError> {
        if frame.len() < 9 || frame[3] != 0x03 {
            return None;
        }
        let stream_id = u32::from_be_bytes([frame[5], frame[6], frame[7], frame[8]]);
        let Ok(mut guard) = self.rapid_reset.lock() else {
            return None;
        };
        guard.record_reset_or_goaway(now_ms, stream_id).err().map(|_goaway| {
            DomainError::new(
                ErrorKind::RateLimited,
                "H2_RAPID_RESET",
                "excessive HTTP/2 stream resets rejected",
            )
        })
    }

    /// Dispatches a stream preface while recording an HTTP/2 reset signal.
    pub fn dispatch_stream_h2(
        &self,
        prefix: &[u8],
        now_ms: u64,
        last_stream_id: u32,
    ) -> Option<Result<StreamResponse, DomainError>> {
        if let Ok(mut guard) = self.rapid_reset.lock()
            && guard.record_reset_or_goaway(now_ms, last_stream_id).is_err()
        {
            return Some(Err(DomainError::new(
                ErrorKind::RateLimited,
                "H2_RAPID_RESET",
                "excessive HTTP/2 stream resets rejected",
            )));
        }
        self.stream
            .iter()
            .find(|adapter| adapter.sniff(prefix) == SniffDecision::Matched)
            .and_then(|adapter| adapter.handle_stream(prefix))
    }

    /// Dispatches a datagram to the highest-priority adapter within its MTU.
    pub fn dispatch_datagram(&self, packet: &[u8]) -> Option<Result<Vec<u8>, DomainError>> {
        let mut best = MatchPriority::NoMatch;
        let mut selected = None;
        for adapter in &self.datagram {
            if packet.len() > adapter.max_datagram_size() {
                continue;
            }
            let priority = adapter.matches_datagram(packet);
            if priority > best {
                best = priority;
                selected = Some(adapter);
            }
        }
        selected.and_then(|adapter| adapter.handle_datagram(packet))
    }

    /// Returns whether any adapter declares a template matching `(method, path)`.
    pub fn has_route_template(&self, method: &str, path: &str) -> bool {
        self.http
            .iter()
            .flat_map(|adapter| adapter.routes_metadata().iter().copied())
            .any(|(candidate, pattern)| candidate == method && crate::http_util::pattern_matches(pattern, path))
    }

    /// Returns the declared HTTP route inventory as structured entries.
    ///
    /// This is the mux half of application inspection: method and
    /// path template per declared route, in adapter registration
    /// order. Policy bindings live on the pipeline route table
    /// instead (see `Pipeline::route_inventory`).
    #[must_use]
    pub fn route_inventory(&self) -> Vec<MuxRouteEntry> {
        self.routes_metadata()
            .into_iter()
            .map(|(method, path)| MuxRouteEntry {
                method: String::from(method),
                path: String::from(path),
            })
            .collect()
    }

    /// Collects declared `(method, path)` metadata from all HTTP adapters.
    pub fn routes_metadata(&self) -> Vec<(&'static str, &'static str)> {
        self.http
            .iter()
            .flat_map(|adapter| adapter.routes_metadata().iter().copied())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mux::{DatagramProtocolAdapter, HttpProtocolAdapter, StreamProtocolAdapter};

    #[derive(Debug)]
    struct StreamEcho;

    impl StreamProtocolAdapter for StreamEcho {
        fn name(&self) -> &'static str {
            "echo-stream"
        }
        fn sniff(&self, prefix: &[u8]) -> SniffDecision {
            if prefix.starts_with(b"ES") {
                SniffDecision::Matched
            } else {
                SniffDecision::NoMatch
            }
        }
        fn handle_stream(&self, prefix: &[u8]) -> Option<Result<StreamResponse, DomainError>> {
            Some(Ok(StreamResponse {
                adapter: self.name(),
                consumed: prefix.len(),
                payload: prefix.to_vec(),
            }))
        }
    }

    #[derive(Debug)]
    struct DatagramEcho;

    impl DatagramProtocolAdapter for DatagramEcho {
        fn name(&self) -> &'static str {
            "echo-datagram"
        }
        fn max_datagram_size(&self) -> usize {
            64
        }
        fn matches_datagram(&self, packet: &[u8]) -> MatchPriority {
            if packet.starts_with(b"DG") {
                MatchPriority::Dedicated
            } else {
                MatchPriority::NoMatch
            }
        }
        fn handle_datagram(&self, packet: &[u8]) -> Option<Result<Vec<u8>, DomainError>> {
            Some(Ok(packet.to_vec()))
        }
    }

    #[derive(Debug)]
    struct MetaHttp;

    impl HttpProtocolAdapter for MetaHttp {
        fn name(&self) -> &'static str {
            "meta"
        }
        fn matches_http(&self, _method: &str, _path: &str, _upgrade: Option<&str>) -> MatchPriority {
            MatchPriority::NoMatch
        }
        fn routes_metadata(&self) -> &'static [(&'static str, &'static str)] {
            &[("POST", "/meta")]
        }
    }

    #[test]
    fn stream_dispatch_uses_real_handler() {
        let mut mux = ProtocolMux::new();
        mux.register_stream(Box::new(StreamEcho));
        let response = mux
            .dispatch_stream(b"ES-payload")
            .expect("selected")
            .expect("handled");
        assert_eq!(response.adapter, "echo-stream");
        assert_eq!(response.payload, b"ES-payload");
    }

    #[test]
    fn datagram_dispatch_respects_mtu() {
        let mut mux = ProtocolMux::new();
        mux.register_datagram(Box::new(DatagramEcho));
        assert!(mux.dispatch_datagram(b"DG-ok").is_some());
        let oversized = vec![b'D'; 65];
        assert!(mux.dispatch_datagram(&oversized).is_none());
    }

    #[test]
    fn route_inventory_structures_mux_metadata() {
        let mut mux = ProtocolMux::new();
        mux.register_http(Box::new(MetaHttp));
        assert_eq!(
            mux.route_inventory(),
            vec![MuxRouteEntry { method: String::from("POST"), path: String::from("/meta") }]
        );
        assert_eq!(ProtocolMux::new().route_inventory().len(), 0);
    }

    #[test]
    fn routes_metadata_is_aggregated() {
        let mut mux = ProtocolMux::new();
        mux.register_http(Box::new(MetaHttp));
        assert_eq!(mux.routes_metadata(), vec![("POST", "/meta")]);
    }
}
