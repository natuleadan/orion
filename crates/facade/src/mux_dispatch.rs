//! Real stream/datagram dispatch and route metadata for [`ProtocolMux`].

use orion_contracts::DomainError;

use crate::mux::{
    MatchPriority, ProtocolMux, SniffDecision, StreamResponse,
};

impl ProtocolMux {
    /// Dispatches a stream preface to the first adapter that owns it.
    pub fn dispatch_stream(&self, prefix: &[u8]) -> Option<Result<StreamResponse, DomainError>> {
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
    fn routes_metadata_is_aggregated() {
        let mut mux = ProtocolMux::new();
        mux.register_http(Box::new(MetaHttp));
        assert_eq!(mux.routes_metadata(), vec![("POST", "/meta")]);
    }
}
