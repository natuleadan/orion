# natuleadan-orion-facade

Ergonomic facade, `ProtocolMux`, SSRF-guarded outbound clients, UDS peer credentials, and isolated `TestHarness`.

## Install

Depend on it from the `dev` branch:

```toml
[dependencies]
natuleadan-orion-facade = { git = "https://github.com/natuleadan/orion", branch = "dev", features = ["rest", "tls"] }
```

Pin `rev = "<commit-sha>"` instead of `branch = "dev"` for reproducible builds; no backward compatibility is promised between versions (repository README §7).

The snippet above is one common server shape; extend or trim it per the feature table below (`tls` alone is a no-op without `rest` or `grpc`).

Library import path stays `orion_facade` regardless of the package name.

## Features

- `resilience` — Resilience middleware (retry, circuit breaker, rate limiting hooks).
- `rest` — REST transport (routing, extraction, middleware pipeline).
- `rest-formats` — `FormatsPolicy` dispatch: multipart, POST-SSE, presigned assets, version negotiation (implies `resilience`+`rest`+transport `sse`/`multipart`/`crypto`).
- `tls` — TLS for REST/gRPC transports (weak: requires `rest` and/or `grpc`; alone it is a no-op).
- `wss` — WebSocket Secure transport.
- `grpc` — gRPC transport and typed services.
- `wire-gateway` — gRPC-to-wire gateway (JSON↔TLV translation over the shared schema).
- `udp` — `ProtocolMux` UDP echo/guarded adapters (`UdpEchoAdapter`, `UdpGuardedAdapter`).
- `mcp` — Model Context Protocol adapter surface.
- `uds` — Unix domain socket serving surface.
- `outbound-http` — pulls `hyper` (marker feature; `OutboundHttpClient` is always available).
- `outbound-sse` — Outbound Server-Sent Events client decoding.
- `outbound-wss` — pulls `transport-wss` with its `outbound-wss`=`std` alias; no facade-gated surface.
- `outbound-grpc` — enables `transport-grpc/outbound-grpc`, i.e. `LocalGrpcTransport`; not re-exported by facade.
- `http3` — HTTP/3 (QUIC) transport.
- `h2c` — Cleartext HTTP/2 serving.
- `data` — Data ports/driver, query, ledger/outbox, `UnitOfWork` re-exports (in-memory drivers; enables data `crypto`+`std`).
- `toml-config` — TOML configuration loading.
- `openapi` — `OpenAPI` document generation.
- `crypto` — marker only; `orion_crypto` is an unconditional dependency.
- `auth` — Authentication and authorization surface.
- `pq` — Post-quantum layer (ML-KEM/ML-DSA hybrids).
- `serverless` — Serverless invocation harness.
- `test-util` — forwards `contracts/test-util` (PRNG/shrinker/clock); no facade-gated code.
- `socket-keepalive` — TCP keepalive socket options.
- `reuse-port` — `SO_REUSEPORT` shared listeners (prefork style).
- `profiling` — `/_profile` backtrace snapshot on the admin listener (the always-compiled capture port serves `/debug/pprof/*` when configured, with or without this feature).

## When to use it

Start here for a service application: this crate composes the tiers below into one ergonomic surface — `App`/`AppBuilder`, the `ProtocolMux` pipeline, serving (REST/WSS/gRPC/HTTP/3, UDS, serverless), SSRF-guarded outbound clients and the isolated `TestHarness`. Enable only the features you deploy (see the table below; `default = []` compiles the always-available core), or depend on the lower crates directly for a narrower footprint. With no features, the core is the unconditional surface — `ProtocolMux` types, the outbound client, `TestHarness`, admission/state modules and the unconditional `orion_crypto` dependency; `App`/`AppBuilder` and the serving loops require the `resilience` feature.

## Documentation

- [Repository and architecture](https://github.com/natuleadan/orion/blob/dev/ARCHITECTURE.md)
- [Contributing](https://github.com/natuleadan/orion/blob/dev/CONTRIBUTING.md)
- [Security policy](https://github.com/natuleadan/orion/blob/dev/SECURITY.md)
- Source: [`crates/facade`](https://github.com/natuleadan/orion/tree/dev/crates/facade)

Declared MSRV: **1.88** (edition 2024; not continuously build-verified, see repository README §4). Pre-production and unaudited; no backward compatibility promised, see repository README §7. License: Apache-2.0.
