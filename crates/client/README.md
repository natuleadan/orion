# natuleadan-orion-client

SSRF-guarded outbound HTTP clients, outbound SSE decoding and resilient call policies for Orion.

## When to use it

Depend on this crate directly when your application only *calls out* — a proxy, worker or bridge that must validate resolved addresses against SSRF policy, pin TLS certificates, cap response sizes and time out every hop — without serving anything itself. Tier 5, beside the server. Composed services enable the matching `orion-server` outbound features instead of wiring this by hand.

## Install

Depend on it from the `dev` branch:

```toml
[dependencies]
natuleadan-orion-client = { git = "https://github.com/natuleadan/orion", branch = "dev", features = ["outbound-http"] }
```

Pin `rev = "<commit-sha>"` instead of `branch = "dev"` for reproducible builds; no backward compatibility is promised between versions (repository README §7).

Library import path stays `orion_client` regardless of the package name.

## Features

- `outbound-http` — Pulls `hyper` for the outbound HTTP/1.1 client path; `OutboundHttpClient` is always available.
- `outbound-sse` — Outbound Server-Sent Events client decoding.
- `outbound-wss` — Outbound WebSocket client transport.
- `outbound-grpc` — Outbound gRPC local transport (`LocalGrpcTransport` re-exported).
- `resilience` — Resilient client wrapper (retry/breaker over the outbound pool).
- `rest`/`tls` — Pinned HTTPS round-trips through the REST transport (weak: `tls` needs `rest`).

## Documentation

- [Repository and architecture](https://github.com/natuleadan/orion/blob/dev/ARCHITECTURE.md)
- [Contributing](https://github.com/natuleadan/orion/blob/dev/CONTRIBUTING.md)
- [Security policy](https://github.com/natuleadan/orion/blob/dev/SECURITY.md)
- Source: [`crates/client`](https://github.com/natuleadan/orion/tree/dev/crates/client)

Declared MSRV: **1.88** (edition 2024; not continuously build-verified, see repository README §4). Pre-production and unaudited; no backward compatibility promised, see repository README §7. License: Apache-2.0.
