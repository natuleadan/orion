# natuleadan-orion-adapters

Protocol adapters for Orion: HTTP/3, gRPC wire gateway and sessions, bidi streams and MCP, over the mux core.

## When to use it

Depend on this crate directly when you compose your own serving loop and need the protocol bindings — the HTTP/3 adapter, the gRPC-to-wire gateway (JSON/TLV translation), wire session decoders, bidirectional stream sessions, or the MCP adapter surface — without the full server. Tier 5, above `orion-mux` and below `orion-server`; composed services enable the matching `orion-server` features, which pull these adapters in.

## Install

Depend on it from the `dev` branch:

```toml
[dependencies]
natuleadan-orion-adapters = { git = "https://github.com/natuleadan/orion", branch = "dev", features = ["wss"] }
```

Pin `rev = "<commit-sha>"` instead of `branch = "dev"` for reproducible builds; no backward compatibility is promised between versions (repository README §7).

Library import path stays `orion_adapters` regardless of the package name.

## Features

- `wss` — WebSocket Secure session decoders for the wire session layer.
- `grpc` — gRPC wire-session decoding.
- `wire-gateway` — gRPC-to-wire gateway (JSON↔TLV translation over the shared schema).
- `http3` — HTTP/3 protocol adapter for the mux.
- `mcp` — Model Context Protocol adapter surface.

## Documentation

- [Repository and architecture](https://github.com/natuleadan/orion/blob/dev/ARCHITECTURE.md)
- [Contributing](https://github.com/natuleadan/orion/blob/dev/CONTRIBUTING.md)
- [Security policy](https://github.com/natuleadan/orion/blob/dev/SECURITY.md)
- Source: [`crates/adapters`](https://github.com/natuleadan/orion/tree/dev/crates/adapters)

Declared MSRV: **1.88** (edition 2024; not continuously build-verified, see repository README §4). Pre-production and unaudited; no backward compatibility promised, see repository README §7. License: Apache-2.0.
