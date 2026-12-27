# natuleadan-orion-mux

Protocol sniffing and dispatch core for Orion: `ProtocolMux`, protocol adapter traits, and neutral request and peer-credential types.

## When to use it

Depend on this crate directly when you embed protocol detection and dispatch in your own server: sniffing HTTP/1.1, HTTP/2, gRPC and TLS prefaces incrementally, matching the detected protocol to a registered adapter, and draining every adapter on shutdown. It is the tier-5 core the adapters and the server build on; applications normally meet it through `orion-server`, which composes it into the serving pipeline.

## Install

Depend on it from the `dev` branch:

```toml
[dependencies]
natuleadan-orion-mux = { git = "https://github.com/natuleadan/orion", branch = "dev" }
```

Pin `rev = "<commit-sha>"` instead of `branch = "dev"` for reproducible builds; no backward compatibility is promised between versions (repository README §7).

Library import path stays `orion_mux` regardless of the package name.

## Features

- `udp` — UDP datagram protocol adapters in the mux (echo/guarded).
- `grpc` — Header-aware gRPC frame handling in HTTP dispatch.

## Documentation

- [Repository and architecture](https://github.com/natuleadan/orion/blob/dev/ARCHITECTURE.md)
- [Contributing](https://github.com/natuleadan/orion/blob/dev/CONTRIBUTING.md)
- [Security policy](https://github.com/natuleadan/orion/blob/dev/SECURITY.md)
- Source: [`crates/mux`](https://github.com/natuleadan/orion/tree/dev/crates/mux)

Declared MSRV: **1.88** (edition 2024; not continuously build-verified, see repository README §4). Pre-production and unaudited; no backward compatibility promised, see repository README §7. License: Apache-2.0.
