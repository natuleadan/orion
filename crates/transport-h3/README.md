# natuleadan-orion-transport-h3

Opt-in HTTP/3 QUIC transport adapter with 0-RTT idempotency, QPACK 431, migration, and GOAWAY drain.

## Install

Depend on it from the `dev` branch:

```toml
[dependencies]
natuleadan-orion-transport-h3 = { git = "https://github.com/natuleadan/orion", branch = "dev", features = ["http3"] }
```

Pin `rev = "<commit-sha>"` instead of `branch = "dev"` for reproducible builds; no backward compatibility is promised between versions (repository README §7).

The snippet above enables every feature for illustration; trim it to the features you need (see the feature table below).

Library import path stays `orion_transport_h3` regardless of the package name.

## Features

- `http3` — HTTP/3 (QUIC) transport.

## When to use it

Use it directly for HTTP/3 over QUIC — streams, settings and the server primitives — when you run your own QUIC loop. Tier 4 transport adapter. In a composed service enable the `orion-server` `http3` feature; classic ESP32-class targets are not compiled in CI (the RISC-V profile stands in).

## Documentation

- [Repository and architecture](https://github.com/natuleadan/orion/blob/dev/ARCHITECTURE.md)
- [Contributing](https://github.com/natuleadan/orion/blob/dev/CONTRIBUTING.md)
- [Security policy](https://github.com/natuleadan/orion/blob/dev/SECURITY.md)
- Source: [`crates/transport-h3`](https://github.com/natuleadan/orion/tree/dev/crates/transport-h3)

Declared MSRV: **1.88** (edition 2024; not continuously build-verified, see repository README §4). Pre-production and unaudited; no backward compatibility promised, see repository README §7. License: Apache-2.0.
