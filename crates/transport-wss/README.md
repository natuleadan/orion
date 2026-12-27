# natuleadan-orion-transport-wss

Pure Rust RFC 6455/8441 WebSocket codec (wasm32-safe), `RoomHub`, and `WssClient`.

## Install

Depend on it from the `dev` branch:

```toml
[dependencies]
natuleadan-orion-transport-wss = { git = "https://github.com/natuleadan/orion", branch = "dev", features = ["alloc", "std", "outbound-wss"] }
```

Pin `rev = "<commit-sha>"` instead of `branch = "dev"` for reproducible builds; no backward compatibility is promised between versions (repository README §7).

The snippet above enables every feature for illustration; trim it to the features you need (see the feature table below).

Library import path stays `orion_transport_wss` regardless of the package name.

## Features

- `alloc` — Allocating (`alloc`) build of this `no_std` crate.
- `std` — Standard-library build (implies `alloc`).
- `outbound-wss` — alias for `std` only (marker; `WssClient` is std-gated and already included by default).

## When to use it

Use it directly for WebSocket Secure sessions — framing, message handling and the outbound WSS client path — below the `orion-server`. Tier 4 transport adapter. In a composed service enable the `orion-server` `wss` (serving) or `outbound-wss` (client) feature instead.

## Documentation

- [Repository and architecture](https://github.com/natuleadan/orion/blob/dev/ARCHITECTURE.md)
- [Contributing](https://github.com/natuleadan/orion/blob/dev/CONTRIBUTING.md)
- [Security policy](https://github.com/natuleadan/orion/blob/dev/SECURITY.md)
- Source: [`crates/transport-wss`](https://github.com/natuleadan/orion/tree/dev/crates/transport-wss)

Declared MSRV: **1.88** (edition 2024; not continuously build-verified, see repository README §4). Pre-production and unaudited; no backward compatibility promised, see repository README §7. License: Apache-2.0.
