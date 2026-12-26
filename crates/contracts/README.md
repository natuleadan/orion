# natuleadan-orion-contracts

Core zero-dependency domain contracts and deterministic test utilities.

## Install

Depend on it from the `dev` branch:

```toml
[dependencies]
natuleadan-orion-contracts = { git = "https://github.com/natuleadan/orion", branch = "dev", features = ["alloc", "std", "test-util", "otel"] }
```

Pin `rev = "<commit-sha>"` instead of `branch = "dev"` for reproducible builds; no backward compatibility is promised between versions (repository README §7).

The snippet above enables every feature for illustration; trim it to the features you need (see the feature table below).

Library import path stays `orion_contracts` regardless of the package name.

## Features

- `alloc` — Allocating (`alloc`) build of this `no_std` crate.
- `std` — Standard-library build (implies `alloc`).
- `test-util` — `SplitMix64`/`Xoshiro256StarStar` PRNG, shrinker, and synthetic clock utilities.
- `otel` — OTLP/JSON span exporter (`observe::OtlpJsonSpanExporter`; requires `alloc`).

## When to use it

Depend on this crate directly when you need the shared vocabulary the other crates exchange — envelopes, error codes, pagination, request context and operation traits — without pulling in runtime, transport or `std` machinery. It is the zero-dependency `no_std` foundation (tier 0) every higher crate builds on. Reach for a higher crate instead when you need behaviour, not just types.

## Documentation

- [Repository and architecture](https://github.com/natuleadan/orion/blob/dev/ARCHITECTURE.md)
- [Contributing](https://github.com/natuleadan/orion/blob/dev/CONTRIBUTING.md)
- [Security policy](https://github.com/natuleadan/orion/blob/dev/SECURITY.md)
- Source: [`crates/contracts`](https://github.com/natuleadan/orion/tree/dev/crates/contracts)

Declared MSRV: **1.88** (edition 2024; not continuously build-verified, see repository README §4). Pre-production and unaudited; no backward compatibility promised, see repository README §7. License: Apache-2.0.
