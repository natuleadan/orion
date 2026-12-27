# natuleadan-orion-resilience

Zero-dependency resilience primitives: quotas, memory budgets, circuit breakers, rate limiters, idempotency, and reconnect.

## Install

Depend on it from the `dev` branch:

```toml
[dependencies]
natuleadan-orion-resilience = { git = "https://github.com/natuleadan/orion", branch = "dev", features = ["alloc", "std"] }
```

Pin `rev = "<commit-sha>"` instead of `branch = "dev"` for reproducible builds; no backward compatibility is promised between versions (repository README §7).

The snippet above enables every feature for illustration; trim it to the features you need (see the feature table below).

Library import path stays `orion_resilience` regardless of the package name.

## Features

- `alloc` — Allocating (`alloc`) build of this `no_std` crate.
- `std` — Standard-library build (implies `alloc`).

## When to use it

Use it directly for the resilience primitives — retry policies, circuit breakers, bulkheads and rate limiters — around calls you make yourself, including outbound clients. Tier 2. Inside an `orion-server` service the same primitives are wired by the `resilience` feature; enabling both is only useful for separate call paths.

## Documentation

- [Repository and architecture](https://github.com/natuleadan/orion/blob/dev/ARCHITECTURE.md)
- [Contributing](https://github.com/natuleadan/orion/blob/dev/CONTRIBUTING.md)
- [Security policy](https://github.com/natuleadan/orion/blob/dev/SECURITY.md)
- Source: [`crates/resilience`](https://github.com/natuleadan/orion/tree/dev/crates/resilience)

Declared MSRV: **1.88** (edition 2024; not continuously build-verified, see repository README §4). Pre-production and unaudited; no backward compatibility promised, see repository README §7. License: Apache-2.0.
