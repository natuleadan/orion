# natuleadan-orion-data

Engine-agnostic data ports, query contracts, `UnitOfWork`, and error translation for Orion.

## Install

Depend on it from the `dev` branch:

```toml
[dependencies]
natuleadan-orion-data = { git = "https://github.com/natuleadan/orion", branch = "dev", features = ["alloc", "std", "crypto"] }
```

Pin `rev = "<commit-sha>"` instead of `branch = "dev"` for reproducible builds; no backward compatibility is promised between versions (repository README §7).

The snippet above enables every feature for illustration; trim it to the features you need (see the feature table below).

Library import path stays `orion_data` regardless of the package name.

## Features

- `alloc` — Allocating (`alloc`) build of this `no_std` crate.
- `std` — Standard-library build (implies `alloc`).
- `crypto` — signed cursors + CRUD access/page helpers (`sign_cursor`, `assert_crud_operations`).

## When to use it

Use it directly for the data-layer contracts — driver ports, query specs, cursor pagination signing, unit-of-work, ledger and outbox records — with the shipped in-memory drivers for tests. Tier 3. Real drivers live in your application behind these ports; the `orion-server` `data` feature re-exports this surface for composed services.

## Documentation

- [Repository and architecture](https://github.com/natuleadan/orion/blob/dev/ARCHITECTURE.md)
- [Contributing](https://github.com/natuleadan/orion/blob/dev/CONTRIBUTING.md)
- [Security policy](https://github.com/natuleadan/orion/blob/dev/SECURITY.md)
- Source: [`crates/data`](https://github.com/natuleadan/orion/tree/dev/crates/data)

Declared MSRV: **1.88** (edition 2024; not continuously build-verified, see repository README §4). Pre-production and unaudited; no backward compatibility promised, see repository README §7. License: Apache-2.0.
