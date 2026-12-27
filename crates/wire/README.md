# natuleadan-orion-wire

Portable `no_std` wire protocol: LEB128/ZigZag/COBS/CRC32C, `Envelope`, 6-state O(n) `Reassembler`, and `BoundedRingQueue`.

## Install

Depend on it from the `dev` branch:

```toml
[dependencies]
natuleadan-orion-wire = { git = "https://github.com/natuleadan/orion", branch = "dev", features = ["alloc", "std", "framing-cobs", "framing-crc", "hmac", "pq"] }
```

Pin `rev = "<commit-sha>"` instead of `branch = "dev"` for reproducible builds; no backward compatibility is promised between versions (repository README §7).

The snippet above enables every feature for illustration; trim it to the features you need (see the feature table below).

Library import path stays `orion_wire` regardless of the package name.

## Features

- `alloc` — Allocating (`alloc`) build of this `no_std` crate.
- `std` — Standard-library build (implies `alloc`).
- `framing-cobs` — COBS framing.
- `framing-crc` — CRC32C/CRC16 checks are unconditional (marker feature; no additional code).
- `hmac` — HMAC authentication tag support.
- `pq` — Post-quantum layer (ML-KEM/ML-DSA hybrids).

## When to use it

Use it directly for the binary protocol layer — TLV records, framing (COBS/CRC), cursors over caller buffers and bounded reassembly — when you speak to constrained nodes or implement a gateway. Tier 1 and `no_std` with `alloc`/`pq` features. Server applications usually meet it through the `orion-server` `pq` or `wire-gateway` features.

## Documentation

- [Repository and architecture](https://github.com/natuleadan/orion/blob/dev/ARCHITECTURE.md)
- [Contributing](https://github.com/natuleadan/orion/blob/dev/CONTRIBUTING.md)
- [Security policy](https://github.com/natuleadan/orion/blob/dev/SECURITY.md)
- Source: [`crates/wire`](https://github.com/natuleadan/orion/tree/dev/crates/wire)

Declared MSRV: **1.88** (edition 2024; not continuously build-verified, see repository README §4). Pre-production and unaudited; no backward compatibility promised, see repository README §7. License: Apache-2.0.
