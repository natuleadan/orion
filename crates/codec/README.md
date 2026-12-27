# natuleadan-orion-codec

No-std codecs for JSON, NDJSON, SSE, TOML, `OpenAPI`, and bounded compression.

## Install

Depend on it from the `dev` branch:

```toml
[dependencies]
natuleadan-orion-codec = { git = "https://github.com/natuleadan/orion", branch = "dev", features = ["alloc", "std", "json", "json5", "toml", "openapi", "sse-decode", "compression"] }
```

Pin `rev = "<commit-sha>"` instead of `branch = "dev"` for reproducible builds; no backward compatibility is promised between versions (repository README §7).

The snippet above enables every feature for illustration; trim it to the features you need (see the feature table below).

Library import path stays `orion_codec` regardless of the package name.

## Features

- `alloc` — Allocating (`alloc`) build of this `no_std` crate.
- `std` — Standard-library build (implies `alloc`).
- `json` — JSON (+ CBOR/MessagePack/XML codecs, pointers, scanning, projection).
- `json5` — JSON5 parsing (`json5::parse_json5`, implies `json`).
- `toml` — TOML serialization support.
- `openapi` — `OpenAPI` document generation.
- `sse-decode` — SSE frame decoding (`SseEvent`, `SseFrameDecoder`).
- `compression` — Bounded text compression helpers.

## When to use it

Use it directly for the wire-adjacent utilities services need alongside a transport: JSON and TOML (de)serialisation, compression levels, `OpenAPI` schema types, and SSE decoding. Tier 1: above `contracts`/`crypto`, below transports. If you only need those formats inside an `orion-server` pipeline, enable the matching `orion-server` feature instead of depending on the codec yourself.

## Documentation

- [Repository and architecture](https://github.com/natuleadan/orion/blob/dev/ARCHITECTURE.md)
- [Contributing](https://github.com/natuleadan/orion/blob/dev/CONTRIBUTING.md)
- [Security policy](https://github.com/natuleadan/orion/blob/dev/SECURITY.md)
- Source: [`crates/codec`](https://github.com/natuleadan/orion/tree/dev/crates/codec)

Declared MSRV: **1.88** (edition 2024; not continuously build-verified, see repository README §4). Pre-production and unaudited; no backward compatibility promised, see repository README §7. License: Apache-2.0.
