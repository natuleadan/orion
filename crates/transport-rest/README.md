# natuleadan-orion-transport-rest

HTTP/1.1 and HTTP/2 REST transport adapter with strict extractors, OWASP guards, and opt-in TLS.

## Install

Depend on it from the `dev` branch:

```toml
[dependencies]
natuleadan-orion-transport-rest = { git = "https://github.com/natuleadan/orion", branch = "dev", features = ["tls", "compression", "openapi", "sse", "assets", "crypto", "multipart"] }
```

Pin `rev = "<commit-sha>"` instead of `branch = "dev"` for reproducible builds; no backward compatibility is promised between versions (repository README §7).

The snippet above enables every feature for illustration; trim it to the features you need (see the feature table below).

Library import path stays `orion_transport_rest` regardless of the package name.

## Features

- `tls` — TLS configuration for REST transports.
- `compression` — Bounded text compression helpers.
- `openapi` — enables `codec/openapi` transitively (no transport-rest surfaces; `OpenAPI` serving is in `orion-server`/`codec`).
- `sse` — Server-Sent Events streaming.
- `assets` — Static asset serving.
- `crypto` — HMAC presigned asset URLs + `EncryptedBody` extractor.
- `multipart` — Multipart form parsing.

## When to use it

Use it directly when you build your own HTTP/1.1 or HTTP/2-cleartext serving loop and need the REST primitives underneath: routing, request extraction, assets, multipart and SSE types. Tier 4 transport adapter. Composed services should use the `orion-server` `rest` feature, which wires this transport into the pipeline for you.

## Documentation

- [Repository and architecture](https://github.com/natuleadan/orion/blob/dev/ARCHITECTURE.md)
- [Contributing](https://github.com/natuleadan/orion/blob/dev/CONTRIBUTING.md)
- [Security policy](https://github.com/natuleadan/orion/blob/dev/SECURITY.md)
- Source: [`crates/transport-rest`](https://github.com/natuleadan/orion/tree/dev/crates/transport-rest)

Declared MSRV: **1.88** (edition 2024; not continuously build-verified, see repository README §4). Pre-production and unaudited; no backward compatibility promised, see repository README §7. License: Apache-2.0.
