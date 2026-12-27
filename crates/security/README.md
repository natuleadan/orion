# natuleadan-orion-security

Zero-dependency HTTP security headers, Bidi/host guards, and SSRF policy enforcement.

## Install

Depend on it from the `dev` branch:

```toml
[dependencies]
natuleadan-orion-security = { git = "https://github.com/natuleadan/orion", branch = "dev", features = ["alloc", "std"] }
```

Pin `rev = "<commit-sha>"` instead of `branch = "dev"` for reproducible builds; no backward compatibility is promised between versions (repository README §7).

The snippet above enables every feature for illustration; trim it to the features you need (see the feature table below).

Library import path stays `orion_security` regardless of the package name.

## Features

- `alloc` — Allocating (`alloc`) build of this `no_std` crate.
- `std` — Standard-library build (implies `alloc`).

## When to use it

Use it directly for standalone security policies — CSRF cookie modes, CORS, security headers and rate-limit primitives — in transports or applications that do not use the `orion-server` pipeline. Tier 2, above `contracts`. The `orion-server` serving path applies its own defaults; override them per route there instead of re-implementing checks here.

## Documentation

- [Repository and architecture](https://github.com/natuleadan/orion/blob/dev/ARCHITECTURE.md)
- [Contributing](https://github.com/natuleadan/orion/blob/dev/CONTRIBUTING.md)
- [Security policy](https://github.com/natuleadan/orion/blob/dev/SECURITY.md)
- Source: [`crates/security`](https://github.com/natuleadan/orion/tree/dev/crates/security)

Declared MSRV: **1.88** (edition 2024; not continuously build-verified, see repository README §4). Pre-production and unaudited; no backward compatibility promised, see repository README §7. License: Apache-2.0.
