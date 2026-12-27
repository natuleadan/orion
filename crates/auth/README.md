# natuleadan-orion-auth

Zero-dependency `no_std` authentication, strict JWT, sessions, TOTP, and RBAC/ReBAC ports.

## Install

Depend on it from the `dev` branch:

```toml
[dependencies]
natuleadan-orion-auth = { git = "https://github.com/natuleadan/orion", branch = "dev", features = ["alloc", "std", "pq", "argon2"] }
```

Pin `rev = "<commit-sha>"` instead of `branch = "dev"` for reproducible builds; no backward compatibility is promised between versions (repository README §7).

The snippet above enables every feature for illustration; trim it to the features you need (see the feature table below).

Library import path stays `orion_auth` regardless of the package name.

## Features

- `alloc` — Allocating (`alloc`) build of this `no_std` crate.
- `std` — Standard-library build (implies `alloc`).
- `pq` — ML-DSA-65 handshake transcript sign/verify (`sign_handshake`/`verify_handshake`).
- `argon2` — Argon2id password hashing (`password::Argon2idPasswordHasher`, consumer-supplied entropy).

## When to use it

Use it directly for identities, sessions and cookies — session ids and builders, cookie transport policies, principals and token handling — when authentication is a module of your own application rather than part of the serving pipeline. Tier 2. For pipeline-integrated auth (guards, JWKS/OAuth wiring) enable the `orion-server` `auth` feature.

## Token purpose contract

Verified external tokens must carry an explicit `purpose` claim equal to the expected value (`access`, `refresh`, `mfa`, `ticket`, or `magic_link` according to the verification entry point). Tokens missing `purpose`, or issued for a different purpose, are rejected by both the HMAC issuer and the asymmetric verifier paths; consumers must not accept un-purposed tokens on an API route.

## Documentation

- [Repository and architecture](https://github.com/natuleadan/orion/blob/dev/ARCHITECTURE.md)
- [Contributing](https://github.com/natuleadan/orion/blob/dev/CONTRIBUTING.md)
- [Security policy](https://github.com/natuleadan/orion/blob/dev/SECURITY.md)
- Source: [`crates/auth`](https://github.com/natuleadan/orion/tree/dev/crates/auth)

Declared MSRV: **1.88** (edition 2024; not continuously build-verified, see repository README §4). Pre-production and unaudited; no backward compatibility promised, see repository README §7. License: Apache-2.0.
