# natuleadan-orion-pq

Sovereign post-quantum and hybrid cryptography for Orion.

## Notes

Starts with the classical foundation every hybrid needs: X25519 key
agreement (RFC 7748) over secrets that erase themselves. The
`traits` module is the generic interface for post-quantum key
encapsulation (ML-KEM) and signatures (ML-DSA, SLH-DSA); those types
implement the same traits (see `SECURITY.md` for the exact implemented
set), and any external crate can implement them too. The `fake` module
holds deterministic test-only providers proving the interface works.
The example below shows the classical foundation only.

## Examples

The example below is a doctest (rustdoc supplies the `fn main` wrapper):

```rust
use orion_pq::{X25519PublicKey, X25519SecretKey};
let alice = X25519SecretKey::from_bytes([0x77; 32]);
let bob = X25519SecretKey::from_bytes([0x5d; 32]);
let shared_a = alice.agree(&bob.public_key()).expect("non-zero secret");
let shared_b = bob.agree(&alice.public_key()).expect("non-zero secret");
assert_eq!(shared_a, shared_b);
```

## Install

Depend on it from the `dev` branch:

```toml
[dependencies]
natuleadan-orion-pq = { git = "https://github.com/natuleadan/orion", branch = "dev", features = ["alloc", "std", "test-util"] }
```

Pin `rev = "<commit-sha>"` instead of `branch = "dev"` for reproducible builds; no backward compatibility is promised between versions (repository README §7).

The snippet above enables the common build features; algorithm features are opt-in and must be added explicitly (see the feature table below).

Library import path stays `orion_pq` regardless of the package name.

## Features

- `default` — Only `alloc`; every algorithm feature below is opt-in.
- `alloc` — Allocating (`alloc`) build of this `no_std` crate.
- `std` — Standard-library build (implies `alloc`).
- `test-util` — deterministic PRNG, shrinker, and `seed_from_env` utilities.
- `x25519` — RFC 7748 X25519 key agreement.
- `ml-kem` — FIPS 203 ML-KEM-512/768/1024 key encapsulation.
- `ml-dsa` — FIPS 204 ML-DSA-44/65/87 digital signatures.
- `slh-dsa` — FIPS 205 SLH-DSA across all 12 parameter sets.
- `xwing` — X-Wing hybrid KEM (`x25519` + `ml-kem`).
- `ed25519` — RFC 8032 strict SUF-CMA Ed25519 digital signatures.
- `hybrid-sig` — Domain-separated composite `ML-DSA-44/65 + Ed25519` signatures (`ml-dsa` + `ed25519`).
- `hpke` — RFC 9180 HPKE Base Mode over `DHKEM(X25519, HKDF-SHA256)` and hybrid PQ `X-Wing`.
- `all-algorithms` — Enables every algorithm feature above.

## When to use it

Use it directly to build hybrid post-quantum key exchange or signatures (X25519 foundation plus ML-KEM/ML-DSA/SLH-DSA trait surface), including on `no_std` targets with the `alloc` feature. Tier 1. Servers normally enable the `orion-server` `pq` feature instead; depend on this crate when you need the parameter sets or the traits themselves.

## Documentation

- [Repository and architecture](https://github.com/natuleadan/orion/blob/dev/ARCHITECTURE.md)
- [Contributing](https://github.com/natuleadan/orion/blob/dev/CONTRIBUTING.md)
- [Security policy](https://github.com/natuleadan/orion/blob/dev/SECURITY.md)
- Source: [`crates/pq`](https://github.com/natuleadan/orion/tree/dev/crates/pq)

Declared MSRV: **1.88** (edition 2024; not continuously build-verified, see repository README §4). Pre-production and unaudited; no backward compatibility promised, see repository README §7. License: Apache-2.0.
