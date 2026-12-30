# natuleadan-orion-crypto

Zero-dependency `no_std` cryptographic primitives for Orion.

## Notes

Provides constant-time equality, portable zeroizing secret containers,
incremental SHA-256, `DigestChain`, HMAC-SHA256, HKDF-SHA256,
`ChaCha20-Poly1305`, `XChaCha20-Poly1305`, length-prefixed `AadBuilder`,
versioned `AeadCipher` (`0x01`/`0x02`), and scoped `rfc_compat::sha1`.
## Examples

```rust
use orion_crypto::{sha256, hmac_sha256, verify_hmac_sha256};
let digest = sha256(b"orion");
assert_eq!(digest.len(), 32);
let tag = hmac_sha256(b"key", b"message");
assert!(verify_hmac_sha256(b"key", b"message", &tag));
```

## Install

Depend on it from the `dev` branch:

```toml
[dependencies]
natuleadan-orion-crypto = { git = "https://github.com/natuleadan/orion", branch = "dev", features = ["alloc", "std"] }
```

Pin `rev = "<commit-sha>"` instead of `branch = "dev"` for reproducible builds; no backward compatibility is promised between versions (repository README §7).

The snippet above enables every feature for illustration; trim it to the features you need (see the feature table below).

Library import path stays `orion_crypto` regardless of the package name.

## Features

- `alloc` — Allocating (`alloc`) build of this `no_std` crate.
- `std` — Standard-library build (implies `alloc`).
- `blake2b` — RFC 7693 `BLAKE2b` hash and keyed MAC (`1..=64` bytes).
- `pbkdf2` — RFC 8018 PBKDF2-HMAC-SHA256 and PBKDF2-HMAC-SHA512.
- `stream-aead` — Chunked streaming AEAD (`StreamEncryptor`/`StreamDecryptor`) with rekeying and truncation protection.
- `committing-aead` — Key-committing `CommittingXChaCha20Poly1305` preventing multi-key collisions.

## When to use it

Use it directly when your own code needs the primitives — AEAD, hashing, signatures, password hashing and key erasure — as small, dependency-light building blocks. It is tier 0 (`no_std`-compatible with `std`/`alloc` features). Most services meet it transitively through `auth` or `data`; depend on it directly only to call a primitive yourself.

## Documentation

- [Repository and architecture](https://github.com/natuleadan/orion/blob/dev/ARCHITECTURE.md)
- [Contributing](https://github.com/natuleadan/orion/blob/dev/CONTRIBUTING.md)
- [Security policy](https://github.com/natuleadan/orion/blob/dev/SECURITY.md)
- Source: [`crates/crypto`](https://github.com/natuleadan/orion/tree/dev/crates/crypto)

Declared MSRV: **1.88** (edition 2024; not continuously build-verified, see repository README §4). Pre-production and unaudited; no backward compatibility promised, see repository README §7. License: Apache-2.0.
