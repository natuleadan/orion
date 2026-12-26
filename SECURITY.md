# Security Policy

## Supply-Chain Controls

This repository enforces automated defense-in-depth across local hooks and GitHub Actions:

1. **Three-Day Dependency Cooldown**: `cargo --config 'resolver.min-publish-age="3 days"'` and `.github/dependabot.yml` (`cooldown: default-days: 3`) prevent immediate adoption of newly published or compromised crate versions.
2. **Dependency Audit & SBOM**: `.github/workflows/security.yml` runs `cargo audit` and exports CycloneDX SBOM + `cargo metadata` inventories as CI build artifacts on every push, pull request, and weekly schedule.
3. **Source Hygiene Gate**: `crates/xtask/src/hygiene.rs` verifies source layout and formatting constraints before publication.

## Post-Quantum Scope and Boundaries

The optional `pq` feature adds a sovereign asymmetric layer. The product dependency graph contains no third-party cryptographic crates; interoperability is demonstrated with published NIST vectors, not by linking another implementation.

### Implemented primitives

- Key establishment: ML-KEM-512/768/1024 (FIPS 203), X-Wing (X25519 + ML-KEM-768), X25519 (RFC 7748).
- Signatures: ML-DSA-44/65/87 (FIPS 204), SLH-DSA, all twelve parameter sets (FIPS 205).
- Supporting functions: SHA3-256 and SHAKE256 in `natuleadan-orion-pq`; SHA-2, HMAC, HKDF, constant-time comparison, zeroizing byte buffers and XChaCha20-Poly1305 in `natuleadan-orion-crypto`.
- Handshake: two- and three-message hybrid exchange with optional pre-shared key, address cookie, key confirmation, session identifiers, epoch rotation and replay window. Peer identity is verified in `facade`; `wire` performs anonymous key agreement.

### Deliberately external

The following are consumer responsibilities and are not shipped by this workspace: PKCS#8/SPKI/PEM encodings and OID registries, XMSS/LMS and additional classical signature schemes, FIPS-certified external backends, TLS provider integration, direct interoperability with other cryptographic libraries, locked memory, and a `hazmat` feature for raw primitives. Consumers receive canonical byte encodings and validated vector contracts instead. No third-party cryptographic audit is claimed for this release.

### Supported environments

- Bare metal and ESP32-class targets: `natuleadan-orion-pq` with `alloc`, or `natuleadan-orion-wire` with `alloc,pq`, on `riscv32imc` and `thumbv7em`; no `std` and no `unsafe`.
- WebAssembly: `natuleadan-orion-pq` and `natuleadan-orion-wire` with `pq` on `wasm32`.
- REST applications and servers: `natuleadan-orion-facade` with `pq` alone or combined with `auth`, `rest`, `tls`, `wss` and `grpc`.
- With `pq` disabled, neither `natuleadan-orion-pq` nor `natuleadan-orion-crypto` enters the product dependency graph of `natuleadan-orion-wire`.

### SDK boundary and evidence

- `natuleadan-orion-pq` is an SDK, not a finished secure channel: endpoint identity is bound in `facade`, while `wire` only performs anonymous key agreement.
- Callers supply entropy through `EntropySource`; the crate never reads a global RNG.
- Secret comparisons use constant-time accumulation without early exit; ordinary equality is used only for public signature data.
- Memory protection is limited to portable zeroization barriers; `mlock`, swap protection and resistance to local physical observers are not provided.
- Public NIST ACVP corpora are versioned as raw hex and replayed offline; handshake KATs and deterministic properties cover the transcript, directional keys and epoch rotation.
- Coverage, Miri, timed fuzzing, mutation testing and local timing observations run in scheduled jobs, not in the fast PR gate.

## Reporting a Vulnerability

Please report suspected security issues privately using GitHub Security Advisories for this repository rather than opening public issues.
