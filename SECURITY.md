# Security Policy

## Supply-Chain Controls

The following controls run as part of `cargo xtask validate` and the `security` workflow on `dev`/`main`; they reduce risk but do not guarantee that any specific vulnerability, compromised release, or license problem will be detected or prevented:

1. **Three-Day Dependency Cooldown**: configured for the repository in `.cargo/config.toml` (`registry.global-min-publish-age = "3 days"`) and enforced by the `cooldown` gate of `cargo xtask validate` (`cargo --config 'registry.global-min-publish-age="3 days"' check` plus a check that `.github/dependabot.yml` declares `cooldown: default-days: 3` for the cargo ecosystem). Plain `cargo` invocations inside the repository inherit the configured minimum publish age.
2. **Dependency Vulnerability Scan, Vetting & Inventory** (`cargo audit` + `cargo vet`): `.github/workflows/security.yml` runs `cargo audit --deny warnings`, `cargo vet check --locked` (covering the full committed lockfile with 122 baseline exemptions and no imported peer audits, so any new dependency or version bump fails CI unless audited or exempted), and exports a `cargo metadata` inventory (`dependency-inventory.json`) as a CI artifact on every push and pull request to `dev`/`main`, and on a weekly schedule. No SBOM is currently generated.
3. **Source Hygiene Gate**: `crates/xtask/src/hygiene.rs` (in `cargo xtask validate`) checks source layout constraints (file size, forbidden paths/artifacts, shell syntax). It does not check rustfmt formatting.

## Post-Quantum Scope and Boundaries

The optional `pq` feature adds a sovereign asymmetric layer. For the `pq` feature, this workspace links no third-party post-quantum implementation; interoperability is demonstrated with published NIST vectors, not by linking another implementation. External crates used elsewhere (for example TLS and password-hashing providers) are covered by no audit claim in this document.

### Implemented primitives

- Key establishment: ML-KEM-512/768/1024 (FIPS 203), X-Wing (X25519 + ML-KEM-768), X25519 (RFC 7748).
- Signatures: ML-DSA-44/65/87 (FIPS 204), SLH-DSA across all twelve parameter sets (FIPS 205), Ed25519 with strict SUF-CMA validation (RFC 8032), and domain-separated composite `ML-DSA-44/65 + Ed25519` (`hybrid-sig`).
- Granular per-algorithm features: `natuleadan-orion-pq` exposes additive features (`x25519`, `ml-kem`, `ml-dsa`, `slh-dsa`, `xwing`, `ed25519`, `hybrid-sig`, `all-algorithms`) so consumers (`wire` → `xwing`, `auth` → `ml-dsa`) compile only the primitives they link.
- Sovereign rationale: keeping asymmetric primitives in `#![no_std]` Rust under workspace-wide `unsafe_code = "forbid"` eliminates C/assembly FFI attack surface and cross-compilation friction on `wasm32`, `riscv32imc`, and `thumbv7em`, while remaining verifiable against published NIST ACVP and RFC test vectors.
- Supporting functions: SHA3-256 and SHAKE256 in `natuleadan-orion-pq`; SHA-2, HMAC, HKDF, constant-time comparison, zeroizing byte buffers and XChaCha20-Poly1305 in `natuleadan-orion-crypto`.
- Handshake: two- and three-message hybrid exchange with optional pre-shared key, address cookie, key confirmation, session identifiers, epoch rotation and replay window. Peer identity is verified in `orion-server`; `wire` performs anonymous key agreement.

### Deliberately external

The following are consumer responsibilities and are not shipped by this workspace: PKCS#8/SPKI/PEM encodings and OID registries, XMSS/LMS and additional classical signature schemes, FIPS-certified external backends, direct interoperability with other cryptographic libraries, locked memory, and a `hazmat` feature for raw primitives. Consumers receive canonical byte encodings and validated vector contracts instead. No third-party cryptographic audit is claimed. TLS configuration and provider wiring shipped in this workspace (REST/gRPC/HTTP/3 features) is part of this codebase and is unaudited; see README §7.

### Compile-checked environments

- Bare metal and ESP32-class targets: `natuleadan-orion-pq` with `alloc`, or `natuleadan-orion-wire` with `alloc,pq`, on `riscv32imc` and `thumbv7em`; no `std` and no `unsafe`. Classic ESP32 is not compiled in CI (it requires a dedicated embedded toolchain not installed in CI); `riscv32imc` stands in for the ESP32‑C3 class.
- WebAssembly: `natuleadan-orion-pq` and `natuleadan-orion-wire` with `pq` on `wasm32`.
- REST applications and servers: `natuleadan-orion-server` with `pq` (compile-checked as `pq+rest` in the `server-pq` consumer profile).
- With `pq` and `hmac` disabled, neither `natuleadan-orion-pq` nor `natuleadan-orion-crypto` enters the product dependency graph of `natuleadan-orion-wire`.

### SDK boundary and evidence

- `natuleadan-orion-pq` is an SDK, not a finished secure channel: endpoint identity is bound in `orion-server`, while `wire` only performs anonymous key agreement.
- Callers supply entropy through `EntropySource`; the crate never reads a global RNG.
- Secret comparisons use constant-time accumulation without early exit; ordinary equality is used only for public signature data.
- Memory protection is limited to portable zeroization barriers; `mlock`, swap protection and resistance to local physical observers are not provided.
- Public NIST ACVP corpora (including all 12 SLH-DSA parameter sets for `keyGen`, `sigGen`, and `sigVer`) and RFC 8032 / RFC 7748 vectors are versioned as raw hex and replayed offline; handshake KATs and deterministic properties cover the transcript, directional keys and epoch rotation.
- Coverage, Miri, timed fuzzing (5 PQ targets including `fuzz_x25519_exchange`), mutation testing and local timing observations run in scheduled jobs, not in the fast PR gate.

### Threat Model

- **In scope**: remote network attackers sending malformed frames, headers, queries, JSON/TOML/multipart/SSE/gRPC/HTTP/3/WSS payloads, or adversarial cryptographic inputs (small-order points, non-canonical encodings, bit-flipped ciphertexts/signatures, replay frames, SSRF/redirect targets, bidi/control log injection, resource exhaustion).
- **Out of scope**: local physical side channels (power/EM/fault injection), kernel/OS compromise, memory swap inspection (no `mlock`), and vulnerabilities inside third-party upstream crates (tracked via `cargo audit` and `cargo vet`).

## Supported Versions

No version (including any `dev`/`main` commit or tagged release) is promised support, fixes, security backports, or backward compatibility. Fixes, if any, are applied at the maintainers' discretion to the current development heads only. Maturity: pre-production and immature, not ready for production use (see README §7).

## Reporting a Vulnerability

Please report suspected security issues privately via [GitHub Security Advisories](https://github.com/natuleadan/orion/security/advisories/new) rather than opening a public issue. Please include: affected crate(s) and version(s) (or commit), target triple/consumer profile, feature flags, and a proof-of-concept or reasoning trace. Do not open a public issue first in order to ask where to report. Please keep reports confidential until a fix is available or the maintainers indicate otherwise.

**Coordinated disclosure targets (best-effort, pre-production):** initial acknowledgement within 7 calendar days, triage and severity assessment within 14 days, and coordinated disclosure within 90 days of a confirmed report (or earlier once a fix is merged on `dev`).

Good-faith security research conducted on your own accounts and copies of this code, that avoids privacy violations, service disruption, and data destruction, and that is reported privately per this policy, will be considered good-faith and not pursued by the maintainers. Reports about third-party dependencies should also go to those projects; reports limited to downstream forks/configurations, or requiring physical/social-engineering access, are out of scope. Automated scanner output without a demonstrated impact is not addressed.
