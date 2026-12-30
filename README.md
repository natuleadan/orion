<p align="center"><img src="https://raw.githubusercontent.com/natuleadan/.github/main/profile/assets/banners/orion.svg" alt="Orion Constellation" width="100%" /></p>

<h1 align="center">Orion</h1>
<p align="center"><strong>Sovereign protocol-agnostic service framework and modular runtime in Rust</strong></p>

<p align="center">
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/MSRV-1.88_%7C_Edition_2024-orange?style=flat" alt="MSRV 1.88, edition 2024" /></a>
  <img src="https://img.shields.io/badge/Toolchain-Cargo_Xtask-blue?style=flat" alt="Cargo xtask" />
  <a href="https://github.com/natuleadan/orion/actions/workflows/validate.yml"><img src="https://github.com/natuleadan/orion/actions/workflows/validate.yml/badge.svg" alt="Validate workflow status (8 gates; consumer-profiles runs as a separate job in this workflow)" /></a>
  <a href="https://github.com/natuleadan/orion/actions/workflows/security.yml"><img src="https://github.com/natuleadan/orion/actions/workflows/security.yml/badge.svg" alt="Security workflow status" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg?style=flat" alt="Apache 2.0 License" /></a>
  <a href="https://natuleadan.com"><img src="https://img.shields.io/badge/Organization-Natuleadan-orange.svg?style=flat" alt="Natuleadan" /></a>
</p>

## 1. What is Orion?

Orion is a sovereign, protocol-agnostic universal framework and modular runtime engineered entirely in native Rust. Rather than locking applications into a single transport, Orion lets consumers configure the exact multiplexer and wire protocol at integration time—supporting REST, WebSocket/WSS, gRPC, HTTP/3, and lightweight embedded/IoT transports—while providing factored schemas and reusable patterns to accelerate service construction across web servers, third-party bridges, and diverse microcontrollers and chips.

### What is inside

Orion implements a hexagonal multi-crate microkernel (`natuleadan-orion-{contracts,crypto,codec,wire,pq,auth,security,resilience,runtime,data,embedded,transport-rest,transport-wss,transport-grpc,transport-h3,mux,client,adapters,server,harness,gen}`, `xtask`, `natuleadan-orion-cli` — directory names under `crates/` are the short forms; library import names remain `orion_*`) governed by eight native validation gates and a 3-day dependency cooldown (configured in `.cargo/config.toml` as `registry.global-min-publish-age = "3 days"` and enforced by the `cooldown` gate of `cargo xtask validate`; offline corpus replay runs separately in scheduled jobs, see §8).

> **Current scope:** core contracts, `#![no_std]` cores (11 crates — contracts, crypto, codec, wire, pq, auth, security, resilience, data, embedded, transport-wss — counted in `typecheck.rs`; see §8), runtime lifecycle, REST/WSS/gRPC/`http3` (QUIC) transports, `wire-gateway`, `ProtocolMux`, `natuleadan-orion-gen`, `apps/cli`, `natuleadan-orion-data`, and 26 active `fuzz/` targets.

## 2. Why Orion?

Traditional service frameworks lock teams into heavy web-only runtimes, verbose YAML manifests, and single-protocol assumptions that cannot span heterogeneous hardware.

- **Configurable transport & multiplexer**: Select and configure REST, WebSocket/WSS, gRPC, HTTP/3, or constrained hardware transports when consuming the crate without rewriting domain logic.
- **Factored schemas & universal patterns**: Reusable code-first contracts reduce service-building time across web, server, and embedded targets.
- **Multi-device compatibility layers**: the same contracts compile-check on server, wasm32, and bare-metal riscv32/thumbv7em targets (17 CI consumer profiles, compile-only); REST/WSS/gRPC/HTTP/3 are not executed on MCU targets, and classic ESP32 is not in CI (riscv32imc stands in for ESP32‑C3).
- **Architectural boundary tripwires**: crate-tier DAG, dependency whitelist, and lint locks are enforced by `crates/xtask/tests/architecture.rs`; the controller/service/repository import rules apply only to `natuleadan-orion-gen` output (see ARCHITECTURE.md) and are not checked in the workspace crates themselves.

## 3. Highlights

- **Layered modular architecture**: Clean domain modules with strictly unidirectional dependencies.
- **Protocol-agnostic service abstraction**: Uniform domain contracts adaptable to REST, WSS, gRPC, HTTP/3, serial/embedded, and IoT transports.
- **Pure Cargo automation via `xtask`**: Native commands (`cargo xtask validate`, `cargo xtask notices`, `cargo xtask release`) with zero script bloat.
- **Supply-chain hardening**: `.cargo/config.toml` sets `registry.global-min-publish-age = "3 days"`, `cargo xtask validate` reasserts the same value with `--config 'registry.global-min-publish-age="3 days"'`, and the gate requires the dependency-update configuration to declare `default-days: 3`; `.github/workflows/security.yml` runs `cargo audit --deny warnings`, `cargo vet check --locked` (full lockfile with 122 baseline exemptions and no imported peer audits), and uploads raw `cargo metadata` JSON (**no SBOM is generated**); `cargo xtask supply` runs in `extended.yml`.
- **No formatter in hooks or CI**: `cargo fmt` is not run by `.githooks/` or any workflow, so formatting is manual and rustfmt compliance is not gated.

## 4. Quick Start

Ensure Rust `1.88+` (Rust 2024 edition; the declared MSRV is `rust-version = "1.88"` in the workspace `Cargo.toml` — CI runs unpinned latest stable only, so the 1.88 MSRV is declared in `Cargo.toml` but not continuously build-verified; treat 1.88 as best-effort and report breakage) is installed:

```bash
# Clone the repository
git clone https://github.com/natuleadan/orion.git
cd orion

# Required components and cross targets (the typecheck gate fails without them)
rustup component add clippy
rustup target add wasm32-unknown-unknown riscv32imc-unknown-none-elf thumbv7em-none-eabihf  # required: the typecheck gate fails without them
# For `cargo xtask profiles`, also install: aarch64-unknown-linux-gnu i686-unknown-linux-gnu armv7-unknown-linux-gnueabihf x86_64-pc-windows-msvc x86_64-unknown-linux-gnu (on non-Linux hosts)

# Activate local hooks
git config core.hooksPath .githooks

# Run the complete 8-gate native validation suite
cargo xtask validate
```

Depend by `path` or `git` (branch `dev` for current development, or `main` once a release is promoted there; pin `rev` for reproducibility). Package names are `natuleadan-orion-*`; library import names stay `orion_*` (e.g. package `natuleadan-orion-server`, lib `orion_server`). Crates are not published to crates.io and there is no `version =` form; use `git` with `branch`/`rev`, or `path = "<checkout>/crates/server"` when vendoring. Current consumption from the `dev` branch:

```toml
[dependencies]
natuleadan-orion-server = { git = "https://github.com/natuleadan/orion", branch = "dev", features = ["rest", "pq"] }
```

Pin `rev = "<commit-sha>"` instead of `branch = "dev"` for reproducible builds. The 17 consumer profiles (runtime class × capability × target, §8 note) document which feature sets compile on each device class; workspace-crate READMEs under `crates/*/README.md` (internal `xtask` and workspace-excluded `lint-fixture` have none) carry each package's own feature table — see [`crates/server/README.md`](crates/server/README.md) for the server feature definitions used above.

Depend on individual crates when you need only that piece — `natuleadan-orion-client` for outbound-only binaries, `natuleadan-orion-mux` for your own dispatch loop, or the Tier 0–2 crates (`contracts`, `crypto`, `codec`, `wire`, `pq`, `auth`, `security`, `resilience`) for `no_std` components without `tokio` or `orion-server`. Use `default-features = false` for minimal `no_std` builds:

```toml
[dependencies]
natuleadan-orion-contracts = { git = "https://github.com/natuleadan/orion", branch = "dev", default-features = false }
natuleadan-orion-crypto = { git = "https://github.com/natuleadan/orion", branch = "dev", default-features = false }
natuleadan-orion-resilience = { git = "https://github.com/natuleadan/orion", branch = "dev", default-features = false }
```

Depend on `natuleadan-orion-server` when you want the composed service surface (`App`, pipeline, serving); with `default = []` it compiles only its core, and each transport or capability you enable pulls in just that piece.

Other native `xtask` operations:

```bash
cargo xtask notices          # Regenerate ThirdPartyNotices.txt from cargo metadata
cargo xtask release --check  # Verify Cargo.toml version and CHANGELOG parity
cargo xtask profiles         # 17 consumer-profile compile cells (separate CI job, not in validate)
cargo xtask lint-check       # Fixture proof that workspace lints fire
cargo test --workspace       # Execute unit, integration, and architecture tests
```

## 5. Use Cases

- **Decoupled service backbone**: Expose protocol-agnostic endpoints (REST, WSS, gRPC, HTTP/3) to power distributed service hosts and agent orchestrators without direct crate coupling.
- **Robotic & multi-hardware control services**: Provide factored schemas and service patterns for deterministic actuators, diverse microcontrollers, and edge chips.
- **Third-party & web integrations**: Expose deterministic, type-safe endpoints for external applications and distributed services.

## 6. How It Works

```mermaid
sequenceDiagram
    participant Target as Web / Embedded / IoT / Peer Service
    participant Ctrl as Transport Controller
    participant Svc as Domain Service
    participant Repo as Repository Port
    participant Store as Storage / Hardware

    Target->>Ctrl: dispatchRequest(dto)
    Ctrl->>Ctrl: validateContract(dto)
    Ctrl->>Svc: executeDomainLogic(dto)
    Svc->>Repo: queryOrPersist()
    Repo->>Store: readWriteState()
    Store-->>Repo: statePayload
    Repo-->>Svc: domainEntity
    Svc-->>Ctrl: operationOutput
    Ctrl-->>Target: responsePayload
```

This is the intended shape for hand-written domain modules. No workspace crate is organized this way yet (there are no `controller.rs`/`service.rs`/`repository.rs` files outside the generator templates); live requests enter through the `orion-server` `ProtocolMux` pipeline.

## 7. Status

- **Status**: Actively built in the open on `dev`. The 8 `cargo xtask validate` gates run locally and in CI; the 17 consumer-profile compile cells run as a separate CI job in the same workflow and are not counted in the 8-gate total (see §8).
- **Maturity**: pre-production and immature, not ready for production use. The API, features and crate layout may change at any time, including incompatible changes in minor or patch releases; **no backward compatibility is promised between any two versions**.
- **Audits**: no third-party security audit of this repository has been performed. In particular, the post-quantum and classical cryptography implemented in this repository and this repository's TLS configuration and integration code are unaudited. External dependencies are not audited as part of this repository, and no claim is made here about upstream audits. Use at your own risk, and review the code before any security-sensitive deployment.
- **Crates** (workspace crates, not published to crates.io (see §4); short directory names — package/lib names and details in each crate's `README.md`, §9):
`contracts` — shared types: envelopes, errors, context, operation traits.
`crypto` — primitives: AEAD, hashing, signatures, password hashing.
`codec` — JSON/TOML, compression, OpenAPI types, SSE decoding.
`wire` — binary framing, TLV records, bounded reassembly.
`pq` — sovereign post-quantum & classical hybrids (per-algorithm features: X25519, ML-KEM, ML-DSA, SLH-DSA, X-Wing, Ed25519, composite `ML-DSA + Ed25519`).
`auth` — identities, sessions, cookies.
`security` — CSRF, CORS, security headers, rate-limit policies.
`resilience` — retry, circuit breakers, bulkheads, rate limiters.
`runtime` — lifecycle, hooks, work queues, events, cache.
`data` — driver ports, queries, unit-of-work, ledger/outbox.
`embedded` — `no_std` MCU/edge cores.
`transport-rest` — REST routing, extraction, assets, multipart, SSE.
`transport-wss` — WebSocket Secure serving and outbound WSS.
`transport-grpc` — native gRPC services and clients.
`transport-h3` — HTTP/3 over QUIC.
`mux` — protocol sniffing and dispatch core, adapter traits.
`client` — SSRF-guarded outbound clients.
`adapters` — HTTP/3, gRPC wire gateway/sessions, MCP adapters.
`server` — composed service surface: `App`, pipeline serving, WSS/OpenAPI adapters.
`harness` — isolated test harness and test client.
`gen` — eight-file scaffold generator.
`apps/cli` — the `orion` inspection, diagnostics and generation CLI.
Internal (no per-crate README): `xtask` — the validation engine behind the gates above; `lint-fixture` — workspace-excluded lint-check fixture.

## 8. Repository Layout & Validation Gates

```text
.
├── .cargo/                  # Cargo xtask alias configuration
├── .githooks/               # Versioned commit-msg, pre-commit, and pre-push hooks
├── .github/                 # Issue templates, dependabot config, and CI workflows
├── apps/cli/                # Operational CLI (see below)
├── crates/                  # Hexagonal microkernel crates and transport adapters
├── fuzz/                    # Excluded fuzzing workspace (26 targets; see below)
├── .env.example             # Environment contract template (copy to git-ignored .env)
├── Cargo.toml               # Workspace manifest (rust-version = "1.88", [workspace.lints])
├── Cargo.lock               # Single committed lockfile
├── clippy.toml              # Strict Clippy policy (max-fn-params-bools = 0)
├── deny.toml                # cargo-deny policy (xtask supply)
├── lints/                   # Canonical lint tables mirrored into root Cargo.toml/clippy.toml
├── supply-chain/            # cargo-vet configuration (not a third-party security audit)
├── ARCHITECTURE.md          # Hexagonal multi-crate architecture specifications
├── AGENTS.md                # Autonomous AI agent operating guidelines (operating rules)
├── CONTRIBUTING.md          # Contribution workflow and commit grammar
├── SECURITY.md              # Supply-chain policies and vulnerability reporting
├── CHANGELOG.md             # Release-gate version sections
├── LICENSE                  # Apache-2.0 License
├── NOTICE                   # Copyright (c) 2026 Natuleadan.
└── ThirdPartyNotices.txt    # Automated third-party license inventory
```

The `orion` CLI (`apps/cli/`) provides `start` (dry-run plan), `routes`, `openapi`, `proto`, `graph`, `doctor`, `metrics`, `version`, `model`, `docker|kube|cronjob` generators, `gen`, and `regen`. Fuzz targets compile in `extended.yml`; bounded replay covers 5 PQ targets only via `cargo xtask fuzz` in scheduled slow jobs — fuzz replay is not part of `validate`.

| Gate (counted in `TOTAL PASS=8`) | Command (via `cargo xtask validate`) | Purpose |
| :--- | :--- | :--- |
| `lint` (incl. `lint-check` sub-check, counted as 1) | `cargo clippy --workspace --all-targets --all-features -- -D warnings` + `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features`, then `lint_check::check_inner` over `crates/lint-fixture` | Zero-warning clippy/rustdoc; every `lints/lints.toml` entry must fire (or be a documented exclusion) in the fixture |
| `typecheck` | `cargo check --workspace --all-targets`; adapters `wss`-only check; 11 `no_std` crates on wasm32/riscv32/thumbv7em; 13-cell feature matrix; PQ absent/present in `cargo tree` | Host + cross-target type verification |
| `unit tests` | `cargo test --workspace --lib` + `cargo test --workspace --doc` | Library tests and doc examples |
| `integration and architecture tests` | requires ≥11 `tests/corpus` dirs and a passing lint-check, then `cargo test --workspace --test '*' --all-features` | Integration flows and `crates/xtask/tests/architecture.rs` tripwires |
| `cooldown` | `.github/dependabot.yml` contains `default-days: 3`, then `cargo --config 'registry.global-min-publish-age="3 days"' check --workspace` | 3-day publish-age cooldown (repository configuration plus gate reassertion, see §3) |
| `hygiene` | `cargo xtask hygiene` (internal) | ≤500-line files, no absolute home-directory paths/personal domains/CJK, no JS artifacts, `sh -n` syntax (`hygiene.rs`) |
| `notices` | `cargo xtask notices --check` (internal) | `ThirdPartyNotices.txt` parity with `cargo metadata --locked --all-features` |
| `release` | `cargo xtask release --check` (internal) | Workspace version equals tag/commit-derived expected version and `## <version>` exists in `CHANGELOG.md` |

> **Not counted in `TOTAL PASS=8`:** `cargo xtask profiles` (CI job `consumer-profiles`, `.github/workflows/validate.yml`) compile-checks 17 cells from `crates/xtask/src/policy/mod.rs` — runtime class (server/wasm/mcu) × features × target — across 8 installed triples (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `i686-unknown-linux-gnu`, `armv7-unknown-linux-gnueabihf`, `x86_64-pc-windows-msvc`, `wasm32-unknown-unknown`, `riscv32imc-unknown-none-elf`, `thumbv7em-none-eabihf`). It runs `cargo check -p <pkg> --no-default-features --target <triple> [--features …]` only; nothing is executed on wasm/MCU targets.
>
> Per-profile package/feature/target cells are defined in `crates/xtask/src/policy/mod.rs` (`CONSUMER_PROFILES`). Per-transport selection on a server target (host default, e.g. `x86_64-unknown-linux-gnu`): package `natuleadan-orion-server`; REST+TLS = `features = ["rest", "tls"]`; add `"grpc"` for gRPC over TLS (`tls` is weak and needs `rest` and/or `grpc`); WSS = `["wss"]`; HTTP/3 = `["http3"]`; no transport features compiles the core only. See `crates/server/README.md` for the full feature table.

## 9. Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md): Modular architecture, layer constraints, and design invariants.
- [CONTRIBUTING.md](CONTRIBUTING.md): Issue-first contribution policy, PR workflow, and commit grammar.
- [SECURITY.md](SECURITY.md): Disclosure procedures, supply-chain controls, and post-quantum SDK scope and evidence.
- [AGENTS.md](AGENTS.md): Machine-facing instructions for autonomous engineering (operating rules).
- Per-crate READMEs: [`crates/server/README.md`](crates/server/README.md) (pattern for all workspace crates under `crates/*/README.md`) and [`apps/cli/README.md`](apps/cli/README.md) — each package's landing page (purpose, when to use it, install snippet, feature table); their text is also the crate-level rustdoc source via `include_str!`.

## 10. Ecosystem & Community

Orion provides the protocol-agnostic service framework and factored patterns of Natuleadan, interoperating strictly over decoupled wire protocols (REST, WSS, gRPC, HTTP/3) with external and sibling services.

<p align="left">
  <a href="https://github.com/natuleadan"><img src="https://avatars.githubusercontent.com/u/287601518?v=4&s=48" width="48" height="48" alt="natuleadan" title="natuleadan"/></a>
  <a href="https://github.com/leojara95"><img src="https://avatars.githubusercontent.com/u/268038834?v=4&s=48" width="48" height="48" alt="leojara95" title="leojara95"/></a>
</p>

Bug reports and feature proposals are tracked via structured GitHub Issues.

## 11. Contributing

External pull requests are restricted to repository collaborators (`collaborators_only`); code-owner approval is additionally required to merge into `main`. Please open an issue describing your bug or proposal. See [CONTRIBUTING.md](CONTRIBUTING.md) for details.

## 12. License & Star History

This project is licensed under the Apache License 2.0. Copyright (c) 2026 Natuleadan.

Terms are in [LICENSE](LICENSE), attribution in [NOTICE](NOTICE), and third-party dependency notices in [ThirdPartyNotices.txt](ThirdPartyNotices.txt).

<a href="https://www.star-history.com/#natuleadan/orion&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/image?repos=natuleadan/orion&type=date&theme=dark" />
    <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/image?repos=natuleadan/orion&type=date" />
    <img alt="Star History Chart" src="https://api.star-history.com/image?repos=natuleadan/orion&type=date&theme=light" />
  </picture>
</a>
