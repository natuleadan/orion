# Architecture Guide

This repository is a Cargo workspace monorepo of a **hexagonal multi-crate microkernel**. Crate dependencies follow tier rules (tier 0 `natuleadan-orion-contracts`/`natuleadan-orion-crypto`, tier 1 `natuleadan-orion-codec`/`natuleadan-orion-wire`/`natuleadan-orion-pq`, tier 2 `natuleadan-orion-auth`/`natuleadan-orion-security`/`natuleadan-orion-resilience`, tier 3 `natuleadan-orion-runtime`/`natuleadan-orion-data`/`natuleadan-orion-embedded`, tier 4 `natuleadan-orion-transport-*`, tier 5 `natuleadan-orion-mux`/`natuleadan-orion-client`/`natuleadan-orion-adapters`/`natuleadan-orion-server`/`natuleadan-orion-harness`, tier 6 `natuleadan-orion-gen`/`xtask`/`natuleadan-orion-cli`) checked by `crates/xtask/tests/architecture.rs`, which permits same-tier dependencies (`dep_tier <= pkg_tier`).

## Dependency Direction

```mermaid
flowchart LR
    App["Application / Entrypoint"] --> Module["mod.rs (Wiring)"]
    Module --> Controller["controller.rs (Transport)"]
    Module --> Service["service.rs (Business Logic)"]
    Module --> Repository["repository.rs (Persistence Port)"]
    Controller --> Service
    Controller --> DTO["dto.rs (Contracts)"]
    Service --> DTO
    Service --> Entity["entity.rs (Domain Model)"]
    Service --> Repository
    Repository --> Entity
```

Generated-scaffold intent (`natuleadan-orion-gen` output only): the diagram describes the file roles the generator emits. Workspace crates do not follow this file layout yet — live requests enter through the `orion-server` `ProtocolMux` pipeline.

## Module Structure (`natuleadan-orion-gen` 8-File Domain Pattern: mod.rs + 6 layer files + custom.rs)

Every generated business domain is organized into eight single-purpose files:

1. **`entity.rs`**: Pure domain data structures and invariants. Must never import `dto`, `repository`, `service`, or `controller`.
2. **`dto.rs`**: Request/response payloads and boundary validation. Must never import `repository`, `service`, or `controller`.
3. **`repository.rs`**: Persistence trait and storage port. Imports only `entity.rs`.
4. **`service.rs`**: Core business rules and orchestration. Coordinates `dto.rs`, `entity.rs`, and `repository.rs`. Must never import `controller.rs`.
5. **`controller.rs`**: route-prefix const/getter only in the generated scaffold; it does not yet delegate to `service.rs` — wiring is hand-written in `custom.rs`. **Forbidden** from importing `repository.rs` directly.
6. **`module.rs`**: descriptor returning `(name, route_prefix)`; submodule exports live in `mod.rs`.
7. **`mod.rs`**: exports the domain submodules.
8. **`custom.rs`**: hand-written wiring preserved across `regen`.

## Workspace Layers & Adding a Domain Module

1. Generate a new domain scaffold with `cargo run -p natuleadan-orion-cli -- gen <domain> [<out_dir>]` (or install the `orion` binary from `apps/cli` first; `<out_dir>` defaults to `src/modules`; use `regen` to regenerate preserving `custom.rs`) (`crates/gen` + `apps/cli`).
2. Keep Tier 0–2 crates (`natuleadan-orion-contracts`, `natuleadan-orion-crypto`, `natuleadan-orion-codec`, `natuleadan-orion-wire`, `natuleadan-orion-pq`, `natuleadan-orion-auth`, `natuleadan-orion-security`, `natuleadan-orion-resilience`) `#![no_std]`-compatible and dependency-minimal (zero `tokio`, network, or filesystem dependencies); consumers can depend on them directly with `default-features = false` without pulling `natuleadan-orion-server` or `tokio`. Tiers are defined in `crate_tier` in `crates/xtask/tests/architecture.rs`.
3. Keep transport adapters (`natuleadan-orion-transport-rest`, `natuleadan-orion-transport-wss`, `natuleadan-orion-transport-grpc`, `natuleadan-orion-transport-h3`) behind opt-in features in `natuleadan-orion-server` (`default = []`).
4. Run `cargo xtask validate` to verify all eight gates pass. `cargo xtask profiles` (17 compile cells) is a separate CI job and is not part of that total.

## Workspace Layout (abridged)

This repository is a Cargo workspace monorepo:

```text
.
├── apps/
│   └── cli/                      # Operational inspection, generator, and doctor CLI
├── crates/                       # Hexagonal microkernel crates and transport adapters (each workspace crate's README.md for purpose/features)
│   ├── contracts/
│   ├── crypto/
│   ├── codec/
│   ├── wire/
│   ├── pq/
│   ├── auth/
│   ├── security/
│   ├── resilience/
│   ├── runtime/
│   ├── data/
│   ├── embedded/
│   ├── transport-rest/
│   ├── transport-wss/
│   ├── transport-grpc/
│   ├── transport-h3/
│   ├── adapters/
│   ├── client/
│   ├── harness/
│   ├── mux/
│   ├── server/
│   ├── gen/
│   ├── lint-fixture/             # Workspace-excluded lint-check fixture crate
│   └── xtask/                    # Sovereign automation and 8-gate validation engine
├── fuzz/                         # Excluded fuzzing workspace (26 active targets)
├── Cargo.toml                    # Root workspace manifest with [workspace.lints]
└── Cargo.lock                    # Single committed lockfile
```

- **Package naming**: directories under `crates/` use short names; package names are `natuleadan-orion-<directory>`, except `xtask` (package also named `xtask`) and `apps/cli` (package `natuleadan-orion-cli`, lib `orion_cli`); `crates/lint-fixture` is workspace-excluded and exists only for the lint-check fixture.
- **Pinned Dependencies**: External crates use exact `=` version pins in member `Cargo.toml` manifests (`architecture.rs` enforces the 15-crate `[dependencies]` whitelist and exact pins; dev/build dependencies are not whitelist- or pin-checked).
- **Validation Parity**: Root `cargo xtask validate` executes all 8 gates (`lint`, `typecheck`, `unit tests`, `integration and architecture tests`, `cooldown`, `hygiene`, `notices`, `release`) across all workspace members.

## Workspace Lint & MSRV Invariants

- **Declared MSRV**: `[workspace.package]` sets `rust-version = "1.88"` across all workspace crates; CI runs unpinned latest stable only, so 1.88 is not continuously build-verified (see README §4).
- **Immutable Safety & Clippy Policy**: `[workspace.lints]` forbids `unsafe_code` (`unsafe_code = "forbid"`) and enforces strict Rust/Clippy rules (see the root `Cargo.toml` `[workspace.lints]` and `clippy.toml` with `max-fn-params-bools = 0`; `architecture.rs` string-locks the required entries in both files and byte-mirrors `lints/`).
- **CI Execution & Tripwires**: `lint` runs clippy **and** rustdoc (`RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features`) **and** the fixture-based `lint-check`; `architecture.rs` verifies that `Cargo.toml` and `clippy.toml` lint settings are never removed or weakened.
- **Reproducible Verification Recipe**: pin the toolchain (`rustc --version`), run `cargo xtask validate`, and verify supply-chain integrity with `cargo vet check --locked` and `cargo audit --deny warnings`. Build outputs can be normalized with `CARGO_INCREMENTAL=0` and `--remap-path-prefix`.

## Public API Contracts

Preferred conventions (not enforced by `architecture.rs`):

- **Typed Errors**: Domain failures use a `#[non_exhaustive]` enum implementing `Display` and `std::error::Error`, never string errors.
- **Common Traits**: Public value types derive `Debug`, `Clone`, `Copy`, `PartialEq`, `Eq`, and `Hash`; shared collaborators are `Send + Sync`.
- **Compile-Time Locks**: `crates/xtask/tests/architecture.rs` enforces DAG layers, `default = []` on `natuleadan-orion-server`, the 15-crate external `[dependencies]` whitelist and exact-pin rule, and lint invariants.

## Inter-Constellation Boundary

- **Decoupled Integration**: no sibling-constellation crates exist in this tree to import; cross-boundary integration is by wire protocol only (REST, WSS, gRPC, HTTP/3). This is a policy statement, not a test-enforced invariant.
