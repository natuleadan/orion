# Architecture Guide

This repository follows a **hexagonal multi-crate microkernel** architecture. Every domain and protocol adapter lives in an isolated crate with strict, unidirectional DAG dependencies enforced automatically by automated architecture tests (`crates/xtask/tests/architecture.rs`).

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

## Module Structure (`natuleadan-orion-gen` 6-File Domain Pattern)

Every generated business domain is organized into six single-purpose files:

1. **`entity.rs`**: Pure domain data structures and invariants. Must never import `dto`, `repository`, `service`, or `controller`.
2. **`dto.rs`**: Request/response payloads and boundary validation. Must never import `repository`, `service`, or `controller`.
3. **`repository.rs`**: Persistence trait and storage port. Imports only `entity.rs`.
4. **`service.rs`**: Core business rules and orchestration. Coordinates `dto.rs`, `entity.rs`, and `repository.rs`. Must never import `controller.rs`.
5. **`controller.rs`**: Transport adapter (CLI, HTTP, RPC). Accepts raw inputs and delegates to `service.rs`. **Forbidden** from importing `repository.rs` directly.
6. **`module.rs`**: Composition root that exports the domain submodules and metadata.

## Workspace Layers & Adding a Domain Module

1. Generate a new 6-file domain scaffold with `orion gen <domain> <out_dir>` (`crates/gen` + `apps/cli`).
2. Keep Tier 0–1 crates (`contracts`, `crypto`, `codec`, `wire`, `pq`, `auth`, `security`, `resilience`) `#![no_std]`-compatible and dependency-minimal.
3. Keep transport adapters (`transport-rest`, `transport-wss`, `transport-grpc`, `transport-h3`) behind opt-in features in `natuleadan-orion-facade` (`default = []`).
4. Run `cargo xtask validate` to verify all eight gates pass.

## Monorepo Variant Architecture

When scaling into a multi-crate or multi-service workspace, adopt the Cargo workspace monorepo layout:

```text
.
├── apps/
│   └── cli/                      # Operational inspection, generator, and doctor CLI
├── crates/                       # Hexagonal microkernel crates and transport adapters
│   ├── contracts/                # Shared DTOs, schemas, and port traits
│   ├── crypto/                   # #![no_std] AEAD, HKDF, SHA-256, and key rings
│   ├── wire/                     # #![no_std] COBS/LEB128/CRC-32C framing and reassembler
│   ├── pq/                       # #![no_std] post-quantum and hybrid cryptography
│   ├── facade/                   # Opt-in composition root (default = [])
│   ├── gen/                      # Deterministic 6-file domain generator
│   └── xtask/                    # Sovereign automation and 8-gate validation engine
├── fuzz/                         # Excluded fuzzing workspace (25 active targets)
├── Cargo.toml                    # Root workspace manifest with [workspace.lints]
└── Cargo.lock                    # Single committed lockfile
```

- **Pinned Dependencies**: External crates use exact `=` version pins in member `Cargo.toml` manifests (`architecture.rs` enforces the 12-crate whitelist and exact pins).
- **Validation Parity**: Root `cargo xtask validate` executes all 8 gates (`lint`, `typecheck`, `unit tests`, `integration and architecture tests`, `cooldown`, `hygiene`, `notices`, `release`) across all workspace members.

## Workspace Lint & MSRV Invariants

- **Pinned MSRV**: `[workspace.package]` enforces `rust-version = "1.88"` across all workspace crates.
- **Immutable Safety & Clippy Policy**: `[workspace.lints]` forbids `unsafe_code` (`unsafe_code = "forbid"`) and enforces strict Rust/Clippy rules (`missing_docs`, `missing_debug_implementations`, `unreachable_pub`, `unwrap_used`, `as_conversions`, `print_stdout`, `print_stderr`, `allow_attributes`, and `clippy.toml` with `max-fn-params-bools = 0`).
- **CI Execution & Tripwires**: `lint` runs `cargo clippy --workspace --all-targets --all-features -- -D warnings`, and `crates/xtask/tests/architecture.rs` verifies that `Cargo.toml` and `clippy.toml` lint settings are never removed or weakened.

## Public API Contracts

- **Typed Errors**: Domain failures use a `#[non_exhaustive]` enum implementing `Display` and `std::error::Error`, never string errors.
- **Common Traits**: Public value types derive `Debug`, `Clone`, `Copy`, `PartialEq`, `Eq`, and `Hash`; shared collaborators are `Send + Sync`.
- **Compile-Time Locks**: `crates/xtask/tests/architecture.rs` enforces DAG layers, `default = []` on `natuleadan-orion-facade`, the 12-crate transport dependency whitelist, and lint invariants.

## Inter-Constellation Boundary

- **Decoupled Integration**: Sibling constellations never import one another as Cargo dependencies; all cross-constellation integration occurs strictly over wire protocols (REST, WebSocket/WSS, gRPC).
