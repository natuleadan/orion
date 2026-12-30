# AGENTS.md

Technical operating rules for this Rust repository.

## 1. Repository Scope

- Protocol-agnostic universal Rust service framework and factored domain schemas.
- Pure-Cargo hexagonal multi-crate workspace (`crates/contracts`, `crypto`, `codec`, `wire`, `pq`, `auth`, `security`, `resilience`, `runtime`, `data`, `embedded`, `transport-rest`, `transport-wss`, `transport-grpc`, `transport-h3`, `mux`, `client`, `adapters`, `server`, `harness`, `gen`, `xtask`, `apps/cli`); no Node.js or Python runtime tooling (`package.json`, `pnpm-lock.yaml`, `husky`, `.prettierrc` are forbidden).
- Per-crate documentation index — each workspace crate's `README.md` is its landing page and its crate-level rustdoc source (`#![doc = include_str!("../README.md")]` in `src/lib.rs`); start there for purpose, usage and the feature table: `crates/contracts/README.md`, `crates/crypto/README.md`, `crates/codec/README.md`, `crates/wire/README.md`, `crates/pq/README.md`, `crates/auth/README.md`, `crates/security/README.md`, `crates/resilience/README.md`, `crates/runtime/README.md`, `crates/data/README.md`, `crates/embedded/README.md`, `crates/transport-rest/README.md`, `crates/transport-wss/README.md`, `crates/transport-grpc/README.md`, `crates/transport-h3/README.md`, `crates/mux/README.md`, `crates/client/README.md`, `crates/adapters/README.md`, `crates/server/README.md`, `crates/harness/README.md`, `crates/gen/README.md`, `apps/cli/README.md`. Internal `crates/xtask` and workspace-excluded `crates/lint-fixture` have no README.

## 2. Toolchain & Validation

- Declared MSRV: **`rust-version = "1.88"`** (Rust 2024 edition; declared, not continuously build-verified — see README §4).
- Enable hooks locally with `git config core.hooksPath .githooks` and run `cargo xtask validate` (`TOTAL PASS=8 FAIL=0`) before opening or updating any pull request. `cargo xtask profiles` (17 cells, `crates/xtask/src/policy/mod.rs`) is a separate CI job, not counted in TOTAL PASS=8. The `fuzz/` targets (25 active) compile in extended CI; bounded replay of 4 PQ targets runs via `cargo xtask fuzz` in scheduled slow jobs (not part of `cargo xtask validate`).
- Clippy policy (`[workspace.lints]` in `Cargo.toml` and `clippy.toml` with `max-fn-params-bools = 0`) is enforced via `cargo clippy --workspace --all-targets --all-features -- -D warnings`; rustdoc policy (`[workspace.lints.rustdoc]`) via `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features`, and every public item carries a runnable doc example (`cargo test --workspace --doc`). `unsafe_code = "forbid"` must never be weakened to `warn` or `allow`; immutable policy and public-API trait contracts live in `crates/xtask/tests/architecture.rs`.
- Do not run `cargo fmt` or automated code formatters in hooks, CI, or pre-commit steps.

## 3. Code Layout & Architecture

- Organize each crate as a focused single-purpose unit with unidirectional dependencies (`contracts`/`crypto` tier 0, `codec`/`wire`/`pq` tier 1, `auth`/`security`/`resilience` tier 2, `runtime`/`data`/`embedded` tier 3, `transport-*` tier 4, `mux`/`client`/`adapters`/`server`/`harness` tier 5, `gen`/`xtask`/`cli` tier 6).
- Enforce unidirectional imports in `natuleadan-orion-gen` output only (workspace crates are not organized this way; see `ARCHITECTURE.md`): `controller` calls `service` and `dto` (never `repository`); `entity` and `dto` must not import `service`, `repository`, or `controller`.
- Keep sibling constellations completely decoupled: never add another constellation crate to `Cargo.toml`; communicate strictly over wire protocols (REST, WebSocket/WSS, gRPC, HTTP/3).

## 4. Commit, Dependency & License Policy

- Set Git Author and Committer identically to the repository maintainer account using a GitHub noreply email.
- Format commits per `CONTRIBUTING.md` (`type(scope): description` plus labeled bullets; the hook and CI validate). Contribution rights and the no-attribution-guarantee terms live there too.
- External dependencies must pass the 3-day publish-age cooldown gate in `cargo xtask validate` (`registry.global-min-publish-age = "3 days"` in `.cargo/config.toml`; the gate reasserts the setting); run `cargo xtask notices` after dependency edits and keep `.env.example` restricted to non-secret placeholders.
- Code and documentation are released under the Apache License 2.0 (`Copyright (c) 2026 Natuleadan`).
