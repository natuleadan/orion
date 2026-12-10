# AGENTS.md

Technical operating rules for this Rust repository.

## 1. Repository Scope

- Protocol-agnostic universal Rust service framework and factored domain schemas.
- Pure-Cargo hexagonal multi-crate workspace (`crates/contracts`, `crypto`, `codec`, `wire`, `pq`, `auth`, `security`, `resilience`, `runtime`, `data`, `embedded`, `transport-rest`, `transport-wss`, `transport-grpc`, `transport-h3`, `facade`, `gen`, `xtask`, `apps/cli`); no Node.js or Python runtime tooling (`package.json`, `pnpm-lock.yaml`, `husky`, `.prettierrc` are forbidden).

## 2. Toolchain & Validation

- Minimum Supported Rust Version (MSRV): **`rust-version = "1.85"`** (Rust 2024 edition).
- Enable hooks locally with `git config core.hooksPath .githooks` and run `cargo xtask validate` (`TOTAL PASS=8 FAIL=0`) before opening or updating any pull request. The `fuzz/` targets (25 active) replay their frozen corpus entries offline inside gate 4.
- Clippy policy (`[workspace.lints]` in `Cargo.toml` and `clippy.toml` with `max-fn-params-bools = 0`) is enforced via `cargo clippy --workspace --all-targets --all-features -- -D warnings`; rustdoc policy (`[workspace.lints.rustdoc]`) via `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features`, and every public item carries a runnable doc example (`cargo test --workspace --doc`). `unsafe_code = "forbid"` must never be weakened to `warn` or `allow`; immutable policy and public-API trait contracts live in `crates/xtask/tests/architecture.rs`.
- Do not run `cargo fmt` or automated code formatters in hooks, CI, or pre-commit steps.

## 3. Code Layout & Architecture

- Organize each crate as a focused single-purpose unit with unidirectional dependencies (`contracts`/`crypto` tier 0, `codec`/`wire`/`pq` tier 1, `auth`/`security`/`resilience` tier 2, `runtime`/`data`/`embedded` tier 3, `transport-*` tier 4, `facade` tier 5, `gen`/`xtask`/`cli` tier 6).
- Enforce unidirectional imports: `controller` calls `service` and `dto` (never `repository`); `entity` and `dto` must not import `service`, `repository`, or `controller`.
- Keep sibling constellations completely decoupled: never add another constellation crate to `Cargo.toml`; communicate strictly over wire protocols (REST, WebSocket/WSS, gRPC).
- Keep every source and documentation file at or below **500 lines**.

## 4. Commit, Dependency & License Policy

- Set Git Author and Committer identically to the repository maintainer account using a GitHub noreply email.
- Format commits as `type(scope): description` (3 to 6 lowercase words, no trailing period, max 100 chars), a single blank line, and 3+ consecutive `- **Label**: text` bullets (3 to 10 words each) without trailers.
- External dependencies must pass the 3-day publish-age cooldown (`resolver.min-publish-age="3 days"`); run `cargo xtask notices` after dependency edits and keep `.env.example` restricted to non-secret placeholders.
- Code and documentation are released under the Apache License 2.0 (`Copyright (c) 2026 Natuleadan`).
