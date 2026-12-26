# natuleadan-orion-gen

Deterministic hexagonal domain module generator for Orion.

## Install

Depend on it from the `dev` branch:

```toml
[dependencies]
natuleadan-orion-gen = { git = "https://github.com/natuleadan/orion", branch = "dev" }
```

Pin `rev = "<commit-sha>"` instead of `branch = "dev"` for reproducible builds; no backward compatibility is promised between versions (repository README §7).

Library import path stays `orion_gen` regardless of the package name.

## When to use it

Use it to scaffold a service workspace: it emits the eight-file module layout (`mod.rs` plus `entity`/`dto`/`repository`/`service`/`controller`/`module`/`custom.rs`; see ARCHITECTURE.md), deterministically and offline. Tier 6 tooling — applications depend on the *output*, never on this crate at runtime. The `orion` CLI `gen`/`regen` commands drive it.

## Documentation

- [Repository and architecture](https://github.com/natuleadan/orion/blob/dev/ARCHITECTURE.md)
- [Contributing](https://github.com/natuleadan/orion/blob/dev/CONTRIBUTING.md)
- [Security policy](https://github.com/natuleadan/orion/blob/dev/SECURITY.md)
- Source: [`crates/gen`](https://github.com/natuleadan/orion/tree/dev/crates/gen)

Declared MSRV: **1.88** (edition 2024; not continuously build-verified, see repository README §4). Pre-production and unaudited; no backward compatibility promised, see repository README §7. License: Apache-2.0.
