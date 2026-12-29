# natuleadan-orion-cli

Operational inspection, code generation, and diagnostics CLI for Orion.

## Install

Depend on it from the `dev` branch:

```toml
[dependencies]
natuleadan-orion-cli = { git = "https://github.com/natuleadan/orion", branch = "dev" }
```

Pin `rev = "<commit-sha>"` instead of `branch = "dev"` for reproducible builds; no backward compatibility is promised between versions (repository README §7).

Library import path stays `orion_cli` regardless of the package name.

## Features

- `cli` — no-op marker (no feature gate in the crate; binary and library build identically without it).

## Usage

Run `cargo run -p natuleadan-orion-cli -- <command>` or the installed `orion` binary. Commands: `start` (dry-run plan), `routes`, `openapi`, `proto`, `graph`, `doctor`, `metrics`, `version`, `model`, `docker|kube|cronjob` generators, `gen`, `regen` (with `--check` drift verification), and `schema-diff` (`--against` baseline compatibility check).

## When to use it

Use the `orion` binary to inspect and operate a workspace — plan a start dry-run, list routes, render OpenAPI/proto/graph views, run `doctor` diagnostics and metrics, or generate deployment manifests — without writing integration code. The library surface (`orion_cli`) exists for embedding those inspections; service applications do not depend on this crate.

## Documentation

- [Repository and architecture](https://github.com/natuleadan/orion/blob/dev/ARCHITECTURE.md)
- [Contributing](https://github.com/natuleadan/orion/blob/dev/CONTRIBUTING.md)
- [Security policy](https://github.com/natuleadan/orion/blob/dev/SECURITY.md)
- Source: [`apps/cli`](https://github.com/natuleadan/orion/tree/dev/apps/cli)

Declared MSRV: **1.88** (edition 2024; not continuously build-verified, see repository README §4). Pre-production and unaudited; no backward compatibility promised, see repository README §7. License: Apache-2.0.
