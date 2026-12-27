# natuleadan-orion-runtime

Core runtime lifecycle, 19 hooks, DI scopes, plugins, bounded channels, and cron scheduling.

## Install

Depend on it from the `dev` branch:

```toml
[dependencies]
natuleadan-orion-runtime = { git = "https://github.com/natuleadan/orion", branch = "dev", features = ["toml-config", "cache", "events", "work", "scheduler", "parallel"] }
```

Pin `rev = "<commit-sha>"` instead of `branch = "dev"` for reproducible builds; no backward compatibility is promised between versions (repository README §7).

The snippet above enables every feature for illustration; trim it to the features you need (see the feature table below).

Library import path stays `orion_runtime` regardless of the package name.

## Features

- `toml-config` — TOML configuration loading.
- `cache` — Cache surface.
- `events` — Event publishing surface.
- `work` — Work scheduling surface.
- `scheduler` — Cron `Scheduler` + interval/publish helpers (`scheduler`, `scheduler_interval`, `scheduler_publish`).
- `parallel` — Bounded-concurrency `ParallelExecutor` (`std::thread::scope` waves).

## When to use it

Use it directly for application lifecycle machinery — component registry, lifecycle hooks and scopes, background work queues, events and cache — when you are building your own runtime or embedding Orion pieces in a host. Tier 3. Facade applications get this machinery through the `orion-server` itself and rarely depend on it directly.

## Documentation

- [Repository and architecture](https://github.com/natuleadan/orion/blob/dev/ARCHITECTURE.md)
- [Contributing](https://github.com/natuleadan/orion/blob/dev/CONTRIBUTING.md)
- [Security policy](https://github.com/natuleadan/orion/blob/dev/SECURITY.md)
- Source: [`crates/runtime`](https://github.com/natuleadan/orion/tree/dev/crates/runtime)

Declared MSRV: **1.88** (edition 2024; not continuously build-verified, see repository README §4). Pre-production and unaudited; no backward compatibility promised, see repository README §7. License: Apache-2.0.
