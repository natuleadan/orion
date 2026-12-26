# natuleadan-orion-embedded

Pure core `no_std` embedded node profile with static 256B-4KiB buffers, watchdog, tx/rx, and cancel.

## Install

Depend on it from the `dev` branch:

```toml
[dependencies]
natuleadan-orion-embedded = { git = "https://github.com/natuleadan/orion", branch = "dev", features = ["alloc"] }
```

Pin `rev = "<commit-sha>"` instead of `branch = "dev"` for reproducible builds; no backward compatibility is promised between versions (repository README §7).

The snippet above enables every feature for illustration; trim it to the features you need (see the feature table below).

Library import path stays `orion_embedded` regardless of the package name.

## Features

- `alloc` — enables `BoundedRingQueue` stale-frame queue in `EmbeddedNode`.

## When to use it

Use it directly for `no_std` MCU and edge profiles: the portable core builds, optional `alloc`, and the RISC-V/Thumb target shapes the consumer profiles compile-check. Tier 3. Nothing here serves sockets; pair it with `wire`/`pq` for the node side of a constellation.

## Documentation

- [Repository and architecture](https://github.com/natuleadan/orion/blob/dev/ARCHITECTURE.md)
- [Contributing](https://github.com/natuleadan/orion/blob/dev/CONTRIBUTING.md)
- [Security policy](https://github.com/natuleadan/orion/blob/dev/SECURITY.md)
- Source: [`crates/embedded`](https://github.com/natuleadan/orion/tree/dev/crates/embedded)

Declared MSRV: **1.88** (edition 2024; not continuously build-verified, see repository README §4). Pre-production and unaudited; no backward compatibility promised, see repository README §7. License: Apache-2.0.
