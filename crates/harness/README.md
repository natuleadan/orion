# natuleadan-orion-harness

Isolated test harness and test client for Orion services: recorded calls, stub invokers, token forging and policy matrices.

## When to use it

Depend on this crate as a dev-dependency when testing a service built on `orion-server`: drive the composed pipeline in isolation with `TestHarness`/`TestMesh`, record and stub invoker calls, forge test tokens, and exercise redirect/header policies without opening sockets. It deliberately stays out of production dependency graphs; new test utilities (fixtures, builders) enter as modules here.

## Install

Depend on it from the `dev` branch:

```toml
[dependencies]
natuleadan-orion-harness = { git = "https://github.com/natuleadan/orion", branch = "dev" }
```

Pin `rev = "<commit-sha>"` instead of `branch = "dev"` for reproducible builds; no backward compatibility is promised between versions (repository README §7).

Library import path stays `orion_harness` regardless of the package name.

## Features

- `wss` — WSS variants of the harness clients.
- `grpc` — gRPC variants of the harness clients.
- `outbound-sse` — Outbound SSE client support in harness scenarios.

## Documentation

- [Repository and architecture](https://github.com/natuleadan/orion/blob/dev/ARCHITECTURE.md)
- [Contributing](https://github.com/natuleadan/orion/blob/dev/CONTRIBUTING.md)
- [Security policy](https://github.com/natuleadan/orion/blob/dev/SECURITY.md)
- Source: [`crates/harness`](https://github.com/natuleadan/orion/tree/dev/crates/harness)

Declared MSRV: **1.88** (edition 2024; not continuously build-verified, see repository README §4). Pre-production and unaudited; no backward compatibility promised, see repository README §7. License: Apache-2.0.
