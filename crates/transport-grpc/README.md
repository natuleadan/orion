# natuleadan-orion-transport-grpc

gRPC codec, gateway, and outbound port adapter for a protocol-agnostic service framework.

## Install

Depend on it from the `dev` branch:

```toml
[dependencies]
natuleadan-orion-transport-grpc = { git = "https://github.com/natuleadan/orion", branch = "dev", features = ["wire-gateway", "compression", "reflection", "outbound-grpc", "k8s-discovery", "tls"] }
```

Pin `rev = "<commit-sha>"` instead of `branch = "dev"` for reproducible builds; no backward compatibility is promised between versions (repository README §7).

The snippet above enables every feature for illustration; trim it to the features you need (see the feature table below).

Library import path stays `orion_transport_grpc` regardless of the package name.

## Features

- `wire-gateway` — gRPC-to-wire gateway (COBS/CRC framing uplink).
- `compression` — gRPC gzip frame encode/decode.
- `reflection` — Re-export `GrpcReflectionRegistry`/`ServiceDescriptor`.
- `outbound-grpc` — Outbound gRPC client.
- `k8s-discovery` — K8s `EndpointSlice` address parsing (`parse_k8s_endpoint_slice_addresses`; also exposed under `wire-gateway`/`compression`).
- `tls` — gRPC TLS/mTLS config + peer identity (`GrpcTlsConfig`, `GrpcPeerIdentity`).

## When to use it

Use it directly for native gRPC services and clients over the shared wire schema, including the local transport and outbound paths. Tier 4 transport adapter. In a composed service enable the `orion-server` `grpc` or `wire-gateway` feature rather than wiring this transport by hand.

## Documentation

- [Repository and architecture](https://github.com/natuleadan/orion/blob/dev/ARCHITECTURE.md)
- [Contributing](https://github.com/natuleadan/orion/blob/dev/CONTRIBUTING.md)
- [Security policy](https://github.com/natuleadan/orion/blob/dev/SECURITY.md)
- Source: [`crates/transport-grpc`](https://github.com/natuleadan/orion/tree/dev/crates/transport-grpc)

Declared MSRV: **1.88** (edition 2024; not continuously build-verified, see repository README §4). Pre-production and unaudited; no backward compatibility promised, see repository README §7. License: Apache-2.0.
