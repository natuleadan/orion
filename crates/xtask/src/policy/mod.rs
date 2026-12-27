//! Shared policy for the consumer profiles validated in CI.

/// A downstream consumption profile expressed with real crate features
/// compiled for a real target triple. Profiles are orthogonal cells of
/// runtime class (server/wasm/mcu) × capability features × target, so a
/// capability such as `pq` is verified on every runtime class instead of
/// being married to a device family name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) struct ConsumerProfile {
    /// Stable profile name used by CI and gate output.
    pub(crate) name: &'static str,
    /// Consumed package.
    pub(crate) package: &'static str,
    /// Compilation target triple this cell is checked against.
    pub(crate) target: &'static str,
    /// Feature set enabled for this profile.
    pub(crate) features: &'static [&'static str],
}

/// The consumer profiles declared by the analysis. Server cells cover
/// AMD64/ARM64/AMD32/ARM32 Linux plus Windows MSVC; wasm cells cover the
/// browser runtime class; MCU cells cover RISC-V and Cortex-M baremetal
/// targets. Classic Xtensa ESP32 is not in CI (needs the esp toolchain);
/// `riscv32imc` stands in for the ESP32-C3 class.
pub(crate) const CONSUMER_PROFILES: [ConsumerProfile; 17] = [
    ConsumerProfile {
        name: "server-rest",
        package: "natuleadan-orion-server",
        target: "x86_64-unknown-linux-gnu",
        features: &["rest"],
    },
    ConsumerProfile {
        name: "server-rest-arm64",
        package: "natuleadan-orion-server",
        target: "aarch64-unknown-linux-gnu",
        features: &["rest"],
    },
    ConsumerProfile {
        name: "server-rest-amd32",
        package: "natuleadan-orion-server",
        target: "i686-unknown-linux-gnu",
        features: &["rest"],
    },
    ConsumerProfile {
        name: "server-rest-arm32",
        package: "natuleadan-orion-server",
        target: "armv7-unknown-linux-gnueabihf",
        features: &["rest"],
    },
    ConsumerProfile {
        name: "server-auth",
        package: "natuleadan-orion-server",
        target: "x86_64-unknown-linux-gnu",
        features: &["auth", "rest", "resilience"],
    },
    ConsumerProfile {
        name: "server-full",
        package: "natuleadan-orion-server",
        target: "x86_64-unknown-linux-gnu",
        features: &["rest-formats", "wss", "grpc", "udp", "mcp", "tls", "uds"],
    },
    ConsumerProfile {
        name: "server-pq",
        package: "natuleadan-orion-server",
        target: "x86_64-unknown-linux-gnu",
        features: &["pq", "rest"],
    },
    ConsumerProfile {
        name: "server-windows",
        package: "natuleadan-orion-server",
        target: "x86_64-pc-windows-msvc",
        features: &["rest", "resilience"],
    },
    ConsumerProfile {
        name: "arm64-wire-pq",
        package: "natuleadan-orion-wire",
        target: "aarch64-unknown-linux-gnu",
        features: &["pq", "alloc"],
    },
    ConsumerProfile {
        name: "wasm-pq",
        package: "natuleadan-orion-pq",
        target: "wasm32-unknown-unknown",
        features: &["alloc"],
    },
    ConsumerProfile {
        name: "wasm-wire",
        package: "natuleadan-orion-wire",
        target: "wasm32-unknown-unknown",
        features: &["alloc", "framing-cobs", "framing-crc"],
    },
    ConsumerProfile {
        name: "mcu-core-riscv",
        package: "natuleadan-orion-embedded",
        target: "riscv32imc-unknown-none-elf",
        features: &[],
    },
    ConsumerProfile {
        name: "mcu-core-thumb",
        package: "natuleadan-orion-embedded",
        target: "thumbv7em-none-eabihf",
        features: &[],
    },
    ConsumerProfile {
        name: "mcu-alloc-riscv",
        package: "natuleadan-orion-embedded",
        target: "riscv32imc-unknown-none-elf",
        features: &["alloc"],
    },
    ConsumerProfile {
        name: "mcu-alloc-thumb",
        package: "natuleadan-orion-embedded",
        target: "thumbv7em-none-eabihf",
        features: &["alloc"],
    },
    ConsumerProfile {
        name: "mcu-pq-riscv",
        package: "natuleadan-orion-wire",
        target: "riscv32imc-unknown-none-elf",
        features: &["pq", "alloc"],
    },
    ConsumerProfile {
        name: "mcu-pq-thumb",
        package: "natuleadan-orion-wire",
        target: "thumbv7em-none-eabihf",
        features: &["pq", "alloc"],
    },
];
