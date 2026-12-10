<div align="center">
    <picture>
        <source srcset=".assets/dkls23-banner.png"  media="(prefers-color-scheme: dark)">
        <img src=".assets/dkls23-banner.png" alt="DKLs logo">
    </picture>

  <p>
    <a href="https://github.com/0xCarbon/DKLs23/actions?query=workflow%3Abackend-ci">
      <img src="https://github.com/0xCarbon/DKLs23/actions/workflows/backend-ci.yml/badge.svg?event=push" alt="Test Status">
    </a>
  </p>
</div>

## Overview

DKLs23 is an open-source implementation of the [DKLs23 Threshold ECDSA protocol](https://eprint.iacr.org/2023/765.pdf). It computes ECDSA signatures across multiple parties, each holding a key share, without ever reconstructing the secret key in a single location.

## Crates

| Crate | Description | |
|-------|-------------|---|
| [`dkls23`](dkls23/) | Umbrella crate: core + curves behind features | [![crates.io](https://img.shields.io/crates/v/dkls23.svg)](https://crates.io/crates/dkls23) |
| [`dkls23-core`](dkls23-core/) | Curve-generic core protocol | [![crates.io](https://img.shields.io/crates/v/dkls23-core.svg)](https://crates.io/crates/dkls23-core) |
| [`dkls23-secp256k1`](dkls23-secp256k1/) | secp256k1 — Ethereum, Bitcoin, Litecoin, Dogecoin, Bitcoin Cash, Cosmos, TRON, XRP, Filecoin, Tezos | [![crates.io](https://img.shields.io/crates/v/dkls23-secp256k1.svg)](https://crates.io/crates/dkls23-secp256k1) |
| [`dkls23-secp256r1`](dkls23-secp256r1/) | NIST P-256 — NEO3, Sui, Tezos | [![crates.io](https://img.shields.io/crates/v/dkls23-secp256r1.svg)](https://crates.io/crates/dkls23-secp256r1) |

## libtss

For session orchestration, transport, and resumable protocol flows, see [libtss](https://github.com/0xCarbon/libtss) — a higher-level library built on top of DKLs23 that handles multi-party communication and state management.

## Getting Started

1. **Install Rust**
```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

2. **Add a dependency** (pick your curve)
```bash
cargo add dkls23                          # secp256k1 (default)
cargo add dkls23 --features secp256r1     # add NIST P-256
# or a single curve crate: cargo add dkls23-secp256k1 / dkls23-secp256r1
```

3. **Clone for development**
```bash
git clone https://github.com/0xCarbon/DKLs23
cd DKLs23
cargo test
```

## Contributing

Contributions are focused on **bug fixes, conformance and cryptographic tests, performance improvements (with benchmark evidence), documentation, and platform enablement**. New features and public API additions carry permanent maintenance cost (*"free as in puppy"*) and require an approved **Feature Proposal** issue before any code is written.

See [CONTRIBUTING.md](CONTRIBUTING.md) for full guidelines.

## Security

Report security vulnerabilities **exclusively** via [GitHub Security Advisories](https://github.com/0xCarbon/DKLs23/security/advisories/new) (do not open public issues; there is no email fallback). Please allow up to **30 days** for an initial response and triage.

See [SECURITY.md](SECURITY.md) for the full policy and threat model, and [docs/security.md](docs/security.md) for cryptographic security considerations.

## Code of Conduct

Participation in this project is governed by the [Contributor Covenant Code of Conduct](CODE_OF_CONDUCT.md).

## License

Licensed under either of
- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT license](LICENSE-MIT)

at your option.

## Authors

See the list of [contributors](https://github.com/0xCarbon/DKLs23/contributors) who participated in this project.
