# Contributing to DKLs23

Thank you for contributing. Before opening a pull request, read this guide
carefully — especially our policy on scope and new features.

## Contribution Philosophy

This project welcomes and prioritizes contributions in five areas:

1. **Bug fixes** (with a regression test that fails before the fix).
2. **Conformance and cryptographic tests** (protocol edge cases, adversarial
   message tampering, session-binding checks, test vectors, property tests).
3. **Performance improvements** (backed by reproducible benchmark evidence at
   public entry points).
4. **Documentation** (crate docs, protocol and architecture notes, security
   documentation, runnable examples).
5. **Platform enablement** (OS, CPU architecture, `wasm32` and
   cross-compilation support, CI portability).

### New Features Are "Free as in Puppy"

New features and additions to the public API require **extensive
justification**.

Following Richard Hipp's well-known SQLite principle: bug fixes and
optimizations are *free as in beer*, whereas new features and public API
surface are *free as in puppy*. Accepting a feature does not end when a pull
request merges — someone has to feed, maintain, audit, document, test across
every curve, feature flag, and target platform, optimize, secure, and evolve
that surface for the entire lifetime of the project.

Therefore:

- **Open a Feature Proposal issue first.** Before writing code for any new
  feature, protocol extension, or public API addition, open a
  [Feature Proposal](https://github.com/0xCarbon/DKLs23/issues/new?template=feature_proposal.yml)
  and secure **explicit maintainer approval**.
- **Explain why it belongs inside `DKLs23`.** Show why the capability cannot
  live cleanly in caller code, in [libtss](https://github.com/0xCarbon/libtss),
  or in an external crate built on `dkls23-core` and `DklsCurve`. Analyze its
  long-term API and maintenance cost, cryptographic soundness, constant-time
  and zeroization impact, and dependency footprint.
- **Unsolicited feature PRs may be closed without review.** Submitting code
  without prior design agreement wastes both your time and maintainer review
  capacity.

## Setup

You need **Rust 1.88 or newer** (see `rust-version` in each crate's
`Cargo.toml`). If you do not have Rust installed, install it with `rustup`:

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustc --version
```

Clone the repository and work against the `dev` branch:

```sh
git clone https://github.com/0xCarbon/DKLs23.git
cd DKLs23
```

The Cargo workspace contains four crates:

- `dkls23` — umbrella crate re-exporting `dkls23-core` and optional curve crates
- `dkls23-core` — curve-generic threshold ECDSA protocol implementation
- `dkls23-secp256k1` — secp256k1 instantiation and chain address helpers
- `dkls23-secp256r1` — NIST P-256 instantiation and chain address helpers

### Verification Commands

Run the formatting, lint, and test checks locally before opening a pull
request:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets
cargo test --workspace --release --features dkls23/secp256r1
```

For faster iteration during development, you can run `cargo test --workspace`
(or scope to a single crate with `-p dkls23-core`). When touching dependencies
or public documentation, also verify:

```sh
cargo doc --workspace --no-deps
cargo audit
```

## Engineering and Cryptographic Rules

- **No `unsafe` code.** `dkls23-core` enforces `#![forbid(unsafe_code)]`. Do
  not introduce `unsafe` blocks anywhere in the workspace.
- **Secret hygiene and zeroization.** Types holding secret material must
  implement `Zeroize` / `ZeroizeOnDrop`. Single-use signing state remains
  non-`Clone` and must omit secret fields from `Debug` output.
- **Constant-time handling.** Compare commitments and select secret bits using
  `subtle` primitives without data-dependent branches.
- **Protocol soundness and abort classification.** Preserve Fiat-Shamir
  transcript binding, session-binding validation, and the boundary between
  `AbortKind::Recoverable` and `AbortKind::BanCounterparty`.
- **Safe randomness.** Never weaken RNG usage in production builds;
  `insecure-rng` must remain strictly gated to `cfg(test)`.
- **Minimal, audited dependencies.** Keep dependencies minimal and audited,
  preserve optional `serde` feature gating (`default-features = false`), and
  maintain `wasm32` target compatibility.

## Benchmarks and Performance Evidence

Performance pull requests must include measured, reproducible evidence on a
quiet machine at public entry points — never extrapolated or unmeasured claims.

Run paired or interleaved baseline vs. candidate measurements in `--release`
mode to cancel thermal throttling and background noise, and include in your
pull request description:

- Exact command(s) run
- `rustc --version` and Cargo feature flags / build profile
- CPU model and OS / target triple
- Raw before-and-after benchmark output

## Commit Messages and Pull Requests

- Follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/)
  (for example: `fix(core): ...`, `perf(ot): ...`, `test: ...`, `docs: ...`,
  `chore(ci): ...`).
- Target `dev` and keep each pull request focused on a single concern.
- Start every bug fix with a regression test that fails on the current code for
  the intended defect.
- Update [docs/security.md](docs/security.md) or
  [docs/architecture.md](docs/architecture.md) whenever protocol flows,
  assumptions, or security boundaries change.

## Licensing and Code of Conduct

By submitting a contribution, you agree that your contribution is dual-licensed
under the [Apache License 2.0](LICENSE-APACHE) and the
[MIT License](LICENSE-MIT), at the recipient's option, with no additional terms
or conditions.

Participation in this project is governed by our
[Code of Conduct](CODE_OF_CONDUCT.md).
