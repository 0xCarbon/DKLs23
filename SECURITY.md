# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `dev` / latest `0.6.x` release | yes |
| older releases | no |

## Reporting a Vulnerability

**Do NOT open a public GitHub issue for security vulnerabilities.**

Report vulnerabilities **exclusively** through GitHub Security Advisories:

- Open a private advisory directly at
  [https://github.com/0xCarbon/DKLs23/security/advisories/new](https://github.com/0xCarbon/DKLs23/security/advisories/new)
  (or navigate to the repository's **Security** tab and click **Report a
  vulnerability**).

There is no email fallback; all vulnerability reports, triage, and coordinated
disclosure happen inside GitHub Security Advisories so reports remain
authenticated, encrypted in transit, and tracked with the maintainer team.

### Response Timeline

Please **allow up to 30 days** for an initial response and triage assessment.
We will communicate triage findings, fix timelines, and coordinated disclosure
details directly on the private advisory thread.

### What to Include in Your Report

To help maintainers reproduce and validate the issue quickly, please include:

- Affected crate(s) (`dkls23`, `dkls23-core`, `dkls23-secp256k1`,
  `dkls23-secp256r1`) and release version or commit SHA
- Output of `rustc --version` and enabled Cargo features (for example,
  `secp256k1`, `secp256r1`, `serde`)
- Target triple and platform (for example, `x86_64-unknown-linux-gnu`,
  `aarch64-apple-darwin`, `wasm32-unknown-unknown`)
- Affected protocol flow (DKG, signing, refresh, share repair, BIP-32 or
  BOLT 3 derivation, message framing, or address computation)
- A minimal Rust test case or reproduction steps (ideal)
- Expected behavior vs. observed behavior and potential cryptographic or
  security impact

## Scope and Threat Model

DKLs23 implements the [DKLs23 Threshold ECDSA protocol](https://eprint.iacr.org/2023/765.pdf)
across `secp256k1` and NIST P-256 (`secp256r1`). See
[docs/security.md](docs/security.md) and
[docs/architecture.md](docs/architecture.md) for the complete cryptographic
assumptions, protocol details, and known limitations.

### Cryptographic and Implementation Scope

The following properties are in scope for security reports:

- **Threshold ECDSA protocol soundness:** Distributed Key Generation (DKG),
  signing, full and fast key refresh, share repair, BIP-32 non-hardened
  derivation, and BOLT 3 per-commitment and revocation key derivation.
- **OT correlation and multiplication security:** Endemic base OT (including
  RFC 9380 `hash_to_curve`), OT extension and multiplication consistency
  checks, Fiat-Shamir transcript binding, session-binding validation, and
  accurate `AbortKind::BanCounterparty` vs. `AbortKind::Recoverable`
  classification.
- **Zero-knowledge proofs and verification:** Schnorr DLog proofs (Fischlin
  transform), Chaum-Pedersen proofs, base OT encryption proofs, and final ECDSA
  signature verification.
- **Memory safety and secret hygiene:** `#![forbid(unsafe_code)]` enforcement,
  `Zeroize` / `ZeroizeOnDrop` coverage on secret state, single-use signing
  state enforcement, source-level constant-time primitives (`subtle`), and
  `cfg(test)`-only gating of `insecure-rng`.
- **Untrusted peer inputs:** Message framing and deserialization bounds, party
  index validation, and blockchain address derivation correctness.

### Trust Assumptions and Boundaries

Callers and integrating systems are responsible for the following deployment
assumptions (detailed further in [docs/security.md](docs/security.md)):

- **Authenticated and confidential channels:** All protocol messages must be
  authenticated, and peer-to-peer messages must be encrypted in transit; DKG
  and refresh send secret material peer-to-peer, and share repair requires the
  application to authenticate the target party.
- **Mandatory application enforcement:** Applications must permanently ban a
  counterparty upon `AbortKind::BanCounterparty`, run a complete refresh and
  erase old shares and backups after share repair, delete persisted single-use
  signing state before transmitting phase messages, and manage any proactive
  refresh schedule.
- **Source-level constant-time scope:** Scalar and point arithmetic (`k256` /
  `p256`), commitment comparisons, and OT choice handling avoid data-dependent
  branches at the source level via `subtle`, but compiler code generation and
  microarchitectural timing channels are not formally verified.
