## Summary

Describe what changed and why. Link the related issue (`Fixes #...` or approved Feature Proposal `#...`).

## Checklist

- [ ] `cargo fmt --all --check`, `cargo clippy --workspace --all-targets`, and `cargo test --workspace --release --features dkls23/secp256r1` pass cleanly.
- [ ] Bug fixes include a regression test that fails before the fix.
- [ ] Performance changes include reproducible benchmark evidence (exact command, `rustc --version`, Cargo features/profile, CPU, OS/target, and raw output).
- [ ] Cryptographic soundness, `#![forbid(unsafe_code)]`, secret zeroization (`Zeroize`), constant-time (`subtle`), and abort-classification invariants are preserved (with `docs/security.md` / `docs/architecture.md` updated where applicable).
- [ ] New features or public API additions reference a prior **approved Feature Proposal** issue.
- [ ] I agree that this contribution is dual-licensed under `Apache-2.0 OR MIT`.
