# Security Considerations

This document describes security properties, assumptions, and known limitations
of the DKLs23 implementation.

## Cryptographic Assumptions

The protocol's security relies on:
- **Hardness of ECDLP** on the curve in use (secp256k1 or P-256)
- **Random oracle model**, instantiated with SHA-256 (including RFC 9380
  `hash_to_curve` with `expand_message_xmd` for the base OT point); Keccak-256
  and BLAKE2b appear only in address helpers
- **Authenticated and confidential (encrypted) channels** between all parties:
  DKG and refresh send secret material peer-to-peer in the clear

## OT Correlation Reuse

The DKLs23 protocol reuses base OT correlations (`OTESender` / `OTEReceiver`)
across multiple signing sessions for efficiency. This design is secure under
honest execution, but if a counterparty cheats during the COTe consistency check
or the multiplication verification step, information about the reused OT state
leaks.

**Mandatory response**: When an OT or multiplication check requires a ban, the
abort carries `AbortKind::BanCounterparty(index)`. The application MUST
permanently exclude the identified party from all future signing and refresh
sessions. Failure to do so enables gradual key extraction across sessions.

See Section 3.2 of the paper for the formal security argument.

## Fiat-Shamir Transcript Binding

Session IDs for the multiplication protocol and zero-share protocol are
tagged, length-delimited hashes of:
- DKG session ID
- Signing session ID (`SignData::sign_id`)
- BIP-32 chain code and public key (bind to the key in use, including
  BIP-32 children and BOLT 3 derived keys)
- Message hash and signer set
- Both party indices, in multiplication-role order (multiplication only)

The multiplication's OT extension does not rely on this session ID being
unique. Each execution also mixes in fresh randomness from both parties,
carried in messages the protocol already sends:
- the receiver's nonce (in its Step 3 message) enters the PRG expansion and
  the consistency challenges, so its pads are fresh in every execution;
- the sender's salt (sent with `tau`) enters the output randomization, so its
  outputs are fresh in every execution.

Each side's freshness protects that side even if the other repeats its value,
so reusing a `sign_id` (for example on a retry after an abort) does not leak
key material. The phase-2 session binding also covers both parties' phase-1
OT extension nonces, so a message mixing attempts (built on a stale phase-1
message, or answering a different attempt than the one whose commitment we
hold) is a recoverable `SessionBindingMismatch`, not a ban. The binding also
covers the pair's multiplication setup, so two parties whose pairwise
initializations differ (for example, after a DKG or refresh retried under the
same session id) get the same recoverable mismatch. A fresh `sign_id` per
attempt, and a fresh session id per DKG or refresh attempt, are still
recommended.

## Signing nonce consistency

Each phase-3 `Broadcast3to4` carries the sender's aggregate nonce point `R`
alongside its signature shares. The application supplies one broadcast per
authenticated signer, including its own. Before assembling a signature,
phase 4 compares each full point with the locally computed `R`. A mismatch
produces a recoverable `NoncePointMismatch`. The mismatch alone cannot
identify a signer to ban. See steps 3d and 4a of
[ePrint 2026/929](https://eprint.iacr.org/2026/929).

Phase 4 also always chooses `min(s, n - s)`, the low-s alternative to
step 4c. Every signer uses the same canonical sign for `s`, and the recovery
ID corresponds to the canonical signature.

## Memory Safety

- `#![forbid(unsafe_code)]` is enforced crate-wide.
- All types holding secret material implement `Zeroize` and `ZeroizeOnDrop`:
  - `OTESender`, `OTEReceiver` (OT correlations)
  - `MulSender`, `MulReceiver`, `MulDataToKeepReceiver` (multiplication state)
  - `ZeroShare`, `SeedPair` (shared seeds)
  - `DerivData` (derived key share and chain code)
  - `KeepPhase1to2`, `KeepPhase2to3` (signing intermediates)
  - `UniqueKeep1to2`, `UniqueKeep2to3` (signing intermediates)
  - `SignData`, `TransmitPhase1to2`, `TransmitPhase2to3`, `Broadcast3to4`,
    `MulDataToReceiver` (signing data and messages)
  - `Party` (manual `Zeroize` + `Drop` implementation)
- Signing kept data (`UniqueKeep*`, `KeepPhase*`) is single-use:
  `sign_phase2` and `sign_phase3` take it by value, the types are not `Clone`,
  and their `Debug` output omits every field. Callers that persist it must
  delete it before sending the phase's messages, never run a phase again from
  a stored copy, and start a new attempt from phase 1 after any abort.
  `SignSession` enforces this in memory.

## Share Repair

`protocols::repair` rebuilds a lost share from at least `threshold` helpers'
masked terms. The masks are zero-sum shares from the helpers' pairwise
zero-share seeds, bound to the session, the share's public key, the repair
id, the target and the helper set. Requests that differ in any of these
never share a mask (an identical request gets the identical term), and a
coalition below the threshold, counting the target, learns no honest share,
provided every target is authenticated (or is itself in the coalition).
Each term also carries the helper's session id, chain code and public key,
and assembly requires them to agree, so one helper cannot hand the target a
share with the wrong context. A wrong term makes assembly fail without naming
the helper. Requirements:

- The application authenticates the target: repair hands index `target`'s
  share to whoever the helpers accept, so an impostor while the real party
  exists lowers the effective threshold by one.
- After a repair, all parties run a **complete** refresh (not the fast
  refresh) and erase their old shares and backups; a refresh cannot revoke
  shares someone keeps.

## Side-Channel Resistance

- Scalar and point arithmetic is delegated to `k256` / `p256`, which use
  constant-time operations from the `subtle` crate.
- Commitment checks (`commits.rs`) compare digests in constant time
  (`subtle::ConstantTimeEq`).
- OT choice and correlation bits are handled without data-dependent
  branches: the base OT encryption proof, the OT extension (`field_mul` and
  output selection), the multiplication (accumulation by choice bit), the fast
  refresh and `re_key` select with `subtle::ConditionallySelectable` or
  masks.
- Limitation: memory access patterns and the platform's code generation are
  not verified to be constant time (no statistical timing measurement); the
  protection is source-level.

## BOLT 3 Key Derivation

`protocols/bolt3.rs` derives Lightning per-commitment and revocation key
shares. The tweaks are BOLT 3 hashes of public points that every party
computes itself; there is no API that applies a caller-supplied scalar. This is
deliberate: a signature `(r, s)` on hash `m` under `a*X` gives the valid
signature `(r, s/a)` on hash `m/a` under `X`, so whoever chooses a
multiplicative factor `a` could
turn an approved signature into one under the base key on a message of their
choice.

With the factor and offset derived by hashing, a caller can grind the
per-commitment point but cannot pick the outputs. A signature under a derived
key `a*X + c*G` gives the signature `(r, s/a)` under `X` on the hash
`(m + r*c)/a`, which depends
on the nonce `r`; `r` is fixed only after the message and the per-commitment
point. This relies on two things: parties sign hashes they compute from
transactions they validate, and there are no presignatures (no `r` known
before the message and key are fixed).

Derived parties share the base key's OT and multiplication state. Signing
session ids include the public key, so the base key and every derived key
run their multiplications under distinct ids for the same `sign_id`. Because
the state is shared:
- a `BanCounterparty` abort under any derived key applies to the base key
  and every key derived from it;
- a leaked derived private key reveals the base key (`x = (x' - c)/a`, with
  `a` public; `c` is public for `bolt3_derive` and known to the counterparty
  for the revocation key), and a leaked derived share reveals the base share
  the same way.

Signers that derive with different per-commitment points hold different
public keys and abort with a recoverable `SessionBindingMismatch`. The
revocation derivation takes the counterparty's per-commitment secret and
rejects it unless it matches the per-commitment point; callers should hold it
in zeroizing storage.

## Deterministic RNG (`insecure-rng` feature)

The `insecure-rng` feature is scoped to `cfg(test)` only. Even if the feature
flag is enabled in a production build, the secure `ThreadRng` is always returned.
This makes it impossible to accidentally ship deterministic randomness.

## Known Limitations

1. **No hardened BIP-32 derivation**: Only non-hardened derivation is supported
   because no party holds the full secret key.
2. **No proactive security refresh schedule**: The refresh protocol exists but
   the crate does not enforce periodic refresh. Applications should implement
   their own refresh schedule.
3. **u8 party indices**: Party counts are limited to 255 by the `u8` type.
