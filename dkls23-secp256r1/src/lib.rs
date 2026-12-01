//! DKLs23 Threshold ECDSA — secp256r1 (NIST P-256) instantiation.
//!
//! This crate provides concrete type aliases for the NIST P-256 curve
//! and address derivation functions for multiple blockchains:
//!
//! - **NEO3**: [`compute_neo3_address`]
//! - **Sui**: [`compute_sui_address`]
//! - **Tezos** (`tz3`): [`compute_tezos_address`]

pub use dkls23_core::*;

use blake2::{
    digest::consts::{U20, U32},
    Blake2b, Digest as Blake2Digest,
};
use elliptic_curve::sec1::ToSec1Point;
use ripemd::Ripemd160;
use sha2::Sha256;

/// Type alias for a DKLs23 party using NIST P-256.
pub type Party = dkls23_core::protocols::Party<p256::NistP256>;

/// Type alias for a DKLs23 public key package using NIST P-256.
pub type PublicKeyPackage = dkls23_core::protocols::PublicKeyPackage<p256::NistP256>;

/// Blake2b-256 type alias (32-byte output).
type Blake2b256 = Blake2b<U32>;

// ---------------------------------------------------------------------------
// NEO3
// ---------------------------------------------------------------------------

/// NEO3 address version byte.
const NEO3_ADDRESS_VERSION: u8 = 0x35;

/// Computes a NEO3 address from a NIST P-256 public key.
///
/// The derivation follows the NEO3 specification:
/// 1. Compress the public key (33 bytes SEC-1 format)
/// 2. Build a verification script: `[0x0C, 0x21, <compressed_pubkey>, 0x41, 0x56, 0xe7, 0xb3, 0x27]`
/// 3. Compute the script hash: `RIPEMD160(SHA256(verification_script))`
/// 4. Encode as a Base58Check address: `Base58(0x35 || script_hash || checksum)`
///    where checksum = first 4 bytes of `SHA256(SHA256(0x35 || script_hash))`
///
/// Returns a 34-character address starting with `N`.
#[must_use]
pub fn compute_neo3_address(pk: &p256::AffinePoint) -> String {
    // Step 1: Compressed public key (33 bytes)
    let compressed_pk = pk.to_sec1_point(true);
    let pk_bytes = compressed_pk.as_bytes();

    // Step 2: Build verification script (40 bytes)
    // PUSHDATA1 (0x0C) + length (0x21 = 33) + pubkey + SYSCALL (0x41) +
    // System.Crypto.CheckSig hash (0x56e7b327)
    let mut script = Vec::with_capacity(40);
    script.push(0x0C); // PUSHDATA1
    script.push(0x21); // 33 bytes
    script.extend_from_slice(pk_bytes);
    script.push(0x41); // SYSCALL
    script.extend_from_slice(&[0x56, 0xe7, 0xb3, 0x27]); // System.Crypto.CheckSig

    // Step 3: Script hash = RIPEMD160(SHA256(script))
    let sha256_hash = Sha256::digest(&script);
    let script_hash = Ripemd160::digest(sha256_hash);

    // Step 4: Base58Check encode with version byte 0x35
    let mut payload = Vec::with_capacity(25);
    payload.push(NEO3_ADDRESS_VERSION);
    payload.extend_from_slice(&script_hash);

    let checksum = double_sha256_checksum(&payload);
    payload.extend_from_slice(&checksum);

    bs58::encode(payload).into_string()
}

/// [`AddressScheme`](dkls23_core::curve::AddressScheme) implementation for NEO3 addresses on NIST P-256.
pub struct Neo3Address;

impl dkls23_core::curve::AddressScheme<p256::NistP256> for Neo3Address {
    fn compute_address(pk: &p256::AffinePoint) -> String {
        compute_neo3_address(pk)
    }
}

// ---------------------------------------------------------------------------
// Sui
// ---------------------------------------------------------------------------

/// Sui flag byte for ECDSA secp256r1 keys.
const SUI_SECP256R1_FLAG: u8 = 0x02;

/// Computes a Sui address from a NIST P-256 (secp256r1) public key.
///
/// The address is `BLAKE2b-256(flag_byte || compressed_pubkey)` where
/// `flag_byte = 0x02` for secp256r1, encoded as `0x`-prefixed lowercase hex.
///
/// Returns a 66-character hex string (e.g. `0x...`).
#[must_use]
pub fn compute_sui_address(pk: &p256::AffinePoint) -> String {
    let compressed_pk = pk.to_sec1_point(true);
    let pk_bytes = compressed_pk.as_bytes();

    let mut hasher = Blake2b256::new();
    Blake2Digest::update(&mut hasher, [SUI_SECP256R1_FLAG]);
    Blake2Digest::update(&mut hasher, pk_bytes);
    let hash = hasher.finalize();

    format!("0x{}", hex::encode(hash))
}

/// [`AddressScheme`](dkls23_core::curve::AddressScheme) implementation for Sui addresses on NIST P-256.
pub struct SuiAddress;

impl dkls23_core::curve::AddressScheme<p256::NistP256> for SuiAddress {
    fn compute_address(pk: &p256::AffinePoint) -> String {
        compute_sui_address(pk)
    }
}

// ---------------------------------------------------------------------------
// Tezos
// ---------------------------------------------------------------------------

/// Tezos Base58Check prefix for P-256 public key hashes (`tz3`).
const TEZOS_TZ3_PREFIX: [u8; 3] = [6, 161, 164];

/// Computes a Tezos `tz3` address from a NIST P-256 public key:
/// `Base58Check([6, 161, 164] || BLAKE2b-160(compressed_pubkey))`.
///
/// Returns a 36-character address starting with `tz3`.
#[must_use]
pub fn compute_tezos_address(pk: &p256::AffinePoint) -> String {
    let hash = Blake2b::<U20>::digest(pk.to_sec1_point(true).as_bytes());

    let mut payload = Vec::with_capacity(27);
    payload.extend_from_slice(&TEZOS_TZ3_PREFIX);
    payload.extend_from_slice(&hash);
    let checksum = double_sha256_checksum(&payload);
    payload.extend_from_slice(&checksum);

    bs58::encode(payload).into_string()
}

/// [`AddressScheme`](dkls23_core::curve::AddressScheme) implementation for Tezos `tz3` addresses.
pub struct TezosAddress;

impl dkls23_core::curve::AddressScheme<p256::NistP256> for TezosAddress {
    fn compute_address(pk: &p256::AffinePoint) -> String {
        compute_tezos_address(pk)
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Returns the first 4 bytes of `SHA256(SHA256(data))`.
fn double_sha256_checksum(data: &[u8]) -> [u8; 4] {
    let hash = Sha256::digest(Sha256::digest(data));
    let mut checksum = [0u8; 4];
    checksum.copy_from_slice(&hash[..4]);
    checksum
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use elliptic_curve::CurveArithmetic;
    use group::CurveAffine;

    fn test_pubkey() -> p256::AffinePoint {
        <p256::NistP256 as CurveArithmetic>::AffinePoint::generator()
    }

    #[test]
    fn test_neo3_address() {
        let pk = test_pubkey();
        let address = compute_neo3_address(&pk);
        assert!(
            address.starts_with('N'),
            "NEO3 address should start with 'N', got: {address}"
        );
        assert_eq!(
            address.len(),
            34,
            "NEO3 address should be 34 chars, got: {}",
            address.len()
        );
    }

    #[test]
    fn test_sui_address() {
        let pk = test_pubkey();
        let address = compute_sui_address(&pk);
        assert!(
            address.starts_with("0x"),
            "Sui address should start with '0x', got: {address}"
        );
        assert_eq!(
            address.len(),
            66,
            "Sui address should be 66 chars (0x + 64 hex), got: {}",
            address.len()
        );
    }

    /// Expected address from an independent implementation using the octez
    /// `tz3` prefix.
    #[test]
    fn test_tezos_address() {
        let address = compute_tezos_address(&test_pubkey());
        assert_eq!(address, "tz3bqAfFRnSA6dfPRG8XR6MBMmo6HZTTG44V");
        assert_eq!(address.len(), 36);
    }

    /// The BOLT 3 derivations are curve-generic: the parties' shares and the
    /// public key package move to the same key on P-256 too.
    #[test]
    fn test_bolt3_derive_p256() {
        use dkls23_core::protocols::re_key::re_key;
        use dkls23_core::protocols::Parameters;

        let parameters = Parameters::new(2, 3).unwrap();
        let secret_key = p256::Scalar::from(15u64);
        let (parties, package) = re_key::<p256::NistP256>(
            &parameters,
            &[7u8; 32],
            &secret_key,
            None,
            compute_neo3_address,
        );
        let per_commitment_secret = p256::Scalar::from(3u64);
        let per_commitment_point = (test_pubkey() * per_commitment_secret).to_affine();
        let tweak = p256::Scalar::from(11u64);

        let local = package.bolt3_derive(&per_commitment_point).unwrap();
        let revocation = package
            .bolt3_derive_revocation(&per_commitment_point)
            .unwrap();
        let from_tweak = package.bolt3_derive_from_tweak(&tweak).unwrap();
        assert_eq!(
            from_tweak.verifying_key(),
            &(test_pubkey() * (secret_key + tweak)).to_affine()
        );
        for party in &parties {
            let derived = party
                .bolt3_derive_from_tweak(&tweak, compute_neo3_address)
                .unwrap();
            assert_eq!(from_tweak.verifying_key(), &derived.pk);
            assert!(from_tweak.verify_share(
                party.party_index,
                &(test_pubkey() * derived.poly_point).to_affine()
            ));

            let derived = party
                .bolt3_derive(&per_commitment_point, compute_neo3_address)
                .unwrap();
            assert_eq!(local.verifying_key(), &derived.pk);
            assert!(local.verify_share(
                party.party_index,
                &(test_pubkey() * derived.poly_point).to_affine()
            ));

            let derived = party
                .bolt3_derive_revocation(
                    &per_commitment_point,
                    &per_commitment_secret,
                    compute_neo3_address,
                )
                .unwrap();
            assert_eq!(revocation.verifying_key(), &derived.pk);
            assert!(revocation.verify_share(
                party.party_index,
                &(test_pubkey() * derived.poly_point).to_affine()
            ));
        }
        assert_ne!(local.verifying_key(), package.verifying_key());
    }
}
