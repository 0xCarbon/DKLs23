use std::collections::BTreeMap;

use elliptic_curve::point::AffineCoordinates;

use crate::curve::DklsCurve;
use crate::protocols::signature::EcdsaSignature;
use crate::protocols::signing::{
    Broadcast3to4, KeepPhase1to2, KeepPhase2to3, SignData, TransmitPhase1to2, TransmitPhase2to3,
    UniqueKeep1to2, UniqueKeep2to3,
};
use crate::protocols::{Abort, AbortReason, Party, PartyIndex};

pub struct SignSession<'a, C: DklsCurve> {
    party: &'a Party<C>,
    data: SignData,
    phase1_to_2: Option<(UniqueKeep1to2<C>, BTreeMap<PartyIndex, KeepPhase1to2<C>>)>,
    phase2_to_3: Option<(UniqueKeep2to3<C>, BTreeMap<PartyIndex, KeepPhase2to3<C>>)>,
    nonce_point: Option<C::AffinePoint>,
}

impl<'a, C: DklsCurve> SignSession<'a, C> {
    pub fn new(
        party: &'a Party<C>,
        data: SignData,
    ) -> Result<(Self, Vec<TransmitPhase1to2>), Abort> {
        let (unique_kept, kept, transmit) = party.sign_phase1(&data)?;
        let session = Self {
            party,
            data,
            phase1_to_2: Some((unique_kept, kept)),
            phase2_to_3: None,
            nonce_point: None,
        };
        Ok((session, transmit))
    }

    pub fn phase2(
        &mut self,
        received: &[TransmitPhase1to2],
    ) -> Result<Vec<TransmitPhase2to3<C>>, Abort> {
        let (unique_kept, kept) = self.phase1_to_2.take().ok_or_else(|| {
            Abort::recoverable(
                self.party.party_index,
                AbortReason::PhaseCalledOutOfOrder {
                    phase: "phase2 called out of order".into(),
                },
            )
        })?;
        let (new_unique, new_kept, transmit) =
            self.party
                .sign_phase2(&self.data, unique_kept, kept, received)?;
        self.phase2_to_3 = Some((new_unique, new_kept));
        Ok(transmit)
    }

    pub fn phase3(&mut self, received: &[TransmitPhase2to3<C>]) -> Result<Broadcast3to4<C>, Abort> {
        let (unique_kept, kept) = self.phase2_to_3.take().ok_or_else(|| {
            Abort::recoverable(
                self.party.party_index,
                AbortReason::PhaseCalledOutOfOrder {
                    phase: "phase3 called out of order".into(),
                },
            )
        })?;
        let (nonce_point, broadcast) =
            self.party
                .sign_phase3(&self.data, unique_kept, kept, received)?;
        self.nonce_point = Some(nonce_point);
        Ok(broadcast)
    }

    /// Produces a low-s signature using broadcasts keyed by authenticated
    /// sender, including the local broadcast under this party's index.
    pub fn phase4(
        mut self,
        received: &BTreeMap<PartyIndex, Broadcast3to4<C>>,
    ) -> Result<EcdsaSignature, Abort> {
        let nonce_point = self.nonce_point.take().ok_or_else(|| {
            Abort::recoverable(
                self.party.party_index,
                AbortReason::PhaseCalledOutOfOrder {
                    phase: "phase4 called out of order".into(),
                },
            )
        })?;
        let (s_hex, recovery_id) = self.party.sign_phase4(&self.data, &nonce_point, received)?;

        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        hex::decode_to_slice(hex::encode(nonce_point.x()), &mut r).map_err(|e| {
            Abort::recoverable(
                self.party.party_index,
                AbortReason::InvalidHex {
                    detail: format!("invalid r hex: {e}"),
                },
            )
        })?;
        hex::decode_to_slice(&s_hex, &mut s).map_err(|e| {
            Abort::recoverable(
                self.party.party_index,
                AbortReason::InvalidHex {
                    detail: format!("invalid s hex: {e}"),
                },
            )
        })?;
        Ok(EcdsaSignature { r, s, recovery_id })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::elliptic_curve::scalar::IsHigh;
    use k256::elliptic_curve::{Field, PrimeField};
    use k256::Scalar;
    use k256::Secp256k1;

    use crate::protocols::re_key::re_key;
    use crate::protocols::signing::{verify_ecdsa_signature, SignData};
    use crate::protocols::Parameters;
    use crate::utilities::hashes::tagged_hash;
    use crate::utilities::rng;
    use rand::RngExt;

    fn run_to_phase3(
        signers: &[Party<Secp256k1>],
        message_hash: [u8; 32],
    ) -> (
        Vec<SignSession<'_, Secp256k1>>,
        BTreeMap<PartyIndex, Broadcast3to4<Secp256k1>>,
    ) {
        let sign_id = rng::get_rng().random::<[u8; 32]>().to_vec();
        let mut sessions = Vec::new();
        let mut round1 = Vec::new();
        for party in signers {
            let (session, transmit) = SignSession::new(
                party,
                SignData {
                    sign_id: sign_id.clone(),
                    counterparties: signers
                        .iter()
                        .map(|signer| signer.party_index)
                        .filter(|&index| index != party.party_index)
                        .collect(),
                    message_hash,
                },
            )
            .unwrap();
            sessions.push(session);
            round1.extend(transmit);
        }

        let mut round2 = Vec::new();
        for session in &mut sessions {
            let received: Vec<_> = round1
                .iter()
                .filter(|message| message.parties.receiver == session.party.party_index)
                .cloned()
                .collect();
            round2.extend(session.phase2(&received).unwrap());
        }

        let mut broadcasts = BTreeMap::new();
        for session in &mut sessions {
            let received: Vec<_> = round2
                .iter()
                .filter(|message| message.parties.receiver == session.party.party_index)
                .cloned()
                .collect();
            broadcasts.insert(
                session.party.party_index,
                session.phase3(&received).unwrap(),
            );
        }
        (sessions, broadcasts)
    }

    #[test]
    fn test_sign_session_all_signers_output_identical_low_s_signatures() {
        let threshold = rng::get_rng().random_range(2..=5);
        let offset = rng::get_rng().random_range(0..=5);
        let parameters = Parameters {
            threshold,
            share_count: threshold + offset,
        };

        let session_id = rng::get_rng().random::<[u8; 32]>();
        let secret_key = Scalar::random(&mut rng::get_rng());
        let (parties, _) = re_key::<Secp256k1>(&parameters, &session_id, &secret_key, None, |_| {
            String::new()
        });

        let message_to_sign = tagged_hash(b"test-sign", &[b"Message to sign!"]);
        let (sessions, broadcasts) = run_to_phase3(&parties[..threshold as usize], message_to_sign);
        let mut signatures = sessions
            .into_iter()
            .map(|session| session.phase4(&broadcasts).unwrap());
        let signature = signatures.next().unwrap();
        assert!(signatures.all(|other| other == signature));
        let s = Scalar::from_repr(signature.s.into()).unwrap();
        assert!(!bool::from(s.is_high()));

        // Verify the EcdsaSignature fields are populated.
        assert_ne!(signature.r, [0u8; 32]);
        assert_ne!(signature.s, [0u8; 32]);

        // Cross-check with verify_ecdsa_signature.
        let r_hex = hex::encode(signature.r);
        let s_hex = hex::encode(signature.s);
        assert!(verify_ecdsa_signature::<Secp256k1>(
            &message_to_sign,
            &parties[0].pk,
            &r_hex,
            &s_hex,
        ));
    }

    #[test]
    fn test_sign_session_split_view_of_nonce_aborts_both_honest_signers() {
        use crate::protocols::AbortKind;
        let parameters = Parameters {
            threshold: 3,
            share_count: 3,
        };
        let (parties, _) =
            re_key::<Secp256k1>(&parameters, b"split view", &Scalar::ONE, None, |_| {
                String::new()
            });
        let message_hash = tagged_hash(b"test-sign", &[b"split view"]);
        let (sessions, mut broadcasts) = run_to_phase3(&parties, message_hash);

        let third = parties[2].party_index;
        let agreed_point = broadcasts[&third].nonce_point;
        let first_view = -agreed_point;
        let second_view = (agreed_point * (Scalar::ONE + Scalar::ONE)).to_affine();
        assert_eq!(first_view.x(), agreed_point.x());
        assert_ne!(first_view, second_view);

        for (session, point) in sessions.into_iter().zip([first_view, second_view]) {
            broadcasts.get_mut(&third).unwrap().nonce_point = point;
            let index = session.party.party_index;
            let abort = session
                .phase4(&broadcasts)
                .expect_err("nonce mismatch must abort");
            assert_eq!(abort.index, index);
            assert_eq!(abort.kind, AbortKind::Recoverable);
            assert_eq!(abort.reason, AbortReason::NoncePointMismatch);
        }
    }

    #[test]
    fn test_sign_session_phase_order_error() {
        let parameters = Parameters {
            threshold: 2,
            share_count: 2,
        };
        let session_id = rng::get_rng().random::<[u8; 32]>();
        let secret_key = Scalar::random(&mut rng::get_rng());
        let (parties, _) = re_key::<Secp256k1>(&parameters, &session_id, &secret_key, None, |_| {
            String::new()
        });

        let data = SignData {
            sign_id: rng::get_rng().random::<[u8; 32]>().to_vec(),
            counterparties: vec![PartyIndex::new(2).unwrap()],
            message_hash: tagged_hash(b"test-sign", &["Message to sign!".as_bytes()]),
        };

        let (mut session, _) = SignSession::new(&parties[0], data).unwrap();

        // Skip phase2, call phase3 directly — should fail.
        let result = session.phase3(&[]);
        assert!(result.is_err());
    }
}
