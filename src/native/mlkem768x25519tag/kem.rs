use std::marker::PhantomData;

use crate::native::YubiKeyKemPrivateKey;
use hpke::{HpkeError, Serializable, kem::SharedSecret};
use ml_kem::kem::Decapsulate;
use sha3::{
    Sha3_256,
    digest::{FixedOutput, Update},
};

/// The X-Wing label from the "Concrete Hybrid KEMs" draft.
const LABEL: &[u8] = br"\.//^\";
/// Size of the ML-KEM-768 ciphertext component of an encapsulated key.
pub(super) const KEM_NCT: usize = 1088;
/// Size of the hybrid public key's ML-KEM-768 component.
pub(super) const KEM_NEK: usize = 1184;

pub(in crate::native) use hpke::kem::XWing;

/// Combines the component shared secrets into the X-Wing hybrid secret.
fn hybrid_secret(ss_pq: &[u8], ss_x: &[u8], ct_x: &[u8], ek_x: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::default();
    h.update(ss_pq);
    h.update(ss_x);
    h.update(ct_x);
    h.update(ek_x);
    h.update(LABEL);

    h.finalize_fixed().into()
}

/// A decap-only version of [`XWing`] where the X25519 private key is stored on a
/// YubiKey and the ML-KEM-768 seed is read from the slot's piv-data object.
pub(in crate::native) struct YubiKeyMlKem768X25519<'a>(PhantomData<&'a ()>);

impl<'a> hpke::Kem for YubiKeyMlKem768X25519<'a> {
    type PublicKey = <XWing as hpke::Kem>::PublicKey;
    type PrivateKey = YubiKeyKemPrivateKey<'a, XWing>;

    fn sk_to_pk(_: &Self::PrivateKey) -> Self::PublicKey {
        unreachable!("Never called")
    }

    type EncappedKey = <XWing as hpke::Kem>::EncappedKey;
    type NSecret = <XWing as hpke::Kem>::NSecret;
    const KEM_ID: u16 = <XWing as hpke::Kem>::KEM_ID;

    fn derive_keypair(_: &[u8]) -> (Self::PrivateKey, Self::PublicKey) {
        unreachable!("Never called")
    }

    fn decap(
        sk_recip: &Self::PrivateKey,
        pk_sender_id: Option<&Self::PublicKey>,
        encapped_key: &Self::EncappedKey,
    ) -> Result<SharedSecret<Self>, HpkeError> {
        assert!(pk_sender_id.is_none());

        let mut sk_recip = sk_recip.conn.write().unwrap();
        let ek_bytes = match sk_recip.recipient() {
            crate::recipient::Recipient::MlKem768X25519Tag(recipient) => recipient.0.to_bytes(),
            _ => return Err(HpkeError::DecapError),
        };

        // The encapsulated key is the concatenation of the ML-KEM-768 ciphertext and
        // the ephemeral X25519 public key, while the hybrid public key ends with the
        // recipient's X25519 public key.
        let ek_x = &ek_bytes[KEM_NEK..];
        let enc_bytes = encapped_key.to_bytes();
        let (ct_pq, ct_x) = enc_bytes.split_at(KEM_NCT);

        // The PIN-always authorization must be used by the private-key operation
        // before reading the PIN-protected sealing key from the Iris object.
        let ss_x = sk_recip
            .x25519_ecdh(ct_x)
            .map_err(|()| HpkeError::DecapError)?;
        let ss_pq = sk_recip
            .ml_kem_768_dk()
            .map_err(|_| HpkeError::DecapError)?
            .decapsulate(ct_pq.try_into().expect("ML-KEM ciphertext length"));

        Ok(SharedSecret(hybrid_secret(&ss_pq, &ss_x, ct_x, ek_x).into()))
    }

    fn encap_with_rng(
        _: &Self::PublicKey,
        _: Option<(&Self::PrivateKey, &Self::PublicKey)>,
        _: &mut impl hpke::rand_core::CryptoRng,
    ) -> Result<(SharedSecret<Self>, Self::EncappedKey), HpkeError> {
        unreachable!("Never called")
    }
}

#[cfg(test)]
mod tests {
    use std::convert::TryInto;

    use hpke::Kem;
    use ml_kem::{MlKem768, kem::{Decapsulate, FromSeed}};
    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use shake::{ExtendableOutput, Shake256, Update, XofReader};

    use super::*;

    /// The production key material is an independent ML-KEM-768 seed and an
    /// independent on-device X25519 keypair. This test uses a standard X-Wing
    /// keypair instead, because the combiner only depends on the component values:
    /// it verifies that [`hybrid_secret`] matches what a stock X-Wing KEM derives.
    #[test]
    fn hybrid_secret_matches_xwing_decap() {
        let (sk, pk) = <XWing as Kem>::gen_keypair_with_rng(&mut UnwrapErr(SysRng));
        let dk = sk.to_bytes();

        // Expand the decapsulation key exactly like the X-Wing KEM does:
        // SHAKE256(dk) yields the ML-KEM-768 seed, then the X25519 secret key.
        let mut shaker = Shake256::default();
        shaker.update(&dk);
        let mut expanded = shaker.finalize_xof();
        let mut seed = [0u8; 64];
        expanded.read(&mut seed);
        let mut sk_x = [0u8; 32];
        expanded.read(&mut sk_x);

        let (ss_ref, enc) = <XWing as Kem>::encap_with_rng(&pk, None, &mut UnwrapErr(SysRng)).unwrap();
        let enc = enc.to_bytes();
        let (ct_pq, ct_x) = enc.split_at(KEM_NCT);

        let (dk_pq, _) = MlKem768::from_seed((&seed).into());
        let ss_pq = dk_pq.decapsulate(ct_pq.try_into().unwrap());

        // The X25519 component shared secret is the raw Diffie-Hellman output.
        let ss_x = x25519_dalek::StaticSecret::from(sk_x)
            .diffie_hellman(&x25519_dalek::PublicKey::from(
                <[u8; 32]>::try_from(ct_x).unwrap(),
            ));

        assert_eq!(
            hybrid_secret(&ss_pq, &ss_x.to_bytes(), ct_x, &pk.to_bytes()[KEM_NEK..]),
            ss_ref.0.as_slice()
        );
    }
}
