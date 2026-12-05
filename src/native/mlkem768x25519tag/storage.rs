//! C2SP piv-hybrid public-key extension and seed-only RFC 9935 private keys for
//! X-Wing (ML-KEM-768 + X25519) identities.
//!
//! The ML-KEM-768 seed is stored in the slot's piv-data object; the X25519 keypair
//! stays on the YubiKey and its subject public key identifies the binding.

use age_core::secrecy::zeroize::Zeroizing;
use hpke::Serializable;
use ml_kem::{
    MlKem768,
    kem::{DecapsulationKey, Kem, KeyExport, KeySizeUser},
};
use typenum::Unsigned;
use x509_cert::{der::Encode, spki::SubjectPublicKeyInfoRef};
use yubikey::{PinPolicy, YubiKey, piv::SlotId};

use crate::{
    error::Error,
    piv_data::{self, SlotData},
};

use super::{Recipient, expand_pq_key};

#[cfg(test)]
mod tests;

// SubjectPublicKeyInfo with id-alg-ml-kem-768, absent parameters, and a raw
// 1184-byte encapsulation key in a BIT STRING with zero unused bits.
const PUBLIC_PREFIX: &[u8] = &[
    0x30, 0x82, 0x04, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04,
    0x02, 0x03, 0x82, 0x04, 0xa1, 0x00,
];
// OneAsymmetricKey v1 (INTEGER 0), id-alg-ml-kem-768 with absent parameters,
// privateKey OCTET STRING containing the IMPLICIT [0] 64-byte seed choice.
const PRIVATE_PREFIX: &[u8] = &[
    0x30, 0x54, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x04, 0x02, 0x04, 0x42, 0x80, 0x40,
];

/// Parses the piv-hybrid public-key extension's ML-KEM-768 encapsulation key.
pub(super) fn public_key(bytes: &[u8]) -> Option<<MlKem768 as Kem>::EncapsulationKey> {
    let raw = bytes.strip_prefix(PUBLIC_PREFIX)?;
    <MlKem768 as Kem>::EncapsulationKey::new(raw.try_into().ok()?).ok()
}

/// Encodes the recipient's ML-KEM-768 encapsulation key as a piv-hybrid
/// public-key extension.
pub(crate) fn public_key_der(recipient: &Recipient) -> Vec<u8> {
    let encoded = recipient.0.to_bytes();
    let pq_len = <<MlKem768 as Kem>::EncapsulationKey as KeySizeUser>::KeySize::USIZE;
    [PUBLIC_PREFIX, &encoded[..pq_len]].concat()
}

/// The canonical SPKI of the slot's X25519 key, used as the piv-data binding.
pub(crate) fn x25519_spki(spki: SubjectPublicKeyInfoRef<'_>) -> Result<Vec<u8>, Error> {
    use x509_cert::{
        der::asn1::BitString,
        spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned},
    };

    if spki.algorithm.oid != yubikey::piv::OID_X25519 || spki.algorithm.parameters.is_some() {
        return Err(Error::InvalidPivData);
    }
    let key = spki.subject_public_key.as_bytes().ok_or(Error::InvalidPivData)?;
    if key.len() != 32 {
        return Err(Error::InvalidPivData);
    }

    SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: yubikey::piv::OID_X25519,
            parameters: None,
        },
        subject_public_key: BitString::from_bytes(key).map_err(|_| Error::InvalidPivData)?,
    }
    .to_der()
    .map_err(|_| Error::InvalidPivData)
}

/// The raw 32-byte X25519 public key of a slot's subject public key.
pub(crate) fn x25519_pk(spki: SubjectPublicKeyInfoRef<'_>) -> Option<&[u8]> {
    if spki.algorithm.oid != yubikey::piv::OID_X25519 || spki.algorithm.parameters.is_some() {
        return None;
    }
    let key = spki.subject_public_key.as_bytes()?;
    (key.len() == 32).then_some(key)
}

/// Loads the seed-only OneAsymmetricKey v1 profile required by piv-hybrid.
fn private_key(bytes: &[u8], recipient: &Recipient) -> Result<DecapsulationKey<MlKem768>, Error> {
    let seed = private_seed(bytes)?;
    let (dk, ek) = expand_pq_key(&seed);
    let encoded = recipient.0.to_bytes();
    let pq_len = <<MlKem768 as Kem>::EncapsulationKey as KeySizeUser>::KeySize::USIZE;
    if ek.to_bytes().as_slice() != &encoded[..pq_len] {
        return Err(Error::HybridKeyInvalid);
    }
    Ok(dk)
}

fn private_key_der(seed: &[u8; 64]) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(PRIVATE_PREFIX.to_vec());
    bytes.extend_from_slice(seed);
    bytes
}

fn private_seed(bytes: &[u8]) -> Result<Zeroizing<[u8; 64]>, Error> {
    use x509_cert::{
        der::{
            Decode, Reader,
            asn1::{AnyRef, OctetStringRef},
            oid::ObjectIdentifier,
        },
        spki::AlgorithmIdentifierRef,
    };

    let (version, algorithm, private_key) = AnyRef::from_der(bytes)
        .and_then(|key| {
            key.sequence(|reader| {
                let version = reader.decode::<u8>()?;
                let algorithm = reader.decode::<AlgorithmIdentifierRef<'_>>()?;
                let private_key = reader.decode::<&OctetStringRef>()?;
                Ok((version, algorithm, private_key))
            })
        })
        .map_err(|_| Error::HybridKeyInvalid)?;
    if version != 0
        || algorithm.oid != ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.2")
        || algorithm.parameters.is_some()
    {
        return Err(Error::HybridKeyInvalid);
    }
    // RFC 9935: the seed choice is [0] IMPLICIT OCTET STRING (SIZE (64)).
    let seed = private_key
        .as_bytes()
        .strip_prefix(&[0x80, 64])
        .ok_or(Error::HybridKeyInvalid)?;
    Ok(Zeroizing::new(
        seed.try_into().map_err(|_| Error::HybridKeyInvalid)?,
    ))
}

fn requires_sealed(policy: Option<PinPolicy>) -> bool {
    policy != Some(PinPolicy::Never)
}

pub(crate) fn store_private_key(
    yubikey: &mut YubiKey,
    slot: SlotId,
    spki: SubjectPublicKeyInfoRef<'_>,
    seed: &[u8; 64],
    pin_policy: PinPolicy,
) -> Result<(), Error> {
    let binding = x25519_spki(spki)?;
    let mut data = SlotData::read(yubikey, slot, &binding)?;
    if !matches!(
        pin_policy,
        PinPolicy::Never | PinPolicy::Once | PinPolicy::Always
    ) {
        return Err(Error::HybridKeyPolicyMismatch);
    }
    // We just generated this key with `pin_policy`; this is also the policy we
    // record in its certificate. Older firmware cannot report it back to us.
    let (effective_pin, _) = crate::util::slot_policies(yubikey, slot, (Some(pin_policy), None))?;
    if effective_pin != Some(pin_policy) {
        return Err(Error::HybridKeyPolicyMismatch);
    }
    let key = if requires_sealed(effective_pin) {
        Some(piv_data::ensure_sealing_key(yubikey)?)
    } else {
        None
    };
    let encoded = private_key_der(seed);
    data.set_hybrid_key(&encoded, key.as_deref())?;
    data.write(yubikey)
}

pub(crate) fn load_private_key(
    yubikey: &mut YubiKey,
    slot: SlotId,
    spki: SubjectPublicKeyInfoRef<'_>,
    recipient: &Recipient,
    pin_policy: Option<PinPolicy>,
) -> Result<DecapsulationKey<MlKem768>, Error> {
    let data = SlotData::read(yubikey, slot, &x25519_spki(spki)?)?;
    let sealed = data.is_sealed()?;
    if sealed != requires_sealed(pin_policy) {
        return Err(Error::HybridKeyPolicyMismatch);
    }
    let key = if sealed {
        Some(piv_data::sealing_key(yubikey)?)
    } else {
        None
    };
    let private = data.hybrid_key(key.as_deref())?;
    private_key(&private, recipient)
}
