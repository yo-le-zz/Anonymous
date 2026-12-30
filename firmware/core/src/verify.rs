//! Protocole 3 : octets signés et vérification Ed25519 + ML-DSA-65.

use ed25519_dalek::{Signature, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};

pub const PUBLIC_LEN: usize = 32 + ml_dsa_65::PK_LEN;
pub const SIGNATURE_LEN: usize = 64 + ml_dsa_65::SIG_LEN;

/// Identique à `common/wire.py::encode_fields`.
pub fn encode_fields(fields: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for field in fields {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out
}

/// Les deux signatures doivent être valides.
pub fn verify(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if public.len() != PUBLIC_LEN || signature.len() != SIGNATURE_LEN {
        return false;
    }
    let (ed_public, dsa_public) = public.split_at(32);
    let (ed_signature, dsa_signature) = signature.split_at(64);
    let classical = || -> Option<()> {
        let key = VerifyingKey::from_bytes(ed_public.try_into().ok()?).ok()?;
        let signature = Signature::from_slice(ed_signature).ok()?;
        key.verify_strict(message, &signature).ok()
    };
    let quantum = || -> Option<bool> {
        let key = ml_dsa_65::PublicKey::try_from_bytes(dsa_public.try_into().ok()?).ok()?;
        Some(key.verify(message, dsa_signature.try_into().ok()?, &[]))
    };
    classical().is_some() && quantum() == Some(true)
}
