//! Primitives hybrides : X25519 + ML-KEM-768 (FIPS 203) et
//! Ed25519 + ML-DSA-65 (FIPS 204). Casser l'une des deux ne suffit pas.

use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::digest;
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use aws_lc_rs::signature::{
    self, Ed25519KeyPair, KeyPair, PqdsaKeyPair, ML_DSA_65, ML_DSA_65_SIGNING,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::Zeroizing;

use crate::symmetric::{hkdf_key, SecretKey};

const X25519_LEN: usize = 32;
const MLKEM_PUBLIC_LEN: usize = 1184;
const MLKEM_CIPHERTEXT_LEN: usize = 1088;
const ED_PUBLIC_LEN: usize = 32;
const ED_SIGNATURE_LEN: usize = 64;
const MLDSA_PUBLIC_LEN: usize = 1952;
const MLDSA_SIGNATURE_LEN: usize = 3309;

pub const KEM_PUBLIC_LEN: usize = X25519_LEN + MLKEM_PUBLIC_LEN;
pub const KEM_CIPHERTEXT_LEN: usize = X25519_LEN + MLKEM_CIPHERTEXT_LEN;
pub const SIGN_PUBLIC_LEN: usize = ED_PUBLIC_LEN + MLDSA_PUBLIC_LEN;
pub const SIGNATURE_LEN: usize = ED_SIGNATURE_LEN + MLDSA_SIGNATURE_LEN;

fn error(message: &'static str) -> PyErr {
    PyValueError::new_err(message)
}

fn x25519_agree(private: &PrivateKey, peer: &[u8]) -> PyResult<Zeroizing<Vec<u8>>> {
    agreement::agree(
        private,
        UnparsedPublicKey::new(&X25519, peer),
        error("clé publique X25519 invalide"),
        |shared| Ok(Zeroizing::new(shared.to_vec())),
    )
}

/// Lie le secret final à toute la transcription de l'échange.
fn combine(
    classical: &[u8],
    quantum: &[u8],
    public: &[u8],
    ciphertext: &[u8],
    context: &[u8],
) -> PyResult<SecretKey> {
    let ikm = Zeroizing::new([classical, quantum].concat());
    let mut transcript = digest::Context::new(&digest::SHA384);
    transcript.update(public);
    transcript.update(ciphertext);
    let info = [
        b"anonymous/v2/hybrid-kem".as_slice(),
        transcript.finish().as_ref(),
    ]
    .concat();
    hkdf_key(&ikm, context, &info)
}

#[pyclass(frozen, module = "anonymous._core")]
pub struct KemKeyPair {
    classical: PrivateKey,
    quantum: DecapsulationKey,
    public: Vec<u8>,
}

#[pymethods]
impl KemKeyPair {
    #[new]
    fn new() -> PyResult<Self> {
        let failed = |_| error("génération de clé impossible");
        let classical = PrivateKey::generate(&X25519).map_err(failed)?;
        let quantum = DecapsulationKey::generate(&ML_KEM_768).map_err(failed)?;
        let mut public = classical
            .compute_public_key()
            .map_err(failed)?
            .as_ref()
            .to_vec();
        let encapsulation = quantum.encapsulation_key().map_err(failed)?;
        public.extend_from_slice(encapsulation.key_bytes().map_err(failed)?.as_ref());
        Ok(Self {
            classical,
            quantum,
            public,
        })
    }

    fn public_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.public)
    }

    fn decapsulate(&self, ciphertext: &[u8], context: &[u8]) -> PyResult<SecretKey> {
        if ciphertext.len() != KEM_CIPHERTEXT_LEN {
            return Err(error("chiffré d'échange de taille invalide"));
        }
        let (peer, encapsulated) = ciphertext.split_at(X25519_LEN);
        let classical = x25519_agree(&self.classical, peer)?;
        let quantum = self
            .quantum
            .decapsulate(Ciphertext::from(encapsulated))
            .map_err(|_| error("décapsulation impossible"))?;
        combine(
            &classical,
            quantum.as_ref(),
            &self.public,
            ciphertext,
            context,
        )
    }
}

/// Retourne `(chiffré à renvoyer, secret partagé)`.
#[pyfunction]
pub fn hybrid_encapsulate<'py>(
    py: Python<'py>,
    peer_public: &[u8],
    context: &[u8],
) -> PyResult<(Bound<'py, PyBytes>, SecretKey)> {
    if peer_public.len() != KEM_PUBLIC_LEN {
        return Err(error("clé publique d'échange de taille invalide"));
    }
    let (peer_classical, peer_quantum) = peer_public.split_at(X25519_LEN);
    let failed = |_| error("échange impossible");

    let private = PrivateKey::generate(&X25519).map_err(failed)?;
    let classical = x25519_agree(&private, peer_classical)?;
    let mut ciphertext = private
        .compute_public_key()
        .map_err(failed)?
        .as_ref()
        .to_vec();

    let (encapsulated, quantum) = EncapsulationKey::new(&ML_KEM_768, peer_quantum)
        .map_err(|_| error("clé publique ML-KEM invalide"))?
        .encapsulate()
        .map_err(failed)?;
    ciphertext.extend_from_slice(encapsulated.as_ref());

    let secret = combine(
        &classical,
        quantum.as_ref(),
        peer_public,
        &ciphertext,
        context,
    )?;
    Ok((PyBytes::new(py, &ciphertext), secret))
}

#[pyclass(frozen, module = "anonymous._core")]
pub struct SigningKeyPair {
    classical: Ed25519KeyPair,
    quantum: PqdsaKeyPair,
}

#[pymethods]
impl SigningKeyPair {
    #[new]
    fn new() -> PyResult<Self> {
        Ok(Self {
            classical: Ed25519KeyPair::generate()
                .map_err(|_| error("génération de clé impossible"))?,
            quantum: PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
                .map_err(|_| error("génération de clé impossible"))?,
        })
    }

    fn public_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        let public = [
            self.classical.public_key().as_ref(),
            self.quantum.public_key().as_ref(),
        ]
        .concat();
        PyBytes::new(py, &public)
    }

    fn sign<'py>(&self, py: Python<'py>, message: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let mut out = vec![0u8; SIGNATURE_LEN];
        let (classical, quantum) = out.split_at_mut(ED_SIGNATURE_LEN);
        classical.copy_from_slice(self.classical.sign(message).as_ref());
        let written = self
            .quantum
            .sign(message, quantum)
            .map_err(|_| error("signature impossible"))?;
        if written != MLDSA_SIGNATURE_LEN {
            return Err(error("signature impossible"));
        }
        Ok(PyBytes::new(py, &out))
    }
}

/// Les deux signatures doivent être valides.
#[pyfunction]
pub fn verify_signature(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if public.len() != SIGN_PUBLIC_LEN || signature.len() != SIGNATURE_LEN {
        return false;
    }
    let (ed_public, dsa_public) = public.split_at(ED_PUBLIC_LEN);
    let (ed_signature, dsa_signature) = signature.split_at(ED_SIGNATURE_LEN);
    let classical = signature::UnparsedPublicKey::new(&signature::ED25519, ed_public)
        .verify(message, ed_signature)
        .is_ok();
    let quantum = signature::UnparsedPublicKey::new(&ML_DSA_65, dsa_public)
        .verify(message, dsa_signature)
        .is_ok();
    classical && quantum
}
