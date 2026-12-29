//! Clés symétriques : AEAD, HKDF-SHA384 et Argon2id.

use argon2::{Algorithm, Argon2, Params, Version};
use aws_lc_rs::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::{constant_time, digest, hkdf, rand};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::secret::{LockedKey, KEY_LEN};

const ARGON_MEMORY_KIB: u32 = 64 * 1024;
const ARGON_PASSES: u32 = 3;

struct OutputLen;

impl hkdf::KeyType for OutputLen {
    fn len(&self) -> usize {
        KEY_LEN
    }
}

fn error(message: &'static str) -> PyErr {
    PyValueError::new_err(message)
}

pub fn hkdf_key(ikm: &[u8], salt: &[u8], info: &[u8]) -> PyResult<SecretKey> {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA384, salt).extract(ikm);
    let info = [info];
    let okm = prk
        .expand(&info, OutputLen)
        .map_err(|_| error("dérivation impossible"))?;
    let mut status = Ok(());
    let key = LockedKey::new(|out| status = okm.fill(out));
    status.map_err(|_| error("dérivation impossible"))?;
    Ok(SecretKey { key })
}

/// Clé symétrique opaque de 256 bits.
#[pyclass(frozen, module = "anonymous._core")]
pub struct SecretKey {
    key: LockedKey,
}

impl SecretKey {
    fn cipher(&self, algorithm: &str) -> PyResult<LessSafeKey> {
        let algorithm = match algorithm {
            "AES-256-GCM" => &aead::AES_256_GCM,
            "ChaCha20-Poly1305" => &aead::CHACHA20_POLY1305,
            _ => return Err(error("algorithme inconnu")),
        };
        UnboundKey::new(algorithm, self.key.bytes())
            .map(LessSafeKey::new)
            .map_err(|_| error("clé invalide"))
    }

    fn seal_raw<'py>(
        &self,
        py: Python<'py>,
        algorithm: &str,
        nonce: [u8; aead::NONCE_LEN],
        plaintext: &[u8],
        aad: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let mut buffer = plaintext.to_vec();
        self.cipher(algorithm)?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut buffer,
            )
            .map_err(|_| error("chiffrement impossible"))?;
        Ok(PyBytes::new(py, &buffer))
    }
}

#[pymethods]
impl SecretKey {
    #[staticmethod]
    fn generate() -> PyResult<Self> {
        let mut status = Ok(());
        let key = LockedKey::new(|out| status = rand::fill(out));
        status.map_err(|_| error("générateur aléatoire indisponible"))?;
        Ok(Self { key })
    }

    #[staticmethod]
    fn from_bytes(data: &[u8]) -> PyResult<Self> {
        if data.len() != KEY_LEN {
            return Err(error("une clé fait 32 octets"));
        }
        Ok(Self {
            key: LockedKey::new(|out| out.copy_from_slice(data)),
        })
    }

    /// Copie la clé vers Python. Réservé à la persistance des invitations.
    fn export<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.key.bytes())
    }

    fn derive(&self, salt: &[u8], info: &[u8]) -> PyResult<Self> {
        hkdf_key(self.key.bytes(), salt, info)
    }

    /// Chiffre avec un nonce aléatoire ; retourne `(nonce, ciphertext)`.
    fn seal<'py>(
        &self,
        py: Python<'py>,
        algorithm: &str,
        plaintext: &[u8],
        aad: &[u8],
    ) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
        let mut nonce = [0u8; aead::NONCE_LEN];
        rand::fill(&mut nonce).map_err(|_| error("générateur aléatoire indisponible"))?;
        let ciphertext = self.seal_raw(py, algorithm, nonce, plaintext, aad)?;
        Ok((PyBytes::new(py, &nonce), ciphertext))
    }

    /// Nonce fourni par l'appelant : uniquement pour les blocs de fichiers,
    /// dont la clé est propre à un seul fichier.
    fn seal_with_nonce<'py>(
        &self,
        py: Python<'py>,
        algorithm: &str,
        nonce: &[u8],
        plaintext: &[u8],
        aad: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let nonce = nonce.try_into().map_err(|_| error("nonce invalide"))?;
        self.seal_raw(py, algorithm, nonce, plaintext, aad)
    }

    fn open<'py>(
        &self,
        py: Python<'py>,
        algorithm: &str,
        nonce: &[u8],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| error("nonce invalide"))?;
        let mut buffer = ciphertext.to_vec();
        let plaintext = self
            .cipher(algorithm)?
            .open_in_place(nonce, Aad::from(aad), &mut buffer)
            .map_err(|_| error("authentification échouée"))?;
        let result = PyBytes::new(py, plaintext);
        zeroize::Zeroize::zeroize(&mut buffer);
        Ok(result)
    }

    fn fingerprint(&self, context: &[u8]) -> String {
        let mut hasher = digest::Context::new(&digest::SHA384);
        hasher.update(context);
        hasher.update(self.key.bytes());
        hasher.finish().as_ref()[..16]
            .chunks(2)
            .map(|pair| format!("{:02x}{:02x}", pair[0], pair[1]))
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[getter]
    fn memory_locked(&self) -> bool {
        self.key.is_locked()
    }

    fn __eq__(&self, other: &Self) -> bool {
        constant_time::verify_slices_are_equal(self.key.bytes(), other.key.bytes()).is_ok()
    }

    fn __repr__(&self) -> &'static str {
        "SecretKey(<masquée>)"
    }
}

/// Argon2id (64 Mio, 3 passes) : ralentit la recherche d'un mot de passe.
#[pyfunction]
pub fn derive_password_key(py: Python<'_>, password: &[u8], salt: &[u8]) -> PyResult<SecretKey> {
    let password = zeroize::Zeroizing::new(password.to_vec());
    let salt = salt.to_vec();
    py.detach(move || {
        let params = Params::new(ARGON_MEMORY_KIB, ARGON_PASSES, 1, Some(KEY_LEN))
            .map_err(|_| error("paramètres Argon2 invalides"))?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut status = Ok(());
        let key = LockedKey::new(|out| status = argon.hash_password_into(&password, &salt, out));
        status.map_err(|_| error("dérivation Argon2 impossible"))?;
        Ok(SecretKey { key })
    })
}
