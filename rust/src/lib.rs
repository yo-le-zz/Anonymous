//! Noyau cryptographique d'Anonymous. Les secrets restent côté Rust ;
//! Python ne manipule que des objets opaques.

mod harden;
mod mls;
mod pq;
mod secret;
mod symmetric;

use pyo3::prelude::*;

#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<mls::MlsMember>()?;
    m.add_class::<symmetric::SecretKey>()?;
    m.add_class::<pq::KemKeyPair>()?;
    m.add_class::<pq::SigningKeyPair>()?;
    m.add_function(wrap_pyfunction!(symmetric::derive_password_key, m)?)?;
    m.add_function(wrap_pyfunction!(pq::hybrid_encapsulate, m)?)?;
    m.add_function(wrap_pyfunction!(pq::verify_signature, m)?)?;
    m.add_function(wrap_pyfunction!(harden::harden_process, m)?)?;
    m.add("KEM_PUBLIC_LEN", pq::KEM_PUBLIC_LEN)?;
    m.add("KEM_CIPHERTEXT_LEN", pq::KEM_CIPHERTEXT_LEN)?;
    m.add("SIGN_PUBLIC_LEN", pq::SIGN_PUBLIC_LEN)?;
    m.add("SIGNATURE_LEN", pq::SIGNATURE_LEN)?;
    Ok(())
}
