//! Groupe MLS (RFC 9420) : confidentialité persistante et guérison après
//! compromission. Échange de clés hybride ML-KEM-768 + X25519.
//!
//! Tout l'état reste en mémoire : un membre qui se reconnecte rejoint le
//! groupe par un « commit externe », sans aide d'un autre membre.

use mls_rs::client_builder::{BaseConfig, WithCryptoProvider, WithIdentityProvider};
use mls_rs::identity::basic::{BasicCredential, BasicIdentityProvider};
use mls_rs::identity::SigningIdentity;
use mls_rs::mls_rs_codec::MlsDecode;
use mls_rs::{
    group::ReceivedMessage, CipherSuite, CipherSuiteProvider, Client, CryptoProvider,
    ExtensionList, Group, MlsMessage,
};
use mls_rs_crypto_awslc::AwsLcCryptoProvider;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

const SUITE: CipherSuite = CipherSuite::ML_KEM_768_X25519;

type Config = WithIdentityProvider<
    BasicIdentityProvider,
    WithCryptoProvider<AwsLcCryptoProvider, BaseConfig>,
>;

fn error(context: impl std::fmt::Display) -> PyErr {
    PyValueError::new_err(format!("MLS : {context}"))
}

fn client(name: &[u8]) -> PyResult<Client<Config>> {
    let provider = AwsLcCryptoProvider::new();
    let suite = provider
        .cipher_suite_provider(SUITE)
        .ok_or_else(|| error("suite post-quantique indisponible"))?;
    let (secret, public) = suite
        .signature_key_generate()
        .map_err(|e| error(format!("{e:?}")))?;
    let identity = SigningIdentity::new(
        BasicCredential::new(name.to_vec()).into_credential(),
        public,
    );
    Ok(Client::builder()
        .crypto_provider(provider)
        .identity_provider(BasicIdentityProvider::new())
        .signing_identity(identity, secret, SUITE)
        .build())
}

fn encode<'py>(py: Python<'py>, message: &MlsMessage) -> PyResult<Bound<'py, PyBytes>> {
    Ok(PyBytes::new(py, &message.to_bytes().map_err(error)?))
}

#[pyclass(module = "anonymous._core")]
pub struct MlsMember {
    client: Client<Config>,
    group: Option<Group<Config>>,
}

impl MlsMember {
    fn group(&mut self) -> PyResult<&mut Group<Config>> {
        self.group
            .as_mut()
            .ok_or_else(|| error("pas encore membre du groupe"))
    }

    fn info<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let message = self
            .group()?
            .group_info_message_allowing_ext_commit(true)
            .map_err(error)?;
        encode(py, &message)
    }
}

#[pymethods]
impl MlsMember {
    #[new]
    fn new(name: &[u8]) -> PyResult<Self> {
        Ok(Self {
            client: client(name)?,
            group: None,
        })
    }

    /// Fonde un groupe ; retourne son `GroupInfo`, à publier.
    fn create<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let group = self
            .client
            .create_group(ExtensionList::new(), ExtensionList::new(), None)
            .map_err(error)?;
        self.group = Some(group);
        self.info(py)
    }

    /// Rejoint par commit externe ; retourne `(commit, nouveau GroupInfo)`.
    #[allow(clippy::type_complexity)]
    fn join<'py>(
        &mut self,
        py: Python<'py>,
        group_info: &[u8],
    ) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
        let info = MlsMessage::mls_decode(&mut &*group_info).map_err(error)?;
        let (group, commit) = self
            .client
            .external_commit_builder()
            .map_err(error)?
            .build(info)
            .map_err(error)?;
        self.group = Some(group);
        let commit = encode(py, &commit)?;
        Ok((commit, self.info(py)?))
    }

    /// Prépare un renouvellement de clés, en attente d'acceptation par le serveur.
    fn update<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let output = self.group()?.commit(Vec::new()).map_err(error)?;
        encode(py, &output.commit_message)
    }

    /// Le serveur a accepté : applique et retourne le nouveau `GroupInfo`.
    fn confirm<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        self.group()?.apply_pending_commit().map_err(error)?;
        self.info(py)
    }

    fn abort(&mut self) -> PyResult<()> {
        self.group()?.clear_pending_commit();
        Ok(())
    }

    fn encrypt<'py>(&mut self, py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let message = self
            .group()?
            .encrypt_application_message(data, Vec::new())
            .map_err(error)?;
        encode(py, &message)
    }

    /// Données d'un message applicatif, ou `None` pour un commit appliqué.
    fn process<'py>(
        &mut self,
        py: Python<'py>,
        message: &[u8],
    ) -> PyResult<Option<Bound<'py, PyBytes>>> {
        let message = MlsMessage::mls_decode(&mut &*message).map_err(error)?;
        Ok(
            match self
                .group()?
                .process_incoming_message(message)
                .map_err(error)?
            {
                ReceivedMessage::ApplicationMessage(data) => Some(PyBytes::new(py, data.data())),
                _ => None,
            },
        )
    }

    /// Époque d'un message chiffré, sans le déchiffrer.
    #[staticmethod]
    fn message_epoch(message: &[u8]) -> Option<u64> {
        MlsMessage::mls_decode(&mut &*message).ok()?.epoch()
    }

    #[getter]
    fn epoch(&mut self) -> PyResult<u64> {
        Ok(self.group()?.current_epoch())
    }

    #[getter]
    fn members(&mut self) -> PyResult<usize> {
        Ok(self.group()?.roster().members_iter().count())
    }

    /// Identique chez tous les membres d'une même époque.
    fn fingerprint(&mut self) -> PyResult<String> {
        let secret = self.group()?.epoch_authenticator().map_err(error)?;
        Ok(secret.as_bytes()[..16]
            .chunks(2)
            .map(|pair| format!("{:02x}{:02x}", pair[0], pair[1]))
            .collect::<Vec<_>>()
            .join(" "))
    }
}
