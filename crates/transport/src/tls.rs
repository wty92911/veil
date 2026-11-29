//! Mutual-TLS configuration built from PEM material.

use std::path::Path;
use std::sync::Arc;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::RootCertStore;
use rustls::crypto::CryptoProvider;
use rustls::server::WebPkiClientVerifier;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use veil_proto::ALPN;
use veil_proto::config::TlsPaths;

use crate::error::TransportError;

/// CA, certificate chain and private key for one side of the connection.
pub struct TlsMaterial {
    ca: Vec<CertificateDer<'static>>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

impl std::fmt::Debug for TlsMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsMaterial")
            .field("ca_certs", &self.ca.len())
            .field("chain_len", &self.chain.len())
            .field("key", &"<redacted>")
            .finish()
    }
}

fn read(path: &Path) -> Result<Vec<u8>, TransportError> {
    std::fs::read(path).map_err(|source| TransportError::ReadFile {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(unix)]
fn check_key_permissions(path: &Path) -> Result<(), TransportError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).map_err(|source| TransportError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(TransportError::KeyPermissions(path.to_path_buf()));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_key_permissions(_path: &Path) -> Result<(), TransportError> {
    Ok(())
}

fn parse_certs(
    what: &'static str,
    pem: &[u8],
) -> Result<Vec<CertificateDer<'static>>, TransportError> {
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TransportError::Pem {
            what,
            detail: e.to_string(),
        })?;
    if certs.is_empty() {
        return Err(TransportError::Pem {
            what,
            detail: "no certificates found".into(),
        });
    }
    Ok(certs)
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

impl TlsMaterial {
    /// Loads PEM files, enforcing `0600`-style permissions on the key.
    ///
    /// # Errors
    /// Fails on unreadable files, loose key permissions or invalid PEM.
    pub fn load(paths: &TlsPaths) -> Result<Self, TransportError> {
        check_key_permissions(&paths.key)?;
        let ca = read(&paths.ca_cert)?;
        let cert = read(&paths.cert)?;
        let key = read(&paths.key)?;
        Self::from_pem(&ca, &cert, &key)
    }

    /// Builds material from in-memory PEM.
    ///
    /// # Errors
    /// Fails on invalid PEM.
    pub fn from_pem(
        ca_pem: &[u8],
        cert_pem: &[u8],
        key_pem: &[u8],
    ) -> Result<Self, TransportError> {
        let ca = parse_certs("ca certificate", ca_pem)?;
        let chain = parse_certs("certificate", cert_pem)?;
        let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| TransportError::Pem {
            what: "private key",
            detail: e.to_string(),
        })?;
        Ok(Self { ca, chain, key })
    }

    fn roots(&self) -> Result<Arc<RootCertStore>, TransportError> {
        let mut roots = RootCertStore::empty();
        for c in &self.ca {
            roots.add(c.clone())?;
        }
        Ok(Arc::new(roots))
    }

    /// QUIC server crypto requiring client certificates signed by our CA.
    pub(crate) fn server_crypto(&self) -> Result<Arc<QuicServerConfig>, TransportError> {
        let provider = provider();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(self.roots()?, provider.clone()).build()?;
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(verifier)
            .with_single_cert(self.chain.clone(), self.key.clone_key())?;
        cfg.alpn_protocols = vec![ALPN.to_vec()];
        let quic = QuicServerConfig::try_from(cfg).map_err(|_| no_quic_suite())?;
        Ok(Arc::new(quic))
    }

    /// QUIC client crypto presenting our certificate and trusting only our CA.
    pub(crate) fn client_crypto(&self) -> Result<Arc<QuicClientConfig>, TransportError> {
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(self.roots()?)
            .with_client_auth_cert(self.chain.clone(), self.key.clone_key())?;
        cfg.alpn_protocols = vec![ALPN.to_vec()];
        let quic = QuicClientConfig::try_from(cfg).map_err(|_| no_quic_suite())?;
        Ok(Arc::new(quic))
    }
}

fn no_quic_suite() -> TransportError {
    TransportError::Tls(rustls::Error::General(
        "no QUIC-compatible initial cipher suite".into(),
    ))
}
