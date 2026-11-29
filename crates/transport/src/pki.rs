//! Self-signed PKI for `veil keygen`: one CA, one server cert, N client certs.
//!
//! The device identity is the certificate's DNS SAN (and CN).

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use time::{Duration, OffsetDateTime};

use crate::error::TransportError;

/// A PEM certificate and its PEM private key.
pub struct PemPair {
    /// Certificate (PEM).
    pub cert_pem: String,
    /// PKCS#8 private key (PEM). Never log this.
    pub key_pem: String,
}

impl std::fmt::Debug for PemPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PemPair").finish_non_exhaustive()
    }
}

/// A certificate authority able to issue leaf certificates.
pub struct CertAuthority {
    issuer: Issuer<'static, KeyPair>,
    pem: PemPair,
}

impl std::fmt::Debug for CertAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertAuthority").finish_non_exhaustive()
    }
}

fn validity(params: &mut CertificateParams, days: i64) {
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(days);
}

impl CertAuthority {
    /// Generates a fresh CA valid for `days` days.
    ///
    /// # Errors
    /// Fails if key generation or signing fails.
    pub fn generate(common_name: &str, days: i64) -> Result<Self, TransportError> {
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        validity(&mut params, days);
        let key = KeyPair::generate()?;
        let cert = params.self_signed(&key)?;
        let pem = PemPair {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        };
        Ok(Self {
            issuer: Issuer::new(params, key),
            pem,
        })
    }

    /// Loads an existing CA (PEM certificate and PKCS#8 key) to issue more
    /// leaf certificates under it.
    ///
    /// # Errors
    /// Fails if either PEM cannot be parsed.
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, TransportError> {
        let key = KeyPair::from_pem(key_pem)?;
        let issuer = Issuer::from_ca_cert_pem(cert_pem, key)?;
        Ok(Self {
            issuer,
            pem: PemPair {
                cert_pem: cert_pem.to_owned(),
                key_pem: key_pem.to_owned(),
            },
        })
    }

    /// The CA's own certificate and key.
    #[must_use]
    pub fn pem(&self) -> &PemPair {
        &self.pem
    }

    /// Issues a server certificate valid for `name` (DNS SAN).
    ///
    /// # Errors
    /// Fails if `name` is not a valid SAN or signing fails.
    pub fn issue_server(&self, name: &str, days: i64) -> Result<PemPair, TransportError> {
        self.issue(name, ExtendedKeyUsagePurpose::ServerAuth, days)
    }

    /// Issues a client certificate whose identity is `device_id`.
    ///
    /// # Errors
    /// Fails if `device_id` is not a valid SAN or signing fails.
    pub fn issue_client(&self, device_id: &str, days: i64) -> Result<PemPair, TransportError> {
        self.issue(device_id, ExtendedKeyUsagePurpose::ClientAuth, days)
    }

    fn issue(
        &self,
        name: &str,
        eku: ExtendedKeyUsagePurpose,
        days: i64,
    ) -> Result<PemPair, TransportError> {
        let mut params = CertificateParams::new(vec![name.to_owned()])?;
        params.distinguished_name.push(DnType::CommonName, name);
        params.use_authority_key_identifier_extension = true;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![eku];
        validity(&mut params, days);
        let key = KeyPair::generate()?;
        let cert = params.signed_by(&key, &self.issuer)?;
        Ok(PemPair {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        })
    }
}

#[cfg(test)]
mod tests {
    use rustls_pki_types::CertificateDer;
    use rustls_pki_types::pem::PemObject;

    use super::CertAuthority;
    use crate::identity::device_id_from_cert;

    #[test]
    fn client_cert_carries_device_identity() {
        let ca = CertAuthority::generate("veil test ca", 1).unwrap();
        let leaf = ca.issue_client("laptop-01", 1).unwrap();
        let der = CertificateDer::from_pem_slice(leaf.cert_pem.as_bytes()).unwrap();
        assert_eq!(device_id_from_cert(&der).as_deref(), Some("laptop-01"));
        assert!(format!("{leaf:?}").find("PRIVATE").is_none());
    }

    #[test]
    fn reloaded_ca_issues_certs_that_chain_to_the_original() {
        use crate::tls::TlsMaterial;
        let ca = CertAuthority::generate("veil test ca", 1).unwrap();
        let again = CertAuthority::from_pem(&ca.pem().cert_pem, &ca.pem().key_pem).unwrap();
        let leaf = again.issue_client("macbook", 1).unwrap();
        // Same CA cert => a client cert from the reloaded CA must verify.
        TlsMaterial::from_pem(
            ca.pem().cert_pem.as_bytes(),
            leaf.cert_pem.as_bytes(),
            leaf.key_pem.as_bytes(),
        )
        .unwrap();
        assert!(CertAuthority::from_pem("junk", &ca.pem().key_pem).is_err());
    }
}
