//! Extraction of the device identity from a peer certificate.

use rustls_pki_types::CertificateDer;
use veil_proto::is_valid_device_id;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

/// Returns the first DNS SAN of `cert` that is a valid device id, falling back
/// to the subject CN.
pub(crate) fn device_id_from_cert(cert: &CertificateDer<'_>) -> Option<String> {
    let (_, parsed) = X509Certificate::from_der(cert.as_ref()).ok()?;
    if let Ok(Some(san)) = parsed.subject_alternative_name() {
        for name in &san.value.general_names {
            if let GeneralName::DNSName(dns) = name
                && is_valid_device_id(dns)
            {
                return Some((*dns).to_owned());
            }
        }
    }
    let cn = parsed.subject().iter_common_name().next()?;
    let cn = cn.as_str().ok()?;
    is_valid_device_id(cn).then(|| cn.to_owned())
}
