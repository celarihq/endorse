//! The signing certificate's chain: ordering, and whether the certificate
//! may sign code. Shared by every key source.

use der::Decode;
use x509_cert::Certificate;

use crate::{Error, oids};

/// Puts the signing certificate first, then each issuer found among the
/// rest, stopping at a self-signed root (which is left out).
pub(crate) fn order_chain(mut certs: Vec<Certificate>, leaf_index: usize) -> Vec<Certificate> {
    let leaf = certs.swap_remove(leaf_index);
    let mut chain = vec![leaf];
    loop {
        let current = chain
            .last()
            .expect("chain starts with the leaf")
            .tbs_certificate();
        if current.issuer() == current.subject() {
            break;
        }
        let Some(i) = certs
            .iter()
            .position(|c| c.tbs_certificate().subject() == current.issuer())
        else {
            break;
        };
        let issuer = certs.swap_remove(i);
        if issuer.tbs_certificate().issuer() == issuer.tbs_certificate().subject() {
            break; // root
        }
        chain.push(issuer);
    }
    chain
}

/// Refuses certificates whose Extended Key Usage leaves out code signing.
/// (No EKU at all means any use, as Windows treats it.)
pub(crate) fn check_code_signing(cert: &Certificate) -> Result<(), Error> {
    let Some(exts) = cert.tbs_certificate().extensions() else {
        return Ok(());
    };
    let Some(eku) = exts.iter().find(|e| e.extn_id == oids::EKU) else {
        return Ok(());
    };
    let usages = Vec::<der::asn1::ObjectIdentifier>::from_der(eku.extn_value.as_bytes())
        .map_err(|e| Error::Key(format!("reading the certificate's key usage: {e}")))?;
    if usages
        .iter()
        .any(|u| *u == oids::EKU_CODE_SIGNING || *u == oids::EKU_ANY)
    {
        Ok(())
    } else {
        Err(Error::Key(
            "the certificate isn't for code signing (its Extended Key Usage leaves it out)".into(),
        ))
    }
}
