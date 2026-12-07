//! Ordering the signing certificate's chain. Shared by every key source.

use x509_cert::Certificate;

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
