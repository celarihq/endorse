//! A signing key held in a file: PEM (PKCS#8 or PKCS#1 key plus
//! certificates) or PFX/PKCS#12.

use der::{Decode, Encode};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePublicKey};
use rsa::signature::SignatureEncoding;
use rsa::signature::hazmat::PrehashSigner;
use x509_cert::Certificate;
use zeroize::Zeroizing;

use crate::{DigestAlgorithm, Error, KeyAlgorithm, KeySource, oids};

/// An RSA key from a file, with its certificate chain (signing certificate
/// first). The private key is zeroized when dropped.
pub struct FileKey {
    key: rsa::PrivateKey,
    chain: Vec<Certificate>,
}

impl std::fmt::Debug for FileKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileKey")
            .field("certificates", &self.chain.len())
            .finish_non_exhaustive()
    }
}

impl FileKey {
    /// Loads a key from PEM text and certificates from PEM text. Both may be
    /// the same text. Encrypted PEM keys aren't supported yet.
    pub fn from_pem(key_pem: &str, certs_pem: &str) -> Result<Self, Error> {
        let mut key = None;
        for block in pem_blocks(key_pem)? {
            let (label, der) = block;
            let parsed = match label.as_str() {
                "PRIVATE KEY" => rsa::PrivateKey::from_pkcs8_der(&der).map_err(|e| e.to_string()),
                "RSA PRIVATE KEY" => {
                    rsa::PrivateKey::from_pkcs1_der(&der).map_err(|e| e.to_string())
                }
                "ENCRYPTED PRIVATE KEY" => {
                    return Err(Error::Key(
                        "encrypted PEM keys aren't supported yet; use a PFX file".into(),
                    ));
                }
                "EC PRIVATE KEY" => {
                    return Err(Error::Key("EC keys aren't supported yet; only RSA".into()));
                }
                _ => continue,
            };
            if key.is_some() {
                return Err(Error::Key(
                    "the key file holds more than one private key".into(),
                ));
            }
            key = Some(parsed.map_err(|e| Error::Key(format!("reading the private key: {e}")))?);
        }
        let key = key.ok_or_else(|| Error::Key("no private key found in the key file".into()))?;

        let mut certs = Vec::new();
        for (label, der) in pem_blocks(certs_pem)? {
            if label == "CERTIFICATE" {
                certs.push(
                    Certificate::from_der(&der)
                        .map_err(|e| Error::Key(format!("reading a certificate: {e}")))?,
                );
            }
        }
        Self::new(key, certs)
    }

    /// Loads a PFX/PKCS#12 file. Modern (AES, PBKDF2) and legacy (3DES,
    /// RC2) encryption both work.
    pub fn from_pfx(data: &[u8], password: &str) -> Result<Self, Error> {
        let store = p12_keystore::KeyStore::from_pkcs12(
            data,
            password,
            p12_keystore::Pkcs12ImportPolicy::Strict,
        )
        .map_err(|e| Error::Key(format!("reading the PFX file (wrong password?): {e}")))?;
        let (_, chain) = store.private_key_chain().ok_or_else(|| {
            Error::Key("the PFX file has no private key with a certificate".into())
        })?;
        let key_der = Zeroizing::new(chain.key().as_der().to_vec());
        let key = rsa::PrivateKey::from_pkcs8_der(&key_der).map_err(|e| {
            Error::Key(format!(
                "the PFX file's key isn't an RSA key we can read: {e}"
            ))
        })?;
        let certs = chain
            .certs()
            .iter()
            .map(|c| {
                Certificate::from_der(c.as_der())
                    .map_err(|e| Error::Key(format!("reading a certificate: {e}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(key, certs)
    }

    /// Pairs a key with certificates: finds the certificate for the key,
    /// orders the chain up from it, drops roots, and checks it may sign code.
    pub fn new(key: rsa::PrivateKey, certs: Vec<Certificate>) -> Result<Self, Error> {
        let public = key
            .to_public_key()
            .to_public_key_der()
            .map_err(|e| Error::Key(format!("encoding the public key: {e}")))?;
        let spki = |c: &Certificate| c.tbs_certificate().subject_public_key_info().to_der().ok();
        let leaf_index = certs
            .iter()
            .position(|c| spki(c).as_deref() == Some(public.as_bytes()))
            .ok_or_else(|| Error::Key("none of the certificates matches the private key".into()))?;
        let chain = order_chain(certs, leaf_index);
        check_code_signing(&chain[0])?;
        Ok(Self { key, chain })
    }
}

impl KeySource for FileKey {
    fn certificates(&self) -> &[Certificate] {
        &self.chain
    }

    fn key_algorithm(&self) -> KeyAlgorithm {
        KeyAlgorithm::Rsa
    }

    fn sign_digest(&self, algorithm: DigestAlgorithm, digest: &[u8]) -> Result<Vec<u8>, Error> {
        if digest.len() != algorithm.output_len() {
            return Err(Error::DigestLength {
                expected: algorithm.output_len(),
                actual: digest.len(),
            });
        }
        let key = self.key.clone();
        let sig = match algorithm {
            DigestAlgorithm::Sha256 => SigningKey::<sha2::Sha256>::new(key).sign_prehash(digest),
            DigestAlgorithm::Sha384 => SigningKey::<sha2::Sha384>::new(key).sign_prehash(digest),
            DigestAlgorithm::Sha512 => SigningKey::<sha2::Sha512>::new(key).sign_prehash(digest),
        };
        sig.map(|s| s.to_vec())
            .map_err(|e| Error::Provider(format!("RSA signing failed: {e}")))
    }
}

/// A PEM block: its label and the DER it holds (zeroized when dropped).
type PemBlock = (String, Zeroizing<Vec<u8>>);

/// Splits PEM text into blocks, skipping text between them.
fn pem_blocks(text: &str) -> Result<Vec<PemBlock>, Error> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN ") {
        let after = &rest[start..];
        let label_end = after[11..]
            .find("-----")
            .ok_or_else(|| Error::Key("malformed PEM header".into()))?;
        let label = &after[11..11 + label_end];
        let end_marker = format!("-----END {label}-----");
        let end = after
            .find(&end_marker)
            .ok_or_else(|| Error::Key(format!("PEM block \"{label}\" has no end line")))?;
        let block = &after[..end + end_marker.len()];
        let (decoded_label, der) = der::pem::decode_vec(block.as_bytes())
            .map_err(|e| Error::Key(format!("malformed PEM block \"{label}\": {e}")))?;
        out.push((decoded_label.to_string(), Zeroizing::new(der)));
        rest = &after[end + end_marker.len()..];
    }
    Ok(out)
}

/// Puts the signing certificate first, then each issuer found among the
/// rest, stopping at a self-signed root (which is left out).
fn order_chain(mut certs: Vec<Certificate>, leaf_index: usize) -> Vec<Certificate> {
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
fn check_code_signing(cert: &Certificate) -> Result<(), Error> {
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

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

    fn read(name: &str) -> String {
        std::fs::read_to_string(format!("{FIXTURES}/{name}")).unwrap()
    }

    fn subject_cn(key: &FileKey, i: usize) -> String {
        key.certificates()[i]
            .tbs_certificate()
            .subject()
            .to_string()
    }

    #[test]
    fn pem_pkcs8_with_chain() {
        let key = FileKey::from_pem(&read("leaf.key"), &read("chain.pem")).unwrap();
        assert_eq!(key.certificates().len(), 2);
        assert!(subject_cn(&key, 0).contains("endorse Test Signer"));
        assert!(subject_cn(&key, 1).contains("Intermediate"));
    }

    #[test]
    fn pem_pkcs1_and_chain_out_of_order() {
        let certs = read("intermediate.pem") + &read("root.pem") + &read("leaf.pem");
        let key = FileKey::from_pem(&read("leaf-pkcs1.key"), &certs).unwrap();
        // Leaf first, then the intermediate; the root is dropped.
        assert_eq!(key.certificates().len(), 2);
        assert!(subject_cn(&key, 0).contains("endorse Test Signer"));
    }

    #[test]
    fn pfx_modern_and_legacy() {
        for name in ["leaf-aes.pfx", "leaf-3des.pfx"] {
            let data = std::fs::read(format!("{FIXTURES}/{name}")).unwrap();
            let key = FileKey::from_pfx(&data, "test-password").unwrap();
            assert_eq!(key.certificates().len(), 2, "{name}");
        }
    }

    #[test]
    fn pfx_wrong_password() {
        let data = std::fs::read(format!("{FIXTURES}/leaf-aes.pfx")).unwrap();
        assert!(matches!(
            FileKey::from_pfx(&data, "nope"),
            Err(Error::Key(_))
        ));
    }

    #[test]
    fn key_without_its_certificate() {
        let err = FileKey::from_pem(&read("leaf.key"), &read("intermediate.pem")).unwrap_err();
        assert!(err.to_string().contains("matches the private key"));
    }

    #[test]
    fn tls_certificate_is_refused() {
        let err = FileKey::from_pem(&read("tls.key"), &read("tls.pem")).unwrap_err();
        assert!(err.to_string().contains("isn't for code signing"), "{err}");
    }

    #[test]
    fn no_eku_means_any_use() {
        let root = Certificate::from_der(&pem_blocks(&read("root.pem")).unwrap()[0].1).unwrap();
        assert!(check_code_signing(&root).is_ok());
    }

    #[test]
    fn signs_and_verifies() {
        use crate::backend::{CryptoBackend, RustCrypto};
        let key = FileKey::from_pem(&read("leaf.key"), &read("leaf.pem")).unwrap();
        let digest = RustCrypto::digest(DigestAlgorithm::Sha256, b"hello");
        let sig = key
            .sign_digest(DigestAlgorithm::Sha256, digest.as_bytes())
            .unwrap();
        let spki = key.certificates()[0]
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .unwrap();
        RustCrypto::verify_rsa_pkcs1v15(&spki, DigestAlgorithm::Sha256, digest.as_bytes(), &sig)
            .unwrap();
        let other = RustCrypto::digest(DigestAlgorithm::Sha256, b"other");
        assert!(
            RustCrypto::verify_rsa_pkcs1v15(&spki, DigestAlgorithm::Sha256, other.as_bytes(), &sig)
                .is_err()
        );
    }

    #[test]
    fn wrong_digest_length() {
        let key = FileKey::from_pem(&read("leaf.key"), &read("leaf.pem")).unwrap();
        assert!(matches!(
            key.sign_digest(DigestAlgorithm::Sha256, &[0; 20]),
            Err(Error::DigestLength {
                expected: 32,
                actual: 20
            })
        ));
    }
}
