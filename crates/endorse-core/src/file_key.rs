//! A signing key held in a file: PEM (PKCS#8, PKCS#1 or SEC1 key plus
//! certificates) or PFX/PKCS#12. RSA, P-256 or P-384.

use der::{Decode, Encode};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePublicKey};
use rsa::signature::SignatureEncoding;
use rsa::signature::hazmat::PrehashSigner;
use x509_cert::Certificate;
use zeroize::Zeroizing;

use crate::backend::{CryptoBackend, RustCrypto};
use crate::{DigestAlgorithm, Error, KeyAlgorithm, KeySource, Scheme, asn1, oids};

/// The private key. Each type zeroizes itself when dropped.
enum PrivateKey {
    Rsa(rsa::PrivateKey),
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
}

impl PrivateKey {
    /// From PKCS#8 DER, whichever algorithm it holds.
    fn from_pkcs8(der: &[u8]) -> Result<Self, String> {
        match pkcs8_algorithm(der) {
            Some(KeyAlgorithm::Rsa) => rsa::PrivateKey::from_pkcs8_der(der)
                .map(Self::Rsa)
                .map_err(|e| e.to_string()),
            Some(KeyAlgorithm::EcP256) => p256::ecdsa::SigningKey::from_pkcs8_der(der)
                .map(Self::P256)
                .map_err(|e| e.to_string()),
            Some(KeyAlgorithm::EcP384) => p384::ecdsa::SigningKey::from_pkcs8_der(der)
                .map(Self::P384)
                .map_err(|e| e.to_string()),
            _ => Err("not an RSA, P-256 or P-384 key".into()),
        }
    }

    /// From SEC1 DER ("EC PRIVATE KEY"), trying each supported curve.
    fn from_sec1(der: &[u8]) -> Result<Self, String> {
        if let Ok(k) = p256::SecretKey::from_sec1_der(der) {
            return Ok(Self::P256(k.into()));
        }
        if let Ok(k) = p384::SecretKey::from_sec1_der(der) {
            return Ok(Self::P384(k.into()));
        }
        Err("not a P-256 or P-384 key".into())
    }

    fn algorithm(&self) -> KeyAlgorithm {
        match self {
            Self::Rsa(_) => KeyAlgorithm::Rsa,
            Self::P256(_) => KeyAlgorithm::EcP256,
            Self::P384(_) => KeyAlgorithm::EcP384,
        }
    }

    fn public_key_der(&self) -> Result<Vec<u8>, String> {
        let der = match self {
            Self::Rsa(k) => k.to_public_key().to_public_key_der(),
            Self::P256(k) => k.verifying_key().to_public_key_der(),
            Self::P384(k) => k.verifying_key().to_public_key_der(),
        };
        der.map(|d| d.as_bytes().to_vec())
            .map_err(|e| e.to_string())
    }
}

/// The algorithm in a PKCS#8 PrivateKeyInfo, read without decoding the key.
fn pkcs8_algorithm(der: &[u8]) -> Option<KeyAlgorithm> {
    let top = asn1::read_single(der).ok()?;
    let mut r = asn1::Reader::new(top.content);
    r.expect(asn1::INTEGER, "").ok()?;
    let alg = r.expect(asn1::SEQUENCE, "").ok()?;
    let mut a = asn1::Reader::new(alg.content);
    let id = asn1::parse_oid(a.expect(asn1::OID, "").ok()?.content).ok()?;
    if id == oids::RSA_ENCRYPTION {
        return Some(KeyAlgorithm::Rsa);
    }
    if id != oids::EC_PUBLIC_KEY {
        return None;
    }
    KeyAlgorithm::of_curve(asn1::parse_oid(a.expect(asn1::OID, "").ok()?.content).ok()?)
}

/// A key from a file, with its certificate chain (signing certificate
/// first), which is empty when the file gave no certificates. The private
/// key is zeroized when dropped.
pub struct FileKey {
    key: PrivateKey,
    /// The DER SubjectPublicKeyInfo.
    public: Vec<u8>,
    chain: Vec<Certificate>,
}

impl std::fmt::Debug for FileKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileKey")
            .field("algorithm", &self.key.algorithm())
            .field("certificates", &self.chain.len())
            .finish_non_exhaustive()
    }
}

impl FileKey {
    /// Loads a key from PEM text and certificates from PEM text. Both may be
    /// the same text. With no certificates at all, the key loads bare, with
    /// an empty chain. An encrypted key needs [`FileKey::from_pem_with_password`].
    pub fn from_pem(key_pem: &str, certs_pem: &str) -> Result<Self, Error> {
        Self::from_pem_with_password(key_pem, certs_pem, None)
    }

    /// As [`FileKey::from_pem`], with the password of an encrypted PKCS#8
    /// key ("ENCRYPTED PRIVATE KEY": PBES2 with PBKDF2 or scrypt, and AES
    /// or 3DES). The password is ignored for an unencrypted key.
    pub fn from_pem_with_password(
        key_pem: &str,
        certs_pem: &str,
        password: Option<&str>,
    ) -> Result<Self, Error> {
        let mut key = None;
        for (label, der) in pem_blocks(key_pem)? {
            let parsed = match label.as_str() {
                "PRIVATE KEY" => PrivateKey::from_pkcs8(&der),
                "RSA PRIVATE KEY" => rsa::PrivateKey::from_pkcs1_der(&der)
                    .map(PrivateKey::Rsa)
                    .map_err(|e| e.to_string()),
                "EC PRIVATE KEY" => PrivateKey::from_sec1(&der),
                "ENCRYPTED PRIVATE KEY" => {
                    let password = password.ok_or_else(|| {
                        Error::Key("the private key is encrypted; give its password".into())
                    })?;
                    decrypt_pkcs8(&der, password).and_then(|d| PrivateKey::from_pkcs8(&d))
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
        Self::with_certificates(key, certs)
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
        let key = PrivateKey::from_pkcs8(&key_der)
            .map_err(|e| Error::Key(format!("the PFX file's key: {e}")))?;
        let certs = chain
            .certs()
            .iter()
            .map(|c| {
                Certificate::from_der(c.as_der())
                    .map_err(|e| Error::Key(format!("reading a certificate: {e}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::with_certificates(key, certs)
    }

    /// Pairs a key with certificates: finds the certificate for the key,
    /// orders the chain up from it and drops roots. With no certificates at
    /// all, the key stands alone with an empty chain.
    fn with_certificates(key: PrivateKey, certs: Vec<Certificate>) -> Result<Self, Error> {
        let public = key
            .public_key_der()
            .map_err(|e| Error::Key(format!("encoding the public key: {e}")))?;
        if certs.is_empty() {
            return Ok(Self {
                key,
                public,
                chain: Vec::new(),
            });
        }
        let spki = |c: &Certificate| c.tbs_certificate().subject_public_key_info().to_der().ok();
        let leaf_index = certs
            .iter()
            .position(|c| spki(c).as_deref() == Some(public.as_slice()))
            .ok_or_else(|| Error::Key("none of the certificates matches the private key".into()))?;
        let chain = crate::chain::order_chain(certs, leaf_index);
        Ok(Self { key, public, chain })
    }
}

impl KeySource for FileKey {
    fn public_key(&self) -> &[u8] {
        &self.public
    }

    fn key_algorithm(&self) -> KeyAlgorithm {
        self.key.algorithm()
    }

    fn certificates(&self) -> &[Certificate] {
        &self.chain
    }

    fn sign(&self, scheme: Scheme, message: &[u8]) -> Result<Vec<u8>, Error> {
        let algorithm = self.key.algorithm();
        if !scheme.fits(algorithm) {
            return Err(scheme.unfit(algorithm));
        }
        // Every scheme that fits these keys hashes the message first.
        let Some(digest_algorithm) = scheme.digest() else {
            return Err(scheme.unfit(algorithm));
        };
        let digest = RustCrypto::digest(digest_algorithm, message);
        let digest = digest.as_bytes();
        let failed = |e: rsa::signature::Error| Error::Provider(format!("signing failed: {e}"));
        match &self.key {
            PrivateKey::Rsa(key) => {
                use rsa::pkcs1v15::SigningKey;
                let key = key.clone();
                let sig = match digest_algorithm {
                    DigestAlgorithm::Sha256 => {
                        SigningKey::<sha2::Sha256>::new(key).sign_prehash(digest)
                    }
                    DigestAlgorithm::Sha384 => {
                        SigningKey::<sha2::Sha384>::new(key).sign_prehash(digest)
                    }
                    DigestAlgorithm::Sha512 => {
                        SigningKey::<sha2::Sha512>::new(key).sign_prehash(digest)
                    }
                };
                sig.map(|s| s.to_vec()).map_err(failed)
            }
            // ECDSA with RFC 6979 nonces, DER-encoded as CMS requires.
            PrivateKey::P256(key) => {
                let sig: p256::ecdsa::Signature = key.sign_prehash(digest).map_err(failed)?;
                Ok(sig.to_der().to_vec())
            }
            PrivateKey::P384(key) => {
                let sig: p384::ecdsa::Signature = key.sign_prehash(digest).map_err(failed)?;
                Ok(sig.to_der().to_vec())
            }
        }
    }
}

/// A PEM block: its label and the DER it holds (zeroized when dropped).
type PemBlock = (String, Zeroizing<Vec<u8>>);

/// Splits PEM text into blocks, skipping text between them.
/// Decrypts an EncryptedPrivateKeyInfo into PKCS#8 DER, zeroized on drop.
fn decrypt_pkcs8(der: &[u8], password: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let info = pkcs8::EncryptedPrivateKeyInfoRef::try_from(der)
        .map_err(|e| format!("reading the encrypted key: {e}"))?;
    let doc = info.decrypt(password).map_err(|e| match e {
        // A wrong password shows up as bad padding, or as a decrypted key
        // that isn't valid DER.
        pkcs8::Error::EncryptedPrivateKey(pkcs8::pkcs5::Error::DecryptFailed)
        | pkcs8::Error::Asn1(_) => "the key's password is wrong".to_string(),
        pkcs8::Error::EncryptedPrivateKey(
            pkcs8::pkcs5::Error::UnsupportedAlgorithm { .. }
            | pkcs8::pkcs5::Error::NoPbes1CryptSupport,
        ) => "the key's encryption isn't supported (use PBES2 with AES or 3DES, as \
              `openssl pkcs8 -topk8` writes)"
            .to_string(),
        other => format!("decrypting the key: {other}"),
    })?;
    Ok(Zeroizing::new(doc.as_bytes().to_vec()))
}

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
        if block.contains("Proc-Type:") {
            return Err(Error::Key(
                "the key uses OpenSSL's old PEM encryption, which isn't supported; convert it \
                 with `openssl pkcs8 -topk8 -in old.key -out new.key`"
                    .into(),
            ));
        }
        let (decoded_label, der) = der::pem::decode_vec(block.as_bytes())
            .map_err(|e| Error::Key(format!("malformed PEM block \"{label}\": {e}")))?;
        out.push((decoded_label.to_string(), Zeroizing::new(der)));
        rest = &after[end + end_marker.len()..];
    }
    Ok(out)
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
    fn encrypted_pem_keys() {
        for (name, certs, algorithm) in [
            ("leaf-aes.key", "chain.pem", KeyAlgorithm::Rsa),
            ("leaf-3des.key", "chain.pem", KeyAlgorithm::Rsa),
            ("ec256-scrypt.key", "ec256.pem", KeyAlgorithm::EcP256),
        ] {
            let key =
                FileKey::from_pem_with_password(&read(name), &read(certs), Some("test-password"))
                    .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(key.key_algorithm(), algorithm, "{name}");

            let err = FileKey::from_pem(&read(name), &read(certs)).unwrap_err();
            assert!(
                err.to_string().contains("give its password"),
                "{name}: {err}"
            );
            let err = FileKey::from_pem_with_password(&read(name), &read(certs), Some("nope"))
                .unwrap_err();
            assert!(
                err.to_string().contains("password is wrong"),
                "{name}: {err}"
            );
        }
        // The decrypted key is the same key: same signature (RSA PKCS#1 v1.5
        // is deterministic).
        let message = [7u8; 32];
        let scheme = Scheme::RsaPkcs1v15(DigestAlgorithm::Sha256);
        let plain = FileKey::from_pem(&read("leaf.key"), &read("chain.pem")).unwrap();
        let decrypted = FileKey::from_pem_with_password(
            &read("leaf-aes.key"),
            &read("chain.pem"),
            Some("test-password"),
        )
        .unwrap();
        assert_eq!(
            plain.sign(scheme, &message).unwrap(),
            decrypted.sign(scheme, &message).unwrap()
        );
        // A password given for an unencrypted key is ignored.
        FileKey::from_pem_with_password(&read("leaf.key"), &read("chain.pem"), Some("x")).unwrap();
    }

    #[test]
    fn old_openssl_encryption_gets_a_hint() {
        let err = FileKey::from_pem_with_password(
            &read("leaf-legacy.key"),
            &read("chain.pem"),
            Some("test-password"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("openssl pkcs8 -topk8"), "{err}");
    }

    #[test]
    fn key_without_its_certificate() {
        let err = FileKey::from_pem(&read("leaf.key"), &read("intermediate.pem")).unwrap_err();
        assert!(err.to_string().contains("matches the private key"));
    }

    #[test]
    fn a_tls_certificate_loads_for_authenticode_to_refuse() {
        // The certificate's use is Authenticode's business, not the key's.
        let key = FileKey::from_pem(&read("tls.key"), &read("tls.pem")).unwrap();
        assert_eq!(key.certificates().len(), 1);
    }

    #[test]
    fn a_key_without_certificates_loads_bare() {
        for (name, algorithm) in [
            ("leaf.key", KeyAlgorithm::Rsa),
            ("ec256.key", KeyAlgorithm::EcP256),
        ] {
            let key = FileKey::from_pem(&read(name), "").unwrap();
            assert!(key.certificates().is_empty(), "{name}");
            assert_eq!(key.key_algorithm(), algorithm, "{name}");
            assert_eq!(KeyAlgorithm::of_spki(key.public_key()), Some(algorithm));
        }
        // The same public key as the certificate's.
        let bare = FileKey::from_pem(&read("leaf.key"), "").unwrap();
        let spki = Certificate::from_der(&pem_blocks(&read("leaf.pem")).unwrap()[0].1)
            .unwrap()
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .unwrap();
        assert_eq!(bare.public_key(), spki.as_slice());
    }

    #[test]
    fn a_scheme_that_does_not_fit_is_refused() {
        let rsa = FileKey::from_pem(&read("leaf.key"), &read("leaf.pem")).unwrap();
        let err = rsa
            .sign(Scheme::Ecdsa(DigestAlgorithm::Sha256), b"hello")
            .unwrap_err();
        assert!(matches!(err, Error::Key(_)), "{err}");
        assert!(err.to_string().contains("can't sign with"), "{err}");
        let ec = FileKey::from_pem(&read("ec256.key"), &read("ec256.pem")).unwrap();
        let err = ec
            .sign(Scheme::RsaPkcs1v15(DigestAlgorithm::Sha256), b"hello")
            .unwrap_err();
        assert!(matches!(err, Error::Key(_)), "{err}");
    }

    #[test]
    fn signs_and_verifies() {
        let key = FileKey::from_pem(&read("leaf.key"), &read("leaf.pem")).unwrap();
        let digest = RustCrypto::digest(DigestAlgorithm::Sha256, b"hello");
        let sig = key
            .sign(Scheme::RsaPkcs1v15(DigestAlgorithm::Sha256), b"hello")
            .unwrap();
        let spki = key.certificates()[0]
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .unwrap();
        assert_eq!(key.public_key(), spki.as_slice());
        RustCrypto::verify(&spki, DigestAlgorithm::Sha256, digest.as_bytes(), &sig).unwrap();
        let other = RustCrypto::digest(DigestAlgorithm::Sha256, b"other");
        assert!(
            RustCrypto::verify(&spki, DigestAlgorithm::Sha256, other.as_bytes(), &sig).is_err()
        );
    }

    #[test]
    fn ec_keys_from_pem_sec1_and_pfx() {
        let pfx = |name: &str| std::fs::read(format!("{FIXTURES}/{name}")).unwrap();
        let cases = [
            (
                FileKey::from_pem(&read("ec256.key"), &read("ec256.pem")).unwrap(),
                KeyAlgorithm::EcP256,
            ),
            (
                FileKey::from_pem(&read("ec256-sec1.key"), &read("ec256.pem")).unwrap(),
                KeyAlgorithm::EcP256,
            ),
            (
                FileKey::from_pem(&read("ec384.key"), &read("ec384.pem")).unwrap(),
                KeyAlgorithm::EcP384,
            ),
            (
                FileKey::from_pfx(&pfx("ec256.pfx"), "test-password").unwrap(),
                KeyAlgorithm::EcP256,
            ),
            (
                FileKey::from_pfx(&pfx("ec384.pfx"), "test-password").unwrap(),
                KeyAlgorithm::EcP384,
            ),
        ];
        for (key, algorithm) in cases {
            assert_eq!(key.key_algorithm(), algorithm);
            let spki = key.certificates()[0]
                .tbs_certificate()
                .subject_public_key_info()
                .to_der()
                .unwrap();
            for digest_algorithm in [
                DigestAlgorithm::Sha256,
                DigestAlgorithm::Sha384,
                DigestAlgorithm::Sha512,
            ] {
                let digest = RustCrypto::digest(digest_algorithm, b"hello");
                let scheme = Scheme::Ecdsa(digest_algorithm);
                let sig = key.sign(scheme, b"hello").unwrap();
                assert_eq!(sig[0], 0x30, "DER-encoded ECDSA signature");
                RustCrypto::verify(&spki, digest_algorithm, digest.as_bytes(), &sig).unwrap();
                // RFC 6979: the same message gives the same signature.
                assert_eq!(sig, key.sign(scheme, b"hello").unwrap());
            }
        }
    }

    #[test]
    fn an_ec_key_with_another_certificate_is_refused() {
        let err = FileKey::from_pem(&read("ec256.key"), &read("ec384.pem")).unwrap_err();
        assert!(err.to_string().contains("matches the private key"), "{err}");
    }
}
