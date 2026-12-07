//! Core of endorse: where signing keys come from, and building signatures
//! with them.
//!
//! A [`KeySource`] hands out a public key, any certificate chain, and signs
//! small messages under a [`Scheme`]. Files,
//! PKCS#11 modules, CNG and cloud services such as Certum SimplySign each
//! implement it, so the file formats never need to know where the key lives.
//! Hashing and signature checks go through a [`backend::CryptoBackend`].

pub mod aia;
pub mod asn1;
pub mod authenticode;
#[cfg(feature = "azure")]
pub mod azure;
pub mod backend;
#[cfg(feature = "certum")]
pub mod certum;
#[cfg(feature = "rustcrypto")]
mod chain;

mod error;
#[cfg(feature = "rustcrypto")]
pub mod file_key;
#[cfg(feature = "msi")]
pub mod msi;
mod output;
pub mod pe;
#[cfg(feature = "pkcs11")]
pub mod pkcs11;
pub mod timestamp;
#[cfg(feature = "certum")]
pub mod totp;
#[cfg(any(feature = "azure", feature = "certum"))]
pub mod web;

use std::io::Read;
use std::path::Path;

use der::asn1::ObjectIdentifier;
pub use error::Error;
use x509_cert::Certificate;

/// The kinds of file endorse signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FileFormat {
    /// PE images: EXE, DLL, SYS and the like.
    Pe,
    /// Windows Installer files (MSI, MSP, MST): OLE compound files.
    #[cfg(feature = "msi")]
    Msi,
}

impl FileFormat {
    /// Tells the format from the file's first bytes, whatever its name.
    pub fn detect(path: &Path) -> Result<Self, Error> {
        let mut head = [0u8; 8];
        let mut file = std::fs::File::open(path)
            .map_err(|e| Error::io(format!("opening {}", path.display()), e))?;
        let mut got = 0;
        while got < head.len() {
            match file.read(&mut head[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(Error::io(format!("reading {}", path.display()), e)),
            }
        }
        #[cfg(feature = "msi")]
        if got == 8 && head == msi::MAGIC {
            return Ok(Self::Msi);
        }
        if head.starts_with(b"MZ") {
            return Ok(Self::Pe);
        }
        Err(Error::Unsupported(
            "not a PE file (EXE, DLL, ...) or an MSI".into(),
        ))
    }
}

/// Signs `input` in whichever format it is, writing to `output` (which may
/// be the same path). See [`pe::sign_file`] and [`msi::sign_file`].
pub fn sign_file<B: backend::CryptoBackend>(
    input: &Path,
    output: &Path,
    algorithm: DigestAlgorithm,
    key: &dyn KeySource,
    options: &authenticode::SignOptions,
    timestamper: Option<&dyn timestamp::Timestamper>,
) -> Result<pe::Report, Error> {
    match FileFormat::detect(input)? {
        FileFormat::Pe => pe::sign_file::<B>(input, output, algorithm, key, options, timestamper),
        #[cfg(feature = "msi")]
        FileFormat::Msi => msi::sign_file::<B>(input, output, algorithm, key, options, timestamper),
    }
}

/// Timestamps the signature of a signed file in whichever format it is.
/// See [`pe::timestamp_file`] and [`msi::timestamp_file`].
pub fn timestamp_file<B: backend::CryptoBackend>(
    input: &Path,
    output: &Path,
    timestamper: &dyn timestamp::Timestamper,
    timestamp_digest: Option<DigestAlgorithm>,
) -> Result<pe::Report, Error> {
    match FileFormat::detect(input)? {
        FileFormat::Pe => pe::timestamp_file::<B>(input, output, timestamper, timestamp_digest),
        #[cfg(feature = "msi")]
        FileFormat::Msi => msi::timestamp_file::<B>(input, output, timestamper, timestamp_digest),
    }
}

/// Digest algorithms a key source may be asked to sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DigestAlgorithm {
    Sha256,
    Sha384,
    Sha512,
}

impl DigestAlgorithm {
    /// Length of a digest in bytes.
    pub fn output_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// The algorithm's object identifier, as used in signatures.
    pub fn oid(self) -> ObjectIdentifier {
        match self {
            Self::Sha256 => oids::SHA256,
            Self::Sha384 => oids::SHA384,
            Self::Sha512 => oids::SHA512,
        }
    }

    /// Parses `sha256`, `SHA-384` and similar names.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().replace('-', "").as_str() {
            "sha256" => Some(Self::Sha256),
            "sha384" => Some(Self::Sha384),
            "sha512" => Some(Self::Sha512),
            _ => None,
        }
    }
}

/// The kind of key a source signs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyAlgorithm {
    /// RSA with PKCS#1 v1.5 signatures.
    Rsa,
    /// ECDSA on NIST P-256.
    EcP256,
    /// ECDSA on NIST P-384.
    EcP384,
}

impl KeyAlgorithm {
    /// The key type of a DER SubjectPublicKeyInfo, if supported.
    pub fn of_spki(spki: &[u8]) -> Option<Self> {
        let top = asn1::read_single(spki).ok()?;
        let alg = asn1::Reader::new(top.content)
            .expect(asn1::SEQUENCE, "")
            .ok()?;
        let mut r = asn1::Reader::new(alg.content);
        let id = asn1::parse_oid(r.expect(asn1::OID, "").ok()?.content).ok()?;
        if id == oids::RSA_ENCRYPTION {
            return Some(Self::Rsa);
        }
        if id != oids::EC_PUBLIC_KEY {
            return None;
        }
        let curve = asn1::parse_oid(r.expect(asn1::OID, "").ok()?.content).ok()?;
        Self::of_curve(curve)
    }

    /// The EC key type for a named curve's OID.
    pub fn of_curve(curve: ObjectIdentifier) -> Option<Self> {
        if curve == oids::P256 {
            Some(Self::EcP256)
        } else if curve == oids::P384 {
            Some(Self::EcP384)
        } else {
            None
        }
    }

    /// The signatureAlgorithm in an Authenticode SignerInfo, as signtool
    /// writes it: rsaEncryption, or id-ecPublicKey (both with NULL
    /// parameters), whatever the digest.
    pub(crate) fn signer_info_oid(self) -> ObjectIdentifier {
        match self {
            Self::Rsa => oids::RSA_ENCRYPTION,
            Self::EcP256 | Self::EcP384 => oids::EC_PUBLIC_KEY,
        }
    }
}

/// How a signature is made over a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Scheme {
    /// RSA PKCS#1 v1.5 over the message's digest.
    RsaPkcs1v15(DigestAlgorithm),
    /// ECDSA over the message's digest, on the key's curve; the signature is
    /// DER-encoded.
    Ecdsa(DigestAlgorithm),
}

impl Scheme {
    /// The scheme CMS signatures use for a key of this type.
    pub fn for_key(key: KeyAlgorithm, digest: DigestAlgorithm) -> Self {
        match key {
            KeyAlgorithm::Rsa => Self::RsaPkcs1v15(digest),
            KeyAlgorithm::EcP256 | KeyAlgorithm::EcP384 => Self::Ecdsa(digest),
        }
    }

    /// The digest the message is hashed with, if the scheme hashes it first.
    pub fn digest(self) -> Option<DigestAlgorithm> {
        match self {
            Self::RsaPkcs1v15(d) | Self::Ecdsa(d) => Some(d),
        }
    }

    /// Whether a key of this type can sign with the scheme.
    pub fn fits(self, key: KeyAlgorithm) -> bool {
        match self {
            Self::RsaPkcs1v15(_) => key == KeyAlgorithm::Rsa,
            Self::Ecdsa(_) => matches!(key, KeyAlgorithm::EcP256 | KeyAlgorithm::EcP384),
        }
    }

    /// The error a key source gives for a scheme its key can't sign with.
    pub fn unfit(self, key: KeyAlgorithm) -> Error {
        Error::Key(format!("an {key} key can't sign with {self}"))
    }
}

impl std::fmt::Display for Scheme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RsaPkcs1v15(d) => write!(f, "RSA PKCS#1 v1.5 over {d}"),
            Self::Ecdsa(d) => write!(f, "ECDSA over {d}"),
        }
    }
}

impl std::fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Rsa => "RSA",
            Self::EcP256 => "ECDSA P-256",
            Self::EcP384 => "ECDSA P-384",
        })
    }
}

impl std::fmt::Display for DigestAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
        })
    }
}

/// A signing key: its public key, the certificates that go with it (if
/// any), and signatures over small messages.
pub trait KeySource {
    /// The key's DER-encoded SubjectPublicKeyInfo.
    fn public_key(&self) -> &[u8];

    fn key_algorithm(&self) -> KeyAlgorithm;

    /// The signing certificate first, then intermediates in order. The root
    /// is left out. Empty for a key with no certificate.
    fn certificates(&self) -> &[Certificate];

    /// Signs `message` (the bytes the signature covers, not their digest)
    /// under `scheme`. Messages are small (signed attributes, a prehash); a
    /// source that can only sign digests hashes it itself. A scheme that
    /// doesn't fit the key (see [`Scheme::fits`]) is refused.
    fn sign(&self, scheme: Scheme, message: &[u8]) -> Result<Vec<u8>, Error>;
}

/// Object identifiers used across the crate.
pub(crate) mod oids {
    use der::asn1::ObjectIdentifier as Oid;

    pub const SHA256: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.1");
    pub const SHA384: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.2");
    pub const SHA512: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.3");
    pub const RSA_ENCRYPTION: Oid = Oid::new_unwrap("1.2.840.113549.1.1.1");
    pub const EC_PUBLIC_KEY: Oid = Oid::new_unwrap("1.2.840.10045.2.1");
    pub const P256: Oid = Oid::new_unwrap("1.2.840.10045.3.1.7");
    pub const P384: Oid = Oid::new_unwrap("1.3.132.0.34");

    pub const SIGNED_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.2");
    pub const CONTENT_TYPE: Oid = Oid::new_unwrap("1.2.840.113549.1.9.3");
    pub const MESSAGE_DIGEST: Oid = Oid::new_unwrap("1.2.840.113549.1.9.4");

    pub const SPC_INDIRECT_DATA: Oid = Oid::new_unwrap("1.3.6.1.4.1.311.2.1.4");
    pub const SPC_STATEMENT_TYPE: Oid = Oid::new_unwrap("1.3.6.1.4.1.311.2.1.11");
    pub const SPC_SP_OPUS_INFO: Oid = Oid::new_unwrap("1.3.6.1.4.1.311.2.1.12");
    pub const SPC_PE_IMAGE_DATA: Oid = Oid::new_unwrap("1.3.6.1.4.1.311.2.1.15");
    pub const SPC_INDIVIDUAL_SP_KEY_PURPOSE: Oid = Oid::new_unwrap("1.3.6.1.4.1.311.2.1.21");
    pub const SPC_SIPINFO: Oid = Oid::new_unwrap("1.3.6.1.4.1.311.2.1.30");

    pub const TST_INFO: Oid = Oid::new_unwrap("1.2.840.113549.1.9.16.1.4");
    pub const RFC3161_COUNTER_SIGNATURE: Oid = Oid::new_unwrap("1.3.6.1.4.1.311.3.3.1");

    pub const EKU: Oid = Oid::new_unwrap("2.5.29.37");
    pub const EKU_CODE_SIGNING: Oid = Oid::new_unwrap("1.3.6.1.5.5.7.3.3");
    pub const EKU_ANY: Oid = Oid::new_unwrap("2.5.29.37.0");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_lengths() {
        assert_eq!(DigestAlgorithm::Sha256.output_len(), 32);
        assert_eq!(DigestAlgorithm::Sha384.output_len(), 48);
        assert_eq!(DigestAlgorithm::Sha512.output_len(), 64);
    }

    #[test]
    fn digest_names() {
        assert_eq!(
            DigestAlgorithm::from_name("SHA-256"),
            Some(DigestAlgorithm::Sha256)
        );
        assert_eq!(
            DigestAlgorithm::from_name("sha512"),
            Some(DigestAlgorithm::Sha512)
        );
        assert_eq!(DigestAlgorithm::from_name("md5"), None);
    }

    #[test]
    fn schemes_for_keys() {
        let d = DigestAlgorithm::Sha384;
        assert_eq!(
            Scheme::for_key(KeyAlgorithm::Rsa, d),
            Scheme::RsaPkcs1v15(d)
        );
        assert_eq!(Scheme::for_key(KeyAlgorithm::EcP256, d), Scheme::Ecdsa(d));
        assert_eq!(Scheme::for_key(KeyAlgorithm::EcP384, d), Scheme::Ecdsa(d));
        for key in [
            KeyAlgorithm::Rsa,
            KeyAlgorithm::EcP256,
            KeyAlgorithm::EcP384,
        ] {
            let scheme = Scheme::for_key(key, d);
            assert!(scheme.fits(key), "{scheme:?} for {key:?}");
            assert_eq!(scheme.digest(), Some(d));
        }
        assert!(!Scheme::RsaPkcs1v15(d).fits(KeyAlgorithm::EcP256));
        assert!(!Scheme::RsaPkcs1v15(d).fits(KeyAlgorithm::EcP384));
        assert!(!Scheme::Ecdsa(d).fits(KeyAlgorithm::Rsa));
        assert_eq!(
            Scheme::Ecdsa(d).unfit(KeyAlgorithm::Rsa).to_string(),
            Error::Key("an RSA key can't sign with ECDSA over SHA-384".into()).to_string()
        );
    }
}
