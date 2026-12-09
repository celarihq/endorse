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
pub mod mark;
#[cfg(feature = "minisign")]
pub mod minisign;
#[cfg(feature = "msi")]
pub mod msi;
#[cfg(feature = "oidc")]
pub mod oidc;
mod output;
pub mod pace;
pub mod pe;
#[cfg(feature = "pkcs11")]
pub mod pkcs11;
#[cfg(feature = "remote")]
pub mod remote;
pub mod request;
pub mod timestamp;
#[cfg(feature = "tlog")]
pub mod tlog;
#[cfg(feature = "certum")]
pub mod totp;
#[cfg(any(feature = "azure", feature = "certum", feature = "oidc"))]
pub mod web;

use std::io::Read;
use std::path::Path;

use der::asn1::ObjectIdentifier;
pub use error::Error;
pub use output::Staged;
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

/// Whether `path` already has an Authenticode signature: a certificate
/// table in a PE file, or the signature stream in an MSI. Only presence is
/// checked; the signature may be invalid, or anyone's. Reads the headers
/// (PE) or the directory (MSI), not the content. A file that is neither is
/// an error. See [`pe::is_signed`] and [`msi::is_signed`].
pub fn is_signed(path: &Path) -> Result<bool, Error> {
    match FileFormat::detect(path)? {
        FileFormat::Pe => pe::is_signed(path),
        #[cfg(feature = "msi")]
        FileFormat::Msi => msi::is_signed(path),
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

/// As [`sign_file`], but leaves the signed file beside `output` until
/// [`Staged::commit`] puts it there. See [`pe::stage_file`] and
/// [`msi::stage_file`].
pub fn stage_file<B: backend::CryptoBackend>(
    input: &Path,
    output: &Path,
    algorithm: DigestAlgorithm,
    key: &dyn KeySource,
    options: &authenticode::SignOptions,
    timestamper: Option<&dyn timestamp::Timestamper>,
) -> Result<(Staged, pe::Report), Error> {
    match FileFormat::detect(input)? {
        FileFormat::Pe => pe::stage_file::<B>(input, output, algorithm, key, options, timestamper),
        #[cfg(feature = "msi")]
        FileFormat::Msi => {
            msi::stage_file::<B>(input, output, algorithm, key, options, timestamper)
        }
    }
}

/// Signs `input` as [`sign_file`] does, but adds the new signature beside
/// the ones it has instead of replacing them. See [`pe::append_file`]. A
/// signed MSI is refused, since Windows Installer files hold one
/// signature; an unsigned one is signed as usual.
pub fn append_file<B: backend::CryptoBackend>(
    input: &Path,
    output: &Path,
    algorithm: DigestAlgorithm,
    key: &dyn KeySource,
    options: &authenticode::SignOptions,
    timestamper: Option<&dyn timestamp::Timestamper>,
) -> Result<pe::Report, Error> {
    let (staged, report) = stage_append::<B>(input, output, algorithm, key, options, timestamper)?;
    staged.commit()?;
    Ok(report)
}

/// As [`append_file`], but leaves the signed file beside `output` until
/// [`Staged::commit`] puts it there. See [`pe::stage_append`].
pub fn stage_append<B: backend::CryptoBackend>(
    input: &Path,
    output: &Path,
    algorithm: DigestAlgorithm,
    key: &dyn KeySource,
    options: &authenticode::SignOptions,
    timestamper: Option<&dyn timestamp::Timestamper>,
) -> Result<(Staged, pe::Report), Error> {
    match FileFormat::detect(input)? {
        FileFormat::Pe => {
            pe::stage_append::<B>(input, output, algorithm, key, options, timestamper)
        }
        #[cfg(feature = "msi")]
        FileFormat::Msi => {
            if msi::is_signed(input)? {
                return Err(Error::Unsupported(
                    "a signature can't be added to an MSI that is already signed: Windows \
                     Installer files hold one signature"
                        .into(),
                ));
            }
            msi::stage_file::<B>(input, output, algorithm, key, options, timestamper)
        }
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
    /// Ed25519 (RFC 8032), which signs messages rather than digests.
    Ed25519,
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
        // RFC 8410: no parameters.
        if id == oids::ED25519 {
            return r.is_empty().then_some(Self::Ed25519);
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
    /// parameters), whatever the digest. (Authenticode refuses Ed25519 keys
    /// before this is asked; RFC 8419 would name id-Ed25519.)
    pub(crate) fn signer_info_oid(self) -> ObjectIdentifier {
        match self {
            Self::Rsa => oids::RSA_ENCRYPTION,
            Self::EcP256 | Self::EcP384 => oids::EC_PUBLIC_KEY,
            Self::Ed25519 => oids::ED25519,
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
    /// Pure Ed25519 over the message itself, with no digest first; the
    /// signature is the 64 raw bytes.
    Ed25519,
}

impl Scheme {
    /// The scheme a key of this type signs with. `digest` is what RSA and
    /// ECDSA hash the message with; Ed25519 ignores it.
    pub fn for_key(key: KeyAlgorithm, digest: DigestAlgorithm) -> Self {
        match key {
            KeyAlgorithm::Rsa => Self::RsaPkcs1v15(digest),
            KeyAlgorithm::EcP256 | KeyAlgorithm::EcP384 => Self::Ecdsa(digest),
            KeyAlgorithm::Ed25519 => Self::Ed25519,
        }
    }

    /// The digest the message is hashed with, if the scheme hashes it first.
    pub fn digest(self) -> Option<DigestAlgorithm> {
        match self {
            Self::RsaPkcs1v15(d) | Self::Ecdsa(d) => Some(d),
            Self::Ed25519 => None,
        }
    }

    /// Whether a key of this type can sign with the scheme.
    pub fn fits(self, key: KeyAlgorithm) -> bool {
        match self {
            Self::RsaPkcs1v15(_) => key == KeyAlgorithm::Rsa,
            Self::Ecdsa(_) => matches!(key, KeyAlgorithm::EcP256 | KeyAlgorithm::EcP384),
            Self::Ed25519 => key == KeyAlgorithm::Ed25519,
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
            Self::Ed25519 => f.write_str("Ed25519"),
        }
    }
}

impl std::fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Rsa => "RSA",
            Self::EcP256 => "ECDSA P-256",
            Self::EcP384 => "ECDSA P-384",
            Self::Ed25519 => "Ed25519",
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
/// any), and signatures over small messages. Shared between threads, so
/// several files can be signed with one key at once.
pub trait KeySource: Send + Sync {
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

    /// Signs what `request` describes under `scheme`. A key that hands the
    /// work to another process or machine sends the request itself, so the
    /// far side can check it; every other key signs its bytes.
    fn sign_request(
        &self,
        scheme: Scheme,
        request: &request::Request<'_>,
    ) -> Result<Vec<u8>, Error> {
        self.sign(scheme, &request.message())
    }

    /// For a key on a signing server: the latest checkpoint of the
    /// server's audit log that this key's signatures were proved to be in,
    /// as a signed note. `None` for every other key.
    fn log_checkpoint(&self) -> Option<String> {
        None
    }

    /// What this key was asked for in this run, in a few words, for
    /// someone who wants the detail: `5 signatures in 2 tasks`. `None` for
    /// a key with nothing to add.
    fn usage(&self) -> Option<String> {
        None
    }
}

/// `n` of `noun`, as "1 signature" or "3 signatures".
#[cfg(any(feature = "certum", feature = "remote"))]
pub(crate) fn counted(n: usize, noun: &str) -> String {
    if n == 1 {
        format!("1 {noun}")
    } else {
        format!("{n} {noun}s")
    }
}

/// Whether `c` can act on a terminal, start a line, or hide or reorder the
/// text around it: a control character (C0, which holds the line break
/// and the tab, DEL and C1), or a bidirectional or invisible formatting
/// character.
pub(crate) fn hides_or_moves(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}'
        )
}

/// `text`, which someone else wrote (a signing server, a repository), made
/// safe to show on one line: each character [`hides_or_moves`] finds is
/// written as its `\u{…}` escape, so the text can't send a terminal escape
/// sequence, start a line of its own (where GitHub Actions would read `::`
/// as a command), or hide part of itself.
pub fn one_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if hides_or_moves(c) {
            out.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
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
    pub const ED25519: Oid = Oid::new_unwrap("1.3.101.112");

    pub const SIGNED_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.2");
    pub const CONTENT_TYPE: Oid = Oid::new_unwrap("1.2.840.113549.1.9.3");
    pub const MESSAGE_DIGEST: Oid = Oid::new_unwrap("1.2.840.113549.1.9.4");
    /// PKCS#9 sequenceNumber (RFC 2985).
    pub const SEQUENCE_NUMBER: Oid = Oid::new_unwrap("1.2.840.113549.1.9.25.4");

    pub const SPC_INDIRECT_DATA: Oid = Oid::new_unwrap("1.3.6.1.4.1.311.2.1.4");
    pub const SPC_STATEMENT_TYPE: Oid = Oid::new_unwrap("1.3.6.1.4.1.311.2.1.11");
    pub const SPC_SP_OPUS_INFO: Oid = Oid::new_unwrap("1.3.6.1.4.1.311.2.1.12");
    pub const SPC_PE_IMAGE_DATA: Oid = Oid::new_unwrap("1.3.6.1.4.1.311.2.1.15");
    pub const SPC_INDIVIDUAL_SP_KEY_PURPOSE: Oid = Oid::new_unwrap("1.3.6.1.4.1.311.2.1.21");
    pub const SPC_SIPINFO: Oid = Oid::new_unwrap("1.3.6.1.4.1.311.2.1.30");

    pub const TST_INFO: Oid = Oid::new_unwrap("1.2.840.113549.1.9.16.1.4");
    pub const RFC3161_COUNTER_SIGNATURE: Oid = Oid::new_unwrap("1.3.6.1.4.1.311.3.3.1");
    /// Signatures nested in another, as `signtool sign /as` adds them.
    pub const NESTED_SIGNATURE: Oid = Oid::new_unwrap("1.3.6.1.4.1.311.2.4.1");

    pub const EKU: Oid = Oid::new_unwrap("2.5.29.37");
    pub const EKU_CODE_SIGNING: Oid = Oid::new_unwrap("1.3.6.1.5.5.7.3.3");
    pub const EKU_ANY: Oid = Oid::new_unwrap("2.5.29.37.0");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_shareable<T: Send + Sync>() {}

    /// Keys and clients can be shared between threads, so that several
    /// files can be signed at once.
    #[test]
    fn keys_and_clients_are_shareable() {
        assert_shareable::<Box<dyn KeySource>>();
        assert_shareable::<aia::WithChain>();
        assert_shareable::<pace::Pacer>();
        #[cfg(feature = "rustcrypto")]
        {
            assert_shareable::<file_key::FileKey>();
            assert_shareable::<
                timestamp::Rfc3161<backend::RustCrypto, Box<dyn timestamp::Transport>>,
            >();
        }
        #[cfg(feature = "pkcs11")]
        assert_shareable::<pkcs11::Pkcs11Key>();
        #[cfg(feature = "minisign")]
        assert_shareable::<minisign::SecretKey>();
        #[cfg(feature = "certum")]
        assert_shareable::<certum::CertumKey<&'static dyn web::Web>>();
        #[cfg(feature = "azure")]
        assert_shareable::<azure::AzureKey<&'static dyn web::Web>>();
        #[cfg(feature = "remote")]
        {
            assert_shareable::<remote::RemoteKey<&'static dyn web::Web>>();
            assert_shareable::<remote::RemoteLog<&'static dyn web::Web>>();
        }
    }

    #[test]
    fn one_line_escapes_what_could_act_on_a_terminal_or_hide_text() {
        // C0, with the line break and the tab.
        assert_eq!(
            one_line("a\nb\r\tc\u{0}\u{1b}[31m"),
            "a\\u{a}b\\u{d}\\u{9}c\\u{0}\\u{1b}[31m"
        );
        assert_eq!(one_line("x\n::error::y"), "x\\u{a}::error::y");
        // DEL and C1.
        assert_eq!(
            one_line("\u{7f}\u{80}\u{85}\u{9b}\u{9f}"),
            "\\u{7f}\\u{80}\\u{85}\\u{9b}\\u{9f}"
        );
        // Bidirectional and invisible formatting characters.
        for c in [
            '\u{200e}', '\u{200f}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}',
            '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}', '\u{feff}',
        ] {
            assert_eq!(
                one_line(&format!("a{c}b")),
                format!("a\\u{{{:x}}}b", u32::from(c))
            );
        }
        // Everything else is left as it is, the neighbours of those ranges too.
        let kept = "plain text, ü, é, \u{a0}, \u{2014}, \u{2065}, \u{206a}, \u{200d}, 𝄞";
        assert_eq!(one_line(kept), kept);
        assert_eq!(one_line(""), "");
    }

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

    #[test]
    fn ed25519_signs_messages_without_a_digest() {
        for d in [
            DigestAlgorithm::Sha256,
            DigestAlgorithm::Sha384,
            DigestAlgorithm::Sha512,
        ] {
            assert_eq!(Scheme::for_key(KeyAlgorithm::Ed25519, d), Scheme::Ed25519);
            assert!(!Scheme::RsaPkcs1v15(d).fits(KeyAlgorithm::Ed25519));
            assert!(!Scheme::Ecdsa(d).fits(KeyAlgorithm::Ed25519));
        }
        assert_eq!(Scheme::Ed25519.digest(), None);
        assert!(Scheme::Ed25519.fits(KeyAlgorithm::Ed25519));
        for key in [
            KeyAlgorithm::Rsa,
            KeyAlgorithm::EcP256,
            KeyAlgorithm::EcP384,
        ] {
            assert!(!Scheme::Ed25519.fits(key), "{key}");
        }
        assert_eq!(
            Scheme::Ed25519.unfit(KeyAlgorithm::Rsa).to_string(),
            "an RSA key can't sign with Ed25519"
        );
        assert_eq!(KeyAlgorithm::Ed25519.to_string(), "Ed25519");
    }

    #[test]
    fn ed25519_public_keys_are_recognised() {
        // RFC 8410, section 10.1.
        let mut spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        spki.extend_from_slice(&[0x19; 32]);
        assert_eq!(KeyAlgorithm::of_spki(&spki), Some(KeyAlgorithm::Ed25519));
        // Ed448 (1.3.101.113) isn't Ed25519.
        spki[8] = 0x71;
        assert_eq!(KeyAlgorithm::of_spki(&spki), None);
    }
}
