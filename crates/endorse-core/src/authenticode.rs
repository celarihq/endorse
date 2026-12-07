//! The Authenticode signature: a CMS (PKCS#7) SignedData whose content is a
//! Microsoft SpcIndirectDataContent holding the file's digest.
//!
//! Only the signed attributes (which hold the file's digest) are handed to
//! the key source, so a remote signer never sees the file.

use der::{Decode, Encode};
use x509_cert::Certificate;

use crate::asn1::{
    BIT_STRING, OCTET_STRING, algorithm, constructed, content_of, context, context_primitive, oid,
    sequence, set_of, small_integer, tlv, utf16_be,
};
use crate::asn1::{INTEGER, OID, Reader, SEQUENCE, SET, Tlv, parse_oid, read_single};
use crate::backend::CryptoBackend;
use crate::timestamp::{Stamp, Timestamper, counter_signature_attribute};
use crate::{DigestAlgorithm, Error, KeyAlgorithm, KeySource, Scheme, oids};

/// What the signature says about the signed content, shown by Windows in
/// the UAC prompt and the file's properties.
#[derive(Debug, Clone, Default)]
pub struct SignOptions {
    /// Program name ("description" in signtool's `/d`).
    pub description: Option<String>,
    /// A URL with more information (signtool's `/du`).
    pub url: Option<String>,
    /// Digest for the timestamp request (signtool's `/td`); the file's
    /// digest algorithm when not set.
    pub timestamp_digest: Option<DigestAlgorithm>,
}

/// The kind of file being signed, which decides the indirect data's type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subject {
    PeImage,
    /// A Windows Installer file (MSI, MSP, MST) or another compound file.
    Msi,
}

/// A finished signature, ready to embed.
#[derive(Debug, Clone)]
pub struct Signature {
    /// The DER-encoded ContentInfo (PKCS#7 SignedData).
    pub pkcs7: Vec<u8>,
    /// The raw signature value, which an RFC 3161 timestamp covers.
    pub signature_value: Vec<u8>,
    /// The server that timestamped the signature, if any.
    pub timestamp_server: Option<String>,
}

/// Builds and signs an Authenticode signature over `file_digest`.
///
/// The signature the key source returns is checked against the signing
/// certificate before anything is returned, so a remote signer that hands
/// back the wrong key's signature fails here, not in Windows. With a
/// `timestamper`, the signature value is timestamped and the token added as
/// an unsigned attribute; a failed timestamp fails the whole signature.
pub fn sign<B: CryptoBackend>(
    subject: Subject,
    file_digest: &[u8],
    digest_algorithm: DigestAlgorithm,
    key: &dyn KeySource,
    options: &SignOptions,
    timestamper: Option<&dyn Timestamper>,
) -> Result<Signature, Error> {
    if file_digest.len() != digest_algorithm.output_len() {
        return Err(Error::DigestLength {
            expected: digest_algorithm.output_len(),
            actual: file_digest.len(),
        });
    }
    let certs = key.certificates();
    let leaf = signing_certificate(key)?;

    let digest_alg = algorithm(digest_algorithm.oid())?;
    let indirect = indirect_data(subject, &digest_alg, file_digest)?;

    // Authenticode hashes the SpcIndirectDataContent's content octets, not
    // its outer SEQUENCE tag and length.
    let message_digest = B::digest(digest_algorithm, content_of(&indirect));
    let attrs = signed_attributes(message_digest.as_bytes(), options)?;
    // The signature covers the attributes encoded as a SET ...
    let attrs_set = set_of(attrs.clone());
    let attrs_digest = B::digest(digest_algorithm, &attrs_set);
    let scheme = Scheme::for_key(key.key_algorithm(), digest_algorithm);
    let signature_value = key.sign(scheme, &attrs_set)?;

    let spki = leaf.tbs_certificate().subject_public_key_info().to_der()?;
    B::verify(
        &spki,
        digest_algorithm,
        attrs_digest.as_bytes(),
        &signature_value,
    )?;

    // ... but are stored as [0] IMPLICIT inside the SignerInfo.
    let mut attrs_implicit = attrs_set;
    attrs_implicit[0] = context(0);

    let issuer_and_serial = sequence(&[
        &leaf.tbs_certificate().issuer().to_der()?,
        &leaf.tbs_certificate().serial_number().to_der()?,
    ]);
    // An RFC 3161 timestamp over the signature value, as signtool's /tr
    // adds it: [1] IMPLICIT unsigned attributes.
    let mut timestamp_server = None;
    let unsigned = match timestamper {
        Some(ts) => {
            let alg = options.timestamp_digest.unwrap_or(digest_algorithm);
            let stamp = ts.timestamp(alg, &signature_value)?;
            timestamp_server = Some(stamp.server);
            Some(constructed(
                context(1),
                &[&counter_signature_attribute(&stamp.token)?],
            ))
        }
        None => None,
    };
    let sig_alg = algorithm(key.key_algorithm().signer_info_oid())?;
    let sig_octets = tlv(OCTET_STRING, &signature_value);
    let version = small_integer(1);
    let mut parts: Vec<&[u8]> = vec![
        &version,
        &issuer_and_serial,
        &digest_alg,
        &attrs_implicit,
        &sig_alg,
        &sig_octets,
    ];
    if let Some(u) = &unsigned {
        parts.push(u);
    }
    let signer_info = sequence(&parts);

    let mut cert_ders = Vec::with_capacity(certs.len());
    for c in certs {
        cert_ders.push(c.to_der()?);
    }
    let cert_refs: Vec<&[u8]> = cert_ders.iter().map(Vec::as_slice).collect();

    let encap = sequence(&[
        &oid(oids::SPC_INDIRECT_DATA)?,
        &constructed(context(0), &[&indirect]),
    ]);
    let signed_data = sequence(&[
        &small_integer(1),
        &constructed(crate::asn1::SET, &[&digest_alg]),
        &encap,
        &constructed(context(0), &cert_refs),
        &constructed(crate::asn1::SET, &[&signer_info]),
    ]);
    let pkcs7 = sequence(&[
        &oid(oids::SIGNED_DATA)?,
        &constructed(context(0), &[&signed_data]),
    ]);
    Ok(Signature {
        pkcs7,
        signature_value,
        timestamp_server,
    })
}

/// The certificate `key` signs Authenticode with: it must have one, and
/// that certificate must allow code signing. [`sign`] checks this itself;
/// callers use it to refuse a key before anything else is done with it.
pub fn signing_certificate(key: &dyn KeySource) -> Result<&Certificate, Error> {
    if key.key_algorithm() == KeyAlgorithm::Ed25519 {
        return Err(Error::Key(
            "an Ed25519 key can't sign Authenticode, which needs RSA or ECDSA; it makes Minisign \
             signatures (--format minisign, or `format = \"minisign\"` in the profile)"
                .into(),
        ));
    }
    let leaf = key.certificates().first().ok_or_else(|| {
        Error::Key(
            "Authenticode needs a signing certificate, and this key has none; give one with \
             --cert, or `cert` in the profile"
                .into(),
        )
    })?;
    check_certificate(leaf)?;
    Ok(leaf)
}

/// Refuses a signing certificate whose Extended Key Usage leaves out code
/// signing. (No EKU at all means any use, as Windows treats it.)
pub fn check_certificate(cert: &Certificate) -> Result<(), Error> {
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

/// What an existing Authenticode signature says about the file.
#[derive(Debug, Clone)]
pub struct ExistingSignature {
    /// The digest algorithm of the file hash, if it's one we support.
    pub file_digest_algorithm: Option<DigestAlgorithm>,
    /// The file hash the signature covers.
    pub file_digest: Vec<u8>,
    /// The signer's digest algorithm, if supported; the default for a new
    /// timestamp request.
    pub signer_digest_algorithm: Option<DigestAlgorithm>,
}

/// The parts of a SignedData we keep as they are when re-stamping.
struct SignedDataParts<'a> {
    before_signers: Vec<Tlv<'a>>,
    signer: Tlv<'a>,
    other_signers: Vec<Tlv<'a>>,
    encap: Tlv<'a>,
}

fn malformed(what: &str) -> Error {
    Error::Malformed(format!("the existing signature: {what}"))
}

fn digest_algorithm_of(alg_id: Tlv<'_>) -> Result<Option<DigestAlgorithm>, Error> {
    let id = parse_oid(
        Reader::new(alg_id.content)
            .expect(OID, "an algorithm")?
            .content,
    )?;
    Ok([
        DigestAlgorithm::Sha256,
        DigestAlgorithm::Sha384,
        DigestAlgorithm::Sha512,
    ]
    .into_iter()
    .find(|a| a.oid() == id))
}

fn split_signed_data(pkcs7: &[u8]) -> Result<SignedDataParts<'_>, Error> {
    let ci = read_single(pkcs7)?;
    let mut r = Reader::new(ci.content);
    if parse_oid(r.expect(OID, "a content type")?.content)? != oids::SIGNED_DATA {
        return Err(malformed("not signed data"));
    }
    let sd = read_single(r.expect(context(0), "signed data")?.content)?;
    let mut r = Reader::new(sd.content);
    let mut before_signers = Vec::new();
    let mut encap = None;
    let mut signer_set = None;
    while !r.is_empty() {
        let item = r.any()?;
        if item.tag == SET && encap.is_some() {
            signer_set = Some(item);
            break;
        }
        if item.tag == SEQUENCE && encap.is_none() {
            encap = Some(item);
        }
        before_signers.push(item);
    }
    let encap = encap.ok_or_else(|| malformed("no content"))?;
    let signer_set = signer_set.ok_or_else(|| malformed("no signer"))?;
    let mut signers = Reader::new(signer_set.content);
    let signer = signers.expect(SEQUENCE, "a signer")?;
    let mut other_signers = Vec::new();
    while !signers.is_empty() {
        other_signers.push(signers.any()?);
    }
    Ok(SignedDataParts {
        before_signers,
        signer,
        other_signers,
        encap,
    })
}

/// Reads the file hash and algorithms from an Authenticode signature.
pub fn read(pkcs7: &[u8]) -> Result<ExistingSignature, Error> {
    let parts = split_signed_data(pkcs7)?;
    // encapContentInfo: SEQUENCE { OID spcIndirectData, [0] { SpcIndirectDataContent } }
    let mut e = Reader::new(parts.encap.content);
    if parse_oid(e.expect(OID, "a content type")?.content)? != oids::SPC_INDIRECT_DATA {
        return Err(malformed("not Authenticode content"));
    }
    let indirect = read_single(e.expect(context(0), "Authenticode content")?.content)?;
    let mut i = Reader::new(indirect.content);
    i.expect(SEQUENCE, "the data type")?;
    let digest_info = i.expect(SEQUENCE, "the file digest")?;
    let mut d = Reader::new(digest_info.content);
    let file_digest_algorithm = digest_algorithm_of(d.expect(SEQUENCE, "a digest algorithm")?)?;
    let file_digest = d.expect(OCTET_STRING, "a digest")?.content.to_vec();

    let mut si = Reader::new(parts.signer.content);
    si.expect(INTEGER, "a signer version")?;
    si.any()?; // sid
    let signer_digest_algorithm = digest_algorithm_of(si.expect(SEQUENCE, "a digest algorithm")?)?;
    Ok(ExistingSignature {
        file_digest_algorithm,
        file_digest,
        signer_digest_algorithm,
    })
}

/// Attribute types that hold a timestamp: RFC 3161 (signtool's /tr) and
/// the legacy PKCS#9 counter-signature (signtool's /t).
fn is_timestamp_attribute(attr: Tlv<'_>) -> bool {
    let legacy = der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.6");
    Reader::new(attr.content)
        .expect(OID, "")
        .and_then(|o| parse_oid(o.content))
        .is_ok_and(|id| id == oids::RFC3161_COUNTER_SIGNATURE || id == legacy)
}

/// Timestamps an existing signature's value and puts the token in place of
/// any timestamp it had. Everything else, including nested signatures,
/// stays byte for byte as it was.
pub fn restamp(
    pkcs7: &[u8],
    timestamper: &dyn Timestamper,
    timestamp_digest: Option<DigestAlgorithm>,
) -> Result<(Vec<u8>, Stamp), Error> {
    let existing = read(pkcs7)?;
    let parts = split_signed_data(pkcs7)?;
    let mut r = Reader::new(parts.signer.content);
    let mut kept: Vec<&[u8]> = Vec::new();
    let mut signature_value = None;
    let mut unsigned = None;
    while !r.is_empty() {
        let item = r.any()?;
        if item.tag == context(1) {
            unsigned = Some(item);
            break;
        }
        if item.tag == OCTET_STRING {
            signature_value = Some(item.content);
        }
        kept.push(item.encoded);
    }
    let signature_value = signature_value.ok_or_else(|| malformed("no signature value"))?;

    let algorithm = timestamp_digest
        .or(existing.signer_digest_algorithm)
        .unwrap_or(DigestAlgorithm::Sha256);
    let stamp = timestamper.timestamp(algorithm, signature_value)?;

    let mut attrs: Vec<Vec<u8>> = Vec::new();
    if let Some(u) = unsigned {
        let mut a = Reader::new(u.content);
        while !a.is_empty() {
            let attr = a.any()?;
            if !is_timestamp_attribute(attr) {
                attrs.push(attr.encoded.to_vec());
            }
        }
    }
    attrs.push(counter_signature_attribute(&stamp.token)?);
    let mut unsigned_new = set_of(attrs);
    unsigned_new[0] = context(1);
    kept.push(&unsigned_new);
    let signer = sequence(&kept);

    let mut signers: Vec<&[u8]> = vec![&signer];
    signers.extend(parts.other_signers.iter().map(|t| t.encoded));
    let signer_set = constructed(SET, &signers);
    let mut sd_parts: Vec<&[u8]> = parts.before_signers.iter().map(|t| t.encoded).collect();
    sd_parts.push(&signer_set);
    let signed_data = sequence(&sd_parts);
    let pkcs7 = sequence(&[
        &oid(oids::SIGNED_DATA)?,
        &constructed(context(0), &[&signed_data]),
    ]);
    Ok((pkcs7, stamp))
}

/// SpcIndirectDataContent ::= SEQUENCE {
///     data          SpcAttributeTypeAndOptionalValue,
///     messageDigest DigestInfo }
fn indirect_data(
    subject: Subject,
    digest_alg: &[u8],
    file_digest: &[u8],
) -> Result<Vec<u8>, Error> {
    let data = match subject {
        Subject::PeImage => sequence(&[&oid(oids::SPC_PE_IMAGE_DATA)?, &pe_image_data()]),
        Subject::Msi => sequence(&[&oid(oids::SPC_SIPINFO)?, &msi_sip_info()]),
    };
    let digest_info = sequence(&[digest_alg, &tlv(OCTET_STRING, file_digest)]);
    Ok(sequence(&[&data, &digest_info]))
}

/// SpcPeImageData ::= SEQUENCE {
///     flags SpcPeImageFlags DEFAULT { includeResources },
///     file  [0] SpcLink OPTIONAL }
///
/// signtool (10.0.26100) writes empty flags and a file link holding an empty
/// unicode string; older versions wrote "<<<Obsolete>>>". Windows accepts
/// both. We match current signtool.
fn pe_image_data() -> Vec<u8> {
    let flags = tlv(BIT_STRING, &[0]);
    // SpcLink.file [2] EXPLICIT SpcString; SpcString.unicode [0] IMPLICIT BMPString.
    let empty = tlv(context_primitive(0), &[]);
    let link = constructed(context(2), &[&empty]);
    sequence(&[&flags, &constructed(context(0), &[&link])])
}

/// The Windows Installer SIP's class ID, {000C10F1-0000-0000-C000-000000000046},
/// in the GUID's byte order.
const MSI_SIP: [u8; 16] = [
    0xf1, 0x10, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

/// SpcSipInfo ::= SEQUENCE {
///     version INTEGER, sip OCTET STRING, reserved INTEGER x 5 }
///
/// Names the subject interface package that hashes the file: for MSI,
/// version 1, the MSI SIP and zeros, as signtool writes it.
fn msi_sip_info() -> Vec<u8> {
    let zero = small_integer(0);
    sequence(&[
        &small_integer(1),
        &tlv(OCTET_STRING, &MSI_SIP),
        &zero,
        &zero,
        &zero,
        &zero,
        &zero,
    ])
}

fn attribute(id: der::asn1::ObjectIdentifier, value: &[u8]) -> Result<Vec<u8>, Error> {
    Ok(sequence(&[
        &oid(id)?,
        &constructed(crate::asn1::SET, &[value]),
    ]))
}

/// The authenticated attributes Windows' signtool writes, in DER order.
fn signed_attributes(message_digest: &[u8], options: &SignOptions) -> Result<Vec<Vec<u8>>, Error> {
    // SpcSpOpusInfo ::= SEQUENCE {
    //     programName [0] EXPLICIT SpcString OPTIONAL,
    //     moreInfo    [1] EXPLICIT SpcLink OPTIONAL }
    let mut opus_parts = Vec::new();
    if let Some(name) = &options.description {
        let unicode = tlv(context_primitive(0), &utf16_be(name));
        opus_parts.push(constructed(context(0), &[&unicode]));
    }
    if let Some(url) = &options.url {
        if !url.is_ascii() {
            return Err(Error::Encoding("the URL must be plain ASCII".into()));
        }
        let link = tlv(context_primitive(0), url.as_bytes());
        opus_parts.push(constructed(context(1), &[&link]));
    }
    let opus_refs: Vec<&[u8]> = opus_parts.iter().map(Vec::as_slice).collect();

    Ok(vec![
        attribute(oids::CONTENT_TYPE, &oid(oids::SPC_INDIRECT_DATA)?)?,
        attribute(oids::SPC_SP_OPUS_INFO, &sequence(&opus_refs))?,
        attribute(
            oids::SPC_STATEMENT_TYPE,
            &sequence(&[&oid(oids::SPC_INDIVIDUAL_SP_KEY_PURPOSE)?]),
        )?,
        attribute(oids::MESSAGE_DIGEST, &tlv(OCTET_STRING, message_digest))?,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::DecodePem;

    fn fixture_cert(name: &str) -> Certificate {
        let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        Certificate::from_pem(std::fs::read(path).unwrap()).unwrap()
    }

    #[test]
    fn tls_certificate_is_refused() {
        let err = check_certificate(&fixture_cert("tls.pem")).unwrap_err();
        assert!(err.to_string().contains("isn't for code signing"), "{err}");
    }

    #[test]
    fn code_signing_certificate_is_accepted() {
        check_certificate(&fixture_cert("leaf.pem")).unwrap();
    }

    #[test]
    fn no_eku_means_any_use() {
        check_certificate(&fixture_cert("root.pem")).unwrap();
    }

    /// An Ed25519 key that even comes with a (code signing) certificate.
    struct Ed25519Key(Vec<Certificate>);

    impl KeySource for Ed25519Key {
        fn public_key(&self) -> &[u8] {
            &[]
        }
        fn key_algorithm(&self) -> KeyAlgorithm {
            KeyAlgorithm::Ed25519
        }
        fn certificates(&self) -> &[Certificate] {
            &self.0
        }
        fn sign(&self, _: Scheme, _: &[u8]) -> Result<Vec<u8>, Error> {
            panic!("an Ed25519 key must be refused before it's asked to sign")
        }
    }

    #[cfg(feature = "rustcrypto")]
    #[test]
    fn an_ed25519_key_is_refused_pointing_at_minisign() {
        let key = Ed25519Key(vec![fixture_cert("leaf.pem")]);
        let err = signing_certificate(&key).unwrap_err();
        assert!(matches!(err, Error::Key(_)), "{err}");
        assert!(err.to_string().contains("Minisign"), "{err}");
        let err = sign::<crate::backend::RustCrypto>(
            Subject::PeImage,
            &[0; 32],
            DigestAlgorithm::Sha256,
            &key,
            &SignOptions::default(),
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("Minisign"), "{err}");
        let err = signing_certificate(&Ed25519Key(Vec::new())).unwrap_err();
        assert!(err.to_string().contains("Minisign"), "{err}");
    }

    #[test]
    fn pe_image_data_matches_signtool() {
        // Copied from a file signed by signtool 10.0.26100.
        assert_eq!(
            pe_image_data(),
            [
                0x30, 0x09, 0x03, 0x01, 0x00, 0xa0, 0x04, 0xa2, 0x02, 0x80, 0x00
            ]
        );
    }
}
