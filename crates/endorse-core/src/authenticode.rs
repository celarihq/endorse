//! The Authenticode signature: a CMS (PKCS#7) SignedData whose content is a
//! Microsoft SpcIndirectDataContent holding the file's digest.
//!
//! Only the signed attributes (which hold the file's digest) are handed to
//! the key source, so a remote signer never sees the file.

use der::{Decode, Encode};
use x509_cert::Certificate;

use crate::asn1::{
    BIT_STRING, OCTET_STRING, algorithm, constructed, content_of, context, context_primitive, oid,
    sequence, set_of, small_integer, tlv, unsigned_integer, utf16_be,
};
use crate::asn1::{INTEGER, OID, Reader, SEQUENCE, SET, Tlv, parse_oid, read_single, read_tlv};
use crate::backend::CryptoBackend;
use crate::request::{Checked, Request};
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
    /// The signature's index among the file's signatures, written as a
    /// signed attribute (PKCS#9 sequenceNumber). Set by append; signtool
    /// writes it on every signature but the first, so `None` for a first
    /// signature.
    pub sequence_number: Option<u32>,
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
/// With `options.sequence_number`, the signed attributes carry it, as
/// signtool writes them for a signature added beside others.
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
    let signature_value = key.sign_request(
        scheme,
        &Request::Authenticode {
            content: &indirect,
            attributes: &attrs_set,
        },
    )?;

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

/// Whether an unsigned attribute holds signatures nested in this one, as
/// `signtool sign /as` adds them.
fn is_nested_signature_attribute(attr: Tlv<'_>) -> bool {
    Reader::new(attr.content)
        .expect(OID, "")
        .and_then(|o| parse_oid(o.content))
        .is_ok_and(|id| id == oids::NESTED_SIGNATURE)
}

/// The first signer of a SignedData, split where its unsigned attributes
/// begin.
struct FirstSigner<'a> {
    /// Everything before the unsigned attributes, as it was.
    kept: Vec<&'a [u8]>,
    signature_value: &'a [u8],
    /// The unsigned attributes, if it has any.
    unsigned: Vec<Tlv<'a>>,
}

fn first_signer<'a>(parts: &SignedDataParts<'a>) -> Result<FirstSigner<'a>, Error> {
    let mut r = Reader::new(parts.signer.content);
    let mut kept: Vec<&[u8]> = Vec::new();
    let mut signature_value = None;
    let mut unsigned = Vec::new();
    while !r.is_empty() {
        let item = r.any()?;
        if item.tag == context(1) {
            let mut a = Reader::new(item.content);
            while !a.is_empty() {
                unsigned.push(a.any()?);
            }
            break;
        }
        if item.tag == OCTET_STRING {
            signature_value = Some(item.content);
        }
        kept.push(item.encoded);
    }
    Ok(FirstSigner {
        kept,
        signature_value: signature_value.ok_or_else(|| malformed("no signature value"))?,
        unsigned,
    })
}

/// The SignedData again, with `unsigned` as its first signer's unsigned
/// attributes in place of the ones it had. Everything else is kept byte
/// for byte.
fn with_unsigned_attributes(
    parts: &SignedDataParts<'_>,
    signer: &FirstSigner<'_>,
    unsigned: Vec<Vec<u8>>,
) -> Result<Vec<u8>, Error> {
    let mut unsigned_new = set_of(unsigned);
    unsigned_new[0] = context(1);
    let mut signer_parts = signer.kept.clone();
    signer_parts.push(&unsigned_new);
    let signer = sequence(&signer_parts);

    let mut signers: Vec<&[u8]> = vec![&signer];
    signers.extend(parts.other_signers.iter().map(|t| t.encoded));
    let signer_set = constructed(SET, &signers);
    let mut sd_parts: Vec<&[u8]> = parts.before_signers.iter().map(|t| t.encoded).collect();
    sd_parts.push(&signer_set);
    let signed_data = sequence(&sd_parts);
    Ok(sequence(&[
        &oid(oids::SIGNED_DATA)?,
        &constructed(context(0), &[&signed_data]),
    ]))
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
    let signer = first_signer(&parts)?;

    let algorithm = timestamp_digest
        .or(existing.signer_digest_algorithm)
        .unwrap_or(DigestAlgorithm::Sha256);
    let stamp = timestamper.timestamp(algorithm, signer.signature_value)?;

    let mut attrs: Vec<Vec<u8>> = signer
        .unsigned
        .iter()
        .filter(|attr| !is_timestamp_attribute(**attr))
        .map(|attr| attr.encoded.to_vec())
        .collect();
    attrs.push(counter_signature_attribute(&stamp.token)?);
    let pkcs7 = with_unsigned_attributes(&parts, &signer, attrs)?;
    Ok((pkcs7, stamp))
}

/// Puts `added_pkcs7`, a whole signature of its own, beside the signature
/// in `primary_pkcs7`, as `signtool sign /as` does: it goes in the primary
/// signer's nested-signature attribute, which is added if there is none.
/// The primary's signed attributes, signature value and other unsigned
/// attributes (its timestamp, say) stay byte for byte as they were.
pub fn nest(primary_pkcs7: &[u8], added_pkcs7: &[u8]) -> Result<Vec<u8>, Error> {
    let added = read_single(added_pkcs7)?;
    let parts = split_signed_data(primary_pkcs7)?;
    let signer = first_signer(&parts)?;

    let mut attrs: Vec<Vec<u8>> = Vec::with_capacity(signer.unsigned.len() + 1);
    let mut pending = Some(added.encoded);
    for attr in &signer.unsigned {
        match pending {
            // Into the first nested-signature attribute; any others are
            // kept as they are.
            Some(new) if is_nested_signature_attribute(*attr) => {
                let mut a = Reader::new(attr.content);
                let id = a.expect(OID, "an attribute type")?;
                let values = a.expect(SET, "attribute values")?;
                if !a.is_empty() {
                    return Err(malformed("trailing bytes in a nested signature"));
                }
                let mut v = Reader::new(values.content);
                let mut all = Vec::new();
                while !v.is_empty() {
                    all.push(v.any()?.encoded.to_vec());
                }
                all.push(new.to_vec());
                attrs.push(sequence(&[id.encoded, &set_of(all)]));
                pending = None;
            }
            _ => attrs.push(attr.encoded.to_vec()),
        }
    }
    if let Some(new) = pending {
        attrs.push(sequence(&[
            &oid(oids::NESTED_SIGNATURE)?,
            &set_of(vec![new.to_vec()]),
        ]));
    }
    with_unsigned_attributes(&parts, &signer, attrs)
}

/// How many signatures `pkcs7` holds: its own, and those nested in its
/// first signer as `signtool sign /as` adds them. Signatures nested inside
/// those aren't counted.
pub fn signature_count(pkcs7: &[u8]) -> Result<usize, Error> {
    let parts = split_signed_data(pkcs7)?;
    let signer = first_signer(&parts)?;
    let mut count = 1;
    for attr in signer
        .unsigned
        .iter()
        .filter(|a| is_nested_signature_attribute(**a))
    {
        let mut a = Reader::new(attr.content);
        a.expect(OID, "an attribute type")?;
        let mut v = Reader::new(a.expect(SET, "attribute values")?.content);
        while !v.is_empty() {
            v.any()?;
            count += 1;
        }
    }
    Ok(count)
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

/// The authenticated attributes Windows' signtool writes (sorted into DER
/// order by the caller's SET). A signature added beside others also gets
/// its index as a PKCS#9 sequenceNumber, as `signtool sign /as` writes it;
/// a first signature doesn't.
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

    let mut attrs = vec![
        attribute(oids::CONTENT_TYPE, &oid(oids::SPC_INDIRECT_DATA)?)?,
        attribute(oids::SPC_SP_OPUS_INFO, &sequence(&opus_refs))?,
        attribute(
            oids::SPC_STATEMENT_TYPE,
            &sequence(&[&oid(oids::SPC_INDIVIDUAL_SP_KEY_PURPOSE)?]),
        )?,
        attribute(oids::MESSAGE_DIGEST, &tlv(OCTET_STRING, message_digest))?,
    ];
    if let Some(n) = options.sequence_number {
        attrs.push(attribute(oids::SEQUENCE_NUMBER, &unsigned_integer(n))?);
    }
    Ok(attrs)
}

/// Checks an Authenticode signing request (see [`crate::request::check`]).
/// Its content and attributes are read only far enough to build them again
/// as [`sign`] does; the rebuild must equal what was sent, byte for byte,
/// so any difference in form the reading lets through is caught there.
pub(crate) fn check_request<B: CryptoBackend>(
    content: &[u8],
    attributes: &[u8],
    scheme: Scheme,
    key: &dyn KeySource,
) -> Result<Checked, Error> {
    let digest = match scheme {
        Scheme::RsaPkcs1v15(d) | Scheme::Ecdsa(d) => d,
        Scheme::Ed25519 => {
            return Err(Error::Key(format!(
                "Authenticode signs with RSA or ECDSA, not {scheme}"
            )));
        }
    };
    let key_algorithm = key.key_algorithm();
    if !scheme.fits(key_algorithm) {
        return Err(scheme.unfit(key_algorithm));
    }

    let (subject, file_digest) =
        read_indirect_data(content, digest).map_err(in_request("content"))?;
    if indirect_data(subject, &algorithm(digest.oid())?, file_digest)? != content {
        return Err(bad_request("content isn't what endorse writes"));
    }

    let read = read_signed_attributes(attributes).map_err(in_request("attributes"))?;
    let message_digest = read
        .message_digest
        .ok_or_else(|| bad_request("attributes have no message digest"))?;
    // The content was rebuilt above, so it is one well-formed TLV.
    if message_digest != B::digest(digest, content_of(content)).as_bytes() {
        return Err(bad_request("message digest doesn't match its content"));
    }
    let options = SignOptions {
        description: read.description,
        url: read.url,
        timestamp_digest: None,
        sequence_number: read.sequence_number,
    };
    if set_of(signed_attributes(message_digest, &options)?) != attributes {
        return Err(bad_request("attributes aren't what endorse writes"));
    }
    Ok(Checked::Authenticode {
        subject,
        digest,
        file_digest: file_digest.to_vec(),
        description: options.description,
        url: options.url,
        sequence_number: options.sequence_number,
    })
}

/// The file digest in a request's content, which must hold a `digest`
/// hash; the content isn't otherwise checked.
pub(crate) fn request_file_digest(
    content: &[u8],
    digest: DigestAlgorithm,
) -> Result<Vec<u8>, Error> {
    read_indirect_data(content, digest)
        .map(|(_, file_digest)| file_digest.to_vec())
        .map_err(in_request("content"))
}

fn bad_request(what: &str) -> Error {
    Error::Malformed(format!("the request's {what}"))
}

/// Names the part of a request a reading error was in.
fn in_request(part: &'static str) -> impl Fn(Error) -> Error {
    move |e| match e {
        Error::Malformed(m) => Error::Malformed(format!("the request's {part}: {m}")),
        other => other,
    }
}

/// The subject and file digest in a request's SpcIndirectDataContent,
/// which must hold a `digest` hash.
fn read_indirect_data(content: &[u8], digest: DigestAlgorithm) -> Result<(Subject, &[u8]), Error> {
    let (top, rest) = read_tlv(content)?;
    if !rest.is_empty() {
        return Err(Error::Malformed("trailing bytes after it".into()));
    }
    if top.tag != SEQUENCE {
        return Err(Error::Malformed("it isn't a SEQUENCE".into()));
    }
    let mut r = Reader::new(top.content);
    let data = r.expect(SEQUENCE, "the data type")?;
    let digest_info = r.expect(SEQUENCE, "the file digest")?;
    let data_type = parse_oid(
        Reader::new(data.content)
            .expect(OID, "the data type")?
            .content,
    )?;
    let subject = if data_type == oids::SPC_PE_IMAGE_DATA {
        Subject::PeImage
    } else if data_type == oids::SPC_SIPINFO {
        Subject::Msi
    } else {
        return Err(Error::Unsupported(format!(
            "the request's content is of type {data_type}, which endorse doesn't sign"
        )));
    };
    let mut d = Reader::new(digest_info.content);
    let found = digest_algorithm_of(d.expect(SEQUENCE, "a digest algorithm")?)?;
    if found != Some(digest) {
        return Err(Error::Malformed(format!(
            "its file digest is {}, not {digest} as the signature scheme says",
            found.map_or("another algorithm".to_string(), |a| a.to_string())
        )));
    }
    let file_digest = d.expect(OCTET_STRING, "a digest")?.content;
    if file_digest.len() != digest.output_len() {
        return Err(Error::Malformed(format!(
            "its file digest is {} bytes; {digest} gives {}",
            file_digest.len(),
            digest.output_len()
        )));
    }
    Ok((subject, file_digest))
}

/// What a request's signed attributes hold that the rebuild needs.
#[derive(Default)]
struct RequestAttributes<'a> {
    message_digest: Option<&'a [u8]>,
    description: Option<String>,
    url: Option<String>,
    sequence_number: Option<u32>,
}

/// Reads a request's signed attributes: each of those [`signed_attributes`]
/// writes at most once, and nothing else.
fn read_signed_attributes(attributes: &[u8]) -> Result<RequestAttributes<'_>, Error> {
    let (set, rest) = read_tlv(attributes)?;
    if !rest.is_empty() {
        return Err(Error::Malformed("trailing bytes after them".into()));
    }
    if set.tag != SET {
        return Err(Error::Malformed("they aren't a SET".into()));
    }
    let mut out = RequestAttributes::default();
    let mut seen = Vec::new();
    let mut r = Reader::new(set.content);
    while !r.is_empty() {
        let mut a = Reader::new(r.expect(SEQUENCE, "an attribute")?.content);
        let id = parse_oid(a.expect(OID, "an attribute type")?.content)?;
        let mut values = Reader::new(a.expect(SET, "attribute values")?.content);
        let value = values.any()?;
        if !values.is_empty() || !a.is_empty() {
            return Err(Error::Malformed(format!("attribute {id} isn't one value")));
        }
        if seen.contains(&id) {
            return Err(Error::Malformed(format!("attribute {id} appears twice")));
        }
        seen.push(id);
        if id == oids::CONTENT_TYPE || id == oids::SPC_STATEMENT_TYPE {
            // Fixed values, which the rebuild checks.
        } else if id == oids::SPC_SP_OPUS_INFO {
            (out.description, out.url) = read_opus_info(value)?;
        } else if id == oids::MESSAGE_DIGEST {
            if value.tag != OCTET_STRING {
                return Err(Error::Malformed(
                    "the message digest isn't an OCTET STRING".into(),
                ));
            }
            out.message_digest = Some(value.content);
        } else if id == oids::SEQUENCE_NUMBER {
            out.sequence_number = Some(read_u32(value)?);
        } else {
            return Err(Error::Malformed(format!(
                "attribute {id} isn't one endorse writes"
            )));
        }
    }
    Ok(out)
}

/// The description and URL in an SpcSpOpusInfo, as [`signed_attributes`]
/// writes them.
fn read_opus_info(value: Tlv<'_>) -> Result<(Option<String>, Option<String>), Error> {
    if value.tag != SEQUENCE {
        return Err(Error::Malformed(
            "the program information isn't a SEQUENCE".into(),
        ));
    }
    let mut r = Reader::new(value.content);
    let description = match r.optional(context(0))? {
        Some(name) => {
            let unicode = read_single(name.content)?;
            if unicode.tag != context_primitive(0) {
                return Err(Error::Malformed(
                    "the description isn't a Unicode string".into(),
                ));
            }
            let (pairs, odd) = unicode.content.as_chunks::<2>();
            if !odd.is_empty() {
                return Err(Error::Malformed(
                    "the description has an odd number of bytes for UTF-16".into(),
                ));
            }
            let units = pairs.iter().map(|c| u16::from_be_bytes(*c));
            Some(
                char::decode_utf16(units)
                    .collect::<Result<String, _>>()
                    .map_err(|_| Error::Malformed("the description isn't valid UTF-16".into()))?,
            )
        }
        None => None,
    };
    let url = match r.optional(context(1))? {
        Some(link) => {
            let url = read_single(link.content)?;
            if url.tag != context_primitive(0) {
                return Err(Error::Malformed("the URL isn't a URL link".into()));
            }
            if !url.content.is_ascii() {
                return Err(Error::Malformed("the URL isn't plain ASCII".into()));
            }
            Some(url.content.iter().map(|b| char::from(*b)).collect())
        }
        None => None,
    };
    if !r.is_empty() {
        return Err(Error::Malformed(
            "the program information holds more than a description and a URL".into(),
        ));
    }
    Ok((description, url))
}

/// A non-negative INTEGER that fits in 32 bits.
fn read_u32(value: Tlv<'_>) -> Result<u32, Error> {
    let bad = || Error::Malformed("the sequence number isn't a 32-bit unsigned integer".into());
    let c = value.content;
    if value.tag != INTEGER || c.is_empty() || c.len() > 5 || c[0] & 0x80 != 0 {
        return Err(bad());
    }
    let n = c.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
    u32::try_from(n).map_err(|_| bad())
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

    #[cfg(feature = "rustcrypto")]
    fn signature_over(digest_algorithm: DigestAlgorithm) -> Vec<u8> {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        let key = crate::file_key::FileKey::from_pem(
            &std::fs::read_to_string(format!("{dir}/leaf.key")).unwrap(),
            &std::fs::read_to_string(format!("{dir}/chain.pem")).unwrap(),
        )
        .unwrap();
        let digest = vec![0x5a; digest_algorithm.output_len()];
        sign::<crate::backend::RustCrypto>(
            Subject::PeImage,
            &digest,
            digest_algorithm,
            &key,
            &SignOptions::default(),
            None,
        )
        .unwrap()
        .pkcs7
    }

    /// The first signer's fields before its unsigned attributes, and those
    /// attributes.
    #[cfg(feature = "rustcrypto")]
    fn first_signer_of(pkcs7: &[u8]) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let parts = split_signed_data(pkcs7).unwrap();
        let signer = first_signer(&parts).unwrap();
        (
            signer.kept.iter().map(|k| k.to_vec()).collect(),
            signer.unsigned.iter().map(|a| a.encoded.to_vec()).collect(),
        )
    }

    /// The values of each nested-signature attribute, in order.
    #[cfg(feature = "rustcrypto")]
    fn nested_values(pkcs7: &[u8]) -> Vec<Vec<Vec<u8>>> {
        let (_, unsigned) = first_signer_of(pkcs7);
        unsigned
            .iter()
            .filter(|a| is_nested_signature_attribute(read_single(a).unwrap()))
            .map(|a| {
                let mut r = Reader::new(read_single(a).unwrap().content);
                r.expect(OID, "").unwrap();
                let mut v = Reader::new(r.expect(SET, "").unwrap().content);
                let mut values = Vec::new();
                while !v.is_empty() {
                    values.push(v.any().unwrap().encoded.to_vec());
                }
                values
            })
            .collect()
    }

    #[cfg(feature = "rustcrypto")]
    #[test]
    fn nest_adds_one_attribute_with_its_values_in_der_order() {
        let primary = signature_over(DigestAlgorithm::Sha256);
        let longer = signature_over(DigestAlgorithm::Sha512);
        let shorter = signature_over(DigestAlgorithm::Sha384);
        assert!(longer.len() > shorter.len());
        assert_eq!(signature_count(&primary).unwrap(), 1);
        assert!(nested_values(&primary).is_empty());

        let two = nest(&primary, &longer).unwrap();
        assert_eq!(signature_count(&two).unwrap(), 2);
        assert_eq!(nested_values(&two), [vec![longer.clone()]]);
        // The added attribute is the nested-signature type.
        let (_, unsigned) = first_signer_of(&two);
        assert_eq!(unsigned.len(), 1);
        assert_eq!(
            unsigned[0],
            sequence(&[
                &oid(oids::NESTED_SIGNATURE).unwrap(),
                &set_of(vec![longer.clone()])
            ])
        );

        // Added later but shorter, so first: a SET OF is sorted, as signtool
        // stores it, whatever order the signatures were added in.
        let three = nest(&two, &shorter).unwrap();
        assert_eq!(signature_count(&three).unwrap(), 3);
        assert_eq!(nested_values(&three), [vec![shorter, longer]]);

        // Only the unsigned attributes changed.
        assert_eq!(first_signer_of(&three).0, first_signer_of(&primary).0);
        let p = split_signed_data(&primary).unwrap();
        let t = split_signed_data(&three).unwrap();
        let encoded = |v: &[Tlv<'_>]| v.iter().map(|x| x.encoded.to_vec()).collect::<Vec<_>>();
        assert_eq!(encoded(&t.before_signers), encoded(&p.before_signers));
        assert_eq!(read(&three).unwrap().file_digest, vec![0x5a; 32]);
    }

    #[cfg(feature = "rustcrypto")]
    #[test]
    fn nest_keeps_the_other_unsigned_attributes() {
        let primary = signature_over(DigestAlgorithm::Sha256);
        let added = signature_over(DigestAlgorithm::Sha384);
        let parts = split_signed_data(&primary).unwrap();
        let signer = first_signer(&parts).unwrap();
        // A stand-in timestamp, and a second nested-signature attribute, as
        // a tool other than signtool might write.
        let timestamp = sequence(&[
            &oid(oids::RFC3161_COUNTER_SIGNATURE).unwrap(),
            &set_of(vec![sequence(&[&small_integer(7)])]),
        ]);
        let nested_attribute = |alg| {
            sequence(&[
                &oid(oids::NESTED_SIGNATURE).unwrap(),
                &set_of(vec![signature_over(alg)]),
            ])
        };
        let stamped = with_unsigned_attributes(
            &parts,
            &signer,
            vec![
                timestamp.clone(),
                nested_attribute(DigestAlgorithm::Sha512),
                nested_attribute(DigestAlgorithm::Sha256),
            ],
        )
        .unwrap();
        let before = nested_values(&stamped);
        assert_eq!(before.len(), 2);
        assert_eq!(signature_count(&stamped).unwrap(), 3);

        let nested = nest(&stamped, &added).unwrap();
        let (kept, unsigned) = first_signer_of(&nested);
        assert_eq!(kept, first_signer_of(&primary).0);
        assert_eq!(unsigned.len(), 3);
        assert!(unsigned.contains(&timestamp), "the timestamp is kept");
        // Added to the first nested attribute; the second is as it was. (The
        // attributes are sorted again, so the two may swap places.)
        let mut after = nested_values(&nested);
        after.sort();
        let mut first = before[0].clone();
        first.push(added);
        first.sort();
        let mut expected = vec![first, before[1].clone()];
        expected.sort();
        assert_eq!(after, expected);
        assert_eq!(signature_count(&nested).unwrap(), 4);
    }

    #[test]
    fn nest_refuses_what_isnt_a_signature() {
        assert!(nest(&[0x30, 0x00], &[0x30, 0x00]).is_err());
        assert!(signature_count(&[0x30, 0x00]).is_err());
    }

    /// A key that is only its type: enough for checking requests.
    #[cfg(feature = "rustcrypto")]
    struct Bare(KeyAlgorithm);

    #[cfg(feature = "rustcrypto")]
    impl KeySource for Bare {
        fn public_key(&self) -> &[u8] {
            &[]
        }
        fn key_algorithm(&self) -> KeyAlgorithm {
            self.0
        }
        fn certificates(&self) -> &[Certificate] {
            &[]
        }
        fn sign(&self, _: Scheme, _: &[u8]) -> Result<Vec<u8>, Error> {
            panic!("checks don't sign")
        }
    }

    /// A request's content and its attributes (unsorted), as `sign` builds
    /// them for a PE file.
    #[cfg(feature = "rustcrypto")]
    fn request_parts(digest: DigestAlgorithm, options: &SignOptions) -> (Vec<u8>, Vec<Vec<u8>>) {
        let content = indirect_data(
            Subject::PeImage,
            &algorithm(digest.oid()).unwrap(),
            &vec![0x5a; digest.output_len()],
        )
        .unwrap();
        let attributes = attributes_for(&content, digest, options);
        (content, attributes)
    }

    #[cfg(feature = "rustcrypto")]
    fn attributes_for(
        content: &[u8],
        digest: DigestAlgorithm,
        options: &SignOptions,
    ) -> Vec<Vec<u8>> {
        let md = crate::backend::RustCrypto::digest(digest, content_of(content));
        signed_attributes(md.as_bytes(), options).unwrap()
    }

    #[cfg(feature = "rustcrypto")]
    fn check_rsa(content: &[u8], attributes: &[u8], scheme: Scheme) -> Result<Checked, Error> {
        check_request::<crate::backend::RustCrypto>(
            content,
            attributes,
            scheme,
            &Bare(KeyAlgorithm::Rsa),
        )
    }

    #[cfg(feature = "rustcrypto")]
    fn refused(content: &[u8], attributes: &[u8], scheme: Scheme, expected: &str) {
        let err = check_rsa(content, attributes, scheme).unwrap_err();
        assert!(err.to_string().contains(expected), "{err}");
    }

    #[cfg(feature = "rustcrypto")]
    #[test]
    fn requests_that_arent_what_endorse_writes_are_refused() {
        let d = DigestAlgorithm::Sha256;
        let scheme = Scheme::RsaPkcs1v15(d);
        let options = SignOptions {
            description: Some("My App".into()),
            url: Some("https://example.com".into()),
            ..SignOptions::default()
        };
        let (content, attrs) = request_parts(d, &options);
        let good = set_of(attrs.clone());
        check_rsa(&content, &good, scheme).unwrap();

        // An attribute endorse doesn't write.
        let mut extra = attrs.clone();
        extra.push(attribute(oids::SIGNED_DATA, &crate::asn1::NULL).unwrap());
        refused(
            &content,
            &set_of(extra),
            scheme,
            "attribute 1.2.840.113549.1.7.2 isn't one endorse writes",
        );

        // One it does write, twice.
        let mut twice = attrs.clone();
        twice.push(attrs[1].clone());
        refused(&content, &set_of(twice), scheme, "appears twice");

        // A message digest over other content.
        let other_content =
            indirect_data(Subject::PeImage, &algorithm(d.oid()).unwrap(), &[0x11; 32]).unwrap();
        let other = attributes_for(&other_content, d, &options);
        refused(
            &content,
            &set_of(other),
            scheme,
            "message digest doesn't match its content",
        );

        // The right attributes, out of DER order.
        let mut sorted = attrs.clone();
        sorted.sort();
        let reversed: Vec<&[u8]> = sorted.iter().rev().map(Vec::as_slice).collect();
        refused(
            &content,
            &constructed(SET, &reversed),
            scheme,
            "attributes aren't what endorse writes",
        );

        // Trailing bytes after either part.
        let mut long_content = content.clone();
        long_content.push(0);
        refused(&long_content, &good, scheme, "content: trailing bytes");
        let mut long_attrs = good.clone();
        long_attrs.push(0);
        refused(&content, &long_attrs, scheme, "attributes: trailing bytes");

        // Arbitrary bytes for content.
        let junk = b"please sign these bytes".to_vec();
        refused(&junk, &good, scheme, "the request's content");
        let junk = tlv(SEQUENCE, b"please sign these bytes");
        refused(&junk, &good, scheme, "the request's content");

        // A description that isn't UTF-16.
        let mut odd = attrs.clone();
        let unicode = tlv(context_primitive(0), b"abc");
        let opus = sequence(&[&constructed(context(0), &[&unicode])]);
        odd[1] = attribute(oids::SPC_SP_OPUS_INFO, &opus).unwrap();
        refused(&content, &set_of(odd), scheme, "odd number of bytes");
    }

    #[cfg(feature = "rustcrypto")]
    #[test]
    fn content_other_than_endorses_is_refused() {
        let d = DigestAlgorithm::Sha256;
        let scheme = Scheme::RsaPkcs1v15(d);
        let digest_info = sequence(&[
            &algorithm(d.oid()).unwrap(),
            &tlv(OCTET_STRING, &[0x5a; 32]),
        ]);
        // SpcPeImageData as older signtool wrote it: the file link is the
        // string "<<<Obsolete>>>".
        let obsolete = tlv(context_primitive(0), &utf16_be("<<<Obsolete>>>"));
        let pe_data = sequence(&[
            &tlv(BIT_STRING, &[0]),
            &constructed(context(0), &[&constructed(context(2), &[&obsolete])]),
        ]);
        let content = sequence(&[
            &sequence(&[&oid(oids::SPC_PE_IMAGE_DATA).unwrap(), &pe_data]),
            &digest_info,
        ]);
        let attrs = set_of(attributes_for(&content, d, &SignOptions::default()));
        refused(
            &content,
            &attrs,
            scheme,
            "content isn't what endorse writes",
        );

        // Content of a type endorse doesn't sign.
        let content = sequence(&[&sequence(&[&oid(oids::SIGNED_DATA).unwrap()]), &digest_info]);
        let attrs = set_of(attributes_for(&content, d, &SignOptions::default()));
        refused(&content, &attrs, scheme, "which endorse doesn't sign");
    }

    #[cfg(feature = "rustcrypto")]
    #[test]
    fn requests_under_the_wrong_scheme_are_refused() {
        let (content, attrs) = request_parts(DigestAlgorithm::Sha256, &SignOptions::default());
        let attrs = set_of(attrs);
        // The content holds a SHA-256 hash; the scheme says SHA-384.
        refused(
            &content,
            &attrs,
            Scheme::RsaPkcs1v15(DigestAlgorithm::Sha384),
            "file digest is SHA-256, not SHA-384",
        );
        // Ed25519 never signs Authenticode, even with an Ed25519 key.
        let err = check_request::<crate::backend::RustCrypto>(
            &content,
            &attrs,
            Scheme::Ed25519,
            &Bare(KeyAlgorithm::Ed25519),
        )
        .unwrap_err();
        assert!(matches!(err, Error::Key(_)), "{err}");
        assert!(err.to_string().contains("RSA or ECDSA"), "{err}");
        // A scheme that doesn't fit the key.
        refused(
            &content,
            &attrs,
            Scheme::Ecdsa(DigestAlgorithm::Sha256),
            "an RSA key can't sign with ECDSA",
        );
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
