//! The Authenticode signature: a CMS (PKCS#7) SignedData whose content is a
//! Microsoft SpcIndirectDataContent holding the file's digest.
//!
//! Only the hash of the signed attributes is handed to the key source, so a
//! remote signer never sees the file.

use der::Encode;

use crate::asn1::{
    BIT_STRING, OCTET_STRING, algorithm, constructed, content_of, context, context_primitive, oid,
    sequence, set_of, small_integer, tlv, utf16_be,
};
use crate::backend::CryptoBackend;
use crate::timestamp::{Timestamper, counter_signature_attribute};
use crate::{DigestAlgorithm, Error, KeyAlgorithm, KeySource, oids};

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
}

/// A finished signature, ready to embed.
#[derive(Debug, Clone)]
pub struct Signature {
    /// The DER-encoded ContentInfo (PKCS#7 SignedData).
    pub pkcs7: Vec<u8>,
    /// The raw signature value, which an RFC 3161 timestamp covers.
    pub signature_value: Vec<u8>,
    /// Whether a timestamp was added.
    pub timestamped: bool,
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
    let leaf = certs
        .first()
        .ok_or_else(|| Error::Key("the key source has no certificate".into()))?;
    let KeyAlgorithm::Rsa = key.key_algorithm();

    let digest_alg = algorithm(digest_algorithm.oid())?;
    let indirect = indirect_data(subject, &digest_alg, file_digest)?;

    // Authenticode hashes the SpcIndirectDataContent's content octets, not
    // its outer SEQUENCE tag and length.
    let message_digest = B::digest(digest_algorithm, content_of(&indirect));
    let attrs = signed_attributes(message_digest.as_bytes(), options)?;
    // The signature covers the attributes encoded as a SET ...
    let attrs_set = set_of(attrs.clone());
    let attrs_digest = B::digest(digest_algorithm, &attrs_set);
    let signature_value = key.sign_digest(digest_algorithm, attrs_digest.as_bytes())?;

    let spki = leaf.tbs_certificate().subject_public_key_info().to_der()?;
    B::verify_rsa_pkcs1v15(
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
    let unsigned = match timestamper {
        Some(ts) => {
            let alg = options.timestamp_digest.unwrap_or(digest_algorithm);
            let token = ts.timestamp(alg, &signature_value)?;
            Some(constructed(
                context(1),
                &[&counter_signature_attribute(&token)?],
            ))
        }
        None => None,
    };
    let rsa = algorithm(oids::RSA_ENCRYPTION)?;
    let sig_octets = tlv(OCTET_STRING, &signature_value);
    let version = small_integer(1);
    let mut parts: Vec<&[u8]> = vec![
        &version,
        &issuer_and_serial,
        &digest_alg,
        &attrs_implicit,
        &rsa,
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
        timestamped: unsigned.is_some(),
    })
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
