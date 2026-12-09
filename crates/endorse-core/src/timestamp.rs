//! RFC 3161 timestamps for signatures.
//!
//! A timestamp server signs (time, hash of our signature value, our nonce).
//! The token is signed by the server, so it needs no secure channel: we
//! check the reply's status, that it covers our hash and nonce, and that
//! the token's own signature verifies against the server certificate it
//! carries. Whether that certificate chains to a trusted root is left to
//! whoever verifies the signed file (Windows, for Authenticode).
//!
//! HTTP lives behind [`Transport`], so this module has no network code.

use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use der::{Decode, Encode};
use x509_cert::Certificate;

use crate::asn1::{
    BOOLEAN, GENERALIZED_TIME, INTEGER, OCTET_STRING, OID, Reader, SEQUENCE, SET, Tlv, constructed,
    context, context_primitive, oid, parse_oid, read_single, sequence, tlv,
};
use crate::backend::CryptoBackend;
use crate::pace::{Attempt, Limits, Pacer};
use crate::{DigestAlgorithm, Error, oids};

/// The built-in timestamp server: a public RFC 3161 server whose
/// certificate chains to a root Windows trusts, used when no servers are
/// named. All plain HTTP. Certum's and Sectigo's servers aren't built in:
/// a provider's own server is the default for that provider's profiles
/// (see `endorse-config`), and Sectigo asks scripted clients to wait 15
/// seconds between requests, which endorse doesn't do.
pub const DEFAULT_SERVERS: [&str; 1] = ["http://timestamp.digicert.com"];

/// The longest wait a server may ask for (HTTP `Retry-After`) and still be
/// asked again. A server that asks for longer is left for the next one.
pub const MAX_RETRY_AFTER: Duration = Duration::from_secs(30);

/// A timestamp token and the server that issued it.
#[derive(Debug, Clone)]
pub struct Stamp {
    /// The token: a DER ContentInfo holding SignedData.
    pub token: Vec<u8>,
    /// The URL of the server that issued it.
    pub server: String,
}

/// Something that can timestamp data, from any thread.
pub trait Timestamper: Send + Sync {
    /// Returns a timestamp token over the `algorithm` hash of `data`.
    fn timestamp(&self, algorithm: DigestAlgorithm, data: &[u8]) -> Result<Stamp, Error>;
}

/// Why a request didn't get a reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportError {
    pub message: String,
    /// Worth asking the same server again: timeouts, refused or dropped
    /// connections, HTTP 429 and 5xx. Not for other HTTP 4xx or
    /// unsupported URLs.
    pub retryable: bool,
    /// How long the server asked the client to wait before asking again
    /// (HTTP `Retry-After`), when it said.
    pub retry_after: Option<Duration>,
}

impl TransportError {
    pub fn retryable(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retryable: true,
            retry_after: None,
        }
    }

    pub fn permanent(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retryable: false,
            retry_after: None,
        }
    }

    /// The same error, saying how long the server asked the client to wait.
    pub fn with_retry_after(mut self, wait: Option<Duration>) -> Self {
        self.retry_after = wait;
        self
    }
}

/// Sends an RFC 3161 request and returns the server's reply body, from
/// any thread.
pub trait Transport: Send + Sync {
    fn post(&self, url: &str, request: &[u8]) -> Result<Vec<u8>, TransportError>;
}

/// An RFC 3161 client. Each server gets a few attempts with growing waits
/// when it can't be reached, then the next is tried; a reply that fails
/// our checks moves straight on, since asking again won't fix it. A server
/// that asks the client to wait (HTTP 429 or 5xx with `Retry-After`) is
/// waited for, up to [`MAX_RETRY_AFTER`] unless changed; one that asks for longer is
/// left for the next server. The data
/// timestamped (a signature value) stays the same throughout, so retries
/// never need the signing key. After a server fails, later requests start
/// from the one that last worked.
///
/// The client can be shared between threads. Each server has its own
/// [`Pacer`]: a few requests to it at once, and when it asks one caller
/// to wait, every caller of that server waits.
pub struct Rfc3161<B, T> {
    urls: Vec<String>,
    transport: T,
    limits: Limits,
    sleep: fn(Duration),
    /// One per URL, in the same order.
    pacers: Vec<Pacer>,
    start: AtomicUsize,
    backend: PhantomData<fn() -> B>,
}

/// Requests in progress at once to one timestamp server.
pub const CONCURRENT_PER_SERVER: usize = 2;

impl<B, T> Rfc3161<B, T> {
    /// A client for `urls`, or for [`DEFAULT_SERVERS`] when `urls` is empty.
    /// Three attempts per server, waiting 1 s then 2 s between them, and
    /// [`CONCURRENT_PER_SERVER`] requests to a server at once.
    pub fn new(urls: Vec<String>, transport: T) -> Self {
        let urls = if urls.is_empty() {
            DEFAULT_SERVERS.iter().map(|s| (*s).to_string()).collect()
        } else {
            urls
        };
        Self {
            urls,
            transport,
            limits: Limits {
                concurrent: CONCURRENT_PER_SERVER,
                attempts: 3,
                backoff: Duration::from_secs(1),
                max_wait: MAX_RETRY_AFTER,
            },
            sleep: std::thread::sleep,
            pacers: Vec::new(),
            start: AtomicUsize::new(0),
            backend: PhantomData,
        }
        .repaced()
    }

    /// Attempts per server (at least 1).
    pub fn with_attempts(mut self, attempts: u32) -> Self {
        self.limits.attempts = attempts.max(1);
        self.repaced()
    }

    /// The first wait between attempts; it doubles after each.
    pub fn with_backoff(mut self, backoff: Duration) -> Self {
        self.limits.backoff = backoff;
        self.repaced()
    }

    /// Requests in progress at once to one server (at least 1).
    pub fn with_concurrent(mut self, concurrent: usize) -> Self {
        self.limits.concurrent = concurrent.max(1);
        self.repaced()
    }

    /// The longest wait a server may ask for and still be asked again;
    /// [`MAX_RETRY_AFTER`] unless changed.
    pub fn with_max_wait(mut self, max_wait: Duration) -> Self {
        self.limits.max_wait = max_wait;
        self.repaced()
    }

    /// How each server's requests are paced.
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Replaces the sleep between attempts (tests use a no-op).
    pub fn with_sleep(mut self, sleep: fn(Duration)) -> Self {
        self.sleep = sleep;
        self.repaced()
    }

    /// Fresh pacers for the current limits and sleep. Only used while the
    /// client is being built, before any request shares their state.
    fn repaced(mut self) -> Self {
        let sleep = self.sleep;
        self.pacers = self
            .urls
            .iter()
            .map(|_| Pacer::new(self.limits).with_sleep(Arc::new(sleep)))
            .collect();
        self
    }

    pub fn urls(&self) -> &[String] {
        &self.urls
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }
}

impl<B: CryptoBackend, T: Transport> Rfc3161<B, T> {
    /// Checks that some server answers with a valid token before a signing
    /// key is used, by timestamping a throwaway value. Returns the server
    /// that answered; later requests start from it.
    pub fn preflight(&self) -> Result<String, Error> {
        self.timestamp(DigestAlgorithm::Sha256, b"endorse preflight")
            .map(|stamp| stamp.server)
    }

    /// One server, with retries for failures worth retrying.
    fn try_server(
        &self,
        url: &str,
        pacer: &Pacer,
        algorithm: DigestAlgorithm,
        imprint: &[u8],
    ) -> Result<Vec<u8>, String> {
        let tried = pacer.attempt(|n| {
            // A fresh nonce per attempt, so a reply can only answer this request.
            let nonce = match new_nonce() {
                Ok(nonce) => nonce,
                Err(e) => return Attempt::Failed(e.to_string()),
            };
            let request = match encode_request(algorithm, imprint, &nonce) {
                Ok(request) => request,
                Err(e) => return Attempt::Failed(e.to_string()),
            };
            let posted = {
                let _slot = pacer.enter();
                self.transport.post(url, &request)
            };
            match posted {
                Ok(reply) => match check_reply::<B>(&reply, algorithm, imprint, &nonce) {
                    Ok(token) => Attempt::Done(token),
                    // The outer error already says "timestamping failed".
                    Err(Error::Timestamp(msg)) => Attempt::Failed(msg),
                    Err(other) => Attempt::Failed(other.to_string()),
                },
                // A wait the server asked for replaces the usual one, and
                // holds off this server's other callers too.
                Err(e) if e.retryable && e.retry_after.is_some() => {
                    Attempt::Wait(e.message, e.retry_after)
                }
                Err(e) if e.retryable => Attempt::Retry(e.message),
                Err(e) if n > 1 => Attempt::Failed(format!("{} (after {n} attempts)", e.message)),
                Err(e) => Attempt::Failed(e.message),
            }
        });
        tried.map_err(|stopped| match stopped.note() {
            Some(note) => format!("{} ({note})", stopped.into_error()),
            None => stopped.into_error(),
        })
    }
}

impl<B: CryptoBackend, T: Transport> Timestamper for Rfc3161<B, T> {
    fn timestamp(&self, algorithm: DigestAlgorithm, data: &[u8]) -> Result<Stamp, Error> {
        if self.urls.is_empty() {
            return Err(Error::Timestamp("no timestamp server given".into()));
        }
        let imprint = B::digest(algorithm, data);
        let first = self.start.load(Ordering::Relaxed);
        let mut failures = Vec::new();
        for i in 0..self.urls.len() {
            let index = (first + i) % self.urls.len();
            let url = &self.urls[index];
            match self.try_server(url, &self.pacers[index], algorithm, imprint.as_bytes()) {
                Ok(token) => {
                    self.start.store(index, Ordering::Relaxed);
                    return Ok(Stamp {
                        token,
                        server: url.clone(),
                    });
                }
                Err(msg) => failures.push(format!("{url}: {msg}")),
            }
        }
        Err(Error::Timestamp(failures.join("; ")))
    }
}

/// A positive, minimally encoded 64-bit nonce (INTEGER content).
fn new_nonce() -> Result<[u8; 8], Error> {
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|e| Error::Timestamp(format!("no random numbers: {e}")))?;
    // First byte 0x40..=0x7f: positive and without a redundant leading byte.
    nonce[0] = (nonce[0] & 0x3f) | 0x40;
    Ok(nonce)
}

/// TimeStampReq ::= SEQUENCE {
///     version        INTEGER { v1(1) },
///     messageImprint MessageImprint,
///     reqPolicy      TSAPolicyId OPTIONAL,
///     nonce          INTEGER OPTIONAL,
///     certReq        BOOLEAN DEFAULT FALSE,
///     extensions     [0] IMPLICIT Extensions OPTIONAL }
pub fn encode_request(
    algorithm: DigestAlgorithm,
    imprint: &[u8],
    nonce: &[u8],
) -> Result<Vec<u8>, Error> {
    let message_imprint = sequence(&[
        &crate::asn1::algorithm(algorithm.oid())?,
        &tlv(OCTET_STRING, imprint),
    ]);
    let version = crate::asn1::small_integer(1);
    Ok(sequence(&[
        &version,
        &message_imprint,
        &tlv(INTEGER, nonce),
        // Ask for the server's certificate in the token: Windows needs it.
        &tlv(BOOLEAN, &[0xff]),
    ]))
}

/// What a timestamp token says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenInfo {
    /// The time, as the GeneralizedTime text (e.g. `20261206101500Z`).
    pub gen_time: String,
    /// Whether the token's signature was checked here. It isn't for
    /// algorithms this crate can't verify (SHA-1 digests, curves other than
    /// P-256 and P-384); Windows still checks those.
    pub signature_checked: bool,
}

/// Checks a server's reply and returns the token to embed.
pub fn check_reply<B: CryptoBackend>(
    reply: &[u8],
    algorithm: DigestAlgorithm,
    imprint: &[u8],
    nonce: &[u8],
) -> Result<Vec<u8>, Error> {
    // TimeStampResp ::= SEQUENCE { status PKIStatusInfo, timeStampToken OPTIONAL }
    let resp = read_single(reply)?;
    if resp.tag != SEQUENCE {
        return Err(Error::Malformed(
            "the reply isn't a timestamp response".into(),
        ));
    }
    let mut r = Reader::new(resp.content);
    check_status(r.expect(SEQUENCE, "PKIStatusInfo")?)?;
    let token = r.expect(SEQUENCE, "a timestamp token")?;
    inspect_token::<B>(token.encoded, Some((algorithm, imprint)), Some(nonce))?;
    Ok(token.encoded.to_vec())
}

/// PKIStatusInfo ::= SEQUENCE { status PKIStatus, statusString PKIFreeText OPTIONAL,
///                              failInfo PKIFailureInfo OPTIONAL }
fn check_status(info: Tlv<'_>) -> Result<(), Error> {
    let mut r = Reader::new(info.content);
    let status = r.expect(INTEGER, "a status")?;
    // granted (0) or grantedWithMods (1)
    if status.content == [0] || status.content == [1] {
        return Ok(());
    }
    let mut text = Vec::new();
    if let Some(strings) = r.optional(SEQUENCE)? {
        let mut s = Reader::new(strings.content);
        while !s.is_empty() {
            text.push(String::from_utf8_lossy(s.any()?.content).into_owned());
        }
    }
    // The server's own words: on one line, and marked, since a project's
    // file may name the server and so choose what it says.
    let detail = if text.is_empty() {
        String::new()
    } else {
        format!(
            ": {}",
            crate::mark::written(&crate::one_line(&text.join(" ")))
        )
    };
    Err(Error::Timestamp(format!(
        "the server refused the request (status {:?}){detail}",
        status.content
    )))
}

/// Parses a token and checks it: that it holds TSTInfo, covers `expected`
/// (algorithm and hash) and `nonce` when given, and that its signature
/// verifies against the signing certificate included in it.
pub fn inspect_token<B: CryptoBackend>(
    token: &[u8],
    expected: Option<(DigestAlgorithm, &[u8])>,
    nonce: Option<&[u8]>,
) -> Result<TokenInfo, Error> {
    // ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT SignedData }
    let ci = read_single(token)?;
    let mut r = Reader::new(ci.content);
    if parse_oid(r.expect(OID, "a content type")?.content)? != oids::SIGNED_DATA {
        return Err(Error::Timestamp("the token isn't signed data".into()));
    }
    let explicit = r.expect(context(0), "signed data")?;
    let sd = read_single(explicit.content)?;
    let mut r = Reader::new(sd.content);
    r.expect(INTEGER, "a version")?;
    r.expect(SET, "digest algorithms")?;
    // EncapsulatedContentInfo ::= SEQUENCE { eContentType OID, eContent [0] EXPLICIT OCTET STRING }
    let encap = r.expect(SEQUENCE, "encapsulated content")?;
    let mut e = Reader::new(encap.content);
    if parse_oid(e.expect(OID, "a content type")?.content)? != oids::TST_INFO {
        return Err(Error::Timestamp(
            "the token doesn't hold timestamp information".into(),
        ));
    }
    let econtent = e.expect(context(0), "timestamp information")?;
    let tst_octets = read_single(econtent.content)?;
    if tst_octets.tag != OCTET_STRING {
        return Err(Error::Malformed(
            "timestamp information isn't an OCTET STRING".into(),
        ));
    }
    let tst_info = tst_octets.content;
    let certificates = r.optional(context(0))?;
    r.optional(context(1))?; // CRLs
    let signer_infos = r.expect(SET, "signer information")?;
    let signer_info = Reader::new(signer_infos.content).expect(SEQUENCE, "a signer")?;

    let gen_time = check_tst_info(tst_info, expected, nonce)?;
    let certs = match certificates {
        Some(c) => parse_certificates(c.content)?,
        None => Vec::new(),
    };
    let signature_checked = verify_signer::<B>(signer_info, tst_info, &certs)?;
    Ok(TokenInfo {
        gen_time,
        signature_checked,
    })
}

/// TSTInfo ::= SEQUENCE { version, policy, messageImprint, serialNumber,
///     genTime, accuracy OPTIONAL, ordering DEFAULT FALSE, nonce OPTIONAL,
///     tsa [0] OPTIONAL, extensions [1] OPTIONAL }
fn check_tst_info(
    der: &[u8],
    expected: Option<(DigestAlgorithm, &[u8])>,
    nonce: Option<&[u8]>,
) -> Result<String, Error> {
    let seq = read_single(der)?;
    let mut r = Reader::new(seq.content);
    r.expect(INTEGER, "a version")?;
    r.expect(OID, "a policy")?;
    let imprint = r.expect(SEQUENCE, "a message imprint")?;
    r.expect(INTEGER, "a serial number")?;
    let gen_time = r.expect(GENERALIZED_TIME, "a time")?;
    r.optional(SEQUENCE)?; // accuracy
    r.optional(BOOLEAN)?; // ordering
    let got_nonce = r.optional(INTEGER)?;

    if let Some((algorithm, hash)) = expected {
        let mut m = Reader::new(imprint.content);
        let alg = m.expect(SEQUENCE, "a hash algorithm")?;
        let alg_oid = parse_oid(
            Reader::new(alg.content)
                .expect(OID, "a hash algorithm")?
                .content,
        )?;
        let value = m.expect(OCTET_STRING, "a hash")?;
        if alg_oid != algorithm.oid() || value.content != hash {
            return Err(Error::Timestamp(
                "the token covers different data than requested".into(),
            ));
        }
    }
    if let Some(want) = nonce
        && got_nonce.map(|n| n.content) != Some(want)
    {
        return Err(Error::Timestamp(
            "the token's nonce doesn't match the request".into(),
        ));
    }
    String::from_utf8(gen_time.content.to_vec()).map_err(|_| Error::Malformed("bad time".into()))
}

fn parse_certificates(content: &[u8]) -> Result<Vec<Certificate>, Error> {
    let mut r = Reader::new(content);
    let mut out = Vec::new();
    while !r.is_empty() {
        let item = r.any()?;
        // Other certificate choices (attribute certificates) are skipped.
        if item.tag == SEQUENCE {
            out.push(
                Certificate::from_der(item.encoded)
                    .map_err(|e| Error::Malformed(format!("certificate in token: {e}")))?,
            );
        }
    }
    Ok(out)
}

/// The digest algorithms we can check, by OID.
fn digest_from_oid(id: der::asn1::ObjectIdentifier) -> Option<DigestAlgorithm> {
    [
        DigestAlgorithm::Sha256,
        DigestAlgorithm::Sha384,
        DigestAlgorithm::Sha512,
    ]
    .into_iter()
    .find(|a| a.oid() == id)
}

/// Signature algorithms we can check: rsaEncryption and
/// sha*WithRSAEncryption, id-ecPublicKey and ecdsa-with-SHA*. Which key
/// type it is comes from the certificate.
fn is_supported_signature(id: der::asn1::ObjectIdentifier) -> bool {
    id == oids::RSA_ENCRYPTION
        || id == oids::EC_PUBLIC_KEY
        || [
            "1.2.840.113549.1.1.11",
            "1.2.840.113549.1.1.12",
            "1.2.840.113549.1.1.13",
            "1.2.840.10045.4.3.2",
            "1.2.840.10045.4.3.3",
            "1.2.840.10045.4.3.4",
        ]
        .iter()
        .any(|s| der::asn1::ObjectIdentifier::new(s).is_ok_and(|o| o == id))
}

/// SignerInfo ::= SEQUENCE { version, sid, digestAlgorithm,
///     signedAttrs [0] IMPLICIT, signatureAlgorithm, signature, unsignedAttrs [1] }
///
/// Returns whether the signature was checked (false when the algorithm is
/// one we can't check).
fn verify_signer<B: CryptoBackend>(
    signer: Tlv<'_>,
    tst_info: &[u8],
    certs: &[Certificate],
) -> Result<bool, Error> {
    let mut r = Reader::new(signer.content);
    r.expect(INTEGER, "a version")?;
    let sid = r.any()?;
    let digest_alg = r.expect(SEQUENCE, "a digest algorithm")?;
    let digest_oid = parse_oid(
        Reader::new(digest_alg.content)
            .expect(OID, "a digest algorithm")?
            .content,
    )?;
    let attrs = r.expect(context(0), "signed attributes")?;
    let sig_alg = r.expect(SEQUENCE, "a signature algorithm")?;
    let sig_oid = parse_oid(
        Reader::new(sig_alg.content)
            .expect(OID, "a signature algorithm")?
            .content,
    )?;
    let signature = r.expect(OCTET_STRING, "a signature")?;

    let Some(algorithm) = digest_from_oid(digest_oid) else {
        return Ok(false);
    };
    // The messageDigest attribute must be the hash of the TSTInfo.
    let mut a = Reader::new(attrs.content);
    let mut message_digest = None;
    while !a.is_empty() {
        let attr = a.expect(SEQUENCE, "an attribute")?;
        let mut ar = Reader::new(attr.content);
        if parse_oid(ar.expect(OID, "an attribute type")?.content)? == oids::MESSAGE_DIGEST {
            let values = ar.expect(SET, "attribute values")?;
            message_digest = Some(
                Reader::new(values.content)
                    .expect(OCTET_STRING, "a digest")?
                    .content,
            );
        }
    }
    let message_digest = message_digest
        .ok_or_else(|| Error::Timestamp("the token's signature has no message digest".into()))?;
    if message_digest != B::digest(algorithm, tst_info).as_bytes() {
        return Err(Error::Timestamp(
            "the token's message digest doesn't match its content".into(),
        ));
    }
    if !is_supported_signature(sig_oid) {
        return Ok(false);
    }

    let cert = find_signer(sid, certs)?;
    // The signature covers the attributes encoded as a SET, not [0].
    let mut attrs_set = attrs.encoded.to_vec();
    attrs_set[0] = SET;
    let attrs_digest = B::digest(algorithm, &attrs_set);
    let spki = cert.tbs_certificate().subject_public_key_info().to_der()?;
    use crate::KeyAlgorithm::{EcP256, EcP384, Rsa};
    if !matches!(
        crate::KeyAlgorithm::of_spki(&spki),
        Some(Rsa | EcP256 | EcP384)
    ) {
        return Ok(false); // a key type we can't check; Windows still does
    }
    B::verify(&spki, algorithm, attrs_digest.as_bytes(), signature.content).map_err(|_| {
        Error::Timestamp(
            "the token's signature doesn't verify against the server's certificate".into(),
        )
    })?;
    Ok(true)
}

/// Finds the certificate a SignerIdentifier names: issuer and serial number,
/// or [0] subject key identifier.
fn find_signer<'c>(sid: Tlv<'_>, certs: &'c [Certificate]) -> Result<&'c Certificate, Error> {
    let found = if sid.tag == SEQUENCE {
        let mut r = Reader::new(sid.content);
        let issuer = r.expect(SEQUENCE, "an issuer")?.encoded;
        let serial = r.expect(INTEGER, "a serial number")?.encoded;
        certs.iter().find(|c| {
            let t = c.tbs_certificate();
            t.issuer().to_der().is_ok_and(|i| i == issuer)
                && t.serial_number().to_der().is_ok_and(|s| s == serial)
        })
    } else if sid.tag == context_primitive(0) {
        certs
            .iter()
            .find(|c| subject_key_id(c).is_some_and(|k| k == sid.content))
    } else {
        None
    };
    found.ok_or_else(|| {
        Error::Timestamp("the token doesn't include the server's certificate".into())
    })
}

fn subject_key_id(cert: &Certificate) -> Option<Vec<u8>> {
    let ski = der::asn1::ObjectIdentifier::new_unwrap("2.5.29.14");
    let ext = cert
        .tbs_certificate()
        .extensions()?
        .iter()
        .find(|e| e.extn_id == ski)?;
    let inner = read_single(ext.extn_value.as_bytes()).ok()?;
    (inner.tag == OCTET_STRING).then(|| inner.content.to_vec())
}

/// The unsigned attribute that carries a timestamp in an Authenticode
/// SignerInfo, as signtool writes it.
pub fn counter_signature_attribute(token: &[u8]) -> Result<Vec<u8>, Error> {
    Ok(sequence(&[
        &oid(oids::RFC3161_COUNTER_SIGNATURE)?,
        &constructed(SET, &[token]),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_servers_refusal_is_quoted_on_one_line_and_marked() {
        // PKIStatusInfo: rejection (2), and the server's own words (UTF8String).
        let words = crate::asn1::tlv(0x0c, b"no guess\n::here");
        let info = crate::asn1::sequence(&[
            &crate::asn1::small_integer(2),
            &crate::asn1::sequence(&[&words]),
        ]);
        let Err(Error::Timestamp(message)) = check_status(read_single(&info).unwrap()) else {
            panic!("refused");
        };
        let written: Vec<&str> = crate::mark::parts(&message)
            .filter_map(|p| match p {
                crate::mark::Part::Written(t) => Some(t),
                crate::mark::Part::Other(_) => None,
            })
            .collect();
        assert_eq!(written, ["no guess\\u{a}::here"]);
        assert_eq!(
            crate::mark::plain(&message),
            "the server refused the request (status [2]): no guess\\u{a}::here"
        );
    }

    #[test]
    fn default_servers_are_plain_http() {
        assert!(!DEFAULT_SERVERS.is_empty());
        assert!(DEFAULT_SERVERS.iter().all(|s| s.starts_with("http://")));
    }

    #[test]
    fn request_shape() {
        let req = encode_request(
            DigestAlgorithm::Sha256,
            &[0xab; 32],
            &[0x41, 1, 2, 3, 4, 5, 6, 7],
        )
        .unwrap();
        let top = read_single(&req).unwrap();
        let mut r = Reader::new(top.content);
        assert_eq!(r.expect(INTEGER, "v").unwrap().content, [1]);
        let imprint = r.expect(SEQUENCE, "imprint").unwrap();
        let mut m = Reader::new(imprint.content);
        m.expect(SEQUENCE, "alg").unwrap();
        assert_eq!(m.expect(OCTET_STRING, "hash").unwrap().content, [0xab; 32]);
        assert_eq!(
            r.expect(INTEGER, "nonce").unwrap().content,
            [0x41, 1, 2, 3, 4, 5, 6, 7]
        );
        assert_eq!(r.expect(BOOLEAN, "certReq").unwrap().content, [0xff]);
        assert!(r.is_empty());
    }

    #[test]
    fn nonces_are_positive_and_minimal() {
        for _ in 0..100 {
            let n = new_nonce().unwrap();
            assert!((0x40..=0x7f).contains(&n[0]));
        }
        assert_ne!(new_nonce().unwrap(), new_nonce().unwrap());
    }

    #[cfg(feature = "rustcrypto")]
    #[test]
    fn refused_status_is_reported() {
        use crate::backend::RustCrypto;
        // status rejection (2), statusString "bad request"
        let status = sequence(&[
            &tlv(INTEGER, &[2]),
            &sequence(&[&tlv(0x0c, b"bad request")]),
        ]);
        let reply = sequence(&[&status]);
        let err = check_reply::<RustCrypto>(&reply, DigestAlgorithm::Sha256, &[0; 32], &[0x41])
            .unwrap_err();
        assert!(
            err.to_string().contains("refused") && err.to_string().contains("bad request"),
            "{err}"
        );
    }

    #[cfg(feature = "rustcrypto")]
    #[test]
    fn garbage_reply_is_an_error() {
        use crate::backend::RustCrypto;
        for reply in [
            &b"<html>proxy error</html>"[..],
            &[],
            &[0x30, 0x03, 0x02, 0x01],
        ] {
            assert!(
                check_reply::<RustCrypto>(reply, DigestAlgorithm::Sha256, &[0; 32], &[0x41])
                    .is_err()
            );
        }
    }
}
