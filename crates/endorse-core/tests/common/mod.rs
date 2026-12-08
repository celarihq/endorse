//! Shared test helpers: fixtures and a fake RFC 3161 timestamp server.
#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use der::{Decode, Encode};
use endorse_core::asn1::{
    self, INTEGER, OCTET_STRING, Reader, SEQUENCE, constructed, context, read_single, sequence,
    set_of, small_integer, tlv,
};
use endorse_core::file_key::FileKey;
use endorse_core::timestamp::{Transport, TransportError};
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::signature::SignatureEncoding;
use rsa::signature::hazmat::PrehashSigner;
use sha2::Digest as _;
use x509_cert::Certificate;

pub const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

/// A `RefCell` for fakes that must be shared between threads, as keys,
/// web clients and transports must: `borrow` and `borrow_mut` lock it.
pub struct Locked<T>(Mutex<T>);

impl<T> Locked<T> {
    pub fn new(value: T) -> Self {
        Self(Mutex::new(value))
    }

    pub fn borrow(&self) -> MutexGuard<'_, T> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn borrow_mut(&self) -> MutexGuard<'_, T> {
        self.borrow()
    }
}

/// A `Cell` for fakes that must be shared between threads.
pub struct LockedCell<T: Copy>(Mutex<T>);

impl<T: Copy> LockedCell<T> {
    pub fn new(value: T) -> Self {
        Self(Mutex::new(value))
    }

    pub fn get(&self) -> T {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn set(&self, value: T) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = value;
    }
}

pub fn fixture(name: &str) -> PathBuf {
    Path::new(FIXTURES).join(name)
}

pub fn test_key() -> FileKey {
    FileKey::from_pem(
        &fs::read_to_string(fixture("leaf.key")).unwrap(),
        &fs::read_to_string(fixture("chain.pem")).unwrap(),
    )
    .unwrap()
}

/// What a remote signer holding the test key returns for a digest: an RSA
/// PKCS#1 v1.5 signature over it, made here with the `rsa` crate directly.
pub fn sign_digest_with_test_key(
    algorithm: endorse_core::DigestAlgorithm,
    digest: &[u8],
) -> Vec<u8> {
    use endorse_core::DigestAlgorithm;
    let key =
        rsa::PrivateKey::from_pkcs8_pem(&fs::read_to_string(fixture("leaf.key")).unwrap()).unwrap();
    match algorithm {
        DigestAlgorithm::Sha256 => SigningKey::<sha2::Sha256>::new(key).sign_prehash(digest),
        DigestAlgorithm::Sha384 => SigningKey::<sha2::Sha384>::new(key).sign_prehash(digest),
        DigestAlgorithm::Sha512 => SigningKey::<sha2::Sha512>::new(key).sign_prehash(digest),
        other => panic!("unexpected digest {other:?}"),
    }
    .unwrap()
    .to_vec()
}

/// A scratch folder per test, removed at the end.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("endorse-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    pub fn entries(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Ways the fake server can misbehave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    None,
    /// Answer with a different nonce.
    WrongNonce,
    /// Timestamp a different hash.
    WrongImprint,
    /// Corrupt the token's signature.
    BadSignature,
    /// Leave the server certificate out of the token.
    NoCertificate,
    /// Refuse with status "rejection".
    Refuse,
    /// Fail at the transport level, every time (worth retrying).
    Unreachable,
    /// Fail at the transport level this many times, then answer.
    Flaky(usize),
    /// Answer HTTP 404 (not worth retrying).
    NotFound,
    /// Answer HTTP 429 asking the client to wait `seconds` this many times,
    /// then answer.
    SlowDown {
        times: usize,
        seconds: u64,
    },
}

/// An RFC 3161 server in memory, signing with the test TSA key.
pub struct FakeTsa {
    pub fault: Fault,
    pub requests: LockedCell<usize>,
    key: rsa::PrivateKey,
    cert: Certificate,
}

impl FakeTsa {
    pub fn new(fault: Fault) -> Self {
        let key = rsa::PrivateKey::from_pkcs8_pem(&fs::read_to_string(fixture("tsa.key")).unwrap())
            .unwrap();
        let cert =
            Certificate::from_der(&pem_der(&fs::read_to_string(fixture("tsa.pem")).unwrap()))
                .unwrap();
        Self {
            fault,
            requests: LockedCell::new(0),
            key,
            cert,
        }
    }

    fn reply(&self, request: &[u8]) -> Vec<u8> {
        if self.fault == Fault::Refuse {
            let status = sequence(&[&tlv(INTEGER, &[2]), &sequence(&[&tlv(0x0c, b"not today")])]);
            return sequence(&[&status]);
        }
        // TimeStampReq: version, messageImprint, nonce, certReq
        let req = read_single(request).unwrap();
        let mut r = Reader::new(req.content);
        r.expect(INTEGER, "version").unwrap();
        let mut imprint = r.expect(SEQUENCE, "imprint").unwrap().encoded.to_vec();
        let mut nonce = r.expect(INTEGER, "nonce").unwrap().content.to_vec();
        if self.fault == Fault::WrongNonce {
            nonce[1] ^= 1;
        }
        if self.fault == Fault::WrongImprint {
            let last = imprint.len() - 1;
            imprint[last] ^= 1;
        }

        let tst_info = sequence(&[
            &small_integer(1),
            &asn1::oid(der::asn1::ObjectIdentifier::new_unwrap("1.2.3.4.5")).unwrap(),
            &imprint,
            &tlv(INTEGER, &[0x01, 0x23]),
            &tlv(asn1::GENERALIZED_TIME, b"20261206120000Z"),
            &tlv(INTEGER, &nonce),
        ]);
        let tst_digest = sha2::Sha256::digest(&tst_info);
        let attrs = vec![
            attribute(
                "1.2.840.113549.1.9.3",
                &asn1::oid(der::asn1::ObjectIdentifier::new_unwrap(
                    "1.2.840.113549.1.9.16.1.4",
                ))
                .unwrap(),
            ),
            attribute("1.2.840.113549.1.9.4", &tlv(OCTET_STRING, &tst_digest)),
        ];
        let attrs_set = set_of(attrs);
        let attrs_digest = sha2::Sha256::digest(&attrs_set);
        let mut signature = SigningKey::<sha2::Sha256>::new(self.key.clone())
            .sign_prehash(&attrs_digest)
            .unwrap()
            .to_vec();
        if self.fault == Fault::BadSignature {
            signature[10] ^= 0xff;
        }
        let mut attrs_implicit = attrs_set;
        attrs_implicit[0] = context(0);

        let sha256 = asn1::algorithm(der::asn1::ObjectIdentifier::new_unwrap(
            "2.16.840.1.101.3.4.2.1",
        ))
        .unwrap();
        let sid = sequence(&[
            &self.cert.tbs_certificate().issuer().to_der().unwrap(),
            &self
                .cert
                .tbs_certificate()
                .serial_number()
                .to_der()
                .unwrap(),
        ]);
        let signer_info = sequence(&[
            &small_integer(1),
            &sid,
            &sha256,
            &attrs_implicit,
            &asn1::algorithm(der::asn1::ObjectIdentifier::new_unwrap(
                "1.2.840.113549.1.1.1",
            ))
            .unwrap(),
            &tlv(OCTET_STRING, &signature),
        ]);
        let encap = sequence(&[
            &asn1::oid(der::asn1::ObjectIdentifier::new_unwrap(
                "1.2.840.113549.1.9.16.1.4",
            ))
            .unwrap(),
            &constructed(context(0), &[&tlv(OCTET_STRING, &tst_info)]),
        ]);
        let cert_der = self.cert.to_der().unwrap();
        let mut parts: Vec<&[u8]> = Vec::new();
        let version = small_integer(3);
        let digests = constructed(asn1::SET, &[&sha256]);
        let certs = constructed(context(0), &[&cert_der]);
        let signers = constructed(asn1::SET, &[&signer_info]);
        parts.push(&version);
        parts.push(&digests);
        parts.push(&encap);
        if self.fault != Fault::NoCertificate {
            parts.push(&certs);
        }
        parts.push(&signers);
        let signed_data = sequence(&parts);
        let token = sequence(&[
            &asn1::oid(der::asn1::ObjectIdentifier::new_unwrap(
                "1.2.840.113549.1.7.2",
            ))
            .unwrap(),
            &constructed(context(0), &[&signed_data]),
        ]);
        let status = sequence(&[&tlv(INTEGER, &[0])]);
        sequence(&[&status, &token])
    }
}

impl Transport for FakeTsa {
    fn post(&self, _url: &str, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        let n = self.requests.get() + 1;
        self.requests.set(n);
        match self.fault {
            Fault::Unreachable => Err(TransportError::retryable("connection refused")),
            Fault::Flaky(failures) if n <= failures => {
                Err(TransportError::retryable("connection reset"))
            }
            Fault::NotFound => Err(TransportError::permanent("HTTP 404 Not Found")),
            Fault::SlowDown { times, seconds } if n <= times => {
                Err(TransportError::retryable("HTTP 429 Too Many Requests")
                    .with_retry_after(Some(std::time::Duration::from_secs(seconds))))
            }
            _ => Ok(self.reply(request)),
        }
    }
}

/// Tries each fake server in turn: lets a test give fallbacks.
pub struct Servers(pub Vec<FakeTsa>);

impl Transport for Servers {
    fn post(&self, url: &str, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        let i: usize = url.trim_start_matches("fake://").parse().unwrap();
        self.0[i].post(url, request)
    }
}

fn attribute(id: &str, value: &[u8]) -> Vec<u8> {
    sequence(&[
        &asn1::oid(der::asn1::ObjectIdentifier::new_unwrap(id)).unwrap(),
        &constructed(asn1::SET, &[value]),
    ])
}

fn pem_der(pem: &str) -> Vec<u8> {
    der::pem::decode_vec(pem.trim().as_bytes()).unwrap().1
}

/// The timestamp token inside a signed PE file's signature, if any.
pub fn embedded_token(pe: &[u8]) -> Option<Vec<u8>> {
    let pe_off = u32::from_le_bytes(pe[0x3c..0x40].try_into().unwrap()) as usize;
    let dir = pe_off + 24 + 112 + 32; // PE32+ certificate table entry
    let table = u32::from_le_bytes(pe[dir..dir + 4].try_into().unwrap()) as usize;
    token_in(asn1::read_tlv(&pe[table + 8..]).unwrap().0.encoded)
}

/// The timestamp token in a PKCS#7 signature, if any.
pub fn token_in(pkcs7: &[u8]) -> Option<Vec<u8>> {
    let pkcs7 = read_single(pkcs7).unwrap();
    let mut r = Reader::new(pkcs7.content);
    r.any().unwrap(); // contentType
    let sd = read_single(r.any().unwrap().content).unwrap();
    let mut r = Reader::new(sd.content);
    for _ in 0..4 {
        r.any().unwrap(); // version, digestAlgorithms, encapContentInfo, certificates
    }
    let signers = r.expect(asn1::SET, "signers").unwrap();
    let signer = Reader::new(signers.content).any().unwrap();
    let mut r = Reader::new(signer.content);
    for _ in 0..6 {
        r.any().unwrap();
    }
    let unsigned = r.optional(context(1)).unwrap()?;
    let attr = Reader::new(unsigned.content).any().unwrap();
    let mut a = Reader::new(attr.content);
    a.any().unwrap(); // the attribute's OID
    let values = a.any().unwrap();
    Some(Reader::new(values.content).any().unwrap().encoded.to_vec())
}
