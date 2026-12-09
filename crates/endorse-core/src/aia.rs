//! Missing intermediate certificates, fetched from the Authority
//! Information Access (AIA) link in the certificate they issued.
//!
//! A signature should carry the chain up to the root, or Windows may not
//! trust it offline. Key sources often have only the signing certificate:
//! Certum sends just that, and tokens may hold no intermediates. Windows
//! itself fills the gap from the AIA link, and so does this.
//!
//! A downloaded certificate is used only if it really issued the one below
//! it: its subject is that certificate's issuer, it's a CA, and its key
//! verifies that certificate's signature. The root is never added.

use der::asn1::ObjectIdentifier;
use der::oid::AssociatedOid;
use der::{Decode, DecodePem, Encode};
use x509_cert::Certificate;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{AuthorityInfoAccessSyntax, BasicConstraints};

use crate::backend::CryptoBackend;
use crate::{DigestAlgorithm, Error, KeyAlgorithm, KeySource, Scheme, one_line};

/// id-ad-caIssuers: where the issuer's certificate can be downloaded.
const CA_ISSUERS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.2");

/// Issuers fetched at most, which is more than real chains have.
const MAX_FETCHED: usize = 4;

/// Downloads a certificate from an AIA URL.
pub trait Fetch {
    fn get(&self, url: &str) -> Result<Vec<u8>, String>;
}

/// The result of [`complete`].
#[derive(Debug)]
pub struct Completion {
    /// The chain, with any fetched intermediates added.
    pub chain: Vec<Certificate>,
    /// The URLs intermediates came from, in order.
    pub fetched: Vec<String>,
    /// Why the chain may still be missing an intermediate.
    pub problem: Option<String>,
}

/// Adds missing intermediates to `chain` (the signing certificate first).
/// Only a chain that is the signing certificate alone is completed: when a
/// key source or the profile gave intermediates, they are used as they are.
pub fn complete<B: CryptoBackend>(chain: Vec<Certificate>, fetch: &dyn Fetch) -> Completion {
    let mut done = Completion {
        chain,
        fetched: Vec::new(),
        problem: None,
    };
    if done.chain.len() != 1 || self_signed(&done.chain[0]) {
        return done;
    }
    while done.fetched.len() < MAX_FETCHED {
        let child = done.chain.last().expect("never empty");
        if self_signed(child) {
            break;
        }
        let urls = match ca_issuer_urls(child) {
            Ok(urls) if !urls.is_empty() => urls,
            Ok(_) => {
                done.problem = Some(format!(
                    "{} names no URL for its issuer's certificate",
                    subject(child)
                ));
                break;
            }
            Err(e) => {
                done.problem = Some(format!("{}: {e}", subject(child)));
                break;
            }
        };
        let mut errors = Vec::new();
        let mut found = None;
        for url in urls {
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                errors.push(format!(
                    "{}: only http and https are fetched",
                    crate::mark::written(&one_line(&url))
                ));
                continue;
            }
            match fetch
                .get(&url)
                .and_then(|bytes| issuer_from::<B>(&bytes, child))
            {
                Ok(issuer) => {
                    found = Some((url, issuer));
                    break;
                }
                Err(e) => errors.push(format!("{}: {e}", crate::mark::written(&one_line(&url)))),
            }
        }
        let Some((url, issuer)) = found else {
            // Past the first fetch, the missing issuer may be the root,
            // which signatures leave out anyway.
            let maybe_root = if done.fetched.is_empty() {
                ""
            } else {
                " (if it's the root, nothing is missing)"
            };
            done.problem = Some(format!(
                "couldn't fetch the issuer of {}{maybe_root}: {}",
                subject(child),
                errors.join("; ")
            ));
            break;
        };
        done.fetched.push(one_line(&url));
        if self_signed(&issuer) {
            break; // the root, which signatures leave out
        }
        done.chain.push(issuer);
    }
    done
}

/// A key source with a different certificate chain: its own plus fetched
/// intermediates.
pub struct WithChain {
    key: Box<dyn KeySource>,
    chain: Vec<Certificate>,
}

impl WithChain {
    pub fn new(key: Box<dyn KeySource>, chain: Vec<Certificate>) -> Self {
        Self { key, chain }
    }
}

impl KeySource for WithChain {
    fn public_key(&self) -> &[u8] {
        self.key.public_key()
    }

    fn key_algorithm(&self) -> KeyAlgorithm {
        self.key.key_algorithm()
    }

    fn certificates(&self) -> &[Certificate] {
        &self.chain
    }

    fn sign(&self, scheme: Scheme, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.key.sign(scheme, message)
    }

    // Passed on whole, so a key that checks requests elsewhere (an agent)
    // still gets them rather than bare bytes.
    fn sign_request(
        &self,
        scheme: Scheme,
        request: &crate::request::Request<'_>,
    ) -> Result<Vec<u8>, Error> {
        self.key.sign_request(scheme, request)
    }

    fn log_checkpoint(&self) -> Option<String> {
        self.key.log_checkpoint()
    }

    fn usage(&self) -> Option<String> {
        self.key.usage()
    }
}

/// A certificate's subject for a message. Whoever made the certificate
/// (a signing server, say) wrote it, so it goes through [`one_line`], and
/// is marked ([`crate::mark`]) as text someone else wrote.
fn subject(cert: &Certificate) -> String {
    format!(
        "\"{}\"",
        crate::mark::written(&one_line(&cert.tbs_certificate().subject().to_string()))
    )
}

fn self_signed(cert: &Certificate) -> bool {
    cert.tbs_certificate().issuer() == cert.tbs_certificate().subject()
}

/// The caIssuers URLs in a certificate's AIA extension.
fn ca_issuer_urls(cert: &Certificate) -> Result<Vec<String>, String> {
    let Some(ext) = cert.tbs_certificate().extensions().and_then(|exts| {
        exts.iter()
            .find(|e| e.extn_id == AuthorityInfoAccessSyntax::OID)
    }) else {
        return Ok(Vec::new());
    };
    let aia = AuthorityInfoAccessSyntax::from_der(ext.extn_value.as_bytes())
        .map_err(|e| format!("reading its AIA extension: {e}"))?;
    Ok(aia
        .0
        .iter()
        .filter(|d| d.access_method == CA_ISSUERS)
        .filter_map(|d| match &d.access_location {
            GeneralName::UniformResourceIdentifier(uri) => Some(uri.to_string()),
            _ => None,
        })
        .collect())
}

/// Parses a downloaded certificate (DER, or PEM) and checks it issued
/// `child`.
fn issuer_from<B: CryptoBackend>(bytes: &[u8], child: &Certificate) -> Result<Certificate, String> {
    let issuer = if bytes.starts_with(b"-----BEGIN") {
        Certificate::from_pem(bytes)
    } else {
        Certificate::from_der(bytes)
    }
    .map_err(|e| format!("not a certificate (DER or PEM): {e}"))?;
    if issuer.tbs_certificate().subject() != child.tbs_certificate().issuer() {
        return Err(format!(
            "it's {}, not the issuer {}",
            subject(&issuer),
            format_args!("\"{}\"", child.tbs_certificate().issuer())
        ));
    }
    if !self_signed(&issuer) && !is_ca(&issuer)? {
        return Err("it isn't a CA certificate".into());
    }
    verify_issued::<B>(&issuer, child)?;
    Ok(issuer)
}

fn is_ca(cert: &Certificate) -> Result<bool, String> {
    let Some(ext) = cert
        .tbs_certificate()
        .extensions()
        .and_then(|exts| exts.iter().find(|e| e.extn_id == BasicConstraints::OID))
    else {
        return Ok(false);
    };
    BasicConstraints::from_der(ext.extn_value.as_bytes())
        .map(|bc| bc.ca)
        .map_err(|e| format!("reading its basic constraints: {e}"))
}

/// Checks `child`'s signature with `issuer`'s key.
fn verify_issued<B: CryptoBackend>(
    issuer: &Certificate,
    child: &Certificate,
) -> Result<(), String> {
    let algorithm = child.signature_algorithm().oid;
    let digest = match algorithm.to_string().as_str() {
        "1.2.840.113549.1.1.11" | "1.2.840.10045.4.3.2" => DigestAlgorithm::Sha256,
        "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" => DigestAlgorithm::Sha384,
        "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" => DigestAlgorithm::Sha512,
        other => {
            return Err(format!(
                "the certificate is signed with {other}, which endorse can't check"
            ));
        }
    };
    let tbs = child
        .tbs_certificate()
        .to_der()
        .map_err(|e| format!("encoding the certificate: {e}"))?;
    let spki = issuer
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|e| format!("encoding the key: {e}"))?;
    let signature = child
        .signature()
        .as_bytes()
        .ok_or("the certificate's signature isn't whole bytes")?;
    B::verify(&spki, digest, B::digest(digest, &tbs).as_bytes(), signature)
        .map_err(|_| "its key didn't sign the certificate".to_string())
}
