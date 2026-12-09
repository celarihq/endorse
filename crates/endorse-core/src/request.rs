//! What a key is asked to sign, in a form a signer elsewhere can check.
//!
//! A key that lives in another process or on another machine shouldn't
//! sign whatever bytes it is sent: that would make it a signing oracle for
//! anyone who can reach it. Instead it is sent the structures a signature
//! is made from, and [`check`] rebuilds them with endorse's own builders.
//! Only a request whose rebuild equals what was sent, byte for byte, is
//! signed. For Authenticode, that means the key signs nothing endorse
//! wouldn't have written itself. For Minisign it doesn't go so far: the
//! first signature is over a file's 64-byte hash, which can't be told from
//! any other 64 bytes, so whoever may ask can have any 64-byte value signed,
//! and so any file.

use std::borrow::Cow;

use crate::authenticode::Subject;
use crate::backend::CryptoBackend;
use crate::{DigestAlgorithm, Error, KeySource, Scheme};

/// What a key is asked to sign, with what a signer needs to check it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request<'a> {
    /// An Authenticode signature.
    Authenticode {
        /// The DER-encoded SpcIndirectDataContent the attributes commit to.
        content: &'a [u8],
        /// The signed attributes as a DER SET: the bytes the signature covers.
        attributes: &'a [u8],
    },
    /// Minisign's first signature, over the file's BLAKE2b-512 hash.
    MinisignHash { hash: &'a [u8; 64] },
    /// Minisign's second signature, over the first signature and the trusted comment.
    MinisignGlobal {
        hash: &'a [u8; 64],
        signature: &'a [u8; 64],
        trusted_comment: &'a str,
    },
}

impl Request<'_> {
    /// The bytes the signature covers.
    pub fn message(&self) -> Cow<'_, [u8]> {
        match self {
            Self::Authenticode { attributes, .. } => Cow::Borrowed(attributes),
            Self::MinisignHash { hash } => Cow::Borrowed(&hash[..]),
            Self::MinisignGlobal {
                signature,
                trusted_comment,
                ..
            } => {
                let mut out = Vec::with_capacity(64 + trusted_comment.len());
                out.extend_from_slice(&signature[..]);
                out.extend_from_slice(trusted_comment.as_bytes());
                Cow::Owned(out)
            }
        }
    }

    /// The hash of the file this request signs, as a signer's audit log
    /// records it: for Authenticode the digest its content holds, made with
    /// `scheme`'s digest; for Minisign the file's BLAKE2b-512 hash.
    pub fn file_digest(&self, scheme: Scheme) -> Result<Vec<u8>, Error> {
        match *self {
            Self::Authenticode { content, .. } => {
                let digest = match scheme {
                    Scheme::RsaPkcs1v15(d) | Scheme::Ecdsa(d) => d,
                    Scheme::Ed25519 => {
                        return Err(Error::Key(format!(
                            "Authenticode signs with RSA or ECDSA, not {scheme}"
                        )));
                    }
                };
                crate::authenticode::request_file_digest(content, digest)
            }
            Self::MinisignHash { hash } | Self::MinisignGlobal { hash, .. } => Ok(hash.to_vec()),
        }
    }
}

/// A request that passed [`check`]: what it signs, for a log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checked {
    Authenticode {
        subject: Subject,
        digest: DigestAlgorithm,
        /// The file's hash, as the content holds it.
        file_digest: Vec<u8>,
        description: Option<String>,
        url: Option<String>,
        sequence_number: Option<u32>,
    },
    Minisign {
        /// The file's BLAKE2b-512 hash.
        hash: [u8; 64],
        /// `None` for the first signature, which covers only the hash.
        trusted_comment: Option<String>,
    },
}

/// Checks that `request` is one endorse would make, for `key` under
/// `scheme`, and says what it signs. A signer that holds the key for
/// others signs only requests that pass.
pub fn check<B: CryptoBackend>(
    request: &Request<'_>,
    scheme: Scheme,
    key: &dyn KeySource,
) -> Result<Checked, Error> {
    match *request {
        Request::Authenticode {
            content,
            attributes,
        } => crate::authenticode::check_request::<B>(content, attributes, scheme, key),
        #[cfg(feature = "minisign")]
        Request::MinisignHash { hash } => crate::minisign::check_hash_request(hash, scheme, key),
        #[cfg(feature = "minisign")]
        Request::MinisignGlobal {
            hash,
            signature,
            trusted_comment,
        } => crate::minisign::check_global_request(hash, signature, trusted_comment, scheme, key),
        #[cfg(not(feature = "minisign"))]
        Request::MinisignHash { .. } | Request::MinisignGlobal { .. } => Err(Error::Unsupported(
            "this build of endorse doesn't make Minisign signatures".into(),
        )),
    }
}

#[cfg(all(test, feature = "rustcrypto"))]
mod tests {
    use std::sync::Mutex;

    use x509_cert::Certificate;

    use super::*;
    use crate::KeyAlgorithm;
    use crate::authenticode::{self, SignOptions};
    use crate::backend::RustCrypto;
    use crate::file_key::FileKey;

    const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

    fn fixture(name: &str) -> String {
        format!("{FIXTURES}/{name}")
    }

    /// A key that checks each request as a signer elsewhere would, and
    /// keeps what passed.
    struct Checking<K> {
        key: K,
        checked: Mutex<Vec<Checked>>,
    }

    impl<K: KeySource> Checking<K> {
        fn new(key: K) -> Self {
            Self {
                key,
                checked: Mutex::new(Vec::new()),
            }
        }
    }

    impl<K: KeySource> KeySource for Checking<K> {
        fn public_key(&self) -> &[u8] {
            self.key.public_key()
        }
        fn key_algorithm(&self) -> KeyAlgorithm {
            self.key.key_algorithm()
        }
        fn certificates(&self) -> &[Certificate] {
            self.key.certificates()
        }
        fn sign(&self, _: Scheme, _: &[u8]) -> Result<Vec<u8>, Error> {
            panic!("only requests are signed")
        }
        fn sign_request(&self, scheme: Scheme, request: &Request<'_>) -> Result<Vec<u8>, Error> {
            let checked = check::<RustCrypto>(request, scheme, &self.key)?;
            // The file digest a log records is the one the check found.
            let logged = request.file_digest(scheme)?;
            match &checked {
                Checked::Authenticode { file_digest, .. } => assert_eq!(&logged, file_digest),
                Checked::Minisign { hash, .. } => assert_eq!(logged, hash),
            }
            self.checked.lock().unwrap().push(checked);
            self.key.sign(scheme, &request.message())
        }
    }

    fn rsa_key() -> FileKey {
        FileKey::from_pem(
            &std::fs::read_to_string(fixture("leaf.key")).unwrap(),
            &std::fs::read_to_string(fixture("chain.pem")).unwrap(),
        )
        .unwrap()
    }

    fn ec_key(name: &str) -> FileKey {
        FileKey::from_pfx(&std::fs::read(fixture(name)).unwrap(), "test-password").unwrap()
    }

    #[test]
    fn authenticode_requests_pass_and_say_what_they_sign() {
        let keys = [
            (rsa_key(), KeyAlgorithm::Rsa),
            (ec_key("ec256.pfx"), KeyAlgorithm::EcP256),
            (ec_key("ec384.pfx"), KeyAlgorithm::EcP384),
        ];
        let options = [
            SignOptions::default(),
            SignOptions {
                description: Some("My App ✓ 𝄞".into()),
                url: Some("https://example.com/app".into()),
                timestamp_digest: None,
                sequence_number: Some(1),
            },
            SignOptions {
                description: None,
                url: Some("https://example.com".into()),
                timestamp_digest: None,
                sequence_number: Some(300),
            },
            SignOptions {
                description: Some("only a name".into()),
                ..SignOptions::default()
            },
        ];
        for (key, algorithm) in keys {
            assert_eq!(key.key_algorithm(), algorithm);
            let key = Checking::new(key);
            for subject in [Subject::PeImage, Subject::Msi] {
                for digest in [DigestAlgorithm::Sha256, DigestAlgorithm::Sha384] {
                    for opts in &options {
                        let file_digest: Vec<u8> =
                            (0..digest.output_len()).map(|i| i as u8).collect();
                        authenticode::sign::<RustCrypto>(
                            subject,
                            &file_digest,
                            digest,
                            &key,
                            opts,
                            None,
                        )
                        .unwrap();
                        let checked = key.checked.lock().unwrap().pop().unwrap();
                        assert_eq!(
                            checked,
                            Checked::Authenticode {
                                subject,
                                digest,
                                file_digest,
                                description: opts.description.clone(),
                                url: opts.url.clone(),
                                sequence_number: opts.sequence_number,
                            },
                            "{algorithm} {subject:?} {digest}"
                        );
                    }
                }
            }
        }
    }

    #[cfg(feature = "minisign")]
    #[test]
    fn minisign_requests_pass_and_say_what_they_sign() {
        use crate::minisign::{self, PublicKey, SecretKey};

        let secret = SecretKey::from_text(
            &std::fs::read_to_string(fixture("minisign-nopw.key")).unwrap(),
            None,
        )
        .unwrap();
        let public =
            PublicKey::from_text(&std::fs::read_to_string(fixture("minisign-nopw.pub")).unwrap())
                .unwrap();
        let key = Checking::new(secret);
        let dir = std::env::temp_dir().join(format!("endorse-request-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let output = dir.join("message.txt.minisig");
        let comment = "timestamp:1700000000\tfile:minisign-message.txt\thashed";
        let staged = minisign::stage_file(
            std::path::Path::new(&fixture("minisign-message.txt")),
            std::path::Path::new(&fixture("minisign-message.txt")),
            &output,
            &key,
            &public,
            &minisign::SignOptions {
                trusted_comment: Some(comment.into()),
                untrusted_comment: None,
            },
        )
        .unwrap();
        drop(staged);
        let _ = std::fs::remove_dir_all(&dir);

        let checked = key.checked.lock().unwrap();
        let [first, second] = checked.as_slice() else {
            panic!("two requests, not {}", checked.len())
        };
        let Checked::Minisign {
            hash,
            trusted_comment: None,
        } = first
        else {
            panic!("{first:?}")
        };
        let file = std::fs::read(fixture("minisign-message.txt")).unwrap();
        let expected: [u8; 64] = {
            use blake2::digest::Digest as _;
            blake2::Blake2b512::digest(&file).into()
        };
        assert_eq!(*hash, expected);
        assert_eq!(
            second,
            &Checked::Minisign {
                hash: *hash,
                trusted_comment: Some(comment.into()),
            }
        );
    }
}
