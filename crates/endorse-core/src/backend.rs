//! Hashing and signature checks, behind a trait so the implementation can be
//! swapped at compile time (RustCrypto now; AWS-LC could follow for
//! profiling or FIPS). Callers take the backend as a generic parameter, so
//! there is no dynamic dispatch on the hot path.

use crate::{DigestAlgorithm, Error};

/// The largest digest any supported algorithm produces.
pub const MAX_DIGEST_LEN: usize = 64;

/// A finished digest, held inline so producing one never allocates.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Digest {
    bytes: [u8; MAX_DIGEST_LEN],
    len: usize,
}

impl Digest {
    /// Wraps digest bytes. Panics if `bytes` is longer than [`MAX_DIGEST_LEN`].
    pub fn new(bytes: &[u8]) -> Self {
        let mut out = [0; MAX_DIGEST_LEN];
        out[..bytes.len()].copy_from_slice(bytes);
        Self {
            bytes: out,
            len: bytes.len(),
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl std::fmt::Debug for Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for b in self.as_bytes() {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// An in-progress hash.
pub trait Hasher {
    fn update(&mut self, data: &[u8]);
    fn finish(self) -> Digest;
}

/// The cryptography endorse needs besides the signing key itself.
pub trait CryptoBackend {
    type Hasher: Hasher;

    fn hasher(algorithm: DigestAlgorithm) -> Self::Hasher;

    /// Hashes `data` in one call.
    fn digest(algorithm: DigestAlgorithm, data: &[u8]) -> Digest {
        let mut h = Self::hasher(algorithm);
        h.update(data);
        h.finish()
    }

    /// Checks a signature over `digest` against the DER-encoded
    /// SubjectPublicKeyInfo `spki`: RSA PKCS#1 v1.5, or ECDSA (P-256,
    /// P-384) with a DER-encoded signature, as the key's type says.
    fn verify(
        spki: &[u8],
        algorithm: DigestAlgorithm,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<(), Error>;
}

#[cfg(feature = "rustcrypto")]
pub use rustcrypto::RustCrypto;

#[cfg(feature = "rustcrypto")]
mod rustcrypto {
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::pkcs8::DecodePublicKey;
    use rsa::signature::hazmat::PrehashVerifier;
    use sha2::Digest as _;

    use super::{CryptoBackend, Digest, Hasher};
    use crate::{DigestAlgorithm, Error, KeyAlgorithm};

    fn mismatch() -> Error {
        Error::BadSignature(
            "the signature doesn't match the signing certificate's public key".into(),
        )
    }

    fn verify_rsa(
        spki: &[u8],
        algorithm: DigestAlgorithm,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        let key = rsa::PublicKey::from_public_key_der(spki)
            .map_err(|e| Error::BadSignature(format!("certificate's RSA key: {e}")))?;
        let sig = Signature::try_from(signature)
            .map_err(|e| Error::BadSignature(format!("malformed signature: {e}")))?;
        let result = match algorithm {
            DigestAlgorithm::Sha256 => {
                VerifyingKey::<sha2::Sha256>::new(key).verify_prehash(digest, &sig)
            }
            DigestAlgorithm::Sha384 => {
                VerifyingKey::<sha2::Sha384>::new(key).verify_prehash(digest, &sig)
            }
            DigestAlgorithm::Sha512 => {
                VerifyingKey::<sha2::Sha512>::new(key).verify_prehash(digest, &sig)
            }
        };
        result.map_err(|_| mismatch())
    }

    macro_rules! verify_ecdsa {
        ($curve:ident, $spki:expr, $digest:expr, $signature:expr) => {{
            let key = $curve::ecdsa::VerifyingKey::from_public_key_der($spki)
                .map_err(|e| Error::BadSignature(format!("certificate's EC key: {e}")))?;
            let sig = $curve::ecdsa::Signature::from_der($signature)
                .map_err(|e| Error::BadSignature(format!("malformed ECDSA signature: {e}")))?;
            key.verify_prehash($digest, &sig).map_err(|_| mismatch())
        }};
    }

    /// The RustCrypto backend: `sha2` for hashing; `rsa`, `p256` and
    /// `p384` for checks.
    pub struct RustCrypto;

    pub enum RustCryptoHasher {
        Sha256(sha2::Sha256),
        Sha384(sha2::Sha384),
        Sha512(sha2::Sha512),
    }

    impl Hasher for RustCryptoHasher {
        fn update(&mut self, data: &[u8]) {
            match self {
                Self::Sha256(h) => h.update(data),
                Self::Sha384(h) => h.update(data),
                Self::Sha512(h) => h.update(data),
            }
        }

        fn finish(self) -> Digest {
            match self {
                Self::Sha256(h) => Digest::new(&h.finalize()),
                Self::Sha384(h) => Digest::new(&h.finalize()),
                Self::Sha512(h) => Digest::new(&h.finalize()),
            }
        }
    }

    impl CryptoBackend for RustCrypto {
        type Hasher = RustCryptoHasher;

        fn hasher(algorithm: DigestAlgorithm) -> Self::Hasher {
            match algorithm {
                DigestAlgorithm::Sha256 => RustCryptoHasher::Sha256(sha2::Sha256::new()),
                DigestAlgorithm::Sha384 => RustCryptoHasher::Sha384(sha2::Sha384::new()),
                DigestAlgorithm::Sha512 => RustCryptoHasher::Sha512(sha2::Sha512::new()),
            }
        }

        fn verify(
            spki: &[u8],
            algorithm: DigestAlgorithm,
            digest: &[u8],
            signature: &[u8],
        ) -> Result<(), Error> {
            match KeyAlgorithm::of_spki(spki) {
                Some(KeyAlgorithm::Rsa) => verify_rsa(spki, algorithm, digest, signature),
                Some(KeyAlgorithm::EcP256) => verify_ecdsa!(p256, spki, digest, signature),
                Some(KeyAlgorithm::EcP384) => verify_ecdsa!(p384, spki, digest, signature),
                // Ed25519 signs messages, not digests, so it can't be
                // checked here.
                Some(KeyAlgorithm::Ed25519) | None => Err(Error::BadSignature(
                    "the certificate's key type isn't supported (RSA, P-256 and P-384 are)".into(),
                )),
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn sha256_known_answer() {
            let d = RustCrypto::digest(DigestAlgorithm::Sha256, b"abc");
            assert_eq!(
                format!("{d:?}"),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            );
        }

        #[test]
        fn streaming_matches_one_shot() {
            let mut h = RustCrypto::hasher(DigestAlgorithm::Sha384);
            h.update(b"a");
            h.update(b"bc");
            assert_eq!(
                h.finish(),
                RustCrypto::digest(DigestAlgorithm::Sha384, b"abc")
            );
        }
    }
}
