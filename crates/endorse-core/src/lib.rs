//! Core of endorse: where signing keys come from, and building signatures
//! with them.
//!
//! A [`KeySource`] hands out a certificate chain and signs digests. Files,
//! PKCS#11 modules, CNG and cloud services such as Certum SimplySign each
//! implement it, so the file formats never need to know where the key lives.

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
}

/// A signing key and its certificate chain.
pub trait KeySource {
    /// DER-encoded certificates, signing certificate first, then
    /// intermediates. The root may be left out.
    fn certificate_chain(&self) -> Result<Vec<Vec<u8>>, Error>;

    /// Sign a precomputed digest. RSA keys return a PKCS#1 v1.5 signature;
    /// EC keys return a DER-encoded ECDSA signature.
    fn sign_digest(&self, algorithm: DigestAlgorithm, digest: &[u8]) -> Result<Vec<u8>, Error>;
}

/// Errors from a key source.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The digest length doesn't match the algorithm.
    DigestLength { expected: usize, actual: usize },
    /// The key source refused or failed; the message comes from it.
    Provider(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DigestLength { expected, actual } => {
                write!(f, "digest is {actual} bytes, expected {expected}")
            }
            Self::Provider(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_lengths() {
        assert_eq!(DigestAlgorithm::Sha256.output_len(), 32);
        assert_eq!(DigestAlgorithm::Sha384.output_len(), 48);
        assert_eq!(DigestAlgorithm::Sha512.output_len(), 64);
    }
}
