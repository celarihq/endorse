use std::fmt;

/// Errors from signing, key loading and file handling.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Reading or writing a file failed.
    Io {
        context: String,
        source: std::io::Error,
    },
    /// The file isn't a valid PE image, or has a layout we don't handle.
    Pe(String),
    /// The file isn't a valid MSI (compound file), or can't be signed.
    Msi(String),
    /// The file is in a format endorse doesn't sign.
    Unsupported(String),
    /// A key or certificate couldn't be loaded or doesn't fit.
    Key(String),
    /// The digest length doesn't match the algorithm.
    DigestLength { expected: usize, actual: usize },
    /// The key source refused or failed; the message comes from it.
    Provider(String),
    /// A signature didn't verify against the signing certificate.
    BadSignature(String),
    /// Encoding the signature structure failed.
    Encoding(String),
    /// Data from outside (such as a timestamp reply) isn't well-formed DER.
    Malformed(String),
    /// Getting or checking a timestamp failed.
    Timestamp(String),
    /// An identity token (OIDC) was refused.
    Token(String),
}

impl Error {
    pub(crate) fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    /// This error again, for another caller of the same request: an I/O
    /// error, which can't be copied, as a provider's with its message.
    #[cfg(any(feature = "certum", feature = "remote"))]
    pub(crate) fn copied(&self) -> Self {
        match self {
            Self::Io { .. } => Self::Provider(self.to_string()),
            Self::Pe(m) => Self::Pe(m.clone()),
            Self::Msi(m) => Self::Msi(m.clone()),
            Self::Unsupported(m) => Self::Unsupported(m.clone()),
            Self::Key(m) => Self::Key(m.clone()),
            Self::DigestLength { expected, actual } => Self::DigestLength {
                expected: *expected,
                actual: *actual,
            },
            Self::Provider(m) => Self::Provider(m.clone()),
            Self::BadSignature(m) => Self::BadSignature(m.clone()),
            Self::Encoding(m) => Self::Encoding(m.clone()),
            Self::Malformed(m) => Self::Malformed(m.clone()),
            Self::Timestamp(m) => Self::Timestamp(m.clone()),
            Self::Token(m) => Self::Token(m.clone()),
        }
    }
}

impl Error {
    /// The message for a person, with the text a server wrote still
    /// between its marks ([`crate::mark`]), for a program that prints it
    /// through `endorse_keys::redact`. [`Display`](fmt::Display) gives the
    /// same message without them, so nothing else ever carries a mark.
    pub fn marked(&self) -> String {
        match self {
            Self::Io { context, source } => format!("{context}: {source}"),
            Self::Pe(msg) => format!("not a signable PE file: {msg}"),
            Self::Msi(msg) => format!("not a signable MSI file: {msg}"),
            Self::Unsupported(msg) => msg.clone(),
            Self::Key(msg) => msg.clone(),
            Self::DigestLength { expected, actual } => {
                format!("digest is {actual} bytes, expected {expected}")
            }
            Self::Provider(msg) => msg.clone(),
            Self::BadSignature(msg) => format!("signature check failed: {msg}"),
            Self::Encoding(msg) => format!("encoding the signature failed: {msg}"),
            Self::Malformed(msg) => format!("malformed data: {msg}"),
            Self::Timestamp(msg) => format!("timestamping failed: {msg}"),
            Self::Token(msg) => format!("token refused: {msg}"),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&crate::mark::plain(&self.marked()))
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<der::Error> for Error {
    fn from(e: der::Error) -> Self {
        Self::Encoding(e.to_string())
    }
}
