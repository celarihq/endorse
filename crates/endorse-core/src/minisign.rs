//! Minisign signatures (<https://jedisct1.github.io/minisign/>): Ed25519
//! over the file's BLAKE2b-512 hash, with a trusted comment signed beside
//! it, in a `.minisig` file next to the signed file. Also minisign's own key
//! files: `.pub` files and secret keys, encrypted or not.
//!
//! The signer is any [`KeySource`] with an Ed25519 key: a [`SecretKey`]
//! loaded here, or one held elsewhere (an agent). Only the file's hash and
//! the trusted comment go to it. BLAKE2b and Ed25519 come from `blake2` and
//! `ed25519-dalek` directly, not through [`crate::backend::CryptoBackend`],
//! which is for the SHA-2, RSA and ECDSA that Authenticode needs.

use std::io::Read;
use std::path::Path;

use base64ct::{Base64, Encoding};
use blake2::digest::Digest as _;
use blake2::{Blake2b256, Blake2b512};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use x509_cert::Certificate;
use zeroize::{Zeroize, Zeroizing};

use crate::request::{Checked, Request};
use crate::{Error, KeyAlgorithm, KeySource, Scheme};

/// What a signature file is named after: `app.exe` gets `app.exe.minisig`.
pub const EXTENSION: &str = "minisig";

/// The untrusted comment endorse writes unless told otherwise.
pub const DEFAULT_UNTRUSTED_COMMENT: &str = "signature from endorse";

const UNTRUSTED_PREFIX: &str = "untrusted comment: ";
const TRUSTED_PREFIX: &str = "trusted comment: ";
/// minisign reads each comment line into a buffer of 1024 (untrusted) or
/// 8192 (trusted) bytes, and refuses to sign a comment that, with its
/// prefix, a line break and a NUL, wouldn't fit.
const UNTRUSTED_MAX: usize = 1024 - (UNTRUSTED_PREFIX.len() + 1) - 2;
const TRUSTED_MAX: usize = 8192 - (TRUSTED_PREFIX.len() + 1) - 2;

/// Key files and public keys: "Ed". Signatures: "ED", over a BLAKE2b-512
/// hash of the file. (minisign's legacy "Ed" signatures, over the whole
/// file, are never written.)
const KEY_ALGORITHM: &[u8; 2] = b"Ed";
/// Minisign 2's SLH-DSA keys (signatures in `.minisig2` files): recognised
/// only to be refused.
const SLH_DSA_ALGORITHM: &[u8; 2] = b"SL";
const HASHED_SIGNATURE: &[u8; 2] = b"ED";
const KDF_SCRYPT: &[u8; 2] = b"Sc";
const KDF_NONE: &[u8; 2] = &[0, 0];
const CHECKSUM_BLAKE2B: &[u8; 2] = b"B2";

/// A secret key file's decoded size: algorithms (6), salt (32), opslimit
/// and memlimit (8 each), then the 104 bytes the password protects: key ID
/// (8), seed and public key (64), checksum (32).
const SECRET_KEY_LEN: usize = 158;
const PROTECTED_LEN: usize = 104;
const PUBLIC_KEY_LEN: usize = 42;

/// minisign's own scrypt settings (libsodium's "sensitive" limits): N =
/// 2^20, r = 8, p = 1, about 1 GiB. A key file asking for more is refused,
/// so a hostile one can't demand unbounded memory or time.
const MAX_OPSLIMIT: u64 = 33_554_432;
const MAX_MEMLIMIT: u64 = 1_073_741_824;

/// The DER SubjectPublicKeyInfo of an Ed25519 key (RFC 8410), up to the key.
const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn spki_of(key: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SPKI_PREFIX.len() + key.len());
    out.extend_from_slice(&SPKI_PREFIX);
    out.extend_from_slice(key);
    out
}

/// The base64 line of a minisign file: the line after the untrusted
/// comment, or the only line of a bare key. Anything after it is ignored,
/// as minisign ignores it.
fn data_line(text: &str) -> Option<&str> {
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let first = lines.next()?;
    if first.starts_with("untrusted comment:") {
        lines.next()
    } else {
        Some(first)
    }
}

/// A Minisign public key: what a `.pub` file holds.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    key_id: [u8; 8],
    key: [u8; 32],
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PublicKey({})", self.key_id_hex())
    }
}

impl PublicKey {
    /// Parses a `.pub` file's text (an untrusted comment line, then the
    /// key in base64), or the bare base64 key that `minisign -P` takes.
    pub fn from_text(text: &str) -> Result<Self, Error> {
        let bad = |what: &str| Error::Key(format!("not a Minisign public key: {what}"));
        let line = data_line(text).ok_or_else(|| bad("it's empty"))?;
        let bytes = Base64::decode_vec(line).map_err(|_| bad("its key isn't base64"))?;
        check_algorithm(&bytes, "public key")?;
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(bad("its key has the wrong length"));
        }
        let key_id = bytes[2..10].try_into().expect("8 bytes");
        let key: [u8; 32] = bytes[10..].try_into().expect("32 bytes");
        VerifyingKey::from_bytes(&key).map_err(|_| bad("its key isn't a valid Ed25519 point"))?;
        Ok(Self { key_id, key })
    }

    /// The key's 8-byte ID, as stored in its files and signatures.
    pub fn key_id(&self) -> [u8; 8] {
        self.key_id
    }

    /// The key ID as minisign shows it: a little-endian number in hex.
    pub fn key_id_hex(&self) -> String {
        self.key_id
            .iter()
            .rev()
            .map(|b| format!("{b:02X}"))
            .collect()
    }

    /// The Ed25519 public key.
    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    /// The key as a DER SubjectPublicKeyInfo (RFC 8410), as
    /// [`KeySource::public_key`] gives it.
    pub fn spki(&self) -> Vec<u8> {
        spki_of(&self.key)
    }

    /// The key in minisign's `.pub` format.
    pub fn to_text(&self) -> String {
        let mut bytes = Vec::with_capacity(PUBLIC_KEY_LEN);
        bytes.extend_from_slice(KEY_ALGORITHM);
        bytes.extend_from_slice(&self.key_id);
        bytes.extend_from_slice(&self.key);
        format!(
            "{UNTRUSTED_PREFIX}minisign public key {}\n{}\n",
            self.key_id_hex(),
            Base64::encode_string(&bytes)
        )
    }
}

/// Refuses a key file whose algorithm tag (its first two bytes) isn't
/// Ed25519's, naming Minisign 2's SLH-DSA keys for what they are.
fn check_algorithm(bytes: &[u8], what: &str) -> Result<(), Error> {
    match bytes.get(..2) {
        Some(tag) if tag == KEY_ALGORITHM => Ok(()),
        Some(tag) if tag == SLH_DSA_ALGORITHM => Err(Error::Key(format!(
            "this is a Minisign 2 SLH-DSA {what}; this version of endorse signs only Minisign's \
             Ed25519 format (make an Ed25519 key pair with `minisign -G -E`)"
        ))),
        Some(tag) => Err(Error::Key(format!(
            "the Minisign {what}'s algorithm \"{}\" isn't supported (only Ed25519, \"Ed\", is)",
            tag.escape_ascii()
        ))),
        None => Err(Error::Key(format!(
            "not a Minisign {what}: its key is too short"
        ))),
    }
}

/// Whether `text` looks like a minisign secret key file, judged by its
/// content (not its name), so it can be told apart from PEM and PFX keys.
/// Minisign 2's SLH-DSA keys count, so that loading one says what it is.
pub fn is_secret_key(text: &str) -> bool {
    let Some(line) = data_line(text) else {
        return false;
    };
    // Base64 "RW" is "Ed" and "U0" is "SL"; checked before decoding.
    (line.starts_with("RW") || line.starts_with("U0")) && {
        let bytes = Base64::decode_vec(line).map(Zeroizing::new);
        bytes.is_ok_and(|b| {
            b.len() >= 6
                && b[4..6] == *CHECKSUM_BLAKE2B
                && (b.len() == SECRET_KEY_LEN || b[..2] == *SLH_DSA_ALGORITHM)
        })
    }
}

/// A minisign secret key, decrypted. Its secret parts are zeroized when
/// it's dropped.
pub struct SecretKey {
    signing: SigningKey,
    public: PublicKey,
    spki: Vec<u8>,
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretKey")
            .field("key_id", &self.public.key_id_hex())
            .finish_non_exhaustive()
    }
}

impl SecretKey {
    /// Loads a secret key file's text, as `minisign -G` writes it. An
    /// encrypted key (the usual kind) needs its password; one written with
    /// `-W` isn't encrypted, and a password given for it is ignored.
    pub fn from_text(text: &str, password: Option<&str>) -> Result<Self, Error> {
        let bad = |what: &str| Error::Key(format!("not a Minisign secret key: {what}"));
        let line = data_line(text).ok_or_else(|| bad("it's empty"))?;
        let bytes =
            Zeroizing::new(Base64::decode_vec(line).map_err(|_| bad("its key isn't base64"))?);
        // The algorithm first, before any decryption or checksum.
        check_algorithm(&bytes, "secret key")?;
        if bytes.len() != SECRET_KEY_LEN {
            return Err(bad("its key has the wrong length"));
        }
        let algorithm = &bytes[0..2];
        let kdf = &bytes[2..4];
        if &bytes[4..6] != CHECKSUM_BLAKE2B {
            return Err(bad("its checksum isn't BLAKE2b"));
        }
        let mut protected = Zeroizing::new([0u8; PROTECTED_LEN]);
        protected.copy_from_slice(&bytes[54..]);
        let encrypted = if kdf == KDF_SCRYPT {
            let password = password.ok_or_else(|| {
                Error::Key("the Minisign key is encrypted; give its password".into())
            })?;
            let salt = &bytes[6..38];
            let opslimit = u64::from_le_bytes(bytes[38..46].try_into().expect("8 bytes"));
            let memlimit = u64::from_le_bytes(bytes[46..54].try_into().expect("8 bytes"));
            let params = scrypt_params(opslimit, memlimit)?;
            let mut stream = Zeroizing::new([0u8; PROTECTED_LEN]);
            scrypt::scrypt(password.as_bytes(), salt, &params, stream.as_mut())
                .map_err(|e| Error::Key(format!("deriving the key's encryption key: {e}")))?;
            for (b, s) in protected.iter_mut().zip(stream.iter()) {
                *b ^= s;
            }
            true
        } else if kdf == KDF_NONE {
            false
        } else {
            return Err(bad("its encryption isn't scrypt"));
        };

        let key_id: [u8; 8] = protected[..8].try_into().expect("8 bytes");
        let mut keypair = Zeroizing::new([0u8; 64]);
        keypair.copy_from_slice(&protected[8..72]);
        // The hasher wipes its state when dropped (blake2's zeroize).
        let mut checksum = Blake2b256::new();
        checksum.update(algorithm);
        checksum.update(key_id);
        checksum.update(keypair.as_slice());
        let mut computed: [u8; 32] = checksum.finalize().into();
        // Compared without stopping at the first difference.
        let differ = computed
            .iter()
            .zip(&protected[72..])
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        computed.zeroize();
        // minisign 0.12 leaves an unencrypted (-W) key's checksum as zeros;
        // such a key is still checked below, where its public half must be
        // the one its secret half gives.
        let no_checksum = !encrypted && protected[72..].iter().all(|b| *b == 0);
        if differ != 0 && !no_checksum {
            return Err(Error::Key(if encrypted {
                "the Minisign key's password is wrong".into()
            } else {
                "the Minisign key file is damaged (its checksum doesn't match)".into()
            }));
        }
        let signing = SigningKey::from_keypair_bytes(&keypair)
            .map_err(|_| bad("its public half doesn't match its secret half"))?;
        let key = signing.verifying_key().to_bytes();
        Ok(Self {
            signing,
            public: PublicKey { key_id, key },
            spki: spki_of(&key),
        })
    }

    /// The key's public half and ID, as its `.pub` file has them.
    pub fn public(&self) -> PublicKey {
        self.public.clone()
    }
}

impl KeySource for SecretKey {
    fn public_key(&self) -> &[u8] {
        &self.spki
    }

    fn key_algorithm(&self) -> KeyAlgorithm {
        KeyAlgorithm::Ed25519
    }

    fn certificates(&self) -> &[Certificate] {
        &[]
    }

    fn sign(&self, scheme: Scheme, message: &[u8]) -> Result<Vec<u8>, Error> {
        if scheme != Scheme::Ed25519 {
            return Err(scheme.unfit(KeyAlgorithm::Ed25519));
        }
        Ok(self.signing.sign(message).to_bytes().to_vec())
    }
}

/// scrypt's N (as log2), r and p from libsodium's opslimit and memlimit,
/// as libsodium's `pickparams` (crypto_pwhash/scryptsalsa208sha256) turns
/// them; minisign's own give N = 2^20, r = 8, p = 1. Limits above
/// minisign's are refused.
fn scrypt_params(opslimit: u64, memlimit: u64) -> Result<scrypt::Params, Error> {
    if opslimit > MAX_OPSLIMIT || memlimit > MAX_MEMLIMIT {
        return Err(Error::Key(format!(
            "the Minisign key's scrypt settings (opslimit {opslimit}, memlimit {memlimit}) ask for \
             more than minisign itself uses; refusing them"
        )));
    }
    let (log_n, r, p) = pickparams(opslimit, memlimit);
    if p == 0 {
        return Err(Error::Key(format!(
            "the Minisign key's scrypt settings (opslimit {opslimit}, memlimit {memlimit}) aren't \
             supported"
        )));
    }
    scrypt::Params::new(log_n, r, p)
        .map_err(|e| Error::Key(format!("the Minisign key's scrypt settings: {e}")))
}

/// libsodium's `pickparams`, step for step.
fn pickparams(opslimit: u64, memlimit: u64) -> (u8, u32, u32) {
    let opslimit = opslimit.max(32768);
    let r: u32 = 8;
    let smallest_above = |max_n: u64| {
        let mut log_n: u8 = 1;
        while log_n < 63 && (1u64 << log_n) <= max_n / 2 {
            log_n += 1;
        }
        log_n
    };
    if opslimit < memlimit / 32 {
        let max_n = opslimit / (u64::from(r) * 4);
        (smallest_above(max_n), r, 1)
    } else {
        let max_n = memlimit / (u64::from(r) * 128);
        let log_n = smallest_above(max_n);
        let max_rp = ((opslimit / 4) / (1u64 << log_n)).min(0x3fff_ffff);
        (log_n, r, (max_rp as u32) / r)
    }
}

/// The comments in a signature file.
#[derive(Debug, Clone, Default)]
pub struct SignOptions {
    /// Signed with the file, so it can't be changed afterwards. Default:
    /// `timestamp:<seconds since 1970>\tfile:<file name>\thashed`, as
    /// minisign writes it.
    pub trusted_comment: Option<String>,
    /// Not signed; anyone can change it. Default:
    /// [`DEFAULT_UNTRUSTED_COMMENT`].
    pub untrusted_comment: Option<String>,
}

/// The trusted comment minisign writes when given none, for the file at
/// `artifact`.
fn default_trusted_comment(artifact: &Path) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let name = artifact
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    format!("timestamp:{now}\tfile:{name}\thashed")
}

/// Refuses a comment minisign wouldn't write or couldn't read back: one
/// that isn't a single line of printable text (tabs allowed), or is too
/// long for minisign's line buffers.
pub fn check_comment(which: &str, comment: &str, max: usize) -> Result<(), Error> {
    if let Some(c) = comment.chars().find(|c| c.is_control() && *c != '\t') {
        return Err(Error::Unsupported(format!(
            "the {which} comment must be one line of printable text; it has {}",
            match c {
                '\n' | '\r' => "a line break".to_string(),
                other => format!("the control character U+{:04X}", u32::from(other)),
            }
        )));
    }
    if comment.len() > max {
        return Err(Error::Unsupported(format!(
            "the {which} comment is {} bytes; minisign reads at most {max}",
            comment.len()
        )));
    }
    Ok(())
}

/// Signs `input` with `key`, writing a Minisign signature file to `output`
/// (usually `input` with [`EXTENSION`] added). `public` is the key's public
/// key and ID, which the signature names.
///
/// The key must be Ed25519 and match `public`; it's refused before it's
/// asked to sign. The file is read once, in one streaming pass, for its
/// BLAKE2b-512 hash; only the hash and then the signature with the trusted
/// comment go to the key. Both signatures are checked against `public`
/// before anything is written, and the signature file is written beside
/// `output` and renamed over it, so a failure leaves no file behind. The
/// input is never changed.
pub fn sign_file(
    input: &Path,
    output: &Path,
    key: &dyn KeySource,
    public: &PublicKey,
    options: &SignOptions,
) -> Result<(), Error> {
    stage_file(input, input, output, key, public, options)?.commit()
}

/// Checks that `key` can make Minisign signatures that `public` verifies:
/// it must be Ed25519, and `public`'s key. [`sign_file`] checks this
/// first; a caller with other work before it can check sooner.
pub fn check_key(key: &dyn KeySource, public: &PublicKey) -> Result<(), Error> {
    let algorithm = key.key_algorithm();
    if algorithm != KeyAlgorithm::Ed25519 {
        return Err(Error::Key(format!(
            "Minisign signs with Ed25519 keys; this is an {algorithm} key"
        )));
    }
    if key.public_key() != public.spki().as_slice() {
        return Err(Error::Key(format!(
            "the signing key isn't the one in the public key file (key ID {})",
            public.key_id_hex()
        )));
    }
    Ok(())
}

/// Does all of [`sign_file`] but the last step: the signature file is left
/// beside `output`, to be put in place with [`Staged::commit`](crate::Staged::commit).
///
/// The bytes signed are `input`'s, but the default trusted comment names
/// `artifact`, the path those bytes will have: they may be waiting in a
/// temporary file, such as a signed file another step has staged, whose
/// name mustn't end up in the signature.
pub fn stage_file(
    input: &Path,
    artifact: &Path,
    output: &Path,
    key: &dyn KeySource,
    public: &PublicKey,
    options: &SignOptions,
) -> Result<crate::Staged, Error> {
    check_key(key, public)?;
    let untrusted = options
        .untrusted_comment
        .as_deref()
        .unwrap_or(DEFAULT_UNTRUSTED_COMMENT);
    check_comment("untrusted", untrusted, UNTRUSTED_MAX)?;
    let trusted = match &options.trusted_comment {
        Some(c) => c.clone(),
        None => default_trusted_comment(artifact),
    };
    check_comment("trusted", &trusted, TRUSTED_MAX)?;
    if is_same_file(input, output) || is_same_file(artifact, output) {
        return Err(Error::Unsupported(
            "the signature file can't be the file being signed".into(),
        ));
    }

    let hash = hash_file(input)?;
    let verifying = VerifyingKey::from_bytes(&public.key)
        .map_err(|_| Error::Key("the public key isn't a valid Ed25519 point".into()))?;
    let signature = sign_checked(key, &verifying, &Request::MinisignHash { hash: &hash })?;
    let global = sign_checked(
        key,
        &verifying,
        &Request::MinisignGlobal {
            hash: &hash,
            signature: &signature,
            trusted_comment: &trusted,
        },
    )?;

    let mut signature_line = Vec::with_capacity(2 + 8 + 64);
    signature_line.extend_from_slice(HASHED_SIGNATURE);
    signature_line.extend_from_slice(&public.key_id);
    signature_line.extend_from_slice(&signature);
    let text = format!(
        "{UNTRUSTED_PREFIX}{untrusted}\n{}\n{TRUSTED_PREFIX}{trusted}\n{}\n",
        Base64::encode_string(&signature_line),
        Base64::encode_string(&global)
    );
    crate::output::stage_file(output, text.as_bytes())
}

/// Has `key` sign `request`, and checks the signature against `verifying`.
fn sign_checked(
    key: &dyn KeySource,
    verifying: &VerifyingKey,
    request: &Request<'_>,
) -> Result<[u8; 64], Error> {
    let raw = key.sign_request(Scheme::Ed25519, request)?;
    let bytes: [u8; 64] = raw.as_slice().try_into().map_err(|_| {
        Error::BadSignature(format!(
            "the key gave a {}-byte signature; Ed25519's are 64",
            raw.len()
        ))
    })?;
    verifying
        .verify_strict(&request.message(), &Signature::from_bytes(&bytes))
        .map_err(|_| {
            Error::BadSignature("the signature doesn't match the Minisign public key".into())
        })?;
    Ok(bytes)
}

/// The Ed25519 key in `spki`, which must be exactly the SubjectPublicKeyInfo
/// [`spki_of`] builds.
pub(crate) fn verifying_key_of(spki: &[u8]) -> Result<VerifyingKey, Error> {
    let key: &[u8; 32] = spki
        .strip_prefix(&SPKI_PREFIX[..])
        .and_then(|k| k.try_into().ok())
        .ok_or_else(|| Error::Key("the key's public key isn't an Ed25519 key".into()))?;
    VerifyingKey::from_bytes(key)
        .map_err(|_| Error::Key("the key's public key isn't a valid Ed25519 point".into()))
}

/// Refuses a Minisign request for anything but Ed25519.
fn check_request_key(scheme: Scheme, key: &dyn KeySource) -> Result<(), Error> {
    if scheme != Scheme::Ed25519 {
        return Err(Error::Key(format!(
            "Minisign signs with Ed25519, not {scheme}"
        )));
    }
    let algorithm = key.key_algorithm();
    if !scheme.fits(algorithm) {
        return Err(scheme.unfit(algorithm));
    }
    Ok(())
}

/// Checks a request for Minisign's first signature (see
/// [`crate::request::check`]): any 64-byte hash may be signed.
pub(crate) fn check_hash_request(
    hash: &[u8; 64],
    scheme: Scheme,
    key: &dyn KeySource,
) -> Result<Checked, Error> {
    check_request_key(scheme, key)?;
    Ok(Checked::Minisign {
        hash: *hash,
        trusted_comment: None,
    })
}

/// Checks a request for Minisign's second signature: the comment must be
/// one minisign can read back, and the first signature must be this key's
/// over `hash`, so the pair can't be used to sign anything else.
pub(crate) fn check_global_request(
    hash: &[u8; 64],
    signature: &[u8; 64],
    trusted_comment: &str,
    scheme: Scheme,
    key: &dyn KeySource,
) -> Result<Checked, Error> {
    check_request_key(scheme, key)?;
    check_comment("trusted", trusted_comment, TRUSTED_MAX)?;
    verifying_key_of(key.public_key())?
        .verify_strict(hash, &Signature::from_bytes(signature))
        .map_err(|_| {
            Error::BadSignature(
                "the request's signature isn't this key's over the request's hash".into(),
            )
        })?;
    Ok(Checked::Minisign {
        hash: *hash,
        trusted_comment: Some(trusted_comment.to_string()),
    })
}

/// The file's BLAKE2b-512 hash, read in one pass through one buffer.
fn hash_file(path: &Path) -> Result<[u8; 64], Error> {
    let mut file = std::fs::File::open(path)
        .map_err(|e| Error::io(format!("opening {}", path.display()), e))?;
    let mut hasher = Blake2b512::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buffer[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Error::io(format!("reading {}", path.display()), e)),
        }
    }
    Ok(hasher.finalize().into())
}

/// Whether `a` and `b` name the same existing file.
fn is_same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minisigns_own_limits_give_its_scrypt_settings() {
        assert_eq!(pickparams(MAX_OPSLIMIT, MAX_MEMLIMIT), (20, 8, 1));
        // libsodium's "interactive" limits: N = 2^14, r = 8, p = 1.
        assert_eq!(pickparams(524_288, 16_777_216), (14, 8, 1));
        let params = scrypt_params(MAX_OPSLIMIT, MAX_MEMLIMIT).unwrap();
        assert_eq!((params.log_n(), params.r(), params.p()), (20, 8, 1));
    }

    #[test]
    fn more_than_minisign_asks_for_is_refused() {
        for (ops, mem) in [
            (MAX_OPSLIMIT + 1, MAX_MEMLIMIT),
            (MAX_OPSLIMIT, MAX_MEMLIMIT * 2),
            (u64::MAX, u64::MAX),
        ] {
            let err = scrypt_params(ops, mem).unwrap_err();
            assert!(err.to_string().contains("refusing"), "{err}");
        }
    }

    fn test_key() -> SecretKey {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/minisign-nopw.key"
        );
        SecretKey::from_text(&std::fs::read_to_string(path).unwrap(), None).unwrap()
    }

    fn check(request: &Request<'_>, scheme: Scheme, key: &dyn KeySource) -> Result<Checked, Error> {
        crate::request::check::<crate::backend::RustCrypto>(request, scheme, key)
    }

    #[test]
    fn minisign_requests_need_ed25519() {
        let key = test_key();
        let hash = [7u8; 64];
        let request = Request::MinisignHash { hash: &hash };
        check(&request, Scheme::Ed25519, &key).unwrap();
        let rsa = Scheme::RsaPkcs1v15(crate::DigestAlgorithm::Sha256);
        let err = check(&request, rsa, &key).unwrap_err();
        assert!(
            err.to_string().contains("Minisign signs with Ed25519"),
            "{err}"
        );

        let rsa_key = crate::file_key::FileKey::from_pem(
            &std::fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/leaf.key"
            ))
            .unwrap(),
            "",
        )
        .unwrap();
        let err = check(&request, Scheme::Ed25519, &rsa_key).unwrap_err();
        assert!(
            err.to_string()
                .contains("an RSA key can't sign with Ed25519"),
            "{err}"
        );
        let signature = key.signing.sign(&hash).to_bytes();
        let global = Request::MinisignGlobal {
            hash: &hash,
            signature: &signature,
            trusted_comment: "fine",
        };
        let err = check(&global, Scheme::Ed25519, &rsa_key).unwrap_err();
        assert!(
            err.to_string()
                .contains("an RSA key can't sign with Ed25519"),
            "{err}"
        );
    }

    #[test]
    fn a_global_request_needs_this_keys_signature_over_its_hash() {
        let key = test_key();
        let hash = [7u8; 64];
        let signature = key.signing.sign(&hash).to_bytes();
        let good = Request::MinisignGlobal {
            hash: &hash,
            signature: &signature,
            trusted_comment: "timestamp:1\tfile:a\thashed",
        };
        assert_eq!(
            check(&good, Scheme::Ed25519, &key).unwrap(),
            Checked::Minisign {
                hash,
                trusted_comment: Some("timestamp:1\tfile:a\thashed".into()),
            }
        );

        // This key's signature, but over another hash.
        let other_hash = [8u8; 64];
        let request = Request::MinisignGlobal {
            hash: &other_hash,
            signature: &signature,
            trusted_comment: "fine",
        };
        let err = check(&request, Scheme::Ed25519, &key).unwrap_err();
        assert!(matches!(err, Error::BadSignature(_)), "{err}");
        assert!(err.to_string().contains("isn't this key's"), "{err}");

        // Another key's signature over this hash.
        let other = SigningKey::from_bytes(&[3u8; 32]);
        let foreign = other.sign(&hash).to_bytes();
        let request = Request::MinisignGlobal {
            hash: &hash,
            signature: &foreign,
            trusted_comment: "fine",
        };
        let err = check(&request, Scheme::Ed25519, &key).unwrap_err();
        assert!(err.to_string().contains("isn't this key's"), "{err}");

        // A trusted comment minisign couldn't read back.
        let request = Request::MinisignGlobal {
            hash: &hash,
            signature: &signature,
            trusted_comment: "two\nlines",
        };
        let err = check(&request, Scheme::Ed25519, &key).unwrap_err();
        assert!(err.to_string().contains("a line break"), "{err}");
    }

    #[test]
    fn only_endorses_own_spki_gives_a_verifying_key() {
        let key = test_key();
        let verifying = verifying_key_of(key.public_key()).unwrap();
        assert_eq!(verifying.to_bytes(), key.public.key);
        let mut long = key.public_key().to_vec();
        long.push(0);
        assert!(verifying_key_of(&long).is_err());
        assert!(verifying_key_of(&key.public_key()[1..]).is_err());
        let mut other_prefix = key.public_key().to_vec();
        other_prefix[8] = 0x71;
        assert!(verifying_key_of(&other_prefix).is_err());
    }

    #[test]
    fn comments_must_be_printable_lines_that_fit() {
        check_comment("trusted", "timestamp:1\tfile:a b\thashed", TRUSTED_MAX).unwrap();
        check_comment("trusted", "Grüße", TRUSTED_MAX).unwrap();
        for bad in ["a\nb", "a\r", "bell\u{7}", "c1\u{85}"] {
            assert!(
                check_comment("trusted", bad, TRUSTED_MAX).is_err(),
                "{bad:?}"
            );
        }
        assert_eq!(UNTRUSTED_MAX, 1002);
        assert_eq!(TRUSTED_MAX, 8172);
        check_comment("untrusted", &"x".repeat(1002), UNTRUSTED_MAX).unwrap();
        let err = check_comment("untrusted", &"x".repeat(1003), UNTRUSTED_MAX).unwrap_err();
        assert!(err.to_string().contains("at most 1002"), "{err}");
    }
}
