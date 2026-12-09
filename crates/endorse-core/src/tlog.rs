//! Transparency logs as Go's `golang.org/x/mod/sumdb` keeps them: a Merkle
//! tree over a log's entries (RFC 6962), checkpoints that name a tree's size
//! and root (C2SP tlog-checkpoint), and the signed notes they travel in
//! (C2SP signed-note).
//!
//! A checkpoint signed by a log's key commits the log to every entry it
//! covers: an inclusion proof shows an entry is among them, and a
//! consistency proof that a later tree keeps an earlier one whole. A key is
//! Ed25519, which signs the note's text, or ML-DSA-44, which signs the
//! checkpoint as C2SP tlog-cosignature lays it out; a log may sign with
//! both. SHA-256, Ed25519 and ML-DSA-44 are the only primitives. Nothing
//! here reads or writes files.

use std::fmt;

use base64ct::{Base64, Encoding};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use ml_dsa::{
    B32, EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, Signature as MlDsaSignature,
    VerifyingKey as MlDsaVerifyingKey,
};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

/// A SHA-256 hash: of an entry, of a subtree, or a tree's root.
pub type Hash = [u8; 32];

/// The signature type of an Ed25519 key in a signed note.
const ED25519: u8 = 0x01;
/// The signature type of an ML-DSA-44 key, from C2SP tlog-cosignature.
const ML_DSA_44: u8 = 0x06;
const ML_DSA_44_PUBLIC: usize = 1312;
const ML_DSA_44_SIGNATURE: usize = 2420;
/// What starts every message an ML-DSA-44 key signs.
const SUBTREE_LABEL: &[u8] = b"subtree/v1\n\0";
/// What starts a signature line of a note.
const SIGNATURE_PREFIX: &str = "\u{2014} ";

/// Why a checkpoint, a key or a note was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

fn sha256(parts: &[&[u8]]) -> Hash {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// The hash of an entry: SHA-256 of 0x00 and its bytes.
pub fn leaf_hash(data: &[u8]) -> Hash {
    sha256(&[&[0x00], data])
}

/// The hash of two subtrees side by side: SHA-256 of 0x01 and both.
pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    sha256(&[&[0x01], left, right])
}

/// The root of a tree with no entries: SHA-256 of nothing.
pub fn empty_root() -> Hash {
    sha256(&[])
}

/// The largest power of two smaller than `n`, for `n` over 1: where RFC
/// 6962 splits a tree of `n` entries.
fn split(n: u64) -> u64 {
    1 << (63 - (n - 1).leading_zeros())
}

/// A Merkle tree held in memory: the hash of every complete subtree, by
/// level, so adding an entry costs little and any root or proof since is a
/// few lookups. Level 0 holds the entries' hashes; entry `i` of level `k`
/// covers entries `i * 2^k` up to `(i + 1) * 2^k`.
#[derive(Debug, Clone, Default)]
pub struct Tree {
    levels: Vec<Vec<Hash>>,
    size: u64,
}

impl Tree {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an entry by its hash ([`leaf_hash`]).
    pub fn push(&mut self, leaf: Hash) {
        let mut hash = leaf;
        let mut level = 0;
        loop {
            if self.levels.len() == level {
                self.levels.push(Vec::new());
            }
            let row = &mut self.levels[level];
            row.push(hash);
            if row.len() % 2 == 1 {
                break;
            }
            hash = node_hash(&row[row.len() - 2], &row[row.len() - 1]);
            level += 1;
        }
        self.size += 1;
    }

    /// The number of entries.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The root over every entry.
    pub fn root(&self) -> Hash {
        self.root_at(self.size).unwrap_or_else(empty_root)
    }

    /// The root the tree had when it held `size` entries; `None` for more
    /// than it holds.
    pub fn root_at(&self, size: u64) -> Option<Hash> {
        match size {
            0 => Some(empty_root()),
            _ if size <= self.size => Some(self.hash(0, size)),
            _ => None,
        }
    }

    /// The hash over entries `lo` up to `hi`, where `lo` is a multiple of
    /// the largest power of two the range splits at, as it always is in the
    /// recursion of RFC 6962.
    fn hash(&self, lo: u64, hi: u64) -> Hash {
        let n = hi - lo;
        if n.is_power_of_two() && lo.is_multiple_of(n) {
            let level = n.trailing_zeros() as usize;
            return self.levels[level][(lo >> level) as usize];
        }
        let k = split(n);
        node_hash(&self.hash(lo, lo + k), &self.hash(lo + k, hi))
    }

    /// The proof that entry `index` is in the tree of `size` entries, the
    /// hashes from the entry's side upwards (RFC 6962, section 2.1.1);
    /// `None` when `index` isn't below `size` or the tree is smaller.
    pub fn inclusion_proof(&self, index: u64, size: u64) -> Option<Vec<Hash>> {
        if index >= size || size > self.size {
            return None;
        }
        let mut proof = Vec::new();
        self.path(index, 0, size, &mut proof);
        Some(proof)
    }

    fn path(&self, m: u64, lo: u64, hi: u64, out: &mut Vec<Hash>) {
        let n = hi - lo;
        if n <= 1 {
            return;
        }
        let k = split(n);
        if m < k {
            self.path(m, lo, lo + k, out);
            out.push(self.hash(lo + k, hi));
        } else {
            self.path(m - k, lo + k, hi, out);
            out.push(self.hash(lo, lo + k));
        }
    }

    /// The proof that the tree of `old_size` entries is the start of the one
    /// of `new_size` (RFC 6962, section 2.1.2); empty when they're the same
    /// size or `old_size` is 0, `None` when `old_size` is the larger or the
    /// tree is smaller than `new_size`.
    pub fn consistency_proof(&self, old_size: u64, new_size: u64) -> Option<Vec<Hash>> {
        if old_size > new_size || new_size > self.size {
            return None;
        }
        let mut proof = Vec::new();
        if old_size > 0 && old_size < new_size {
            self.subproof(old_size, 0, new_size, true, &mut proof);
        }
        Some(proof)
    }

    fn subproof(&self, m: u64, lo: u64, hi: u64, whole: bool, out: &mut Vec<Hash>) {
        let n = hi - lo;
        if m == n {
            if !whole {
                out.push(self.hash(lo, hi));
            }
            return;
        }
        let k = split(n);
        if m <= k {
            self.subproof(m, lo, lo + k, whole, out);
            out.push(self.hash(lo + k, hi));
        } else {
            self.subproof(m - k, lo + k, hi, false, out);
            out.push(self.hash(lo, lo + k));
        }
    }
}

/// Whether `proof` shows that the entry whose hash is `leaf` is entry
/// `index` of the tree of `size` entries whose root is `root`, as RFC 9162
/// section 2.1.3.2 checks it.
pub fn verify_inclusion(index: u64, size: u64, leaf: &Hash, proof: &[Hash], root: &Hash) -> bool {
    if index >= size {
        return false;
    }
    let (mut fn_, mut sn) = (index, size - 1);
    let mut r = *leaf;
    for p in proof {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = node_hash(p, &r);
            while fn_ & 1 == 0 && fn_ != 0 {
                fn_ >>= 1;
                sn >>= 1;
            }
        } else {
            r = node_hash(&r, p);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && r == *root
}

/// Whether `proof` shows that the tree of `old_size` entries with root
/// `old_root` is the start of the tree of `new_size` with root `new_root`,
/// as RFC 9162 section 2.1.4.2 checks it. Trees of the same size, and an
/// empty old tree, take only the empty proof.
pub fn verify_consistency(
    old_size: u64,
    new_size: u64,
    old_root: &Hash,
    new_root: &Hash,
    proof: &[Hash],
) -> bool {
    if old_size > new_size {
        return false;
    }
    if old_size == new_size {
        return proof.is_empty() && old_root == new_root;
    }
    if old_size == 0 {
        return proof.is_empty() && *old_root == empty_root();
    }
    let Some((first, rest)) = proof.split_first() else {
        return false;
    };
    // An old tree that is a power of two is a node of the new one, so the
    // proof leaves it out.
    let (first, rest) = if old_size.is_power_of_two() {
        (old_root, proof)
    } else {
        (first, rest)
    };
    let (mut fn_, mut sn) = (old_size - 1, new_size - 1);
    while fn_ & 1 == 1 {
        fn_ >>= 1;
        sn >>= 1;
    }
    let (mut fr, mut sr) = (*first, *first);
    for c in rest {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            while fn_ & 1 == 0 && fn_ != 0 {
                fn_ >>= 1;
                sn >>= 1;
            }
        } else {
            sr = node_hash(&sr, c);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && fr == *old_root && sr == *new_root
}

/// A tree's size and root under the log's name (C2SP tlog-checkpoint).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    /// The log's name; for an endorse-server log, its key's name.
    pub origin: String,
    pub size: u64,
    pub root: Hash,
}

impl Checkpoint {
    /// The checkpoint's text: its origin, size and root on a line each.
    pub fn to_text(&self) -> String {
        format!(
            "{}\n{}\n{}\n",
            self.origin,
            self.size,
            Base64::encode_string(&self.root)
        )
    }

    /// Reads a checkpoint's text. Lines after the root are extensions and
    /// are passed over, but none may be empty.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let bad = |what: &str| Error(format!("not a checkpoint: {what}"));
        let body = text
            .strip_suffix('\n')
            .ok_or_else(|| bad("it doesn't end with a line break"))?;
        let mut lines = body.split('\n');
        let origin = lines
            .next()
            .filter(|o| !o.is_empty())
            .ok_or_else(|| bad("its first line, the log's name, is empty"))?;
        let size = lines
            .next()
            .filter(|s| {
                !s.is_empty()
                    && s.bytes().all(|b| b.is_ascii_digit())
                    && (*s == "0" || !s.starts_with('0'))
            })
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| bad("its second line isn't a size in decimal"))?;
        let root: Hash = lines
            .next()
            .and_then(|r| Base64::decode_vec(r).ok())
            .and_then(|r| r.try_into().ok())
            .ok_or_else(|| bad("its third line isn't a 32-byte root in base64"))?;
        if lines.any(str::is_empty) {
            return Err(bad("it has an empty line"));
        }
        Ok(Self {
            origin: origin.to_string(),
            size,
            root,
        })
    }
}

/// The kinds of key a log signs its checkpoints with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Algorithm {
    /// Signs the note's text, as Go's `sumdb/note` does.
    Ed25519,
    /// Post-quantum (FIPS 204): signs the checkpoint as a C2SP
    /// tlog-cosignature, deterministically and with an empty context.
    MlDsa44,
}

impl Algorithm {
    fn type_byte(self) -> u8 {
        match self {
            Self::Ed25519 => ED25519,
            Self::MlDsa44 => ML_DSA_44,
        }
    }

    fn from_type_byte(byte: u8) -> Option<Self> {
        match byte {
            ED25519 => Some(Self::Ed25519),
            ML_DSA_44 => Some(Self::MlDsa44),
            _ => None,
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ed25519 => "Ed25519",
            Self::MlDsa44 => "ML-DSA-44",
        })
    }
}

/// A key's ID in a note: the first four bytes of SHA-256 over its name, a
/// line break, its type and its public key.
fn key_id(name: &str, algorithm: Algorithm, public: &[u8]) -> u32 {
    let h = sha256(&[name.as_bytes(), b"\n", &[algorithm.type_byte()], public]);
    u32::from_be_bytes([h[0], h[1], h[2], h[3]])
}

/// The name of an ML-DSA-44 key goes into what it signs, behind a length
/// byte.
fn check_ml_dsa_name(name: &str) -> Result<(), Error> {
    if name.len() > 255 {
        return Err(Error(format!(
            "the key's name is {} bytes, but an ML-DSA-44 key's name is at most 255",
            name.len()
        )));
    }
    Ok(())
}

/// Checks that `name` can be the name of a log's keys of every kind, for a
/// name someone chooses before any key is made.
pub fn check_key_name(name: &str) -> Result<(), Error> {
    check_name(name)?;
    check_ml_dsa_name(name)
}

/// A key's name: not empty, with no space of any kind and no `+`.
fn check_name(name: &str) -> Result<(), Error> {
    if name.is_empty() || name.contains(char::is_whitespace) || name.contains('+') {
        return Err(Error(format!(
            "{name:?} can't be a key's name: it must be one or more characters with no spaces \
             and no +"
        )));
    }
    Ok(())
}

/// Eight hex digits of a key ID.
fn parse_id(text: &str) -> Option<u32> {
    (text.len() == 8 && text.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| u32::from_str_radix(text, 16).ok())
        .flatten()
}

/// A public key as a verifier holds it.
#[derive(Clone)]
enum PublicKey {
    Ed25519(VerifyingKey),
    MlDsa44(Box<MlDsaVerifyingKey<MlDsa44>>),
}

impl PublicKey {
    fn algorithm(&self) -> Algorithm {
        match self {
            Self::Ed25519(_) => Algorithm::Ed25519,
            Self::MlDsa44(_) => Algorithm::MlDsa44,
        }
    }

    /// The key's bytes, without its type byte.
    fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(key) => key.as_bytes().to_vec(),
            Self::MlDsa44(key) => key.encode().to_vec(),
        }
    }
}

/// A log's public key, which opens its notes.
#[derive(Clone)]
pub struct Verifier {
    name: String,
    id: u32,
    key: PublicKey,
}

impl PartialEq for Verifier {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.id == other.id
            && self.key.algorithm() == other.key.algorithm()
            && self.key.to_bytes() == other.key.to_bytes()
    }
}

impl Eq for Verifier {}

impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Verifier({})", self.describe())
    }
}

impl Verifier {
    /// Reads a key as C2SP signed-note writes it: `name+ID+key`, with the ID
    /// in eight hex digits and the key in base64 after its type byte, 0x01
    /// for Ed25519 or 0x06 for ML-DSA-44.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let bad = |what: &str| Error(format!("not a log's public key: {what}"));
        let (name, rest) = text
            .split_once('+')
            .ok_or_else(|| bad("it isn't a name, a key ID and a key joined by +"))?;
        let (id, key) = rest
            .split_once('+')
            .ok_or_else(|| bad("it isn't a name, a key ID and a key joined by +"))?;
        check_name(name).map_err(|e| bad(&e.0))?;
        let id = parse_id(id).ok_or_else(|| bad("its key ID isn't eight hex digits"))?;
        let bytes = Base64::decode_vec(key).map_err(|_| bad("its key isn't base64"))?;
        let (&kind, public) = bytes.split_first().ok_or_else(|| bad("its key is empty"))?;
        let algorithm = Algorithm::from_type_byte(kind).ok_or_else(|| {
            bad(&format!(
                "its key's type is 0x{kind:02x}, not Ed25519 (0x01) or ML-DSA-44 (0x06)"
            ))
        })?;
        let key = match algorithm {
            Algorithm::Ed25519 => {
                let public: [u8; 32] = public
                    .try_into()
                    .map_err(|_| bad("its Ed25519 key isn't 32 bytes"))?;
                PublicKey::Ed25519(
                    VerifyingKey::from_bytes(&public)
                        .map_err(|_| bad("its key isn't a valid Ed25519 point"))?,
                )
            }
            Algorithm::MlDsa44 => {
                check_ml_dsa_name(name).map_err(|e| bad(&e.0))?;
                let encoded = EncodedVerifyingKey::<MlDsa44>::try_from(public).map_err(|_| {
                    bad(&format!("its ML-DSA-44 key isn't {ML_DSA_44_PUBLIC} bytes"))
                })?;
                PublicKey::MlDsa44(Box::new(MlDsaVerifyingKey::decode(&encoded)))
            }
        };
        if key_id(name, algorithm, public) != id {
            return Err(bad("its key ID doesn't match its name and key"));
        }
        Ok(Self {
            name: name.to_string(),
            id,
            key,
        })
    }

    /// The key as [`parse`](Self::parse) reads it.
    pub fn to_text(&self) -> String {
        let mut bytes = vec![self.key.algorithm().type_byte()];
        bytes.extend_from_slice(&self.key.to_bytes());
        format!(
            "{}+{:08x}+{}",
            self.name,
            self.id,
            Base64::encode_string(&bytes)
        )
    }

    /// The key's name, which is also its log's origin.
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn id(&self) -> u32 {
        self.id
    }

    pub fn algorithm(&self) -> Algorithm {
        self.key.algorithm()
    }

    /// The key in a few words for a message, `name+ID (algorithm)`: an
    /// ML-DSA-44 key's text runs to some 1,800 characters.
    pub fn describe(&self) -> String {
        format!("{}+{:08x} ({})", self.name, self.id, self.algorithm())
    }

    /// Whether `signature`, from a line of a note whose text is `text`, is
    /// this key's.
    fn verifies(&self, text: &str, signature: &[u8]) -> bool {
        match &self.key {
            PublicKey::Ed25519(key) => <[u8; 64]>::try_from(signature).is_ok_and(|bytes| {
                key.verify_strict(text.as_bytes(), &Signature::from_bytes(&bytes))
                    .is_ok()
            }),
            PublicKey::MlDsa44(key) => {
                if signature.len() != 8 + ML_DSA_44_SIGNATURE {
                    return false;
                }
                let (time, signature) = signature.split_at(8);
                let time = u64::from_be_bytes(time.try_into().unwrap_or_default());
                let Some(checkpoint) = bare_checkpoint(text) else {
                    return false;
                };
                let Ok(message) = cosigned_message(&self.name, time, &checkpoint) else {
                    return false;
                };
                MlDsaSignature::<MlDsa44>::try_from(signature)
                    .is_ok_and(|signature| key.verify_with_context(&message, &[], &signature))
            }
        }
    }
}

/// A private key as a signer holds it. An ML-DSA-44 key keeps its seed,
/// which is how its key file holds it, and its expanded form, which signs.
enum PrivateKey {
    Ed25519(SigningKey),
    MlDsa44 {
        seed: Zeroizing<[u8; 32]>,
        key: Box<ExpandedSigningKey<MlDsa44>>,
        public: Box<MlDsaVerifyingKey<MlDsa44>>,
    },
}

/// A log's signing key.
pub struct Signer {
    name: String,
    id: u32,
    key: PrivateKey,
}

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Signer({}+{:08x}, {})",
            self.name,
            self.id,
            self.algorithm()
        )
    }
}

impl Signer {
    /// A new key named `name`, from the system's random numbers.
    pub fn generate(name: &str, algorithm: Algorithm) -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed)
            .map_err(|e| Error(format!("no random numbers for a new key: {e}")))?;
        Self::from_seed(name, algorithm, &seed)
    }

    /// The key named `name` made from `seed`: Ed25519's seed, or
    /// ML-DSA-44's (FIPS 204's ξ).
    pub fn from_seed(name: &str, algorithm: Algorithm, seed: &[u8; 32]) -> Result<Self, Error> {
        check_name(name)?;
        let (key, public) = match algorithm {
            Algorithm::Ed25519 => {
                let key = SigningKey::from_bytes(seed);
                let public = key.verifying_key().as_bytes().to_vec();
                (PrivateKey::Ed25519(key), public)
            }
            Algorithm::MlDsa44 => {
                check_ml_dsa_name(name)?;
                let mut xi = Zeroizing::new(B32::default());
                xi.copy_from_slice(seed);
                let key = Box::new(ExpandedSigningKey::<MlDsa44>::from_seed(&xi));
                let public = Box::new(key.verifying_key());
                let bytes = public.encode().to_vec();
                let private = PrivateKey::MlDsa44 {
                    seed: Zeroizing::new(*seed),
                    key,
                    public,
                };
                (private, bytes)
            }
        };
        Ok(Self {
            name: name.to_string(),
            id: key_id(name, algorithm, &public),
            key,
        })
    }

    /// Reads a key as Go's `note.GenerateKey` writes it:
    /// `PRIVATE+KEY+name+ID+key`, the key being the 32-byte seed after its
    /// type byte. Go writes only Ed25519 keys this way; an ML-DSA-44 key,
    /// type 0x06, is endorse's own. No error quotes the key.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let bad = |what: &str| Error(format!("not a log's signing key: {what}"));
        let rest = text
            .strip_prefix("PRIVATE+KEY+")
            .ok_or_else(|| bad("it doesn't start with PRIVATE+KEY+"))?;
        let (name, rest) = rest
            .split_once('+')
            .ok_or_else(|| bad("it isn't a name, a key ID and a key joined by +"))?;
        let (id, key) = rest
            .split_once('+')
            .ok_or_else(|| bad("it isn't a name, a key ID and a key joined by +"))?;
        check_name(name).map_err(|e| bad(&e.0))?;
        let id = parse_id(id).ok_or_else(|| bad("its key ID isn't eight hex digits"))?;
        let bytes =
            Zeroizing::new(Base64::decode_vec(key).map_err(|_| bad("its key isn't base64"))?);
        let mut seed = Zeroizing::new([0u8; 32]);
        let algorithm = match bytes.split_first() {
            Some((&kind, rest)) if rest.len() == 32 => {
                seed.copy_from_slice(rest);
                Algorithm::from_type_byte(kind)
            }
            _ => None,
        }
        .ok_or_else(|| bad("its key isn't a 32-byte Ed25519 or ML-DSA-44 seed"))?;
        let signer = Self::from_seed(name, algorithm, &seed).map_err(|e| bad(&e.0))?;
        if signer.id != id {
            return Err(bad("its key ID doesn't match its name and key"));
        }
        Ok(signer)
    }

    /// The key as [`parse`](Self::parse) reads it.
    pub fn to_text(&self) -> Zeroizing<String> {
        let mut bytes = Zeroizing::new([0u8; 33]);
        bytes[0] = self.algorithm().type_byte();
        match &self.key {
            PrivateKey::Ed25519(key) => bytes[1..].copy_from_slice(key.as_bytes()),
            PrivateKey::MlDsa44 { seed, .. } => bytes[1..].copy_from_slice(&**seed),
        }
        let encoded = Zeroizing::new(Base64::encode_string(&*bytes));
        Zeroizing::new(format!(
            "PRIVATE+KEY+{}+{:08x}+{}",
            self.name, self.id, *encoded
        ))
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn id(&self) -> u32 {
        self.id
    }

    pub fn algorithm(&self) -> Algorithm {
        match self.key {
            PrivateKey::Ed25519(_) => Algorithm::Ed25519,
            PrivateKey::MlDsa44 { .. } => Algorithm::MlDsa44,
        }
    }

    /// The public half.
    pub fn verifier(&self) -> Verifier {
        Verifier {
            name: self.name.clone(),
            id: self.id,
            key: match &self.key {
                PrivateKey::Ed25519(key) => PublicKey::Ed25519(key.verifying_key()),
                PrivateKey::MlDsa44 { public, .. } => PublicKey::MlDsa44(public.clone()),
            },
        }
    }

    /// This key's signature over a note's `text`, after its key ID.
    fn sign(&self, text: &str, time: u64) -> Result<Vec<u8>, Error> {
        match &self.key {
            PrivateKey::Ed25519(key) => Ok(key.sign(text.as_bytes()).to_bytes().to_vec()),
            PrivateKey::MlDsa44 { key, .. } => {
                let checkpoint = bare_checkpoint(text).ok_or_else(|| {
                    Error(
                        "an ML-DSA-44 key signs only a checkpoint with no extension lines, and \
                         the note's text isn't one"
                            .into(),
                    )
                })?;
                let message = cosigned_message(&self.name, time, &checkpoint)?;
                let signature = key
                    .sign_deterministic(&message, &[])
                    .map_err(|_| Error("the ML-DSA-44 key couldn't sign the checkpoint".into()))?;
                let mut bytes = time.to_be_bytes().to_vec();
                bytes.extend_from_slice(&signature.encode());
                Ok(bytes)
            }
        }
    }
}

/// The checkpoint `text` is, if it is one with nothing more: no extension
/// lines, and written as [`Checkpoint::to_text`] writes it. Only such a
/// checkpoint can be told from what an ML-DSA-44 key signed.
fn bare_checkpoint(text: &str) -> Option<Checkpoint> {
    Checkpoint::parse(text)
        .ok()
        .filter(|checkpoint| checkpoint.to_text() == text)
}

/// What an ML-DSA-44 key named `name` signs for `checkpoint` at `time`:
/// C2SP tlog-cosignature's message for the subtree from 0 to the
/// checkpoint's size, which is the whole tree.
fn cosigned_message(name: &str, time: u64, checkpoint: &Checkpoint) -> Result<Vec<u8>, Error> {
    check_ml_dsa_name(name)?;
    let origin = checkpoint.origin.as_bytes();
    if origin.is_empty() || origin.len() > 255 {
        return Err(Error(format!(
            "the checkpoint's log name is {} bytes, but one an ML-DSA-44 key signs is 1 to 255",
            origin.len()
        )));
    }
    if i64::try_from(time).is_err() {
        return Err(Error(format!(
            "the time {time} is past what a signature can hold"
        )));
    }
    let mut message = Vec::with_capacity(SUBTREE_LABEL.len() + name.len() + origin.len() + 58);
    message.extend_from_slice(SUBTREE_LABEL);
    message.push(name.len() as u8);
    message.extend_from_slice(name.as_bytes());
    message.extend_from_slice(&time.to_be_bytes());
    message.push(origin.len() as u8);
    message.extend_from_slice(origin);
    message.extend_from_slice(&0u64.to_be_bytes());
    message.extend_from_slice(&checkpoint.size.to_be_bytes());
    message.extend_from_slice(&checkpoint.root);
    Ok(message)
}

/// A note's text may hold line breaks but no other control character (C0,
/// DEL or C1), and no bidirectional or invisible formatting character: a
/// checkpoint is printed for someone to keep, and none of those may act on
/// their terminal or hide part of it.
fn check_note_text(text: &str) -> Result<(), Error> {
    if text.chars().any(|c| c != '\n' && crate::hides_or_moves(c)) {
        return Err(Error(
            "not a note: it holds a control or formatting character other than a line break".into(),
        ));
    }
    Ok(())
}

/// Checks that `note`, from someone else, is one endorse may print or save
/// as it is: a checkpoint's three lines (origin, size and root) and nothing
/// more, an empty line, then signature lines; no line starts with `::`,
/// which GitHub Actions reads as a command; and nothing [`check_note_text`]
/// refuses. Its signatures aren't checked here. No error quotes it.
pub fn check_printable(note: &str) -> Result<(), Error> {
    let (text, _) = split_note(note)?;
    if bare_checkpoint(text).is_none() {
        return Err(Error(
            "it isn't a checkpoint's three lines alone: it has extension lines, or isn't a \
             checkpoint"
                .into(),
        ));
    }
    if note.split('\n').any(|line| line.starts_with("::")) {
        return Err(Error("a line of it starts with ::".into()));
    }
    Ok(())
}

/// Signs `text`, which must end with a line break, with each of `signers`:
/// the text, an empty line, then a signature line for each, in the order
/// of `signers`. An ML-DSA-44 key signs `time`, in seconds since 1970,
/// with the checkpoint `text` must be; an Ed25519 key signs the text alone.
pub fn sign_note(text: &str, signers: &[&Signer], time: u64) -> Result<String, Error> {
    if !text.ends_with('\n') {
        return Err(Error("a note's text must end with a line break".into()));
    }
    check_note_text(text)?;
    let mut note = format!("{text}\n");
    for signer in signers {
        let mut bytes = signer.id.to_be_bytes().to_vec();
        bytes.extend_from_slice(&signer.sign(text, time)?);
        note.push_str(&format!(
            "{SIGNATURE_PREFIX}{} {}\n",
            signer.name,
            Base64::encode_string(&bytes)
        ));
    }
    Ok(note)
}

/// A signature line of a note, not yet checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoteSignature {
    pub name: String,
    pub id: u32,
    pub signature: Vec<u8>,
}

/// Splits a note into its text and signature lines, checking only its
/// form: for a caller with no key to open it with.
pub fn split_note(note: &str) -> Result<(&str, Vec<NoteSignature>), Error> {
    let bad = |what: &str| Error(format!("not a signed note: {what}"));
    check_note_text(note)?;
    // As Go reads it: the signatures follow the last empty line.
    let split = note
        .rfind("\n\n")
        .ok_or_else(|| bad("it has no empty line before its signatures"))?;
    let (text, lines) = (&note[..split + 1], &note[split + 2..]);
    let lines = lines
        .strip_suffix('\n')
        .filter(|l| !l.is_empty())
        .ok_or_else(|| bad("it has no signature lines, or they don't end with a line break"))?;
    let signatures = lines
        .split('\n')
        .map(|line| {
            let rest = line
                .strip_prefix(SIGNATURE_PREFIX)
                .ok_or_else(|| bad("a signature line doesn't start with an em dash and a space"))?;
            let (name, encoded) = rest
                .split_once(' ')
                .ok_or_else(|| bad("a signature line isn't a name and a signature"))?;
            check_name(name).map_err(|e| bad(&e.0))?;
            let bytes = Base64::decode_vec(encoded)
                .ok()
                .filter(|b| b.len() >= 5)
                .ok_or_else(|| bad("a signature isn't a key ID and a signature in base64"))?;
            Ok(NoteSignature {
                name: name.to_string(),
                id: u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
                signature: bytes[4..].to_vec(),
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok((text, signatures))
}

/// The text of `note`, and for each of `verifiers` whether a line of its
/// verifies. A line with a verifier's name and key ID that doesn't verify
/// is an error; lines for other keys are passed over.
fn check_note<'a>(note: &'a str, verifiers: &[&Verifier]) -> Result<(&'a str, Vec<bool>), Error> {
    let (text, signatures) = split_note(note)?;
    let mut verified = vec![false; verifiers.len()];
    for signature in &signatures {
        for (i, verifier) in verifiers.iter().enumerate() {
            if verifier.name != signature.name || verifier.id != signature.id {
                continue;
            }
            if !verifier.verifies(text, &signature.signature) {
                return Err(Error(format!(
                    "the note's {} signature by the key {} doesn't verify",
                    verifier.algorithm(),
                    verifier.name
                )));
            }
            verified[i] = true;
        }
    }
    Ok((text, verified))
}

/// The text of `note` once a signature by one of `verifiers` checks out. A
/// signature line with a verifier's name and key ID that doesn't verify is
/// an error; lines for other keys are passed over.
pub fn open_note<'a>(note: &'a str, verifiers: &[&Verifier]) -> Result<&'a str, Error> {
    let (text, verified) = check_note(note, verifiers)?;
    if !verified.contains(&true) {
        let names: Vec<String> = verifiers.iter().map(|v| v.describe()).collect();
        return Err(Error(format!(
            "the note isn't signed by {}",
            match names.as_slice() {
                [one] => format!("the key {one}"),
                _ => format!("any of the keys {}", names.join(", ")),
            }
        )));
    }
    Ok(text)
}

/// As [`open_note`], but every one of `verifiers`, of which there must be
/// at least one, must have a line of the note that checks out.
pub fn open_note_by_all<'a>(note: &'a str, verifiers: &[&Verifier]) -> Result<&'a str, Error> {
    if verifiers.is_empty() {
        return Err(Error("there's no key to open the note with".into()));
    }
    let (text, verified) = check_note(note, verifiers)?;
    if let Some((verifier, _)) = verifiers.iter().zip(&verified).find(|(_, v)| !**v) {
        return Err(Error(format!(
            "the note isn't signed by the key {}",
            verifier.describe()
        )));
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_points_are_the_largest_power_of_two_below() {
        for (n, k) in [(2, 1), (3, 2), (4, 2), (5, 4), (8, 4), (9, 8), (1000, 512)] {
            assert_eq!(split(n), k, "{n}");
        }
    }

    #[test]
    fn names_with_spaces_or_plus_signs_are_refused() {
        for name in ["", "a b", "a+b", "a\tb", "a\u{a0}b"] {
            assert!(check_name(name).is_err(), "{name:?}");
        }
        check_name("sign.example.com").unwrap();
    }
}
