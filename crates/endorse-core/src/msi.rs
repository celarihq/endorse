//! Signing Windows Installer files (MSI, MSP, MST) with Authenticode.
//!
//! An MSI is an OLE compound file: a small file system of storages
//! (folders) and streams (files). The signature is the PKCS#7 itself, kept
//! in a stream named `\u{5}DigitalSignature` at the root.
//!
//! The file digest covers the content of every stream except the signature,
//! storage by storage in a fixed order, then the class ID of each storage
//! after its children. Names, sizes and times are covered by a second
//! stream, `\u{5}MsiDigitalSignatureEx`: a hash of that metadata, whose
//! content is in turn part of the file digest. signtool writes both, and so
//! does endorse; a file signed with only the first still verifies.
//!
//! As with PE files, the work happens on a copy beside the output that is
//! renamed over it only once the signature has been made and checked.

use std::cmp::Ordering;
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use cfb::{CompoundFile, Entry};

use crate::authenticode::{self, SignOptions, Subject};
use crate::backend::{CryptoBackend, Digest, Hasher};
use crate::output::{Report, Staged, TempFile, working_copy};
use crate::timestamp::Timestamper;
use crate::{DigestAlgorithm, Error, KeySource};

/// The first bytes of every compound file.
pub const MAGIC: [u8; 8] = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];

/// The stream holding the signature.
const SIGNATURE: &str = "\u{5}DigitalSignature";
/// The stream holding the hash of the names, sizes and times.
const SIGNATURE_EX: &str = "\u{5}MsiDigitalSignatureEx";

/// A signature stream larger than this isn't read; real ones are a few KB.
const MAX_SIGNATURE: u64 = 16 * 1024 * 1024;

const BUFFER_SIZE: usize = 256 * 1024;

fn msi_err(msg: impl Into<String>) -> Error {
    Error::Msi(msg.into())
}

fn cfb_err(context: &'static str) -> impl Fn(std::io::Error) -> Error {
    move |e| match e.kind() {
        std::io::ErrorKind::InvalidData => msi_err(format!("{context}: {e}")),
        _ => Error::io(context, e),
    }
}

fn root_path(name: &str) -> PathBuf {
    Path::new("/").join(name)
}

/// Opens a compound file, refusing anything that isn't one.
fn open<F: Read + Seek>(mut file: F) -> Result<CompoundFile<F>, Error> {
    let mut magic = [0u8; 8];
    file.rewind()
        .and_then(|()| file.read_exact(&mut magic))
        .map_err(|_| msi_err("too short"))?;
    if magic != MAGIC {
        return Err(msi_err("not a compound file"));
    }
    file.rewind()
        .map_err(|e| Error::io("seeking the file", e))?;
    CompoundFile::open(file).map_err(cfb_err("reading the compound file"))
}

/// A name as the directory entry stores it: UTF-16LE with a terminating
/// zero.
fn stored_name(name: &str) -> Vec<u8> {
    let mut bytes: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    bytes.extend([0, 0]);
    bytes
}

/// The order the MSI SIP hashes a storage's children in: by stored name,
/// bytewise, including the terminating zero. That isn't the order names
/// have in the file's directory tree (shorter names first, then by UTF-16
/// code unit, case folded), so it has to be sorted here.
fn hash_order(a: &[u8], b: &[u8]) -> Ordering {
    let n = a.len().min(b.len());
    // On a tie (only possible when a name continues with a zero byte) the
    // longer name comes first, as osslsigncode found.
    a[..n].cmp(&b[..n]).then_with(|| b.len().cmp(&a.len()))
}

/// The CLSID as its 16 bytes are stored in the directory entry.
fn clsid_bytes(entry: &Entry) -> [u8; 16] {
    let (d1, d2, d3, d4) = entry.clsid().as_fields();
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&d1.to_le_bytes());
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    out[8..].copy_from_slice(d4);
    out
}

/// A time as the directory entry stores it: a FILETIME, 100-nanosecond
/// intervals since 1601.
fn filetime(t: SystemTime) -> [u8; 8] {
    const UNIX_EPOCH_FILETIME: u64 = 116_444_736_000_000_000;
    let ticks = |d: std::time::Duration| {
        d.as_secs()
            .saturating_mul(10_000_000)
            .saturating_add(u64::from(d.subsec_nanos() / 100))
    };
    let value = match t.duration_since(UNIX_EPOCH) {
        Ok(after) => UNIX_EPOCH_FILETIME.saturating_add(ticks(after)),
        Err(before) => UNIX_EPOCH_FILETIME.saturating_sub(ticks(before.duration())),
    };
    value.to_le_bytes()
}

/// What goes in the hash for one entry's metadata: its name (not the
/// root's), the class ID of a storage or the low 32 bits of a stream's
/// size, the state bits, and the creation and modification times (not the
/// root's).
fn hash_metadata(entry: &Entry, hasher: &mut impl Hasher) {
    if !entry.is_root() {
        let name = stored_name(entry.name());
        hasher.update(&name[..name.len() - 2]);
    }
    if entry.is_stream() {
        hasher.update(&(entry.len() as u32).to_le_bytes());
    } else {
        hasher.update(&clsid_bytes(entry));
    }
    hasher.update(&entry.state_bits().to_le_bytes());
    if !entry.is_root() {
        hasher.update(&filetime(entry.created()));
        hasher.update(&filetime(entry.modified()));
    }
}

/// A storage's children in hash order, leaving out the signature streams
/// at the root.
fn children<F: Read + Seek>(cf: &CompoundFile<F>, path: &Path) -> Result<Vec<Entry>, Error> {
    let is_root = path == Path::new("/");
    let mut children: Vec<(Vec<u8>, Entry)> = cf
        .read_storage(path)
        .map_err(cfb_err("reading a storage"))?
        .filter(|e| !(is_root && (e.name() == SIGNATURE || e.name() == SIGNATURE_EX)))
        .map(|e| (stored_name(e.name()), e))
        .collect();
    children.sort_by(|a, b| hash_order(&a.0, &b.0));
    Ok(children.into_iter().map(|(_, e)| e).collect())
}

/// Hashes the metadata of a storage and everything in it: the storage
/// itself first, then its children in hash order.
fn hash_metadata_tree<F: Read + Seek>(
    cf: &CompoundFile<F>,
    path: &Path,
    hasher: &mut impl Hasher,
) -> Result<(), Error> {
    let entry = cf.entry(path).map_err(cfb_err("reading a storage"))?;
    hash_metadata(&entry, hasher);
    for child in children(cf, path)? {
        if child.is_stream() {
            hash_metadata(&child, hasher);
        } else {
            hash_metadata_tree(cf, child.path(), hasher)?;
        }
    }
    Ok(())
}

/// The content of the `\u{5}MsiDigitalSignatureEx` stream for the file as
/// it is: the digest of its metadata.
fn metadata_digest<B: CryptoBackend, F: Read + Seek>(
    cf: &CompoundFile<F>,
    algorithm: DigestAlgorithm,
) -> Result<Digest, Error> {
    let mut hasher = B::hasher(algorithm);
    hash_metadata_tree(cf, Path::new("/"), &mut hasher)?;
    Ok(hasher.finish())
}

/// Hashes a storage's content: its children in hash order, recursing into
/// storages, then its own class ID. At the root, `ex` (the extended
/// signature's content, if the signature has one) is hashed where a stream
/// of that name would sort.
fn hash_content<F: Read + Seek>(
    cf: &mut CompoundFile<F>,
    path: &Path,
    ex: Option<&[u8]>,
    hasher: &mut impl Hasher,
    buf: &mut [u8],
) -> Result<(), Error> {
    let clsid = clsid_bytes(&cf.entry(path).map_err(cfb_err("reading a storage"))?);
    let mut ex_pending = ex.map(|content| (stored_name(SIGNATURE_EX), content));
    for child in children(cf, path)? {
        if let Some((name, content)) = &ex_pending
            && hash_order(name, &stored_name(child.name())) == Ordering::Less
        {
            hasher.update(content);
            ex_pending = None;
        }
        if child.is_stream() {
            let mut stream = cf
                .open_stream(child.path())
                .map_err(cfb_err("opening a stream"))?;
            loop {
                let n = stream
                    .read(buf)
                    .map_err(|e| Error::io("reading a stream", e))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
        } else {
            hash_content(cf, child.path(), None, hasher, buf)?;
        }
    }
    if let Some((_, content)) = ex_pending {
        hasher.update(content);
    }
    hasher.update(&clsid);
    Ok(())
}

/// The Authenticode digest of a compound file, with `ex` as the extended
/// signature's content if there is one.
fn digest<B: CryptoBackend, F: Read + Seek>(
    cf: &mut CompoundFile<F>,
    algorithm: DigestAlgorithm,
    ex: Option<&[u8]>,
) -> Result<Digest, Error> {
    let mut hasher = B::hasher(algorithm);
    let mut buf = vec![0u8; BUFFER_SIZE];
    hash_content(cf, Path::new("/"), ex, &mut hasher, &mut buf)?;
    Ok(hasher.finish())
}

/// The content of a root stream, if there is one.
fn read_root_stream<F: Read + Seek>(
    cf: &mut CompoundFile<F>,
    name: &str,
) -> Result<Option<Vec<u8>>, Error> {
    let path = root_path(name);
    if !cf.is_stream(&path) {
        return Ok(None);
    }
    let mut stream = cf
        .open_stream(&path)
        .map_err(cfb_err("opening the signature"))?;
    if stream.len() > MAX_SIGNATURE {
        return Err(msi_err("a signature stream is implausibly large"));
    }
    let mut content = Vec::new();
    stream
        .read_to_end(&mut content)
        .map_err(|e| Error::io("reading the signature", e))?;
    Ok(Some(content))
}

/// Writes the signature and the extended signature's content (removing an
/// old one when there's none), then flushes the file.
fn write_signature(
    cf: &mut CompoundFile<File>,
    pkcs7: &[u8],
    ex: Option<&[u8]>,
) -> Result<(), Error> {
    // A stream also flushes when dropped, but drops its errors: flush each
    // one here so they surface.
    fn put(cf: &mut CompoundFile<File>, path: &Path, content: &[u8]) -> std::io::Result<()> {
        let mut stream = cf.create_stream(path)?;
        stream.write_all(content)?;
        stream.flush()
    }
    let write = |cf: &mut CompoundFile<File>| -> std::io::Result<()> {
        let ex_path = root_path(SIGNATURE_EX);
        match ex {
            Some(content) => put(cf, &ex_path, content)?,
            None if cf.is_stream(&ex_path) => cf.remove_stream(&ex_path)?,
            None => {}
        }
        put(cf, &root_path(SIGNATURE), pkcs7)?;
        cf.flush()
    };
    write(cf).map_err(|e| Error::io("writing the signature", e))
}

/// Puts the changed copy on disk and closes it, ready to be renamed over
/// `output`.
fn finish(temp: TempFile, cf: CompoundFile<File>, output: &Path) -> Result<Staged, Error> {
    let file = cf.into_inner();
    file.sync_all()
        .map_err(|e| Error::io("writing the signed file", e))?;
    Ok(temp.stage(file, output))
}

/// Signs the MSI at `input` and writes the result to `output` (which may be
/// the same path). Any existing signature is replaced. With a `timestamper`
/// the signature is timestamped too, before anything is written.
pub fn sign_file<B: CryptoBackend>(
    input: &Path,
    output: &Path,
    algorithm: DigestAlgorithm,
    key: &dyn KeySource,
    options: &SignOptions,
    timestamper: Option<&dyn Timestamper>,
) -> Result<Report, Error> {
    let (staged, report) = stage_file::<B>(input, output, algorithm, key, options, timestamper)?;
    staged.commit()?;
    Ok(report)
}

/// Does all of [`sign_file`] but the last step: the signed file is left
/// beside `output`, to be put in place with [`Staged::commit`]. Until
/// then `output` is as it was.
pub fn stage_file<B: CryptoBackend>(
    input: &Path,
    output: &Path,
    algorithm: DigestAlgorithm,
    key: &dyn KeySource,
    options: &SignOptions,
    timestamper: Option<&dyn Timestamper>,
) -> Result<(Staged, Report), Error> {
    let (temp, file) = working_copy(input, output)?;
    let mut cf = open(file)?;
    let ex = metadata_digest::<B, _>(&cf, algorithm)?;
    let digest = digest::<B, _>(&mut cf, algorithm, Some(ex.as_bytes()))?;
    let signature = authenticode::sign::<B>(
        Subject::Msi,
        digest.as_bytes(),
        algorithm,
        key,
        options,
        timestamper,
    )?;
    write_signature(&mut cf, &signature.pkcs7, Some(ex.as_bytes()))?;
    let staged = finish(temp, cf, output)?;
    Ok((
        staged,
        Report {
            timestamp_server: signature.timestamp_server,
            added: false,
        },
    ))
}

/// What a signed file holds and what it should hold.
struct Check {
    pkcs7: Vec<u8>,
    ex: Option<Vec<u8>>,
}

/// Reads the signature and checks that it still matches the file: both the
/// content digest and, if there's an extended signature, the metadata.
fn check<B: CryptoBackend, F: Read + Seek>(cf: &mut CompoundFile<F>) -> Result<Check, Error> {
    let pkcs7 = read_root_stream(cf, SIGNATURE)?.ok_or_else(|| msi_err("the file isn't signed"))?;
    let existing = authenticode::read(&pkcs7)?;
    let algorithm = existing.file_digest_algorithm.ok_or_else(|| {
        msi_err("the signature uses a file digest this tool can't check (only SHA-2)")
    })?;
    let ex = read_root_stream(cf, SIGNATURE_EX)?;
    let changed =
        || msi_err("the file has changed since it was signed, so its signature no longer matches");
    if let Some(ex) = &ex
        && metadata_digest::<B, _>(cf, algorithm)?.as_bytes() != ex.as_slice()
    {
        return Err(changed());
    }
    if digest::<B, _>(cf, algorithm, ex.as_deref())?.as_bytes() != existing.file_digest {
        return Err(changed());
    }
    Ok(Check { pkcs7, ex })
}

/// Adds a timestamp to the signature of an already signed MSI, or replaces
/// the one it has, without the signing key. Refuses files whose content no
/// longer matches their signature.
pub fn timestamp_file<B: CryptoBackend>(
    input: &Path,
    output: &Path,
    timestamper: &dyn Timestamper,
    timestamp_digest: Option<DigestAlgorithm>,
) -> Result<Report, Error> {
    let (temp, file) = working_copy(input, output)?;
    let mut cf = open(file)?;
    let found = check::<B, _>(&mut cf)?;
    let (new_pkcs7, stamp) = authenticode::restamp(&found.pkcs7, timestamper, timestamp_digest)?;
    write_signature(&mut cf, &new_pkcs7, found.ex.as_deref())?;
    finish(temp, cf, output)?.commit()?;
    Ok(Report {
        timestamp_server: Some(stamp.server),
        added: false,
    })
}

/// Checks that a signed MSI still matches its signature, returning the
/// file digest. This checks the hashes only, not the signature's
/// certificate or signer.
pub fn verify_digest<B: CryptoBackend>(path: &Path) -> Result<Vec<u8>, Error> {
    let file = File::open(path).map_err(|e| Error::io(format!("opening {}", path.display()), e))?;
    let mut cf = open(file)?;
    let found = check::<B, _>(&mut cf)?;
    Ok(authenticode::read(&found.pkcs7)?.file_digest)
}

/// Whether the MSI at `path` has a `\u{5}DigitalSignature` stream, valid or
/// not. Only the compound file's directory is read.
pub fn is_signed(path: &Path) -> Result<bool, Error> {
    let file = File::open(path).map_err(|e| Error::io(format!("opening {}", path.display()), e))?;
    let cf = open(file)?;
    Ok(cf.is_stream(root_path(SIGNATURE)))
}

/// The digest a new signature with `algorithm` would hold for the file.
pub fn file_digest<B: CryptoBackend>(
    path: &Path,
    algorithm: DigestAlgorithm,
) -> Result<Digest, Error> {
    let file = File::open(path).map_err(|e| Error::io(format!("opening {}", path.display()), e))?;
    let mut cf = open(file)?;
    let ex = metadata_digest::<B, _>(&cf, algorithm)?;
    digest::<B, _>(&mut cf, algorithm, Some(ex.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_order_is_bytewise_on_stored_names() {
        // Bytewise on UTF-16LE differs from code-unit order: U+0100 is
        // stored as 00 01, so it sorts before "B" (42 00).
        let mut names = vec!["B", "\u{100}", "A", "AB", SIGNATURE];
        names.sort_by(|a, b| hash_order(&stored_name(a), &stored_name(b)));
        assert_eq!(names, ["\u{100}", SIGNATURE, "A", "AB", "B"]);
    }

    #[test]
    fn longer_name_first_on_a_tie() {
        assert_eq!(
            hash_order(&[1, 0, 0, 0, 0, 0], &[1, 0, 0, 0]),
            Ordering::Less
        );
    }

    #[test]
    fn filetimes() {
        assert_eq!(
            u64::from_le_bytes(filetime(UNIX_EPOCH)),
            116_444_736_000_000_000
        );
        let later = UNIX_EPOCH + std::time::Duration::new(1, 300);
        assert_eq!(u64::from_le_bytes(filetime(later)), 116_444_736_010_000_003);
    }
}
