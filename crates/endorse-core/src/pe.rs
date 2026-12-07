//! Signing PE files (EXE, DLL, SYS, ...) with Authenticode.
//!
//! The file is read once: a single streaming pass, through one reused
//! buffer, produces both the Authenticode digest and the PE checksum. The
//! checksum is a sum of 16-bit words, so the header fields we change and the
//! bytes we append are added to it afterwards instead of reading again.
//!
//! Output is atomic: the input is copied to a temporary file beside the
//! output, everything is hashed, signed and checked before that copy is
//! changed, and only then is it renamed over the output. A failure at any
//! point leaves the output path as it was. [`stage_file`] stops short of
//! the rename, for a caller with more to do first.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::authenticode::{self, SignOptions, Subject};
use crate::backend::{CryptoBackend, Digest, Hasher};
pub use crate::output::{Report, Staged};
use crate::output::{TempFile, working_copy};
use crate::timestamp::Timestamper;
use crate::{DigestAlgorithm, Error, KeySource};

/// Size of the one read buffer used for the whole file.
const BUFFER_SIZE: usize = 256 * 1024;

/// WIN_CERTIFICATE revision 2.0 and type PKCS_SIGNED_DATA.
const WIN_CERT_REVISION_2: u16 = 0x0200;
const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;

/// Where the fields Authenticode cares about sit in a PE file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// File offset of the optional header's CheckSum field (4 bytes).
    pub checksum_offset: u64,
    /// File offset of the Certificate Table data directory entry (8 bytes).
    pub cert_dir_offset: u64,
    /// The existing certificate table, as (file offset, size), if signed.
    pub cert_table: Option<(u64, u64)>,
    /// Length of the file.
    pub file_len: u64,
    /// PE32+ (64-bit) rather than PE32.
    pub pe32_plus: bool,
}

impl Layout {
    /// Where the signed image ends: the start of the certificate table, or
    /// the end of the file when there is none.
    pub fn image_end(&self) -> u64 {
        self.cert_table.map_or(self.file_len, |(offset, _)| offset)
    }
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn pe_err(msg: impl Into<String>) -> Error {
    Error::Pe(msg.into())
}

/// Reads the headers and finds the checksum, the certificate table entry
/// and any existing signature.
pub fn read_layout(file: &mut File) -> Result<Layout, Error> {
    let file_len = file
        .metadata()
        .map_err(|e| Error::io("reading the file's size", e))?
        .len();
    let mut dos = [0u8; 64];
    file.seek(SeekFrom::Start(0))
        .and_then(|_| file.read_exact(&mut dos))
        .map_err(|_| pe_err("too short"))?;
    if &dos[..2] != b"MZ" {
        return Err(pe_err("no MZ header"));
    }
    let pe_offset = u64::from(u32_at(&dos, 0x3c));
    // Signature (4) + COFF header (20) + optional header up to and past the
    // data directories (at most 240 bytes for PE32+).
    let mut hdr = [0u8; 4 + 20 + 240];
    file.seek(SeekFrom::Start(pe_offset))
        .map_err(|e| Error::io("seeking to the PE header", e))?;
    let got = read_up_to(file, &mut hdr)?;
    if got < 4 + 20 + 2 || &hdr[..4] != b"PE\0\0" {
        return Err(pe_err("no PE header"));
    }
    let opt_size = usize::from(u16_at(&hdr, 4 + 16));
    let opt = 4 + 20;
    let magic = u16_at(&hdr, opt);
    let (pe32_plus, dir_count_at, dirs_at) = match magic {
        0x10b => (false, 92, 96),
        0x20b => (true, 108, 112),
        _ => return Err(pe_err(format!("unknown optional header magic {magic:#x}"))),
    };
    if opt_size < dirs_at + 5 * 8 || got < opt + dirs_at + 5 * 8 {
        return Err(pe_err("the optional header has no certificate table entry"));
    }
    let dir_count = u32_at(&hdr, opt + dir_count_at);
    if dir_count < 5 {
        return Err(pe_err("the optional header has no certificate table entry"));
    }
    let cert_dir = opt + dirs_at + 4 * 8;
    let cert_offset = u64::from(u32_at(&hdr, cert_dir));
    let cert_size = u64::from(u32_at(&hdr, cert_dir + 4));
    let headers_end = pe_offset + (opt + opt_size) as u64;
    let cert_table = if cert_offset == 0 && cert_size == 0 {
        None
    } else {
        if cert_offset < headers_end || cert_offset.checked_add(cert_size) != Some(file_len) {
            return Err(pe_err(
                "the existing signature isn't at the end of the file; data after it isn't supported",
            ));
        }
        Some((cert_offset, cert_size))
    };
    Ok(Layout {
        checksum_offset: pe_offset + (opt + 64) as u64,
        cert_dir_offset: pe_offset + cert_dir as u64,
        cert_table,
        file_len,
        pe32_plus,
    })
}

/// Whether the PE file at `path` has a certificate table, valid or not.
/// Only the headers are read.
pub fn is_signed(path: &Path) -> Result<bool, Error> {
    let mut file =
        File::open(path).map_err(|e| Error::io(format!("opening {}", path.display()), e))?;
    Ok(read_layout(&mut file)?.cert_table.is_some())
}

fn read_up_to(file: &mut File, buf: &mut [u8]) -> Result<usize, Error> {
    let mut n = 0;
    while n < buf.len() {
        match file.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Error::io("reading the file", e)),
        }
    }
    Ok(n)
}

/// The PE checksum: a sum of little-endian 16-bit words with end-around
/// carry, plus the file length. Bytes can be fed at any offset; their
/// position decides whether they are the low or high half of a word.
#[derive(Debug, Default, Clone, Copy)]
pub struct Checksum {
    sum: u64,
}

impl Checksum {
    /// Adds `data` found at file offset `offset`.
    pub fn add(&mut self, offset: u64, data: &[u8]) {
        // A byte at an odd offset is the high half of its word.
        let rest = match data.split_first() {
            Some((first, rest)) if offset % 2 == 1 => {
                self.sum += u64::from(*first) << 8;
                rest
            }
            _ => data,
        };
        let (words, remainder) = rest.as_chunks::<2>();
        // Plain loop over u16 words into a u64: the compiler vectorises it.
        let mut acc = 0u64;
        for w in words {
            acc += u64::from(u16::from_le_bytes(*w));
        }
        self.sum += acc;
        if let [last] = remainder {
            self.sum += u64::from(*last);
        }
    }

    /// The final value for a file of `file_len` bytes.
    pub fn finish(self, file_len: u64) -> u32 {
        let mut s = self.sum;
        while s > 0xffff {
            s = (s & 0xffff) + (s >> 16);
        }
        (s as u32).wrapping_add(file_len as u32)
    }
}

/// The result of the single pass over a file.
#[derive(Debug, Clone, Copy)]
pub struct Scan {
    /// The Authenticode digest, including the zero padding to 8 bytes.
    pub digest: Digest,
    /// Checksum of the image with the CheckSum field and certificate table
    /// entry counted as zero and no certificate table.
    pub checksum: Checksum,
    /// Zero bytes to add before the certificate table.
    pub padding: u64,
}

/// Hashes and checksums the image in one pass.
///
/// Authenticode hashes the whole file except the CheckSum field, the
/// certificate table directory entry and the certificate table itself,
/// then zero padding up to a multiple of 8 bytes (which is also written).
pub fn scan<B: CryptoBackend>(
    file: &mut File,
    layout: &Layout,
    algorithm: DigestAlgorithm,
) -> Result<Scan, Error> {
    let skips = [
        (layout.checksum_offset, 4u64),
        (layout.cert_dir_offset, 8u64),
    ];
    let end = layout.image_end();
    let mut hasher = B::hasher(algorithm);
    let mut checksum = Checksum::default();
    let mut buf = vec![0u8; BUFFER_SIZE];
    file.seek(SeekFrom::Start(0))
        .map_err(|e| Error::io("seeking the file", e))?;
    let mut pos = 0u64;
    while pos < end {
        let want =
            usize::try_from((end - pos).min(BUFFER_SIZE as u64)).expect("bounded by BUFFER_SIZE");
        let chunk = &mut buf[..want];
        file.read_exact(chunk)
            .map_err(|e| Error::io("reading the file", e))?;
        // Hash everything but the skipped fields, then zero them for the checksum.
        let mut at = 0usize;
        for (skip_at, skip_len) in skips {
            if skip_at >= pos + want as u64 || skip_at + skip_len <= pos {
                continue;
            }
            let start = usize::try_from(skip_at.saturating_sub(pos)).expect("inside chunk");
            let stop =
                usize::try_from((skip_at + skip_len - pos).min(want as u64)).expect("inside chunk");
            if start > at {
                hasher.update(&chunk[at..start]);
            }
            chunk[start..stop].fill(0);
            at = at.max(stop);
        }
        if at < want {
            hasher.update(&chunk[at..]);
        }
        checksum.add(pos, chunk);
        pos += want as u64;
    }
    let padding = (8 - end % 8) % 8;
    hasher.update(&[0u8; 8][..padding as usize]);
    Ok(Scan {
        digest: hasher.finish(),
        checksum,
        padding,
    })
}

/// WIN_CERTIFICATE wrapping a PKCS#7 signature, padded to 8 bytes.
fn win_certificate(pkcs7: &[u8]) -> Result<Vec<u8>, Error> {
    let len = 8 + pkcs7.len();
    let padded = len.div_ceil(8) * 8;
    let total = u32::try_from(padded).map_err(|_| Error::Encoding("signature too large".into()))?;
    let mut out = Vec::with_capacity(padded);
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(&WIN_CERT_REVISION_2.to_le_bytes());
    out.extend_from_slice(&WIN_CERT_TYPE_PKCS_SIGNED_DATA.to_le_bytes());
    out.extend_from_slice(pkcs7);
    out.resize(padded, 0);
    Ok(out)
}

/// Writes `pkcs7` as the file's only signature: replaces any certificate
/// table, pads the image, fixes the directory entry and checksum, and
/// closes the working copy, ready to be renamed over `output`.
fn embed(
    temp: TempFile,
    mut file: File,
    layout: &Layout,
    scan: &Scan,
    pkcs7: &[u8],
    output: &Path,
) -> Result<Staged, Error> {
    let cert = win_certificate(pkcs7)?;
    let table_offset = layout.image_end() + scan.padding;
    let table_offset_u32 = u32::try_from(table_offset)
        .map_err(|_| pe_err("the file is too large for a certificate table"))?;
    let cert_len_u32 =
        u32::try_from(cert.len()).map_err(|_| Error::Encoding("signature too large".into()))?;
    let mut dir_entry = [0u8; 8];
    dir_entry[..4].copy_from_slice(&table_offset_u32.to_le_bytes());
    dir_entry[4..].copy_from_slice(&cert_len_u32.to_le_bytes());

    let new_len = table_offset + cert.len() as u64;
    let mut checksum = scan.checksum;
    checksum.add(layout.cert_dir_offset, &dir_entry);
    checksum.add(table_offset, &cert);
    let checksum = checksum.finish(new_len);

    let write = |file: &mut File| -> std::io::Result<()> {
        file.set_len(layout.image_end())?;
        file.seek(SeekFrom::Start(layout.image_end()))?;
        file.write_all(&[0u8; 8][..scan.padding as usize])?;
        file.write_all(&cert)?;
        file.seek(SeekFrom::Start(layout.cert_dir_offset))?;
        file.write_all(&dir_entry)?;
        file.seek(SeekFrom::Start(layout.checksum_offset))?;
        file.write_all(&checksum.to_le_bytes())?;
        file.sync_all()
    };
    write(&mut file).map_err(|e| Error::io("writing the signed file", e))?;
    Ok(temp.stage(file, output))
}

/// Signs the PE file at `input` and writes the result to `output` (which
/// may be the same path). Any existing signature is replaced. With a
/// `timestamper` the signature is timestamped too, before anything is
/// written.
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
    let (temp, mut file) = working_copy(input, output)?;
    // Everything that can fail happens before the copy is changed.
    let layout = read_layout(&mut file)?;
    let scan = scan::<B>(&mut file, &layout, algorithm)?;
    let signature = authenticode::sign::<B>(
        Subject::PeImage,
        scan.digest.as_bytes(),
        algorithm,
        key,
        options,
        timestamper,
    )?;
    let staged = embed(temp, file, &layout, &scan, &signature.pkcs7, output)?;
    Ok((
        staged,
        Report {
            timestamp_server: signature.timestamp_server,
            added: false,
        },
    ))
}

/// Signs the PE file at `input` as [`sign_file`] does, but keeps the
/// signatures it has: the new one is added beside them, as `signtool sign
/// /as` does. An unsigned file is signed as [`sign_file`] signs it.
pub fn append_file<B: CryptoBackend>(
    input: &Path,
    output: &Path,
    algorithm: DigestAlgorithm,
    key: &dyn KeySource,
    options: &SignOptions,
    timestamper: Option<&dyn Timestamper>,
) -> Result<Report, Error> {
    let (staged, report) = stage_append::<B>(input, output, algorithm, key, options, timestamper)?;
    staged.commit()?;
    Ok(report)
}

/// Does all of [`append_file`] but the last step: the signed file is left
/// beside `output`, to be put in place with [`Staged::commit`]. Until
/// then `output` is as it was.
///
/// The new signature goes inside the existing (first) one, with its own
/// digest algorithm, certificates and timestamp, and its index among the
/// file's signatures as a signed attribute: written as `signtool sign /as`
/// writes it. `options.sequence_number` is set here. A file that has changed
/// since it was signed is refused, as is one whose signature uses a digest
/// other than SHA-2 (it can't be checked) or whose certificate table holds
/// more than one entry.
pub fn stage_append<B: CryptoBackend>(
    input: &Path,
    output: &Path,
    algorithm: DigestAlgorithm,
    key: &dyn KeySource,
    options: &SignOptions,
    timestamper: Option<&dyn Timestamper>,
) -> Result<(Staged, Report), Error> {
    let (temp, mut file) = working_copy(input, output)?;
    // Everything that can fail happens before the copy is changed.
    let layout = read_layout(&mut file)?;
    // An unsigned file is signed as stage_file signs it.
    let (scan, primary) = if layout.cert_table.is_none() {
        (scan::<B>(&mut file, &layout, algorithm)?, None)
    } else {
        let primary = read_signature(&mut file, &layout)?;
        if holds_more_than_one_entry(&mut file, &layout)? {
            return Err(pe_err(
                "the certificate table holds more than one entry, which isn't supported",
            ));
        }
        let existing = authenticode::read(&primary)?;
        let primary_algorithm = existing.file_digest_algorithm.ok_or_else(|| {
            pe_err(
                "the existing signature uses a file digest this tool can't check (only SHA-2), \
                 so a signature can't be added beside it",
            )
        })?;
        let primary_scan = scan::<B>(&mut file, &layout, primary_algorithm)?;
        if primary_scan.digest.as_bytes() != existing.file_digest {
            return Err(pe_err(
                "the file has changed since it was signed, so a signature can't be added beside \
                 one that no longer matches",
            ));
        }
        let scan = if algorithm == primary_algorithm {
            primary_scan
        } else {
            scan::<B>(&mut file, &layout, algorithm)?
        };
        (scan, Some(primary))
    };
    // An added signature carries its index, as signtool writes it.
    let mut options = options.clone();
    if let Some(primary) = &primary {
        let index = authenticode::signature_count(primary)?;
        options.sequence_number =
            Some(u32::try_from(index).map_err(|_| pe_err("the file has too many signatures"))?);
    }
    let signature = authenticode::sign::<B>(
        Subject::PeImage,
        scan.digest.as_bytes(),
        algorithm,
        key,
        &options,
        timestamper,
    )?;
    let pkcs7 = match &primary {
        Some(primary) => authenticode::nest(primary, &signature.pkcs7)?,
        None => signature.pkcs7,
    };
    let staged = embed(temp, file, &layout, &scan, &pkcs7, output)?;
    Ok((
        staged,
        Report {
            timestamp_server: signature.timestamp_server,
            added: primary.is_some(),
        },
    ))
}

/// Whether the certificate table holds more than its first entry: the
/// first entry's length, padded to 8 bytes, falls short of the table.
fn holds_more_than_one_entry(file: &mut File, layout: &Layout) -> Result<bool, Error> {
    let Some((offset, size)) = layout.cert_table else {
        return Ok(false);
    };
    let mut length = [0u8; 4];
    file.seek(SeekFrom::Start(offset))
        .and_then(|_| file.read_exact(&mut length))
        .map_err(|e| Error::io("reading the signature", e))?;
    let first = u64::from(u32::from_le_bytes(length)).div_ceil(8) * 8;
    Ok(first < size)
}

/// How many signatures the PE file at `path` has: none when it's unsigned,
/// else its signature and those added beside it (see
/// [`authenticode::signature_count`]).
pub fn signature_count(path: &Path) -> Result<usize, Error> {
    let mut file =
        File::open(path).map_err(|e| Error::io(format!("opening {}", path.display()), e))?;
    let layout = read_layout(&mut file)?;
    if layout.cert_table.is_none() {
        return Ok(0);
    }
    authenticode::signature_count(&read_signature(&mut file, &layout)?)
}

/// Reads the PKCS#7 signature from a signed file's certificate table.
fn read_signature(file: &mut File, layout: &Layout) -> Result<Vec<u8>, Error> {
    let (offset, size) = layout
        .cert_table
        .ok_or_else(|| pe_err("the file isn't signed"))?;
    let size = usize::try_from(size).map_err(|_| pe_err("certificate table too large"))?;
    if size < 8 {
        return Err(pe_err("the certificate table is too short"));
    }
    let mut table = vec![0u8; size];
    file.seek(SeekFrom::Start(offset))
        .and_then(|_| file.read_exact(&mut table))
        .map_err(|e| Error::io("reading the signature", e))?;
    let kind = u16::from_le_bytes([table[6], table[7]]);
    if kind != WIN_CERT_TYPE_PKCS_SIGNED_DATA {
        return Err(pe_err(format!(
            "the certificate table holds type {kind:#x}, not a PKCS#7 signature"
        )));
    }
    let (pkcs7, _) = crate::asn1::read_tlv(&table[8..])?;
    Ok(pkcs7.encoded.to_vec())
}

/// Adds a timestamp to the signature of an already signed PE file, or
/// replaces the one it has, without the signing key. The file's content
/// and its signature value stay the same; only the timestamp changes.
///
/// Refuses files whose content no longer matches their signature, since a
/// timestamp on a broken signature is useless.
pub fn timestamp_file<B: CryptoBackend>(
    input: &Path,
    output: &Path,
    timestamper: &dyn Timestamper,
    timestamp_digest: Option<DigestAlgorithm>,
) -> Result<Report, Error> {
    let (temp, mut file) = working_copy(input, output)?;
    let layout = read_layout(&mut file)?;
    let pkcs7 = read_signature(&mut file, &layout)?;
    let existing = authenticode::read(&pkcs7)?;
    let algorithm = existing.file_digest_algorithm.ok_or_else(|| {
        pe_err("the signature uses a file digest this tool can't check (only SHA-2)")
    })?;
    let scan = scan::<B>(&mut file, &layout, algorithm)?;
    if scan.digest.as_bytes() != existing.file_digest {
        return Err(pe_err(
            "the file has changed since it was signed, so its signature no longer matches",
        ));
    }
    let (new_pkcs7, stamp) = authenticode::restamp(&pkcs7, timestamper, timestamp_digest)?;
    embed(temp, file, &layout, &scan, &new_pkcs7, output)?.commit()?;
    Ok(Report {
        timestamp_server: Some(stamp.server),
        added: false,
    })
}

#[cfg(all(test, feature = "rustcrypto"))]
mod tests {
    use super::*;
    use crate::backend::RustCrypto;
    use std::fs;

    pub(crate) const TINY: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/tiny-x86_64.exe"
    );

    #[test]
    fn layout_of_unsigned_pe32_plus() {
        let mut f = File::open(TINY).unwrap();
        let l = read_layout(&mut f).unwrap();
        assert!(l.pe32_plus);
        assert_eq!(l.cert_table, None);
        assert_eq!(l.image_end(), l.file_len);
        assert_eq!(l.cert_dir_offset, l.checksum_offset - 64 + 112 + 32);
    }

    #[test]
    fn rejects_non_pe() {
        let dir = std::env::temp_dir().join(format!("endorse-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("not-pe.bin");
        fs::write(
            &p,
            b"hello, this is not a PE file at all, just text that is long enough",
        )
        .unwrap();
        assert!(matches!(
            read_layout(&mut File::open(&p).unwrap()),
            Err(Error::Pe(_))
        ));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn checksum_parity_and_splitting() {
        let data: Vec<u8> = (0..=255u8).cycle().take(1001).collect();
        let mut whole = Checksum::default();
        whole.add(0, &data);
        // Same bytes fed in odd-sized pieces at their offsets.
        let mut parts = Checksum::default();
        let mut off = 0usize;
        for size in [1usize, 2, 3, 5, 7, 333, 650] {
            parts.add(off as u64, &data[off..off + size]);
            off += size;
        }
        assert_eq!(off, data.len());
        assert_eq!(whole.finish(1001), parts.finish(1001));
    }

    #[test]
    fn scan_is_independent_of_buffering() {
        // The digest must not depend on where chunk boundaries fall; compare
        // with hashing the regions directly.
        let bytes = fs::read(TINY).unwrap();
        let mut f = File::open(TINY).unwrap();
        let l = read_layout(&mut f).unwrap();
        let s = scan::<RustCrypto>(&mut f, &l, DigestAlgorithm::Sha256).unwrap();
        let (c, d) = (l.checksum_offset as usize, l.cert_dir_offset as usize);
        let mut h = RustCrypto::hasher(DigestAlgorithm::Sha256);
        h.update(&bytes[..c]);
        h.update(&bytes[c + 4..d]);
        h.update(&bytes[d + 8..]);
        h.update(&vec![0u8; s.padding as usize]);
        assert_eq!(s.digest, h.finish());
    }
}
