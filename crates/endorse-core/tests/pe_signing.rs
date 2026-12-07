//! PE signing checks that run on every OS. The expected digests are what
//! signtool 10.0.26100 printed ("Hash of file") for the same files, so these
//! compare us against Microsoft's tool rather than against ourselves.

mod common;

use std::fs::{self, File};
use std::path::{Path, PathBuf};

use endorse_core::asn1::{self, Reader};
use endorse_core::authenticode::{self, SignOptions};
use endorse_core::backend::RustCrypto;
use endorse_core::file_key::FileKey;
use endorse_core::pe::{self, Checksum};
use endorse_core::timestamp::{Rfc3161, Timestamper};
use endorse_core::{DigestAlgorithm, Error, KeyAlgorithm, KeySource, Scheme};
use x509_cert::Certificate;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

fn fixture(name: &str) -> PathBuf {
    Path::new(FIXTURES).join(name)
}

/// A scratch folder per test, removed at the end.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("endorse-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn entries(&self) -> Vec<String> {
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

fn test_key() -> FileKey {
    let key = fs::read_to_string(fixture("leaf.key")).unwrap();
    let chain = fs::read_to_string(fixture("chain.pem")).unwrap();
    FileKey::from_pem(&key, &chain).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn digest_of(path: &Path, alg: DigestAlgorithm) -> String {
    let mut f = File::open(path).unwrap();
    let layout = pe::read_layout(&mut f).unwrap();
    hex(pe::scan::<RustCrypto>(&mut f, &layout, alg)
        .unwrap()
        .digest
        .as_bytes())
}

/// The tiny fixture with three bytes appended, so the image isn't a
/// multiple of 8 bytes and needs padding.
fn overlay_copy(dir: &Scratch) -> PathBuf {
    let mut bytes = fs::read(fixture("tiny-x86_64.exe")).unwrap();
    bytes.extend_from_slice(&[1, 2, 3]);
    let p = dir.path("overlay.exe");
    fs::write(&p, bytes).unwrap();
    p
}

#[test]
fn digests_match_signtool() {
    let tiny = fixture("tiny-x86_64.exe");
    assert_eq!(
        digest_of(&tiny, DigestAlgorithm::Sha256),
        "E08694D60E54E03DDF2D4FC1AC1FCEDD7D1AD835DEE78AE5BD92E1F6BB78DD66"
    );
    assert_eq!(
        digest_of(&tiny, DigestAlgorithm::Sha384),
        "E7698DCAFE60674DAB262949BC5BE678B0DAE0E8103E5BFF64160785356398C279E3ABE495449AD0003ADD298BA15FEF"
    );
    assert_eq!(
        digest_of(&tiny, DigestAlgorithm::Sha512),
        "6BC2A764EA5503CA66B99A8257A8C38DA5D8E719B953465E156F42F98AB226AC\
         024E3B2466E1BCD458BEF53396996C0F5E846B30930DE9ED2AC834287E158A73"
    );
    let dir = Scratch::new("kat");
    assert_eq!(
        digest_of(&overlay_copy(&dir), DigestAlgorithm::Sha256),
        "E8CD93E1DF34C84BA453DD99890F4839BA981BCE7269CCBBA979F3571FC6E006"
    );
}

#[test]
fn pe32_digests_match_signtool() {
    // `signtool verify /v` on tiny-i686.exe signed by signtool 10.0.26100.
    let tiny = fixture("tiny-i686.exe");
    assert_eq!(
        digest_of(&tiny, DigestAlgorithm::Sha256),
        "D807FC5952C155E8125F0E9C45CA10627C6098053328078FE9133D8D09514A6F"
    );
    assert_eq!(
        digest_of(&tiny, DigestAlgorithm::Sha384),
        "46A30D04B15EBEFF99B1FC7CDF85B30F88052261E0CFFC370DF27A9A12796D2D680EE164BEBF0E5810A575C005A99945"
    );
    assert_eq!(
        digest_of(&tiny, DigestAlgorithm::Sha512),
        "E26AD13DDCE137649411F86AEA054AD29480959F6000352B5D5717A26BEC39E1\
         54CF9BF52583C0CBE6B76C9E87C3B6EA8E06756E0E836BF89AD4EA6F691B80D4"
    );
}

#[test]
fn pe32_signed_layout_and_checksum() {
    let dir = Scratch::new("pe32");
    let out = dir.path("signed.exe");
    let src = fixture("tiny-i686.exe");
    let layout = pe::read_layout(&mut File::open(&src).unwrap()).unwrap();
    assert!(!layout.pe32_plus);
    // In PE32 the data directories start 16 bytes earlier than in PE32+.
    assert_eq!(
        layout.cert_dir_offset,
        layout.checksum_offset - 64 + 96 + 32
    );
    pe::sign_file::<RustCrypto>(
        &src,
        &out,
        DigestAlgorithm::Sha256,
        &test_key(),
        &SignOptions::default(),
        None,
    )
    .unwrap();
    let bytes = fs::read(&out).unwrap();
    let layout = pe::read_layout(&mut File::open(&out).unwrap()).unwrap();
    let (table, size) = layout.cert_table.expect("signed");
    assert_eq!(table + size, bytes.len() as u64);
    assert_eq!(
        digest_of(&out, DigestAlgorithm::Sha256),
        digest_of(&src, DigestAlgorithm::Sha256)
    );
    let co = layout.checksum_offset as usize;
    let stored = u32::from_le_bytes(bytes[co..co + 4].try_into().unwrap());
    assert_eq!(stored, full_checksum(&bytes, co));
}

/// Recomputes the PE checksum of a whole file the plain way.
fn full_checksum(bytes: &[u8], checksum_offset: usize) -> u32 {
    let mut copy = bytes.to_vec();
    copy[checksum_offset..checksum_offset + 4].fill(0);
    let mut c = Checksum::default();
    c.add(0, &copy);
    c.finish(bytes.len() as u64)
}

#[test]
fn signed_file_layout_and_checksum() {
    let dir = Scratch::new("layout");
    let src = overlay_copy(&dir);
    let unsigned_digest = digest_of(&src, DigestAlgorithm::Sha256);
    let out = dir.path("signed.exe");
    pe::sign_file::<RustCrypto>(
        &src,
        &out,
        DigestAlgorithm::Sha256,
        &test_key(),
        &SignOptions::default(),
        None,
    )
    .unwrap();

    let bytes = fs::read(&out).unwrap();
    let layout = pe::read_layout(&mut File::open(&out).unwrap()).unwrap();
    let (table, size) = layout.cert_table.expect("signed");
    assert_eq!(table % 8, 0, "certificate table is 8-byte aligned");
    assert_eq!(
        table + size,
        bytes.len() as u64,
        "certificate table ends the file"
    );
    assert_eq!(size % 8, 0);
    let t = table as usize;
    assert_eq!(
        u32::from_le_bytes(bytes[t..t + 4].try_into().unwrap()) as u64,
        size,
        "dwLength"
    );
    assert_eq!(
        &bytes[t + 4..t + 8],
        &[0x00, 0x02, 0x02, 0x00],
        "revision 2.0, PKCS_SIGNED_DATA"
    );
    // The padding is zeros and the image is unchanged before it.
    let original = fs::read(&src).unwrap();
    assert!(bytes[original.len()..t].iter().all(|b| *b == 0));
    // The digest of the signed file (which skips the signature) is the
    // unsigned file's digest: what's signed is what's there.
    assert_eq!(digest_of(&out, DigestAlgorithm::Sha256), unsigned_digest);
    let co = layout.checksum_offset as usize;
    let stored = u32::from_le_bytes(bytes[co..co + 4].try_into().unwrap());
    assert_eq!(stored, full_checksum(&bytes, co));
    // The input wasn't touched.
    assert_eq!(fs::read(&src).unwrap(), original);
}

#[test]
fn resigning_replaces_the_signature() {
    let dir = Scratch::new("resign");
    let p = dir.path("app.exe");
    fs::copy(fixture("tiny-x86_64.exe"), &p).unwrap();
    let key = test_key();
    pe::sign_file::<RustCrypto>(
        &p,
        &p,
        DigestAlgorithm::Sha256,
        &key,
        &SignOptions::default(),
        None,
    )
    .unwrap();
    let first = fs::read(&p).unwrap();
    pe::sign_file::<RustCrypto>(
        &p,
        &p,
        DigestAlgorithm::Sha256,
        &key,
        &SignOptions::default(),
        None,
    )
    .unwrap();
    let second = fs::read(&p).unwrap();
    // PKCS#1 v1.5 is deterministic, so signing again gives the same file.
    assert_eq!(first, second);
    assert_eq!(dir.entries(), ["app.exe"], "no temporary files left");
}

/// A key source whose signatures don't match its certificate.
struct WrongKey {
    inner: FileKey,
}

impl KeySource for WrongKey {
    fn public_key(&self) -> &[u8] {
        self.inner.public_key()
    }
    fn key_algorithm(&self) -> KeyAlgorithm {
        KeyAlgorithm::Rsa
    }
    fn certificates(&self) -> &[Certificate] {
        self.inner.certificates()
    }
    fn sign(&self, _: Scheme, _: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(vec![0x42; 256])
    }
}

#[test]
fn a_bad_signature_leaves_the_file_alone() {
    let dir = Scratch::new("atomic");
    let p = dir.path("app.exe");
    fs::copy(fixture("tiny-x86_64.exe"), &p).unwrap();
    let before = fs::read(&p).unwrap();
    let err = pe::sign_file::<RustCrypto>(
        &p,
        &p,
        DigestAlgorithm::Sha256,
        &WrongKey { inner: test_key() },
        &SignOptions::default(),
        None,
    )
    .unwrap_err();
    assert!(matches!(err, Error::BadSignature(_)), "{err}");
    assert_eq!(fs::read(&p).unwrap(), before);
    assert_eq!(dir.entries(), ["app.exe"], "no temporary files left");
}

/// Signs a fresh copy of the test executable with `key`, and checks that a
/// failure leaves it alone.
fn sign_copy(dir: &Scratch, key: &dyn KeySource) -> Result<(), Error> {
    let p = dir.path("app.exe");
    fs::copy(fixture("tiny-x86_64.exe"), &p).unwrap();
    let before = fs::read(&p).unwrap();
    let result = pe::sign_file::<RustCrypto>(
        &p,
        &p,
        DigestAlgorithm::Sha256,
        key,
        &SignOptions::default(),
        None,
    )
    .map(|_| ());
    if result.is_err() {
        assert_eq!(fs::read(&p).unwrap(), before);
    }
    assert_eq!(dir.entries(), ["app.exe"], "no temporary files left");
    result
}

#[test]
fn a_key_without_a_certificate_is_refused() {
    let dir = Scratch::new("nocert");
    let key = FileKey::from_pem(&fs::read_to_string(fixture("leaf.key")).unwrap(), "").unwrap();
    assert!(key.certificates().is_empty());
    let err = sign_copy(&dir, &key).unwrap_err();
    assert!(matches!(err, Error::Key(_)), "{err}");
    let err = err.to_string();
    assert!(
        err.contains("Authenticode needs a signing certificate") && err.contains("--cert"),
        "{err}"
    );
}

#[test]
fn a_tls_certificate_is_refused() {
    let dir = Scratch::new("tlscert");
    let key = FileKey::from_pem(
        &fs::read_to_string(fixture("tls.key")).unwrap(),
        &fs::read_to_string(fixture("tls.pem")).unwrap(),
    )
    .unwrap();
    let err = sign_copy(&dir, &key).unwrap_err();
    assert!(err.to_string().contains("isn't for code signing"), "{err}");
}

#[test]
fn a_non_pe_file_is_refused_and_left_alone() {
    let dir = Scratch::new("notpe");
    let p = dir.path("notes.txt");
    fs::write(
        &p,
        "not a program, just some text that is long enough to read",
    )
    .unwrap();
    let err = pe::sign_file::<RustCrypto>(
        &p,
        &p,
        DigestAlgorithm::Sha256,
        &test_key(),
        &SignOptions::default(),
        None,
    )
    .unwrap_err();
    assert!(matches!(err, Error::Pe(_)), "{err}");
    assert_eq!(dir.entries(), ["notes.txt"]);
}

#[test]
fn a_staged_file_changes_nothing_until_committed() {
    let dir = Scratch::new("stage");
    let p = dir.path("app.exe");
    fs::copy(fixture("tiny-x86_64.exe"), &p).unwrap();
    let before = fs::read(&p).unwrap();
    let key = test_key();
    let stage = || {
        pe::stage_file::<RustCrypto>(
            &p,
            &p,
            DigestAlgorithm::Sha256,
            &key,
            &SignOptions::default(),
            None,
        )
        .unwrap()
        .0
    };

    // Dropped: the temporary file goes, and the file is as it was.
    let staged = stage();
    assert_eq!(staged.destination(), p);
    assert!(staged.path().exists());
    assert_ne!(staged.path(), p);
    assert_eq!(fs::read(&p).unwrap(), before, "not yet replaced");
    assert_eq!(dir.entries().len(), 2, "the file and the staged one");
    let temp = staged.path().to_path_buf();
    drop(staged);
    assert!(!temp.exists());
    assert_eq!(fs::read(&p).unwrap(), before);
    assert_eq!(dir.entries(), ["app.exe"], "no temporary files left");

    // Committed: exactly what sign_file writes, and through the endorse_core
    // function too.
    let staged = stage();
    let finished = fs::read(staged.path()).unwrap();
    staged.commit().unwrap();
    assert_eq!(fs::read(&p).unwrap(), finished);
    assert_eq!(dir.entries(), ["app.exe"]);
    let signed = dir.path("signed.exe");
    pe::sign_file::<RustCrypto>(
        &fixture("tiny-x86_64.exe"),
        &signed,
        DigestAlgorithm::Sha256,
        &key,
        &SignOptions::default(),
        None,
    )
    .unwrap();
    assert_eq!(fs::read(&signed).unwrap(), finished);
    let (staged, report) = endorse_core::stage_file::<RustCrypto>(
        &fixture("tiny-x86_64.exe"),
        &dir.path("again.exe"),
        DigestAlgorithm::Sha256,
        &key,
        &SignOptions::default(),
        None,
    )
    .unwrap();
    assert_eq!(report.timestamp_server, None);
    assert!(!dir.path("again.exe").exists());
    staged.commit().unwrap();
    assert_eq!(fs::read(dir.path("again.exe")).unwrap(), finished);
    assert_eq!(dir.entries(), ["again.exe", "app.exe", "signed.exe"]);
}

#[test]
fn is_signed_sees_a_certificate_table() {
    let dir = Scratch::new("is-signed-pe");
    for name in ["tiny-x86_64.exe", "tiny-i686.exe"] {
        let src = fixture(name);
        assert!(!endorse_core::is_signed(&src).unwrap(), "{name}");
        assert!(!pe::is_signed(&src).unwrap(), "{name}");
        let out = dir.path(name);
        pe::sign_file::<RustCrypto>(
            &src,
            &out,
            DigestAlgorithm::Sha256,
            &test_key(),
            &SignOptions::default(),
            None,
        )
        .unwrap();
        assert!(endorse_core::is_signed(&out).unwrap(), "{name}");
        assert!(pe::is_signed(&out).unwrap(), "{name}");
    }

    // Presence is all that counts: a signature that no longer matches the
    // file is still one.
    let broken = dir.path("tiny-x86_64.exe");
    let (table, _) = pe::read_layout(&mut File::open(&broken).unwrap())
        .unwrap()
        .cert_table
        .unwrap();
    let mut bytes = fs::read(&broken).unwrap();
    bytes[table as usize - 1] ^= 0xff;
    fs::write(&broken, bytes).unwrap();
    assert!(endorse_core::is_signed(&broken).unwrap());

    // Neither a PE file nor an MSI.
    let err = endorse_core::is_signed(&fixture("leaf.pem")).unwrap_err();
    assert!(matches!(err, Error::Unsupported(_)), "{err:?}");
    assert!(
        err.to_string()
            .contains("not a PE file (EXE, DLL, ...) or an MSI"),
        "{err}"
    );
}

// ---- Adding a signature beside the ones a file has ----

fn ec_key() -> FileKey {
    FileKey::from_pfx(&fs::read(fixture("ec256.pfx")).unwrap(), "test-password").unwrap()
}

fn tsa() -> Rfc3161<RustCrypto, common::Servers> {
    Rfc3161::new(
        vec!["fake://0".into()],
        common::Servers(vec![common::FakeTsa::new(common::Fault::None)]),
    )
    .with_sleep(|_| {})
}

fn sign_with(
    input: &Path,
    output: &Path,
    alg: DigestAlgorithm,
    key: &dyn KeySource,
    tsa: Option<&dyn Timestamper>,
) {
    pe::sign_file::<RustCrypto>(input, output, alg, key, &SignOptions::default(), tsa).unwrap();
}

fn append(
    path: &Path,
    alg: DigestAlgorithm,
    key: &dyn KeySource,
    tsa: Option<&dyn Timestamper>,
) -> Result<pe::Report, Error> {
    pe::append_file::<RustCrypto>(path, path, alg, key, &SignOptions::default(), tsa)
}

/// The PKCS#7 signature in a signed file's certificate table.
fn pkcs7_of(path: &Path) -> Vec<u8> {
    let bytes = fs::read(path).unwrap();
    let (table, _) = pe::read_layout(&mut File::open(path).unwrap())
        .unwrap()
        .cert_table
        .unwrap();
    asn1::read_tlv(&bytes[table as usize + 8..])
        .unwrap()
        .0
        .encoded
        .to_vec()
}

/// The primary signature's parts outside its signer's unsigned attributes
/// (everything in the SignedData before the signers, then each field of the
/// first signer up to its unsigned attributes), and those attributes.
fn primary_parts(pkcs7: &[u8]) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let ci = asn1::read_single(pkcs7).unwrap();
    let mut r = Reader::new(ci.content);
    r.any().unwrap(); // contentType
    let sd = asn1::read_single(r.any().unwrap().content).unwrap();
    let mut r = Reader::new(sd.content);
    let mut outside = Vec::new();
    for _ in 0..4 {
        // version, digestAlgorithms, encapContentInfo, certificates
        outside.push(r.any().unwrap().encoded.to_vec());
    }
    let signers = r.expect(asn1::SET, "signers").unwrap();
    assert!(r.is_empty());
    let mut s = Reader::new(signers.content);
    let signer = s.any().unwrap();
    assert!(s.is_empty(), "one signer");
    let mut f = Reader::new(signer.content);
    let mut unsigned = Vec::new();
    while !f.is_empty() {
        let field = f.any().unwrap();
        if field.tag == asn1::context(1) {
            let mut a = Reader::new(field.content);
            while !a.is_empty() {
                unsigned.push(a.any().unwrap().encoded.to_vec());
            }
        } else {
            outside.push(field.encoded.to_vec());
        }
    }
    (outside, unsigned)
}

fn attribute_type(attr: &[u8]) -> der::asn1::ObjectIdentifier {
    let mut r = Reader::new(asn1::read_single(attr).unwrap().content);
    asn1::parse_oid(r.expect(asn1::OID, "a type").unwrap().content).unwrap()
}

const NESTED: &str = "1.3.6.1.4.1.311.2.4.1";
const RFC3161: &str = "1.3.6.1.4.1.311.3.3.1";

/// The signatures added beside the primary one, as stored.
fn nested_signatures(path: &Path) -> Vec<Vec<u8>> {
    let (_, unsigned) = primary_parts(&pkcs7_of(path));
    let nested: Vec<&Vec<u8>> = unsigned
        .iter()
        .filter(|a| attribute_type(a).to_string() == NESTED)
        .collect();
    assert!(nested.len() <= 1, "one nested-signature attribute");
    let Some(attr) = nested.first() else {
        return Vec::new();
    };
    let mut r = Reader::new(asn1::read_single(attr).unwrap().content);
    r.any().unwrap();
    let mut v = Reader::new(r.expect(asn1::SET, "values").unwrap().content);
    let mut values = Vec::new();
    while !v.is_empty() {
        values.push(v.any().unwrap().encoded.to_vec());
    }
    values
}

/// The layout, padding and checksum checks of
/// `signed_file_layout_and_checksum`, for a file whose image is `original`.
fn check_layout(path: &Path, original: &[u8]) {
    let bytes = fs::read(path).unwrap();
    let layout = pe::read_layout(&mut File::open(path).unwrap()).unwrap();
    let (table, size) = layout.cert_table.expect("signed");
    assert_eq!(table % 8, 0, "certificate table is 8-byte aligned");
    assert_eq!(table + size, bytes.len() as u64, "it ends the file");
    assert_eq!(size % 8, 0);
    let t = table as usize;
    assert_eq!(
        u32::from_le_bytes(bytes[t..t + 4].try_into().unwrap()) as u64,
        size,
        "dwLength"
    );
    assert_eq!(&bytes[t + 4..t + 8], &[0x00, 0x02, 0x02, 0x00]);
    assert!(bytes[original.len()..t].iter().all(|b| *b == 0));
    let co = layout.checksum_offset as usize;
    let stored = u32::from_le_bytes(bytes[co..co + 4].try_into().unwrap());
    assert_eq!(stored, full_checksum(&bytes, co));
}

#[test]
fn appending_to_an_unsigned_file_signs_it() {
    let dir = Scratch::new("append-unsigned");
    let key = test_key();
    let signed = dir.path("signed.exe");
    sign_with(
        &fixture("tiny-x86_64.exe"),
        &signed,
        DigestAlgorithm::Sha256,
        &key,
        None,
    );
    let appended = dir.path("appended.exe");
    let report = pe::append_file::<RustCrypto>(
        &fixture("tiny-x86_64.exe"),
        &appended,
        DigestAlgorithm::Sha256,
        &key,
        &SignOptions::default(),
        None,
    )
    .unwrap();
    assert!(!report.added);
    assert_eq!(fs::read(&appended).unwrap(), fs::read(&signed).unwrap());
    assert_eq!(pe::signature_count(&appended).unwrap(), 1);
    assert_eq!(pe::signature_count(&fixture("tiny-x86_64.exe")).unwrap(), 0);
    // Through endorse_core, which tells the format from the content.
    let again = dir.path("again.exe");
    let report = endorse_core::append_file::<RustCrypto>(
        &fixture("tiny-x86_64.exe"),
        &again,
        DigestAlgorithm::Sha256,
        &key,
        &SignOptions::default(),
        None,
    )
    .unwrap();
    assert!(!report.added);
    assert_eq!(fs::read(&again).unwrap(), fs::read(&signed).unwrap());
}

#[test]
fn appending_keeps_the_signatures_a_file_has() {
    let dir = Scratch::new("append");
    let src = overlay_copy(&dir);
    let original = fs::read(&src).unwrap();
    let p = dir.path("app.exe");
    sign_with(&src, &p, DigestAlgorithm::Sha256, &test_key(), None);
    assert_eq!(pe::signature_count(&p).unwrap(), 1);
    let (primary_outside, primary_unsigned) = primary_parts(&pkcs7_of(&p));
    assert!(primary_unsigned.is_empty());

    let report = append(&p, DigestAlgorithm::Sha384, &ec_key(), None).unwrap();
    assert!(report.added);
    assert_eq!(report.timestamp_server, None);
    assert_eq!(pe::signature_count(&p).unwrap(), 2);
    check_layout(&p, &original);

    let report = append(&p, DigestAlgorithm::Sha512, &test_key(), None).unwrap();
    assert!(report.added);
    assert_eq!(pe::signature_count(&p).unwrap(), 3);
    check_layout(&p, &original);
    assert_eq!(dir.entries(), ["app.exe", "overlay.exe"]);

    // The primary signature is as it was outside its unsigned attributes.
    let (outside, unsigned) = primary_parts(&pkcs7_of(&p));
    assert_eq!(outside, primary_outside);
    assert_eq!(unsigned.len(), 1, "one nested-signature attribute");
    assert_eq!(attribute_type(&unsigned[0]).to_string(), NESTED);

    // Each added signature covers the file under its own algorithm.
    let nested = nested_signatures(&p);
    assert_eq!(nested.len(), 2);
    let mut seen: Vec<(DigestAlgorithm, String)> = nested
        .iter()
        .map(|n| {
            let found = authenticode::read(n).unwrap();
            let alg = found.file_digest_algorithm.unwrap();
            (alg, hex(&found.file_digest))
        })
        .collect();
    seen.sort_by_key(|(alg, _)| alg.output_len());
    assert_eq!(
        seen,
        [
            (
                DigestAlgorithm::Sha384,
                digest_of(&src, DigestAlgorithm::Sha384)
            ),
            (
                DigestAlgorithm::Sha512,
                digest_of(&src, DigestAlgorithm::Sha512)
            ),
        ]
    );
    // And the values are stored in DER order.
    let mut sorted = nested.clone();
    sorted.sort();
    assert_eq!(nested, sorted);
    // The signed image is untouched.
    assert_eq!(
        digest_of(&p, DigestAlgorithm::Sha256),
        digest_of(&src, DigestAlgorithm::Sha256)
    );
}

/// The value of a signature's PKCS#9 sequenceNumber signed attribute
/// (1.2.840.113549.1.9.25.4), as encoded, if it has one.
fn sequence_number(pkcs7: &[u8]) -> Option<Vec<u8>> {
    let (outside, _) = primary_parts(pkcs7);
    // The signer's [0], after the SignedData's certificates (also [0]).
    let signed = outside
        .iter()
        .rfind(|f| f[0] == asn1::context(0))
        .expect("signed attributes");
    let mut r = Reader::new(asn1::read_single(signed).unwrap().content);
    while !r.is_empty() {
        let attr = r.any().unwrap();
        if attribute_type(attr.encoded).to_string() == "1.2.840.113549.1.9.25.4" {
            let mut a = Reader::new(attr.content);
            a.any().unwrap();
            let values = a.expect(asn1::SET, "values").unwrap();
            return Some(values.content.to_vec());
        }
    }
    None
}

#[test]
fn an_added_signature_carries_its_index() {
    let dir = Scratch::new("append-seq");
    let p = dir.path("app.exe");
    sign_with(
        &fixture("tiny-x86_64.exe"),
        &p,
        DigestAlgorithm::Sha256,
        &test_key(),
        None,
    );
    assert_eq!(sequence_number(&pkcs7_of(&p)), None, "not on the first");
    append(&p, DigestAlgorithm::Sha384, &ec_key(), None).unwrap();
    append(&p, DigestAlgorithm::Sha512, &test_key(), None).unwrap();
    assert_eq!(
        sequence_number(&pkcs7_of(&p)),
        None,
        "still not on the first"
    );
    let mut found: Vec<(DigestAlgorithm, Option<Vec<u8>>)> = nested_signatures(&p)
        .iter()
        .map(|n| {
            let alg = authenticode::read(n)
                .unwrap()
                .file_digest_algorithm
                .unwrap();
            (alg, sequence_number(n))
        })
        .collect();
    found.sort_by_key(|(alg, _)| alg.output_len());
    assert_eq!(
        found,
        [
            (DigestAlgorithm::Sha384, Some(vec![0x02, 0x01, 0x01])),
            (DigestAlgorithm::Sha512, Some(vec![0x02, 0x01, 0x02])),
        ]
    );
}

#[test]
fn an_added_signature_carries_its_own_timestamp() {
    let dir = Scratch::new("append-ts");
    let p = dir.path("app.exe");
    let tsa = tsa();
    sign_with(
        &fixture("tiny-x86_64.exe"),
        &p,
        DigestAlgorithm::Sha256,
        &test_key(),
        Some(&tsa),
    );
    let (_, before) = primary_parts(&pkcs7_of(&p));
    assert_eq!(before.len(), 1);
    assert_eq!(attribute_type(&before[0]).to_string(), RFC3161);

    let report = append(&p, DigestAlgorithm::Sha384, &ec_key(), Some(&tsa)).unwrap();
    assert!(report.added);
    assert_eq!(report.timestamp_server.as_deref(), Some("fake://0"));
    let (_, after) = primary_parts(&pkcs7_of(&p));
    assert_eq!(after.len(), 2);
    assert!(
        after.contains(&before[0]),
        "the primary's timestamp is unchanged"
    );
    let nested = nested_signatures(&p);
    assert_eq!(nested.len(), 1);
    let token = common::token_in(&nested[0]).expect("the added signature is timestamped");
    assert!(
        !before[0]
            .windows(token.len())
            .any(|w| w == token.as_slice()),
        "its own timestamp, not the primary's"
    );
}

#[test]
fn restamping_keeps_the_added_signatures() {
    let dir = Scratch::new("append-restamp");
    let p = dir.path("app.exe");
    sign_with(
        &fixture("tiny-x86_64.exe"),
        &p,
        DigestAlgorithm::Sha256,
        &test_key(),
        None,
    );
    let tsa = tsa();
    append(&p, DigestAlgorithm::Sha384, &ec_key(), Some(&tsa)).unwrap();
    append(&p, DigestAlgorithm::Sha256, &test_key(), None).unwrap();
    let nested = nested_signatures(&p);
    assert_eq!(nested.len(), 2);
    let (outside, _) = primary_parts(&pkcs7_of(&p));

    pe::timestamp_file::<RustCrypto>(&p, &p, &tsa, None).unwrap();
    assert_eq!(nested_signatures(&p), nested, "byte for byte");
    assert_eq!(pe::signature_count(&p).unwrap(), 3);
    let (outside_after, unsigned) = primary_parts(&pkcs7_of(&p));
    assert_eq!(outside_after, outside);
    assert!(
        unsigned
            .iter()
            .any(|a| attribute_type(a).to_string() == RFC3161),
        "the primary is stamped"
    );
    check_layout(&p, &fs::read(fixture("tiny-x86_64.exe")).unwrap());
}

#[test]
fn appending_to_a_changed_file_is_refused() {
    let dir = Scratch::new("append-changed");
    let p = dir.path("app.exe");
    sign_with(
        &fixture("tiny-x86_64.exe"),
        &p,
        DigestAlgorithm::Sha256,
        &test_key(),
        None,
    );
    let mut bytes = fs::read(&p).unwrap();
    bytes[1024] ^= 0xff; // inside the image
    fs::write(&p, &bytes).unwrap();
    let err = append(&p, DigestAlgorithm::Sha256, &test_key(), None).unwrap_err();
    assert!(matches!(err, Error::Pe(_)), "{err}");
    assert!(
        err.to_string().contains(
            "the file has changed since it was signed, so a signature can't be added beside one \
             that no longer matches"
        ),
        "{err}"
    );
    assert_eq!(fs::read(&p).unwrap(), bytes);
    assert_eq!(dir.entries(), ["app.exe"], "no temporary files left");
}

#[test]
fn appending_to_a_table_of_several_entries_is_refused() {
    let dir = Scratch::new("append-entries");
    let p = dir.path("app.exe");
    sign_with(
        &fixture("tiny-x86_64.exe"),
        &p,
        DigestAlgorithm::Sha256,
        &test_key(),
        None,
    );
    let layout = pe::read_layout(&mut File::open(&p).unwrap()).unwrap();
    let (table, size) = layout.cert_table.unwrap();
    // A second WIN_CERTIFICATE after the first, and the table grown to hold it.
    let mut bytes = fs::read(&p).unwrap();
    bytes.extend_from_slice(&16u32.to_le_bytes());
    bytes.extend_from_slice(&[0x00, 0x02, 0x02, 0x00]);
    bytes.extend_from_slice(&[0; 8]);
    let d = layout.cert_dir_offset as usize;
    bytes[d..d + 4].copy_from_slice(&(table as u32).to_le_bytes());
    bytes[d + 4..d + 8].copy_from_slice(&((size + 16) as u32).to_le_bytes());
    fs::write(&p, &bytes).unwrap();

    let err = append(&p, DigestAlgorithm::Sha256, &test_key(), None).unwrap_err();
    assert!(
        err.to_string()
            .contains("the certificate table holds more than one entry, which isn't supported"),
        "{err}"
    );
    assert_eq!(fs::read(&p).unwrap(), bytes);
    assert_eq!(dir.entries(), ["app.exe"], "no temporary files left");
}

#[test]
fn a_staged_append_changes_nothing_until_committed() {
    let dir = Scratch::new("append-stage");
    let p = dir.path("app.exe");
    let key = test_key();
    sign_with(
        &fixture("tiny-x86_64.exe"),
        &p,
        DigestAlgorithm::Sha256,
        &key,
        None,
    );
    let before = fs::read(&p).unwrap();
    let stage = || {
        pe::stage_append::<RustCrypto>(
            &p,
            &p,
            DigestAlgorithm::Sha384,
            &key,
            &SignOptions::default(),
            None,
        )
        .unwrap()
    };

    // Dropped: the temporary file goes, and the file is as it was.
    let (staged, report) = stage();
    assert!(report.added);
    assert_eq!(staged.destination(), p);
    assert!(staged.path().exists());
    assert_eq!(fs::read(&p).unwrap(), before, "not yet replaced");
    assert_eq!(dir.entries().len(), 2, "the file and the staged one");
    let temp = staged.path().to_path_buf();
    drop(staged);
    assert!(!temp.exists());
    assert_eq!(fs::read(&p).unwrap(), before);
    assert_eq!(dir.entries(), ["app.exe"], "no temporary files left");

    // Committed: exactly what append_file writes (PKCS#1 v1.5 is
    // deterministic), and through the endorse_core function too.
    let copy = dir.path("copy.exe");
    fs::write(&copy, &before).unwrap();
    append(&copy, DigestAlgorithm::Sha384, &key, None).unwrap();
    let expected = fs::read(&copy).unwrap();
    let (staged, _) = stage();
    staged.commit().unwrap();
    assert_eq!(fs::read(&p).unwrap(), expected);
    assert_eq!(pe::signature_count(&p).unwrap(), 2);

    let (staged, report) = endorse_core::stage_append::<RustCrypto>(
        &copy,
        &dir.path("again.exe"),
        DigestAlgorithm::Sha384,
        &key,
        &SignOptions::default(),
        None,
    )
    .unwrap();
    assert!(report.added);
    assert!(!dir.path("again.exe").exists());
    staged.commit().unwrap();
    assert_eq!(pe::signature_count(&dir.path("again.exe")).unwrap(), 3);
    assert_eq!(dir.entries(), ["again.exe", "app.exe", "copy.exe"]);
}
