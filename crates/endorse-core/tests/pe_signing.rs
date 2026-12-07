//! PE signing checks that run on every OS. The expected digests are what
//! signtool 10.0.26100 printed ("Hash of file") for the same files, so these
//! compare us against Microsoft's tool rather than against ourselves.

use std::fs::{self, File};
use std::path::{Path, PathBuf};

use endorse_core::authenticode::SignOptions;
use endorse_core::backend::RustCrypto;
use endorse_core::file_key::FileKey;
use endorse_core::pe::{self, Checksum};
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
