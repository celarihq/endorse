//! MSI signing: file digests against the value signtool printed, and
//! signing, tampering and timestamping round trips.
#![cfg(feature = "msi")]

mod common;

use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use common::{FakeTsa, Fault, Scratch, Servers, fixture, test_key, token_in};
use endorse_core::authenticode::SignOptions;
use endorse_core::backend::RustCrypto;
use endorse_core::timestamp::{Rfc3161, Timestamper};
use endorse_core::{DigestAlgorithm, Error, FileFormat, msi};

/// `signtool verify /v` on test.msi signed by signtool 10.0.26100, which
/// writes the extended signature too.
const SIGNTOOL_DIGEST: &str = "6E021FB69B860879612EB4CA33150F2A7508345D20BA42A28B26D0051D3E5417";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn sign(input: &Path, output: &Path, tsa: Option<&dyn Timestamper>) -> Result<(), Error> {
    msi::sign_file::<RustCrypto>(
        input,
        output,
        DigestAlgorithm::Sha256,
        &test_key(),
        &SignOptions::default(),
        tsa,
    )
    .map(|_| ())
}

fn signed_copy(dir: &Scratch) -> PathBuf {
    let out = dir.path("signed.msi");
    sign(&fixture("test.msi"), &out, None).unwrap();
    out
}

fn stream(path: &Path, name: &str) -> Vec<u8> {
    let mut cf = cfb::open(path).unwrap();
    let mut out = Vec::new();
    cf.open_stream(Path::new("/").join(name))
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    out
}

fn tsa() -> Rfc3161<RustCrypto, Servers> {
    Rfc3161::new(
        vec!["fake://0".into()],
        Servers(vec![FakeTsa::new(Fault::None)]),
    )
    .with_sleep(|_| {})
}

#[test]
fn digest_matches_signtool() {
    let digest =
        msi::file_digest::<RustCrypto>(&fixture("test.msi"), DigestAlgorithm::Sha256).unwrap();
    assert_eq!(hex(digest.as_bytes()), SIGNTOOL_DIGEST);
}

#[test]
fn detected_by_content() {
    let dir = Scratch::new("msi-detect");
    let renamed = dir.path("installer.bin");
    fs::copy(fixture("test.msi"), &renamed).unwrap();
    assert_eq!(FileFormat::detect(&renamed).unwrap(), FileFormat::Msi);
    assert_eq!(
        FileFormat::detect(&fixture("tiny-x86_64.exe")).unwrap(),
        FileFormat::Pe
    );
    assert!(matches!(
        FileFormat::detect(&fixture("leaf.pem")),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn sign_and_resign() {
    let dir = Scratch::new("msi-sign");
    let before = fs::read(fixture("test.msi")).unwrap();
    let out = signed_copy(&dir);
    assert_eq!(fs::read(fixture("test.msi")).unwrap(), before);
    assert_eq!(
        hex(&msi::verify_digest::<RustCrypto>(&out).unwrap()),
        SIGNTOOL_DIGEST
    );
    let ex = stream(&out, "\u{5}MsiDigitalSignatureEx");
    assert_eq!(ex.len(), 32);
    // Signing again in place replaces both streams, with the same digest.
    sign(&out, &out, None).unwrap();
    assert_eq!(
        hex(&msi::verify_digest::<RustCrypto>(&out).unwrap()),
        SIGNTOOL_DIGEST
    );
    assert_eq!(stream(&out, "\u{5}MsiDigitalSignatureEx"), ex);
    assert_eq!(dir.entries(), ["signed.msi"]);
}

#[test]
fn staging_signs_like_sign_file_but_waits_for_commit() {
    let dir = Scratch::new("msi-stage");
    let signed = signed_copy(&dir);
    let expected = fs::read(&signed).unwrap();
    let out = dir.path("staged.msi");
    let stage = || {
        msi::stage_file::<RustCrypto>(
            &fixture("test.msi"),
            &out,
            DigestAlgorithm::Sha256,
            &test_key(),
            &SignOptions::default(),
            None,
        )
        .unwrap()
        .0
    };

    let staged = stage();
    assert!(!out.exists(), "nothing at the destination yet");
    let temp = staged.path().to_path_buf();
    assert!(temp.exists());
    drop(staged);
    assert!(!temp.exists());
    assert_eq!(dir.entries(), ["signed.msi"], "no temporary files left");

    let staged = stage();
    assert_eq!(staged.destination(), out);
    staged.commit().unwrap();
    assert_eq!(fs::read(&out).unwrap(), expected);
    assert_eq!(dir.entries(), ["signed.msi", "staged.msi"]);

    // endorse_core's own, which tells the format from the content.
    let (staged, _) = endorse_core::stage_file::<RustCrypto>(
        &fixture("test.msi"),
        &dir.path("detected.msi"),
        DigestAlgorithm::Sha256,
        &test_key(),
        &SignOptions::default(),
        None,
    )
    .unwrap();
    staged.commit().unwrap();
    assert_eq!(fs::read(dir.path("detected.msi")).unwrap(), expected);
}

#[test]
fn not_an_msi() {
    let dir = Scratch::new("msi-not");
    let out = dir.path("out.msi");
    let err = sign(&fixture("tiny-x86_64.exe"), &out, None).unwrap_err();
    assert!(matches!(err, Error::Msi(_)), "{err}");
    assert!(dir.entries().is_empty(), "no output or temporary file");
}

/// Overwrites one byte of the 10000-byte stream in place.
fn tamper_content(path: &Path) {
    let mut cf = cfb::open_rw(path).unwrap();
    let blob = cf
        .walk()
        .find(|e| e.is_stream() && e.len() == 10000)
        .unwrap()
        .path()
        .to_path_buf();
    let mut s = cf.open_stream(&blob).unwrap();
    s.seek(SeekFrom::Start(5000)).unwrap();
    s.write_all(b"x").unwrap();
    s.flush().unwrap();
}

#[test]
fn changes_after_signing_are_caught() {
    let dir = Scratch::new("msi-tamper");
    let out = signed_copy(&dir);
    tamper_content(&out);
    let err = msi::verify_digest::<RustCrypto>(&out).unwrap_err();
    assert!(
        err.to_string().contains("changed since it was signed"),
        "{err}"
    );

    // A new stream changes the metadata, which the extended signature covers.
    let out = signed_copy(&dir);
    {
        let mut cf = cfb::open_rw(&out).unwrap();
        cf.create_stream("/extra").unwrap().write_all(b"x").unwrap();
        cf.flush().unwrap();
    }
    let err = msi::verify_digest::<RustCrypto>(&out).unwrap_err();
    assert!(
        err.to_string().contains("changed since it was signed"),
        "{err}"
    );
}

#[test]
fn timestamp_later() {
    let dir = Scratch::new("msi-ts");
    let out = signed_copy(&dir);
    let signature = stream(&out, "\u{5}DigitalSignature");
    assert!(token_in(&signature).is_none());

    let tsa = tsa();
    let report = msi::timestamp_file::<RustCrypto>(&out, &out, &tsa, None).unwrap();
    assert_eq!(report.timestamp_server.as_deref(), Some("fake://0"));
    assert!(token_in(&stream(&out, "\u{5}DigitalSignature")).is_some());
    assert_eq!(
        hex(&msi::verify_digest::<RustCrypto>(&out).unwrap()),
        SIGNTOOL_DIGEST
    );

    // A changed file isn't timestamped, and is left as it was.
    tamper_content(&out);
    let bytes = fs::read(&out).unwrap();
    let err = msi::timestamp_file::<RustCrypto>(&out, &out, &tsa, None).unwrap_err();
    assert!(
        err.to_string().contains("changed since it was signed"),
        "{err}"
    );
    assert_eq!(fs::read(&out).unwrap(), bytes);

    // Neither is an unsigned one.
    let err =
        msi::timestamp_file::<RustCrypto>(&fixture("test.msi"), &dir.path("x.msi"), &tsa, None)
            .unwrap_err();
    assert!(err.to_string().contains("isn't signed"), "{err}");
    assert_eq!(dir.entries(), ["signed.msi"]);
}

#[test]
fn is_signed_sees_the_signature_stream() {
    let dir = Scratch::new("msi-is-signed");
    assert!(!endorse_core::is_signed(&fixture("test.msi")).unwrap());
    assert!(!msi::is_signed(&fixture("test.msi")).unwrap());
    let out = signed_copy(&dir);
    assert!(endorse_core::is_signed(&out).unwrap());
    assert!(msi::is_signed(&out).unwrap());
    // Presence is all that counts, even when the file changed since.
    tamper_content(&out);
    assert!(endorse_core::is_signed(&out).unwrap());
}

#[test]
fn append_signs_an_unsigned_msi_and_refuses_a_signed_one() {
    let dir = Scratch::new("msi-append");
    let expected = fs::read(signed_copy(&dir)).unwrap();
    let out = dir.path("appended.msi");
    let append = |input: &Path| {
        endorse_core::append_file::<RustCrypto>(
            input,
            &out,
            DigestAlgorithm::Sha256,
            &test_key(),
            &SignOptions::default(),
            None,
        )
    };
    let report = append(&fixture("test.msi")).unwrap();
    assert!(!report.added);
    assert_eq!(fs::read(&out).unwrap(), expected, "signed as usual");

    let before = fs::read(&out).unwrap();
    let err = append(&out).unwrap_err();
    assert!(matches!(err, Error::Unsupported(_)), "{err:?}");
    assert_eq!(
        err.to_string(),
        Error::Unsupported(
            "a signature can't be added to an MSI that is already signed: Windows Installer \
             files hold one signature"
                .into()
        )
        .to_string()
    );
    assert_eq!(fs::read(&out).unwrap(), before, "left alone");
    assert_eq!(dir.entries(), ["appended.msi", "signed.msi"]);
}

#[test]
fn signed_with_a_timestamp() {
    let dir = Scratch::new("msi-signts");
    let out = dir.path("signed.msi");
    let tsa = tsa();
    sign(&fixture("test.msi"), &out, Some(&tsa)).unwrap();
    assert!(token_in(&stream(&out, "\u{5}DigitalSignature")).is_some());
}
