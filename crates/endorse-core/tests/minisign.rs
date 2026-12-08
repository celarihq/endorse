//! Minisign: signatures checked byte for byte against the reference
//! minisign's (see fixtures/make.sh) and with the independent
//! `minisign-verify`, key files, and what's refused.
#![cfg(feature = "minisign")]

mod common;

use std::fs;
use std::sync::OnceLock;

use base64ct::{Base64, Encoding};
use common::{LockedCell, Scratch, fixture, test_key};
use endorse_core::minisign::{self, PublicKey, SecretKey, SignOptions};
use endorse_core::{Error, KeyAlgorithm, KeySource, Scheme};
use x509_cert::Certificate;

/// The comments make.sh gave the reference minisign.
const TRUSTED: &str = "timestamp:1700000000\tfile:minisign-message.txt\thashed";
const UNTRUSTED: &str = "endorse test signature";

fn read(name: &str) -> String {
    fs::read_to_string(fixture(name)).unwrap()
}

fn fixed_comments() -> SignOptions {
    SignOptions {
        trusted_comment: Some(TRUSTED.into()),
        untrusted_comment: Some(UNTRUSTED.into()),
    }
}

/// The password-protected key, decrypted once for all the tests here:
/// minisign's scrypt settings take about 1 GiB and a moment.
fn encrypted_key() -> &'static SecretKey {
    static KEY: OnceLock<SecretKey> = OnceLock::new();
    KEY.get_or_init(|| SecretKey::from_text(&read("minisign.key"), Some("test-password")).unwrap())
}

fn unencrypted_key() -> SecretKey {
    SecretKey::from_text(&read("minisign-nopw.key"), None).unwrap()
}

fn verify_with_minisign_verify(public: &str, message: &[u8], signature: &str) -> bool {
    let public = minisign_verify::PublicKey::decode(public).unwrap();
    let signature = minisign_verify::Signature::decode(signature).unwrap();
    public.verify(message, &signature, false).is_ok()
}

#[test]
fn signatures_match_the_reference_minisign_byte_for_byte() {
    let dir = Scratch::new("minisign-kat");
    let nopw = unencrypted_key();
    let cases: [(&dyn KeySource, &str, &str); 2] = [
        (
            encrypted_key(),
            "minisign.pub",
            "minisign-message.txt.minisig",
        ),
        (
            &nopw,
            "minisign-nopw.pub",
            "minisign-message-nopw.txt.minisig",
        ),
    ];
    for (key, public, reference) in cases {
        let public = PublicKey::from_text(&read(public)).unwrap();
        let out = dir.path(reference);
        minisign::sign_file(
            &fixture("minisign-message.txt"),
            &out,
            key,
            &public,
            &fixed_comments(),
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(&out).unwrap(),
            read(reference),
            "{reference}"
        );
    }
    // Only the signature files: no temporary file is left.
    assert_eq!(
        dir.entries(),
        [
            "minisign-message-nopw.txt.minisig",
            "minisign-message.txt.minisig"
        ]
    );
}

#[test]
fn minisign_verify_accepts_ours_and_catches_changes() {
    let dir = Scratch::new("minisign-verify");
    let key = unencrypted_key();
    let public_text = read("minisign-nopw.pub");
    let message = fs::read(fixture("minisign-message.txt")).unwrap();
    let out = dir.path("m.minisig");
    // The default comments this time.
    minisign::sign_file(
        &fixture("minisign-message.txt"),
        &out,
        &key,
        &key.public(),
        &SignOptions::default(),
    )
    .unwrap();
    let signature = fs::read_to_string(&out).unwrap();
    assert!(verify_with_minisign_verify(
        &public_text,
        &message,
        &signature
    ));
    let parsed = minisign_verify::Signature::decode(&signature).unwrap();
    assert_eq!(
        parsed.untrusted_comment(),
        "untrusted comment: signature from endorse"
    );
    let trusted = parsed.trusted_comment();
    assert!(
        trusted.starts_with("timestamp:")
            && trusted.ends_with("\tfile:minisign-message.txt\thashed"),
        "{trusted}"
    );

    let mut changed = message.clone();
    changed[0] ^= 1;
    assert!(!verify_with_minisign_verify(
        &public_text,
        &changed,
        &signature
    ));
    let forged = signature.replace("\tfile:minisign-message.txt", "\tfile:other.txt");
    assert_ne!(forged, signature);
    assert!(!verify_with_minisign_verify(
        &public_text,
        &message,
        &forged
    ));
    // The untrusted comment isn't covered, as in minisign.
    let relabelled = signature.replace("signature from endorse", "anything");
    assert!(verify_with_minisign_verify(
        &public_text,
        &message,
        &relabelled
    ));
    // Another key's public key.
    assert!(!verify_with_minisign_verify(
        &read("minisign.pub"),
        &message,
        &signature
    ));
}

#[test]
fn the_password_protected_key_loads_with_its_password() {
    let key = encrypted_key();
    let public = PublicKey::from_text(&read("minisign.pub")).unwrap();
    assert_eq!(key.public(), public);
    assert_eq!(key.public().key_id(), public.key_id());
    assert_eq!(key.public().key(), public.key());
    assert_eq!(key.key_algorithm(), KeyAlgorithm::Ed25519);
    assert!(key.certificates().is_empty());
    assert_eq!(key.public_key(), public.spki().as_slice());
    assert_eq!(
        KeyAlgorithm::of_spki(key.public_key()),
        Some(KeyAlgorithm::Ed25519)
    );
    // minisign's own name for the key, from the .pub file's comment.
    let comment = read("minisign.pub");
    assert!(comment.contains(&public.key_id_hex()), "{comment}");
}

#[test]
fn a_wrong_password_is_reported() {
    let err = SecretKey::from_text(&read("minisign.key"), Some("nope")).unwrap_err();
    assert!(matches!(err, Error::Key(_)), "{err}");
    assert!(err.to_string().contains("password is wrong"), "{err}");
}

#[test]
fn a_missing_password_is_reported_without_deriving_anything() {
    let err = SecretKey::from_text(&read("minisign.key"), None).unwrap_err();
    assert!(err.to_string().contains("give its password"), "{err}");
}

#[test]
fn an_unencrypted_key_loads_and_ignores_a_password() {
    let public = PublicKey::from_text(&read("minisign-nopw.pub")).unwrap();
    let key = unencrypted_key();
    assert_eq!(key.public(), public);
    let with = SecretKey::from_text(&read("minisign-nopw.key"), Some("whatever")).unwrap();
    assert_eq!(with.public(), public);
    // Ed25519 is deterministic: the same key signs the same bytes.
    assert_eq!(
        key.sign(Scheme::Ed25519, b"x").unwrap(),
        with.sign(Scheme::Ed25519, b"x").unwrap()
    );
}

#[test]
fn key_files_are_told_apart_by_content() {
    assert!(minisign::is_secret_key(&read("minisign.key")));
    assert!(minisign::is_secret_key(&read("minisign-nopw.key")));
    for other in [
        "minisign.pub",
        "leaf.key",
        "leaf-aes.key",
        "chain.pem",
        "minisign-message.txt",
        "minisign-message.txt.minisig",
    ] {
        assert!(!minisign::is_secret_key(&read(other)), "{other}");
    }
    assert!(!minisign::is_secret_key(""));
}

#[test]
fn only_ed25519_is_signed() {
    let key = unencrypted_key();
    for scheme in [
        Scheme::RsaPkcs1v15(endorse_core::DigestAlgorithm::Sha256),
        Scheme::Ecdsa(endorse_core::DigestAlgorithm::Sha256),
    ] {
        let err = key.sign(scheme, b"x").unwrap_err();
        assert!(err.to_string().contains("can't sign with"), "{err}");
    }
}

/// A key source that counts what it's asked to sign, and can lie.
struct Counting<'a> {
    inner: &'a dyn KeySource,
    calls: LockedCell<u32>,
    corrupt: bool,
}

impl<'a> Counting<'a> {
    fn new(inner: &'a dyn KeySource, corrupt: bool) -> Self {
        Self {
            inner,
            calls: LockedCell::new(0),
            corrupt,
        }
    }
}

impl KeySource for Counting<'_> {
    fn public_key(&self) -> &[u8] {
        self.inner.public_key()
    }
    fn key_algorithm(&self) -> KeyAlgorithm {
        self.inner.key_algorithm()
    }
    fn certificates(&self) -> &[Certificate] {
        self.inner.certificates()
    }
    fn sign(&self, scheme: Scheme, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.calls.set(self.calls.get() + 1);
        let mut sig = self.inner.sign(scheme, message)?;
        if self.corrupt {
            sig[10] ^= 1;
        }
        Ok(sig)
    }
}

fn sign_to(dir: &Scratch, key: &dyn KeySource, public: &PublicKey) -> Result<(), Error> {
    minisign::sign_file(
        &fixture("minisign-message.txt"),
        &dir.path("out.minisig"),
        key,
        public,
        &fixed_comments(),
    )
}

#[test]
fn another_keys_public_key_is_refused_before_signing() {
    let dir = Scratch::new("minisign-otherpub");
    let inner = unencrypted_key();
    let key = Counting::new(&inner, false);
    let other = PublicKey::from_text(&read("minisign.pub")).unwrap();
    let err = sign_to(&dir, &key, &other).unwrap_err();
    assert!(
        err.to_string()
            .contains("isn't the one in the public key file")
            && err.to_string().contains(&other.key_id_hex()),
        "{err}"
    );
    assert_eq!(key.calls.get(), 0, "never asked to sign");
    assert!(dir.entries().is_empty(), "nothing written");
}

#[test]
fn a_bad_signature_is_refused_and_nothing_written() {
    let dir = Scratch::new("minisign-badsig");
    let inner = unencrypted_key();
    let key = Counting::new(&inner, true);
    let err = sign_to(&dir, &key, &inner.public()).unwrap_err();
    assert!(matches!(err, Error::BadSignature(_)), "{err}");
    assert!(dir.entries().is_empty(), "nothing written");
}

#[test]
fn an_rsa_key_is_refused() {
    let dir = Scratch::new("minisign-rsa");
    let rsa = test_key();
    let key = Counting::new(&rsa, false);
    let public = PublicKey::from_text(&read("minisign-nopw.pub")).unwrap();
    let err = sign_to(&dir, &key, &public).unwrap_err();
    assert!(err.to_string().contains("this is an RSA key"), "{err}");
    assert_eq!(key.calls.get(), 0);
    assert!(dir.entries().is_empty());
}

#[test]
fn bad_comments_are_refused() {
    let dir = Scratch::new("minisign-comments");
    let key = unencrypted_key();
    let cases = [
        (Some("two\nlines"), None, "line break"),
        (Some("cr\r"), None, "line break"),
        (Some("bell\u{7}"), None, "control character"),
        (None, Some("two\nlines"), "line break"),
        (Some(&*"x".repeat(8173)), None, "at most 8172"),
        (None, Some(&*"x".repeat(1003)), "at most 1002"),
    ];
    for (trusted, untrusted, expect) in cases {
        let options = SignOptions {
            trusted_comment: trusted.map(String::from),
            untrusted_comment: untrusted.map(String::from),
        };
        let err = minisign::sign_file(
            &fixture("minisign-message.txt"),
            &dir.path("out.minisig"),
            &key,
            &key.public(),
            &options,
        )
        .unwrap_err();
        assert!(err.to_string().contains(expect), "{expect}: {err}");
    }
    assert!(dir.entries().is_empty());
}

#[test]
fn keys_are_checked_up_front_without_signing() {
    let inner = unencrypted_key();
    let key = Counting::new(&inner, false);
    minisign::check_key(&key, &inner.public()).unwrap();
    let other = PublicKey::from_text(&read("minisign.pub")).unwrap();
    let err = minisign::check_key(&key, &other).unwrap_err();
    assert!(
        err.to_string()
            .contains("isn't the one in the public key file"),
        "{err}"
    );
    let rsa = test_key();
    let err = minisign::check_key(&rsa, &inner.public()).unwrap_err();
    assert!(err.to_string().contains("this is an RSA key"), "{err}");
    assert_eq!(key.calls.get(), 0, "never asked to sign");
}

#[test]
fn staging_names_the_artifact_not_the_file_it_reads() {
    let dir = Scratch::new("minisign-stage");
    // The bytes wait under a temporary name; the signature is for app.exe.
    let waiting = dir.path(".app.exe.endorse-1-2.tmp");
    fs::copy(fixture("minisign-message.txt"), &waiting).unwrap();
    let artifact = dir.path("app.exe");
    let output = dir.path("app.exe.minisig");
    let key = unencrypted_key();
    let staged = minisign::stage_file(
        &waiting,
        &artifact,
        &output,
        &key,
        &key.public(),
        &SignOptions::default(),
    )
    .unwrap();
    assert!(!output.exists(), "nothing written until committed");
    assert_eq!(staged.destination(), output);
    let text = fs::read_to_string(staged.path()).unwrap();
    staged.commit().unwrap();
    assert_eq!(fs::read_to_string(&output).unwrap(), text);
    let trusted = minisign_verify::Signature::decode(&text)
        .unwrap()
        .trusted_comment()
        .to_string();
    assert!(
        trusted.starts_with("timestamp:") && trusted.ends_with("\tfile:app.exe\thashed"),
        "{trusted}"
    );
    assert!(verify_with_minisign_verify(
        &read("minisign-nopw.pub"),
        &fs::read(&waiting).unwrap(),
        &text
    ));

    // Dropped instead: the temporary signature file goes too.
    fs::remove_file(&output).unwrap();
    let staged = minisign::stage_file(
        &waiting,
        &artifact,
        &output,
        &key,
        &key.public(),
        &fixed_comments(),
    )
    .unwrap();
    let temp = staged.path().to_path_buf();
    assert!(temp.exists());
    drop(staged);
    assert!(!temp.exists());
    assert_eq!(dir.entries(), [".app.exe.endorse-1-2.tmp"]);

    // The artifact itself can't be where the signature goes.
    fs::copy(fixture("minisign-message.txt"), &artifact).unwrap();
    let err = minisign::stage_file(
        &waiting,
        &artifact,
        &artifact,
        &key,
        &key.public(),
        &fixed_comments(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("can't be the file"), "{err}");
}

#[test]
fn the_input_is_never_the_output() {
    let dir = Scratch::new("minisign-same");
    let input = dir.path("m.txt");
    fs::copy(fixture("minisign-message.txt"), &input).unwrap();
    let key = unencrypted_key();
    let err =
        minisign::sign_file(&input, &input, &key, &key.public(), &fixed_comments()).unwrap_err();
    assert!(err.to_string().contains("can't be the file"), "{err}");
    assert_eq!(
        fs::read(&input).unwrap(),
        fs::read(fixture("minisign-message.txt")).unwrap()
    );
    // A missing input or output folder fails without leaving anything.
    let err = minisign::sign_file(
        &dir.path("missing.txt"),
        &dir.path("x.minisig"),
        &key,
        &key.public(),
        &fixed_comments(),
    )
    .unwrap_err();
    assert!(matches!(err, Error::Io { .. }), "{err}");
    assert!(
        minisign::sign_file(
            &input,
            &dir.path("no/such/folder/x.minisig"),
            &key,
            &key.public(),
            &fixed_comments(),
        )
        .is_err()
    );
    assert_eq!(dir.entries(), ["m.txt"]);
}

/// The secret key fixture's decoded bytes, changed by `edit`, re-encoded.
fn edited_key(name: &str, edit: impl FnOnce(&mut Vec<u8>)) -> String {
    let text = read(name);
    let mut lines = text.lines();
    let comment = lines.next().unwrap();
    let mut bytes = Base64::decode_vec(lines.next().unwrap()).unwrap();
    edit(&mut bytes);
    format!("{comment}\n{}\n", Base64::encode_string(&bytes))
}

#[test]
fn malformed_key_files_are_errors() {
    let cases = [
        (String::new(), "empty"),
        ("untrusted comment: x\n".to_string(), "empty"),
        ("untrusted comment: x\n!!!\n".to_string(), "base64"),
        (read("leaf.key"), "base64"),
        (read("minisign.pub"), "wrong length"),
        (
            edited_key("minisign-nopw.key", |b| b.truncate(157)),
            "wrong length",
        ),
        (
            edited_key("minisign-nopw.key", |b| b[0] = b'X'),
            "algorithm \"Xd\" isn't supported",
        ),
        (
            edited_key("minisign-nopw.key", |b| b[2] = b'A'),
            "isn't scrypt",
        ),
        (
            edited_key("minisign-nopw.key", |b| b[4] = b'X'),
            "isn't BLAKE2b",
        ),
        // minisign 0.12 writes no checksum for an unencrypted key, so a
        // changed key shows as halves that don't match ...
        (
            edited_key("minisign-nopw.key", |b| b[100] ^= 1),
            "public half doesn't match",
        ),
        // ... and a checksum, when there is one, must be right.
        (edited_key("minisign-nopw.key", |b| b[130] ^= 1), "damaged"),
    ];
    for (text, expect) in cases {
        let err = SecretKey::from_text(&text, Some("test-password")).unwrap_err();
        assert!(matches!(err, Error::Key(_)), "{expect}: {err}");
        assert!(err.to_string().contains(expect), "{expect}: {err}");
    }
}

#[test]
fn hostile_scrypt_settings_are_refused_before_deriving() {
    // opslimit and memlimit sit at bytes 38 and 46, little-endian.
    for (at, value) in [(38, 1u64 << 40), (46, 1u64 << 40), (46, u64::MAX)] {
        let text = edited_key("minisign.key", |b| {
            b[at..at + 8].copy_from_slice(&value.to_le_bytes())
        });
        let err = SecretKey::from_text(&text, Some("test-password")).unwrap_err();
        assert!(err.to_string().contains("refusing"), "{err}");
    }
}

#[test]
fn malformed_public_keys_are_errors() {
    let public = read("minisign.pub");
    let bare = public.lines().nth(1).unwrap();
    assert_eq!(
        PublicKey::from_text(bare).unwrap(),
        PublicKey::from_text(&public).unwrap()
    );
    let mut wrong_algorithm = Base64::decode_vec(bare).unwrap();
    wrong_algorithm[1] = b'D';
    for (text, expect) in [
        (String::new(), "empty"),
        ("untrusted comment: x\n%%%\n".to_string(), "base64"),
        (read("minisign.key"), "wrong length"),
        (
            Base64::encode_string(&wrong_algorithm),
            "algorithm \"ED\" isn't supported",
        ),
    ] {
        let err = PublicKey::from_text(&text).unwrap_err();
        assert!(err.to_string().contains(expect), "{expect}: {err}");
    }
    // Its own text reads back the same.
    let parsed = PublicKey::from_text(&public).unwrap();
    assert_eq!(parsed.to_text(), public);
    assert_eq!(PublicKey::from_text(&parsed.to_text()).unwrap(), parsed);
}

/// Minisign 2's SLH-DSA files share the Ed25519 layout with the tag "SL";
/// the 0.12 reference can't make them, so an Ed25519 fixture with its tag
/// swapped stands in. The tag is checked before any decryption or checksum.
#[test]
fn minisign_2_slh_dsa_keys_are_refused_by_name() {
    let tagged = |b: &mut Vec<u8>| b[..2].copy_from_slice(b"SL");
    for (name, password) in [
        ("minisign.key", None),
        ("minisign.key", Some("test-password")),
        ("minisign-nopw.key", None),
    ] {
        let text = edited_key(name, tagged);
        assert!(minisign::is_secret_key(&text), "{name}");
        let err = SecretKey::from_text(&text, password).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("Minisign 2 SLH-DSA secret key")
                && msg.contains("Ed25519 format")
                && msg.contains("minisign -G -E"),
            "{name}: {msg}"
        );
    }

    let public = read("minisign.pub");
    let mut bytes = Base64::decode_vec(public.lines().nth(1).unwrap()).unwrap();
    bytes[..2].copy_from_slice(b"SL");
    let line = Base64::encode_string(&bytes);
    assert!(line.starts_with("U0"), "{line}");
    let err = PublicKey::from_text(&format!("untrusted comment: x\n{line}\n")).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("Minisign 2 SLH-DSA public key") && msg.contains("minisign -G -E"),
        "{msg}"
    );
}
