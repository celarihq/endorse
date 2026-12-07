//! Signing through a real PKCS#11 module: SoftHSM. Opt-in, because SoftHSM
//! isn't something every machine has:
//!
//! ```sh
//! ENDORSE_TEST_SOFTHSM_MODULE=/usr/lib/softhsm/libsofthsm2.so cargo test --test softhsm
//! ```
//!
//! Each test makes its own token in a temporary folder with `softhsm2-util`
//! and imports the test key and certificate with OpenSC's `pkcs11-tool`.
//! PKCS#1 v1.5 signatures are deterministic, so a file signed through the
//! token must be byte for byte the file signed with the same key from PEM.
#![cfg(feature = "pkcs11")]

mod common;

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use common::{Scratch, fixture, test_key};
use der::{DecodePem, Encode};
use endorse_core::authenticode::SignOptions;
use endorse_core::backend::RustCrypto;
use endorse_core::pkcs11::{KeySelector, Pkcs11Key, Pkcs11Options, TokenSelector};
use endorse_core::{DigestAlgorithm, Error, KeyAlgorithm, KeySource, Scheme, pe};
use x509_cert::Certificate;
use zeroize::Zeroizing;

const PIN: &str = "123456";
const SO_PIN: &str = "12345678";

fn module() -> Option<PathBuf> {
    std::env::var_os("ENDORSE_TEST_SOFTHSM_MODULE").map(PathBuf::from)
}

/// A SoftHSM token in its own folder. SoftHSM reads SOFTHSM2_CONF, which
/// is per process, so every test runs the tools with it and sets it for
/// itself; the tests use separate token labels so they don't collide.
struct Token {
    dir: Scratch,
    module: PathBuf,
}

impl Token {
    /// A token labelled `label` holding the RSA test key, and its
    /// certificate unless `with_cert` is false.
    fn new(name: &str, label: &str, with_cert: bool) -> Self {
        Self::with_key(
            name,
            label,
            "leaf.key",
            with_cert.then_some("leaf.pem"),
            None,
        )
    }

    /// A token holding the key in fixture `key`, optionally the certificate
    /// in `cert`, and optionally a public key object made from the
    /// certificate in `public_from` (as tokens that keep no certificate do).
    fn with_key(
        name: &str,
        label: &str,
        key: &str,
        cert: Option<&str>,
        public_from: Option<&str>,
    ) -> Self {
        let module = module().expect("checked by the caller");
        let dir = Scratch::new(&format!("softhsm-{name}"));
        let tokens = dir.path("tokens");
        fs::create_dir_all(&tokens).unwrap();
        let conf = dir.path("softhsm2.conf");
        fs::write(
            &conf,
            format!(
                "directories.tokendir = {}\nobjectstore.backend = file\n",
                tokens.display()
            ),
        )
        .unwrap();
        let token = Self { dir, module };
        token.run(
            "softhsm2-util",
            &[
                "--init-token",
                "--free",
                "--label",
                label,
                "--pin",
                PIN,
                "--so-pin",
                SO_PIN,
            ],
        );
        // pkcs11-tool imports DER objects.
        let key_der = token.dir.path("key.der");
        let pem = fs::read_to_string(fixture(key)).unwrap();
        fs::write(
            &key_der,
            der::pem::decode_vec(pem.trim().as_bytes()).unwrap().1,
        )
        .unwrap();
        token.pkcs11_tool(
            label,
            &[
                "--write-object",
                key_der.to_str().unwrap(),
                "--type",
                "privkey",
                "--id",
                "01",
                "--label",
                "endorse key",
                "--usage-sign",
            ],
        );
        if let Some(public_from) = public_from {
            let cert = Certificate::from_pem(fs::read(fixture(public_from)).unwrap()).unwrap();
            let spki = token.dir.path("public.der");
            fs::write(
                &spki,
                cert.tbs_certificate()
                    .subject_public_key_info()
                    .to_der()
                    .unwrap(),
            )
            .unwrap();
            token.pkcs11_tool(
                label,
                &[
                    "--write-object",
                    spki.to_str().unwrap(),
                    "--type",
                    "pubkey",
                    "--id",
                    "01",
                    "--label",
                    "endorse public",
                ],
            );
        }
        if let Some(cert) = cert {
            let cert_der = token.dir.path("cert.der");
            let pem = fs::read_to_string(fixture(cert)).unwrap();
            fs::write(
                &cert_der,
                der::pem::decode_vec(pem.trim().as_bytes()).unwrap().1,
            )
            .unwrap();
            token.pkcs11_tool(
                label,
                &[
                    "--write-object",
                    cert_der.to_str().unwrap(),
                    "--type",
                    "cert",
                    "--id",
                    "01",
                    "--label",
                    "endorse cert",
                ],
            );
        }
        token
    }

    fn conf(&self) -> PathBuf {
        self.dir.path("softhsm2.conf")
    }

    fn run(&self, tool: &str, args: &[&str]) {
        let out = Command::new(tool)
            .args(args)
            .env("SOFTHSM2_CONF", self.conf())
            .output()
            .unwrap_or_else(|e| panic!("running {tool}: {e}"));
        assert!(
            out.status.success(),
            "{tool} {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn pkcs11_tool(&self, label: &str, args: &[&str]) {
        let mut all = vec![
            "--module",
            self.module.to_str().unwrap(),
            "--token-label",
            label,
            "--login",
            "--pin",
            PIN,
        ];
        all.extend_from_slice(args);
        self.run("pkcs11-tool", &all);
    }

    fn options(&self, label: &str) -> Pkcs11Options {
        Pkcs11Options {
            module: self.module.clone(),
            token: TokenSelector::Label(label.into()),
            key: KeySelector::default(),
            pin: Some(Zeroizing::new(PIN.into())),
            extra_certificates: vec![intermediate()],
        }
    }
}

fn intermediate() -> Certificate {
    Certificate::from_pem(fs::read(fixture("intermediate.pem")).unwrap()).unwrap()
}

/// Points SoftHSM at this test's token. The module reads SOFTHSM2_CONF
/// when it initialises, which `Pkcs11Key::open` does.
fn use_conf(token: &Token) {
    // SAFETY: called at the start of a test before the module is loaded
    // and before this test starts threads; tests here run one at a time
    // (see the `serial` lock below).
    #[allow(unsafe_code)]
    unsafe {
        std::env::set_var("SOFTHSM2_CONF", token.conf());
    }
}

/// SoftHSM is one module per process with one configuration, so these
/// tests run one at a time.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn sign(dir: &Scratch, name: &str, key: &dyn KeySource) -> Vec<u8> {
    let p = dir.path(name);
    fs::copy(fixture("tiny-x86_64.exe"), &p).unwrap();
    pe::sign_file::<RustCrypto>(
        &p,
        &p,
        DigestAlgorithm::Sha256,
        key,
        &SignOptions::default(),
        None,
    )
    .unwrap();
    fs::read(&p).unwrap()
}

#[test]
fn signs_the_same_bytes_as_the_pem_key() {
    let Some(_) = module() else {
        eprintln!("skipped: set ENDORSE_TEST_SOFTHSM_MODULE to SoftHSM's library");
        return;
    };
    let _lock = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let token = Token::new("same", "endorse-same", true);
    use_conf(&token);
    let key = Pkcs11Key::open(&token.options("endorse-same")).unwrap();
    assert_eq!(
        key.certificates().len(),
        2,
        "leaf from the token, intermediate from extra"
    );
    assert_eq!(key.public_key(), test_key().public_key());
    let err = key
        .sign(Scheme::Ecdsa(DigestAlgorithm::Sha256), b"message")
        .unwrap_err();
    assert!(matches!(err, Error::Key(_)), "{err}");

    let from_token = sign(&token.dir, "token.exe", &key);
    let from_pem = sign(&token.dir, "pem.exe", &test_key());
    assert!(
        from_token == from_pem,
        "the token's signature differs from the PEM key's"
    );
}

#[test]
fn finds_the_certificate_by_public_key_when_the_token_has_none() {
    let Some(_) = module() else { return };
    let _lock = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let token = Token::new("nocert", "endorse-nocert", false);
    use_conf(&token);
    let mut options = token.options("endorse-nocert");
    options
        .extra_certificates
        .push(Certificate::from_pem(fs::read(fixture("leaf.pem")).unwrap()).unwrap());
    let key = Pkcs11Key::open(&options).unwrap();
    assert_eq!(key.certificates().len(), 2);
    sign(&token.dir, "app.exe", &key);
}

#[test]
fn selection_and_pin_errors() {
    let Some(_) = module() else { return };
    let _lock = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let token = Token::new("errors", "endorse-errors", true);
    use_conf(&token);

    let mut options = token.options("endorse-errors");
    options.key = KeySelector {
        label: Some("endorse key".into()),
        id: Some(vec![1]),
    };
    Pkcs11Key::open(&options).unwrap();

    options.key = KeySelector {
        label: Some("nope".into()),
        id: None,
    };
    let err = Pkcs11Key::open(&options).unwrap_err().to_string();
    assert!(
        err.contains("no key matches") && err.contains("endorse key"),
        "{err}"
    );

    let mut options = token.options("endorse-errors");
    options.pin = Some(Zeroizing::new("000000".into()));
    assert!(matches!(Pkcs11Key::open(&options), Err(Error::Key(m)) if m == "wrong PIN"));

    let mut options = token.options("endorse-errors");
    options.token = TokenSelector::Label("not-there".into());
    let err = Pkcs11Key::open(&options).unwrap_err().to_string();
    assert!(
        err.contains("no token matches") && err.contains("endorse-errors"),
        "{err}"
    );
}

#[test]
fn ec_keys_on_the_token() {
    let Some(_) = module() else { return };
    let _lock = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for (curve, key, cert) in [
        ("256", "ec256.key", "ec256.pem"),
        ("384", "ec384.key", "ec384.pem"),
    ] {
        // With its certificate on the token, found by ID.
        let label = format!("endorse-ec{curve}");
        let token = Token::with_key(&format!("ec{curve}"), &label, key, Some(cert), None);
        use_conf(&token);
        let mut options = token.options(&label);
        options.extra_certificates =
            vec![Certificate::from_pem(fs::read(fixture("ec-root.pem")).unwrap()).unwrap()];
        let opened = Pkcs11Key::open(&options).unwrap();
        let expected = if curve == "256" {
            KeyAlgorithm::EcP256
        } else {
            KeyAlgorithm::EcP384
        };
        assert_eq!(opened.key_algorithm(), expected);
        // Signing checks the token's signature against the certificate, so
        // a bad r||s conversion would fail here.
        sign(&token.dir, "app.exe", &opened);
        drop(opened);

        // Without a certificate on the token: matched by the public key
        // object's point against the certificates in the profile.
        let label = format!("endorse-ec{curve}-point");
        let token = Token::with_key(&format!("ec{curve}-point"), &label, key, None, Some(cert));
        use_conf(&token);
        let mut options = token.options(&label);
        options.extra_certificates = vec![
            Certificate::from_pem(fs::read(fixture("leaf.pem")).unwrap()).unwrap(),
            Certificate::from_pem(fs::read(fixture(cert)).unwrap()).unwrap(),
        ];
        let opened = Pkcs11Key::open(&options).unwrap();
        let subject = opened.certificates()[0]
            .tbs_certificate()
            .subject()
            .to_string();
        assert!(
            subject.contains(&format!("endorse Test EC{curve} Signer")),
            "{subject}"
        );
        sign(&token.dir, "app.exe", &opened);
    }
}
