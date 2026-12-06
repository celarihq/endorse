//! Fetching missing intermediates from AIA links, against the aia-*
//! fixtures: an RSA root, a P-384 intermediate whose AIA points to the root,
//! and an RSA leaf whose AIA points to the intermediate.
#![cfg(feature = "rustcrypto")]

mod common;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;

use common::{Scratch, fixture};
use der::{DecodePem, Encode};
use endorse_core::aia::{Fetch, WithChain, complete};
use endorse_core::authenticode::SignOptions;
use endorse_core::backend::RustCrypto;
use endorse_core::file_key::FileKey;
use endorse_core::{DigestAlgorithm, KeySource, pe};
use x509_cert::Certificate;

const INTERMEDIATE_URL: &str = "http://ca.test/aia-intermediate.cer";
const ROOT_URL: &str = "http://ca.test/aia-root.cer";

fn cert(name: &str) -> Certificate {
    Certificate::from_pem(fs::read(fixture(name)).unwrap()).unwrap()
}

fn der(name: &str) -> Vec<u8> {
    cert(name).to_der().unwrap()
}

/// Serves fixed bodies by URL and records what was asked for.
#[derive(Default)]
struct Served {
    bodies: BTreeMap<&'static str, Vec<u8>>,
    asked: RefCell<Vec<String>>,
}

impl Served {
    fn with(mut self, url: &'static str, body: Vec<u8>) -> Self {
        self.bodies.insert(url, body);
        self
    }

    fn real() -> Self {
        Self::default()
            .with(INTERMEDIATE_URL, der("aia-intermediate.pem"))
            .with(ROOT_URL, der("aia-root.pem"))
    }
}

impl Fetch for Served {
    fn get(&self, url: &str) -> Result<Vec<u8>, String> {
        self.asked.borrow_mut().push(url.to_string());
        self.bodies
            .get(url)
            .cloned()
            .ok_or_else(|| "HTTP 404".to_string())
    }
}

fn subjects(chain: &[Certificate]) -> Vec<String> {
    chain
        .iter()
        .map(|c| c.tbs_certificate().subject().to_string())
        .collect()
}

#[test]
fn fetches_the_intermediate_and_stops_at_the_root() {
    let served = Served::real();
    let done = complete::<RustCrypto>(vec![cert("aia-leaf.pem")], &served);
    assert_eq!(done.problem, None);
    assert_eq!(
        subjects(&done.chain),
        [
            "O=endorse tests,CN=endorse AIA Test Signer",
            "CN=endorse AIA Test Intermediate"
        ]
    );
    assert_eq!(done.fetched, [INTERMEDIATE_URL, ROOT_URL]);
}

#[test]
fn pem_downloads_work_too() {
    let served = Served::default()
        .with(
            INTERMEDIATE_URL,
            fs::read(fixture("aia-intermediate.pem")).unwrap(),
        )
        .with(ROOT_URL, fs::read(fixture("aia-root.pem")).unwrap());
    let done = complete::<RustCrypto>(vec![cert("aia-leaf.pem")], &served);
    assert_eq!(done.problem, None);
    assert_eq!(done.chain.len(), 2);
}

#[test]
fn an_impostor_or_the_wrong_certificate_is_refused() {
    let cases = [
        ("aia-impostor.pem", "didn't sign the certificate"),
        ("aia-root.pem", "not the issuer"),
        ("leaf.pem", "not the issuer"),
    ];
    for (served_cert, expected) in cases {
        let served = Served::default().with(INTERMEDIATE_URL, der(served_cert));
        let done = complete::<RustCrypto>(vec![cert("aia-leaf.pem")], &served);
        assert_eq!(done.chain.len(), 1, "{served_cert} wasn't added");
        let problem = done.problem.unwrap();
        assert!(
            problem.contains(expected) && problem.contains(INTERMEDIATE_URL),
            "{served_cert}: {problem}"
        );
    }

    let served = Served::default().with(INTERMEDIATE_URL, b"<html>not found</html>".to_vec());
    let problem = complete::<RustCrypto>(vec![cert("aia-leaf.pem")], &served)
        .problem
        .unwrap();
    assert!(problem.contains("not a certificate"), "{problem}");
}

#[test]
fn an_unreachable_issuer_is_reported() {
    let done = complete::<RustCrypto>(vec![cert("aia-leaf.pem")], &Served::default());
    assert_eq!(done.chain.len(), 1);
    let problem = done.problem.unwrap();
    assert!(
        problem.contains("couldn't fetch the issuer")
            && problem.contains("endorse AIA Test Signer")
            && problem.contains("HTTP 404"),
        "{problem}"
    );

    // The intermediate came, the root didn't: the chain is kept, and the
    // problem says it may already be complete.
    let served = Served::default().with(INTERMEDIATE_URL, der("aia-intermediate.pem"));
    let done = complete::<RustCrypto>(vec![cert("aia-leaf.pem")], &served);
    assert_eq!(done.chain.len(), 2);
    let problem = done.problem.unwrap();
    assert!(problem.contains("if it's the root"), "{problem}");
}

#[test]
fn nothing_is_fetched_when_there_is_nothing_to_do() {
    // Intermediates given: used as they are.
    let served = Served::real();
    let given = vec![cert("aia-leaf.pem"), cert("aia-intermediate.pem")];
    let done = complete::<RustCrypto>(given, &served);
    assert_eq!(done.chain.len(), 2);
    assert!(served.asked.borrow().is_empty());

    // A root alone.
    let done = complete::<RustCrypto>(vec![cert("aia-root.pem")], &served);
    assert_eq!(done.chain.len(), 1);
    assert!(served.asked.borrow().is_empty());
    assert_eq!(done.problem, None);

    // A certificate without an AIA link: nothing to fetch, and it says so.
    let done = complete::<RustCrypto>(vec![cert("leaf.pem")], &served);
    assert!(served.asked.borrow().is_empty());
    assert!(
        done.problem.unwrap().contains("names no URL"),
        "the gap is reported"
    );
}

#[test]
fn signatures_carry_the_fetched_intermediate() {
    let key = FileKey::from_pem(
        &fs::read_to_string(fixture("aia-leaf.key")).unwrap(),
        &fs::read_to_string(fixture("aia-leaf.pem")).unwrap(),
    )
    .unwrap();
    let done = complete::<RustCrypto>(key.certificates().to_vec(), &Served::real());
    let key = WithChain::new(Box::new(key), done.chain);

    let dir = Scratch::new("aia-sign");
    let p = dir.path("app.exe");
    fs::copy(fixture("tiny-x86_64.exe"), &p).unwrap();
    pe::sign_file::<RustCrypto>(
        &p,
        &p,
        DigestAlgorithm::Sha256,
        &key,
        &SignOptions::default(),
        None,
    )
    .unwrap();
    let signed = fs::read(&p).unwrap();
    let contains = |needle: &[u8]| signed.windows(needle.len()).any(|w| w == needle);
    assert!(contains(&der("aia-leaf.pem")));
    assert!(contains(&der("aia-intermediate.pem")));
    assert!(!contains(&der("aia-root.pem")), "the root stays out");
}

/// Plain HTTP GET for the live test, without an HTTP crate in core.
struct PlainHttp;

impl Fetch for PlainHttp {
    fn get(&self, url: &str) -> Result<Vec<u8>, String> {
        use std::io::{Read, Write};
        let rest = url.strip_prefix("http://").ok_or("http only")?;
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        let mut stream = std::net::TcpStream::connect((host, 80)).map_err(|e| e.to_string())?;
        write!(
            stream,
            "GET /{path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: endorse-tests\r\n\r\n"
        )
        .map_err(|e| e.to_string())?;
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).map_err(|e| e.to_string())?;
        let split = reply
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or("no headers")?;
        if !reply.starts_with(b"HTTP/1.1 200") && !reply.starts_with(b"HTTP/1.0 200") {
            return Err(String::from_utf8_lossy(&reply[..split]).into_owned());
        }
        Ok(reply[split + 4..].to_vec())
    }
}

/// Against Certum's real repository: its code signing intermediate's AIA
/// leads to its root. Opt-in, as it needs the network:
/// `ENDORSE_LIVE_AIA=1 cargo test --test aia`.
#[test]
fn live_certum_intermediate_leads_to_its_root() {
    if std::env::var_os("ENDORSE_LIVE_AIA").is_none() {
        eprintln!("skipped: set ENDORSE_LIVE_AIA=1 to fetch from repository.certum.pl");
        return;
    }
    let der = PlainHttp
        .get("http://repository.certum.pl/ccsca2021.cer")
        .unwrap();
    let intermediate = <Certificate as der::Decode>::from_der(&der).unwrap();
    let done = complete::<RustCrypto>(vec![intermediate], &PlainHttp);
    assert_eq!(done.problem, None);
    assert_eq!(done.fetched, ["http://repository.certum.pl/ctnca2.cer"]);
    assert_eq!(done.chain.len(), 1, "the root isn't added");
}
