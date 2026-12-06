//! Timestamping against a fake RFC 3161 server (no network), plus an opt-in
//! test against Certum's real server (`ENDORSE_LIVE_TSA=1`).

mod common;

use std::fs;

use common::{FakeTsa, Fault, Scratch, Servers, embedded_token, fixture, test_key};
use endorse_core::authenticode::SignOptions;
use endorse_core::backend::RustCrypto;
use endorse_core::timestamp::{Rfc3161, Timestamper, inspect_token};
use endorse_core::{DigestAlgorithm, Error, pe};

fn sign_with(dir: &Scratch, tsa: &dyn Timestamper) -> Result<Vec<u8>, Error> {
    let p = dir.path("app.exe");
    fs::copy(fixture("tiny-x86_64.exe"), &p).unwrap();
    pe::sign_file::<RustCrypto>(
        &p,
        &p,
        DigestAlgorithm::Sha256,
        &test_key(),
        &SignOptions::default(),
        Some(tsa),
    )?;
    Ok(fs::read(&p).unwrap())
}

#[test]
fn timestamp_is_embedded_and_checks_out() {
    let dir = Scratch::new("ts-ok");
    let tsa = Rfc3161::<RustCrypto, _>::new(
        vec!["fake://0".into()],
        Servers(vec![FakeTsa::new(Fault::None)]),
    );
    let signed = sign_with(&dir, &tsa).unwrap();
    let token = embedded_token(&signed).expect("a timestamp in the signature");
    let info = inspect_token::<RustCrypto>(&token, None, None).unwrap();
    assert_eq!(info.gen_time, "20261206120000Z");
    assert!(info.signature_checked);
}

#[test]
fn bad_replies_fail_and_leave_the_file_alone() {
    for fault in [
        Fault::WrongNonce,
        Fault::WrongImprint,
        Fault::BadSignature,
        Fault::NoCertificate,
        Fault::Refuse,
        Fault::Unreachable,
    ] {
        let dir = Scratch::new("ts-bad");
        let tsa = Rfc3161::<RustCrypto, _>::new(
            vec!["fake://0".into()],
            Servers(vec![FakeTsa::new(fault)]),
        );
        let err = sign_with(&dir, &tsa).unwrap_err();
        assert!(matches!(err, Error::Timestamp(_)), "{fault:?}: {err}");
        let after = fs::read(dir.path("app.exe")).unwrap();
        assert_eq!(
            after,
            fs::read(fixture("tiny-x86_64.exe")).unwrap(),
            "{fault:?}: file changed"
        );
        assert_eq!(dir.entries(), ["app.exe"], "{fault:?}: temporary file left");
    }
}

#[test]
fn falls_back_to_the_next_server() {
    let dir = Scratch::new("ts-fallback");
    let servers = Servers(vec![
        FakeTsa::new(Fault::Unreachable),
        FakeTsa::new(Fault::BadSignature),
        FakeTsa::new(Fault::None),
    ]);
    let tsa = Rfc3161::<RustCrypto, _>::new(
        vec!["fake://0".into(), "fake://1".into(), "fake://2".into()],
        servers,
    );
    let signed = sign_with(&dir, &tsa).unwrap();
    assert!(embedded_token(&signed).is_some());
}

#[test]
fn every_failure_is_reported() {
    let dir = Scratch::new("ts-all-fail");
    let servers = Servers(vec![
        FakeTsa::new(Fault::Unreachable),
        FakeTsa::new(Fault::Refuse),
    ]);
    let tsa = Rfc3161::<RustCrypto, _>::new(vec!["fake://0".into(), "fake://1".into()], servers);
    let msg = sign_with(&dir, &tsa).unwrap_err().to_string();
    assert!(
        msg.contains("fake://0: ") && msg.contains("connection refused"),
        "{msg}"
    );
    assert!(
        msg.contains("fake://1: ") && msg.contains("not today"),
        "{msg}"
    );
}

#[test]
fn timestamp_digest_can_differ() {
    let dir = Scratch::new("ts-digest");
    let tsa = Rfc3161::<RustCrypto, _>::new(
        vec!["fake://0".into()],
        Servers(vec![FakeTsa::new(Fault::None)]),
    );
    let p = dir.path("app.exe");
    fs::copy(fixture("tiny-x86_64.exe"), &p).unwrap();
    let options = SignOptions {
        timestamp_digest: Some(DigestAlgorithm::Sha512),
        ..Default::default()
    };
    pe::sign_file::<RustCrypto>(
        &p,
        &p,
        DigestAlgorithm::Sha256,
        &test_key(),
        &options,
        Some(&tsa),
    )
    .unwrap();
    assert!(embedded_token(&fs::read(&p).unwrap()).is_some());
}

/// Plain HTTP POST for the live test, without pulling an HTTP crate into
/// endorse-core's dev-dependencies.
struct TinyHttp;

impl endorse_core::timestamp::Transport for TinyHttp {
    fn post(&self, url: &str, request: &[u8]) -> Result<Vec<u8>, String> {
        use std::io::{Read, Write};
        let rest = url.strip_prefix("http://").ok_or("http only")?;
        let (host, path) = rest
            .split_once('/')
            .map_or((rest, "/".to_string()), |(h, p)| (h, format!("/{p}")));
        let mut s = std::net::TcpStream::connect((host, 80)).map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(std::time::Duration::from_secs(30)))
            .unwrap();
        write!(
            s,
            "POST {path} HTTP/1.0\r\nHost: {host}\r\nContent-Type: application/timestamp-query\r\nContent-Length: {}\r\n\r\n",
            request.len()
        )
        .map_err(|e| e.to_string())?;
        s.write_all(request).map_err(|e| e.to_string())?;
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).map_err(|e| e.to_string())?;
        let split = resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or("no HTTP header")?;
        let head = String::from_utf8_lossy(&resp[..split]);
        if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
            return Err(head.lines().next().unwrap_or("").to_string());
        }
        Ok(resp[split + 4..].to_vec())
    }
}

#[test]
fn live_certum_timestamp() {
    if std::env::var_os("ENDORSE_LIVE_TSA").is_none() {
        eprintln!("skipped: set ENDORSE_LIVE_TSA=1 to timestamp against time.certum.pl");
        return;
    }
    let dir = Scratch::new("ts-live");
    let tsa = Rfc3161::<RustCrypto, _>::new(vec!["http://time.certum.pl".into()], TinyHttp);
    let signed = sign_with(&dir, &tsa).unwrap();
    let info = inspect_token::<RustCrypto>(&embedded_token(&signed).unwrap(), None, None).unwrap();
    assert!(
        info.signature_checked,
        "Certum's token signature should be checked here"
    );
    eprintln!("Certum timestamp: {}", info.gen_time);
}
