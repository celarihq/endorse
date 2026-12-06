//! Timestamping against a fake RFC 3161 server (no network), plus an opt-in
//! test against Certum's real server (`ENDORSE_LIVE_TSA=1`).

mod common;

use std::fs;

use common::{FakeTsa, Fault, Scratch, Servers, embedded_token, fixture, test_key};
use endorse_core::authenticode::SignOptions;
use endorse_core::backend::RustCrypto;
use endorse_core::timestamp::{Rfc3161, Timestamper, TransportError, inspect_token};
use endorse_core::{DigestAlgorithm, Error, pe};

/// A client that doesn't wait between attempts, so tests run fast.
fn quick_client<T: endorse_core::timestamp::Transport>(
    urls: Vec<String>,
    transport: T,
) -> Rfc3161<RustCrypto, T> {
    Rfc3161::new(urls, transport).with_sleep(|_| {})
}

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
    let tsa = quick_client(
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
        let tsa = quick_client(vec!["fake://0".into()], Servers(vec![FakeTsa::new(fault)]));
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
    let tsa = quick_client(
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
    let tsa = quick_client(vec!["fake://0".into(), "fake://1".into()], servers);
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
    let tsa = quick_client(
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
    fn post(&self, url: &str, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        use std::io::{Read, Write};
        let rest = url
            .strip_prefix("http://")
            .ok_or_else(|| TransportError::permanent("http only"))?;
        let (host, path) = rest
            .split_once('/')
            .map_or((rest, "/".to_string()), |(h, p)| (h, format!("/{p}")));
        let mut s = std::net::TcpStream::connect((host, 80))
            .map_err(|e| TransportError::retryable(e.to_string()))?;
        s.set_read_timeout(Some(std::time::Duration::from_secs(30)))
            .unwrap();
        write!(
            s,
            "POST {path} HTTP/1.0\r\nHost: {host}\r\nContent-Type: application/timestamp-query\r\nContent-Length: {}\r\n\r\n",
            request.len()
        )
        .map_err(|e| TransportError::retryable(e.to_string()))?;
        s.write_all(request)
            .map_err(|e| TransportError::retryable(e.to_string()))?;
        let mut resp = Vec::new();
        s.read_to_end(&mut resp)
            .map_err(|e| TransportError::retryable(e.to_string()))?;
        let split = resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| TransportError::retryable("no HTTP header"))?;
        let head = String::from_utf8_lossy(&resp[..split]);
        if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
            return Err(TransportError::permanent(head.lines().next().unwrap_or("")));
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
    let tsa = quick_client(vec!["http://time.certum.pl".into()], TinyHttp);
    let signed = sign_with(&dir, &tsa).unwrap();
    let info = inspect_token::<RustCrypto>(&embedded_token(&signed).unwrap(), None, None).unwrap();
    assert!(
        info.signature_checked,
        "Certum's token signature should be checked here"
    );
    eprintln!("Certum timestamp: {}", info.gen_time);
}

fn servers(faults: &[Fault]) -> (Vec<String>, Servers) {
    let urls = (0..faults.len()).map(|i| format!("fake://{i}")).collect();
    (
        urls,
        Servers(faults.iter().map(|f| FakeTsa::new(*f)).collect()),
    )
}

fn requests(tsa: &Rfc3161<RustCrypto, Servers>) -> Vec<usize> {
    tsa.transport().0.iter().map(|s| s.requests.get()).collect()
}

#[test]
fn retries_a_flaky_server_with_the_same_signature() {
    let (urls, s) = servers(&[Fault::Flaky(2)]);
    let tsa = quick_client(urls, s);
    let dir = Scratch::new("ts-flaky");
    assert!(embedded_token(&sign_with(&dir, &tsa).unwrap()).is_some());
    assert_eq!(requests(&tsa), [3], "two failures, then success");
}

#[test]
fn gives_up_on_a_server_after_its_attempts() {
    let (urls, s) = servers(&[Fault::Flaky(5), Fault::None]);
    let tsa = quick_client(urls, s).with_attempts(3);
    let dir = Scratch::new("ts-giveup");
    sign_with(&dir, &tsa).unwrap();
    assert_eq!(requests(&tsa), [3, 1]);
}

#[test]
fn bad_replies_and_404s_are_not_retried() {
    let (urls, s) = servers(&[Fault::NotFound, Fault::BadSignature, Fault::None]);
    let tsa = quick_client(urls, s);
    let dir = Scratch::new("ts-noretry");
    sign_with(&dir, &tsa).unwrap();
    assert_eq!(requests(&tsa), [1, 1, 1]);
}

#[test]
fn later_requests_start_with_the_server_that_worked() {
    let (urls, s) = servers(&[Fault::Unreachable, Fault::None]);
    let tsa = quick_client(urls, s);
    assert_eq!(tsa.preflight().unwrap(), "fake://1");
    assert_eq!(requests(&tsa), [3, 1]);
    let stamp = tsa.timestamp(DigestAlgorithm::Sha256, b"x").unwrap();
    assert_eq!(stamp.server, "fake://1");
    assert_eq!(
        requests(&tsa),
        [3, 2],
        "the unreachable server isn't asked again"
    );
}

#[test]
fn preflight_fails_when_no_server_answers() {
    let (urls, s) = servers(&[Fault::Unreachable, Fault::Refuse]);
    let tsa = quick_client(urls, s);
    assert!(matches!(tsa.preflight(), Err(Error::Timestamp(_))));
}

#[test]
fn reports_the_server_that_stamped() {
    let (urls, s) = servers(&[Fault::Unreachable, Fault::None]);
    let tsa = quick_client(urls, s);
    let dir = Scratch::new("ts-report");
    let p = dir.path("app.exe");
    fs::copy(fixture("tiny-x86_64.exe"), &p).unwrap();
    let report = pe::sign_file::<RustCrypto>(
        &p,
        &p,
        DigestAlgorithm::Sha256,
        &test_key(),
        &SignOptions::default(),
        Some(&tsa),
    )
    .unwrap();
    assert_eq!(report.timestamp_server.as_deref(), Some("fake://1"));
}

#[test]
fn no_servers_means_the_built_in_list() {
    let tsa = Rfc3161::<RustCrypto, _>::new(Vec::new(), Servers(Vec::new()));
    assert_eq!(tsa.urls(), endorse_core::timestamp::DEFAULT_SERVERS);
}

/// Signs without a timestamp, as `--no-timestamp` does.
fn sign_unstamped(dir: &Scratch) -> std::path::PathBuf {
    let p = dir.path("app.exe");
    fs::copy(fixture("tiny-x86_64.exe"), &p).unwrap();
    pe::sign_file::<RustCrypto>(
        &p,
        &p,
        DigestAlgorithm::Sha256,
        &test_key(),
        &SignOptions::default(),
        None,
    )
    .unwrap();
    p
}

/// What the signature covers: the file up to its certificate table,
/// without the checksum and certificate directory entry, which change
/// whenever the table does.
fn image(bytes: &[u8]) -> Vec<u8> {
    let pe_off = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    let checksum = pe_off + 24 + 64;
    let dir = pe_off + 24 + 112 + 32;
    let table = u32::from_le_bytes(bytes[dir..dir + 4].try_into().unwrap()) as usize;
    [
        &bytes[..checksum],
        &bytes[checksum + 4..dir],
        &bytes[dir + 8..table],
    ]
    .concat()
}

#[test]
fn timestamping_a_signed_file_later() {
    let dir = Scratch::new("ts-later");
    let p = sign_unstamped(&dir);
    let before = fs::read(&p).unwrap();
    assert!(embedded_token(&before).is_none());

    let (urls, s) = servers(&[Fault::None]);
    let tsa = quick_client(urls, s);
    let report = pe::timestamp_file::<RustCrypto>(&p, &p, &tsa, None).unwrap();
    assert_eq!(report.timestamp_server.as_deref(), Some("fake://0"));
    let after = fs::read(&p).unwrap();
    assert!(embedded_token(&after).is_some());
    assert_eq!(
        image(&before),
        image(&after),
        "the signed content didn't change"
    );

    // Again: the timestamp is replaced, not added to.
    pe::timestamp_file::<RustCrypto>(&p, &p, &tsa, None).unwrap();
    let again = fs::read(&p).unwrap();
    assert_eq!(again.len(), after.len());
    assert_eq!(dir.entries(), ["app.exe"]);
}

#[test]
fn timestamping_refuses_changed_and_unsigned_files() {
    let (urls, s) = servers(&[Fault::None]);
    let tsa = quick_client(urls, s);

    let dir = Scratch::new("ts-changed");
    let p = sign_unstamped(&dir);
    let mut bytes = fs::read(&p).unwrap();
    bytes[1024] ^= 0xff;
    fs::write(&p, &bytes).unwrap();
    let err = pe::timestamp_file::<RustCrypto>(&p, &p, &tsa, None).unwrap_err();
    assert!(
        err.to_string().contains("changed since it was signed"),
        "{err}"
    );
    assert_eq!(fs::read(&p).unwrap(), bytes);

    let unsigned = dir.path("unsigned.exe");
    fs::copy(fixture("tiny-x86_64.exe"), &unsigned).unwrap();
    let err = pe::timestamp_file::<RustCrypto>(&unsigned, &unsigned, &tsa, None).unwrap_err();
    assert!(err.to_string().contains("isn't signed"), "{err}");
    assert_eq!(dir.entries(), ["app.exe", "unsigned.exe"]);
    assert_eq!(
        requests(&tsa),
        [0],
        "no server asked for files that can't be stamped"
    );
}
