//! Timestamping against a fake RFC 3161 server (no network), plus opt-in
//! tests against the real servers endorse uses by default
//! (`ENDORSE_LIVE_TSA=1`).

mod common;

use std::fs;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, mpsc};
use std::time::Duration;

use common::{FakeTsa, Fault, Scratch, Servers, embedded_token, fixture, test_key};
use endorse_core::authenticode::SignOptions;
use endorse_core::backend::RustCrypto;
use endorse_core::timestamp::{Rfc3161, Timestamper, Transport, TransportError, inspect_token};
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

/// Signs with a real timestamp from `url` and checks the token, when
/// `ENDORSE_LIVE_TSA` is set. `name` and `scratch` tell the cases apart.
fn live_timestamp(name: &str, scratch: &str, url: &str) {
    if std::env::var_os("ENDORSE_LIVE_TSA").is_none() {
        eprintln!("skipped: set ENDORSE_LIVE_TSA=1 to timestamp against {url}");
        return;
    }
    let dir = Scratch::new(scratch);
    let tsa = quick_client(vec![url.into()], TinyHttp);
    let signed = sign_with(&dir, &tsa).unwrap_or_else(|e| panic!("{name} ({url}): {e}"));
    let token = embedded_token(&signed).unwrap_or_else(|| panic!("{name} ({url}): no token"));
    let info = inspect_token::<RustCrypto>(&token, None, None)
        .unwrap_or_else(|e| panic!("{name} ({url}): {e}"));
    assert!(
        info.signature_checked,
        "{name}'s token signature should be checked here ({url})"
    );
    eprintln!("{name} timestamp: {}", info.gen_time);
}

// The servers endorse uses by default: Certum's for certum profiles,
// Microsoft's for azure profiles, and DigiCert's, the built-in one.

#[test]
fn live_certum_timestamp() {
    live_timestamp("Certum", "ts-live-certum", "http://time.certum.pl");
}

#[test]
fn live_microsoft_timestamp() {
    live_timestamp(
        "Microsoft",
        "ts-live-microsoft",
        "http://timestamp.acs.microsoft.com",
    );
}

#[test]
fn live_digicert_timestamp() {
    live_timestamp(
        "DigiCert",
        "ts-live-digicert",
        endorse_core::timestamp::DEFAULT_SERVERS[0],
    );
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

thread_local! {
    /// The waits a client made on this thread, in order.
    static WAITS: std::cell::RefCell<Vec<Duration>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// A client that records its waits in [`WAITS`] instead of sleeping.
fn recording_client(faults: &[Fault]) -> Rfc3161<RustCrypto, Servers> {
    WAITS.with(|w| w.borrow_mut().clear());
    let (urls, s) = servers(faults);
    Rfc3161::new(urls, s).with_sleep(|d| WAITS.with(|w| w.borrow_mut().push(d)))
}

fn waits() -> Vec<Duration> {
    WAITS.with(|w| w.borrow().clone())
}

#[test]
fn waits_as_long_as_the_server_asks() {
    let tsa = recording_client(&[Fault::SlowDown {
        times: 1,
        seconds: 3,
    }]);
    assert_eq!(tsa.preflight().unwrap(), "fake://0");
    assert_eq!(requests(&tsa), [2]);
    assert_eq!(
        waits(),
        [Duration::from_secs(3)],
        "the wait asked for, not the usual 1 s"
    );
}

#[test]
fn a_server_that_asks_for_too_long_is_left_for_the_next() {
    let tsa = recording_client(&[
        Fault::SlowDown {
            times: 1,
            seconds: 120,
        },
        Fault::None,
    ]);
    assert_eq!(tsa.preflight().unwrap(), "fake://1");
    assert_eq!(requests(&tsa), [1, 1]);
    assert!(waits().is_empty(), "{:?}", waits());

    // When no server answers, the failure says what was asked.
    let tsa = recording_client(&[Fault::SlowDown {
        times: 1,
        seconds: 120,
    }]);
    let msg = tsa.preflight().unwrap_err().to_string();
    assert!(
        msg.contains("fake://0: HTTP 429 Too Many Requests (asked to wait 120 s)"),
        "{msg}"
    );
}

#[test]
fn the_longest_wait_can_be_changed() {
    let slow = Fault::SlowDown {
        times: 1,
        seconds: 5,
    };
    let tsa = recording_client(&[slow]).with_max_wait(Duration::from_secs(4));
    let msg = tsa.preflight().unwrap_err().to_string();
    assert!(msg.contains("(asked to wait 5 s)"), "{msg}");
    assert!(waits().is_empty(), "{:?}", waits());

    let tsa = recording_client(&[slow]).with_max_wait(Duration::from_secs(5));
    assert_eq!(tsa.preflight().unwrap(), "fake://0");
    assert_eq!(waits(), [Duration::from_secs(5)]);
}

#[test]
fn attempts_stay_bounded_when_the_server_asks_to_wait() {
    let tsa = recording_client(&[
        Fault::SlowDown {
            times: 10,
            seconds: 2,
        },
        Fault::None,
    ])
    .with_attempts(3);
    assert_eq!(tsa.preflight().unwrap(), "fake://1");
    assert_eq!(requests(&tsa), [3, 1]);
    assert_eq!(waits(), [Duration::from_secs(2), Duration::from_secs(2)]);
}

#[test]
fn without_a_wait_asked_for_the_waits_grow() {
    let tsa = recording_client(&[Fault::Unreachable, Fault::None]);
    assert_eq!(tsa.preflight().unwrap(), "fake://1");
    assert_eq!(waits(), [Duration::from_secs(1), Duration::from_secs(2)]);
}

#[test]
fn no_servers_means_the_built_in_list() {
    let tsa = Rfc3161::<RustCrypto, _>::new(Vec::new(), Servers(Vec::new()));
    assert_eq!(tsa.urls(), endorse_core::timestamp::DEFAULT_SERVERS);
    assert_eq!(tsa.urls(), ["http://timestamp.digicert.com"]);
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

/// What the threads of [`a_wait_asked_of_one_thread_holds_off_the_others`]
/// did, in order: the thread's name, and the wait it made or `None` for a
/// request it sent.
static EVENTS: Mutex<Vec<(String, Option<Duration>)>> = Mutex::new(Vec::new());

fn note(wait: Option<Duration>) {
    let name = std::thread::current().name().unwrap_or("?").to_string();
    EVENTS.lock().unwrap().push((name, wait));
}

/// A server that asks the thread called "first" to wait 3 s, then holds
/// its second request until the test lets it through.
struct Ordered {
    tsa: FakeTsa,
    asked_first: AtomicBool,
    /// Told when "first" tries again.
    trying_again: Mutex<mpsc::Sender<()>>,
    /// Lets the held request through.
    release: Mutex<mpsc::Receiver<()>>,
}

impl Transport for Ordered {
    fn post(&self, url: &str, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        note(None);
        if std::thread::current().name() == Some("first") {
            if !self.asked_first.swap(true, Ordering::SeqCst) {
                return Err(TransportError::retryable("HTTP 429 Too Many Requests")
                    .with_retry_after(Some(Duration::from_secs(3))));
            }
            self.trying_again.lock().unwrap().send(()).unwrap();
            let held = self.release.lock().unwrap();
            held.recv_timeout(Duration::from_secs(30)).unwrap();
        }
        self.tsa.post(url, request)
    }
}

#[test]
fn a_wait_asked_of_one_thread_holds_off_the_others() {
    EVENTS.lock().unwrap().clear();
    let (trying_again, first_is_trying_again) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let tsa = Rfc3161::<RustCrypto, _>::new(
        vec!["fake://0".into()],
        Ordered {
            tsa: FakeTsa::new(Fault::None),
            asked_first: AtomicBool::new(false),
            trying_again: Mutex::new(trying_again),
            release: Mutex::new(released),
        },
    )
    .with_sleep(|d| note(Some(d)));
    let stamp = || {
        tsa.timestamp(DigestAlgorithm::Sha256, b"x")
            .map(|s| s.server)
    };
    std::thread::scope(|s| {
        let first = std::thread::Builder::new()
            .name("first".into())
            .spawn_scoped(s, stamp)
            .unwrap();
        first_is_trying_again
            .recv_timeout(Duration::from_secs(30))
            .unwrap();
        // The second thread arrives while the server's wait is in force.
        let second = std::thread::Builder::new()
            .name("second".into())
            .spawn_scoped(s, stamp)
            .unwrap();
        assert_eq!(second.join().unwrap().unwrap(), "fake://0");
        release.send(()).unwrap();
        assert_eq!(first.join().unwrap().unwrap(), "fake://0");
    });

    let events = EVENTS.lock().unwrap().clone();
    let named = |name: &str| -> Vec<Option<Duration>> {
        events
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, w)| *w)
            .collect()
    };
    assert_eq!(
        named("first"),
        [None, Some(Duration::from_secs(3)), None],
        "asked, waited what the server said, asked again"
    );
    let second = named("second");
    let [Some(wait), None] = second.as_slice() else {
        panic!("the second thread waits before it asks: {events:?}");
    };
    assert!(
        *wait > Duration::from_secs(2) && *wait <= Duration::from_secs(3),
        "what was left of the 3 s: {wait:?}"
    );
}

/// Counts the requests in progress at once.
struct Crowded {
    tsa: FakeTsa,
    inside: AtomicUsize,
    most: AtomicUsize,
}

impl Transport for Crowded {
    fn post(&self, url: &str, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        let now = self.inside.fetch_add(1, Ordering::SeqCst) + 1;
        self.most.fetch_max(now, Ordering::SeqCst);
        // Long enough for another thread to arrive.
        std::thread::sleep(Duration::from_millis(5));
        let reply = self.tsa.post(url, request);
        self.inside.fetch_sub(1, Ordering::SeqCst);
        reply
    }
}

#[test]
fn requests_to_one_server_keep_to_the_limit() {
    let tsa = quick_client(
        vec!["fake://0".into()],
        Crowded {
            tsa: FakeTsa::new(Fault::None),
            inside: AtomicUsize::new(0),
            most: AtomicUsize::new(0),
        },
    )
    .with_concurrent(1);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                for _ in 0..3 {
                    tsa.timestamp(DigestAlgorithm::Sha256, b"x").unwrap();
                }
            });
        }
    });
    let crowded = tsa.transport();
    assert_eq!(crowded.tsa.requests.get(), 12);
    assert_eq!(crowded.most.load(Ordering::SeqCst), 1);
}
