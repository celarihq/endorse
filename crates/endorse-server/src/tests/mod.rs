//! Tests of the server with file keys from endorse-core's fixtures, a fake
//! issuer serving the fixture tokens' keys, and a clock the tests move.

mod auth;
mod checkpoints;
mod client;
mod config;
mod groups;
mod keys;
mod log;
mod pool;
mod refusals;
mod serving;
mod signing;
mod tickets;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use base64ct::{Base64UrlUnpadded, Encoding};
use endorse_core::request::Request;
use endorse_core::web::{Method, Request as WebRequest, Response, Web};
use endorse_core::{Error as CoreError, KeyAlgorithm, KeySource, Scheme};
use x509_cert::Certificate;
use x509_cert::der::Decode;
use zeroize::Zeroizing;

use super::*;

pub const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../endorse-core/tests/fixtures"
);
pub const ISSUER: &str = "https://issuer.example";
pub const JWKS_URI: &str = "https://issuer.example/keys";
/// Between the fixture tokens' nbf (1700000000) and exp (4102444800).
pub const NOW: u64 = 1_800_000_000;
/// The password of `leaf-aes.key`.
pub const KEY_PASSWORD: &str = "test-password";

pub fn fixture(name: &str) -> PathBuf {
    Path::new(FIXTURES).join(name)
}

pub fn token(name: &str) -> String {
    std::fs::read_to_string(fixture(name))
        .unwrap()
        .trim()
        .to_string()
}

pub fn rs256() -> String {
    token("oidc-rs256.jwt")
}

pub fn es256() -> String {
    token("oidc-es256.jwt")
}

/// `token` with its header naming another key ID; its signature no longer
/// matches, but the server reads the key ID before checking.
pub fn with_kid(token: &str, kid: &str) -> String {
    let rest = token.split_once('.').unwrap().1;
    let header = format!(r#"{{"alg":"RS256","kid":"{kid}"}}"#);
    format!(
        "{}.{rest}",
        Base64UrlUnpadded::encode_string(header.as_bytes())
    )
}

/// A server's configuration: three file keys (RSA with a password and a
/// fixed description, EC, and Minisign) granted to `release-ci` through
/// the group `release`. The Minisign key signs one item at a time, as the
/// tests of tickets, hints and withdrawal expect.
pub fn config_text() -> String {
    let fx = FIXTURES;
    format!(
        r#"
[server]
url = "https://sign.example.com"
log = "audit.jsonl"

[[listen]]
address = "127.0.0.1:8080"
tls = "off"
trusted_proxy = "10.0.0.1"

[issuers.test]
url = "{ISSUER}"

[workloads.release-ci]
issuer = "test"
claims = {{ repository_id = 812345678, ref = "refs/tags/v*", environment = "release" }}

[groups.release]
members = ["release-ci"]

[profiles.rsa]
provider = "file"
key = '{fx}/leaf-aes.key'
cert = '{fx}/chain.pem'
password = "{KEY_PASSWORD}"
description = "My App"

[profiles.ec]
provider = "file"
key = '{fx}/ec256.key'
cert = '{fx}/ec256.pem'

[profiles.mini]
provider = "file"
format = "minisign"
key = '{fx}/minisign-nopw.key'
concurrent = 1

[[allow]]
who = ["release"]
keys = ["rsa", "ec", "mini"]
"#
    )
}

/// Serves the fixture issuer, counts requests, holds them at its gate, and
/// fails when told to.
pub struct FakeWeb {
    pub requests: AtomicUsize,
    pub failing: AtomicBool,
    /// Holds each request back until opened; open to begin with.
    pub gate: Gate,
}

impl Web for FakeWeb {
    fn send(&self, request: &WebRequest) -> Result<Response, String> {
        assert_eq!(request.method, Method::Get);
        self.requests.fetch_add(1, Ordering::SeqCst);
        self.gate.pass();
        if self.failing.load(Ordering::SeqCst) {
            return Err("connection refused".into());
        }
        let body = match request.url.as_str() {
            "https://issuer.example/.well-known/openid-configuration" => {
                format!(r#"{{"issuer":"{ISSUER}","jwks_uri":"{JWKS_URI}"}}"#).into_bytes()
            }
            JWKS_URI => std::fs::read(fixture("oidc-jwks.json")).unwrap(),
            _ => {
                return Ok(Response {
                    status: 404,
                    headers: Vec::new(),
                    body: Zeroizing::new(Vec::new()),
                });
            }
        };
        Ok(Response {
            status: 200,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: Zeroizing::new(body),
        })
    }
}

/// Holds a key's signatures back until opened; open to begin with.
#[derive(Default)]
pub struct Gate {
    state: Mutex<(bool, usize)>,
    changed: Condvar,
}

impl Gate {
    pub fn close(&self) {
        self.state.lock().unwrap().0 = true;
    }

    pub fn open(&self) {
        self.state.lock().unwrap().0 = false;
        self.changed.notify_all();
    }

    /// Waits until a signature is held at the gate.
    pub fn wait_for_one_held(&self) {
        self.wait_for_held(1);
    }

    /// Waits until `count` signatures are held at the gate.
    pub fn wait_for_held(&self, count: usize) {
        let mut state = self.state.lock().unwrap();
        while state.1 < count {
            state = self.changed.wait(state).unwrap();
        }
    }

    /// Waits until `count` are held at the gate, for at most `limit`;
    /// fails the test after that.
    pub fn wait_for_held_within(&self, count: usize, limit: Duration) {
        let state = self.state.lock().unwrap();
        let (state, timeout) = self
            .changed
            .wait_timeout_while(state, limit, |state| state.1 < count)
            .unwrap();
        assert!(
            !timeout.timed_out(),
            "{} held at the gate after {limit:?}, not {count}",
            state.1
        );
    }

    /// How many signatures are held at the gate now.
    pub fn held(&self) -> usize {
        self.state.lock().unwrap().1
    }

    fn pass(&self) {
        let mut state = self.state.lock().unwrap();
        state.1 += 1;
        self.changed.notify_all();
        while state.0 {
            state = self.changed.wait(state).unwrap();
        }
        state.1 -= 1;
    }
}

/// A key the server opened, wrapped so a test can count its signatures,
/// hold them back, or make them fail.
struct Watched {
    inner: Box<dyn KeySource>,
    watch: Arc<Watch>,
}

#[derive(Default)]
pub struct Watch {
    pub signed: AtomicUsize,
    pub gate: Gate,
    pub fail: AtomicBool,
    /// Makes signing panic, as a fault in a key's own code would.
    pub panics: AtomicBool,
    /// How many times a key was opened, by any thread.
    pub opens: AtomicUsize,
    pub open_fails: AtomicBool,
    /// When set, the error a failed signature or opening gives instead of
    /// its own.
    pub error_text: Mutex<Option<String>>,
    /// When not zero, when each key's login is said to end.
    pub expires_at: AtomicU64,
    /// When not zero, how many milliseconds each opening takes.
    pub open_ms: AtomicU64,
    /// Makes the audit log's writes fail.
    pub log_fails: AtomicBool,
    /// When not zero, how many of the audit log's next writes fail.
    pub log_fails_next: AtomicUsize,
    /// Makes the audit log's writes leave half their bytes, then fail.
    pub log_tears: AtomicBool,
    /// Makes cutting the audit log back after a failed write fail.
    pub log_cut_fails: AtomicBool,
    /// Holds the audit log's syncs back until opened; open to begin with.
    pub log_gate: Gate,
    /// When not zero, how many milliseconds each of the log's syncs takes.
    pub log_sync_ms: AtomicU64,
    /// Makes the audit log's writer panic before its next sync.
    pub log_sync_panics: AtomicBool,
    /// Signatures in progress now, with every key, and the most there
    /// have been at once.
    pub inside: AtomicUsize,
    pub most: AtomicUsize,
    /// Set once the keys' queues have closed, as the server stops.
    pub closed: AtomicBool,
}

/// Counts a signature in progress until dropped.
struct Inside<'a>(&'a Watch);

impl<'a> Inside<'a> {
    fn enter(watch: &'a Watch) -> Self {
        let now = watch.inside.fetch_add(1, Ordering::SeqCst) + 1;
        watch.most.fetch_max(now, Ordering::SeqCst);
        Self(watch)
    }
}

impl Drop for Inside<'_> {
    fn drop(&mut self) {
        self.0.inside.fetch_sub(1, Ordering::SeqCst);
    }
}

impl KeySource for Watched {
    fn public_key(&self) -> &[u8] {
        self.inner.public_key()
    }
    fn key_algorithm(&self) -> KeyAlgorithm {
        self.inner.key_algorithm()
    }
    fn certificates(&self) -> &[Certificate] {
        self.inner.certificates()
    }
    fn sign(&self, _: Scheme, _: &[u8]) -> Result<Vec<u8>, CoreError> {
        panic!("the server signs requests")
    }
    fn sign_request(&self, scheme: Scheme, request: &Request<'_>) -> Result<Vec<u8>, CoreError> {
        let _inside = Inside::enter(&self.watch);
        self.watch.gate.pass();
        if self.watch.panics.load(Ordering::SeqCst) {
            panic!("the test made the key panic");
        }
        if self.watch.fail.load(Ordering::SeqCst) {
            let text = self.watch.error_text.lock().unwrap().clone();
            return Err(CoreError::Provider(
                text.unwrap_or_else(|| "the token was unplugged".into()),
            ));
        }
        self.watch.signed.fetch_add(1, Ordering::SeqCst);
        self.inner.sign_request(scheme, request)
    }
    fn usage(&self) -> Option<String> {
        self.inner.usage()
    }
}

/// An anchor a test can hold back at its gate or make fail; it keeps the
/// checkpoints it is given.
#[derive(Default)]
pub struct TestAnchor {
    pub gate: Gate,
    pub fail: AtomicBool,
    pub kept: Mutex<Vec<String>>,
}

impl crate::anchors::Anchor for TestAnchor {
    fn name(&self) -> String {
        "the test's anchor".into()
    }

    fn put(&self, note: &str) -> Result<(), String> {
        self.gate.pass();
        if self.fail.load(Ordering::SeqCst) {
            return Err("the test made it fail".into());
        }
        self.kept.lock().unwrap().push(note.to_string());
        Ok(())
    }

    fn stored(&self) -> Result<Option<String>, String> {
        Ok(None)
    }
}

/// A folder of its own for one test, removed afterwards.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("endorse-server-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A server and what a test needs to drive it.
pub struct Setup {
    pub dir: TempDir,
    pub clock: Arc<AtomicU64>,
    pub web: Arc<FakeWeb>,
    pub notes: Arc<Mutex<Vec<String>>>,
    pub watch: Arc<Watch>,
    /// When not zero, the milliseconds each signature is said to take.
    pub measured_ms: Arc<AtomicU64>,
    pub anchor: Arc<TestAnchor>,
}

impl Setup {
    pub fn new(name: &str) -> Self {
        Self {
            dir: TempDir::new(name),
            clock: Arc::new(AtomicU64::new(NOW)),
            web: Arc::new(FakeWeb {
                requests: AtomicUsize::new(0),
                failing: AtomicBool::new(false),
                gate: Gate::default(),
            }),
            notes: Arc::new(Mutex::new(Vec::new())),
            watch: Arc::new(Watch::default()),
            measured_ms: Arc::new(AtomicU64::new(0)),
            anchor: Arc::new(TestAnchor::default()),
        }
    }

    pub fn config_path(&self) -> PathBuf {
        self.dir.0.join("endorse-server.toml")
    }

    pub fn log_path(&self) -> PathBuf {
        self.dir.0.join("audit.jsonl")
    }

    pub fn start(&self, text: &str) -> Result<Server, Error> {
        self.start_with_new_anchors(text, &[])
    }

    /// As [`Setup::start`], with `new_anchors` named as `--new-anchor` names
    /// them.
    pub fn start_with_new_anchors(
        &self,
        text: &str,
        new_anchors: &[PathBuf],
    ) -> Result<Server, Error> {
        std::fs::write(self.config_path(), text).unwrap();
        let clock = self.clock.clone();
        let notes = self.notes.clone();
        let deps = Deps {
            web: self.web.clone(),
            now: Arc::new(move || clock.load(Ordering::SeqCst)),
            notes: Arc::new(move |m| notes.lock().unwrap().push(m.to_string())),
        };
        let watch = self.watch.clone();
        let measured = self.measured_ms.clone();
        let hooks = Hooks {
            wrap: Some(Arc::new(move |inner| {
                Box::new(Watched {
                    inner,
                    watch: watch.clone(),
                })
            })),
            measure: Some(Arc::new(move |took| {
                match measured.load(Ordering::SeqCst) {
                    0 => took,
                    ms => Duration::from_millis(ms),
                }
            })),
            opened: Some({
                let watch = self.watch.clone();
                Arc::new(move |reported| {
                    watch.opens.fetch_add(1, Ordering::SeqCst);
                    match watch.open_ms.load(Ordering::SeqCst) {
                        0 => {}
                        ms => std::thread::sleep(Duration::from_millis(ms)),
                    }
                    if watch.open_fails.load(Ordering::SeqCst) {
                        let text = watch.error_text.lock().unwrap().clone();
                        return Err(text.unwrap_or_else(|| "the card was taken out".into()));
                    }
                    Ok(match watch.expires_at.load(Ordering::SeqCst) {
                        0 => reported,
                        at => Some(at),
                    })
                })
            }),
            log: log_hooks(&self.watch),
            anchor: Some(self.anchor.clone()),
            closed: Some({
                let watch = self.watch.clone();
                Arc::new(move || watch.closed.store(true, Ordering::SeqCst))
            }),
        };
        Server::start_with(&self.config_path(), deps, new_anchors, hooks)
    }

    pub fn advance(&self, secs: u64) {
        self.clock.fetch_add(secs, Ordering::SeqCst);
    }

    pub fn log_text(&self) -> String {
        std::fs::read_to_string(self.log_path()).unwrap_or_default()
    }

    /// The log's lines as JSON.
    pub fn log_lines(&self) -> Vec<serde_json::Value> {
        self.log_text()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
}

/// The audit log's hooks, as `watch` says.
fn log_hooks(watch: &Arc<Watch>) -> crate::audit::LogHooks {
    let says = |flag: fn(&Watch) -> bool| -> crate::audit::FailWrites {
        let watch = watch.clone();
        Arc::new(move || flag(&watch))
    };
    crate::audit::LogHooks {
        fail_writes: Some(says(|w| {
            w.log_fails.load(Ordering::SeqCst)
                || w.log_fails_next
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_ok()
        })),
        tear_writes: Some(says(|w| w.log_tears.load(Ordering::SeqCst))),
        fail_cuts: Some(says(|w| w.log_cut_fails.load(Ordering::SeqCst))),
        before_sync: Some({
            let watch = watch.clone();
            Arc::new(move || {
                watch.log_gate.pass();
                if watch.log_sync_panics.swap(false, Ordering::SeqCst) {
                    panic!("the test made the log's writer panic");
                }
                match watch.log_sync_ms.load(Ordering::SeqCst) {
                    0 => {}
                    ms => std::thread::sleep(Duration::from_millis(ms)),
                }
            })
        }),
    }
}

pub fn peer() -> Peer {
    Peer {
        address: "10.0.0.1:41234".parse().unwrap(),
        forwarded_for: Some("203.0.113.5".parse().unwrap()),
    }
}

pub fn principal(server: &Server) -> Principal {
    server.authenticate(&rs256(), &peer()).unwrap()
}

/// A key on the far side of `submit`, as a client sees it: it signs by
/// sending each request to the server and returns what comes back.
pub struct ViaServer<'a> {
    pub server: &'a Server,
    pub who: &'a Principal,
    pub key: String,
    algorithm: KeyAlgorithm,
    public: Vec<u8>,
    chain: Vec<Certificate>,
    /// Every request sent, so a test can send it again changed.
    pub sent: Mutex<Vec<(Scheme, OwnedRequest)>>,
}

impl<'a> ViaServer<'a> {
    pub fn new(server: &'a Server, who: &'a Principal, key: &str) -> Self {
        let info = server
            .keys(who)
            .into_iter()
            .find(|k| k.name == key)
            .unwrap_or_else(|| panic!("no key {key}"));
        Self {
            server,
            who,
            key: key.to_string(),
            algorithm: info.algorithm,
            public: info.public_key,
            chain: info
                .certificates
                .iter()
                .map(|der| Certificate::from_der(der).unwrap())
                .collect(),
            sent: Mutex::new(Vec::new()),
        }
    }
}

impl KeySource for ViaServer<'_> {
    fn public_key(&self) -> &[u8] {
        &self.public
    }
    fn key_algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }
    fn certificates(&self) -> &[Certificate] {
        &self.chain
    }
    fn sign(&self, _: Scheme, _: &[u8]) -> Result<Vec<u8>, CoreError> {
        panic!("only requests are sent")
    }
    fn sign_request(&self, scheme: Scheme, request: &Request<'_>) -> Result<Vec<u8>, CoreError> {
        let owned = OwnedRequest::from(request);
        self.sent.lock().unwrap().push((scheme, owned.clone()));
        let view = self
            .server
            .submit(
                self.who,
                &self.key,
                vec![Item {
                    scheme,
                    request: owned,
                    file: Some("app.exe".into()),
                }],
                None,
                Duration::from_secs(10),
                &peer(),
            )
            .map_err(|r| CoreError::Provider(r.message))?;
        assert!(view.finished);
        match &view.items[..] {
            [ItemState::Done { signature, .. }] => Ok(signature.clone()),
            other => Err(CoreError::Provider(format!("{other:?}"))),
        }
    }
}

/// Signs a made-up PE digest with `key` through the server, as endorse
/// would; `authenticode::sign` checks the signature it gets back.
pub fn sign_authenticode(
    key: &dyn KeySource,
    description: Option<&str>,
) -> Result<endorse_core::authenticode::Signature, CoreError> {
    use endorse_core::authenticode::{self, SignOptions, Subject};
    authenticode::sign::<RustCrypto>(
        Subject::PeImage,
        &[0x5a; 32],
        endorse_core::DigestAlgorithm::Sha256,
        key,
        &SignOptions {
            description: description.map(str::to_string),
            ..SignOptions::default()
        },
        None,
    )
}

/// A request the server would accept for key `rsa`, and its scheme.
pub fn rsa_item(server: &Server, who: &Principal) -> Item {
    let via = ViaServer::new(server, who, "rsa");
    sign_authenticode(&via, Some("My App")).unwrap();
    let (scheme, request) = via.sent.lock().unwrap().pop().unwrap();
    Item {
        scheme,
        request,
        file: Some("app.exe".into()),
    }
}

/// Waits until `done` says so, looking every 10 ms, for at most `limit`;
/// fails the test after that.
pub fn wait_until(limit: Duration, what: &str, done: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + limit;
    while !done() {
        assert!(
            std::time::Instant::now() < deadline,
            "{what}: not after {limit:?}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Someone else with the same workloads, whose tickets and refusals are
/// their own.
pub fn owner_named(who: &Principal, subject: &str) -> Principal {
    Principal {
        subject: subject.into(),
        ..who.clone()
    }
}

pub fn refusal<T: std::fmt::Debug>(result: Result<T, Refusal>) -> Refusal {
    result.expect_err("refused")
}

#[test]
fn the_server_can_be_shared_between_threads() {
    fn shared<T: Send + Sync>() {}
    shared::<Server>();
    shared::<Principal>();
}
