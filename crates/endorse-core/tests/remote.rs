//! The signing server's client against a fake server that speaks its wire
//! format and signs with the test key. Waits are counted, never slept, and
//! the clock is the test's own.
#![cfg(feature = "remote")]

mod common;

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use base64ct::{Base64, Encoding};
use common::{Locked, LockedCell, test_key};
use der::Encode;
use endorse_core::authenticode::{self, SignOptions, Signature, Subject};
use endorse_core::backend::RustCrypto;
use endorse_core::remote::{
    GATHER_WAIT, Outcome, RemoteKey, RemoteLog, RemoteOptions, TokenSource,
};
use endorse_core::tlog::{self, Algorithm, Checkpoint, Signer, Tree, Verifier};
use endorse_core::web::{Method, Request, Response, Web};
use endorse_core::{DigestAlgorithm, Error, KeyAlgorithm, KeySource, Scheme};
use serde_json::{Value, json};
use zeroize::Zeroizing;

const SERVER: &str = "https://sign.example.test";
const FIXED_TOKEN: &str = "fixed-token-value";
const GITHUB: &str = "https://runner.example.test/token?api-version=2.0";
const RUNNER_TOKEN: &str = "runner-request-token";
const HEADER_VALUE: &str = "access-header-secret";
const TICKET: &str = "0123456789abcdef0123456789abcdef";

thread_local! {
    static CLOCK: Cell<u64> = const { Cell::new(1_800_000_000) };
    static SLEPT: RefCell<Vec<Duration>> = const { RefCell::new(Vec::new()) };
}

fn now() -> u64 {
    CLOCK.get()
}

/// Counts the wait and moves the clock on by it.
fn sleep(wait: Duration) {
    SLEPT.with_borrow_mut(|s| s.push(wait));
    CLOCK.set(CLOCK.get() + wait.as_secs());
}

fn slept() -> Vec<Duration> {
    SLEPT.with_borrow(Clone::clone)
}

fn secs(list: &[u64]) -> Vec<Duration> {
    list.iter().map(|s| Duration::from_secs(*s)).collect()
}

/// What the fake answers a signing request or a look at its ticket with.
#[derive(Clone)]
enum Answer {
    Done,
    Failed(String),
    /// 202, with `check_back` if given and `Retry-After` if given.
    Waiting(Option<u64>, Option<&'static str>),
    /// An error from the server, with `Retry-After` if given.
    Refused(u16, Option<&'static str>, &'static str),
    /// A proxy's page.
    Html(u16),
}

struct Logged {
    method: Method,
    url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    /// When it arrived.
    at: std::time::Instant,
}

impl Logged {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

struct Fake {
    keys: Vec<&'static str>,
    answers: Locked<VecDeque<Answer>>,
    /// Once the answers run out: wait for ever, rather than finish.
    never_finishes: bool,
    log: Locked<Vec<Logged>>,
    /// GitHub tokens handed out.
    github_tokens: LockedCell<usize>,
    /// The items last sent for signing, to sign once they are "finished".
    pending: Locked<Vec<Value>>,
    /// An audit log whose proofs come with each signature, if any.
    audit: Option<FakeLog>,
    /// The item of a finished list that is reported failed, if any.
    fail_index: LockedCell<Option<usize>>,
    /// The item of a finished list whose proof alone is spoilt as the
    /// log says; without, every item's is.
    spoil_index: LockedCell<Option<usize>>,
    /// A finished list is answered with one item too few.
    short: LockedCell<bool>,
    /// The first request for signatures is held until a second arrives.
    hold_first: bool,
    /// Signing requests that have arrived, and their count told.
    posts: Mutex<usize>,
    posted: Condvar,
    turn: Mutex<()>,
    /// Panics on a request for signatures, as a broken client would.
    panics: bool,
}

/// What the fake log gets wrong in its proofs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Spoil {
    Nothing,
    OtherSignature,
    NotSigned,
    FlippedProof,
    WrongIndex,
    SizeDiffers,
    OtherKey,
    OtherOrigin,
    NoProof,
    /// The checkpoint is signed by the Ed25519 key alone.
    NoMlDsa,
    /// The line records the signature, but for another key.
    LineForAnotherKey,
    /// The line records the signature, but over another file's digest.
    LineForAnotherDigest,
}

/// The log's name, and its keys'.
const ORIGIN: &str = "sign.example.test";

/// When the fake logs sign their checkpoints.
const SIGNED_AT: u64 = 1_765_000_000;

/// The log's ML-DSA-44 key.
fn ml_dsa_signer() -> Signer {
    Signer::from_seed(ORIGIN, Algorithm::MlDsa44, &[5; 32]).unwrap()
}

/// The server's audit log, as far as proofs go: a tree, and the keys that
/// sign its checkpoints.
struct FakeLog {
    signer: Signer,
    ml_signer: Signer,
    tree: Locked<Tree>,
    spoil: LockedCell<Spoil>,
}

impl FakeLog {
    /// A log that already has a few lines.
    fn new() -> Self {
        let mut tree = Tree::new();
        for i in 0..5 {
            tree.push(tlog::leaf_hash(
                format!("{{\"event\":\"refused\",\"n\":{i}}}").as_bytes(),
            ));
        }
        Self {
            signer: Signer::from_seed(ORIGIN, Algorithm::Ed25519, &[5; 32]).unwrap(),
            ml_signer: ml_dsa_signer(),
            tree: Locked::new(tree),
            spoil: LockedCell::new(Spoil::Nothing),
        }
    }

    /// The Ed25519 key.
    fn key(&self) -> Verifier {
        self.signer.verifier()
    }

    /// Both keys, Ed25519 first.
    fn keys(&self) -> Vec<Verifier> {
        vec![self.signer.verifier(), self.ml_signer.verifier()]
    }

    /// Records `signature`, made over the file whose digest in hex is
    /// `file_digest`, and gives the proof of it, spoilt as told.
    fn record(&self, signature: &str, file_digest: &str) -> Option<Value> {
        self.record_spoilt(signature, file_digest, self.spoil.get())
    }

    /// Records `signature`, made with `codesign` over the file whose digest
    /// in hex is `file_digest`, as endorse-server writes the line, and
    /// gives the proof of it, spoilt by `spoil`.
    fn record_spoilt(&self, signature: &str, file_digest: &str, spoil: Spoil) -> Option<Value> {
        if spoil == Spoil::NoProof {
            return None;
        }
        let logged = match spoil {
            Spoil::OtherSignature => Base64::encode_string(&[1; 256]),
            _ => signature.to_string(),
        };
        let event = if spoil == Spoil::NotSigned {
            "failed"
        } else {
            "signed"
        };
        let key = if spoil == Spoil::LineForAnotherKey {
            "other"
        } else {
            "codesign"
        };
        let file_digest = if spoil == Spoil::LineForAnotherDigest {
            "5b".repeat(32)
        } else {
            file_digest.to_string()
        };
        let line = json!({
            "key": key,
            "file_digest": file_digest,
            "event": event,
            "signature": logged,
            "prev": "0".repeat(64),
        })
        .to_string();
        let mut tree = self.tree.borrow_mut();
        tree.push(tlog::leaf_hash(line.as_bytes()));
        let size = tree.size();
        let mut index = size - 1;
        let mut proof = tree.inclusion_proof(index, size).unwrap();
        match spoil {
            Spoil::FlippedProof => proof[1][7] ^= 0x10,
            Spoil::WrongIndex => index -= 1,
            _ => {}
        }
        let checkpoint = Checkpoint {
            origin: if spoil == Spoil::OtherOrigin {
                "other.example".into()
            } else {
                ORIGIN.into()
            },
            size: if spoil == Spoil::SizeDiffers {
                size + 1
            } else {
                size
            },
            root: tree.root(),
        };
        let other = Signer::from_seed(ORIGIN, Algorithm::Ed25519, &[6; 32]).unwrap();
        let signers = match spoil {
            Spoil::OtherKey => vec![&other, &self.ml_signer],
            Spoil::NoMlDsa => vec![&self.signer],
            _ => vec![&self.signer, &self.ml_signer],
        };
        let note = tlog::sign_note(&checkpoint.to_text(), &signers, SIGNED_AT).unwrap();
        let proof: Vec<String> = proof.iter().map(|h| Base64::encode_string(h)).collect();
        Some(json!({
            "index": index,
            "size": size,
            "line": line,
            "proof": proof,
            "checkpoint": note,
        }))
    }
}

/// The digest, in hex, of the file an Authenticode item signs, as the
/// server's log line records it; empty when its content isn't one.
fn file_digest(item: &Value) -> String {
    let content = Base64::decode_vec(item["content"].as_str().unwrap()).unwrap();
    endorse_core::request::Request::Authenticode {
        content: &content,
        attributes: &[],
    }
    .file_digest(Scheme::RsaPkcs1v15(DigestAlgorithm::Sha256))
    .map(|d| d.iter().map(|b| format!("{b:02x}")).collect())
    .unwrap_or_default()
}

fn json_response(status: u16, extra: &[(&str, &str)], body: Value) -> Response {
    let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    headers.extend(extra.iter().map(|(n, v)| (n.to_string(), v.to_string())));
    Response {
        status,
        headers,
        body: Zeroizing::new(body.to_string().into_bytes()),
    }
}

impl Fake {
    fn new(answers: &[Answer]) -> Self {
        Self {
            keys: vec!["codesign", "other"],
            answers: Locked::new(answers.iter().cloned().collect()),
            never_finishes: false,
            log: Locked::new(Vec::new()),
            github_tokens: LockedCell::new(0),
            pending: Locked::new(Vec::new()),
            audit: None,
            fail_index: LockedCell::new(None),
            spoil_index: LockedCell::new(None),
            short: LockedCell::new(false),
            hold_first: false,
            posts: Mutex::new(0),
            posted: Condvar::new(),
            turn: Mutex::new(()),
            panics: false,
        }
    }

    /// The items of each request for signatures, in the order sent.
    fn lists(&self) -> Vec<Vec<Value>> {
        self.log
            .borrow()
            .iter()
            .filter(|l| l.method == Method::Post)
            .map(|l| {
                let body: Value = serde_json::from_slice(&l.body).unwrap();
                body["items"].as_array().unwrap().clone()
            })
            .collect()
    }

    /// Counts a request for signatures; the first, when held, waits for a
    /// second, and fails the test if none comes.
    fn arrived(&self) {
        let mut posts = self.posts.lock().unwrap();
        *posts += 1;
        self.posted.notify_all();
        if self.hold_first && *posts == 1 {
            let (posts, waited) = self
                .posted
                .wait_timeout_while(posts, Duration::from_secs(10), |n| *n < 2)
                .unwrap();
            assert!(
                !waited.timed_out(),
                "no second request came while the first was held ({posts})"
            );
        }
    }

    fn with_log() -> Self {
        Self {
            audit: Some(FakeLog::new()),
            ..Self::new(&[])
        }
    }

    fn server_requests(&self) -> Vec<(Method, String)> {
        self.log
            .borrow()
            .iter()
            .filter(|l| l.url.starts_with(SERVER))
            .map(|l| (l.method, l.url[SERVER.len()..].to_string()))
            .collect()
    }

    fn keys(&self) -> Response {
        let key = test_key();
        let certificates: Vec<String> = key
            .certificates()
            .iter()
            .map(|c| Base64::encode_string(&c.to_der().unwrap()))
            .collect();
        let keys: Vec<Value> = self
            .keys
            .iter()
            .map(|name| {
                json!({
                    "name": name,
                    "format": "authenticode",
                    "algorithm": "rsa",
                    "public_key": Base64::encode_string(key.public_key()),
                    "certificates": certificates,
                })
            })
            .collect();
        json_response(200, &[], json!({ "keys": keys }))
    }

    /// The finished ticket for the pending items.
    fn done(&self) -> Response {
        let pending = self.pending.borrow().clone();
        assert!(!pending.is_empty(), "a request to sign");
        let mut items: Vec<Value> = pending
            .iter()
            .enumerate()
            .map(|(i, item)| {
                if self.fail_index.get() == Some(i) {
                    return json!({"state": "failed", "message": "the token was unplugged"});
                }
                assert_eq!(item["scheme"], "rsa-pkcs1-sha256");
                assert_eq!(item["format"], "authenticode");
                let attributes = Base64::decode_vec(item["attributes"].as_str().unwrap()).unwrap();
                let signature = test_key()
                    .sign(Scheme::RsaPkcs1v15(DigestAlgorithm::Sha256), &attributes)
                    .unwrap();
                let signature = Base64::encode_string(&signature);
                let mut done = json!({"state": "done", "signature": signature});
                let digest = file_digest(item);
                let proof = self
                    .audit
                    .as_ref()
                    .and_then(|a| match self.spoil_index.get() {
                        Some(only) if only != i => {
                            a.record_spoilt(&signature, &digest, Spoil::Nothing)
                        }
                        _ => a.record(&signature, &digest),
                    });
                if let Some(log) = proof {
                    done["log"] = log;
                }
                done
            })
            .collect();
        if self.short.get() {
            items.pop();
        }
        json_response(
            200,
            &[],
            json!({
                "ticket": TICKET,
                "finished": true,
                "items": items,
            }),
        )
    }

    fn answer(&self) -> Response {
        let next = self.answers.borrow_mut().pop_front();
        let answer = match next {
            Some(answer) => answer,
            None if self.never_finishes => Answer::Waiting(Some(30), None),
            None => Answer::Done,
        };
        match answer {
            Answer::Done => self.done(),
            Answer::Failed(message) => {
                let failed = json!({"state": "failed", "message": message});
                json_response(
                    200,
                    &[],
                    json!({
                        "ticket": TICKET,
                        "finished": true,
                        "items": vec![failed; self.pending.borrow().len()],
                    }),
                )
            }
            Answer::Waiting(check_back, retry_after) => {
                let waiting = json!({"state": "waiting"});
                let mut body = json!({
                    "ticket": TICKET,
                    "finished": false,
                    "items": vec![waiting; self.pending.borrow().len()],
                });
                if let Some(c) = check_back {
                    body["check_back"] = c.into();
                }
                let extra: Vec<(&str, &str)> = retry_after
                    .map(|r| ("Retry-After", r))
                    .into_iter()
                    .collect();
                json_response(202, &extra, body)
            }
            Answer::Refused(status, retry_after, message) => {
                let extra: Vec<(&str, &str)> = retry_after
                    .map(|r| ("Retry-After", r))
                    .into_iter()
                    .collect();
                json_response(status, &extra, json!({ "error": message }))
            }
            Answer::Html(status) => Response {
                status,
                headers: vec![("Content-Type".into(), "text/html".into())],
                body: Zeroizing::new(
                    b"<html><body>Bad gateway: upstream said quux-body-text</body></html>".to_vec(),
                ),
            },
        }
    }

    fn github(&self, request: &Request) -> Response {
        let audience = format!(
            "{GITHUB}&audience={}",
            SERVER.replace(':', "%3A").replace('/', "%2F")
        );
        assert_eq!(request.url.as_str(), audience);
        let n = self.github_tokens.get() + 1;
        self.github_tokens.set(n);
        json_response(200, &[], json!({ "value": format!("github-token-{n}") }))
    }
}

impl Web for Fake {
    fn send(&self, request: &Request) -> Result<Response, String> {
        let logged = Logged {
            method: request.method,
            url: request.url.to_string(),
            headers: request
                .headers
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
            body: request.body.to_vec(),
            at: std::time::Instant::now(),
        };
        self.log.borrow_mut().push(logged);
        if request.url.starts_with(GITHUB) {
            return Ok(self.github(request));
        }
        let path = request
            .url
            .strip_prefix(SERVER)
            .expect("only the server and GitHub are asked");
        Ok(match (request.method, path) {
            (Method::Get, "/v1/keys") => self.keys(),
            (Method::Post, "/v1/keys/codesign/signatures") => {
                assert!(!self.panics, "the test's web client broke");
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                let items = body["items"].as_array().unwrap().clone();
                assert!((1..=64).contains(&items.len()), "{}", items.len());
                self.arrived();
                // Each request is answered with its own items.
                let _turn = self.turn.lock().unwrap();
                *self.pending.borrow_mut() = items;
                self.answer()
            }
            (Method::Get, p) if p == format!("/v1/tickets/{TICKET}") => self.answer(),
            (Method::Delete, p) if p == format!("/v1/tickets/{TICKET}") => json_response(
                200,
                &[],
                json!({"ticket": TICKET, "finished": true, "items": [{"state": "failed", "message": "withdrawn"}]}),
            ),
            (method, path) => panic!("unexpected {method:?} {path}"),
        })
    }
}

fn options(token: TokenSource) -> RemoteOptions {
    RemoteOptions {
        server: format!("{SERVER}/"),
        key: "codesign".into(),
        token,
        headers: vec![(
            "CF-Access-Client-Secret".into(),
            Zeroizing::new(HEADER_VALUE.into()),
        )],
        log_keys: Vec::new(),
        gather_wait: GATHER_WAIT,
    }
}

fn fixed() -> TokenSource {
    TokenSource::Fixed(Zeroizing::new(FIXED_TOKEN.into()))
}

fn github() -> TokenSource {
    TokenSource::GitHubActions {
        request_url: GITHUB.into(),
        request_token: Zeroizing::new(RUNNER_TOKEN.into()),
    }
}

fn open(fake: &Fake, token: TokenSource) -> Result<RemoteKey<&Fake>, Error> {
    RemoteKey::open_with(fake, &options(token), sleep, now)
}

/// Signs a made-up PE digest; `authenticode::sign` checks what comes back.
fn sign(key: &dyn KeySource) -> Result<Signature, Error> {
    authenticode::sign::<RustCrypto>(
        Subject::PeImage,
        &[0x5a; 32],
        DigestAlgorithm::Sha256,
        key,
        &SignOptions::default(),
        None,
    )
}

#[test]
fn open_finds_the_key_and_its_certificates() {
    let fake = Fake::new(&[]);
    let key = open(&fake, fixed()).unwrap();
    let expected = test_key();
    assert_eq!(key.key_algorithm(), KeyAlgorithm::Rsa);
    assert_eq!(key.public_key(), expected.public_key());
    assert_eq!(key.certificates(), expected.certificates());
    assert!(!key.certificates().is_empty());
    let log = fake.log.borrow();
    let [list] = log.as_slice() else {
        panic!("one request")
    };
    assert_eq!(list.method, Method::Get);
    assert_eq!(list.url, format!("{SERVER}/v1/keys"));
    assert_eq!(
        list.header("Authorization"),
        Some(format!("Bearer {FIXED_TOKEN}").as_str())
    );
    assert_eq!(list.header("Accept"), Some("application/json"));
}

#[test]
fn an_unknown_key_lists_what_there_is() {
    let fake = Fake::new(&[]);
    let mut opts = options(fixed());
    opts.key = "nope".into();
    let err = RemoteKey::open_with(&fake, &opts, sleep, now)
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("no key \"nope\""), "{err}");
    assert!(
        err.contains("the server lets you use: codesign, other"),
        "{err}"
    );

    let mut fake = Fake::new(&[]);
    fake.keys.clear();
    let err = open(&fake, fixed()).err().unwrap().to_string();
    assert!(err.contains("it lets you use none"), "{err}");
}

#[test]
fn a_finished_signature_is_returned() {
    let fake = Fake::new(&[]);
    let key = open(&fake, fixed()).unwrap();
    sign(&key).unwrap();
    assert!(slept().is_empty());
    let log = fake.log.borrow();
    let post = log.last().unwrap();
    assert_eq!(post.method, Method::Post);
    assert_eq!(post.url, format!("{SERVER}/v1/keys/codesign/signatures"));
    assert_eq!(post.header("Content-Type"), Some("application/json"));
    let idempotency = post.header("Idempotency-Key").unwrap();
    assert_eq!(idempotency.len(), 32);
    assert!(idempotency.bytes().all(|b| b.is_ascii_hexdigit()));
    let body: Value = serde_json::from_slice(&post.body).unwrap();
    let item = &body["items"][0];
    for field in ["content", "attributes"] {
        assert!(Base64::decode_vec(item[field].as_str().unwrap()).is_ok());
    }
    assert!(item.get("hash").is_none());
}

#[test]
fn bare_bytes_are_refused() {
    let fake = Fake::new(&[]);
    let key = open(&fake, fixed()).unwrap();
    let err = key
        .sign(Scheme::RsaPkcs1v15(DigestAlgorithm::Sha256), b"anything")
        .unwrap_err()
        .to_string();
    assert!(err.contains("not bare bytes"), "{err}");
    let err = sign_ec(&key).unwrap_err().to_string();
    assert!(err.contains("can't sign with ECDSA"), "{err}");
}

fn sign_ec(key: &dyn KeySource) -> Result<Vec<u8>, Error> {
    key.sign_request(
        Scheme::Ecdsa(DigestAlgorithm::Sha256),
        &endorse_core::request::Request::MinisignHash { hash: &[0; 64] },
    )
}

#[test]
fn a_failed_item_gives_the_servers_message() {
    let fake = Fake::new(&[Answer::Failed("the token was unplugged".into())]);
    let key = open(&fake, fixed()).unwrap();
    let err = sign(&key).unwrap_err().to_string();
    assert_eq!(err, "the signing server: the token was unplugged");
}

#[test]
fn a_ticket_is_checked_until_it_finishes() {
    let fake = Fake::new(&[
        Answer::Waiting(Some(3), Some("9")),
        Answer::Waiting(None, Some("5")),
        Answer::Waiting(None, None),
        Answer::Waiting(Some(3600), None),
        Answer::Done,
    ]);
    let key = open(&fake, fixed()).unwrap();
    sign(&key).unwrap();
    assert_eq!(slept(), secs(&[3, 5, 2, 30]));
    let ticket = format!("/v1/tickets/{TICKET}");
    let requests = fake.server_requests();
    assert_eq!(
        requests[1..],
        [
            (Method::Post, "/v1/keys/codesign/signatures".to_string()),
            (Method::Get, ticket.clone()),
            (Method::Get, ticket.clone()),
            (Method::Get, ticket.clone()),
            (Method::Get, ticket),
        ]
    );
}

#[test]
fn a_ticket_that_never_finishes_is_withdrawn_after_30_minutes() {
    let mut fake = Fake::new(&[]);
    fake.never_finishes = true;
    let key = open(&fake, fixed()).unwrap();
    let err = sign(&key).unwrap_err().to_string();
    assert!(err.contains("within 30 minutes"), "{err}");
    assert!(err.contains(TICKET), "{err}");
    assert_eq!(slept().len(), 60);
    assert_eq!(
        fake.server_requests().last().unwrap(),
        &(Method::Delete, format!("/v1/tickets/{TICKET}"))
    );
}

#[test]
fn a_refused_github_token_is_fetched_again_once() {
    let fake = Fake::new(&[Answer::Refused(401, None, "token refused: expired")]);
    let key = open(&fake, github()).unwrap();
    sign(&key).unwrap();
    assert_eq!(fake.github_tokens.get(), 2);
    let log = fake.log.borrow();
    let posts: Vec<&Logged> = log.iter().filter(|l| l.method == Method::Post).collect();
    let [first, second] = posts.as_slice() else {
        panic!("two posts, not {}", posts.len())
    };
    assert_eq!(first.header("Authorization"), Some("Bearer github-token-1"));
    assert_eq!(
        second.header("Authorization"),
        Some("Bearer github-token-2")
    );
    assert_eq!(
        first.header("Idempotency-Key"),
        second.header("Idempotency-Key")
    );
    assert_eq!(first.body, second.body);
    let runner = log.iter().find(|l| l.url.starts_with(GITHUB)).unwrap();
    assert_eq!(
        runner.header("Authorization"),
        Some(format!("bearer {RUNNER_TOKEN}").as_str())
    );
    drop(log);

    let fake = Fake::new(&[
        Answer::Refused(401, None, "token refused: expired"),
        Answer::Refused(401, None, "token refused: still expired"),
    ]);
    let key = open(&fake, github()).unwrap();
    let err = sign(&key).unwrap_err().to_string();
    assert_eq!(err, "the signing server: token refused: still expired");
    assert_eq!(fake.github_tokens.get(), 2);
}

#[test]
fn githubs_token_is_fetched_again_once_a_minute_old() {
    let fake = Fake::new(&[]);
    let key = open(&fake, github()).unwrap();
    sign(&key).unwrap();
    assert_eq!(fake.github_tokens.get(), 1);
    CLOCK.set(CLOCK.get() + 60);
    sign(&key).unwrap();
    assert_eq!(fake.github_tokens.get(), 1);
    CLOCK.set(CLOCK.get() + 1);
    sign(&key).unwrap();
    assert_eq!(fake.github_tokens.get(), 2);
}

#[test]
fn a_fixed_token_is_not_fetched_again() {
    let fake = Fake::new(&[Answer::Refused(401, None, "token refused: expired")]);
    let key = open(&fake, fixed()).unwrap();
    let err = sign(&key).unwrap_err().to_string();
    assert_eq!(err, "the signing server: token refused: expired");
    let posts = fake
        .server_requests()
        .into_iter()
        .filter(|(m, _)| *m == Method::Post)
        .count();
    assert_eq!(posts, 1);
    assert_eq!(fake.github_tokens.get(), 0);
}

#[test]
fn an_unavailable_server_is_tried_again_with_the_same_key() {
    let fake = Fake::new(&[
        Answer::Refused(503, Some("2"), "busy"),
        Answer::Refused(503, Some("120"), "busy"),
        Answer::Done,
    ]);
    let key = open(&fake, fixed()).unwrap();
    sign(&key).unwrap();
    assert_eq!(slept(), secs(&[2, 30]));
    let log = fake.log.borrow();
    let keys: Vec<&str> = log
        .iter()
        .filter(|l| l.method == Method::Post)
        .map(|l| l.header("Idempotency-Key").unwrap())
        .collect();
    assert_eq!(keys.len(), 3);
    assert!(keys.iter().all(|k| *k == keys[0]));
    drop(log);

    let fake = Fake::new(&vec![
        Answer::Refused(
            503,
            Some("1"),
            "the audit log can't be written"
        );
        6
    ]);
    let key = open(&fake, fixed()).unwrap();
    let err = sign(&key).unwrap_err().to_string();
    assert_eq!(err, "the signing server: the audit log can't be written");
    let posts = fake
        .server_requests()
        .into_iter()
        .filter(|(m, _)| *m == Method::Post)
        .count();
    assert_eq!(posts, 6);
}

#[test]
fn a_proxys_page_is_not_quoted() {
    for status in [502, 302, 200, 403] {
        let fake = Fake::new(&[Answer::Html(status)]);
        let key = open(&fake, fixed()).unwrap();
        let err = sign(&key).unwrap_err().to_string();
        assert!(
            err.contains(&format!(
                "the signing server at {SERVER} answered HTTP {status} with something that isn't \
                 its own reply; a proxy in front of it may have refused the request"
            )),
            "{err}"
        );
        assert!(!err.contains("quux"), "{err}");
    }
}

#[test]
fn headers_go_with_every_request_and_secrets_stay_out_of_errors() {
    let echo = format!("you sent {FIXED_TOKEN} and {HEADER_VALUE}");
    let fake = Fake::new(&[Answer::Waiting(Some(1), None), Answer::Failed(echo.clone())]);
    let key = open(&fake, fixed()).unwrap();
    let err = sign(&key).unwrap_err().to_string();
    assert_eq!(err, "the signing server: you sent [hidden] and [hidden]");
    let log = fake.log.borrow();
    assert_eq!(log.len(), 3);
    for request in log.iter() {
        assert_eq!(
            request.header("CF-Access-Client-Secret"),
            Some(HEADER_VALUE),
            "{}",
            request.url
        );
    }
    drop(log);

    let fake = Fake::new(&[Answer::Refused(403, None, "you may not sign with the key")]);
    let key = open(&fake, github()).unwrap();
    let err = sign(&key).unwrap_err().to_string();
    for secret in [RUNNER_TOKEN, "github-token-1", HEADER_VALUE] {
        assert!(!err.contains(secret), "{err}");
    }
}

/// Text a hostile server might send: a terminal escape sequence, a line of
/// its own that GitHub Actions would read as a command, DEL, a C1 control
/// and a right-to-left override.
const HOSTILE: &str = "bad\u{1b}[2J\r\n::error::pwned\u{7f}\u{9b}31m\u{202e}txt.exe";
/// [`HOSTILE`] as endorse shows it: on one line, nothing hidden.
const HOSTILE_SHOWN: &str =
    "bad\\u{1b}[2J\\u{d}\\u{a}::error::pwned\\u{7f}\\u{9b}31m\\u{202e}txt.exe";

/// Checks that `err` holds nothing that could act on a terminal or start a
/// line.
fn on_one_line(err: &str) {
    assert!(
        !err.chars().any(|c| c.is_control()
            || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')),
        "{err:?}"
    );
}

#[test]
fn a_servers_text_is_shown_on_one_line_with_nothing_hidden() {
    // A failed item's message.
    let fake = Fake::new(&[Answer::Failed(HOSTILE.into())]);
    let key = open(&fake, fixed()).unwrap();
    let err = sign(&key).unwrap_err().to_string();
    assert_eq!(err, format!("the signing server: {HOSTILE_SHOWN}"));
    on_one_line(&err);

    // An error.
    let fake = Fake::new(&[Answer::Refused(403, None, HOSTILE)]);
    let key = open(&fake, fixed()).unwrap();
    let err = sign(&key).unwrap_err().to_string();
    assert_eq!(err, format!("the signing server: {HOSTILE_SHOWN}"));
    on_one_line(&err);

    // Key names, listed when the one asked for isn't among them.
    let mut fake = Fake::new(&[]);
    fake.keys = vec!["release\n::warning::x", HOSTILE];
    let err = open(&fake, fixed()).err().unwrap().to_string();
    assert!(
        err.ends_with(&format!(
            "the server lets you use: release\\u{{a}}::warning::x, {HOSTILE_SHOWN}"
        )),
        "{err}"
    );
    on_one_line(&err);
}

#[test]
fn a_log_servers_text_is_shown_on_one_line() {
    // Its error, on a question about consistency.
    let mut server = LogServer::new(log_tree(8, None));
    server.refuse_with = Some(HOSTILE.into());
    let err = open_log(&server, fixed(), Vec::new())
        .check(&saved(5))
        .unwrap_err()
        .to_string();
    assert_eq!(err, format!("the signing server: {HOSTILE_SHOWN}"));
    on_one_line(&err);

    // Its keys' names, when it states keys endorse can't use.
    let named = |name: &str| Signer::from_seed(name, Algorithm::Ed25519, &[7; 32]).unwrap();
    for stated in [
        json!([named("a\u{1b}[2J\u{202e}").verifier().to_text()]),
        json!([
            log_signer().verifier().to_text(),
            named("b\u{7f}\u{9b}").verifier().to_text()
        ]),
        json!(["x\u{1b}]0;title\u{7}\n::error::y+00000000+AQ=="]),
    ] {
        let mut server = LogServer::new(log_tree(8, None));
        server.stated = Some(stated.clone());
        let err = open_log(&server, fixed(), Vec::new())
            .show()
            .unwrap_err()
            .to_string();
        on_one_line(&err);
        assert!(err.contains("\\u{"), "{stated}: {err}");
    }
}

fn open_pinned(fake: &Fake, keys: Vec<Verifier>) -> RemoteKey<&Fake> {
    let options = RemoteOptions {
        log_keys: keys,
        ..options(fixed())
    };
    RemoteKey::open_with(fake, &options, sleep, now).unwrap()
}

#[test]
fn a_proof_that_the_signature_was_logged_is_checked() {
    for pinned in [0, 1, 2] {
        let fake = Fake::with_log();
        let log = fake.audit.as_ref().unwrap();
        let key = open_pinned(&fake, log.keys()[..pinned].to_vec());
        assert_eq!(key.log_checkpoint(), None);
        sign(&key).unwrap();
        let note = key.log_checkpoint().unwrap();
        let keys = log.keys();
        let text = tlog::open_note_by_all(&note, &[&keys[0], &keys[1]]).unwrap();
        assert_eq!(Checkpoint::parse(text).unwrap().size, 6);
    }

    // A server that sends no proof is taken as one from before proofs,
    // unless the profile names the log's key.
    let fake = Fake::new(&[]);
    sign(&open_pinned(&fake, Vec::new())).unwrap();
}

#[test]
fn a_checkpoint_must_be_signed_by_every_pinned_key() {
    // With both keys pinned, a checkpoint the ML-DSA-44 key didn't sign is
    // refused, and the key named.
    let fake = Fake::with_log();
    let log = fake.audit.as_ref().unwrap();
    log.spoil.set(Spoil::NoMlDsa);
    let key = open_pinned(&fake, log.keys());
    let err = sign(&key).unwrap_err().to_string();
    assert!(
        err.contains(&format!(
            "its checkpoint: the note isn't signed by the key {}",
            log.ml_signer.verifier().describe()
        )),
        "{err}"
    );
    assert!(err.contains("(ML-DSA-44)"), "{err}");
    assert_eq!(key.log_checkpoint(), None);

    // With the Ed25519 key alone pinned, as a profile from before the
    // second key has it, the same checkpoint is enough.
    let key = open_pinned(&fake, vec![log.key()]);
    sign(&key).unwrap();
    assert!(key.log_checkpoint().is_some());

    // The ML-DSA-44 key alone pinned, and a line of its that doesn't verify.
    log.spoil.set(Spoil::Nothing);
    let key = open_pinned(&fake, vec![log.ml_signer.verifier()]);
    sign(&key).unwrap();
    let wrong = Signer::from_seed(ORIGIN, Algorithm::MlDsa44, &[6; 32])
        .unwrap()
        .verifier();
    let key = open_pinned(&fake, vec![log.key(), wrong.clone()]);
    let err = sign(&key).unwrap_err().to_string();
    assert!(
        err.contains(&format!(
            "the note isn't signed by the key {}",
            wrong.describe()
        )),
        "{err}"
    );
}

#[test]
fn a_proof_that_doesnt_hold_is_refused() {
    let other_key = Signer::from_seed(ORIGIN, Algorithm::Ed25519, &[6; 32])
        .unwrap()
        .verifier();
    for (spoil, pinned, expected) in [
        (
            Spoil::OtherSignature,
            false,
            "its log line records another signature",
        ),
        (
            Spoil::NotSigned,
            false,
            "its log line doesn't record a signature",
        ),
        (
            Spoil::FlippedProof,
            false,
            "its proof doesn't place its log line at line 6",
        ),
        (
            Spoil::WrongIndex,
            true,
            "its proof doesn't place its log line at line 5",
        ),
        (
            Spoil::SizeDiffers,
            false,
            "its checkpoint is for 7 lines, but its proof for 6",
        ),
        (
            Spoil::OtherKey,
            true,
            "its checkpoint: the note isn't signed by the key sign.example.test+",
        ),
        (
            Spoil::OtherOrigin,
            true,
            "its checkpoint is for the log \"other.example\", not \"sign.example.test\"",
        ),
        (Spoil::NoProof, true, "the server gave no proof"),
        // A line that records this signature, but for another request.
        (
            Spoil::LineForAnotherKey,
            false,
            "its log line is for another key",
        ),
        (
            Spoil::LineForAnotherKey,
            true,
            "its log line is for another key",
        ),
        (
            Spoil::LineForAnotherDigest,
            false,
            "its log line is for another file's digest than the one this request signs",
        ),
        (
            Spoil::LineForAnotherDigest,
            true,
            "its log line is for another file's digest than the one this request signs",
        ),
    ] {
        let fake = Fake::with_log();
        let log = fake.audit.as_ref().unwrap();
        log.spoil.set(spoil);
        let key = open_pinned(&fake, if pinned { log.keys() } else { Vec::new() });
        let err = sign(&key).unwrap_err().to_string();
        assert!(
            err.starts_with(
                "the signing server's answer doesn't prove the signature was recorded in its \
                 audit log: "
            ),
            "{spoil:?}: {err}"
        );
        assert!(err.contains(expected), "{spoil:?}: {err}");
        assert_eq!(key.log_checkpoint(), None, "{spoil:?}");
    }

    // The log's own key, when the profile pins another.
    let fake = Fake::with_log();
    let key = open_pinned(&fake, vec![other_key.clone()]);
    let err = sign(&key).unwrap_err().to_string();
    assert!(
        err.contains(&format!(
            "its checkpoint: the note isn't signed by the key {}",
            other_key.describe()
        )),
        "{err}"
    );
}

#[test]
fn a_proof_with_too_many_or_wrong_hashes_is_refused() {
    let item = |proof: Value| {
        json!({"state": "done", "signature": "AAAA", "log": {
            "index": 0, "size": 1, "line": "{}", "proof": proof, "checkpoint": "x",
        }})
    };
    for (proof, expected) in [
        (
            json!(vec![Base64::encode_string(&[0; 32]); 65]),
            "its proof has 65 hashes",
        ),
        (
            json!([Base64::encode_string(&[0; 31])]),
            "isn't 32 bytes in base64",
        ),
        (json!(["not base64"]), "isn't 32 bytes in base64"),
    ] {
        let fake = FakeItem(item(proof));
        let key = RemoteKey::open_with(&fake, &options(fixed()), sleep, now).unwrap();
        let err = sign(&key).unwrap_err().to_string();
        assert!(err.contains(expected), "{err}");
    }
}

/// Answers every signing request with one item, as given.
struct FakeItem(Value);

impl Web for FakeItem {
    fn send(&self, request: &Request) -> Result<Response, String> {
        if request.method == Method::Get {
            return Fake::new(&[]).send(request);
        }
        Ok(json_response(
            200,
            &[],
            json!({"ticket": TICKET, "finished": true, "items": [self.0]}),
        ))
    }
}

#[test]
fn the_largest_checkpoint_is_kept() {
    let fake = Fake::with_log();
    let log = fake.audit.as_ref().unwrap();
    let key = open_pinned(&fake, log.keys());
    for _ in 0..3 {
        sign(&key).unwrap();
    }
    let note = key.log_checkpoint().unwrap();
    let text = tlog::open_note(&note, &[&log.key()]).unwrap();
    assert_eq!(Checkpoint::parse(text).unwrap().size, 8);

    // A proof under an older checkpoint still holds, but the newer one is
    // kept.
    *log.tree.borrow_mut() = {
        let mut tree = Tree::new();
        for i in 0..2 {
            tree.push(tlog::leaf_hash(format!("{{\"n\":{i}}}").as_bytes()));
        }
        tree
    };
    sign(&key).unwrap();
    assert_eq!(key.log_checkpoint(), Some(note));
}

// ---- Signatures asked for together ----

const SCHEME: Scheme = Scheme::RsaPkcs1v15(DigestAlgorithm::Sha256);
/// Long enough that callers who ask one after another all join one list.
const LONG_GATHER: Duration = Duration::from_millis(800);
/// How long a caller waits for the ones before it to join the list. A test
/// that runs into it fails on what it checks next.
const JOIN_LIMIT: Duration = Duration::from_secs(10);

/// Caller `n`'s own signed attributes.
fn attributes(n: usize) -> Vec<u8> {
    format!("the attributes of caller {n}").into_bytes()
}

/// The content of a request endorse makes, for a made-up PE digest: a log
/// line names the file digest it holds, which a proof must match.
fn content() -> &'static [u8] {
    /// The test key, keeping the content of the request it signs.
    struct Keeping(Mutex<Vec<u8>>);

    impl KeySource for Keeping {
        fn public_key(&self) -> &[u8] {
            static KEY: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
            KEY.get_or_init(|| test_key().public_key().to_vec())
        }
        fn key_algorithm(&self) -> KeyAlgorithm {
            KeyAlgorithm::Rsa
        }
        fn certificates(&self) -> &[x509_cert::Certificate] {
            static CHAIN: std::sync::OnceLock<Vec<x509_cert::Certificate>> =
                std::sync::OnceLock::new();
            CHAIN.get_or_init(|| test_key().certificates().to_vec())
        }
        fn sign(&self, scheme: Scheme, message: &[u8]) -> Result<Vec<u8>, Error> {
            test_key().sign(scheme, message)
        }
        fn sign_request(
            &self,
            scheme: Scheme,
            request: &endorse_core::request::Request<'_>,
        ) -> Result<Vec<u8>, Error> {
            if let endorse_core::request::Request::Authenticode { content, .. } = request {
                *self.0.lock().unwrap() = content.to_vec();
            }
            self.sign(scheme, &request.message())
        }
    }

    static CONTENT: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    CONTENT.get_or_init(|| {
        let keeping = Keeping(Mutex::new(Vec::new()));
        sign(&keeping).unwrap();
        keeping.0.into_inner().unwrap()
    })
}

/// The signature caller `n` should get.
fn expected(n: usize) -> Vec<u8> {
    test_key().sign(SCHEME, &attributes(n)).unwrap()
}

fn open_gathering(fake: &Fake, token: TokenSource, wait: Duration) -> RemoteKey<&Fake> {
    let options = RemoteOptions {
        gather_wait: wait,
        ..options(token)
    };
    RemoteKey::open_with(fake, &options, sleep, now).unwrap()
}

/// `n` callers of `key` on threads of their own, joining its list in the
/// order of their numbers: each asks once the ones before it are waiting.
fn sign_in_order(key: &RemoteKey<&Fake>, n: usize) -> Vec<Result<Vec<u8>, String>> {
    sign_on_threads(key, n, true)
}

/// `n` callers of `key` on threads of their own, in whatever order they come.
fn sign_at_once(key: &RemoteKey<&Fake>, n: usize) -> Vec<Result<Vec<u8>, String>> {
    sign_on_threads(key, n, false)
}

/// Each caller's result, or its panic as an error.
fn sign_on_threads(
    key: &RemoteKey<&Fake>,
    n: usize,
    in_order: bool,
) -> Vec<Result<Vec<u8>, String>> {
    std::thread::scope(|s| {
        let callers: Vec<_> = (0..n)
            .map(|i| {
                s.spawn(move || {
                    if in_order {
                        // No sleep decides the order: on a busy machine a
                        // later thread can wake before an earlier one.
                        let limit = std::time::Instant::now() + JOIN_LIMIT;
                        while key.waiting() < i && std::time::Instant::now() < limit {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                    }
                    let attributes = attributes(i);
                    key.sign_request(
                        SCHEME,
                        &endorse_core::request::Request::Authenticode {
                            content: content(),
                            attributes: &attributes,
                        },
                    )
                })
            })
            .collect();
        callers
            .into_iter()
            .map(|caller| match caller.join() {
                Ok(result) => result.map_err(|e| e.to_string()),
                Err(_) => Err("the caller panicked".into()),
            })
            .collect()
    })
}

/// The attributes each item of `list` carries.
fn sent_attributes(list: &[Value]) -> Vec<Vec<u8>> {
    list.iter()
        .map(|item| Base64::decode_vec(item["attributes"].as_str().unwrap()).unwrap())
        .collect()
}

#[test]
fn calls_that_arrive_together_go_as_one_list() {
    let fake = Fake::new(&[]);
    let key = open_gathering(&fake, fixed(), LONG_GATHER);
    let results = sign_in_order(&key, 5);
    for (i, result) in results.into_iter().enumerate() {
        assert_eq!(result.unwrap(), expected(i), "caller {i}");
    }
    let lists = fake.lists();
    assert_eq!(lists.len(), 1);
    assert_eq!(
        sent_attributes(&lists[0]),
        (0..5).map(attributes).collect::<Vec<_>>()
    );
    // The gathering moment is no wait of the kind a ticket makes.
    assert!(slept().is_empty());
}

#[test]
fn more_than_64_go_as_two_lists_without_another_wait() {
    let fake = Fake::new(&[]);
    let key = open_gathering(&fake, fixed(), LONG_GATHER);
    let results = sign_at_once(&key, 70);
    for (i, result) in results.into_iter().enumerate() {
        assert_eq!(result.unwrap(), expected(i), "caller {i}");
    }
    let lists = fake.lists();
    let mut sizes: Vec<usize> = lists.iter().map(Vec::len).collect();
    sizes.sort();
    assert_eq!(sizes, [6, 64]);
    let mut all: Vec<Vec<u8>> = lists.iter().flat_map(|l| sent_attributes(l)).collect();
    all.sort();
    let mut asked: Vec<Vec<u8>> = (0..70).map(attributes).collect();
    asked.sort();
    assert_eq!(all, asked);
    // The rest went at once, not after a gathering moment of their own.
    let log = fake.log.borrow();
    let posts: Vec<std::time::Instant> = log
        .iter()
        .filter(|l| l.method == Method::Post)
        .map(|l| l.at)
        .collect();
    let apart = posts[1]
        .duration_since(posts[0])
        .max(posts[0].duration_since(posts[1]));
    assert!(apart < LONG_GATHER / 2, "{apart:?}");
}

#[test]
fn calls_while_a_list_is_in_flight_go_as_the_next() {
    // The first request is held until a second comes, so the second must
    // go without waiting for the first to finish.
    let fake = Fake {
        hold_first: true,
        ..Fake::new(&[])
    };
    let key = open_gathering(&fake, fixed(), GATHER_WAIT);
    std::thread::scope(|s| {
        let first = s.spawn(|| {
            let attributes = attributes(0);
            key.sign_request(
                SCHEME,
                &endorse_core::request::Request::Authenticode {
                    content: b"content",
                    attributes: &attributes,
                },
            )
        });
        drop(
            fake.posted
                .wait_while(fake.posts.lock().unwrap(), |n| *n == 0)
                .unwrap(),
        );
        let attributes = attributes(1);
        let second = key
            .sign_request(
                SCHEME,
                &endorse_core::request::Request::Authenticode {
                    content: b"content",
                    attributes: &attributes,
                },
            )
            .unwrap();
        assert_eq!(second, expected(1));
        assert_eq!(first.join().unwrap().unwrap(), expected(0));
    });
    let lists = fake.lists();
    assert_eq!(lists.len(), 2);
    assert!(lists.iter().all(|l| l.len() == 1));
}

#[test]
fn a_failed_item_fails_only_its_caller() {
    let fake = Fake::new(&[]);
    fake.fail_index.set(Some(1));
    let key = open_gathering(&fake, fixed(), LONG_GATHER);
    let results = sign_in_order(&key, 3);
    assert_eq!(results[0].as_ref().unwrap(), &expected(0));
    assert_eq!(
        results[1].as_ref().unwrap_err(),
        "the signing server: the token was unplugged"
    );
    assert_eq!(results[2].as_ref().unwrap(), &expected(2));
    assert_eq!(fake.lists().len(), 1);
}

#[test]
fn an_answer_with_the_wrong_number_of_items_fails_every_caller() {
    let fake = Fake::new(&[]);
    fake.short.set(true);
    let key = open_gathering(&fake, fixed(), LONG_GATHER);
    let results = sign_in_order(&key, 3);
    let errors: Vec<&String> = results.iter().map(|r| r.as_ref().unwrap_err()).collect();
    assert!(
        errors[0].contains("its finished ticket isn't what endorse expects"),
        "{}",
        errors[0]
    );
    assert!(errors.iter().all(|e| *e == errors[0]), "{errors:?}");
}

#[test]
fn a_proof_that_doesnt_hold_fails_only_its_caller() {
    let fake = Fake::with_log();
    let log = fake.audit.as_ref().unwrap();
    log.spoil.set(Spoil::FlippedProof);
    fake.spoil_index.set(Some(1));
    let options = RemoteOptions {
        gather_wait: LONG_GATHER,
        log_keys: log.keys(),
        ..options(fixed())
    };
    let key = RemoteKey::open_with(&fake, &options, sleep, now).unwrap();
    let results = sign_in_order(&key, 3);
    assert_eq!(results[0].as_ref().unwrap(), &expected(0));
    let err = results[1].as_ref().unwrap_err();
    assert!(
        err.contains("doesn't prove the signature was recorded in its audit log"),
        "{err}"
    );
    assert_eq!(results[2].as_ref().unwrap(), &expected(2));
    // The largest checkpoint checked is kept: the log's five lines and
    // the list's three.
    let note = key.log_checkpoint().unwrap();
    let text = tlog::open_note(&note, &[&log.key()]).unwrap();
    assert_eq!(Checkpoint::parse(text).unwrap().size, 8);
}

#[test]
fn a_refused_request_fails_every_caller_alike() {
    let fake = Fake::new(&[Answer::Refused(403, None, "you may not sign with the key")]);
    let key = open_gathering(&fake, fixed(), LONG_GATHER);
    for result in sign_in_order(&key, 3) {
        assert_eq!(
            result.unwrap_err(),
            "the signing server: you may not sign with the key"
        );
    }
    assert_eq!(fake.lists().len(), 1);
}

#[test]
fn a_list_that_never_finishes_is_withdrawn_once() {
    let mut fake = Fake::new(&[]);
    fake.never_finishes = true;
    let key = open_gathering(&fake, fixed(), LONG_GATHER);
    let results = sign_in_order(&key, 3);
    let errors: Vec<String> = results.into_iter().map(Result::unwrap_err).collect();
    assert!(errors[0].contains("within 30 minutes"), "{}", errors[0]);
    assert!(errors.iter().all(|e| *e == errors[0]), "{errors:?}");
    let deletes = fake
        .server_requests()
        .into_iter()
        .filter(|(m, _)| *m == Method::Delete)
        .count();
    assert_eq!(deletes, 1);
}

#[test]
fn a_refused_token_and_a_busy_server_are_handled_once_for_a_list() {
    let fake = Fake::new(&[Answer::Refused(401, None, "token refused: expired")]);
    let key = open_gathering(&fake, github(), LONG_GATHER);
    for (i, result) in sign_in_order(&key, 3).into_iter().enumerate() {
        assert_eq!(result.unwrap(), expected(i));
    }
    assert_eq!(fake.github_tokens.get(), 2);
    let lists = fake.lists();
    assert_eq!(lists.len(), 2);
    assert!(lists.iter().all(|l| l.len() == 3));
    let log = fake.log.borrow();
    let keys: Vec<&str> = log
        .iter()
        .filter(|l| l.method == Method::Post)
        .map(|l| l.header("Idempotency-Key").unwrap())
        .collect();
    assert_eq!(keys[0], keys[1]);
    drop(log);

    let fake = Fake::new(&[Answer::Refused(503, Some("2"), "busy")]);
    let key = open_gathering(&fake, fixed(), LONG_GATHER);
    for (i, result) in sign_in_order(&key, 3).into_iter().enumerate() {
        assert_eq!(result.unwrap(), expected(i));
    }
    let lists = fake.lists();
    assert_eq!(lists.len(), 2);
    assert!(lists.iter().all(|l| l.len() == 3));
}

#[test]
fn no_secret_reaches_any_callers_error() {
    let echo = format!("you sent {FIXED_TOKEN} and {HEADER_VALUE}");
    for answer in [
        Answer::Failed(echo.clone()),
        Answer::Refused(403, None, echo.clone().leak()),
    ] {
        let fake = Fake::new(&[answer]);
        let key = open_gathering(&fake, fixed(), LONG_GATHER);
        for result in sign_in_order(&key, 3) {
            assert_eq!(
                result.unwrap_err(),
                "the signing server: you sent [hidden] and [hidden]"
            );
        }
    }
}

#[test]
fn a_gatherer_that_panics_leaves_no_caller_waiting() {
    let fake = Fake {
        panics: true,
        ..Fake::new(&[])
    };
    let key = open_gathering(&fake, fixed(), LONG_GATHER);
    let results = sign_in_order(&key, 3);
    // The first caller gathered the list and panicked with the web client.
    assert_eq!(results[0].as_ref().unwrap_err(), "the caller panicked");
    for result in &results[1..] {
        assert_eq!(
            result.as_ref().unwrap_err(),
            "endorse stopped while it was sending this signature's request to the signing server"
        );
    }
}

// ---- Asking about the log ----

/// A tree of `lines` lines; with `changed`, that line is another.
fn log_tree(lines: u64, changed: Option<u64>) -> Tree {
    let mut tree = Tree::new();
    for i in 0..lines {
        let line = if changed == Some(i) {
            format!("{{\"event\":\"signed\",\"n\":{i},\"changed\":true}}")
        } else {
            format!("{{\"event\":\"signed\",\"n\":{i}}}")
        };
        tree.push(tlog::leaf_hash(line.as_bytes()));
    }
    tree
}

/// The log's Ed25519 key.
fn log_signer() -> Signer {
    Signer::from_seed(ORIGIN, Algorithm::Ed25519, &[5; 32]).unwrap()
}

/// Another Ed25519 key by the same name.
fn other_signer() -> Signer {
    Signer::from_seed(ORIGIN, Algorithm::Ed25519, &[6; 32]).unwrap()
}

/// The checkpoint of the first `size` lines of `tree`, signed by `signers`.
fn log_note(signers: &[&Signer], origin: &str, tree: &Tree, size: u64) -> String {
    let checkpoint = Checkpoint {
        origin: origin.into(),
        size,
        root: tree.root_at(size).unwrap(),
    };
    tlog::sign_note(&checkpoint.to_text(), signers, SIGNED_AT).unwrap()
}

/// What a log server gets wrong in its answers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Lie {
    Nothing,
    FlippedProof,
    SizeDiffers,
    FromDiffers,
    OtherOrigin,
    OtherKey,
    /// Its checkpoints are signed by its Ed25519 key alone.
    NoMlDsa,
}

/// A signing server's audit log, as `GET /v1/log` and
/// `GET /v1/log/consistency` show it.
struct LogServer {
    signer: Signer,
    ml_signer: Signer,
    /// What `GET /v1/log` gives as `keys`, when not the two keys' texts.
    stated: Option<Value>,
    /// The log's lines now.
    tree: Tree,
    lie: Lie,
    /// How many requests are refused with 401 before any is answered.
    refusals: LockedCell<usize>,
    /// When given, every question about consistency is refused with it.
    refuse_with: Option<String>,
    log: Locked<Vec<Logged>>,
    github_tokens: LockedCell<usize>,
}

impl LogServer {
    fn new(tree: Tree) -> Self {
        Self {
            signer: log_signer(),
            ml_signer: ml_dsa_signer(),
            stated: None,
            tree,
            lie: Lie::Nothing,
            refusals: LockedCell::new(0),
            refuse_with: None,
            log: Locked::new(Vec::new()),
            github_tokens: LockedCell::new(0),
        }
    }

    fn lying(tree: Tree, lie: Lie) -> Self {
        Self {
            lie,
            ..Self::new(tree)
        }
    }

    fn paths(&self) -> Vec<String> {
        self.log
            .borrow()
            .iter()
            .filter_map(|l| l.url.strip_prefix(SERVER).map(str::to_string))
            .collect()
    }

    /// The checkpoint of the log now, with the lie told about it.
    fn note(&self) -> String {
        let size = self.tree.size();
        let both = [&self.signer, &self.ml_signer];
        match self.lie {
            Lie::OtherOrigin => log_note(&both, "other.example", &self.tree, size),
            Lie::OtherKey => log_note(
                &[&other_signer(), &self.ml_signer],
                ORIGIN,
                &self.tree,
                size,
            ),
            Lie::NoMlDsa => log_note(&[&self.signer], ORIGIN, &self.tree, size),
            _ => log_note(&both, ORIGIN, &self.tree, size),
        }
    }

    fn keys(&self) -> Vec<Verifier> {
        vec![self.signer.verifier(), self.ml_signer.verifier()]
    }

    fn consistency(&self, from: u64) -> Response {
        if let Some(message) = &self.refuse_with {
            return json_response(403, &[], json!({ "error": message }));
        }
        let size = self.tree.size();
        let Some(mut proof) = self.tree.consistency_proof(from, size) else {
            return json_response(
                409,
                &[],
                json!({
                    "error": format!("the log has {size} lines, fewer than the {from} asked about"),
                    "size": size,
                    "checkpoint": self.note(),
                }),
            );
        };
        if self.lie == Lie::FlippedProof {
            proof[0][7] ^= 0x10;
        }
        let proof: Vec<String> = proof.iter().map(|h| Base64::encode_string(h)).collect();
        json_response(
            200,
            &[],
            json!({
                "from": if self.lie == Lie::FromDiffers { from + 1 } else { from },
                "size": if self.lie == Lie::SizeDiffers { size + 1 } else { size },
                "proof": proof,
                "checkpoint": self.note(),
            }),
        )
    }
}

impl Web for LogServer {
    fn send(&self, request: &Request) -> Result<Response, String> {
        self.log.borrow_mut().push(Logged {
            method: request.method,
            url: request.url.to_string(),
            headers: request
                .headers
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
            body: request.body.to_vec(),
            at: std::time::Instant::now(),
        });
        if request.url.starts_with(GITHUB) {
            let n = self.github_tokens.get() + 1;
            self.github_tokens.set(n);
            return Ok(json_response(
                200,
                &[],
                json!({ "value": format!("github-token-{n}") }),
            ));
        }
        assert_eq!(request.method, Method::Get);
        if self.refusals.get() > 0 {
            self.refusals.set(self.refusals.get() - 1);
            return Ok(json_response(
                401,
                &[],
                json!({ "error": "token refused: expired" }),
            ));
        }
        let path = request
            .url
            .strip_prefix(SERVER)
            .expect("only the server and GitHub are asked");
        if path == "/v1/log" {
            let texts: Vec<String> = self.keys().iter().map(Verifier::to_text).collect();
            let keys = self.stated.clone().unwrap_or_else(|| json!(texts));
            return Ok(json_response(
                200,
                &[],
                json!({ "keys": keys, "checkpoint": self.note() }),
            ));
        }
        let from = path
            .strip_prefix("/v1/log/consistency?from=")
            .unwrap_or_else(|| panic!("unexpected GET {path}"));
        Ok(self.consistency(from.parse().unwrap()))
    }
}

fn open_log(
    server: &LogServer,
    token: TokenSource,
    pinned: Vec<Verifier>,
) -> RemoteLog<&LogServer> {
    let options = RemoteOptions {
        log_keys: pinned,
        ..options(token)
    };
    RemoteLog::open_with(server, &options, sleep, now).unwrap()
}

/// A checkpoint kept from when the honest log had `size` of its lines,
/// and only its Ed25519 key.
fn saved(size: u64) -> String {
    log_note(&[&log_signer()], ORIGIN, &log_tree(size, None), size)
}

/// Both of the log's keys, as a profile pins them.
fn pinned() -> Vec<Verifier> {
    vec![log_signer().verifier(), ml_dsa_signer().verifier()]
}

#[test]
fn a_log_that_grew_keeps_what_the_checkpoint_covers() {
    // The saved checkpoints have only the Ed25519 line, from before the
    // log's second key; the server's current ones have both.
    for key in [pinned(), vec![log_signer().verifier()], Vec::new()] {
        let checked = !key.is_empty();
        for (from, now) in [(5, 8), (1, 8), (0, 8), (8, 8), (0, 0)] {
            let server = LogServer::new(log_tree(now, None));
            let check = open_log(&server, fixed(), key.clone())
                .check(&saved(from))
                .unwrap();
            assert_eq!(check.outcome, Outcome::Grown, "{from} to {now}");
            assert_eq!(check.saved.size, from);
            assert_eq!(check.current.size, now);
            assert_eq!(check.current_note, server.note());
            assert_eq!(check.signatures_checked, checked);
            assert_eq!(server.paths(), [format!("/v1/log/consistency?from={from}")]);
            let log = server.log.borrow();
            assert_eq!(
                log[0].header("Authorization"),
                Some(format!("Bearer {FIXED_TOKEN}").as_str())
            );
            assert_eq!(log[0].header("CF-Access-Client-Secret"), Some(HEADER_VALUE));
        }
    }
}

#[test]
fn a_log_with_fewer_lines_lost_some() {
    for key in [pinned(), Vec::new()] {
        let server = LogServer::new(log_tree(3, None));
        let check = open_log(&server, fixed(), key.clone())
            .check(&saved(5))
            .unwrap();
        assert_eq!(check.outcome, Outcome::Removed);
        assert_eq!(check.current.size, 3);
        assert_eq!(check.signatures_checked, !key.is_empty());
    }
}

#[test]
fn a_current_checkpoint_must_be_signed_by_every_pinned_key() {
    // A saved one-signature checkpoint is enough, but the server's current
    // one must carry a line by each pinned key.
    let server = LogServer::lying(log_tree(8, None), Lie::NoMlDsa);
    let err = open_log(&server, fixed(), pinned())
        .check(&saved(5))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains(&format!(
            "its checkpoint: the note isn't signed by the key {}",
            ml_dsa_signer().verifier().describe()
        )),
        "{err}"
    );
    // The profile that pins the Ed25519 key alone takes it.
    let check = open_log(&server, fixed(), vec![log_signer().verifier()])
        .check(&saved(5))
        .unwrap();
    assert_eq!(check.outcome, Outcome::Grown);

    // A saved checkpoint signed by neither pinned key is refused.
    let server = LogServer::new(log_tree(8, None));
    let theirs = log_note(&[&other_signer()], ORIGIN, &log_tree(5, None), 5);
    let err = open_log(&server, fixed(), pinned())
        .check(&theirs)
        .unwrap_err()
        .to_string();
    assert!(
        err.starts_with("the saved checkpoint isn't one of this log's: the note isn't signed by"),
        "{err}"
    );
    // One signed by both is taken too.
    let both = log_note(
        &[&log_signer(), &ml_dsa_signer()],
        ORIGIN,
        &log_tree(5, None),
        5,
    );
    let check = open_log(&server, fixed(), pinned()).check(&both).unwrap();
    assert_eq!(check.outcome, Outcome::Grown);
}

#[test]
fn a_log_whose_early_lines_differ_was_changed() {
    // The server's proof is honest about its own tree, which differs from
    // the one the checkpoint was made over in its second line.
    for key in [pinned(), Vec::new()] {
        for now in [8, 5] {
            let server = LogServer::new(log_tree(now, Some(1)));
            let check = open_log(&server, fixed(), key.clone())
                .check(&saved(5))
                .unwrap();
            assert_eq!(check.outcome, Outcome::Changed, "{now}");
            assert_eq!(check.current.size, now);
        }
    }
    let server = LogServer::lying(log_tree(8, None), Lie::FlippedProof);
    let check = open_log(&server, fixed(), pinned())
        .check(&saved(5))
        .unwrap();
    assert_eq!(check.outcome, Outcome::Changed);
}

#[test]
fn an_answer_that_doesnt_fit_the_question_is_refused() {
    let other = other_signer().verifier();
    for (lie, key, expected) in [
        (
            Lie::SizeDiffers,
            Vec::new(),
            "its checkpoint is for 8 lines, but its proof for 9",
        ),
        (
            Lie::FromDiffers,
            pinned(),
            "its proof starts from 6 lines, not the saved checkpoint's 5",
        ),
        (
            Lie::OtherOrigin,
            Vec::new(),
            "its checkpoint is for the log \"other.example\", and the saved one for \
             \"sign.example.test\"",
        ),
        (
            Lie::OtherKey,
            pinned(),
            "its checkpoint: the note isn't signed by the key sign.example.test+",
        ),
    ] {
        let server = LogServer::lying(log_tree(8, None), lie);
        let err = open_log(&server, fixed(), key)
            .check(&saved(5))
            .unwrap_err()
            .to_string();
        assert!(
            err.starts_with(
                "the signing server's answer doesn't show what became of the lines the saved \
                 checkpoint covers: "
            ),
            "{lie:?}: {err}"
        );
        assert!(err.contains(expected), "{lie:?}: {err}");
    }

    // Unchecked, another key's checkpoint is taken as the server gives it.
    let server = LogServer::lying(log_tree(8, None), Lie::OtherKey);
    let check = open_log(&server, fixed(), Vec::new())
        .check(&saved(5))
        .unwrap();
    assert_eq!(check.outcome, Outcome::Grown);
    assert!(!check.signatures_checked);

    // A log of the right size under another key's checkpoint, when that
    // other key is the one pinned: the saved checkpoint is refused first.
    let server = LogServer::new(log_tree(8, None));
    let err = open_log(&server, fixed(), vec![other])
        .check(&saved(5))
        .unwrap_err()
        .to_string();
    assert!(
        err.starts_with(
            "the saved checkpoint isn't one of this log's: the note isn't signed by the key"
        ),
        "{err}"
    );
    assert!(server.paths().is_empty(), "{:?}", server.paths());
}

#[test]
fn a_saved_file_must_be_a_checkpoint() {
    let server = LogServer::new(log_tree(8, None));
    let not_a_checkpoint = tlog::sign_note("hello\n", &[&log_signer()], SIGNED_AT).unwrap();
    for (text, expected) in [
        ("hello\n", "not a signed note"),
        ("", "not a signed note"),
        (not_a_checkpoint.as_str(), "not a checkpoint"),
    ] {
        for key in [pinned(), Vec::new()] {
            let err = open_log(&server, fixed(), key)
                .check(text)
                .unwrap_err()
                .to_string();
            assert!(
                err.starts_with("the file to check against isn't a saved checkpoint: "),
                "{err}"
            );
            assert!(err.contains(expected), "{err}");
        }
    }

    // A checkpoint of another log, by another key of the same name.
    let theirs = log_note(&[&other_signer()], ORIGIN, &log_tree(5, None), 5);
    let err = open_log(&server, fixed(), pinned())
        .check(&theirs)
        .unwrap_err()
        .to_string();
    assert!(
        err.starts_with("the saved checkpoint isn't one of this log's: "),
        "{err}"
    );
    // And of a log by another name, signed by this log's key.
    let renamed = log_note(&[&log_signer()], "other.example", &log_tree(5, None), 5);
    let err = open_log(&server, fixed(), pinned())
        .check(&renamed)
        .unwrap_err()
        .to_string();
    assert!(err.contains("it is for the log \"other.example\""), "{err}");
    assert!(server.paths().is_empty(), "{:?}", server.paths());
}

#[test]
fn show_gives_the_logs_keys_and_checkpoint() {
    let server = LogServer::new(log_tree(8, None));
    let [ed, ml] = <[Verifier; 2]>::try_from(pinned()).unwrap();
    for (key, unpinned) in [
        (pinned(), vec![]),
        (vec![ed.clone()], vec![ml.clone()]),
        (vec![ml.clone()], vec![ed.clone()]),
        (Vec::new(), pinned()),
    ] {
        let state = open_log(&server, fixed(), key.clone()).show().unwrap();
        assert_eq!(state.keys, pinned());
        assert_eq!(state.unpinned, unpinned, "{key:?}");
        assert_eq!(state.checkpoint.size, 8);
        assert_eq!(state.checkpoint.origin, ORIGIN);
        assert_eq!(state.note, server.note());
        assert_eq!(state.signature_checked, !key.is_empty());
    }

    // A pinned key the server doesn't state.
    let other = Signer::from_seed(ORIGIN, Algorithm::MlDsa44, &[6; 32])
        .unwrap()
        .verifier();
    let err = open_log(&server, fixed(), vec![ed.clone(), other.clone()])
        .show()
        .unwrap_err()
        .to_string();
    assert_eq!(
        err,
        format!(
            "the signing server at {SERVER} gives {} and {} as its audit log's keys, but the \
             profile's `log_key` pins {}, which isn't among them: the server's log isn't the \
             one the profile's `log_key` names",
            ed.describe(),
            ml.describe(),
            other.describe()
        )
    );
    // No error quotes a whole ML-DSA-44 key.
    assert!(err.len() < 600, "{err}");
}

#[test]
fn show_refuses_keys_or_a_checkpoint_that_dont_fit() {
    // A checkpoint without a line by one of the keys the server states.
    let server = LogServer::lying(log_tree(8, None), Lie::NoMlDsa);
    let err = open_log(&server, fixed(), Vec::new())
        .show()
        .unwrap_err()
        .to_string();
    assert!(
        err.contains(&format!(
            "gave a checkpoint of its audit log that doesn't open with the keys it gave: the \
             note isn't signed by the key {}",
            ml_dsa_signer().verifier().describe()
        )),
        "{err}"
    );

    let other_name = Signer::from_seed("other.example", Algorithm::MlDsa44, &[5; 32])
        .unwrap()
        .verifier();
    for (stated, expected) in [
        (
            json!([log_signer().verifier().to_text(), other_name.to_text()]),
            "gave keys for its audit log with different names, \"sign.example.test\" and \
             \"other.example\"",
        ),
        (
            json!(["not a key"]),
            "gave a key for its audit log that endorse can't read: not a log's public key",
        ),
        (json!([]), "its audit log's keys"),
        (json!("one key"), "its audit log's keys"),
        (json!([7]), "its audit log's keys"),
    ] {
        let mut server = LogServer::new(log_tree(8, None));
        server.stated = Some(stated.clone());
        let err = open_log(&server, fixed(), Vec::new())
            .show()
            .unwrap_err()
            .to_string();
        assert!(err.contains(expected), "{stated}: {err}");
    }

    // A server that states only its Ed25519 key, as one from before the
    // second key did, is shown as it is.
    let mut server = LogServer::lying(log_tree(8, None), Lie::NoMlDsa);
    server.stated = Some(json!([log_signer().verifier().to_text()]));
    let state = open_log(&server, fixed(), vec![log_signer().verifier()])
        .show()
        .unwrap();
    assert_eq!(state.keys, [log_signer().verifier()]);
    assert!(state.unpinned.is_empty());
}

#[test]
fn asking_about_the_log_refreshes_githubs_token_once() {
    let server = LogServer::new(log_tree(8, None));
    server.refusals.set(1);
    let check = open_log(&server, github(), pinned())
        .check(&saved(5))
        .unwrap();
    assert_eq!(check.outcome, Outcome::Grown);
    assert_eq!(server.github_tokens.get(), 2);
    let log = server.log.borrow();
    let asked: Vec<Option<&str>> = log
        .iter()
        .filter(|l| l.url.starts_with(SERVER))
        .map(|l| l.header("Authorization"))
        .collect();
    assert_eq!(
        asked,
        [Some("Bearer github-token-1"), Some("Bearer github-token-2")]
    );
    drop(log);

    let server = LogServer::new(log_tree(8, None));
    server.refusals.set(2);
    let err = open_log(&server, github(), Vec::new())
        .show()
        .unwrap_err()
        .to_string();
    assert_eq!(err, "the signing server: token refused: expired");
    assert_eq!(server.github_tokens.get(), 2);

    // A fixed token isn't fetched again.
    let server = LogServer::new(log_tree(8, None));
    server.refusals.set(1);
    let err = open_log(&server, fixed(), Vec::new())
        .check(&saved(5))
        .unwrap_err()
        .to_string();
    assert_eq!(err, "the signing server: token refused: expired");
    assert_eq!(server.paths().len(), 1);
}

#[test]
fn no_secret_is_quoted_when_asking_about_the_log() {
    let mut server = LogServer::new(log_tree(8, None));
    server.refuse_with = Some(format!("you sent {FIXED_TOKEN} and {HEADER_VALUE}"));
    let err = open_log(&server, fixed(), Vec::new())
        .check(&saved(5))
        .unwrap_err()
        .to_string();
    assert_eq!(err, "the signing server: you sent [hidden] and [hidden]");

    // Keys named after the token, quoted when they aren't the ones pinned.
    let mut server = LogServer::new(log_tree(8, None));
    server.signer = Signer::from_seed(FIXED_TOKEN, Algorithm::Ed25519, &[7; 32]).unwrap();
    server.ml_signer = Signer::from_seed(FIXED_TOKEN, Algorithm::MlDsa44, &[7; 32]).unwrap();
    let err = open_log(&server, fixed(), pinned())
        .show()
        .unwrap_err()
        .to_string();
    assert!(err.contains("[hidden]+"), "{err}");
    for secret in [FIXED_TOKEN, HEADER_VALUE] {
        assert!(!err.contains(secret), "{err}");
    }

    // GitHub's tokens, and the runner's.
    let mut server = LogServer::new(log_tree(8, None));
    server.refuse_with = Some("you sent github-token-1 and runner-request-token".into());
    let err = open_log(&server, github(), Vec::new())
        .check(&saved(5))
        .unwrap_err()
        .to_string();
    assert_eq!(err, "the signing server: you sent [hidden] and [hidden]");
}
