//! The Certum SimplySign client against a fake Certum service. The fake
//! follows the flow ssign documents: a CAS login with cookies and
//! redirects, then asynchronous card, certificate and signature tasks. It
//! signs with the test key, so a file signed through it must match the
//! same file signed from PEM byte for byte.
#![cfg(feature = "certum")]

mod common;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fs;
use std::time::Duration;

use common::{Locked, Scratch, fixture, sign_digest_with_test_key, test_key};
use der::DecodePem;
use endorse_core::authenticode::SignOptions;
use endorse_core::backend::RustCrypto;
use endorse_core::certum::{
    CertumKey, CertumOptions, Method, Otp, Request, Response, SavedSession, Web,
};
use endorse_core::totp::Totp;
use endorse_core::{DigestAlgorithm, Error, KeySource, Scheme, pe};
use serde_json::{Value, json};
use x509_cert::Certificate;
use zeroize::Zeroizing;

const ENDPOINT: &str = "https://certum.test";
const EMAIL: &str = "signer@example.com";
const CODE: &str = "123456";
// base32 of "12345678901234567890123456789012"
const SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
const CLIENT_ID: &str = "client-id";
const CLIENT_SECRET: &str = "client-secret";
const TOKEN: &str = "AT-1";
const EXECUTION: &str = "e1&x=";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    /// The login form is answered with a redirect to another host.
    LoginRedirectsAway(u16),
    /// A task's poll link points at another host.
    TaskLinkAway,
    TaskFails,
    /// The signature doesn't match the certificate.
    BadSignature,
    /// The token stops working before signing.
    ExpiredForSigning,
}

#[derive(Debug)]
struct Logged {
    url: String,
    authorization: Option<String>,
    cookie: Option<String>,
}

struct Fake {
    cards: Value,
    fault: Fault,
    log: Locked<Vec<Logged>>,
    /// Task results by number: content type and body.
    tasks: Locked<Vec<(String, Vec<u8>)>>,
    /// Answers to signature requests before one is taken: a status, and
    /// `Retry-After` if given.
    refuse_signing: Locked<VecDeque<(u16, Option<&'static str>)>>,
    /// The same for polls of a task.
    refuse_polls: Locked<VecDeque<(u16, Option<&'static str>)>>,
    signing: Locked<Signing>,
    /// A signature request is held until this many are in progress.
    meet: usize,
}

/// Signatures taken whose result hasn't been fetched.
#[derive(Default)]
struct Signing {
    tasks: Vec<usize>,
    /// The most in progress at once.
    most: usize,
}

impl Fake {
    fn new() -> Self {
        Self::with(Fault::None)
    }

    fn with(fault: Fault) -> Self {
        Self {
            cards: json!([{"cardno": "1001", "label": "Code Signing", "profile": "C", "pinrequired": false}]),
            fault,
            log: Locked::new(Vec::new()),
            tasks: Locked::new(Vec::new()),
            refuse_signing: Locked::new(VecDeque::new()),
            refuse_polls: Locked::new(VecDeque::new()),
            signing: Locked::new(Signing::default()),
            meet: 1,
        }
    }

    /// Signature requests made, whatever the answer.
    fn signature_requests(&self) -> usize {
        self.log
            .borrow()
            .iter()
            .filter(|l| l.url.ends_with("/certificates/signature"))
            .count()
    }

    fn refusal(status: u16, retry_after: Option<&str>) -> Response {
        let mut headers = vec![("Content-Type", "application/json")];
        headers.extend(retry_after.map(|r| ("Retry-After", r)));
        response(
            status,
            &headers,
            json!({"message": "slow down"}).to_string().into_bytes(),
        )
    }

    fn cards(mut self, cards: Value) -> Self {
        self.cards = cards;
        self
    }

    /// Requests that went anywhere but the fake Certum.
    fn elsewhere(&self) -> Vec<String> {
        self.log
            .borrow()
            .iter()
            .filter(|l| !l.url.starts_with(&format!("{ENDPOINT}/")))
            .map(|l| l.url.clone())
            .collect()
    }

    fn task(&self, content_type: &str, body: Vec<u8>) -> Response {
        self.numbered_task(content_type, body).0
    }

    /// A task, and its number.
    fn numbered_task(&self, content_type: &str, body: Vec<u8>) -> (Response, usize) {
        let mut tasks = self.tasks.borrow_mut();
        tasks.push((content_type.to_string(), body));
        let n = tasks.len();
        let link = if self.fault == Fault::TaskLinkAway {
            format!("https://evil.test/scs1/task/{n}")
        } else {
            format!("/scs1/card/v1/task/{n}")
        };
        let response = json_response(
            202,
            json!({"state": "pending", "atom:link": link, "ping-after": 100}),
        );
        (response, n)
    }

    fn login_page() -> Response {
        let html = format!(
            r#"<html><form method="post"><input type="hidden" name="execution" value="{}"/>
            <input type="hidden" name="_eventId" value="submit"/></form></html>"#,
            EXECUTION.replace('&', "&amp;")
        );
        response(200, &[("Content-Type", "text/html")], html.into_bytes())
    }

    fn code_ok(password: &str) -> bool {
        if password == CODE {
            return true;
        }
        let totp = Totp::parse(SEED).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        [now, now - 30]
            .iter()
            .any(|t| *totp.code_at(*t) == *password)
    }
}

fn response(status: u16, headers: &[(&str, &str)], body: Vec<u8>) -> Response {
    Response {
        status,
        headers: headers
            .iter()
            .map(|(n, v)| ((*n).to_string(), (*v).to_string()))
            .collect(),
        body: Zeroizing::new(body),
    }
}

fn json_response(status: u16, value: Value) -> Response {
    response(
        status,
        &[("Content-Type", "application/json")],
        value.to_string().into_bytes(),
    )
}

fn redirect(status: u16, location: &str, cookie: Option<&str>) -> Response {
    let mut headers = vec![("Location", location)];
    if let Some(c) = cookie {
        headers.push(("Set-Cookie", c));
    }
    response(status, &headers, Vec::new())
}

fn form(body: &[u8]) -> Vec<(String, String)> {
    String::from_utf8_lossy(body)
        .split('&')
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (decode(k), decode(v))
        })
        .collect()
}

fn decode(text: &str) -> String {
    let mut out = Vec::new();
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            out.push(u8::from_str_radix(&text[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(if b[i] == b'+' { b' ' } else { b[i] });
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

fn get<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn header<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request
        .headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

impl Web for Fake {
    fn send(&self, request: &Request) -> Result<Response, String> {
        self.log.borrow_mut().push(Logged {
            url: request.url.to_string(),
            authorization: header(request, "Authorization").map(str::to_string),
            cookie: header(request, "Cookie").map(str::to_string),
        });
        let Some(rest) = request.url.strip_prefix(ENDPOINT) else {
            return Err("no such host".into());
        };
        let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
        let query = form(query.as_bytes());
        let cookie = header(request, "Cookie").unwrap_or("");
        let bearer = header(request, "Authorization") == Some(&format!("Bearer {TOKEN}"));
        let redirect_uri = format!("{ENDPOINT}/redirect");

        Ok(match (request.method, path) {
            (Method::Get, "/idp/oauth2.0/authorize") => {
                assert_eq!(get(&query, "client_id"), Some(CLIENT_ID));
                assert_eq!(get(&query, "redirect_uri"), Some(redirect_uri.as_str()));
                assert_eq!(get(&query, "response_type"), Some("code"));
                if cookie.contains("TGC=t1") {
                    redirect(302, "https://CERTUM.test:443/redirect?code=OC-1", None)
                } else {
                    redirect(
                        302,
                        "/idp/login?service=https%3A%2F%2Fcertum.test%2Fidp%2Foauth2.0%2FcallbackAuthorize",
                        Some("JSESSIONID=s1; Path=/idp; Secure; HttpOnly"),
                    )
                }
            }
            (Method::Get, "/idp/login") if cookie.contains("JSESSIONID=s1") => Self::login_page(),
            (Method::Post, "/idp/login") if cookie.contains("JSESSIONID=s1") => {
                assert!(get(&query, "service").is_some(), "posted to the page's URL");
                let fields = form(&request.body);
                assert_eq!(get(&fields, "execution"), Some(EXECUTION));
                assert_eq!(get(&fields, "_eventId"), Some("submit"));
                let ok = get(&fields, "username") == Some(EMAIL)
                    && Self::code_ok(get(&fields, "password").unwrap_or(""));
                match self.fault {
                    Fault::LoginRedirectsAway(status) => {
                        redirect(status, "https://evil.test/steal", None)
                    }
                    _ if ok => redirect(
                        302,
                        "callbackAuthorize?ticket=ST-1",
                        Some("TGC=t1; Path=/idp; Secure"),
                    ),
                    // CAS shows the form again.
                    _ => Self::login_page(),
                }
            }
            (Method::Get, "/idp/callbackAuthorize") if cookie.contains("TGC=t1") => redirect(
                302,
                &format!(
                    "/idp/oauth2.0/authorize?response_type=code&client_id={CLIENT_ID}&redirect_uri=https%3A%2F%2Fcertum.test%2Fredirect"
                ),
                None,
            ),
            (Method::Post, "/idp/oauth2.0/accessToken") => {
                if get(&query, "client_id") == Some(CLIENT_ID)
                    && get(&query, "client_secret") == Some(CLIENT_SECRET)
                    && get(&query, "code") == Some("OC-1")
                    && get(&query, "grant_type") == Some("authorization_code")
                {
                    json_response(
                        200,
                        json!({"access_token": TOKEN, "token_type": "bearer", "expires_in": 1800, "refresh_token": "RT-1"}),
                    )
                } else {
                    json_response(401, json!({"error": "invalid_client"}))
                }
            }
            _ if path.starts_with("/card/") || path.starts_with("/scs1/") => {
                if !bearer {
                    return Ok(json_response(401, json!({"message": "unauthorized"})));
                }
                self.card_service(request, path)
            }
            _ => response(404, &[], Vec::new()),
        })
    }
}

impl Fake {
    /// Counts signature task `n` as in progress, then holds the request
    /// until `meet` are, or for a second, long enough for another thread
    /// to send one if it may.
    fn taken(&self, n: usize) {
        {
            let mut signing = self.signing.borrow_mut();
            signing.tasks.push(n);
            signing.most = signing.most.max(signing.tasks.len());
        }
        for _ in 0..200 {
            if self.signing.borrow().tasks.len() >= self.meet {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn card_service(&self, request: &Request, path: &str) -> Response {
        let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match (request.method, segments.as_slice()) {
            (Method::Post, ["card", "v1", "cards", "tasks"]) => {
                self.task("application/json", self.cards.to_string().into_bytes())
            }
            (Method::Post, ["card", "v1", "cards", card, "certificates", "tasks"]) => {
                assert_eq!(*card, "1001");
                let pem = fs::read(fixture("leaf.pem")).unwrap();
                let mut body = b"--XYZ\r\nContent-Disposition: form-data; name=\"certificate\"; filename=\"blob\"\r\nContent-Type: application/octet-stream\r\n\r\n".to_vec();
                body.extend_from_slice(&pem);
                body.extend_from_slice(b"\r\n--XYZ--\r\n");
                self.task("multipart/form-data; boundary=XYZ", body)
            }
            (Method::Post, ["card", "v1", "cards", card, "certificates", "signature"]) => {
                assert_eq!(*card, "1001");
                if self.fault == Fault::ExpiredForSigning {
                    return json_response(401, json!({"message": "expired"}));
                }
                if let Some((status, retry_after)) = self.refuse_signing.borrow_mut().pop_front() {
                    return Self::refusal(status, retry_after);
                }
                let body = String::from_utf8_lossy(&request.body).into_owned();
                let pem = fs::read_to_string(fixture("leaf.pem")).unwrap();
                assert!(body.contains(&pem), "the certificate goes back as sent");
                let req_start = body.find("{\"digest").expect("a req part");
                let req: Value = serde_json::Deserializer::from_str(&body[req_start..])
                    .into_iter::<Value>()
                    .next()
                    .unwrap()
                    .unwrap();
                let digest_hex = req["digests"][0].as_str().unwrap().to_string();
                let algorithm = match req["digesttype"].as_str().unwrap() {
                    "SHA256" => DigestAlgorithm::Sha256,
                    "SHA384" => DigestAlgorithm::Sha384,
                    "SHA512" => DigestAlgorithm::Sha512,
                    other => panic!("digest type {other}"),
                };
                let mut signature = sign_digest_with_test_key(algorithm, &unhex(&digest_hex));
                if self.fault == Fault::BadSignature {
                    signature[10] ^= 1;
                }
                let result = json!([{ digest_hex.to_uppercase(): hex(&signature) }]);
                let (task, n) =
                    self.numbered_task("application/json", result.to_string().into_bytes());
                self.taken(n);
                task
            }
            (Method::Get, ["scs1", "card", "v1", "task", n]) => {
                if let Some((status, retry_after)) = self.refuse_polls.borrow_mut().pop_front() {
                    return Self::refusal(status, retry_after);
                }
                if self.fault == Fault::TaskFails {
                    return json_response(
                        200,
                        json!({"state": "failed", "message": "hsm.unavailable"}),
                    );
                }
                json_response(
                    303,
                    json!({"state": "done", "atom:link": format!("/scs1/card/v1/result/{n}")}),
                )
            }
            (Method::Get, ["scs1", "card", "v1", "result", n]) => {
                let n = n.parse::<usize>().unwrap();
                self.signing.borrow_mut().tasks.retain(|t| *t != n);
                let (ct, body) = self.tasks.borrow()[n - 1].clone();
                response(200, &[("Content-Type", &ct)], body)
            }
            _ => response(404, &[], Vec::new()),
        }
    }
}

fn options(otp: Otp<'_>) -> CertumOptions<'_> {
    CertumOptions {
        endpoint: ENDPOINT.into(),
        email: EMAIL.into(),
        otp,
        client_id: Zeroizing::new(CLIENT_ID.into()),
        client_secret: Zeroizing::new(CLIENT_SECRET.into()),
        card: None,
        extra_certificates: vec![
            Certificate::from_pem(fs::read(fixture("intermediate.pem")).unwrap()).unwrap(),
        ],
        limits: endorse_core::certum::LIMITS,
    }
}

fn code() -> Otp<'static> {
    Otp::Code(Zeroizing::new(CODE.into()))
}

fn no_sleep(_: Duration) {}

fn open<'a>(fake: &'a Fake, options: &CertumOptions) -> Result<CertumKey<&'a Fake>, Error> {
    CertumKey::open_with_sleep(fake, options, no_sleep)
}

fn sign(dir: &Scratch, name: &str, key: &dyn KeySource) -> Result<Vec<u8>, Error> {
    let p = dir.path(name);
    fs::copy(fixture("tiny-x86_64.exe"), &p).unwrap();
    pe::sign_file::<RustCrypto>(
        &p,
        &p,
        DigestAlgorithm::Sha256,
        key,
        &SignOptions::default(),
        None,
    )?;
    Ok(fs::read(&p).unwrap())
}

#[test]
fn signs_the_same_bytes_as_the_pem_key() {
    let fake = Fake::new();
    let key = open(&fake, &options(code())).unwrap();
    assert_eq!(key.card(), "1001");
    assert_eq!(key.certificates().len(), 2, "leaf and intermediate");

    let dir = Scratch::new("certum-same");
    let through_certum = sign(&dir, "certum.exe", &key).unwrap();
    let from_pem = sign(&dir, "pem.exe", &test_key()).unwrap();
    assert!(through_certum == from_pem, "the signed files differ");

    // Every digest algorithm reaches Certum by name.
    for alg in [DigestAlgorithm::Sha384, DigestAlgorithm::Sha512] {
        let scheme = Scheme::RsaPkcs1v15(alg);
        let message = vec![7u8; alg.output_len()];
        assert_eq!(
            key.sign(scheme, &message).unwrap(),
            test_key().sign(scheme, &message).unwrap()
        );
    }
    // Certum's keys are RSA.
    let err = key
        .sign(Scheme::Ecdsa(DigestAlgorithm::Sha256), b"message")
        .unwrap_err();
    assert!(matches!(err, Error::Key(_)), "{err}");

    // The bearer token only ever went to the card service, and nothing
    // left the endpoint.
    assert!(fake.elsewhere().is_empty());
    for l in fake.log.borrow().iter() {
        let api = l.url.contains("/card/") || l.url.contains("/scs1/");
        assert_eq!(l.authorization.is_some(), api, "{}", l.url);
        if api {
            assert!(l.cookie.is_none(), "no login cookies on {}", l.url);
        }
    }
}

#[test]
fn logs_in_with_a_code_made_from_the_seed() {
    let fake = Fake::new();
    let key = open(&fake, &options(Otp::Seed(Zeroizing::new(SEED.into())))).unwrap();
    assert_eq!(key.card(), "1001");
}

#[test]
fn login_mistakes_are_explained() {
    let fake = Fake::new();
    let err = open(&fake, &options(Otp::Code(Zeroizing::new("000000".into()))))
        .err()
        .unwrap()
        .to_string();
    assert!(
        err.contains("login was refused") && err.contains("only once"),
        "{err}"
    );

    let mut wrong_secret = options(code());
    wrong_secret.client_secret = Zeroizing::new("nope".into());
    let err = open(&Fake::new(), &wrong_secret).err().unwrap().to_string();
    assert!(
        err.contains("HTTP 401") && err.contains("client ID and secret"),
        "{err}"
    );
    assert!(!err.contains("nope"), "the secret isn't repeated: {err}");

    let mut bad_seed = options(Otp::Seed(Zeroizing::new("not a seed!".into())));
    bad_seed.card = None;
    let err = open(&Fake::new(), &bad_seed).err().unwrap().to_string();
    assert!(err.contains("isn't base32"), "{err}");
}

#[test]
fn redirects_off_certum_are_refused() {
    for status in [302, 307] {
        let fake = Fake::with(Fault::LoginRedirectsAway(status));
        let err = open(&fake, &options(code())).err().unwrap().to_string();
        assert!(err.contains("refusing to follow a link outside"), "{err}");
        assert!(
            fake.elsewhere().is_empty(),
            "{status}: {:?}",
            fake.elsewhere()
        );
    }
}

#[test]
fn task_links_off_certum_are_refused() {
    let fake = Fake::with(Fault::TaskLinkAway);
    let err = open(&fake, &options(code())).err().unwrap().to_string();
    assert!(
        err.contains("refusing to follow a link outside") && err.contains("listing cards"),
        "{err}"
    );
    assert!(fake.elsewhere().is_empty(), "the token stayed home");
}

#[test]
fn task_failures_and_expiry_are_reported() {
    let err = open(&Fake::with(Fault::TaskFails), &options(code()))
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("hsm.unavailable"), "{err}");

    let fake = Fake::with(Fault::ExpiredForSigning);
    let key = open(&fake, &options(code())).unwrap();
    let err = key
        .sign(Scheme::RsaPkcs1v15(DigestAlgorithm::Sha256), &[0; 32])
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("HTTP 401") && err.contains("while signing"),
        "{err}"
    );
}

#[test]
fn a_wrong_signature_is_caught() {
    let fake = Fake::with(Fault::BadSignature);
    let key = open(&fake, &options(code())).unwrap();
    let dir = Scratch::new("certum-bad");
    let err = sign(&dir, "app.exe", &key).unwrap_err();
    assert!(matches!(err, Error::BadSignature(_)), "{err}");
    assert_eq!(
        fs::read(dir.path("app.exe")).unwrap(),
        fs::read(fixture("tiny-x86_64.exe")).unwrap(),
        "the file is left as it was"
    );
}

#[test]
fn choosing_a_card() {
    let two = json!([
        {"cardno": "1001", "label": "Code Signing", "profile": "C"},
        {"cardno": 2002, "label": "Qualified", "profile": "Q"},
    ]);
    let err = open(&Fake::new().cards(two.clone()), &options(code()))
        .err()
        .unwrap()
        .to_string();
    assert!(
        err.contains("several cards")
            && err.contains("1001 Code Signing (profile C)")
            && err.contains("2002"),
        "{err}"
    );

    let mut chosen = options(code());
    chosen.card = Some("1001".into());
    let fake = Fake::new().cards(two.clone());
    let key = open(&fake, &chosen).unwrap();
    assert_eq!(key.card(), "1001");

    chosen.card = Some("3003".into());
    let err = open(&Fake::new().cards(two), &chosen)
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("no card 3003"), "{err}");

    let err = open(&Fake::new().cards(json!([])), &options(code()))
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("no cards"), "{err}");
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A code source that counts how often it's asked.
fn counted_code() -> (Otp<'static>, std::rc::Rc<std::cell::Cell<u32>>) {
    let asked = std::rc::Rc::new(std::cell::Cell::new(0));
    let counter = asked.clone();
    let otp = Otp::Later(Box::new(move || {
        counter.set(counter.get() + 1);
        Ok(Otp::Code(Zeroizing::new(CODE.into())))
    }));
    (otp, asked)
}

fn logins(fake: &Fake) -> usize {
    fake.log
        .borrow()
        .iter()
        .filter(|l| l.url.contains("/idp/"))
        .count()
}

#[test]
fn a_saved_session_is_resumed_without_a_login() {
    let first = Fake::new();
    let key = open(&first, &options(code())).unwrap();
    assert!(!key.resumed());
    let saved = key.session();
    assert_eq!(saved.token.as_str(), TOKEN);
    assert_eq!(saved.card, "1001");
    let left = saved.expires_at - unix_now();
    assert!(
        (1790..=1800).contains(&left),
        "1800 s from expires_in: {left}"
    );

    let second = Fake::new();
    let (otp, asked) = counted_code();
    let key = CertumKey::open_with(&second, &options(otp), Some(saved), no_sleep).unwrap();
    assert!(key.resumed());
    assert_eq!(asked.get(), 0, "no code needed");
    assert_eq!(logins(&second), 0, "no login");
    let scheme = Scheme::RsaPkcs1v15(DigestAlgorithm::Sha256);
    let message = [9u8; 32];
    assert_eq!(
        key.sign(scheme, &message).unwrap(),
        test_key().sign(scheme, &message).unwrap()
    );
}

#[test]
fn an_unusable_saved_session_means_a_login() {
    let saved = |token: &str, expires_at: u64, card: &str| SavedSession {
        token: Zeroizing::new(token.into()),
        expires_at,
        card: card.into(),
    };
    let soon = unix_now() + 30;
    let later = unix_now() + 1000;
    let mut other_card = options(code());
    other_card.card = Some("1001".into());
    for (name, session) in [
        ("nearly expired", saved(TOKEN, soon, "1001")),
        ("refused by Certum", saved("AT-OLD", later, "1001")),
        ("for another card", saved(TOKEN, later, "2002")),
    ] {
        let fake = Fake::new();
        let (otp, asked) = counted_code();
        let mut opts = options(otp);
        opts.card = other_card.card.clone();
        let key = CertumKey::open_with(&fake, &opts, Some(session), no_sleep)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(!key.resumed(), "{name}");
        assert_eq!(asked.get(), 1, "{name}: one code for one login");
        assert!(logins(&fake) > 0, "{name}");
        assert_eq!(key.session().token.as_str(), TOKEN, "{name}: the new token");
    }
}

thread_local! {
    /// The waits a key made on this thread, in order.
    static WAITS: RefCell<Vec<Duration>> = const { RefCell::new(Vec::new()) };
}

fn record_wait(wait: Duration) {
    WAITS.with_borrow_mut(|w| w.push(wait));
}

/// The waits since the last call.
fn waits() -> Vec<Duration> {
    WAITS.with_borrow_mut(std::mem::take)
}

fn millis(list: &[u64]) -> Vec<Duration> {
    list.iter().map(|m| Duration::from_millis(*m)).collect()
}

/// A key on `fake` that records its waits, opened with none recorded.
fn recording(fake: &Fake) -> CertumKey<&Fake> {
    let key = CertumKey::open_with_sleep(fake, &options(code()), record_wait).unwrap();
    waits();
    key
}

/// Signs once and checks the signature.
fn sign_once(key: &CertumKey<&Fake>) -> Result<(), Error> {
    let scheme = Scheme::RsaPkcs1v15(DigestAlgorithm::Sha256);
    let message = [3u8; 32];
    assert_eq!(
        key.sign(scheme, &message)?,
        test_key().sign(scheme, &message).unwrap()
    );
    Ok(())
}

#[test]
fn a_signature_waits_while_certum_says_to_slow_down() {
    // As long as Certum asks; each poll of the task then waits 200 ms.
    let fake = Fake::new();
    let key = recording(&fake);
    fake.refuse_signing.borrow_mut().push_back((429, Some("2")));
    sign_once(&key).unwrap();
    assert_eq!(fake.signature_requests(), 2);
    assert_eq!(waits(), millis(&[2000, 200, 200]));

    // Without a figure, 1 s and then 2 s.
    let fake = Fake::new();
    let key = recording(&fake);
    fake.refuse_signing
        .borrow_mut()
        .extend([(429, None), (429, None)]);
    sign_once(&key).unwrap();
    assert_eq!(fake.signature_requests(), 3);
    assert_eq!(waits(), millis(&[1000, 2000, 200, 200]));
}

#[test]
fn slowing_down_too_often_or_for_too_long_is_an_error() {
    let fake = Fake::new();
    let key = recording(&fake);
    fake.refuse_signing
        .borrow_mut()
        .extend([(429, None), (429, None), (429, None)]);
    let err = sign_once(&key).unwrap_err().to_string();
    assert!(
        err.contains("Certum: HTTP 429: slow down (after 3 attempts)")
            && err.contains("while signing"),
        "{err}"
    );
    assert_eq!(fake.signature_requests(), 3);

    let fake = Fake::new();
    let key = recording(&fake);
    fake.refuse_signing
        .borrow_mut()
        .push_back((429, Some("120")));
    let err = sign_once(&key).unwrap_err().to_string();
    assert!(
        err.contains("Certum: HTTP 429: slow down (asked to wait 120 s)"),
        "{err}"
    );
    assert_eq!(fake.signature_requests(), 1);
    assert!(waits().is_empty());
}

#[test]
fn a_signature_request_is_never_sent_twice_after_a_503() {
    // Certum may have taken it: a second could spend a second signature.
    let fake = Fake::new();
    let key = recording(&fake);
    fake.refuse_signing.borrow_mut().push_back((503, Some("1")));
    let err = sign_once(&key).unwrap_err().to_string();
    assert!(err.contains("Certum: HTTP 503: slow down"), "{err}");
    assert!(!err.contains("attempts"), "{err}");
    assert_eq!(fake.signature_requests(), 1);
    assert!(waits().is_empty());
}

#[test]
fn polls_are_tried_again_after_429_or_503() {
    for (refusal, wait) in [((429, Some("3")), 3000), ((503, None), 1000)] {
        let fake = Fake::new();
        let key = recording(&fake);
        fake.refuse_polls.borrow_mut().push_back(refusal);
        sign_once(&key).unwrap();
        assert_eq!(fake.signature_requests(), 1, "{refusal:?}");
        assert_eq!(waits(), millis(&[200, wait, 200]), "{refusal:?}");
    }
}

#[test]
fn signatures_through_one_key_take_turns_up_to_its_limit() {
    for concurrent in [1, 2] {
        let mut fake = Fake::new();
        // Each signature waits a moment for the other.
        fake.meet = 2;
        let mut opts = options(code());
        opts.limits.concurrent = concurrent;
        let key = CertumKey::open_with_sleep(&fake, &opts, no_sleep).unwrap();
        std::thread::scope(|s| {
            for _ in 0..2 {
                s.spawn(|| sign_once(&key).unwrap());
            }
        });
        let signing = fake.signing.borrow();
        assert!(signing.tasks.is_empty());
        assert_eq!(signing.most, concurrent);
    }
}
