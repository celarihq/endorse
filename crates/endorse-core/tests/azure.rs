//! The Azure Artifact Signing client against a fake service: an Entra
//! token endpoint, the certificate chain, and signing as a long-running
//! operation. The fake signs with the test key, so a file signed through
//! it must match the same file signed from PEM byte for byte.
#![cfg(feature = "azure")]

mod common;

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::fs;
use std::time::Duration;

use base64ct::{Base64, Encoding};
use common::{Locked, LockedCell, Scratch, fixture, sign_digest_with_test_key, test_key};
use der::Encode;
use endorse_core::asn1::{self, constructed, context, sequence, small_integer};
use endorse_core::authenticode::SignOptions;
use endorse_core::azure::{AzureKey, AzureOptions, Credential};
use endorse_core::backend::RustCrypto;
use endorse_core::web::{Method, Request, Response, Web};
use endorse_core::{DigestAlgorithm, Error, KeySource, Scheme, pe};
use serde_json::{Value, json};
use x509_cert::Certificate;
use zeroize::Zeroizing;

const ENDPOINT: &str = "https://eus.codesigning.test";
const AUTHORITY: &str = "https://login.test";
const TENANT: &str = "tenant-1";
const CLIENT_ID: &str = "client-1";
const SECRET: &str = "s3cret~value";
const TOKEN: &str = "eyJ0eXAi.token";
const PROFILE_PATH: &str = "/codesigningaccounts/acct/certificateprofiles/prof";
const API: &str = "api-version=2024-06-15";
const GITHUB: &str = "https://pipelines.github.test/oidc/token?api-version=2.0";
const RUNNER_TOKEN: &str = "runner-token";
const GITHUB_JWT: &str = "eyJhbGciOi.github.jwt";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    /// The chain comes as base64 text, or as PEM.
    ChainBase64,
    ChainPem,
    /// Polls answer "Running" this many times first.
    Slow(usize),
    /// The operation ends as Failed.
    Fails,
    /// Signing is refused with HTTP 403.
    Forbidden,
    /// The service signs with a certificate other than the chain's.
    RolledOver,
}

#[derive(Debug)]
struct Logged {
    method: Method,
    url: String,
    authorization: Option<String>,
    body: Vec<u8>,
}

struct Fake {
    fault: Fault,
    log: Locked<Vec<Logged>>,
    polls: LockedCell<usize>,
    /// Finished signatures by operation number.
    operations: Locked<Vec<Vec<u8>>>,
    /// Answers to requests that start a signature before one is taken: a
    /// status, and `Retry-After` if given.
    refuse_starts: Locked<VecDeque<(u16, Option<&'static str>)>>,
    /// The same for polls.
    refuse_polls: Locked<VecDeque<(u16, Option<&'static str>)>>,
    signing: Locked<Signing>,
    /// A request to start a signature is held until this many are in
    /// progress, or for a second.
    meet: usize,
}

/// Operations started and not yet finished.
#[derive(Default)]
struct Signing {
    operations: Vec<usize>,
    /// The most in progress at once.
    most: usize,
}

fn pem_certs(name: &str) -> Vec<Certificate> {
    Certificate::load_pem_chain(fs::read_to_string(fixture(name)).unwrap().as_bytes()).unwrap()
}

/// A certs-only PKCS#7 SignedData, as `sign/certchain` answers.
fn pkcs7(certs: &[Certificate]) -> Vec<u8> {
    let ders: Vec<Vec<u8>> = certs.iter().map(|c| c.to_der().unwrap()).collect();
    let parts: Vec<&[u8]> = ders.iter().map(Vec::as_slice).collect();
    let data = asn1::oid(der::asn1::ObjectIdentifier::new_unwrap(
        "1.2.840.113549.1.7.1",
    ))
    .unwrap();
    let signed_data = sequence(&[
        &small_integer(1),
        &constructed(asn1::SET, &[]),
        &sequence(&[&data]),
        &constructed(context(0), &parts),
        &constructed(asn1::SET, &[]),
    ]);
    sequence(&[
        &asn1::oid(der::asn1::ObjectIdentifier::new_unwrap(
            "1.2.840.113549.1.7.2",
        ))
        .unwrap(),
        &constructed(context(0), &[&signed_data]),
    ])
}

fn response(status: u16, headers: &[(&str, &str)], body: Vec<u8>) -> Response {
    Response {
        status,
        headers: headers
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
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

fn form(body: &[u8]) -> Vec<(String, String)> {
    String::from_utf8(body.to_vec())
        .unwrap()
        .split('&')
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap();
            (unescape(k), unescape(v))
        })
        .collect()
}

fn unescape(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            out.push(u8::from_str_radix(&text[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

fn header<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request
        .headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

impl Fake {
    fn new() -> Self {
        Self::with(Fault::None)
    }

    fn with(fault: Fault) -> Self {
        Self {
            fault,
            log: Locked::new(Vec::new()),
            polls: LockedCell::new(0),
            operations: Locked::new(Vec::new()),
            refuse_starts: Locked::new(VecDeque::new()),
            refuse_polls: Locked::new(VecDeque::new()),
            signing: Locked::new(Signing::default()),
            meet: 1,
        }
    }

    /// Requests to start a signature, whatever the answer.
    fn starts(&self) -> usize {
        self.log
            .borrow()
            .iter()
            .filter(|l| l.method == Method::Post && l.url.contains(":sign?"))
            .count()
    }

    fn refusal(status: u16, retry_after: Option<&str>) -> Response {
        let mut headers = vec![("Content-Type", "application/json")];
        headers.extend(retry_after.map(|r| ("Retry-After", r)));
        let body = json!({"error": {"code": "TooManyRequests", "message": "slow down"}});
        response(status, &headers, body.to_string().into_bytes())
    }

    /// Counts operation `n` as in progress, then holds the request until
    /// `meet` are, or for a second, long enough for another thread to
    /// start one if it may.
    fn taken(&self, n: usize) {
        {
            let mut signing = self.signing.borrow_mut();
            signing.operations.push(n);
            signing.most = signing.most.max(signing.operations.len());
        }
        for _ in 0..200 {
            if self.signing.borrow().operations.len() >= self.meet {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn token(&self, request: &Request) -> Response {
        assert_eq!(request.method, Method::Post);
        assert_eq!(
            header(request, "Content-Type"),
            Some("application/x-www-form-urlencoded")
        );
        let pairs = form(&request.body);
        let get = |name: &str| {
            pairs
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(get("grant_type"), Some("client_credentials"));
        assert_eq!(get("scope"), Some("https://codesigning.azure.net/.default"));
        if get("client_assertion").is_some() {
            assert_eq!(
                get("client_assertion_type"),
                Some("urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
            );
            assert_eq!(get("client_secret"), None);
            if get("client_id") != Some(CLIENT_ID) || get("client_assertion") != Some(GITHUB_JWT) {
                return json_response(
                    400,
                    json!({
                        "error": "invalid_request",
                        "error_description": "AADSTS70021: No matching federated identity record found for presented assertion.\r\nTrace ID: 9",
                    }),
                );
            }
        } else if get("client_id") != Some(CLIENT_ID) || get("client_secret") != Some(SECRET) {
            return json_response(
                401,
                json!({
                    "error": "invalid_client",
                    "error_description": "AADSTS7000215: Invalid client secret provided.\r\nTrace ID: 9\r\nCorrelation ID: 8",
                }),
            );
        }
        json_response(
            200,
            json!({"token_type": "Bearer", "expires_in": 3599, "access_token": TOKEN}),
        )
    }

    fn certchain(&self) -> Response {
        let mut certs = pem_certs("chain.pem");
        certs.extend(pem_certs("root.pem"));
        // The service needn't put the leaf first.
        certs.rotate_left(1);
        let der = pkcs7(&certs);
        let body = match self.fault {
            Fault::ChainBase64 => Base64::encode_string(&der).into_bytes(),
            Fault::ChainPem => format!(
                "-----BEGIN PKCS7-----\n{}\n-----END PKCS7-----\n",
                Base64::encode_string(&der)
                    .as_bytes()
                    .chunks(64)
                    .map(|c| std::str::from_utf8(c).unwrap())
                    .collect::<Vec<_>>()
                    .join("\n")
            )
            .into_bytes(),
            _ => der,
        };
        response(200, &[("Content-Type", "application/pkcs7-mime")], body)
    }

    fn start(&self, request: &Request) -> Response {
        if self.fault == Fault::Forbidden {
            return json_response(
                403,
                json!({"error": {"code": "Forbidden", "message": "The client does not have authorization"}}),
            );
        }
        if let Some((status, retry_after)) = self.refuse_starts.borrow_mut().pop_front() {
            return Self::refusal(status, retry_after);
        }
        assert_eq!(header(request, "Content-Type"), Some("application/json"));
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let alg = match body["signatureAlgorithm"].as_str().unwrap() {
            "RS256" => DigestAlgorithm::Sha256,
            "RS384" => DigestAlgorithm::Sha384,
            "RS512" => DigestAlgorithm::Sha512,
            other => panic!("unexpected algorithm {other}"),
        };
        let digest = Base64::decode_vec(body["digest"].as_str().unwrap()).unwrap();
        let signature = sign_digest_with_test_key(alg, &digest);
        let n = {
            let mut ops = self.operations.borrow_mut();
            ops.push(signature);
            ops.len()
        };
        self.taken(n);
        json_response(
            202,
            json!({"id": format!("op-{n}"), "status": "InProgress"}),
        )
    }

    fn poll(&self, id: &str) -> Response {
        if let Some((status, retry_after)) = self.refuse_polls.borrow_mut().pop_front() {
            return Self::refusal(status, retry_after);
        }
        let n: usize = id.strip_prefix("op-").unwrap().parse().unwrap();
        let polls = self.polls.get() + 1;
        self.polls.set(polls);
        if let Fault::Slow(times) = self.fault
            && polls <= times
        {
            return response(
                200,
                &[("Retry-After", "1")],
                json!({"id": id, "status": "Running"})
                    .to_string()
                    .into_bytes(),
            );
        }
        if self.fault == Fault::Fails {
            return json_response(
                200,
                json!({"id": id, "status": "Failed", "error": {"code": "SigningFailed", "message": "the HSM said no"}}),
            );
        }
        let cert = if self.fault == Fault::RolledOver {
            pem_certs("tsa.pem").remove(0)
        } else {
            pem_certs("leaf.pem").remove(0)
        };
        let signature = self.operations.borrow()[n - 1].clone();
        self.signing.borrow_mut().operations.retain(|op| *op != n);
        json_response(
            200,
            json!({"id": id, "status": "Succeeded", "result": {
                "signature": Base64::encode_string(&signature),
                "signingCertificate": Base64::encode_string(&cert.to_der().unwrap()),
            }}),
        )
    }
}

impl Web for Fake {
    fn send(&self, request: &Request) -> Result<Response, String> {
        let url = request.url.as_str().to_string();
        self.log.borrow_mut().push(Logged {
            method: request.method,
            url: url.clone(),
            authorization: header(request, "Authorization").map(str::to_string),
            body: request.body.to_vec(),
        });
        if url == format!("{AUTHORITY}/{TENANT}/oauth2/v2.0/token") {
            return Ok(self.token(request));
        }
        if url.starts_with(GITHUB) {
            assert_eq!(request.method, Method::Get);
            assert_eq!(
                url,
                format!("{GITHUB}&audience=api%3A%2F%2FAzureADTokenExchange")
            );
            return Ok(
                if header(request, "Authorization") == Some(&format!("bearer {RUNNER_TOKEN}")) {
                    json_response(200, json!({"count": 1, "value": GITHUB_JWT}))
                } else {
                    json_response(401, json!({"message": "Bad credentials"}))
                },
            );
        }
        let Some(rest) = url.strip_prefix(&format!("{ENDPOINT}{PROFILE_PATH}")) else {
            return Ok(json_response(
                404,
                json!({"error": {"code": "NotFound", "message": "no such profile"}}),
            ));
        };
        if header(request, "Authorization") != Some(&format!("Bearer {TOKEN}")) {
            return Ok(json_response(
                401,
                json!({"error": {"code": "Unauthorized"}}),
            ));
        }
        let (path, query) = rest.split_once('?').unwrap();
        assert_eq!(query, API);
        Ok(match (request.method, path) {
            (Method::Get, "/sign/certchain") => self.certchain(),
            (Method::Post, ":sign") => self.start(request),
            (Method::Get, p) if p.starts_with("/sign/") => self.poll(&p["/sign/".len()..]),
            _ => panic!("unexpected request {url}"),
        })
    }
}

fn options() -> AzureOptions {
    AzureOptions {
        endpoint: ENDPOINT.into(),
        account: "acct".into(),
        profile: "prof".into(),
        credential: Credential::ClientSecret {
            tenant_id: TENANT.into(),
            client_id: CLIENT_ID.into(),
            secret: Zeroizing::new(SECRET.into()),
        },
        authority: AUTHORITY.into(),
        limits: endorse_core::azure::LIMITS,
    }
}

thread_local! {
    static SLEPT: Cell<Duration> = const { Cell::new(Duration::ZERO) };
}

fn count_sleep(d: Duration) {
    SLEPT.with(|s| s.set(s.get() + d));
}

fn open<'a>(fake: &'a Fake, options: &AzureOptions) -> Result<AzureKey<&'a Fake>, Error> {
    AzureKey::open_with_sleep(fake, options, count_sleep)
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
    let key = open(&fake, &options()).unwrap();
    assert_eq!(
        key.certificates(),
        test_key().certificates(),
        "leaf and intermediate, in order, without the root"
    );
    // The token's hour, less two minutes' margin.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!((now + 3470..=now + 3480).contains(&key.expires_at()));

    let dir = Scratch::new("azure-same");
    let through_azure = sign(&dir, "azure.exe", &key).unwrap();
    let from_pem = sign(&dir, "pem.exe", &test_key()).unwrap();
    assert!(through_azure == from_pem, "the signed files differ");

    for alg in [DigestAlgorithm::Sha384, DigestAlgorithm::Sha512] {
        let scheme = Scheme::RsaPkcs1v15(alg);
        let message = vec![7u8; alg.output_len()];
        assert_eq!(
            key.sign(scheme, &message).unwrap(),
            test_key().sign(scheme, &message).unwrap()
        );
    }
    // The service's keys are RSA; nothing is sent for another scheme.
    let sent = fake.log.borrow().len();
    let err = key
        .sign(Scheme::Ecdsa(DigestAlgorithm::Sha256), b"message")
        .unwrap_err();
    assert!(matches!(err, Error::Key(_)), "{err}");
    assert_eq!(fake.log.borrow().len(), sent);

    // The secret went only to the token endpoint, the token only to the
    // signing service, and only digests were sent to be signed.
    for l in fake.log.borrow().iter() {
        let to_entra = l.url.starts_with(&format!("{AUTHORITY}/"));
        assert!(
            to_entra || l.url.starts_with(&format!("{ENDPOINT}/")),
            "{}",
            l.url
        );
        assert_eq!(l.authorization.is_some(), !to_entra, "{}", l.url);
        let body = String::from_utf8_lossy(&l.body);
        assert_eq!(body.contains("s3cret"), to_entra, "{}", l.url);
        if l.method == Method::Post && !to_entra {
            let sent: Value = serde_json::from_slice(&l.body).unwrap();
            let keys: Vec<&String> = sent.as_object().unwrap().keys().collect();
            assert_eq!(keys, ["digest", "signatureAlgorithm"]);
        }
    }
}

#[test]
fn reads_the_chain_as_base64_or_pem() {
    for fault in [Fault::ChainBase64, Fault::ChainPem] {
        let fake = Fake::with(fault);
        let key = open(&fake, &options()).unwrap();
        assert_eq!(key.certificates(), test_key().certificates());
    }
}

#[test]
fn polls_until_the_operation_ends() {
    let fake = Fake::with(Fault::Slow(3));
    let key = open(&fake, &options()).unwrap();
    SLEPT.with(|s| s.set(Duration::ZERO));
    let scheme = Scheme::RsaPkcs1v15(DigestAlgorithm::Sha256);
    let message = [1u8; 32];
    assert_eq!(
        key.sign(scheme, &message).unwrap(),
        test_key().sign(scheme, &message).unwrap()
    );
    assert_eq!(fake.polls.get(), 4);
    // Half a second before the first poll, then the Retry-After of 1 s.
    assert_eq!(
        SLEPT.with(Cell::get),
        Duration::from_millis(500) + Duration::from_secs(3)
    );
}

#[test]
fn a_wrong_secret_gets_entras_reason_but_not_the_secret() {
    let mut wrong = options();
    wrong.credential = Credential::ClientSecret {
        tenant_id: TENANT.into(),
        client_id: CLIENT_ID.into(),
        secret: Zeroizing::new("nope-nope".into()),
    };
    let err = open(&Fake::new(), &wrong).err().unwrap().to_string();
    assert!(
        err.contains("HTTP 401") && err.contains("AADSTS7000215: Invalid client secret provided."),
        "{err}"
    );
    assert!(
        !err.contains("Trace ID") && !err.contains("nope-nope"),
        "{err}"
    );
}

#[test]
fn service_failures_are_explained() {
    let scheme = Scheme::RsaPkcs1v15(DigestAlgorithm::Sha256);
    let message = [1u8; 32];

    let fake = Fake::with(Fault::Fails);
    let key = open(&fake, &options()).unwrap();
    let err = key.sign(scheme, &message).unwrap_err().to_string();
    assert!(
        err.contains("signing failed: SigningFailed: the HSM said no"),
        "{err}"
    );

    let fake = Fake::with(Fault::Forbidden);
    let key = open(&fake, &options()).unwrap();
    let err = key.sign(scheme, &message).unwrap_err().to_string();
    assert!(
        err.contains("HTTP 403") && err.contains("Certificate Profile Signer"),
        "{err}"
    );

    let mut missing = options();
    missing.profile = "other".into();
    let err = open(&Fake::new(), &missing).err().unwrap().to_string();
    assert!(err.contains("HTTP 404") && err.contains("region"), "{err}");
}

#[test]
fn a_renewed_certificate_mid_run_is_refused() {
    let fake = Fake::with(Fault::RolledOver);
    let key = open(&fake, &options()).unwrap();
    let err = key
        .sign(Scheme::RsaPkcs1v15(DigestAlgorithm::Sha256), &[1u8; 32])
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("newer certificate") && err.contains("sign again"),
        "{err}"
    );
}

#[test]
fn signs_with_a_token_from_elsewhere() {
    let fake = Fake::new();
    let mut given = options();
    given.credential = Credential::AccessToken {
        token: Zeroizing::new(TOKEN.into()),
        expires_at: 2_000_000_000,
    };
    let key = open(&fake, &given).unwrap();
    assert_eq!(key.expires_at(), 2_000_000_000 - 120);
    let scheme = Scheme::RsaPkcs1v15(DigestAlgorithm::Sha256);
    let message = [1u8; 32];
    assert_eq!(
        key.sign(scheme, &message).unwrap(),
        test_key().sign(scheme, &message).unwrap()
    );
    // Entra isn't asked for anything.
    assert!(
        fake.log
            .borrow()
            .iter()
            .all(|l| l.url.starts_with(&format!("{ENDPOINT}/")))
    );

    given.credential = Credential::AccessToken {
        token: Zeroizing::new("stale".into()),
        expires_at: 2_000_000_000,
    };
    let err = open(&fake, &given).err().unwrap().to_string();
    assert!(
        err.contains("HTTP 401") && err.contains("token was refused"),
        "{err}"
    );
}

fn github_options(request_token: &str) -> AzureOptions {
    let mut o = options();
    o.credential = Credential::GitHubActions {
        tenant_id: TENANT.into(),
        client_id: CLIENT_ID.into(),
        request_url: GITHUB.into(),
        request_token: Zeroizing::new(request_token.into()),
    };
    o
}

#[test]
fn signs_with_github_actions_oidc() {
    let fake = Fake::new();
    let key = open(&fake, &github_options(RUNNER_TOKEN)).unwrap();
    let scheme = Scheme::RsaPkcs1v15(DigestAlgorithm::Sha256);
    let message = [1u8; 32];
    assert_eq!(
        key.sign(scheme, &message).unwrap(),
        test_key().sign(scheme, &message).unwrap()
    );
    // The runner's token went only to GitHub, GitHub's token only to
    // Entra, and Entra's only to the signing service.
    for l in fake.log.borrow().iter() {
        let body = String::from_utf8_lossy(&l.body);
        let auth = l.authorization.as_deref().unwrap_or("");
        if l.url.starts_with(GITHUB) {
            assert_eq!(auth, format!("bearer {RUNNER_TOKEN}"));
        } else if l.url.starts_with(AUTHORITY) {
            assert!(auth.is_empty() && body.contains("github.jwt"), "{body}");
        } else {
            assert!(l.url.starts_with(ENDPOINT), "{}", l.url);
            assert_eq!(auth, format!("Bearer {TOKEN}"));
        }
        assert!(
            !body.contains(RUNNER_TOKEN) && !l.url.contains(RUNNER_TOKEN),
            "{}",
            l.url
        );
    }
}

#[test]
fn github_oidc_failures_are_explained() {
    let err = open(&Fake::new(), &github_options("wrong"))
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("GitHub Actions' ID token: HTTP 401"), "{err}");

    // An app without a federated credential for this repository and branch.
    let mut other_app = github_options(RUNNER_TOKEN);
    if let Credential::GitHubActions { client_id, .. } = &mut other_app.credential {
        *client_id = "other-app".into();
    }
    let err = open(&Fake::new(), &other_app).err().unwrap().to_string();
    assert!(err.contains("AADSTS70021"), "{err}");

    let mut no_vars = github_options("");
    if let Credential::GitHubActions { request_url, .. } = &mut no_vars.credential {
        *request_url = String::new();
    }
    let fake = Fake::new();
    let err = open(&fake, &no_vars).err().unwrap().to_string();
    assert!(err.contains("ACTIONS_ID_TOKEN_REQUEST_URL"), "{err}");
    assert!(fake.log.borrow().is_empty());
}

#[test]
fn bad_settings_are_refused_before_any_request() {
    let fake = Fake::new();
    let mut bad = options();
    bad.endpoint = "http://eus.codesigning.test".into();
    assert!(open(&fake, &bad).is_err());
    let mut bad = options();
    bad.account = "acct/../other".into();
    assert!(open(&fake, &bad).is_err());
    let mut bad = options();
    bad.credential = Credential::ClientSecret {
        tenant_id: "evil.test/x?".into(),
        client_id: CLIENT_ID.into(),
        secret: Zeroizing::new(SECRET.into()),
    };
    assert!(open(&fake, &bad).is_err());
    assert!(fake.log.borrow().is_empty());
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
fn recording(fake: &Fake) -> AzureKey<&Fake> {
    let key = AzureKey::open_with_sleep(fake, &options(), record_wait).unwrap();
    waits();
    key
}

/// Signs once and checks the signature.
fn sign_once(key: &AzureKey<&Fake>) -> Result<(), Error> {
    let scheme = Scheme::RsaPkcs1v15(DigestAlgorithm::Sha256);
    let message = [3u8; 32];
    assert_eq!(
        key.sign(scheme, &message)?,
        test_key().sign(scheme, &message).unwrap()
    );
    Ok(())
}

#[test]
fn a_signature_waits_while_the_service_says_to_slow_down() {
    // As long as the service asks; the poll then waits the usual 500 ms.
    let fake = Fake::new();
    let key = recording(&fake);
    fake.refuse_starts.borrow_mut().push_back((429, Some("2")));
    sign_once(&key).unwrap();
    assert_eq!(fake.starts(), 2);
    assert_eq!(waits(), millis(&[2000, 500]));

    // Without a figure, 1 s and then 2 s.
    let fake = Fake::new();
    let key = recording(&fake);
    fake.refuse_starts
        .borrow_mut()
        .extend([(429, None), (429, None)]);
    sign_once(&key).unwrap();
    assert_eq!(fake.starts(), 3);
    assert_eq!(waits(), millis(&[1000, 2000, 500]));
}

#[test]
fn slowing_down_too_often_or_for_too_long_is_an_error() {
    let fake = Fake::new();
    let key = recording(&fake);
    fake.refuse_starts
        .borrow_mut()
        .extend([(429, None), (429, None), (429, None)]);
    let err = sign_once(&key).unwrap_err().to_string();
    assert!(
        err.contains("signing failed (HTTP 429): TooManyRequests: slow down (after 3 attempts)"),
        "{err}"
    );
    assert_eq!(fake.starts(), 3);

    let fake = Fake::new();
    let key = recording(&fake);
    fake.refuse_starts
        .borrow_mut()
        .push_back((429, Some("120")));
    let err = sign_once(&key).unwrap_err().to_string();
    assert!(
        err.contains("signing failed (HTTP 429): TooManyRequests: slow down (asked to wait 120 s)"),
        "{err}"
    );
    assert_eq!(fake.starts(), 1);
    assert!(waits().is_empty());
}

#[test]
fn a_signature_is_never_started_twice_after_a_503() {
    // The service may have started it: a second could spend a second
    // signature.
    let fake = Fake::new();
    let key = recording(&fake);
    fake.refuse_starts.borrow_mut().push_back((503, Some("1")));
    let err = sign_once(&key).unwrap_err().to_string();
    assert!(err.contains("signing failed (HTTP 503)"), "{err}");
    assert!(!err.contains("attempts"), "{err}");
    assert_eq!(fake.starts(), 1);
    assert!(waits().is_empty());
}

#[test]
fn polls_are_tried_again_after_429_or_503() {
    for (refusal, wait) in [((429, Some("3")), 3000), ((503, None), 1000)] {
        let fake = Fake::new();
        let key = recording(&fake);
        fake.refuse_polls.borrow_mut().push_back(refusal);
        sign_once(&key).unwrap();
        assert_eq!(fake.starts(), 1, "{refusal:?}");
        assert_eq!(waits(), millis(&[500, wait]), "{refusal:?}");
    }
}

#[test]
fn signatures_through_one_key_take_turns_up_to_its_limit() {
    for concurrent in [1, 2] {
        let mut fake = Fake::new();
        // Each signature waits a moment for the other.
        fake.meet = 2;
        let mut opts = options();
        opts.limits.concurrent = concurrent;
        let key = AzureKey::open_with_sleep(&fake, &opts, |_| {}).unwrap();
        std::thread::scope(|s| {
            for _ in 0..2 {
                s.spawn(|| sign_once(&key).unwrap());
            }
        });
        let signing = fake.signing.borrow();
        assert!(signing.operations.is_empty());
        assert_eq!(signing.most, concurrent);
    }
}
