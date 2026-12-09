//! The HTTP layer, over real sockets on 127.0.0.1.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::thread::JoinHandle;

use base64ct::Base64;
use endorse_core::file_key::FileKey;
use endorse_core::minisign::{self, PublicKey};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use x509_cert::der::Encode;

use super::*;
use crate::http::{Listening, Options, scheme_name};

/// Long enough for a request to be signed while the answer waits.
pub(super) const LONG: Duration = Duration::from_secs(10);
/// How long a ticket held at the gate is waited for before the answer.
pub(super) const SHORT: Duration = Duration::from_millis(100);

/// The test configuration listening on a port the system picks, trusting
/// `proxy`, if any, to say where requests come from.
fn config_with_proxy(proxy: Option<&str>) -> String {
    let text = config_text().replace("127.0.0.1:8080", "127.0.0.1:0");
    let trusted = "trusted_proxy = \"10.0.0.1\"\n";
    assert!(text.contains(trusted));
    match proxy {
        Some(proxy) => text.replace(trusted, &format!("trusted_proxy = \"{proxy}\"\n")),
        None => text.replace(trusted, ""),
    }
}

pub(super) fn config() -> String {
    config_with_proxy(None)
}

/// A server served on a runtime in a thread of its own, until dropped.
pub(super) struct Running {
    pub(super) base: String,
    address: std::net::SocketAddr,
    agent: ureq::Agent,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Running {
    pub(super) fn start(setup: &Setup, text: &str, wait: Duration) -> Self {
        let server = Arc::new(setup.start(text).unwrap());
        let (stop, stopped) = oneshot::channel::<()>();
        let (bound, addresses) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listening = Listening::bind(server, Options { wait }).await.unwrap();
                bound.send(listening.addresses()).unwrap();
                listening
                    .run_until(async {
                        let _ = stopped.await;
                    })
                    .await;
            });
        });
        let address = addresses.recv().unwrap()[0];
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .proxy(None)
            .build();
        Self {
            base: format!("http://{address}"),
            address,
            agent: ureq::Agent::new_with_config(config),
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    /// Sends a request and reads the answer, which must be uncached JSON.
    fn send(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        headers: &[(&str, &str)],
        body: Option<Vec<u8>>,
    ) -> Reply {
        let mut builder = ureq::http::Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.base));
        if let Some(token) = token {
            builder = builder.header("Authorization", format!("Bearer {token}"));
        }
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let mut response = match body {
            Some(body) => self.agent.run(builder.body(body).unwrap()),
            None => self.agent.run(builder.body(()).unwrap()),
        }
        .unwrap();
        let reply = Reply {
            status: response.status().as_u16(),
            headers: response.headers().clone(),
            body: serde_json::from_str(&response.body_mut().read_to_string().unwrap()).unwrap(),
        };
        assert_eq!(
            reply.header("cache-control"),
            Some("no-store"),
            "{method} {path}"
        );
        assert_eq!(reply.header("content-type"), Some("application/json"));
        reply
    }

    fn get(&self, path: &str, token: Option<&str>) -> Reply {
        self.send("GET", path, token, &[], None)
    }

    fn post(&self, path: &str, token: &str, headers: &[(&str, &str)], body: &Value) -> Reply {
        self.send(
            "POST",
            path,
            Some(token),
            headers,
            Some(body.to_string().into_bytes()),
        )
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct Reply {
    status: u16,
    headers: ureq::http::HeaderMap,
    body: Value,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    fn error(&self) -> &str {
        self.body["error"].as_str().unwrap_or_default()
    }

    /// The answer's status and error, for messages when a check fails.
    fn said(&self) -> String {
        format!("{} {}", self.status, self.body)
    }
}

fn b64(bytes: &[u8]) -> String {
    Base64::encode_string(bytes)
}

fn unb64(value: &Value) -> Vec<u8> {
    Base64::decode_vec(value.as_str().unwrap()).unwrap()
}

/// A Minisign hash item: quick to sign, and any 64 bytes will do.
fn hash_item(byte: u8) -> Value {
    json!({"scheme": "ed25519", "format": "minisign-hash", "hash": b64(&[byte; 64])})
}

/// A request's item as the wire carries it.
fn item_json(scheme: Scheme, request: &Request<'_>) -> Value {
    let scheme = scheme_name(scheme).unwrap();
    match *request {
        Request::Authenticode {
            content,
            attributes,
        } => json!({
            "scheme": scheme,
            "format": "authenticode",
            "content": b64(content),
            "attributes": b64(attributes),
            "file": "app.exe",
        }),
        Request::MinisignHash { hash } => json!({
            "scheme": scheme,
            "format": "minisign-hash",
            "hash": b64(hash),
        }),
        Request::MinisignGlobal {
            hash,
            signature,
            trusted_comment,
        } => json!({
            "scheme": scheme,
            "format": "minisign-global",
            "hash": b64(hash),
            "signature": b64(signature),
            "trusted_comment": trusted_comment,
            "file": "minisign-message.txt",
        }),
    }
}

/// A key on the far side of the HTTP API, as a client sees it.
struct ViaHttp<'a> {
    running: &'a Running,
    token: String,
    key: String,
    algorithm: KeyAlgorithm,
    public: Vec<u8>,
    chain: Vec<Certificate>,
    /// Every item sent.
    sent: Mutex<Vec<Value>>,
}

impl<'a> ViaHttp<'a> {
    fn new(running: &'a Running, key: &str) -> Self {
        let token = rs256();
        let reply = running.get("/v1/keys", Some(&token));
        assert_eq!(reply.status, 200, "{}", reply.said());
        let info = reply.body["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["name"] == key)
            .unwrap_or_else(|| panic!("no key {key}"))
            .clone();
        let algorithm = match info["algorithm"].as_str().unwrap() {
            "rsa" => KeyAlgorithm::Rsa,
            "ec-p256" => KeyAlgorithm::EcP256,
            "ec-p384" => KeyAlgorithm::EcP384,
            "ed25519" => KeyAlgorithm::Ed25519,
            other => panic!("algorithm {other}"),
        };
        Self {
            running,
            token,
            key: key.to_string(),
            algorithm,
            public: unb64(&info["public_key"]),
            chain: info["certificates"]
                .as_array()
                .unwrap()
                .iter()
                .map(|der| Certificate::from_der(&unb64(der)).unwrap())
                .collect(),
            sent: Mutex::new(Vec::new()),
        }
    }
}

impl KeySource for ViaHttp<'_> {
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
        let item = item_json(scheme, request);
        self.sent.lock().unwrap().push(item.clone());
        let path = format!("/v1/keys/{}/signatures", self.key);
        let reply = self
            .running
            .post(&path, &self.token, &[], &json!({ "items": [item] }));
        if reply.status != 200 {
            return Err(CoreError::Provider(reply.said()));
        }
        assert_eq!(reply.body["finished"], true);
        match reply.body["items"].as_array().unwrap().as_slice() {
            [item] if item["state"] == "done" => Ok(unb64(&item["signature"])),
            other => Err(CoreError::Provider(format!("{other:?}"))),
        }
    }
}

/// An ID token for `sub`, otherwise the fixture tokens' claims, signed
/// with the fixture issuer's RSA key.
fn token_for(sub: &str) -> String {
    let key = FileKey::from_pem(
        &std::fs::read_to_string(fixture("oidc-rsa.key")).unwrap(),
        "",
    )
    .unwrap();
    let part = |bytes: &[u8]| Base64UrlUnpadded::encode_string(bytes);
    let header = part(br#"{"alg":"RS256","kid":"oidc-rsa","typ":"JWT"}"#);
    let claims = json!({
        "iss": ISSUER,
        "aud": "https://sign.example.com",
        "sub": sub,
        "repository_id": "812345678",
        "repository_owner_id": "1234567",
        "ref": "refs/tags/v1.0.0",
        "environment": "release",
        "iat": 1_700_000_000,
        "nbf": 1_700_000_000,
        "exp": 4_102_444_800u64,
    });
    let input = format!("{header}.{}", part(claims.to_string().as_bytes()));
    let signature = key
        .sign(
            Scheme::RsaPkcs1v15(endorse_core::DigestAlgorithm::Sha256),
            input.as_bytes(),
        )
        .unwrap();
    format!("{input}.{}", part(&signature))
}

#[test]
fn health_needs_no_token_and_the_rest_do() {
    let setup = Setup::new("http-health");
    let running = Running::start(&setup, &config(), LONG);
    let health = running.get("/v1/health", None);
    assert_eq!(health.status, 200);
    assert_eq!(health.body, json!({"ok": true}));

    let token = rs256();
    let refused = with_kid(&token, "rotated");
    for (headers, expected) in [
        (
            vec![],
            "this needs a bearer token in the Authorization header",
        ),
        (
            vec![("Authorization", "Basic dXNlcjpwYXNz")],
            "the Authorization header must be \"Bearer\", a space and the token",
        ),
        (
            vec![("Authorization", "Bearer")],
            "the Authorization header must be \"Bearer\", a space and the token",
        ),
        (vec![("Authorization", &*format!("Bearer {refused}"))], ""),
    ] {
        let reply = running.send("GET", "/v1/keys", None, &headers, None);
        assert_eq!(reply.status, 401, "{}", reply.said());
        assert_eq!(reply.header("www-authenticate"), Some("Bearer"));
        assert!(reply.error().contains(expected), "{}", reply.said());
        // A token is never quoted back.
        assert!(!reply.body.to_string().contains(&refused[..20]));
    }
}

#[test]
fn keys_are_listed_as_the_fixtures_hold_them() {
    let setup = Setup::new("http-keys");
    let running = Running::start(&setup, &config(), LONG);
    let reply = running.get("/v1/keys", Some(&rs256()));
    assert_eq!(reply.status, 200, "{}", reply.said());
    let keys = reply.body["keys"].as_array().unwrap();
    let by_name = |name: &str| keys.iter().find(|k| k["name"] == name).unwrap();
    let summary: Vec<(&str, &str, &str)> = keys
        .iter()
        .map(|k| {
            (
                k["name"].as_str().unwrap(),
                k["format"].as_str().unwrap(),
                k["algorithm"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("ec", "authenticode", "ec-p256"),
            ("mini", "minisign", "ed25519"),
            ("rsa", "authenticode", "rsa"),
        ]
    );

    let read = |name: &str| std::fs::read_to_string(fixture(name)).unwrap();
    for (name, key) in [
        (
            "rsa",
            FileKey::from_pem_with_password(
                &read("leaf-aes.key"),
                &read("chain.pem"),
                Some(KEY_PASSWORD),
            )
            .unwrap(),
        ),
        (
            "ec",
            FileKey::from_pem(&read("ec256.key"), &read("ec256.pem")).unwrap(),
        ),
    ] {
        let listed = by_name(name);
        assert_eq!(unb64(&listed["public_key"]), key.public_key(), "{name}");
        let certificates: Vec<Vec<u8>> = listed["certificates"]
            .as_array()
            .unwrap()
            .iter()
            .map(unb64)
            .collect();
        let expected: Vec<Vec<u8>> = key
            .certificates()
            .iter()
            .map(|c| c.to_der().unwrap())
            .collect();
        assert!(!expected.is_empty());
        assert_eq!(certificates, expected, "{name}");
    }
    let mini = by_name("mini");
    assert_eq!(mini["certificates"], json!([]));
    assert!(!unb64(&mini["public_key"]).is_empty());
}

#[test]
fn signing_over_http_end_to_end() {
    let setup = Setup::new("http-sign");
    let running = Running::start(&setup, &config(), LONG);

    // authenticode::sign checks each signature against the certificate.
    let rsa = ViaHttp::new(&running, "rsa");
    assert_eq!(rsa.key_algorithm(), KeyAlgorithm::Rsa);
    sign_authenticode(&rsa, Some("My App")).unwrap();
    let ec = ViaHttp::new(&running, "ec");
    assert_eq!(ec.key_algorithm(), KeyAlgorithm::EcP256);
    sign_authenticode(&ec, None).unwrap();

    // And stage_file each Minisign signature against the public key.
    let mini = ViaHttp::new(&running, "mini");
    let public =
        PublicKey::from_text(&std::fs::read_to_string(fixture("minisign-nopw.pub")).unwrap())
            .unwrap();
    let message = fixture("minisign-message.txt");
    let output = setup.dir.0.join("minisign-message.txt.minisig");
    let staged = minisign::stage_file(
        &message,
        &message,
        &output,
        &mini,
        &public,
        &minisign::SignOptions {
            trusted_comment: Some("timestamp:1700000000\tfile:minisign-message.txt".into()),
            untrusted_comment: None,
        },
    )
    .unwrap();
    drop(staged);
    let formats: Vec<Value> = mini
        .sent
        .lock()
        .unwrap()
        .iter()
        .map(|item| item["format"].clone())
        .collect();
    assert_eq!(formats, [json!("minisign-hash"), json!("minisign-global")]);
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 4);
}

#[test]
fn tickets_over_http() {
    let setup = Setup::new("http-tickets");
    let running = Running::start(&setup, &config(), SHORT);
    let token = rs256();
    let sign = "/v1/keys/mini/signatures";

    // Held at the gate: 202, and when to check back.
    setup.watch.gate.close();
    let reply = running.post(sign, &token, &[], &json!({ "items": [hash_item(1)] }));
    assert_eq!(reply.status, 202, "{}", reply.said());
    let check_back = reply.body["check_back"].as_u64().unwrap();
    assert_eq!(reply.header("retry-after"), Some(&*check_back.to_string()));
    assert_eq!(reply.body["finished"], false);
    assert_eq!(reply.body["items"], json!([{"state": "waiting"}]));
    let id = reply.body["ticket"].as_str().unwrap().to_string();
    let path = format!("/v1/tickets/{id}");

    let reply = running.get(&path, Some(&token));
    assert_eq!(reply.status, 202, "{}", reply.said());
    assert!(reply.header("retry-after").is_some());
    setup.watch.gate.open();
    // Each request waits only `SHORT` for the signature, which a busy
    // machine may not make in that time, so it is asked again.
    let mut reply = running.get(&path, Some(&token));
    for _ in 0..100 {
        if reply.status != 202 {
            break;
        }
        reply = running.get(&path, Some(&token));
    }
    assert_eq!(reply.status, 200, "{}", reply.said());
    assert_eq!(reply.body["finished"], true);
    assert!(reply.body.get("check_back").is_none());
    assert!(reply.header("retry-after").is_none());
    assert_eq!(reply.body["items"][0]["state"], "done");
    assert_eq!(unb64(&reply.body["items"][0]["signature"]).len(), 64);

    // Withdrawn while the first of three is being signed.
    setup.watch.gate.close();
    let items = json!({ "items": [hash_item(2), hash_item(3), hash_item(4)] });
    let reply = running.post(sign, &token, &[], &items);
    assert_eq!(reply.status, 202, "{}", reply.said());
    let path = format!("/v1/tickets/{}", reply.body["ticket"].as_str().unwrap());
    setup.watch.gate.wait_for_one_held();
    let reply = running.send("DELETE", &path, Some(&token), &[], None);
    assert_eq!(reply.status, 202, "{}", reply.said());
    let withdrawn = json!({"state": "failed", "message": "withdrawn"});
    assert_eq!(
        reply.body["items"],
        json!([{"state": "waiting"}, withdrawn, withdrawn])
    );

    // Someone else, with a token of their own, sees no such ticket. Both
    // fixture tokens have the same `sub`, so this one is made here, signed
    // with the fixture issuer's key.
    let stranger = token_for("repo:example/other:ref:refs/tags/v1.0.0");
    for method in ["GET", "DELETE"] {
        let reply = running.send(method, &path, Some(&stranger), &[], None);
        assert_eq!(reply.status, 404, "{method}: {}", reply.said());
        assert_eq!(reply.error(), "there's no such ticket");
    }

    setup.watch.gate.open();
    // Asked again while the signature is still being made, as above.
    let mut reply = running.get(&path, Some(&token));
    for _ in 0..100 {
        if reply.status != 202 {
            break;
        }
        reply = running.get(&path, Some(&token));
    }
    assert_eq!(reply.status, 200, "{}", reply.said());
    assert_eq!(reply.body["items"][0]["state"], "done");
    assert_eq!(reply.body["items"][1], withdrawn);
}

#[test]
fn idempotency_keys() {
    let setup = Setup::new("http-idempotency");
    let running = Running::start(&setup, &config(), LONG);
    let token = rs256();
    let sign = "/v1/keys/mini/signatures";
    let one = json!({ "items": [hash_item(1)] });
    let key = [("Idempotency-Key", "build-17")];
    let first = running.post(sign, &token, &key, &one);
    assert_eq!(first.status, 200, "{}", first.said());
    let again = running.post(sign, &token, &key, &one);
    assert_eq!(again.status, 200, "{}", again.said());
    assert_eq!(first.body["ticket"], again.body["ticket"]);
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 1);

    let other = json!({ "items": [hash_item(2)] });
    let reply = running.post(sign, &token, &key, &other);
    assert_eq!(reply.status, 400, "{}", reply.said());
    assert_eq!(
        reply.error(),
        "this idempotency key was already used for a different request"
    );

    let long = "k".repeat(129);
    for bad in ["build\t17", "", &long] {
        let reply = running.post(sign, &token, &[("Idempotency-Key", bad)], &one);
        assert_eq!(reply.status, 400, "{bad:?}: {}", reply.said());
        assert!(
            reply.error().contains("Idempotency-Key"),
            "{}",
            reply.said()
        );
    }
    let longest = "k".repeat(128);
    let reply = running.post(sign, &token, &[("Idempotency-Key", &longest)], &one);
    assert_eq!(reply.status, 200, "{}", reply.said());
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 2);
}

#[test]
fn bad_requests_and_other_errors() {
    let setup = Setup::new("http-errors");
    let running = Running::start(&setup, &config(), LONG);
    let token = rs256();

    // An issuer whose keys can't be fetched: try again later.
    setup.web.failing.store(true, Ordering::SeqCst);
    let reply = running.get("/v1/keys", Some(&token));
    assert_eq!(reply.status, 503, "{}", reply.said());
    assert_eq!(reply.header("retry-after"), Some("5"));
    assert_eq!(
        reply.error(),
        "the server can't check tokens from this issuer right now",
        "{}",
        reply.said()
    );
    setup.web.failing.store(false, Ordering::SeqCst);
    // No new try for a minute after one that failed.
    setup.advance(60);

    let sign = "/v1/keys/mini/signatures";
    let post_raw = |body: &[u8]| running.send("POST", sign, Some(&token), &[], Some(body.to_vec()));
    let reply = post_raw(b"not json");
    assert_eq!(reply.status, 400, "{}", reply.said());
    assert!(
        reply
            .error()
            .starts_with("the body isn't a signing request's JSON")
    );

    let bad = |body: Value, expected: &str| {
        let reply = running.post(sign, &token, &[], &body);
        assert_eq!(reply.status, 400, "{}", reply.said());
        assert!(
            reply.error().contains(expected),
            "expected {expected:?}: {}",
            reply.said()
        );
    };
    bad(
        json!({ "items": [hash_item(1)], "priority": 1 }),
        "unknown field `priority`",
    );
    let mut item = hash_item(1);
    item["colour"] = json!("red");
    bad(json!({ "items": [item] }), "unknown field `colour`");
    bad(
        json!({ "items": [hash_item(1), {"scheme": "ed25519", "format": "minisign-hash", "hash": "not base64!"}] }),
        "item 2: `hash` isn't standard base64 with padding",
    );
    bad(
        json!({ "items": [{"scheme": "ed25519", "format": "minisign-hash", "hash": b64(&[1; 32])}] }),
        "item 1: `hash` is 32 bytes, not 64",
    );
    bad(
        json!({ "items": [{"scheme": "rsa-pss-sha256", "format": "minisign-hash", "hash": b64(&[1; 64])}] }),
        "item 1: the scheme \"rsa-pss-sha256\" isn't one of rsa-pkcs1-sha256,",
    );
    bad(
        json!({ "items": [{"scheme": "ed25519", "format": "zip", "hash": b64(&[1; 64])}] }),
        "item 1: the format \"zip\" isn't",
    );
    bad(
        json!({ "items": [{"scheme": "ed25519", "format": "minisign-hash"}] }),
        "item 1: a minisign-hash item needs `hash`",
    );
    bad(
        json!({ "items": [{"scheme": "ed25519", "format": "minisign-hash", "hash": b64(&[1; 64]), "content": ""}] }),
        "item 1: a minisign-hash item has no `content`",
    );
    // The core's own checks: no items, and a request that was tampered with.
    bad(
        json!({ "items": [] }),
        "a request holds from 1 to 64 items, not 0",
    );
    let rsa = ViaHttp::new(&running, "rsa");
    sign_authenticode(&rsa, Some("My App")).unwrap();
    let mut tampered = rsa.sent.lock().unwrap().pop().unwrap();
    let mut attributes = unb64(&tampered["attributes"]);
    *attributes.last_mut().unwrap() ^= 1;
    tampered["attributes"] = json!(b64(&attributes));
    let reply = running.post(
        "/v1/keys/rsa/signatures",
        &token,
        &[],
        &json!({ "items": [tampered] }),
    );
    assert_eq!(reply.status, 400, "{}", reply.said());
    assert!(reply.error().starts_with("item 1: "), "{}", reply.said());

    // No grant for the key.
    let reply = running.post(
        "/v1/keys/nothing/signatures",
        &token,
        &[],
        &json!({ "items": [hash_item(1)] }),
    );
    assert_eq!(reply.status, 403, "{}", reply.said());
    assert_eq!(reply.error(), "you may not sign with the key \"nothing\"");

    // Paths and methods.
    for path in [
        "/",
        "/v1",
        "/v1/nothing",
        "/v1/keys/",
        "/v1/keys/mini",
        "/v2/keys",
    ] {
        let reply = running.get(path, Some(&token));
        assert_eq!(reply.status, 404, "{path}: {}", reply.said());
    }
    for (method, path, allow) in [
        ("PUT", "/v1/keys", "GET"),
        ("POST", "/v1/health", "GET"),
        ("GET", sign, "POST"),
        ("POST", "/v1/tickets/00", "GET, DELETE"),
    ] {
        let reply = running.send(method, path, Some(&token), &[], None);
        assert_eq!(reply.status, 405, "{method} {path}: {}", reply.said());
        assert_eq!(reply.header("allow"), Some(allow));
    }

    // A body over 1 MiB is refused before it is read: only the headers are
    // sent here.
    let mut stream = TcpStream::connect(running.address).unwrap();
    write!(
        stream,
        "POST {sign} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {token}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        running.address,
        2 * 1024 * 1024
    )
    .unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer);
    let answer = String::from_utf8_lossy(&answer);
    assert!(answer.starts_with("HTTP/1.1 413 "), "{answer}");
    assert!(answer.contains("cache-control: no-store"), "{answer}");
    assert!(
        answer.contains(r#"{"error":"the request's body is over 1048576 bytes"}"#),
        "{answer}"
    );
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 1);
}

#[test]
fn a_callers_text_has_size_limits() {
    // A key whose name is too long to be asked for by name, so that one
    // that is there is seen to be refused as one that isn't.
    let long = "k".repeat(129);
    let text = format!(
        "{}[profiles.{long}]\nprovider = \"file\"\nformat = \"minisign\"\n\
         key = '{FIXTURES}/minisign-nopw.key'\n[[allow]]\nwho = [\"release-ci\"]\nkeys = [\"{long}\"]\n",
        config()
    );
    let setup = Setup::new("http-sizes");
    let running = Running::start(&setup, &text, LONG);
    let token = rs256();
    let sign = "/v1/keys/mini/signatures";
    let with_file = |file: &str| {
        let mut item = hash_item(1);
        item["file"] = file.into();
        running.post(sign, &token, &[], &json!({ "items": [hash_item(2), item] }))
    };

    // A file name of up to 1024 bytes, with no control characters.
    let reply = with_file(&"é".repeat(512));
    assert_eq!(reply.status, 200, "{}", reply.said());
    let reply = with_file(&format!("{}x", "é".repeat(512)));
    assert_eq!(reply.status, 400, "{}", reply.said());
    assert_eq!(
        reply.error(),
        "item 2: `file` is 1025 bytes, more than the 1024 it may be"
    );
    for bad in [
        "app.exe\n{\"event\":\"signed\"}",
        "app\u{0}.exe",
        "app\u{7f}",
        "a\u{85}b",
    ] {
        let reply = with_file(bad);
        assert_eq!(reply.status, 400, "{bad:?}: {}", reply.said());
        assert_eq!(reply.error(), "item 2: `file` holds a control character");
    }

    // A key's name over 128 characters is refused as a key that isn't
    // there, and echoed and logged cut to 64.
    let before = setup.log_lines().len();
    let reply = running.post(
        &format!("/v1/keys/{long}/signatures"),
        &token,
        &[],
        &json!({ "items": [hash_item(1)] }),
    );
    assert_eq!(reply.status, 403, "{}", reply.said());
    let cut = "k".repeat(64);
    assert_eq!(
        reply.error(),
        format!("you may not sign with the key \"{cut}\"")
    );
    let unknown = "u".repeat(128);
    let reply = running.post(
        &format!("/v1/keys/{unknown}/signatures"),
        &token,
        &[],
        &json!({ "items": [hash_item(1)] }),
    );
    assert_eq!(reply.status, 403, "{}", reply.said());
    assert_eq!(
        reply.error(),
        format!("you may not sign with the key \"{}\"", "u".repeat(64))
    );
    let lines = setup.log_lines();
    assert_eq!(lines.len(), before + 2);
    assert_eq!(lines[before]["key"], cut);
    assert_eq!(
        lines[before]["reason"],
        format!("you may not sign with the key \"{cut}\"")
    );
    assert_eq!(lines[before + 1]["key"], "u".repeat(64));

    // serde's word on a body that isn't JSON is cut to 200 characters.
    let field = "x".repeat(1000);
    let body = format!("{{\"items\": [], \"{field}\": 1}}");
    let reply = running.send("POST", sign, Some(&token), &[], Some(body.into_bytes()));
    assert_eq!(reply.status, 400, "{}", reply.said());
    let said = reply
        .error()
        .strip_prefix("the body isn't a signing request's JSON: ")
        .unwrap();
    assert!(said.starts_with("unknown field `xxx"), "{said}");
    assert_eq!(said.chars().count(), 200);
}

#[test]
fn forwarded_for_is_taken_only_from_the_trusted_proxy() {
    for (name, proxy, expected) in [
        ("http-proxy-trusted", Some("127.0.0.1"), Some("10.9.8.7")),
        ("http-proxy-other", Some("10.0.0.1"), None),
        ("http-proxy-none", None, None),
    ] {
        let setup = Setup::new(name);
        let running = Running::start(&setup, &config_with_proxy(proxy), LONG);
        let reply = running.post(
            "/v1/keys/mini/signatures",
            &rs256(),
            &[("X-Forwarded-For", "203.0.113.9, 10.9.8.7")],
            &json!({ "items": [hash_item(1)] }),
        );
        assert_eq!(reply.status, 200, "{}", reply.said());
        drop(running);
        let lines = setup.log_lines();
        let signed = lines.last().unwrap();
        assert_eq!(signed["event"], "signed");
        let peer = &signed["peer"];
        assert!(
            peer["address"].as_str().unwrap().starts_with("127.0.0.1:"),
            "{peer}"
        );
        assert_eq!(
            peer.get("client_address_by_proxy").and_then(Value::as_str),
            expected,
            "{name}"
        );
    }
}

/// The `client_address_by_proxy` of each line that records a signature, in
/// order.
fn forwarded_for_signed(setup: &Setup) -> Vec<Option<String>> {
    setup
        .log_lines()
        .iter()
        .filter(|l| l["event"] == "signed")
        .map(|l| {
            l["peer"]
                .get("client_address_by_proxy")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .collect()
}

#[test]
fn the_last_forwarded_entry_is_the_one_the_proxy_added() {
    let setup = Setup::new("http-proxy-last");
    let running = Running::start(&setup, &config_with_proxy(Some("127.0.0.1")), LONG);
    let sign = "/v1/keys/mini/signatures";
    // A proxy that appends leaves whatever the client sent before its own
    // entry, in the header or in one of its own.
    for (byte, headers) in [
        (1, vec![("X-Forwarded-For", "203.0.113.9, 198.51.100.4")]),
        (
            2,
            vec![
                ("X-Forwarded-For", "203.0.113.9"),
                ("X-Forwarded-For", "192.0.2.1, 198.51.100.7"),
            ],
        ),
        (3, vec![("X-Forwarded-For", "198.51.100.4, not an address")]),
    ] {
        let reply = running.post(
            sign,
            &rs256(),
            &headers,
            &json!({ "items": [hash_item(byte)] }),
        );
        assert_eq!(reply.status, 200, "{}", reply.said());
    }
    drop(running);
    assert_eq!(
        forwarded_for_signed(&setup),
        [
            Some("198.51.100.4".into()),
            Some("198.51.100.7".into()),
            None
        ]
    );
}

#[test]
fn a_named_header_gives_the_clients_address_in_place_of_x_forwarded_for() {
    let setup = Setup::new("http-proxy-header");
    let trusted = "trusted_proxy = \"127.0.0.1\"\n";
    let text = config_with_proxy(Some("127.0.0.1")).replace(
        trusted,
        &format!("{trusted}client_address_header = \"CF-Connecting-IP\"\n"),
    );
    let running = Running::start(&setup, &text, LONG);
    let sign = "/v1/keys/mini/signatures";
    let forwarded = ("X-Forwarded-For", "203.0.113.9, 198.51.100.4");
    for (byte, headers) in [
        // Present, in any case, and X-Forwarded-For isn't read.
        (1, vec![("CF-Connecting-IP", "192.0.2.10"), forwarded]),
        (2, vec![("cf-connecting-ip", " 2001:db8::1 ")]),
        // Missing: nothing, whatever X-Forwarded-For says.
        (3, vec![forwarded]),
        // Given twice: nothing, since one of them isn't the proxy's.
        (
            4,
            vec![
                ("CF-Connecting-IP", "192.0.2.10"),
                ("CF-Connecting-IP", "192.0.2.11"),
            ],
        ),
        // Not an address: nothing.
        (5, vec![("CF-Connecting-IP", "192.0.2.10, 192.0.2.11")]),
        (6, vec![("CF-Connecting-IP", "somewhere")]),
    ] {
        let reply = running.post(
            sign,
            &rs256(),
            &headers,
            &json!({ "items": [hash_item(byte)] }),
        );
        assert_eq!(reply.status, 200, "{}", reply.said());
    }
    drop(running);
    assert_eq!(
        forwarded_for_signed(&setup),
        [
            Some("192.0.2.10".into()),
            Some("2001:db8::1".into()),
            None,
            None,
            None,
            None
        ]
    );
}

#[test]
fn an_authenticode_items_attributes_and_content_have_size_limits() {
    let setup = Setup::new("http-authenticode-sizes");
    let running = Running::start(&setup, &config(), LONG);
    let sign = "/v1/keys/rsa/signatures";
    let item = |content: usize, attributes: usize| {
        json!({ "items": [{
            "scheme": "rsa-pkcs1-sha256",
            "format": "authenticode",
            "content": b64(&vec![0x30; content]),
            "attributes": b64(&vec![0x31; attributes]),
        }] })
    };
    let reply = running.post(sign, &rs256(), &[], &item(100, 4097));
    assert_eq!(reply.status, 400, "{}", reply.said());
    assert_eq!(
        reply.error(),
        "item 1: `attributes` is 4097 bytes once decoded, more than the 4096 it may be"
    );
    let reply = running.post(sign, &rs256(), &[], &item(513, 100));
    assert_eq!(reply.status, 400, "{}", reply.said());
    assert_eq!(
        reply.error(),
        "item 1: `content` is 513 bytes once decoded, more than the 512 it may be"
    );
    // At the limits they are read, and refused only as requests endorse
    // wouldn't make.
    let reply = running.post(sign, &rs256(), &[], &item(512, 4096));
    assert_eq!(reply.status, 400, "{}", reply.said());
    assert!(reply.error().starts_with("item 1: "), "{}", reply.said());
    assert!(!reply.error().contains("it may be"), "{}", reply.said());

    // What endorse sends is well inside them.
    let via = ViaHttp::new(&running, "rsa");
    sign_authenticode(&via, Some("My App")).unwrap();
    let sent = via.sent.lock().unwrap().pop().unwrap();
    assert!(unb64(&sent["content"]).len() <= 128, "{sent}");
    assert!(unb64(&sent["attributes"]).len() <= 512, "{sent}");
}

/// The notes hide a value filled in, here a key's name; a caller that sends
/// that name gets its own text back as it sent it, in the answer and the
/// log alike, so it can't tell its guess from any other.
#[test]
fn notes_hide_values_filled_in_and_a_callers_text_stays_as_sent() {
    const SECRET: &str = "s3cr3t-value-123";
    const LABEL: &str = "${env.TEST_SECRET}";
    endorse_keys::redact::note(LABEL, SECRET);
    let text = format!(
        "{}\n[workloads.other-ci]\nissuer = \"test\"\nclaims = {{ environment = \"other\" }}\n\
         [profiles.{SECRET}]\nprovider = \"file\"\nformat = \"minisign\"\n\
         key = '{FIXTURES}/minisign-nopw.key'\n\
         [[allow]]\nwho = [\"other-ci\"]\nkeys = [\"{SECRET}\"]\n",
        config()
    );
    let setup = Setup::new("http-redact");
    let running = Running::start(&setup, &text, LONG);
    let reply = running.post(
        &format!("/v1/keys/{SECRET}/signatures"),
        &rs256(),
        &[],
        &json!({ "items": [hash_item(1)] }),
    );
    assert_eq!(reply.status, 403, "{}", reply.said());
    assert_eq!(
        reply.error(),
        format!("you may not sign with the key \"{SECRET}\"")
    );
    drop(running);

    let notes = setup.notes.lock().unwrap().join("\n");
    assert!(
        notes.contains(&format!("opened the key of profile \"{LABEL}\"")),
        "{notes}"
    );
    assert!(!notes.contains(SECRET), "{notes}");
    let log = setup.log_text();
    let refused = setup.log_lines().pop().unwrap();
    assert_eq!(refused["event"], "refused");
    assert_eq!(refused["key"], SECRET);
    assert_eq!(verify(&setup.log_path()), Ok(1));
    for (what, text) in [("the answer", reply.body.to_string()), ("the log", log)] {
        assert!(!text.contains(LABEL), "{what}: {text}");
    }
}

/// `token` with `header` for its header; its signature no longer matches,
/// but the server reads the header before checking.
fn with_header(token: &str, header: &Value) -> String {
    let rest = token.split_once('.').unwrap().1;
    format!(
        "{}.{rest}",
        Base64UrlUnpadded::encode_string(header.to_string().as_bytes())
    )
}

/// A caller that puts a guess at a secret anywhere a request carries text
/// gets that text back as it sent it, wherever it is echoed, in the answer
/// and in the log; never the label that would say the guess was right.
#[test]
fn a_guess_at_a_secret_comes_back_as_it_was_sent() {
    use endorse_core::authenticode::{self, SignOptions, Subject};

    // Unique to this test: the record of values filled in is the whole
    // process's, and the tests run side by side.
    const SECRET: &str = "guess-0f3a9c-oracle-test";
    const LABEL: &str = "${env.ORACLE_TEST_SECRET}";
    endorse_keys::redact::note(LABEL, SECRET);
    let setup = Setup::new("http-oracle");
    let running = Running::start(&setup, &config(), LONG);
    let token = rs256();
    let lines = || setup.log_lines().len();
    // The answer holds no label, and neither does any line it wrote.
    let check = |what: &str, reply: &Reply, before: usize| {
        let body = reply.body.to_string();
        assert!(body.contains(SECRET), "{what}: {body}");
        assert!(!body.contains(LABEL), "{what}: {body}");
        for line in &setup.log_text().lines().collect::<Vec<_>>()[before..] {
            assert!(!line.contains(LABEL), "{what}: {line}");
        }
    };

    // The token header's algorithm and key ID.
    let before = lines();
    let header = json!({ "alg": SECRET, "kid": "oidc-rsa" });
    let reply = running.get("/v1/keys", Some(&with_header(&token, &header)));
    assert_eq!(reply.status, 401, "{}", reply.said());
    assert_eq!(
        reply.error(),
        format!("token refused: the algorithm \"{SECRET}\" isn't accepted (RS256 and ES256 are)")
    );
    assert!(lines() > before, "the refusal wrote no line to look at");
    check("alg", &reply, before);
    // A minute on, so that this refusal is written too and not only
    // counted with the one before.
    setup.advance(60);
    let before = lines();
    let reply = running.get("/v1/keys", Some(&with_kid(&token, SECRET)));
    assert_eq!(reply.status, 401, "{}", reply.said());
    assert_eq!(
        reply.error(),
        format!("token refused: the issuer has no key \"{SECRET}\"")
    );
    assert!(lines() > before, "the refusal wrote no line to look at");
    check("kid", &reply, before);

    // An item's scheme and format.
    let sign = "/v1/keys/mini/signatures";
    let mut item = hash_item(1);
    item["scheme"] = SECRET.into();
    let before = lines();
    let reply = running.post(sign, &token, &[], &json!({ "items": [item] }));
    assert_eq!(reply.status, 400, "{}", reply.said());
    assert!(
        reply
            .error()
            .starts_with(&format!("item 1: the scheme \"{SECRET}\" isn't one of ")),
        "{}",
        reply.said()
    );
    check("scheme", &reply, before);
    let mut item = hash_item(1);
    item["format"] = SECRET.into();
    let before = lines();
    let reply = running.post(sign, &token, &[], &json!({ "items": [item] }));
    assert_eq!(reply.status, 400, "{}", reply.said());
    assert_eq!(
        reply.error(),
        format!(
            "item 1: the format \"{SECRET}\" isn't \"authenticode\", \"minisign-hash\" or \
             \"minisign-global\""
        )
    );
    check("format", &reply, before);

    // The key's name in the path.
    let before = lines();
    let reply = running.post(
        &format!("/v1/keys/{SECRET}/signatures"),
        &token,
        &[],
        &json!({ "items": [hash_item(1)] }),
    );
    assert_eq!(reply.status, 403, "{}", reply.said());
    assert_eq!(
        reply.error(),
        format!("you may not sign with the key \"{SECRET}\"")
    );
    check("key", &reply, before);
    let refused = setup.log_lines().pop().unwrap();
    assert_eq!(refused["event"], "refused");
    assert_eq!(refused["key"], SECRET);

    // An Authenticode item's description, URL and file name, signed: the
    // answer's log line and the log hold them as sent.
    let ec = ViaHttp::new(&running, "ec");
    authenticode::sign::<RustCrypto>(
        Subject::PeImage,
        &[0x5a; 32],
        endorse_core::DigestAlgorithm::Sha256,
        &ec,
        &SignOptions {
            description: Some(SECRET.into()),
            url: Some(SECRET.into()),
            ..SignOptions::default()
        },
        None,
    )
    .unwrap();
    let mut item = ec.sent.lock().unwrap().pop().unwrap();
    item["file"] = SECRET.into();
    let before = lines();
    let reply = running.post(
        "/v1/keys/ec/signatures",
        &token,
        &[],
        &json!({ "items": [item] }),
    );
    assert_eq!(reply.status, 200, "{}", reply.said());
    check("description, url and file", &reply, before);
    let line = reply.body["items"][0]["log"]["line"].as_str().unwrap();
    let logged: Value = serde_json::from_str(line).unwrap();
    for field in ["description", "url", "file"] {
        assert_eq!(logged[field], SECRET, "{field}: {line}");
    }
    assert_eq!(setup.log_text().lines().last(), Some(line));

    // A Minisign item's trusted comment.
    let mini = ViaHttp::new(&running, "mini");
    let public =
        PublicKey::from_text(&std::fs::read_to_string(fixture("minisign-nopw.pub")).unwrap())
            .unwrap();
    let message = fixture("minisign-message.txt");
    let output = setup.dir.0.join("oracle.minisig");
    let staged = minisign::stage_file(
        &message,
        &message,
        &output,
        &mini,
        &public,
        &minisign::SignOptions {
            trusted_comment: Some(SECRET.into()),
            untrusted_comment: None,
        },
    )
    .unwrap();
    drop(staged);
    let item = mini.sent.lock().unwrap().pop().unwrap();
    assert_eq!(item["format"], "minisign-global");
    let before = lines();
    let reply = running.post(sign, &token, &[], &json!({ "items": [item] }));
    assert_eq!(reply.status, 200, "{}", reply.said());
    check("trusted_comment", &reply, before);
    let line = reply.body["items"][0]["log"]["line"].as_str().unwrap();
    let logged: Value = serde_json::from_str(line).unwrap();
    assert_eq!(logged["trusted_comment"], SECRET, "{line}");

    drop(running);
    let log = setup.log_text();
    assert!(!log.contains(LABEL), "{log}");
    assert!(verify(&setup.log_path()).is_ok());
}

/// An error from the server's own work, here a key's, that quotes a value
/// filled in shows the value's label, to the caller and in the log.
#[test]
fn a_keys_own_errors_hide_values_filled_in() {
    // Unique to this test, as above.
    const SECRET: &str = "pin-7d41e2-server-side";
    const LABEL: &str = "${env.SERVER_SIDE_TEST_PIN}";
    endorse_keys::redact::note(LABEL, SECRET);
    let setup = Setup::new("http-key-errors");
    let watch = &setup.watch;
    watch.expires_at.store(NOW + 100, Ordering::SeqCst);
    *watch.error_text.lock().unwrap() = Some(format!("the PIN {SECRET} was refused"));
    let running = Running::start(&setup, &config(), LONG);
    let token = rs256();
    let sign = "/v1/keys/mini/signatures";
    let failed = |reply: &Reply| {
        assert_eq!(reply.status, 200, "{}", reply.said());
        let item = &reply.body["items"][0];
        assert_eq!(item["state"], "failed", "{item}");
        item["message"].as_str().unwrap().to_string()
    };

    // A signature that fails.
    watch.fail.store(true, Ordering::SeqCst);
    let reply = running.post(sign, &token, &[], &json!({ "items": [hash_item(1)] }));
    assert_eq!(failed(&reply), format!("the PIN {LABEL} was refused"));
    watch.fail.store(false, Ordering::SeqCst);

    // An opening that fails, once the key's login has ended.
    setup.advance(100);
    watch.open_fails.store(true, Ordering::SeqCst);
    let reply = running.post(sign, &token, &[], &json!({ "items": [hash_item(2)] }));
    assert_eq!(
        failed(&reply),
        format!("the key couldn't be opened again: the PIN {LABEL} was refused")
    );
    drop(running);

    let lines = setup.log_lines();
    let reasons: Vec<&str> = lines
        .iter()
        .filter(|l| l["event"] == "failed")
        .map(|l| l["reason"].as_str().unwrap())
        .collect();
    assert_eq!(
        reasons,
        [
            format!("the PIN {LABEL} was refused"),
            format!("the key couldn't be opened again: the PIN {LABEL} was refused"),
        ]
    );
    let log = setup.log_text();
    assert!(!log.contains(SECRET), "{log}");
    assert_eq!(verify(&setup.log_path()), Ok(2));
}

#[test]
fn a_signature_comes_with_the_proof_that_it_is_logged() {
    use endorse_core::tlog::{self, Checkpoint, Verifier};

    let setup = Setup::new("http-log");
    let running = Running::start(&setup, &config(), LONG);
    let token = rs256();
    let sign = "/v1/keys/mini/signatures";
    for byte in 1..=2 {
        let reply = running.post(sign, &token, &[], &json!({ "items": [hash_item(byte)] }));
        assert_eq!(reply.status, 200, "{}", reply.said());
    }
    let reply = running.post(sign, &token, &[], &json!({ "items": [hash_item(3)] }));
    assert_eq!(reply.status, 200, "{}", reply.said());
    let item = &reply.body["items"][0];
    let log = &item["log"];
    assert_eq!(log["index"], 2);
    assert_eq!(log["size"], 3);

    // The log's keys, Ed25519 then ML-DSA-44, for anyone the server knows.
    let answer = running.get("/v1/log", Some(&token));
    assert_eq!(answer.status, 200, "{}", answer.said());
    assert!(answer.body.get("key").is_none());
    let keys: Vec<Verifier> = answer.body["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| Verifier::parse(k.as_str().unwrap()).unwrap())
        .collect();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0].algorithm(), tlog::Algorithm::Ed25519);
    assert_eq!(keys[1].algorithm(), tlog::Algorithm::MlDsa44);
    for key in &keys {
        assert_eq!(key.name(), "sign.example.com");
    }
    let latest = answer.body["checkpoint"].as_str().unwrap();
    assert_eq!(latest, log["checkpoint"]);

    let line = log["line"].as_str().unwrap();
    let logged: Value = serde_json::from_str(line).unwrap();
    assert_eq!(logged["event"], "signed");
    assert_eq!(logged["signature"], item["signature"]);
    // The receipt in a signing answer is signed by both.
    let receipt = log["checkpoint"].as_str().unwrap();
    let text = tlog::open_note_by_all(receipt, &[&keys[0], &keys[1]]).unwrap();
    let checkpoint = Checkpoint::parse(text).unwrap();
    assert_eq!(checkpoint.size, 3);
    let proof: Vec<[u8; 32]> = log["proof"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| unb64(h).try_into().unwrap())
        .collect();
    assert!(tlog::verify_inclusion(
        2,
        3,
        &tlog::leaf_hash(line.as_bytes()),
        &proof,
        &checkpoint.root
    ));
    assert_eq!(setup.log_text().lines().nth(2), Some(line));

    // It needs a token, and takes only GET.
    let answer = running.get("/v1/log", None);
    assert_eq!(answer.status, 401, "{}", answer.said());
    assert!(answer.body.get("keys").is_none());
    let answer = running.send("POST", "/v1/log", Some(&token), &[], None);
    assert_eq!(answer.status, 405, "{}", answer.said());
    assert_eq!(answer.header("allow"), Some("GET"));
}

#[test]
fn the_log_proves_it_kept_what_an_older_checkpoint_covers() {
    use endorse_core::tlog::{self, Checkpoint, Verifier};

    let setup = Setup::new("http-consistency");
    let running = Running::start(&setup, &config(), LONG);
    let token = rs256();
    let answer = running.get("/v1/log", Some(&token));
    assert_eq!(answer.status, 200, "{}", answer.said());
    let keys: Vec<Verifier> = answer.body["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| Verifier::parse(k.as_str().unwrap()).unwrap())
        .collect();
    let keys: Vec<&Verifier> = keys.iter().collect();
    let open =
        |note: &str| Checkpoint::parse(tlog::open_note_by_all(note, &keys).unwrap()).unwrap();

    // The checkpoints a caller kept along the way: from `GET /v1/log`
    // before anything was signed, then from each signing answer.
    let mut kept = vec![open(answer.body["checkpoint"].as_str().unwrap())];
    for byte in 1..=5 {
        let reply = running.post(
            "/v1/keys/mini/signatures",
            &token,
            &[],
            &json!({ "items": [hash_item(byte)] }),
        );
        assert_eq!(reply.status, 200, "{}", reply.said());
        kept.push(open(
            reply.body["items"][0]["log"]["checkpoint"]
                .as_str()
                .unwrap(),
        ));
    }

    for from in [0u64, 1, 3, 5] {
        let saved = &kept[from as usize];
        assert_eq!(saved.size, from);
        let reply = running.get(&format!("/v1/log/consistency?from={from}"), Some(&token));
        assert_eq!(reply.status, 200, "from={from}: {}", reply.said());
        assert_eq!(reply.body["from"], from);
        assert_eq!(reply.body["size"], 5);
        let current = open(reply.body["checkpoint"].as_str().unwrap());
        assert_eq!(current.size, 5);
        let proof: Vec<[u8; 32]> = reply.body["proof"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| unb64(h).try_into().unwrap())
            .collect();
        assert_eq!(proof.is_empty(), from == 0 || from == 5, "from={from}");
        assert!(
            tlog::verify_consistency(from, 5, &saved.root, &current.root, &proof),
            "from={from}"
        );
    }

    // More lines than the log has: the server's signed word on how many.
    let reply = running.get("/v1/log/consistency?from=6", Some(&token));
    assert_eq!(reply.status, 409, "{}", reply.said());
    assert_eq!(
        reply.error(),
        "the log has 5 lines, fewer than the 6 asked about"
    );
    assert_eq!(reply.body["size"], 5);
    assert_eq!(open(reply.body["checkpoint"].as_str().unwrap()), kept[5]);

    for (query, expected) in [
        ("", "this path needs `from`"),
        ("?", "this path needs `from`"),
        ("?from=", "`from` must be"),
        ("?from", "`from` must be"),
        ("?from=1&from=2", "give `from` once"),
        ("?from=-1", "`from` must be"),
        ("?from=+1", "`from` must be"),
        ("?from=1.0", "`from` must be"),
        ("?from=three", "`from` must be"),
        ("?from=18446744073709551616", "`from` must be"),
        ("?from=1&to=2", "this path takes only `from`, not \"to\""),
        ("?size=1", "this path takes only `from`, not \"size\""),
    ] {
        let reply = running.get(&format!("/v1/log/consistency{query}"), Some(&token));
        assert_eq!(reply.status, 400, "{query}: {}", reply.said());
        assert!(
            reply.error().contains(expected),
            "{query}: {}",
            reply.said()
        );
    }

    // It needs a token, and takes only GET.
    let reply = running.get("/v1/log/consistency?from=1", None);
    assert_eq!(reply.status, 401, "{}", reply.said());
    assert!(reply.body.get("checkpoint").is_none());
    let reply = running.send(
        "POST",
        "/v1/log/consistency?from=1",
        Some(&token),
        &[],
        None,
    );
    assert_eq!(reply.status, 405, "{}", reply.said());
    assert_eq!(reply.header("allow"), Some("GET"));
}

#[test]
fn listening_is_noted() {
    let setup = Setup::new("http-notes");
    let running = Running::start(&setup, &config(), LONG);
    let notes = setup.notes.lock().unwrap().clone();
    let expected = format!("serving plain HTTP on {}", running.address);
    assert!(notes.contains(&expected), "{notes:?}");
    assert!(
        !notes.iter().any(|n| n.starts_with("warning:")),
        "{notes:?}"
    );
}
