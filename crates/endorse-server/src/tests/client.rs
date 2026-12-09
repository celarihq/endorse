//! endorse's own client for the server ([`RemoteKey`]), over real sockets
//! on 127.0.0.1, against the server these tests run.

use std::sync::atomic::{AtomicUsize, Ordering};

use endorse_core::minisign::{self, PublicKey};
use endorse_core::remote::{GATHER_WAIT, RemoteKey, RemoteOptions, TokenSource};
use endorse_keys::http::ServiceWeb;

use super::serving::{LONG, Running, SHORT, config};
use super::*;

fn options(running: &Running, key: &str) -> RemoteOptions {
    RemoteOptions {
        server: running.base.clone(),
        key: key.into(),
        token: TokenSource::Fixed(Zeroizing::new(rs256())),
        headers: Vec::new(),
        log_keys: Vec::new(),
        gather_wait: GATHER_WAIT,
    }
}

fn open(running: &Running, key: &str) -> RemoteKey<ServiceWeb> {
    RemoteKey::open(ServiceWeb::new(), &options(running, key))
        .unwrap_or_else(|e| panic!("{key}: {e}"))
}

#[test]
fn the_client_signs_every_kind_of_request() {
    let setup = Setup::new("client-sign");
    let running = Running::start(&setup, &config(), LONG);

    // authenticode::sign checks each signature against the certificate.
    let rsa = open(&running, "rsa");
    assert_eq!(rsa.key_algorithm(), KeyAlgorithm::Rsa);
    assert!(!rsa.certificates().is_empty());
    sign_authenticode(&rsa, Some("My App")).unwrap();
    let ec = open(&running, "ec");
    assert_eq!(ec.key_algorithm(), KeyAlgorithm::EcP256);
    sign_authenticode(&ec, None).unwrap();

    // And stage_file each Minisign signature against the public key.
    let mini = open(&running, "mini");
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
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 4);

    // The server's refusal comes back in its own words.
    let err = sign_authenticode(&rsa, Some("Another App"))
        .unwrap_err()
        .to_string();
    assert!(
        err.starts_with(
            "the signing server: item 1: the key \"rsa\" signs only with the description"
        ),
        "{err}"
    );
    let err = RemoteKey::open(ServiceWeb::new(), &options(&running, "nope"))
        .err()
        .unwrap()
        .to_string();
    assert!(
        err.ends_with("the server lets you use: ec, mini, rsa"),
        "{err}"
    );
}

#[test]
fn the_client_checks_the_proof_against_the_logs_keys() {
    use endorse_core::tlog::{self, Algorithm, Signer};

    let setup = Setup::new("client-log");
    let running = Running::start(&setup, &config(), LONG);
    let key_file = crate::audit::beside(&setup.log_path(), "key");
    let log_keys: Vec<_> = std::fs::read_to_string(key_file)
        .unwrap()
        .lines()
        .map(|l| Signer::parse(l).unwrap().verifier())
        .collect();
    let pinned = RemoteOptions {
        log_keys: log_keys.clone(),
        ..options(&running, "ec")
    };
    let key = RemoteKey::open(ServiceWeb::new(), &pinned).unwrap();
    assert_eq!(key.log_checkpoint(), None);
    sign_authenticode(&key, None).unwrap();
    sign_authenticode(&key, None).unwrap();
    let note = key.log_checkpoint().unwrap();
    let text = tlog::open_note_by_all(&note, &[&log_keys[0], &log_keys[1]]).unwrap();
    assert!(text.starts_with("sign.example.com\n2\n"), "{text}");

    // A wrong ML-DSA-44 key beside the right Ed25519 one.
    let other = Signer::from_seed("sign.example.com", Algorithm::MlDsa44, &[3; 32])
        .unwrap()
        .verifier();
    let wrong = RemoteOptions {
        log_keys: vec![log_keys[0].clone(), other],
        ..options(&running, "ec")
    };
    let key = RemoteKey::open(ServiceWeb::new(), &wrong).unwrap();
    let err = sign_authenticode(&key, None).unwrap_err().to_string();
    assert!(
        err.contains("doesn't prove the signature was recorded in its audit log"),
        "{err}"
    );
    assert_eq!(key.log_checkpoint(), None);
}

/// A signature or a file digest that happens to hold a value filled in is
/// logged and given as it is: anything else would no longer be the
/// signature, and the client would reject a good one.
#[test]
fn generated_values_are_logged_as_they_are() {
    use endorse_core::tlog::Signer;

    let setup = Setup::new("client-intact");
    let running = Running::start(&setup, &config(), LONG);
    let key_file = crate::audit::beside(&setup.log_path(), "key");
    let log_keys: Vec<_> = std::fs::read_to_string(key_file)
        .unwrap()
        .lines()
        .map(|l| Signer::parse(l).unwrap().verifier())
        .collect();
    let pinned = RemoteOptions {
        log_keys,
        ..options(&running, "rsa")
    };
    let key = RemoteKey::open(ServiceWeb::new(), &pinned).unwrap();
    sign_authenticode(&key, Some("My App")).unwrap();
    let first = setup.log_lines().pop().unwrap();
    let signature = first["signature"].as_str().unwrap().to_string();
    let digest = first["file_digest"].as_str().unwrap().to_string();

    // An RSA PKCS#1 v1.5 signature of the same request is the same again,
    // so the next one holds these. Labels unique to this test: the record
    // of values filled in is the whole process's.
    endorse_keys::redact::note("${env.INTACT_TEST_SIGNATURE}", &signature[40..56]);
    endorse_keys::redact::note("${env.INTACT_TEST_DIGEST}", &digest[16..32]);
    // The client checks that the receipt's line records this signature.
    sign_authenticode(&key, Some("My App")).unwrap();
    drop(running);

    let lines = setup.log_lines();
    assert_eq!(lines.len(), 2);
    let second = &lines[1];
    assert_eq!(second["event"], "signed");
    assert_eq!(second["signature"], signature);
    assert_eq!(second["file_digest"], digest);
    assert_eq!(verify(&setup.log_path()), Ok(2));
}

#[test]
fn signatures_asked_for_together_go_as_lists() {
    use endorse_core::tlog::Signer;

    let setup = Setup::new("client-lists");
    let text = config().replacen(
        &format!("cert = '{FIXTURES}/ec256.pem'\n"),
        &format!("cert = '{FIXTURES}/ec256.pem'\nconcurrent = 4\n"),
        1,
    );
    let running = Running::start(&setup, &text, LONG);
    let key_file = crate::audit::beside(&setup.log_path(), "key");
    let log_keys: Vec<_> = std::fs::read_to_string(key_file)
        .unwrap()
        .lines()
        .map(|l| Signer::parse(l).unwrap().verifier())
        .collect();
    let options = RemoteOptions {
        log_keys,
        gather_wait: Duration::from_millis(500),
        ..options(&running, "ec")
    };
    let key = RemoteKey::open(ServiceWeb::new(), &options).unwrap();
    // authenticode::sign checks each signature against the certificate,
    // and the key each proof against both of the log's keys.
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| sign_authenticode(&key, None).unwrap());
        }
    });
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 8);
    assert!(key.log_checkpoint().is_some());
    drop(running);
    // A ticket for each request the server was sent.
    let tickets: std::collections::BTreeSet<String> = setup
        .log_lines()
        .iter()
        .filter(|l| l["event"] == "signed")
        .map(|l| l["ticket"].as_str().unwrap().to_string())
        .collect();
    assert!(tickets.len() < 8, "{} requests", tickets.len());
}

/// The most a request holds, each item answered with its own checkpoint:
/// about 3.4 KB each with both signatures. The client's HTTP client must
/// read the whole answer; ureq, under it, stops at 10 MiB.
#[test]
fn the_client_reads_a_ticket_of_the_most_items() {
    use endorse_core::tlog::{self, Verifier};
    use endorse_core::web::{Method, Request, Web};
    use serde_json::json;

    let setup = Setup::new("client-big-ticket");
    let running = Running::start(&setup, &config(), LONG);
    let web = ServiceWeb::new();
    let request = |method, path: &str, body: Vec<u8>| Request {
        method,
        url: Zeroizing::new(format!("{}{path}", running.base)),
        headers: vec![
            (
                "Authorization".into(),
                Zeroizing::new(format!("Bearer {}", rs256())),
            ),
            (
                "Content-Type".into(),
                Zeroizing::new("application/json".into()),
            ),
        ],
        body: Zeroizing::new(body),
    };
    let items: Vec<Value> = (0..MAX_ITEMS)
        .map(|i| {
            json!({
                "scheme": "ed25519",
                "format": "minisign-hash",
                "hash": base64ct::Base64::encode_string(&[i as u8; 64]),
            })
        })
        .collect();
    let body = json!({ "items": items }).to_string().into_bytes();
    let mut response = web
        .send(&request(Method::Post, "/v1/keys/mini/signatures", body))
        .unwrap();
    let mut reply: Value = serde_json::from_slice(&response.body).unwrap();
    while reply["finished"] != true {
        let path = format!("/v1/tickets/{}", reply["ticket"].as_str().unwrap());
        response = web.send(&request(Method::Get, &path, Vec::new())).unwrap();
        reply = serde_json::from_slice(&response.body).unwrap();
    }
    assert_eq!(response.status, 200);
    let size = response.body.len();
    assert!(size > MAX_ITEMS * 3400, "{size}");

    let keys: Vec<Verifier> = running_log_keys(&running, &web);
    let keys: Vec<&Verifier> = keys.iter().collect();
    let done = reply["items"].as_array().unwrap();
    assert_eq!(done.len(), MAX_ITEMS);
    for item in done {
        assert_eq!(item["state"], "done", "{item}");
        let note = item["log"]["checkpoint"].as_str().unwrap();
        tlog::open_note_by_all(note, &keys).unwrap();
    }
}

/// The log's keys, as `GET /v1/log` gives them.
fn running_log_keys(running: &Running, web: &ServiceWeb) -> Vec<endorse_core::tlog::Verifier> {
    use endorse_core::web::{Method, Request, Web};
    let response = web
        .send(&Request {
            method: Method::Get,
            url: Zeroizing::new(format!("{}/v1/log", running.base)),
            headers: vec![(
                "Authorization".into(),
                Zeroizing::new(format!("Bearer {}", rs256())),
            )],
            body: Zeroizing::new(Vec::new()),
        })
        .unwrap();
    let reply: Value = serde_json::from_slice(&response.body).unwrap();
    reply["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| endorse_core::tlog::Verifier::parse(k.as_str().unwrap()).unwrap())
        .collect()
}

/// The client's waits, counted; each is a moment, not what was asked.
static WAITS: AtomicUsize = AtomicUsize::new(0);

fn short_sleep(_: Duration) {
    WAITS.fetch_add(1, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(10));
}

#[test]
fn the_client_checks_back_on_a_ticket() {
    let setup = Setup::new("client-ticket");
    let running = Running::start(&setup, &config(), SHORT);
    let key = RemoteKey::open_with(
        ServiceWeb::new(),
        &options(&running, "ec"),
        short_sleep,
        unix_now,
    )
    .unwrap();

    // The gate opens only once the client has had a 202 and waited.
    setup.watch.gate.close();
    let watch = setup.watch.clone();
    let opener = std::thread::spawn(move || {
        watch.gate.wait_for_one_held();
        while WAITS.load(Ordering::SeqCst) == 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
        watch.gate.open();
    });
    sign_authenticode(&key, None).unwrap();
    opener.join().unwrap();
    assert!(WAITS.load(Ordering::SeqCst) >= 1);
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 1);
}

fn unix_now() -> u64 {
    endorse_keys::unix_now()
}
