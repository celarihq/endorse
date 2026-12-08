//! Checking OIDC ID tokens against tokens and keys made by OpenSSL (see
//! fixtures/make.sh), served by a fake issuer; and fetching GitHub Actions'
//! ID token from a fake runner.
#![cfg(feature = "oidc")]

mod common;

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;

use base64ct::{Base64UrlUnpadded, Encoding};
use common::fixture;
use endorse_core::Error;
use endorse_core::oidc::{Claims, Issuer, github_actions_token, issuer_of, key_id};
use endorse_core::web::{Method, Request, Response, Web};
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::signature::SignatureEncoding;
use rsa::signature::hazmat::PrehashSigner;
use serde_json::{Value, json};
use sha2::Digest as _;
use zeroize::Zeroizing;

const ISSUER: &str = "https://issuer.example";
const AUDIENCE: &str = "https://sign.example.com";
const JWKS_URI: &str = "https://issuer.example/keys";
/// Between the fixtures' nbf (1700000000) and exp (4102444800).
const NOW: u64 = 1_800_000_000;

/// Serves fixed replies by URL, and logs what was asked.
struct Fake {
    replies: HashMap<String, (u16, Vec<u8>)>,
    log: RefCell<Vec<(String, Option<String>)>>,
}

impl Fake {
    fn new() -> Self {
        Self {
            replies: HashMap::new(),
            log: RefCell::new(Vec::new()),
        }
    }

    /// An issuer at `issuer` whose discovery document says `discovered`
    /// and points to `jwks_uri`, which serves `jwks`.
    fn issuer(issuer: &str, discovered: &str, jwks_uri: &str, jwks: Vec<u8>) -> Self {
        let mut fake = Self::new();
        let base = issuer.strip_suffix('/').unwrap_or(issuer);
        fake.serve(
            &format!("{base}/.well-known/openid-configuration"),
            200,
            json!({"issuer": discovered, "jwks_uri": jwks_uri}).to_string(),
        );
        fake.serve(jwks_uri, 200, jwks);
        fake
    }

    fn serve(&mut self, url: &str, status: u16, body: impl Into<Vec<u8>>) {
        self.replies.insert(url.to_string(), (status, body.into()));
    }
}

impl Web for Fake {
    fn send(&self, request: &Request) -> Result<Response, String> {
        assert_eq!(request.method, Method::Get);
        let url = request.url.as_str().to_string();
        let auth = request
            .headers
            .iter()
            .find(|(n, _)| *n == "Authorization")
            .map(|(_, v)| v.as_str().to_string());
        self.log.borrow_mut().push((url.clone(), auth));
        let (status, body) = self
            .replies
            .get(&url)
            .cloned()
            .unwrap_or((404, b"not found".to_vec()));
        Ok(Response {
            status,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: Zeroizing::new(body),
        })
    }
}

fn jwks() -> Vec<u8> {
    fs::read(fixture("oidc-jwks.json")).unwrap()
}

fn jwks_keys() -> Vec<Value> {
    let set: Value = serde_json::from_slice(&jwks()).unwrap();
    set["keys"].as_array().unwrap().clone()
}

fn token(name: &str) -> String {
    fs::read_to_string(fixture(name))
        .unwrap()
        .trim()
        .to_string()
}

fn issuer() -> Issuer {
    Issuer::fetch(&Fake::issuer(ISSUER, ISSUER, JWKS_URI, jwks()), ISSUER).unwrap()
}

fn fetch_err(fake: &Fake, url: &str) -> String {
    match Issuer::fetch(fake, url) {
        Ok(_) => panic!("{url} was accepted"),
        Err(e) => {
            assert!(matches!(e, Error::Provider(_)), "{e:?}");
            e.to_string()
        }
    }
}

fn refused(result: Result<Claims, Error>) -> String {
    match result {
        Ok(_) => panic!("the token was accepted"),
        Err(e) => {
            assert!(matches!(e, Error::Token(_)), "{e:?}");
            e.to_string()
        }
    }
}

fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn parts(token: &str) -> Vec<String> {
    token.split('.').map(str::to_string).collect()
}

/// `token` with its header replaced, keeping its claims and signature.
fn with_header(token: &str, header: Value) -> String {
    let p = parts(token);
    format!("{}.{}.{}", b64(header.to_string().as_bytes()), p[1], p[2])
}

/// A token with these claims, signed RS256 with the fixture's RSA key.
fn sign_rs256(claims: Value) -> String {
    let header = b64(json!({"alg": "RS256", "kid": "oidc-rsa"})
        .to_string()
        .as_bytes());
    let input = format!("{header}.{}", b64(claims.to_string().as_bytes()));
    let key =
        rsa::PrivateKey::from_pkcs8_pem(&fs::read_to_string(fixture("oidc-rsa.key")).unwrap())
            .unwrap();
    let signature = SigningKey::<sha2::Sha256>::new(key)
        .sign_prehash(&sha2::Sha256::digest(input.as_bytes()))
        .unwrap()
        .to_vec();
    format!("{input}.{}", b64(&signature))
}

fn fixture_claims() -> Value {
    let payload = parts(&token("oidc-rs256.jwt"))[1].clone();
    serde_json::from_slice(&Base64UrlUnpadded::decode_vec(&payload).unwrap()).unwrap()
}

#[test]
fn fetches_an_issuer() {
    let fake = Fake::issuer(ISSUER, ISSUER, JWKS_URI, jwks());
    let issuer = Issuer::fetch(&fake, ISSUER).unwrap();
    assert_eq!(issuer.url(), ISSUER);
    assert!(issuer.has_key("oidc-rsa"));
    assert!(issuer.has_key("oidc-ec"));
    assert!(!issuer.has_key("other"));
    let urls: Vec<String> = fake.log.borrow().iter().map(|(u, _)| u.clone()).collect();
    assert_eq!(
        urls,
        [
            format!("{ISSUER}/.well-known/openid-configuration"),
            JWKS_URI.to_string()
        ]
    );

    // A trailing slash doesn't double, and the issuer is compared as given.
    let slashed = format!("{ISSUER}/");
    let fake = Fake::issuer(&slashed, &slashed, JWKS_URI, jwks());
    assert_eq!(Issuer::fetch(&fake, &slashed).unwrap().url(), slashed);
}

#[test]
fn bad_issuers_are_refused() {
    let err = fetch_err(&Fake::new(), "http://issuer.example");
    assert!(err.contains("isn't an https:// URL"), "{err}");

    let fake = Fake::issuer(ISSUER, "https://other.example", JWKS_URI, jwks());
    let err = fetch_err(&fake, ISSUER);
    assert!(err.contains("names a different issuer"), "{err}");

    let fake = Fake::issuer(ISSUER, &format!("{ISSUER}/"), JWKS_URI, jwks());
    let err = fetch_err(&fake, ISSUER);
    assert!(err.contains("names a different issuer"), "{err}");

    let fake = Fake::issuer(ISSUER, ISSUER, "http://issuer.example/keys", jwks());
    let err = fetch_err(&fake, ISSUER);
    assert!(err.contains("no https:// jwks_uri"), "{err}");

    let mut fake = Fake::issuer(ISSUER, ISSUER, JWKS_URI, jwks());
    fake.serve(JWKS_URI, 500, "oops");
    let err = fetch_err(&fake, ISSUER);
    assert!(err.contains("HTTP 500"), "{err}");

    let mut fake = Fake::issuer(ISSUER, ISSUER, JWKS_URI, jwks());
    fake.serve(
        &format!("{ISSUER}/.well-known/openid-configuration"),
        404,
        "{}",
    );
    let err = fetch_err(&fake, ISSUER);
    assert!(err.contains("HTTP 404"), "{err}");

    let fake = Fake::issuer(ISSUER, ISSUER, JWKS_URI, b"<html>".to_vec());
    let err = fetch_err(&fake, ISSUER);
    assert!(err.contains("the key set isn't JSON"), "{err}");

    let mut big = jwks();
    big.resize(256 * 1024 + 1, b' ');
    let fake = Fake::issuer(ISSUER, ISSUER, JWKS_URI, big);
    let err = fetch_err(&fake, ISSUER);
    assert!(err.contains("over 256 KB"), "{err}");
}

#[test]
fn only_usable_keys_are_kept() {
    let mut weak = vec![0xc3u8; 128];
    weak[127] = 0x01;
    let weak = json!({"kty": "RSA", "kid": "weak", "n": b64(&weak), "e": "AQAB"});
    let mut keys = jwks_keys();
    let mut no_kid = keys[0].clone();
    no_kid.as_object_mut().unwrap().remove("kid");
    let mut for_encryption = keys[1].clone();
    for_encryption["kid"] = json!("enc");
    for_encryption["use"] = json!("enc");
    let mut p384 = keys[1].clone();
    p384["kid"] = json!("p384");
    p384["crv"] = json!("P-384");
    let unusable = vec![
        weak.clone(),
        no_kid,
        for_encryption,
        p384,
        json!({"kty": "OKP", "kid": "ed", "crv": "Ed25519", "x": "AA"}),
        json!({"kty": "oct", "kid": "hmac", "k": "c2VjcmV0"}),
    ];

    let set = json!({ "keys": unusable }).to_string().into_bytes();
    let err = fetch_err(&Fake::issuer(ISSUER, ISSUER, JWKS_URI, set), ISSUER);
    assert!(err.contains("no usable signing key"), "{err}");

    keys.extend(unusable);
    let set = json!({ "keys": keys }).to_string().into_bytes();
    let issuer = Issuer::fetch(&Fake::issuer(ISSUER, ISSUER, JWKS_URI, set), ISSUER).unwrap();
    assert!(issuer.has_key("oidc-rsa") && issuer.has_key("oidc-ec"));
    for kid in ["weak", "enc", "p384", "ed", "hmac"] {
        assert!(!issuer.has_key(kid), "{kid}");
    }
}

#[test]
fn openssl_tokens_verify() {
    let issuer = issuer();
    for name in ["oidc-rs256.jwt", "oidc-es256.jwt"] {
        let claims = issuer
            .verify(&token(name), AUDIENCE, NOW)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(claims.str("repository_id"), Some("812345678"));
        assert_eq!(claims.str("repository_owner_id"), Some("1234567"));
        assert_eq!(claims.str("ref"), Some("refs/tags/v1.0.0"));
        assert_eq!(claims.str("environment"), Some("release"));
        assert_eq!(
            claims.subject(),
            Some("repo:example/app:ref:refs/tags/v1.0.0")
        );
        assert_eq!(claims.expires_at(), 4_102_444_800);
        assert_eq!(claims.get("iat"), Some(&json!(1_700_000_000)));
        assert_eq!(claims.str("iat"), None);
    }
}

#[test]
fn tokens_for_others_are_refused() {
    let issuer = issuer();
    let rs = token("oidc-rs256.jwt");
    let err = refused(issuer.verify(&rs, "https://other.example.com", NOW));
    assert!(err.contains("isn't made out to"), "{err}");

    // An issuer that publishes the same keys under another URL.
    let other = "https://other-issuer.example";
    let fake = Fake::issuer(other, other, JWKS_URI, jwks());
    let elsewhere = Issuer::fetch(&fake, other).unwrap();
    let err = refused(elsewhere.verify(&rs, AUDIENCE, NOW));
    assert!(err.contains("isn't from the issuer"), "{err}");

    // Signed correctly, but for two audiences.
    let mut claims = fixture_claims();
    claims["aud"] = json!([AUDIENCE, "https://other.example.com"]);
    let err = refused(issuer.verify(&sign_rs256(claims), AUDIENCE, NOW));
    assert!(err.contains("isn't made out to"), "{err}");

    // One audience in an array is fine.
    let mut claims = fixture_claims();
    claims["aud"] = json!([AUDIENCE]);
    assert!(issuer.verify(&sign_rs256(claims), AUDIENCE, NOW).is_ok());
}

#[test]
fn tokens_outside_their_time_are_refused() {
    let issuer = issuer();
    let rs = token("oidc-rs256.jwt");
    // Within a minute either side is allowed.
    assert!(issuer.verify(&rs, AUDIENCE, 4_102_444_800 + 59).is_ok());
    assert!(issuer.verify(&rs, AUDIENCE, 1_700_000_000 - 60).is_ok());

    let err = refused(issuer.verify(&rs, AUDIENCE, 4_102_444_800 + 60));
    assert!(err.contains("has expired"), "{err}");
    let err = refused(issuer.verify(&rs, AUDIENCE, 1_700_000_000 - 61));
    assert!(err.contains("isn't valid yet"), "{err}");

    let mut claims = fixture_claims();
    claims.as_object_mut().unwrap().remove("nbf");
    let err = refused(issuer.verify(&sign_rs256(claims), AUDIENCE, 1_700_000_000 - 61));
    assert!(err.contains("issued in the future"), "{err}");

    let mut claims = fixture_claims();
    claims.as_object_mut().unwrap().remove("exp");
    let err = refused(issuer.verify(&sign_rs256(claims), AUDIENCE, NOW));
    assert!(err.contains("no expiry"), "{err}");

    let mut claims = fixture_claims();
    claims["exp"] = json!("4102444800");
    let err = refused(issuer.verify(&sign_rs256(claims), AUDIENCE, NOW));
    assert!(err.contains("no expiry"), "{err}");
}

#[test]
fn bad_headers_are_refused() {
    let issuer = issuer();
    let rs = token("oidc-rs256.jwt");
    let es = token("oidc-es256.jwt");
    let check = |token: String, expected: &str| {
        let err = refused(issuer.verify(&token, AUDIENCE, NOW));
        assert!(err.contains(expected), "{err}");
    };
    check(
        with_header(&rs, json!({"alg": "none", "kid": "oidc-rsa"})),
        "algorithm \"none\" isn't accepted",
    );
    check(
        with_header(&rs, json!({"alg": "HS256", "kid": "oidc-rsa"})),
        "algorithm \"HS256\" isn't accepted",
    );
    check(
        with_header(&rs, json!({"alg": "RS256", "kid": "oidc-ec"})),
        "\"oidc-ec\" is a P-256 key, which can't check RS256",
    );
    check(
        with_header(&es, json!({"alg": "ES256", "kid": "oidc-rsa"})),
        "\"oidc-rsa\" is an RSA key, which can't check ES256",
    );
    check(
        with_header(&rs, json!({"alg": "RS256", "kid": "nobody"})),
        "no key \"nobody\"",
    );
    check(with_header(&rs, json!({"alg": "RS256"})), "names no key ID");
    check(
        with_header(&rs, json!({"kid": "oidc-rsa"})),
        "names no algorithm",
    );
    check(
        with_header(&rs, json!(["RS256"])),
        "header isn't a JSON object",
    );
}

#[test]
fn a_key_limited_to_another_algorithm_is_refused() {
    let mut keys = jwks_keys();
    keys[0]["alg"] = json!("RS512");
    let set = json!({ "keys": keys }).to_string().into_bytes();
    let issuer = Issuer::fetch(&Fake::issuer(ISSUER, ISSUER, JWKS_URI, set), ISSUER).unwrap();
    let err = refused(issuer.verify(&token("oidc-rs256.jwt"), AUDIENCE, NOW));
    assert!(err.contains("\"oidc-rsa\" isn't for RS256"), "{err}");
}

#[test]
fn tampered_tokens_are_refused() {
    let issuer = issuer();
    for name in ["oidc-rs256.jwt", "oidc-es256.jwt"] {
        let p = parts(&token(name));
        for part in [1, 2] {
            let mut bytes = Base64UrlUnpadded::decode_vec(&p[part]).unwrap();
            bytes[5] ^= 0x01;
            let mut q = p.clone();
            q[part] = b64(&bytes);
            let err = refused(issuer.verify(&q.join("."), AUDIENCE, NOW));
            assert!(
                err.contains("signature doesn't match"),
                "{name} part {part}: {err}"
            );
        }
    }
}

#[test]
fn malformed_tokens_are_refused() {
    let issuer = issuer();
    let rs = token("oidc-rs256.jwt");
    let p = parts(&rs);
    let check = |token: String, expected: &str| {
        let err = refused(issuer.verify(&token, AUDIENCE, NOW));
        assert!(err.contains(expected), "{err}");
        // No part of the token but the key ID and algorithm is quoted.
        for part in token.split('.').filter(|s| s.len() > 8) {
            assert!(!err.contains(part), "{err}");
        }
    };
    check(format!("{}.{}", p[0], p[1]), "(it has 2)");
    check(format!("{rs}.{}", p[2]), "(it has 4)");
    check(
        format!("{}.{}.{}=", p[0], p[1], p[2]),
        "signature is padded",
    );
    check(format!("{}=.{}.{}", p[0], p[1], p[2]), "header is padded");
    check(
        format!("{}.{}+.{}", p[0], &p[1][..p[1].len() - 1], p[2]),
        "payload isn't base64url",
    );
    check("a".repeat(16 * 1024 + 1), "over 16 KB");
    check(format!("{}.{}.{}é", p[0], p[1], p[2]), "isn't plain ASCII");
    check(String::new(), "(it has 1)");
}

#[test]
fn reads_the_key_id_without_checking() {
    assert_eq!(
        key_id(&token("oidc-rs256.jwt")).as_deref(),
        Some("oidc-rsa")
    );
    assert_eq!(key_id(&token("oidc-es256.jwt")).as_deref(), Some("oidc-ec"));
    assert_eq!(key_id("garbage"), None);
    assert_eq!(key_id("not base64!.x.y"), None);
    assert_eq!(key_id(""), None);
}

#[test]
fn reads_the_issuer_without_checking() {
    for name in ["oidc-rs256.jwt", "oidc-es256.jwt"] {
        assert_eq!(issuer_of(&token(name)).as_deref(), Some(ISSUER), "{name}");
    }
    // Read whatever the signature: a forged token names any issuer it likes.
    let forged = format!(
        "{}.{}.x",
        b64(b"{}"),
        b64(json!({"iss": "https://other.example"})
            .to_string()
            .as_bytes())
    );
    assert_eq!(issuer_of(&forged).as_deref(), Some("https://other.example"));
    let no_iss = format!("{}.{}.x", b64(b"{}"), b64(b"{\"sub\": \"a\"}"));
    assert_eq!(issuer_of(&no_iss), None);
    let number = format!("{}.{}.x", b64(b"{}"), b64(b"{\"iss\": 7}"));
    assert_eq!(issuer_of(&number), None);
    assert_eq!(issuer_of("garbage"), None);
    assert_eq!(issuer_of("x.not base64!.y"), None);
    assert_eq!(issuer_of(""), None);
    let long = format!("x.{}.y", "A".repeat(16 * 1024));
    assert_eq!(issuer_of(&long), None);
}

#[test]
fn fetches_github_actions_token() {
    let runner = "https://pipelines.github.test/oidc/token?api-version=2.0";
    let mut fake = Fake::new();
    fake.serve(
        &format!("{runner}&audience=https%3A%2F%2Fsign.example.com"),
        200,
        json!({"count": 1, "value": "eyJ.github.jwt"}).to_string(),
    );
    let token = github_actions_token(&fake, runner, "runner-token", AUDIENCE).unwrap();
    assert_eq!(token.as_str(), "eyJ.github.jwt");
    assert_eq!(
        fake.log.borrow()[0].1.as_deref(),
        Some("bearer runner-token")
    );

    let err = github_actions_token(&fake, runner, "runner-token", "other")
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("GitHub Actions' ID token: HTTP 404"), "{err}");

    let fake = Fake::new();
    let err = github_actions_token(&fake, "", "", AUDIENCE)
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("ACTIONS_ID_TOKEN_REQUEST_URL"), "{err}");
    assert!(fake.log.borrow().is_empty());
}
