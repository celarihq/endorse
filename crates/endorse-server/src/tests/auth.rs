use std::sync::atomic::Ordering;

use super::*;
use crate::identity::matches;

fn refused_with(setup: &Setup, text: &str, token: &str) -> Refusal {
    let server = setup.start(text).unwrap();
    refusal(server.authenticate(token, &peer()))
}

#[test]
fn both_fixture_tokens_give_a_principal() {
    let setup = Setup::new("auth-ok");
    let server = setup.start(&config_text()).unwrap();
    for token in [rs256(), es256()] {
        let who = server.authenticate(&token, &peer()).unwrap();
        assert_eq!(who.workloads(), ["release-ci"]);
        assert_eq!(who.issuer(), "test");
        assert_eq!(who.subject(), "repo:example/app:ref:refs/tags/v1.0.0");
        assert_eq!(who.expires_at(), 4_102_444_800);
        let claims = who.claims();
        assert_eq!(claims["repository_id"], "812345678");
        assert_eq!(claims["repository_owner_id"], "1234567");
        assert_eq!(claims["ref"], "refs/tags/v1.0.0");
        assert_eq!(claims["environment"], "release");
        // Only the claims the log keeps.
        assert!(!claims.contains_key("sub") && !claims.contains_key("aud"));
    }
}

#[test]
fn tokens_are_refused() {
    let setup = Setup::new("auth-refused");

    // Made out to another audience.
    let other = config_text().replace("https://sign.example.com", "https://other.example.com");
    let r = refused_with(&setup, &other, &rs256());
    assert_eq!(r.kind, RefusalKind::Unauthenticated);
    assert!(
        r.message
            .contains("isn't made out to https://other.example.com alone"),
        "{}",
        r.message
    );

    // From an issuer the server doesn't know.
    let elsewhere = config_text().replace(ISSUER, "https://elsewhere.example");
    let r = refused_with(&setup, &elsewhere, &rs256());
    assert_eq!(r.kind, RefusalKind::Unauthenticated);
    assert_eq!(r.message, "the token's issuer isn't one this server trusts");

    // Matching no workload.
    let heads = config_text().replace("refs/tags/v*", "refs/heads/*");
    let r = refused_with(&setup, &heads, &es256());
    assert_eq!(r.kind, RefusalKind::Unauthenticated);
    assert_eq!(
        r.message,
        "the token from the issuer \"test\" matches no workload this server knows"
    );

    // Not a token at all.
    let server = setup.start(&config_text()).unwrap();
    for garbage in ["garbage", "", "a.b.c", &format!("{}x", rs256())] {
        let r = refusal(server.authenticate(garbage, &peer()));
        assert_eq!(r.kind, RefusalKind::Unauthenticated, "{garbage}");
    }
}

#[test]
fn an_issuer_that_cant_be_reached_is_unavailable() {
    let setup = Setup::new("auth-unavailable");
    let server = setup.start(&config_text()).unwrap();
    setup.web.failing.store(true, Ordering::SeqCst);
    let r = refusal(server.authenticate(&rs256(), &peer()));
    assert_eq!(r.kind, RefusalKind::Unavailable);
    assert!(
        r.message
            .contains("can't get the keys of the issuer \"test\""),
        "{}",
        r.message
    );
    // Once it answers, the same token is accepted.
    setup.web.failing.store(false, Ordering::SeqCst);
    assert!(server.authenticate(&rs256(), &peer()).is_ok());
}

#[test]
fn keys_are_fetched_once_and_again_at_most_once_a_minute() {
    let setup = Setup::new("auth-fetches");
    let server = setup.start(&config_text()).unwrap();
    let requests = || setup.web.requests.load(Ordering::SeqCst);
    for _ in 0..5 {
        server.authenticate(&rs256(), &peer()).unwrap();
        server.authenticate(&es256(), &peer()).unwrap();
    }
    // The discovery document and the key set, once.
    assert_eq!(requests(), 2);

    // A key the issuer hasn't published: not fetched again so soon.
    let rotated = with_kid(&rs256(), "rotated");
    let r = refusal(server.authenticate(&rotated, &peer()));
    assert_eq!(r.kind, RefusalKind::Unauthenticated);
    assert_eq!(requests(), 2);

    // A minute later it is, once.
    setup.advance(60);
    refusal(server.authenticate(&rotated, &peer()));
    assert_eq!(requests(), 4);
    for _ in 0..3 {
        refusal(server.authenticate(&rotated, &peer()));
    }
    setup.advance(30);
    refusal(server.authenticate(&rotated, &peer()));
    assert_eq!(requests(), 4);
    setup.advance(30);
    refusal(server.authenticate(&rotated, &peer()));
    assert_eq!(requests(), 6);

    // Known keys never fetch.
    server.authenticate(&rs256(), &peer()).unwrap();
    assert_eq!(requests(), 6);
}

#[test]
fn patterns() {
    for (pattern, value) in [
        ("refs/tags/v*", "refs/tags/v1.0.0"),
        ("refs/tags/v*", "refs/tags/v"),
        ("*", ""),
        ("a*b*c", "aXbYbZc"),
        ("*/app", "example/app"),
        ("812345678", "812345678"),
        ("é*", "été"),
    ] {
        assert!(matches(pattern, value), "{pattern} {value}");
    }
    for (pattern, value) in [
        ("refs/tags/v*", "refs/heads/main"),
        ("refs/tags/v*", "xrefs/tags/v1"),
        ("812345678", "8123456789"),
        ("a*b", "ab c"),
        ("?", "a"),
        ("", "a"),
    ] {
        assert!(!matches(pattern, value), "{pattern} {value}");
    }
}
