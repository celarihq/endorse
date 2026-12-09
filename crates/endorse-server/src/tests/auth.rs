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
    // Neither the network's error nor the issuer's name: those are the
    // log's.
    assert_eq!(
        r.message,
        "the server can't check tokens from this issuer right now"
    );
    // Once it answers, and a minute has passed since the last try, the
    // same token is accepted.
    setup.web.failing.store(false, Ordering::SeqCst);
    setup.advance(60);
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

const LONG: Duration = Duration::from_secs(10);
const UNAVAILABLE: &str = "the server can't check tokens from this issuer right now";

#[test]
fn a_caller_whose_key_is_held_isnt_held_up_by_a_fetch() {
    let setup = Setup::new("auth-not-held");
    let server = Arc::new(setup.start(&config_text()).unwrap());
    let requests = || setup.web.requests.load(Ordering::SeqCst);
    server.authenticate(&rs256(), &peer()).unwrap();
    assert_eq!(requests(), 2);

    // A key the issuer hasn't published, a minute later: a fetch, held at
    // the gate.
    setup.advance(60);
    setup.web.gate.close();
    let fetching = {
        let server = server.clone();
        std::thread::spawn(move || server.authenticate(&with_kid(&rs256(), "rotated"), &peer()))
    };
    setup.web.gate.wait_for_held_within(1, LONG);

    // Tokens whose keys are held go on meanwhile.
    let began = std::time::Instant::now();
    for token in [rs256(), es256()] {
        server.authenticate(&token, &peer()).unwrap();
    }
    assert!(began.elapsed() < Duration::from_secs(5));

    setup.web.gate.open();
    let r = refusal(fetching.join().unwrap());
    assert_eq!(r.kind, RefusalKind::Unauthenticated);
    assert_eq!(requests(), 4);
}

#[test]
fn callers_that_need_a_fetch_share_one() {
    let setup = Setup::new("auth-shared-fetch");
    let server = Arc::new(setup.start(&config_text()).unwrap());
    setup.web.gate.close();
    let callers: Vec<_> = (0..8)
        .map(|_| {
            let server = server.clone();
            std::thread::spawn(move || server.authenticate(&rs256(), &peer()))
        })
        .collect();
    setup.web.gate.wait_for_held_within(1, LONG);
    // Time for the others to reach the fetch and wait for it.
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(setup.web.gate.held(), 1);
    setup.web.gate.open();
    for caller in callers {
        caller.join().unwrap().unwrap();
    }
    // The discovery document and the key set, once.
    assert_eq!(setup.web.requests.load(Ordering::SeqCst), 2);

    // And when the fetch fails, they all hear so from the one.
    setup.advance(60);
    setup.web.failing.store(true, Ordering::SeqCst);
    setup.web.gate.close();
    let rotated = with_kid(&rs256(), "rotated");
    let callers: Vec<_> = (0..8)
        .map(|_| {
            let (server, token) = (server.clone(), rotated.clone());
            std::thread::spawn(move || server.authenticate(&token, &peer()))
        })
        .collect();
    setup.web.gate.wait_for_held_within(1, LONG);
    std::thread::sleep(Duration::from_millis(200));
    setup.web.gate.open();
    for caller in callers {
        let r = refusal(caller.join().unwrap());
        assert_eq!(r.kind, RefusalKind::Unavailable);
        assert_eq!(r.message, UNAVAILABLE);
    }
    assert_eq!(setup.web.requests.load(Ordering::SeqCst), 3);
}

#[test]
fn no_fetch_for_a_minute_after_one_fails() {
    let setup = Setup::new("auth-failed-fetch");
    let server = setup.start(&config_text()).unwrap();
    let requests = || setup.web.requests.load(Ordering::SeqCst);
    setup.web.failing.store(true, Ordering::SeqCst);
    let r = refusal(server.authenticate(&rs256(), &peer()));
    assert_eq!(
        (r.kind, r.message.as_str()),
        (RefusalKind::Unavailable, UNAVAILABLE)
    );
    assert_eq!(requests(), 1);

    // The issuer answers again, but isn't asked until a minute has passed.
    setup.web.failing.store(false, Ordering::SeqCst);
    for wait in [0, 59] {
        setup.advance(wait);
        let r = refusal(server.authenticate(&rs256(), &peer()));
        assert_eq!(r.kind, RefusalKind::Unavailable);
        assert_eq!(requests(), 1);
    }
    setup.advance(1);
    server.authenticate(&rs256(), &peer()).unwrap();
    assert_eq!(requests(), 3);
    drop(server);

    // The log line, unlike the answer, says what went wrong.
    let line = setup.log_lines().remove(0);
    let reason = line["reason"].as_str().unwrap();
    assert!(
        reason.starts_with("can't get the keys of the issuer \"test\": ")
            && reason.contains("connection refused"),
        "{reason}"
    );
}

#[test]
fn keys_are_fetched_again_after_an_hour_and_dropped_after_a_day() {
    let setup = Setup::new("auth-key-age");
    let server = setup.start(&config_text()).unwrap();
    let requests = || setup.web.requests.load(Ordering::SeqCst);
    let accepted = || server.authenticate(&rs256(), &peer()).is_ok();
    assert!(accepted());
    assert_eq!(requests(), 2);

    // An hour old: the next use fetches them again.
    setup.advance(3599);
    assert!(accepted());
    assert_eq!(requests(), 2);
    setup.advance(1);
    assert!(accepted());
    assert_eq!(requests(), 4);
    let fetched_at = NOW + 3600;

    // Old, and the issuer can't be reached: the keys held are used.
    setup.web.failing.store(true, Ordering::SeqCst);
    setup.advance(3600);
    assert!(accepted());
    assert_eq!(requests(), 5);
    // Without trying again for a minute.
    setup.advance(59);
    assert!(accepted());
    assert_eq!(requests(), 5);

    // Up to a day after they were last fetched.
    setup.clock.store(fetched_at + 86_399, Ordering::SeqCst);
    assert!(accepted());
    assert_eq!(requests(), 6);
    setup.advance(1);
    let r = refusal(server.authenticate(&rs256(), &peer()));
    assert_eq!(
        (r.kind, r.message.as_str()),
        (RefusalKind::Unavailable, UNAVAILABLE)
    );
    // Tried again a minute after the last try.
    assert_eq!(requests(), 6);
    setup.advance(59);
    let r = refusal(server.authenticate(&rs256(), &peer()));
    assert_eq!(r.kind, RefusalKind::Unavailable);
    assert_eq!(requests(), 7);
    setup.web.failing.store(false, Ordering::SeqCst);
    setup.advance(60);
    assert!(accepted());
    assert_eq!(requests(), 9);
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
