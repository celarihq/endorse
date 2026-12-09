use std::sync::atomic::Ordering;

use serde_json::json;

use super::*;

const LONG: Duration = Duration::from_secs(10);

/// Signs once, fails once, and is refused four ways: a token, a key with
/// no grant, a policy, and a bad request.
fn every_event(setup: &Setup, server: &Server) {
    let who = principal(server);
    sign_authenticode(&ViaServer::new(server, &who, "rsa"), Some("My App")).unwrap();

    setup.watch.fail.store(true, Ordering::SeqCst);
    let failed = server
        .submit(&who, "mini", hash_item(), None, LONG, &peer())
        .unwrap();
    assert!(
        matches!(&failed.items[..], [ItemState::Failed { message }] if message == "the token was unplugged")
    );
    setup.watch.fail.store(false, Ordering::SeqCst);

    refusal(server.authenticate(&with_kid(&rs256(), "rotated"), &peer()));
    refusal(server.submit(&who, "secret", hash_item(), None, LONG, &peer()));
    refusal(server.submit(&who, "locked", hash_item(), None, LONG, &peer()));
    refusal(server.submit(&who, "mini", Vec::new(), None, LONG, &peer()));
}

fn hash_item() -> Vec<Item> {
    vec![Item {
        scheme: Scheme::Ed25519,
        request: OwnedRequest::MinisignHash { hash: [9; 64] },
        file: None,
    }]
}

/// The test configuration with a key no one may use and one a policy
/// locks.
fn text() -> String {
    format!(
        "{}[profiles.secret]\nprovider = \"file\"\nformat = \"minisign\"\nkey = '{FIXTURES}/minisign-nopw.key'\n\
         [profiles.locked]\nprovider = \"file\"\nformat = \"minisign\"\npolicy = \"locked\"\n\
         key = '{FIXTURES}/minisign-nopw.key'\n[policies.locked]\nworkloads = \"deny\"\n\
         [[allow]]\nwho = [\"release-ci\"]\nkeys = [\"locked\"]\n",
        config_text()
    )
}

#[test]
fn every_event_is_logged_and_the_chain_holds() {
    let setup = Setup::new("log-events");
    let server = setup.start(&text()).unwrap();
    every_event(&setup, &server);
    drop(server);

    let lines = setup.log_lines();
    let events: Vec<(&str, Option<&str>)> = lines
        .iter()
        .map(|l| (l["event"].as_str().unwrap(), l["key"].as_str()))
        .collect();
    assert_eq!(
        events,
        [
            ("signed", Some("rsa")),
            ("failed", Some("mini")),
            ("refused", None),
            ("refused", Some("secret")),
            ("refused", Some("locked")),
            ("refused", Some("mini")),
        ]
    );
    assert_eq!(verify(&setup.log_path()), Ok(6));
    assert_eq!(lines[0]["prev"], "0".repeat(64));

    // What a signature's line says.
    let signed = &lines[0];
    let who = &signed["who"];
    assert_eq!(who["workloads"], json!(["release-ci"]));
    assert_eq!(who["issuer"], "test");
    assert_eq!(who["sub"], "repo:example/app:ref:refs/tags/v1.0.0");
    for (name, value) in [
        ("environment", "release"),
        ("ref", "refs/tags/v1.0.0"),
        ("repository_id", "812345678"),
        ("repository_owner_id", "1234567"),
    ] {
        assert_eq!(who["claims"][name], value, "{name}");
    }
    assert_eq!(signed["time"], NOW);
    assert_eq!(signed["format"], "authenticode");
    assert_eq!(signed["scheme"], "RSA PKCS#1 v1.5 over SHA-256");
    assert_eq!(signed["file_digest"], "5a".repeat(32));
    assert_eq!(signed["file"], "app.exe");
    assert_eq!(signed["file_checked"], false);
    assert_eq!(signed["description"], "My App");
    assert!(signed.get("url").is_none());
    assert!(
        signed["certificate"]
            .as_str()
            .unwrap()
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    );
    assert_eq!(signed["ticket"].as_str().unwrap().len(), 32);
    assert!(!signed["signature"].as_str().unwrap().is_empty());
    assert_eq!(
        signed["peer"],
        json!({"address": "10.0.0.1:41234", "client_address_by_proxy": "203.0.113.5"})
    );

    let failed = &lines[1];
    assert_eq!(failed["reason"], "the token was unplugged");
    assert_eq!(failed["file_digest"], "09".repeat(64));
    assert!(failed.get("signature").is_none() && failed.get("file").is_none());
    assert!(failed.get("certificate").is_none());

    let token = &lines[2];
    assert!(token.get("who").is_none());
    assert_eq!(
        token["reason"],
        "token refused: the issuer has no key \"…\""
    );
    assert!(
        lines[3]["reason"]
            .as_str()
            .unwrap()
            .contains("may not sign")
    );
    assert!(
        lines[4]["reason"]
            .as_str()
            .unwrap()
            .contains("a policy refuses")
    );
    assert!(lines[5]["reason"].as_str().unwrap().contains("not 0"));
}

#[test]
fn nothing_secret_is_logged() {
    let setup = Setup::new("log-secrets");
    let server = setup.start(&text()).unwrap();
    every_event(&setup, &server);
    for token in [rs256(), es256()] {
        let who = server.authenticate(&token, &peer()).unwrap();
        server
            .submit(&who, "mini", hash_item(), None, LONG, &peer())
            .unwrap();
        // With its signature spoiled.
        refusal(server.authenticate(&format!("{token}x"), &peer()));
    }
    drop(server);
    let log = setup.log_text();
    for token in [rs256(), es256(), with_kid(&rs256(), "rotated")] {
        for part in token.split('.') {
            assert!(!log.contains(part), "a part of a token is in the log");
        }
    }
    assert!(!log.contains("rotated"));
    assert!(!log.contains(KEY_PASSWORD));
    let notes = setup.notes.lock().unwrap().join("\n");
    assert!(!notes.contains(KEY_PASSWORD));
}

#[test]
fn a_changed_or_missing_line_breaks_the_chain_there() {
    let setup = Setup::new("log-broken");
    let server = setup.start(&text()).unwrap();
    every_event(&setup, &server);
    drop(server);
    let path = setup.log_path();
    let good = setup.log_text();
    let lines: Vec<&str> = good.lines().collect();
    assert_eq!(verify(&path), Ok(6));

    let write = |lines: &[String]| {
        std::fs::write(
            &path,
            lines.iter().map(|l| format!("{l}\n")).collect::<String>(),
        )
        .unwrap();
    };
    let owned: Vec<String> = lines.iter().map(|l| l.to_string()).collect();

    // Line 2 changed: the chain breaks at line 3, whose `prev` was line 2's.
    let mut changed = owned.clone();
    changed[1] = changed[1].replace("the token was unplugged", "all fine");
    write(&changed);
    let err = verify(&path).unwrap_err().to_string();
    assert!(
        err.contains("line 3: `prev` isn't the hash of the line before it"),
        "{err}"
    );

    // Line 2 taken out: what is now line 2 doesn't follow line 1.
    let mut removed = owned.clone();
    removed.remove(1);
    write(&removed);
    let err = verify(&path).unwrap_err().to_string();
    assert!(err.contains("line 2: `prev` isn't the hash"), "{err}");

    // The first line taken out.
    write(&owned[1..]);
    let err = verify(&path).unwrap_err().to_string();
    assert!(err.contains("line 1: `prev` isn't all zeros"), "{err}");

    // A line that isn't JSON, and one cut short.
    let mut garbled = owned.clone();
    garbled[3] = "{".into();
    write(&garbled);
    let err = verify(&path).unwrap_err().to_string();
    assert!(err.contains("line 4: isn't a JSON object"), "{err}");
    std::fs::write(&path, &good[..good.len() - 1]).unwrap();
    assert!(verify(&path).is_err());

    std::fs::write(&path, &good).unwrap();
    assert_eq!(verify(&path), Ok(6));
}

#[test]
fn a_restarted_server_carries_on_the_chain() {
    let setup = Setup::new("log-restart");
    let server = setup.start(&text()).unwrap();
    every_event(&setup, &server);
    drop(server);
    let server = setup.start(&text()).unwrap();
    every_event(&setup, &server);
    drop(server);
    assert_eq!(verify(&setup.log_path()), Ok(12));

    // A log whose last line was cut short isn't carried on.
    let text_now = setup.log_text();
    std::fs::write(setup.log_path(), &text_now[..text_now.len() - 5]).unwrap();
    let err = setup.start(&text()).err().unwrap().to_string();
    assert!(err.contains("doesn't end with a line break"), "{err}");
}

#[test]
fn a_log_that_cant_be_written_stops_signing() {
    let setup = Setup::new("log-fails");
    let server = setup.start(&text()).unwrap();
    let who = principal(&server);
    let not_released = ItemState::Failed {
        message: "the signature couldn't be recorded in the audit log, so it isn't released".into(),
    };

    setup.watch.log_fails.store(true, Ordering::SeqCst);
    let view = server
        .submit(&who, "mini", hash_item(), None, LONG, &peer())
        .unwrap();
    // The signature was made, but isn't given out.
    assert_eq!(view.items, std::slice::from_ref(&not_released));
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 1);
    let again = server.ticket(&who, &view.id, Duration::ZERO).unwrap();
    assert_eq!(again.items, [not_released]);
    assert!(
        setup
            .notes
            .lock()
            .unwrap()
            .iter()
            .any(|n| n.contains("was made but couldn't be recorded in the audit log")),
    );

    // Nothing more is signed while the log is broken; refusing still works.
    for _ in 0..2 {
        let r = refusal(server.submit(&who, "mini", hash_item(), None, LONG, &peer()));
        assert_eq!(r.kind, RefusalKind::Unavailable);
        assert_eq!(
            r.message,
            "the audit log can't be written, so nothing is signed until it can"
        );
    }
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 1);
    let r = refusal(server.authenticate("garbage", &peer()));
    assert_eq!(r.kind, RefusalKind::Unauthenticated);

    // Once it can be written again, signing goes on after a `resumed` line.
    setup.watch.log_fails.store(false, Ordering::SeqCst);
    let view = server
        .submit(&who, "mini", hash_item(), None, LONG, &peer())
        .unwrap();
    assert!(matches!(&view.items[..], [ItemState::Done { .. }]));
    drop(server);
    let events: Vec<String> = setup
        .log_lines()
        .iter()
        .map(|l| l["event"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(events, ["resumed", "signed"]);
    assert_eq!(verify(&setup.log_path()), Ok(2));
}
