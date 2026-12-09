use std::sync::atomic::Ordering;

use endorse_core::minisign::{self, PublicKey};

use super::*;

/// How long a test waits for its ticket. The wait ends as soon as the ticket
/// does, so the length only matters on a slow machine: 64 signatures through
/// a key that signs one at a time are 64 synced log lines and checkpoints,
/// which took a GitHub Windows runner more than 10 seconds.
const WAIT: Duration = Duration::from_secs(60);

fn submit(
    server: &Server,
    who: &Principal,
    key: &str,
    items: Vec<Item>,
) -> Result<TicketView, Refusal> {
    server.submit(who, key, items, None, WAIT, &peer())
}

#[test]
fn authenticode_with_rsa_and_ec_keys() {
    let setup = Setup::new("sign-authenticode");
    let server = setup.start(&config_text()).unwrap();
    let who = principal(&server);

    let rsa = ViaServer::new(&server, &who, "rsa");
    assert_eq!(rsa.key_algorithm(), KeyAlgorithm::Rsa);
    sign_authenticode(&rsa, Some("My App")).unwrap();

    let ec = ViaServer::new(&server, &who, "ec");
    assert_eq!(ec.key_algorithm(), KeyAlgorithm::EcP256);
    sign_authenticode(&ec, None).unwrap();
    sign_authenticode(&ec, Some("Anything")).unwrap();

    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 3);
}

#[test]
fn both_minisign_signatures() {
    let setup = Setup::new("sign-minisign");
    let server = setup.start(&config_text()).unwrap();
    let who = principal(&server);
    let mini = ViaServer::new(&server, &who, "mini");
    assert_eq!(mini.key_algorithm(), KeyAlgorithm::Ed25519);
    let public =
        PublicKey::from_text(&std::fs::read_to_string(fixture("minisign-nopw.pub")).unwrap())
            .unwrap();
    let message = fixture("minisign-message.txt");
    let output = setup.dir.0.join("minisign-message.txt.minisig");
    // stage_file checks each signature against the public key.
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
    let sent = mini.sent.lock().unwrap();
    assert!(matches!(
        sent.as_slice(),
        [
            (_, OwnedRequest::MinisignHash { .. }),
            (_, OwnedRequest::MinisignGlobal { .. })
        ]
    ));
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 2);
}

#[test]
fn requests_that_dont_check_out_are_bad_and_nothing_is_queued() {
    let setup = Setup::new("sign-bad");
    let server = setup.start(&config_text()).unwrap();
    let who = principal(&server);
    let item = rsa_item(&server, &who);
    let signed = setup.watch.signed.load(Ordering::SeqCst);
    let tickets = server.tickets.count(NOW);
    let bad = |items: Vec<Item>, key: &str, expected: &str| {
        let r = refusal(submit(&server, &who, key, items));
        assert_eq!(r.kind, RefusalKind::BadRequest, "{}", r.message);
        assert!(
            r.message.contains(expected),
            "expected {expected:?} in: {}",
            r.message
        );
        assert_eq!(setup.watch.signed.load(Ordering::SeqCst), signed);
        assert_eq!(server.tickets.count(NOW), tickets);
    };

    // One byte of the attributes changed, after a good item.
    let mut tampered = item.clone();
    let OwnedRequest::Authenticode { attributes, .. } = &mut tampered.request else {
        unreachable!()
    };
    *attributes.last_mut().unwrap() ^= 1;
    bad(vec![item.clone(), tampered], "rsa", "item 2: ");

    // A description other than the profile's.
    let via = ViaServer::new(&server, &who, "rsa");
    let err = sign_authenticode(&via, Some("Not My App")).unwrap_err();
    assert!(
        err.to_string()
            .contains("item 1: the key \"rsa\" signs only with the description \"My App\""),
        "{err}"
    );
    let err = sign_authenticode(&via, None).unwrap_err();
    assert!(
        err.to_string().contains("signs only with the description"),
        "{err}"
    );

    // A Minisign request to an Authenticode key.
    let minisign = Item {
        scheme: Scheme::Ed25519,
        request: OwnedRequest::MinisignHash { hash: [7; 64] },
        file: None,
    };
    bad(
        vec![minisign],
        "rsa",
        "item 1: it asks for a minisign signature, but the key \"rsa\" makes authenticode \
         signatures",
    );
    // And the scheme must fit the key.
    let mut wrong_scheme = item.clone();
    wrong_scheme.scheme = Scheme::Ecdsa(endorse_core::DigestAlgorithm::Sha256);
    bad(vec![wrong_scheme], "rsa", "item 1: ");

    // Between 1 and 64 items. (Minisign's first signature, of any hash,
    // is the quickest to make 64 of.)
    let hash = Item {
        scheme: Scheme::Ed25519,
        request: OwnedRequest::MinisignHash { hash: [7; 64] },
        file: None,
    };
    bad(
        Vec::new(),
        "mini",
        "a request holds from 1 to 64 items, not 0",
    );
    bad(
        vec![hash.clone(); 65],
        "mini",
        "a request holds from 1 to 64 items, not 65",
    );
    let view = submit(&server, &who, "mini", vec![hash; 64]).unwrap();
    assert!(view.finished);
    assert_eq!(view.items.len(), 64);
    assert!(
        view.items
            .iter()
            .all(|i| matches!(i, ItemState::Done { .. }))
    );
}

fn with_policies(extra: &str, from: &str, to: &str) -> String {
    let text = config_text();
    assert!(text.contains(from), "{from}");
    format!("{}{extra}", text.replacen(from, to, 1))
}

#[test]
fn who_may_sign_with_what() {
    let setup = Setup::new("sign-grants");

    // Granted only `ec`: the others are refused, as an unknown key is.
    let text = with_policies("", "keys = [\"rsa\", \"ec\", \"mini\"]", "keys = [\"ec\"]");
    let server = setup.start(&text).unwrap();
    let who = principal(&server);
    let names: Vec<String> = server.keys(&who).into_iter().map(|k| k.name).collect();
    assert_eq!(names, ["ec"]);
    let ec = ViaServer::new(&server, &who, "ec");
    sign_authenticode(&ec, None).unwrap();
    for key in ["rsa", "nothing"] {
        let r = refusal(submit(&server, &who, key, vec![]));
        assert_eq!(r.kind, RefusalKind::Forbidden);
        assert_eq!(
            r.message,
            format!("you may not sign with the key \"{key}\"")
        );
    }
    drop(server);

    // A grant to a group that holds the workload's group.
    let text = with_policies(
        "[groups.everyone]\nmembers = [\"release\"]\n",
        "who = [\"release\"]",
        "who = [\"everyone\"]",
    );
    let server = setup.start(&text).unwrap();
    let who = principal(&server);
    sign_authenticode(&ViaServer::new(&server, &who, "ec"), None).unwrap();
}

#[test]
fn policies_refuse() {
    let setup = Setup::new("sign-policies");
    let deny = "[policies.locked]\nworkloads = \"deny\"\n[policies.open]\nworkloads = \"allow\"\n\
                [policies.asked]\nworkloads = \"approve\"\n";
    let key_policy = |policy: &str| {
        with_policies(
            deny,
            "cert = '",
            &format!("policy = \"{policy}\"\ncert = '"),
        )
    };

    // `deny` on the key (the first `cert` is `rsa`'s).
    let server = setup.start(&key_policy("locked")).unwrap();
    let who = principal(&server);
    let item = rsa_item_elsewhere(&who);
    let r = refusal(submit(&server, &who, "rsa", vec![item.clone()]));
    assert_eq!(r.kind, RefusalKind::Forbidden);
    assert_eq!(
        r.message,
        "a policy refuses your workloads the use of the key \"rsa\""
    );
    assert!(server.keys(&who).iter().all(|k| k.name != "rsa"));
    drop(server);

    // `deny` on the workload's group wins over the key's `allow`.
    let text = key_policy("open").replace(
        "members = [\"release-ci\"]",
        "members = [\"release-ci\"]\npolicy = \"locked\"",
    );
    let server = setup.start(&text).unwrap();
    let r = refusal(submit(&server, &who, "rsa", vec![item.clone()]));
    assert_eq!(r.kind, RefusalKind::Forbidden);
    assert!(r.message.contains("a policy refuses"), "{}", r.message);
    drop(server);

    // `approve` refuses too, saying why.
    let server = setup.start(&key_policy("asked")).unwrap();
    let r = refusal(submit(&server, &who, "rsa", vec![item.clone()]));
    assert_eq!(r.kind, RefusalKind::Forbidden);
    assert_eq!(
        r.message,
        "signing with the key \"rsa\" needs someone's approval, which this version of the \
         server can't ask for yet"
    );
    drop(server);

    // `allow` on both lets it through.
    let text = key_policy("open").replace(
        "members = [\"release-ci\"]",
        "members = [\"release-ci\"]\npolicy = \"open\"",
    );
    let server = setup.start(&text).unwrap();
    assert!(submit(&server, &who, "rsa", vec![item]).unwrap().finished);
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 1);
}

/// A good request for key `rsa`, made through a server without policies.
fn rsa_item_elsewhere(who: &Principal) -> Item {
    let setup = Setup::new("sign-policies-item");
    let server = setup.start(&config_text()).unwrap();
    rsa_item(&server, who)
}

#[test]
fn a_profiles_digest_is_enforced() {
    use endorse_core::DigestAlgorithm;
    use endorse_core::authenticode::{self, SignOptions, Subject};

    let setup = Setup::new("sign-digest");
    let text = config_text().replace(
        "description = \"My App\"",
        "description = \"My App\"\ndigest = \"sha384\"",
    );
    let server = setup.start(&text).unwrap();
    let who = principal(&server);
    let via = ViaServer::new(&server, &who, "rsa");
    let sign = |digest: DigestAlgorithm| {
        authenticode::sign::<RustCrypto>(
            Subject::PeImage,
            &vec![0x5a; digest.output_len()],
            digest,
            &via,
            &SignOptions {
                description: Some("My App".into()),
                ..SignOptions::default()
            },
            None,
        )
    };
    let err = sign(DigestAlgorithm::Sha256).unwrap_err().to_string();
    assert!(
        err.contains("item 1: the key \"rsa\" signs only SHA-384 digests, not SHA-256"),
        "{err}"
    );
    sign(DigestAlgorithm::Sha384).unwrap();
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 1);
}

#[test]
fn a_minisign_profiles_public_key_must_be_its_keys() {
    let setup = Setup::new("sign-public-key");
    let with = |public: &str| {
        config_text().replace(
            "format = \"minisign\"",
            &format!("format = \"minisign\"\npublic_key = '{FIXTURES}/{public}'"),
        )
    };
    let server = setup.start(&with("minisign-nopw.pub")).unwrap();
    drop(server);
    let err = setup
        .start(&with("minisign.pub"))
        .err()
        .unwrap()
        .to_string();
    assert!(
        err.contains("can't open the key of profile \"mini\""),
        "{err}"
    );
    assert!(err.contains("minisign.pub"), "{err}");
}
