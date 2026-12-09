//! Each key's pool of workers, and the server's places shared by all.

use std::sync::atomic::Ordering;

use endorse_core::tlog::{self, Checkpoint, Verifier};

use super::*;

const LONG: Duration = Duration::from_secs(10);
/// Long enough for a worker that could start to have started.
const SETTLE: Duration = Duration::from_millis(100);

fn hashes(n: usize, first: u8) -> Vec<Item> {
    (0..n)
        .map(|i| Item {
            scheme: Scheme::Ed25519,
            request: OwnedRequest::MinisignHash {
                hash: [first.wrapping_add(i as u8); 64],
            },
            file: Some(format!("file{i}.zip")),
        })
        .collect()
}

/// The test configuration with the Minisign key's `concurrent` set to
/// `setting`, or taken out when it is empty.
fn mini(setting: &str) -> String {
    let text = config_text();
    assert!(text.contains("concurrent = 1\n"));
    text.replacen("concurrent = 1\n", setting, 1)
}

/// The test configuration with a second Minisign key, `mini2`, both of
/// them with `concurrent = each`, and the server's own `concurrent`.
fn two_minis(each: u32, server: u32) -> String {
    let text = mini(&format!("concurrent = {each}\n"))
        .replacen(
            "log = \"audit.jsonl\"\n",
            &format!("log = \"audit.jsonl\"\nconcurrent = {server}\n"),
            1,
        )
        .replacen(
            "keys = [\"rsa\", \"ec\", \"mini\"]",
            "keys = [\"rsa\", \"ec\", \"mini\", \"mini2\"]",
            1,
        );
    format!(
        "{text}\n[profiles.mini2]\nprovider = \"file\"\nformat = \"minisign\"\n\
         key = '{FIXTURES}/minisign-nopw.key'\nconcurrent = {each}\n"
    )
}

fn submit(server: &Server, who: &Principal, key: &str, items: Vec<Item>) -> TicketView {
    server
        .submit(who, key, items, None, Duration::ZERO, &peer())
        .unwrap()
}

fn log_keys(server: &Server) -> Vec<Verifier> {
    server
        .log_keys()
        .iter()
        .map(|k| Verifier::parse(k).unwrap())
        .collect()
}

/// Checks that `receipt` proves `signature` is in the log, under a
/// checkpoint signed by every one of `keys`.
fn check_receipt(keys: &[Verifier], signature: &[u8], receipt: &Receipt) {
    use base64ct::{Base64, Encoding};
    let keys: Vec<&Verifier> = keys.iter().collect();
    let text = tlog::open_note_by_all(&receipt.checkpoint, &keys).unwrap();
    let checkpoint = Checkpoint::parse(text).unwrap();
    assert_eq!(checkpoint.size, receipt.size);
    assert!(tlog::verify_inclusion(
        receipt.index,
        receipt.size,
        &tlog::leaf_hash(receipt.line.as_bytes()),
        &receipt.proof,
        &checkpoint.root,
    ));
    let line: Value = serde_json::from_str(&receipt.line).unwrap();
    assert_eq!(line["event"], "signed");
    assert_eq!(line["signature"], Base64::encode_string(signature));
}

#[test]
fn a_key_signs_up_to_its_limit_at_once() {
    let setup = Setup::new("pool-three");
    let server = setup.start(&mini("concurrent = 3\n")).unwrap();
    let who = principal(&server);
    assert_eq!(server.keys.get("mini").unwrap().workers, 3);
    setup.watch.gate.close();
    // One ticket: several workers take its items side by side.
    let view = submit(&server, &who, "mini", hashes(8, 0));
    setup.watch.gate.wait_for_held(3);
    std::thread::sleep(SETTLE);
    assert_eq!(setup.watch.gate.held(), 3);
    setup.watch.gate.open();
    let done = server.ticket(&who, &view.id, LONG).unwrap();
    assert!(done.finished);
    assert_eq!(setup.watch.most.load(Ordering::SeqCst), 3);
    let keys = log_keys(&server);
    for item in &done.items {
        let ItemState::Done { signature, receipt } = item else {
            panic!("{item:?}");
        };
        check_receipt(&keys, signature, receipt);
    }
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 8);
}

#[test]
fn a_key_that_panics_fails_its_item_and_keeps_its_worker() {
    let setup = Setup::new("pool-panic");
    let server = setup.start(&mini("concurrent = 1\n")).unwrap();
    let who = principal(&server);
    setup.watch.panics.store(true, Ordering::SeqCst);
    let view = submit(&server, &who, "mini", hashes(1, 0));
    let done = server.ticket(&who, &view.id, LONG).unwrap();
    assert!(done.finished);
    let ItemState::Failed { message } = &done.items[0] else {
        panic!("{:?}", done.items[0]);
    };
    assert!(message.contains("stopped unexpectedly"), "{message}");

    // The key's one worker is still there for the next item.
    setup.watch.panics.store(false, Ordering::SeqCst);
    let view = submit(&server, &who, "mini", hashes(1, 1));
    let done = server.ticket(&who, &view.id, LONG).unwrap();
    assert!(
        matches!(done.items[0], ItemState::Done { .. }),
        "{:?}",
        done.items[0]
    );
}

#[test]
fn a_key_file_with_no_limit_signs_one_for_each_processor() {
    let setup = Setup::new("pool-cpus");
    let server = setup.start(&mini("")).unwrap();
    let who = principal(&server);
    let cpus = std::thread::available_parallelism().map_or(1, usize::from);
    let workers = server.keys.get("mini").unwrap().workers;
    assert_eq!(workers, cpus.min(64));
    if workers > 1 {
        setup.watch.gate.close();
        let view = submit(&server, &who, "mini", hashes(4, 0));
        setup.watch.gate.wait_for_held(2);
        setup.watch.gate.open();
        assert!(server.ticket(&who, &view.id, LONG).unwrap().finished);
        assert!(setup.watch.most.load(Ordering::SeqCst) > 1);
    }
}

#[test]
fn each_provider_has_its_own_number_of_workers() {
    use crate::config::Settings;
    use endorse_config::Environment;

    let text = format!(
        "{}\n[profiles.certum]\nprovider = \"certum\"\nemail = \"e\"\nclient_id = \"i\"\n\
         client_secret = \"s\"\nseed = \"GEZA\"\n\n[profiles.azure]\nprovider = \"azure\"\n\
         auth = \"azure-cli\"\nendpoint = \"https://eus.codesigning.azure.net\"\naccount = \"a\"\n\
         certificate_profile = \"c\"\n\n[profiles.certum2]\nprovider = \"certum\"\nemail = \"e\"\n\
         client_id = \"i\"\nclient_secret = \"s\"\nseed = \"GEZA\"\nconcurrent = 2\n\n\
         [profiles.certum2x4]\nprovider = \"certum\"\nemail = \"e\"\nclient_id = \"i\"\n\
         client_secret = \"s\"\nseed = \"GEZA\"\nconcurrent = 2\nbatch = 4\n\n\
         [profiles.certum8]\nprovider = \"certum\"\nemail = \"e\"\nclient_id = \"i\"\n\
         client_secret = \"s\"\nseed = \"GEZA\"\nbatch = 8\n\n\
         [profiles.certum16x8]\nprovider = \"certum\"\nemail = \"e\"\nclient_id = \"i\"\n\
         client_secret = \"s\"\nseed = \"GEZA\"\nconcurrent = 16\nbatch = 8\n\n\
         [profiles.file5]\nprovider = \"file\"\nkey = \"k.pem\"\nconcurrent = 5\n\n\
         [profiles.file]\nprovider = \"file\"\nkey = \"k.pem\"\n",
        config_text()
    );
    let settings =
        Settings::parse(&text, std::path::Path::new("/srv/endorse-server.toml")).unwrap();
    let overrides = std::collections::BTreeMap::new();
    let env = Environment {
        note: &|_, _| {},
        var: &|_| None,
        interactive: false,
        prompter: None,
        overrides: &overrides,
    };
    let workers = |name: &str, cpus: usize| {
        let profile = settings.profiles.profile(Some(name)).unwrap();
        crate::keys::workers_for(&profile.resolve_key(&env).unwrap().provider, cpus)
    };
    // The providers' own limits, unless the profile says. Certum's one
    // task carries sixteen digests, so sixteen may be asked for at once.
    assert_eq!(workers("certum", 8), 16);
    assert_eq!(workers("azure", 8), 4);
    assert_eq!(workers("certum2", 8), 32);
    // A Certum key: concurrent × batch, so that signatures asked for
    // together can share a task; up to 64.
    assert_eq!(workers("certum2x4", 8), 8);
    assert_eq!(workers("certum8", 8), 8);
    assert_eq!(workers("certum16x8", 8), 64);
    // A key file: its own, or one for each processor, up to 64.
    assert_eq!(workers("file5", 8), 5);
    assert_eq!(workers("file", 8), 8);
    assert_eq!(workers("file", 200), 64);
    assert_eq!(workers("file", 0), 1);
    // A token: one, always.
    let token = endorse_config::Provider::Pkcs11 {
        module: "/m.so".into(),
        token: endorse_config::TokenChoice::Only,
        key_label: None,
        key_id: None,
        cert: None,
        pin: None,
        env: Vec::new(),
    };
    assert_eq!(crate::keys::workers_for(&token, 8), 1);
}

#[test]
fn the_server_keeps_to_its_own_limit_across_keys() {
    let setup = Setup::new("pool-server");
    let server = setup.start(&two_minis(2, 2)).unwrap();
    let who = principal(&server);
    setup.watch.gate.close();
    let first = submit(&server, &who, "mini", hashes(4, 0));
    let second = submit(&server, &who, "mini2", hashes(4, 10));
    setup.watch.gate.wait_for_held(2);
    std::thread::sleep(SETTLE);
    assert_eq!(setup.watch.gate.held(), 2);
    setup.watch.gate.open();
    for view in [first, second] {
        let done = server.ticket(&who, &view.id, LONG).unwrap();
        assert!(
            done.items
                .iter()
                .all(|i| matches!(i, ItemState::Done { .. }))
        );
    }
    assert_eq!(setup.watch.most.load(Ordering::SeqCst), 2);
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 8);
}

/// A request the server would accept for Authenticode key `key`.
fn authenticode_item(
    server: &Server,
    who: &Principal,
    key: &str,
    description: Option<&str>,
) -> Item {
    let via = ViaServer::new(server, who, key);
    sign_authenticode(&via, description).unwrap();
    let (scheme, request) = via.sent.lock().unwrap().pop().unwrap();
    Item {
        scheme,
        request,
        file: Some("app.exe".into()),
    }
}

#[test]
fn many_signatures_at_once_keep_the_log_whole() {
    use base64ct::{Base64, Encoding};

    let setup = Setup::new("pool-many");
    let text = mini("concurrent = 4\n").replacen(
        &format!("cert = '{FIXTURES}/ec256.pem'\n"),
        &format!("cert = '{FIXTURES}/ec256.pem'\nconcurrent = 3\n"),
        1,
    );
    let server = setup.start(&text).unwrap();
    let who = principal(&server);
    let rsa = authenticode_item(&server, &who, "rsa", Some("My App"));
    let ec = authenticode_item(&server, &who, "ec", None);
    // The two signatures that made the requests come first.
    let before = setup.log_lines().len();
    let released = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for t in 0..6u8 {
            let (server, who, rsa, ec, released) = (&server, &who, &rsa, &ec, &released);
            s.spawn(move || {
                for n in 0..3u8 {
                    let (key, items) = match (t + n) % 3 {
                        0 => ("rsa", vec![rsa.clone(); 3]),
                        1 => ("ec", vec![ec.clone(); 3]),
                        _ => ("mini", hashes(3, t * 16 + n * 3)),
                    };
                    let view = server.submit(who, key, items, None, LONG, &peer()).unwrap();
                    assert!(view.finished);
                    for item in view.items {
                        let ItemState::Done { signature, .. } = item else {
                            panic!("{item:?}");
                        };
                        released
                            .lock()
                            .unwrap()
                            .push(Base64::encode_string(&signature));
                    }
                }
            });
        }
    });
    drop(server);

    let mut released = released.into_inner().unwrap();
    assert_eq!(released.len(), 6 * 3 * 3);
    let mut logged: Vec<String> = setup.log_lines()[before..]
        .iter()
        .filter(|l| l["event"] == "signed")
        .map(|l| l["signature"].as_str().unwrap().to_string())
        .collect();
    released.sort();
    logged.sort();
    assert_eq!(logged.len(), released.len());
    assert!(
        logged == released,
        "the signed lines aren't the signatures released"
    );
    // The chain is whole, and the tree matches the last checkpoint, which
    // covers every line.
    let check = check_log(&setup.log_path(), &[], &[]).unwrap();
    assert_eq!(check.lines, setup.log_lines().len() as u64);
    assert_eq!(check.checkpoints.len(), 1);
    assert_eq!(check.checkpoints[0].1, check.lines);
    assert_eq!(check.keys.len(), 2);
}

#[test]
fn a_login_that_ended_is_opened_again_once_for_all_workers() {
    let setup = Setup::new("pool-reopen");
    let watch = &setup.watch;
    watch.expires_at.store(NOW + 100, Ordering::SeqCst);
    let server = setup.start(&mini("concurrent = 4\n")).unwrap();
    let who = principal(&server);
    let opens = || watch.opens.load(Ordering::SeqCst);
    assert_eq!(opens(), 3);

    // The opening is slow, so the other workers reach the key meanwhile.
    setup.advance(100);
    watch.expires_at.store(NOW + 1000, Ordering::SeqCst);
    watch.open_ms.store(200, Ordering::SeqCst);
    let view = server
        .submit(&who, "mini", hashes(8, 0), None, LONG, &peer())
        .unwrap();
    assert!(
        view.items
            .iter()
            .all(|i| matches!(i, ItemState::Done { .. }))
    );
    assert_eq!(opens(), 4);
}

#[test]
fn an_opening_that_fails_fails_its_ticket_once() {
    let setup = Setup::new("pool-reopen-fails");
    let watch = &setup.watch;
    watch.expires_at.store(NOW + 100, Ordering::SeqCst);
    let server = setup.start(&mini("concurrent = 4\n")).unwrap();
    let who = principal(&server);
    let opens = || watch.opens.load(Ordering::SeqCst);

    setup.advance(100);
    watch.open_fails.store(true, Ordering::SeqCst);
    watch.open_ms.store(200, Ordering::SeqCst);
    let view = server
        .submit(&who, "mini", hashes(6, 0), None, LONG, &peer())
        .unwrap();
    assert!(view.finished);
    let failed = ItemState::Failed {
        message: "the key couldn't be opened again: the card was taken out".into(),
    };
    assert!(view.items.iter().all(|i| *i == failed), "{:?}", view.items);
    // One login tried, not one for each item.
    assert_eq!(opens(), 4);

    // The next ticket's item a minute later opens the key again.
    setup.advance(60);
    watch.open_fails.store(false, Ordering::SeqCst);
    watch.open_ms.store(0, Ordering::SeqCst);
    watch.expires_at.store(NOW + 5000, Ordering::SeqCst);
    let view = server
        .submit(&who, "mini", hashes(2, 0), None, LONG, &peer())
        .unwrap();
    assert!(
        view.items
            .iter()
            .all(|i| matches!(i, ItemState::Done { .. }))
    );
    assert_eq!(opens(), 5);
    drop(server);
    let events: Vec<String> = setup
        .log_lines()
        .iter()
        .map(|l| l["event"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(events.iter().filter(|e| *e == "failed").count(), 6);
    assert_eq!(events.iter().filter(|e| *e == "signed").count(), 2);
}

#[test]
fn no_signature_is_released_whose_line_failed() {
    let setup = Setup::new("pool-log-fails");
    let server = setup.start(&mini("concurrent = 4\n")).unwrap();
    let who = principal(&server);
    setup.watch.gate.close();
    let view = submit(&server, &who, "mini", hashes(8, 0));
    setup.watch.gate.wait_for_held(4);
    setup.watch.log_fails.store(true, Ordering::SeqCst);
    setup.watch.gate.open();
    let done = server.ticket(&who, &view.id, LONG).unwrap();
    assert!(done.finished);
    let unrecorded = ItemState::Failed {
        message: "the signature couldn't be recorded in the audit log, so it isn't released".into(),
    };
    // The four being signed when the log failed were made and not
    // released. The four still waiting never reached the key: a worker
    // looks at the log before it signs.
    let unsigned = ItemState::Failed {
        message: "the audit log can't be written, so nothing is signed until it can".into(),
    };
    let count = |state: &ItemState| done.items.iter().filter(|i| *i == state).count();
    assert_eq!(
        (count(&unrecorded), count(&unsigned)),
        (4, 4),
        "{:?}",
        done.items
    );
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 4);

    // Once the log can be written, signing resumes.
    setup.watch.log_fails.store(false, Ordering::SeqCst);
    let view = server
        .submit(&who, "mini", hashes(4, 20), None, LONG, &peer())
        .unwrap();
    let keys = log_keys(&server);
    for item in &view.items {
        let ItemState::Done { signature, receipt } = item else {
            panic!("{item:?}");
        };
        check_receipt(&keys, signature, receipt);
    }
    drop(server);
    let events: Vec<String> = setup
        .log_lines()
        .iter()
        .map(|l| l["event"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(events, ["resumed", "signed", "signed", "signed", "signed"]);
    assert!(check_log(&setup.log_path(), &[], &[]).is_ok());
}

#[test]
fn no_key_is_used_once_the_log_cant_be_written() {
    let setup = Setup::new("pool-log-broken");
    let server = setup.start(&config_text()).unwrap();
    let who = principal(&server);
    let opened = setup.watch.opens.load(Ordering::SeqCst);
    setup.watch.gate.close();
    // The Minisign key signs one at a time: the first item is in hand, the
    // other two wait behind it.
    let view = submit(&server, &who, "mini", hashes(3, 0));
    setup.watch.gate.wait_for_held_within(1, LONG);
    setup.watch.log_fails.store(true, Ordering::SeqCst);
    setup.watch.gate.open();
    let done = server.ticket(&who, &view.id, LONG).unwrap();
    assert!(done.finished);
    let unrecorded = ItemState::Failed {
        message: "the signature couldn't be recorded in the audit log, so it isn't released".into(),
    };
    let broken = ItemState::Failed {
        message: LOG_BROKEN.into(),
    };
    assert_eq!(done.items, [unrecorded, broken.clone(), broken]);
    // The item in hand when the log broke was signed; the two after it
    // never reached the key, which wasn't opened again either.
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 1);
    assert_eq!(setup.watch.opens.load(Ordering::SeqCst), opened);
    // A new request is told the same.
    let r = refusal(server.submit(&who, "mini", hashes(1, 9), None, LONG, &peer()));
    assert_eq!(r.kind, RefusalKind::Unavailable);
    assert_eq!(r.message, LOG_BROKEN);

    // Once the log can be written, items queued are signed again.
    setup.watch.log_fails.store(false, Ordering::SeqCst);
    let view = server
        .submit(&who, "mini", hashes(2, 20), None, LONG, &peer())
        .unwrap();
    assert!(
        view.items
            .iter()
            .all(|i| matches!(i, ItemState::Done { .. })),
        "{:?}",
        view.items
    );
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 3);
}

#[test]
fn withdrawing_leaves_the_items_being_signed() {
    let setup = Setup::new("pool-cancel");
    let server = setup.start(&mini("concurrent = 2\n")).unwrap();
    let who = principal(&server);
    setup.watch.gate.close();
    let view = submit(&server, &who, "mini", hashes(5, 0));
    setup.watch.gate.wait_for_held(2);
    let cancelled = server.cancel(&who, &view.id).unwrap();
    let withdrawn = ItemState::Failed {
        message: "withdrawn".into(),
    };
    assert_eq!(
        cancelled.items,
        [
            ItemState::Waiting,
            ItemState::Waiting,
            withdrawn.clone(),
            withdrawn.clone(),
            withdrawn.clone()
        ]
    );
    setup.watch.gate.open();
    let done = server.ticket(&who, &view.id, LONG).unwrap();
    assert!(done.finished);
    assert!(
        done.items[..2]
            .iter()
            .all(|i| matches!(i, ItemState::Done { .. }))
    );
    assert_eq!(
        done.items[2..],
        [withdrawn.clone(), withdrawn.clone(), withdrawn]
    );
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 2);
}

#[test]
fn stopping_lets_the_items_in_hand_finish() {
    let setup = Setup::new("pool-stop");
    let server = setup.start(&mini("concurrent = 3\n")).unwrap();
    let who = principal(&server);
    setup.watch.gate.close();
    submit(&server, &who, "mini", hashes(10, 0));
    setup.watch.gate.wait_for_held(3);
    let stopping = std::thread::spawn(move || drop(server));
    while !setup.watch.closed.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(1));
    }
    std::thread::sleep(SETTLE);
    // Still waiting for the workers held at the gate.
    assert!(!stopping.is_finished());
    setup.watch.gate.open();
    stopping.join().unwrap();
    // The three in hand finished and were logged; nothing more was taken.
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 3);
    let lines = setup.log_lines();
    assert_eq!(lines.len(), 3);
    assert!(lines.iter().all(|l| l["event"] == "signed"));
    let check = check_log(&setup.log_path(), &[], &[]).unwrap();
    assert_eq!(check.checkpoints[0].1, 3);
}
