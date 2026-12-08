use std::sync::atomic::Ordering;

use super::*;

const LONG: Duration = Duration::from_secs(10);

fn hashes(n: usize) -> Vec<Item> {
    (0..n)
        .map(|i| Item {
            scheme: Scheme::Ed25519,
            request: OwnedRequest::MinisignHash {
                hash: [i as u8; 64],
            },
            file: Some(format!("file{i}.zip")),
        })
        .collect()
}

fn other_owner(who: &Principal) -> Principal {
    Principal {
        subject: "repo:example/other:ref:refs/heads/main".into(),
        ..who.clone()
    }
}

#[test]
fn a_ticket_can_be_checked_on_later() {
    let setup = Setup::new("tickets-later");
    let server = setup.start(&config_text()).unwrap();
    let who = principal(&server);
    setup.watch.gate.close();
    let view = server
        .submit(&who, "mini", hashes(2), None, Duration::ZERO, &peer())
        .unwrap();
    assert!(!view.finished);
    assert_eq!(view.id.len(), 32);
    assert!(
        view.id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    assert_eq!(view.items, [ItemState::Waiting, ItemState::Waiting]);
    // Two items before anything is measured: 2 s each.
    assert_eq!(view.check_back, Some(4));

    // Only its owner sees it; to anyone else it's as if it weren't there.
    let stranger = other_owner(&who);
    let theirs = refusal(server.ticket(&stranger, &view.id, Duration::ZERO));
    let unknown = refusal(server.ticket(&who, &"0".repeat(32), Duration::ZERO));
    assert_eq!(theirs, unknown);
    assert_eq!(theirs.kind, RefusalKind::NotFound);
    assert_eq!(refusal(server.cancel(&stranger, &view.id)), unknown);

    setup.watch.gate.open();
    let done = server.ticket(&who, &view.id, LONG).unwrap();
    assert!(done.finished);
    assert_eq!(done.check_back, None);
    assert!(
        done.items
            .iter()
            .all(|i| matches!(i, ItemState::Done { signature, .. } if signature.len() == 64))
    );
}

#[test]
fn the_same_idempotency_key_gives_the_same_ticket() {
    let setup = Setup::new("tickets-idempotent");
    let server = setup.start(&config_text()).unwrap();
    let who = principal(&server);
    let first = server
        .submit(&who, "mini", hashes(1), Some("build-17"), LONG, &peer())
        .unwrap();
    let again = server
        .submit(&who, "mini", hashes(1), Some("build-17"), LONG, &peer())
        .unwrap();
    assert_eq!(first, again);
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 1);

    // Another key, another owner or another idempotency key is new.
    let other = server
        .submit(&who, "mini", hashes(1), Some("build-18"), LONG, &peer())
        .unwrap();
    assert_ne!(other.id, first.id);
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 2);
}

#[test]
fn cancel_withdraws_what_hasnt_started() {
    let setup = Setup::new("tickets-cancel");
    let server = setup.start(&config_text()).unwrap();
    let who = principal(&server);
    setup.watch.gate.close();
    let view = server
        .submit(&who, "mini", hashes(3), None, Duration::ZERO, &peer())
        .unwrap();
    // The first item is being signed, held at the gate.
    setup.watch.gate.wait_for_one_held();
    let cancelled = server.cancel(&who, &view.id).unwrap();
    let withdrawn = ItemState::Failed {
        message: "withdrawn".into(),
    };
    assert_eq!(
        cancelled.items,
        [ItemState::Waiting, withdrawn.clone(), withdrawn.clone()]
    );
    assert!(!cancelled.finished);
    setup.watch.gate.open();
    let done = server.ticket(&who, &view.id, LONG).unwrap();
    assert!(done.finished);
    assert!(matches!(done.items[0], ItemState::Done { .. }));
    assert_eq!(done.items[1..], [withdrawn.clone(), withdrawn]);
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 1);
}

#[test]
fn a_finished_ticket_is_kept_for_ten_minutes() {
    let setup = Setup::new("tickets-kept");
    let server = setup.start(&config_text()).unwrap();
    let who = principal(&server);
    let view = server
        .submit(&who, "mini", hashes(1), Some("once"), LONG, &peer())
        .unwrap();
    assert!(view.finished);
    setup.advance(599);
    assert_eq!(server.ticket(&who, &view.id, Duration::ZERO).unwrap(), view);
    setup.advance(1);
    let r = refusal(server.ticket(&who, &view.id, Duration::ZERO));
    assert_eq!(r.kind, RefusalKind::NotFound);
    assert_eq!(server.tickets.count(NOW + 600), 0);
    // Its idempotency key went with it.
    let again = server
        .submit(&who, "mini", hashes(1), Some("once"), LONG, &peer())
        .unwrap();
    assert_ne!(again.id, view.id);
}

#[test]
fn the_hint_follows_the_measured_average() {
    let setup = Setup::new("tickets-hint");
    let server = setup.start(&config_text()).unwrap();
    let who = principal(&server);
    let hint = |items: usize| {
        setup.watch.gate.close();
        let view = server
            .submit(&who, "mini", hashes(items), None, Duration::ZERO, &peer())
            .unwrap();
        let hint = view.check_back.unwrap();
        server.cancel(&who, &view.id).unwrap();
        setup.watch.gate.open();
        server.ticket(&who, &view.id, LONG).unwrap();
        hint
    };
    let measure = |ms: u64, count: usize| {
        setup.measured_ms.store(ms, Ordering::SeqCst);
        let view = server
            .submit(&who, "mini", hashes(count), None, LONG, &peer())
            .unwrap();
        assert!(view.finished);
    };

    // Before anything is measured: 2 s an item. Each `measure` fills the
    // window of 8, and an item `hint` lets finish takes the same time, so
    // the average stays put.
    assert_eq!(hint(3), 6);
    measure(3000, 8);
    assert_eq!(hint(4), 12);
    // At most 30 s.
    assert_eq!(hint(11), 30);
    // 0.25 s, so 4 items take 1 s and 5 take 2, rounded up.
    measure(250, 8);
    assert_eq!(hint(4), 1);
    assert_eq!(hint(5), 2);
    // Never less than a second.
    measure(1, 8);
    assert_eq!(hint(1), 1);

    // Tickets ahead on the key count too.
    measure(2000, 8);
    setup.watch.gate.close();
    let ahead = server
        .submit(&who, "mini", hashes(3), None, Duration::ZERO, &peer())
        .unwrap();
    let behind = server
        .submit(&who, "mini", hashes(2), None, Duration::ZERO, &peer())
        .unwrap();
    assert_eq!(ahead.check_back, Some(6));
    assert_eq!(behind.check_back, Some(10));
    setup.watch.gate.open();
    assert!(server.ticket(&who, &behind.id, LONG).unwrap().finished);
}

#[test]
fn an_idempotency_key_names_one_request() {
    let setup = Setup::new("tickets-idempotent-other");
    let server = setup.start(&config_text()).unwrap();
    let who = principal(&server);
    let first = server
        .submit(&who, "mini", hashes(2), Some("build-17"), LONG, &peer())
        .unwrap();
    let mut different = hashes(2);
    different[1].request = OwnedRequest::MinisignHash { hash: [9; 64] };
    let r = refusal(server.submit(&who, "mini", different, Some("build-17"), LONG, &peer()));
    assert_eq!(r.kind, RefusalKind::BadRequest);
    assert_eq!(
        r.message,
        "this idempotency key was already used for a different request"
    );
    // Fewer items, or another scheme, aren't the same request either.
    let r = refusal(server.submit(&who, "mini", hashes(1), Some("build-17"), LONG, &peer()));
    assert_eq!(r.kind, RefusalKind::BadRequest);
    // The file name the client gives isn't part of what is signed.
    let mut renamed = hashes(2);
    renamed[0].file = Some("renamed.zip".into());
    let same = server
        .submit(&who, "mini", renamed, Some("build-17"), LONG, &peer())
        .unwrap();
    assert_eq!(same, first);
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 2);
}

#[test]
fn a_key_takes_at_most_1024_waiting_items() {
    let setup = Setup::new("tickets-bounded");
    let server = setup.start(&config_text()).unwrap();
    let who = principal(&server);
    setup.watch.gate.close();
    let mut ids = Vec::new();
    for _ in 0..16 {
        let view = server
            .submit(&who, "mini", hashes(64), None, Duration::ZERO, &peer())
            .unwrap();
        ids.push(view.id);
    }
    let r = refusal(server.submit(&who, "mini", hashes(1), None, Duration::ZERO, &peer()));
    assert_eq!(r.kind, RefusalKind::Unavailable);
    assert_eq!(r.message, "the key has too much waiting; try again shortly");
    assert_eq!(server.tickets.count(NOW), 16);
    // Withdrawn items no longer count.
    server.cancel(&who, &ids[15]).unwrap();
    let view = server
        .submit(&who, "mini", hashes(1), None, Duration::ZERO, &peer())
        .unwrap();
    for id in ids.iter().chain([&view.id]) {
        server.cancel(&who, id).unwrap();
    }
    setup.watch.gate.open();
    assert!(server.ticket(&who, &ids[0], LONG).unwrap().finished);
}
