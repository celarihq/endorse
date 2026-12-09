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
fn a_finished_ticket_keeps_only_what_a_poll_returns() {
    let setup = Setup::new("tickets-kept-little");
    let server = setup.start(&config_text()).unwrap();
    let who = principal(&server);
    // Signed.
    let signed = server
        .submit(&who, "mini", hashes(2), None, LONG, &peer())
        .unwrap();
    assert!(signed.finished);
    // Failed.
    setup.watch.fail.store(true, Ordering::SeqCst);
    let failed = server
        .submit(&who, "mini", hashes(1), None, LONG, &peer())
        .unwrap();
    assert!(failed.finished);
    setup.watch.fail.store(false, Ordering::SeqCst);
    // Withdrawn while the first is being signed.
    setup.watch.gate.close();
    let view = server
        .submit(&who, "mini", hashes(3), None, Duration::ZERO, &peer())
        .unwrap();
    setup.watch.gate.wait_for_held_within(1, LONG);
    server.cancel(&who, &view.id).unwrap();
    setup.watch.gate.open();
    assert!(server.ticket(&who, &view.id, LONG).unwrap().finished);

    assert_eq!(server.tickets.count(NOW), 3);
    assert_eq!(server.tickets.held_after_finishing(NOW), 0);
    // And a poll still has all it had.
    assert_eq!(
        server.ticket(&who, &signed.id, Duration::ZERO).unwrap(),
        signed
    );
}

#[test]
fn finished_tickets_are_kept_up_to_256_an_owner_and_4096_in_all() {
    let tickets = Tickets::new();
    let owner = |n: usize| ("test".to_string(), format!("owner-{n}"), Vec::new());
    let add = |id: &str, owner: Owner| {
        let slot = Slot {
            scheme: Scheme::Ed25519,
            request: Some(OwnedRequest::MinisignHash { hash: [0; 64] }),
            record: serde_json::Map::new(),
            state: SlotState::Waiting,
        };
        let ticket = Ticket::new(owner, "mini", None, String::new(), vec![slot]);
        assert!(matches!(
            tickets.add(id.into(), ticket, u64::MAX, NOW),
            Added::New(_)
        ));
    };
    let finish = |id: &str| {
        add(id, owner_of_id(id));
        tickets.fail_waiting(id, "withdrawn", NOW);
    };
    fn owner_of_id(id: &str) -> Owner {
        let n = id.split_once('-').unwrap().0;
        ("test".to_string(), format!("owner-{n}"), Vec::new())
    }

    // Three of the first owner's that never finish, made first, so they
    // are the oldest.
    for i in 0..3 {
        add(&format!("waiting-{i}"), owner(0));
    }
    // 300 of theirs that finish one after another: the oldest 44 go.
    for i in 0..300 {
        finish(&format!("0-{i}"));
    }
    let (finished, unfinished) = tickets.kept(NOW);
    assert_eq!(finished.len(), 256);
    assert!((44..300).all(|i| finished.contains(&format!("0-{i}"))));
    assert_eq!(unfinished.len(), 3);

    // Sixteen more owners, 256 each: past 4096 in all, the oldest go, the
    // first owner's.
    for n in 1..17 {
        for i in 0..256 {
            finish(&format!("{n}-{i}"));
        }
    }
    let (finished, unfinished) = tickets.kept(NOW);
    assert_eq!(finished.len(), 4096);
    assert!(!finished.iter().any(|id| id.starts_with("0-")));
    assert_eq!(unfinished.len(), 3);
}

#[test]
fn polls_past_the_limits_answer_at_once() {
    let setup = Setup::new("tickets-polls");
    let server = Arc::new(setup.start(&config_text()).unwrap());
    let who = principal(&server);
    setup.watch.gate.close();
    let owners: Vec<Principal> = (0..9)
        .map(|n| owner_named(&who, &format!("poller-{n}")))
        .collect();
    let ids: Vec<String> = owners
        .iter()
        .map(|o| {
            server
                .submit(o, "mini", hashes(1), None, Duration::ZERO, &peer())
                .unwrap()
                .id
        })
        .collect();
    let patient = Duration::from_secs(30);
    let poll = |n: usize| {
        let (server, owner, id) = (server.clone(), owners[n].clone(), ids[n].clone());
        std::thread::spawn(move || server.ticket(&owner, &id, patient).unwrap())
    };
    // Answered as a poll with no wait is: as it is now, with a hint.
    let at_once = |n: usize| {
        let began = std::time::Instant::now();
        let view = server.ticket(&owners[n], &ids[n], patient).unwrap();
        assert!(began.elapsed() < Duration::from_secs(5));
        assert!(!view.finished);
        assert!(view.check_back.is_some());
    };

    // An owner's ninth.
    let mut waiting: Vec<_> = (0..8).map(|_| poll(0)).collect();
    wait_until(LONG, "8 polls waiting", || {
        server.tickets.polls.waiting() == 8
    });
    at_once(0);
    // The 65th, the first of its owner's.
    for n in 1..8 {
        waiting.extend((0..8).map(|_| poll(n)));
    }
    wait_until(LONG, "64 polls waiting", || {
        server.tickets.polls.waiting() == 64
    });
    at_once(8);

    setup.watch.gate.open();
    for thread in waiting {
        assert!(thread.join().unwrap().finished);
    }
    assert_eq!(server.tickets.polls.waiting(), 0);
}

/// The test configuration with a second workload, `other-ci`, that may
/// sign with the Minisign key.
fn with_other_workload() -> String {
    format!(
        "{}\n[workloads.other-ci]\nissuer = \"test\"\nclaims = {{ environment = \"other\" }}\n\n\
         [[allow]]\nwho = [\"other-ci\"]\nkeys = [\"mini\"]\n",
        config_text()
    )
}

#[test]
fn callers_with_one_subject_and_other_workloads_dont_share_tickets() {
    let setup = Setup::new("tickets-workloads");
    let server = setup.start(&with_other_workload()).unwrap();
    let who = principal(&server);
    // The same issuer and subject, as two workflows of one repository can
    // have on GitHub, matching other workloads.
    let with_workloads = |names: &[&str]| Principal {
        workloads: names.iter().map(|n| n.to_string()).collect(),
        ..who.clone()
    };
    let other = with_workloads(&["other-ci"]);
    let both = with_workloads(&["other-ci", "release-ci"]);
    setup.watch.gate.close();
    let view = server
        .submit(
            &who,
            "mini",
            hashes(2),
            Some("build-17"),
            Duration::ZERO,
            &peer(),
        )
        .unwrap();

    // Neither sees the ticket or can withdraw it: to them it isn't there.
    let unknown = refusal(server.ticket(&who, &"0".repeat(32), Duration::ZERO));
    for stranger in [&other, &both] {
        assert_eq!(
            refusal(server.ticket(stranger, &view.id, Duration::ZERO)),
            unknown
        );
        assert_eq!(refusal(server.cancel(stranger, &view.id)), unknown);
    }

    // The same idempotency key from each makes a ticket of each.
    let theirs = server
        .submit(
            &other,
            "mini",
            hashes(2),
            Some("build-17"),
            Duration::ZERO,
            &peer(),
        )
        .unwrap();
    let ours = server
        .submit(
            &both,
            "mini",
            hashes(2),
            Some("build-17"),
            Duration::ZERO,
            &peer(),
        )
        .unwrap();
    assert_ne!(theirs.id, view.id);
    assert_ne!(ours.id, view.id);
    assert_ne!(ours.id, theirs.id);
    // A repeat by the first is still the first's ticket.
    let again = server
        .submit(
            &who,
            "mini",
            hashes(2),
            Some("build-17"),
            Duration::ZERO,
            &peer(),
        )
        .unwrap();
    assert_eq!(again.id, view.id);
    assert_eq!(server.tickets.count(NOW), 3);
    // The workloads in another order are the same caller.
    let reordered = with_workloads(&["release-ci", "other-ci"]);
    server.ticket(&reordered, &ours.id, Duration::ZERO).unwrap();

    setup.watch.gate.open();
    for (owner, id) in [(&who, &view.id), (&other, &theirs.id), (&both, &ours.id)] {
        assert!(server.ticket(owner, id, LONG).unwrap().finished);
    }
    assert_eq!(setup.watch.signed.load(Ordering::SeqCst), 6);
}

#[test]
fn a_new_requests_first_wait_takes_a_place_as_a_poll_does() {
    let setup = Setup::new("tickets-first-wait");
    let server = Arc::new(setup.start(&config_text()).unwrap());
    let who = principal(&server);
    setup.watch.gate.close();
    let patient = Duration::from_secs(30);
    let waiting: Vec<_> = (0..8u8)
        .map(|n| {
            let (server, who) = (server.clone(), who.clone());
            let item = Item {
                scheme: Scheme::Ed25519,
                request: OwnedRequest::MinisignHash { hash: [n; 64] },
                file: None,
            };
            std::thread::spawn(move || {
                server
                    .submit(&who, "mini", vec![item], None, patient, &peer())
                    .unwrap()
            })
        })
        .collect();
    wait_until(LONG, "8 new requests waiting", || {
        server.tickets.polls.waiting() == 8
    });

    // The owner's ninth is answered at once, as a poll with no wait is,
    // and so is a poll of it.
    let began = std::time::Instant::now();
    let view = server
        .submit(&who, "mini", hashes(1), None, patient, &peer())
        .unwrap();
    assert!(began.elapsed() < Duration::from_secs(5));
    assert!(!view.finished);
    assert_eq!(view.items, [ItemState::Waiting]);
    assert!(view.check_back.is_some());
    let polled = server.ticket(&who, &view.id, patient).unwrap();
    assert!(began.elapsed() < Duration::from_secs(5));
    assert!(!polled.finished);
    // Another owner still has places of their own.
    let stranger = other_owner(&who);
    let theirs = std::thread::spawn({
        let server = server.clone();
        move || {
            server
                .submit(&stranger, "mini", hashes(1), None, patient, &peer())
                .unwrap()
        }
    });
    wait_until(LONG, "the other owner's request waiting", || {
        server.tickets.polls.waiting() == 9
    });

    setup.watch.gate.open();
    for thread in waiting {
        assert!(thread.join().unwrap().finished);
    }
    assert!(theirs.join().unwrap().finished);
    assert_eq!(server.tickets.polls.waiting(), 0);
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
