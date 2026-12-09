use std::sync::atomic::Ordering;

use super::*;

const LONG: Duration = Duration::from_secs(10);

fn hash_item() -> Vec<Item> {
    vec![Item {
        scheme: Scheme::Ed25519,
        request: OwnedRequest::MinisignHash { hash: [3; 64] },
        file: None,
    }]
}

#[test]
fn a_key_is_opened_again_when_its_login_ends() {
    let setup = Setup::new("keys-reopen");
    let watch = &setup.watch;
    watch.expires_at.store(NOW + 100, Ordering::SeqCst);
    let server = setup.start(&config_text()).unwrap();
    let who = principal(&server);
    let opens = || watch.opens.load(Ordering::SeqCst);
    // One opening for each of the three keys.
    assert_eq!(opens(), 3);
    let sign = || {
        server
            .submit(&who, "mini", hash_item(), None, LONG, &peer())
            .unwrap()
    };
    let signed = |view: &TicketView| matches!(&view.items[..], [ItemState::Done { .. }]);

    // Before the login ends, the key is used as it is.
    assert!(signed(&sign()));
    assert_eq!(opens(), 3);

    // Once it has ended, the next job opens it again first.
    setup.advance(100);
    watch.expires_at.store(NOW + 1000, Ordering::SeqCst);
    assert!(signed(&sign()));
    assert_eq!(opens(), 4);
    assert!(signed(&sign()));
    assert_eq!(opens(), 4);

    // An opening that fails fails that job's items, and they're logged.
    setup.advance(900);
    watch.open_fails.store(true, Ordering::SeqCst);
    let failed = sign();
    assert_eq!(opens(), 5);
    assert_eq!(
        failed.items,
        [ItemState::Failed {
            message: "the key couldn't be opened again: the card was taken out".into()
        }]
    );

    // The next job a minute later tries again.
    setup.advance(60);
    watch.open_fails.store(false, Ordering::SeqCst);
    watch.expires_at.store(NOW + 5000, Ordering::SeqCst);
    assert!(signed(&sign()));
    assert_eq!(opens(), 6);
    assert!(signed(&sign()));
    assert_eq!(opens(), 6);
    drop(server);

    let lines = setup.log_lines();
    let events: Vec<&str> = lines.iter().map(|l| l["event"].as_str().unwrap()).collect();
    assert_eq!(
        events,
        ["signed", "signed", "signed", "failed", "signed", "signed"]
    );
    assert_eq!(
        lines[3]["reason"],
        "the key couldn't be opened again: the card was taken out"
    );
    assert_eq!(verify(&setup.log_path()), Ok(6));
}

#[test]
fn a_failed_opening_isnt_tried_again_for_a_minute() {
    let setup = Setup::new("keys-reopen-pause");
    let watch = &setup.watch;
    watch.expires_at.store(NOW + 100, Ordering::SeqCst);
    let server = setup.start(&config_text()).unwrap();
    let who = principal(&server);
    let opens = || watch.opens.load(Ordering::SeqCst);
    let sign = || {
        server
            .submit(&who, "mini", hash_item(), None, LONG, &peer())
            .unwrap()
            .items
    };
    let failed = [ItemState::Failed {
        message: "the key couldn't be opened again: the card was taken out".into(),
    }];

    setup.advance(100);
    watch.open_fails.store(true, Ordering::SeqCst);
    assert_eq!(sign(), failed);
    assert_eq!(opens(), 4);

    // For a minute, other tickets fail the same way with no login.
    assert_eq!(sign(), failed);
    setup.advance(59);
    assert_eq!(sign(), failed);
    assert_eq!(opens(), 4);

    // Then the first tries once more, and fails again: another minute.
    setup.advance(1);
    assert_eq!(sign(), failed);
    assert_eq!(opens(), 5);
    assert_eq!(sign(), failed);
    assert_eq!(opens(), 5);

    setup.advance(60);
    watch.open_fails.store(false, Ordering::SeqCst);
    watch.expires_at.store(NOW + 5000, Ordering::SeqCst);
    assert!(matches!(&sign()[..], [ItemState::Done { .. }]));
    assert_eq!(opens(), 6);
    drop(server);

    // Each failed item is logged, whether a login was tried or not.
    let events: Vec<String> = setup
        .log_lines()
        .iter()
        .map(|l| l["event"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        events,
        ["failed", "failed", "failed", "failed", "failed", "signed"]
    );
}
