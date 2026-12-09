//! Refusal lines: each owner's first ten a minute, and the first of
//! everyone's with no owner, are written; the rest are counted and summed
//! up in a line once the minute is over.

use serde_json::{Value, json};

use super::*;

/// How long a test waits for the summary the server's own thread writes.
const LONG: Duration = Duration::from_secs(10);

const NOT_A_TOKEN: &str = "the bearer token isn't an ID token that names its issuer";

fn peer_at(port: u16) -> Peer {
    Peer {
        address: std::net::SocketAddr::from(([10, 0, 0, 2], port)),
        forwarded_for: None,
    }
}

fn refused_with_no_owner(server: &Server, peer: &Peer) -> Refusal {
    let r = refusal(server.authenticate("garbage", peer));
    assert_eq!(r.message, NOT_A_TOKEN);
    r
}

/// Refuses `who` the use of the key `key`, which isn't there.
fn refused_key(server: &Server, who: &Principal, key: &str) -> Refusal {
    let r = refusal(server.submit(who, key, Vec::new(), None, Duration::ZERO, &peer()));
    assert_eq!(
        r.message,
        format!("you may not sign with the key \"{key}\"")
    );
    r
}

/// The summary lines, which alone have a `count`.
fn summaries(setup: &Setup) -> Vec<Value> {
    setup
        .log_lines()
        .into_iter()
        .filter(|l| l.get("count").is_some())
        .collect()
}

#[test]
fn the_first_refusals_are_written_and_the_rest_counted_then_summed_up() {
    let setup = Setup::new("refusals-counted");
    let server = setup.start(&config_text()).unwrap();
    let who = principal(&server);

    // With no owner: one line, then the rest counted, from 11 peers and
    // for two reasons. Each answer is as it would be anyway.
    let first = refused_with_no_owner(&server, &peer());
    for port in 0..10 {
        assert_eq!(refused_with_no_owner(&server, &peer_at(port)), first);
    }
    let rotated = refusal(server.authenticate(&with_kid(&rs256(), "rotated"), &peer()));
    assert_eq!(rotated.kind, RefusalKind::Unauthenticated);
    assert_eq!(server.refusals.counted(), 11);

    // An owner: ten lines, then twenty counted, each for another key.
    for i in 0..30 {
        refused_key(&server, &who, &format!("k{i}"));
    }
    assert_eq!(server.refusals.counted(), 31);
    let lines = setup.log_lines();
    assert_eq!(lines.len(), 11);
    assert!(lines.iter().all(|l| l["event"] == "refused"));
    assert_eq!(lines[0]["reason"], NOT_A_TOKEN);
    assert!(lines[0].get("who").is_none());
    for (i, line) in lines[1..].iter().enumerate() {
        assert_eq!(line["key"], format!("k{i}"));
        assert_eq!(line["who"]["sub"], who.subject());
    }
    assert!(summaries(&setup).is_empty());

    // A minute on, both are summed up, whether by the server's thread or
    // the next refusal, which starts a new minute with a line of its own.
    setup.advance(60);
    refused_with_no_owner(&server, &peer());
    wait_until(LONG, "two summaries and the new line", || {
        setup.log_lines().len() == 14
    });
    assert_eq!(server.refusals.counted(), 0);
    let found = summaries(&setup);
    assert_eq!(found.len(), 2, "{found:?}");
    let (nobody, owner) = if found[0].get("who").is_none() {
        (&found[0], &found[1])
    } else {
        (&found[1], &found[0])
    };

    assert_eq!(nobody["event"], "refused");
    assert_eq!(
        nobody["reason"],
        "11 more requests were refused in the minute before"
    );
    assert_eq!(nobody["count"], 11);
    assert_eq!(nobody["time"], NOW + 60);
    assert_eq!(nobody["from"], NOW);
    assert_eq!(nobody["to"], NOW + 60);
    assert_eq!(
        nobody["reasons"],
        json!({ NOT_A_TOKEN: 10, "token refused: the issuer has no key \"…\"": 1 })
    );
    // Eight of the eleven peers, and word that there were more.
    let peers = nobody["peers"].as_array().unwrap();
    assert_eq!(peers.len(), 8);
    assert_eq!(peers[0], json!({"address": "10.0.0.2:0"}));
    assert_eq!(nobody["more_peers"], true);

    assert_eq!(
        owner["reason"],
        "20 more requests were refused in the minute before"
    );
    assert_eq!(owner["count"], 20);
    assert_eq!(owner["from"], NOW);
    assert_eq!(owner["to"], NOW + 60);
    assert_eq!(
        owner["who"],
        json!({"issuer": "test", "sub": who.subject()})
    );
    assert!(owner.get("peers").is_none());
    // Sixteen reasons by name, in the order they came; the other four
    // summed.
    let reasons = owner["reasons"].as_object().unwrap();
    assert_eq!(reasons.len(), 17);
    for i in 10..26 {
        assert_eq!(
            reasons[&format!("you may not sign with the key \"k{i}\"")],
            1
        );
    }
    assert_eq!(reasons["other"], 4);

    drop(server);
    assert_eq!(verify(&setup.log_path()), Ok(14));
}

#[test]
fn owners_past_1024_share_the_allowance_of_those_with_none() {
    let setup = Setup::new("refusals-owners");
    let server = setup.start(&config_text()).unwrap();
    let who = principal(&server);

    // 1024 owners, each refused once, side by side so their lines share
    // the log's syncs.
    std::thread::scope(|s| {
        for t in 0..16 {
            let (server, who) = (&server, &who);
            s.spawn(move || {
                for i in 0..64 {
                    let owner = owner_named(who, &format!("owner-{}", t * 64 + i));
                    refused_key(server, &owner, "nothing");
                }
            });
        }
    });
    assert_eq!(setup.log_lines().len(), 1024);
    assert_eq!(server.refusals.counted(), 0);

    // The next owner's refusals come out of the allowance of those with
    // none: its first is written, the next counted, and so is a refusal
    // with no owner.
    let extra = owner_named(&who, "owner-1024");
    refused_key(&server, &extra, "nothing");
    assert_eq!(setup.log_lines().len(), 1025);
    refused_key(&server, &extra, "nothing");
    refused_with_no_owner(&server, &peer());
    assert_eq!(server.refusals.counted(), 2);
    // An owner already tracked keeps their own.
    refused_key(&server, &owner_named(&who, "owner-0"), "nothing");
    assert_eq!(setup.log_lines().len(), 1026);
    assert_eq!(server.refusals.counted(), 2);

    // A minute on, the owners tracked have gone, and the extra one has a
    // minute of their own.
    setup.advance(60);
    refused_key(&server, &extra, "nothing");
    wait_until(LONG, "the summary and the new line", || {
        setup.log_lines().len() == 1028
    });
    let found = summaries(&setup);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0]["count"], 2);
    assert!(found[0].get("who").is_none());
    assert_eq!(
        found[0]["reasons"],
        json!({ NOT_A_TOKEN: 1, "you may not sign with the key \"nothing\"": 1 })
    );
    let last = setup.log_lines().pop().unwrap();
    assert_eq!(last["who"]["sub"], "owner-1024");
    assert_eq!(server.refusals.counted(), 0);
}

#[test]
fn a_summary_is_written_without_another_request() {
    let setup = Setup::new("refusals-unprompted");
    let server = setup.start(&config_text()).unwrap();
    for _ in 0..3 {
        refused_with_no_owner(&server, &peer());
    }
    assert_eq!(setup.log_lines().len(), 1);

    // Not before the minute is over: the thread looks every second.
    setup.advance(59);
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(setup.log_lines().len(), 1);
    assert_eq!(server.refusals.counted(), 2);

    setup.advance(1);
    wait_until(LONG, "the summary", || setup.log_lines().len() == 2);
    let summary = setup.log_lines().pop().unwrap();
    assert_eq!(summary["count"], 2);
    assert_eq!(summary["time"], NOW + 60);
    assert_eq!(summary["reasons"], json!({ NOT_A_TOKEN: 2 }));
    assert_eq!(summary["peers"].as_array().unwrap().len(), 1);
    assert!(summary.get("more_peers").is_none());
    assert_eq!(server.refusals.counted(), 0);
}

#[test]
fn summaries_are_written_when_the_server_stops() {
    let setup = Setup::new("refusals-stop");
    let server = setup.start(&config_text()).unwrap();
    let who = principal(&server);
    for _ in 0..3 {
        refused_with_no_owner(&server, &peer());
    }
    for _ in 0..12 {
        refused_key(&server, &who, "nothing");
    }
    setup.advance(10);
    assert_eq!(server.refusals.counted(), 4);
    drop(server);

    let found = summaries(&setup);
    assert_eq!(found.len(), 2, "{found:?}");
    for summary in &found {
        assert_eq!(summary["count"], 2);
        // The minute so far.
        assert_eq!(summary["from"], NOW);
        assert_eq!(summary["to"], NOW + 10);
    }
    assert_eq!(setup.log_lines().len(), 1 + 10 + 2);
    // Written before the last checkpoint went out.
    let check = check_log(&setup.log_path(), &[], &[]).unwrap();
    assert_eq!(check.lines, 13);
    assert_eq!(check.checkpoints[0].1, 13);
}
