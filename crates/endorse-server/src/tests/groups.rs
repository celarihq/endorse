//! Lines that reach the audit log together are written together: one
//! write, one sync and one checkpoint for the group, each line with its own
//! proof.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::time::Instant;

use endorse_core::tlog::{self, Checkpoint, Verifier};
use serde_json::{Map, Value};

use super::*;
use crate::audit::hex;

const LONG: Duration = Duration::from_secs(10);

/// The server's log keys, Ed25519 first.
fn log_verifiers(server: &Server) -> Vec<Verifier> {
    server
        .log_keys()
        .iter()
        .map(|k| Verifier::parse(k).unwrap())
        .collect()
}

/// The checkpoint in `note`, once every one of `keys` signed it.
fn opened(note: &str, keys: &[Verifier]) -> Checkpoint {
    let keys: Vec<&Verifier> = keys.iter().collect();
    Checkpoint::parse(tlog::open_note_by_all(note, &keys).unwrap()).unwrap()
}

/// Checks `receipt` as a client would: its checkpoint is signed by every
/// one of `keys`, covers its line and more if others were written with it,
/// and its proof places the line there.
fn check_receipt(keys: &[Verifier], receipt: &Receipt) {
    let checkpoint = opened(&receipt.checkpoint, keys);
    assert_eq!(checkpoint.size, receipt.size);
    assert!(receipt.size > receipt.index, "{receipt:?}");
    assert!(tlog::verify_inclusion(
        receipt.index,
        receipt.size,
        &tlog::leaf_hash(receipt.line.as_bytes()),
        &receipt.proof,
        &checkpoint.root,
    ));
}

/// A line of the test's own.
fn fields(thread: usize, n: usize) -> Map<String, Value> {
    let mut fields = Map::new();
    fields.insert("time".into(), NOW.into());
    fields.insert("event".into(), "test".into());
    fields.insert("line".into(), format!("{thread}.{n}").into());
    fields
}

/// What a test's lines are reported through.
fn notes_of(setup: &Setup) -> impl Fn(&str) + Sync + '_ {
    |message: &str| setup.notes.lock().unwrap().push(message.to_string())
}

/// How many notes hold `text`.
fn noted(setup: &Setup, text: &str) -> usize {
    setup
        .notes
        .lock()
        .unwrap()
        .iter()
        .filter(|n| n.contains(text))
        .count()
}

/// Writes `each` lines from each of `threads` threads at once; every
/// receipt.
fn write_at_once(setup: &Setup, server: &Server, threads: usize, each: usize) -> Vec<Receipt> {
    let notes = notes_of(setup);
    let receipts = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for t in 0..threads {
            let (notes, receipts) = (&notes, &receipts);
            s.spawn(move || {
                for n in 0..each {
                    let receipt = server.log.write(fields(t, n), notes).unwrap();
                    receipts.lock().unwrap().push(receipt);
                }
            });
        }
    });
    receipts.into_inner().unwrap()
}

/// Waits until `count` lines are waiting for the log's writer.
fn wait_for_waiting(server: &Server, count: usize) {
    let began = Instant::now();
    while server.log.waiting() < count {
        assert!(began.elapsed() < LONG, "the lines never queued");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(RustCrypto::digest(endorse_core::DigestAlgorithm::Sha256, bytes).as_bytes())
}

#[test]
fn lines_that_arrive_together_are_written_together() {
    let setup = Setup::new("groups-form");
    let server = setup.start(&config_text()).unwrap();
    let keys = log_verifiers(&server);
    setup.watch.log_sync_ms.store(20, Ordering::SeqCst);
    let (syncs, checkpoints) = server.log.counts();
    let receipts = write_at_once(&setup, &server, 16, 6);
    let (synced, signed) = server.log.counts();
    let lines = receipts.len() as u64;
    assert_eq!(lines, 96);
    assert!(synced - syncs < lines, "{} syncs", synced - syncs);
    assert!(
        signed - checkpoints < lines,
        "{} checkpoints",
        signed - checkpoints
    );
    // One checkpoint for each sync.
    assert_eq!(synced - syncs, signed - checkpoints);

    let mut sharing: BTreeMap<&str, usize> = BTreeMap::new();
    for receipt in &receipts {
        check_receipt(&keys, receipt);
        *sharing.entry(&receipt.checkpoint).or_default() += 1;
    }
    assert!(sharing.len() < receipts.len());
    assert!(sharing.values().any(|n| *n > 1), "{sharing:?}");
    // Each line has a place of its own.
    let mut places: Vec<u64> = receipts.iter().map(|r| r.index).collect();
    places.sort_unstable();
    assert_eq!(places, (0..lines).collect::<Vec<_>>());
}

#[test]
fn a_line_on_an_idle_log_is_written_at_once() {
    let setup = Setup::new("groups-idle");
    let server = setup.start(&config_text()).unwrap();
    let keys = log_verifiers(&server);
    let notes = notes_of(&setup);
    for n in 0..3 {
        let (syncs, checkpoints) = server.log.counts();
        let receipt = server.log.write(fields(0, n), &notes).unwrap();
        assert_eq!(server.log.counts(), (syncs + 1, checkpoints + 1));
        assert_eq!(receipt.index, n as u64);
        assert_eq!(receipt.size, receipt.index + 1);
        check_receipt(&keys, &receipt);
        assert_eq!(server.log_checkpoint(), receipt.checkpoint);
    }
}

#[test]
fn the_file_holds_the_lines_in_the_order_of_their_places() {
    let setup = Setup::new("groups-file");
    let server = setup.start(&config_text()).unwrap();
    setup.watch.log_sync_ms.store(5, Ordering::SeqCst);
    let mut receipts = write_at_once(&setup, &server, 12, 10);
    receipts.sort_by_key(|r| r.index);

    // The anchors were given the checkpoint of the last group.
    server.wait_for_anchors();
    let last = &receipts.last().unwrap().checkpoint;
    assert_eq!(&server.log_checkpoint(), last);
    assert_eq!(setup.anchor.kept.lock().unwrap().last(), Some(last));
    drop(server);

    let text = setup.log_text();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), receipts.len());
    let mut prev = "0".repeat(64);
    for (line, receipt) in lines.iter().zip(&receipts) {
        assert_eq!(*line, receipt.line);
        let value: Value = serde_json::from_str(line).unwrap();
        assert_eq!(value["prev"], prev.as_str());
        prev = sha256_hex(line.as_bytes());
    }
    let check = check_log(&setup.log_path(), &[], &[]).unwrap();
    assert_eq!(check.lines, receipts.len() as u64);
    assert_eq!(check.checkpoints[0].1, check.lines);
}

#[test]
fn a_group_that_cant_be_written_fails_every_line_and_leaves_the_log_as_it_was() {
    let setup = Setup::new("groups-fail");
    let server = setup.start(&config_text()).unwrap();
    let notes = notes_of(&setup);
    let watch = &setup.watch;

    // The first line holds the disk while five more wait for it.
    watch.log_gate.close();
    std::thread::scope(|s| {
        let first = s.spawn(|| server.log.write(fields(0, 0), &notes));
        watch.log_gate.wait_for_one_held();
        let rest: Vec<_> = (1..=5)
            .map(|t| {
                let notes = &notes;
                let server = &server;
                s.spawn(move || server.log.write(fields(t, 0), notes))
            })
            .collect();
        wait_for_waiting(&server, 5);
        let before = std::fs::read(setup.log_path()).unwrap();
        watch.log_fails_next.store(1, Ordering::SeqCst);
        watch.log_gate.open();

        let first = first.join().unwrap().unwrap();
        for thread in rest {
            assert_eq!(thread.join().unwrap(), None);
        }
        assert_eq!(std::fs::read(setup.log_path()).unwrap(), before);
        assert_eq!(server.log_checkpoint(), first.checkpoint);
        assert_eq!(server.log_consistency(0).size, 1);
    });
    assert!(server.log.is_broken());
    // Said once for the group, not once for each line.
    assert_eq!(noted(&setup, "error: writing the audit log"), 1);

    assert!(server.log.resume(NOW, &notes));
    let receipt = server.log.write(fields(9, 0), &notes).unwrap();
    assert_eq!(receipt.index, 2);
    check_receipt(&log_verifiers(&server), &receipt);
    server.wait_for_anchors();
    drop(server);
    assert_eq!(check_log(&setup.log_path(), &[], &[]).unwrap().lines, 3);
}

#[test]
fn a_write_cut_short_is_cut_off_again() {
    let setup = Setup::new("groups-torn");
    let server = setup.start(&config_text()).unwrap();
    let notes = notes_of(&setup);
    let watch = &setup.watch;
    let length = || std::fs::metadata(setup.log_path()).unwrap().len();
    server.log.write(fields(0, 0), &notes).unwrap();
    let whole = setup.log_text();

    // Half a line is written, then the write fails: it is cut off, and the
    // next line follows the last whole one.
    watch.log_tears.store(true, Ordering::SeqCst);
    assert_eq!(server.log.write(fields(0, 1), &notes), None);
    assert_eq!(setup.log_text(), whole);
    assert_eq!(noted(&setup, "error: writing the audit log"), 1);
    watch.log_tears.store(false, Ordering::SeqCst);
    assert!(server.log.resume(NOW, &notes));
    server.log.write(fields(0, 2), &notes).unwrap();
    assert_eq!(check_log(&setup.log_path(), &[], &[]).unwrap().lines, 3);

    // When it can't be cut off, nothing more is written until it can.
    watch.log_tears.store(true, Ordering::SeqCst);
    watch.log_cut_fails.store(true, Ordering::SeqCst);
    let whole = setup.log_text();
    assert_eq!(server.log.write(fields(0, 3), &notes), None);
    watch.log_tears.store(false, Ordering::SeqCst);
    let torn = length();
    assert!(torn > whole.len() as u64);
    assert!(
        setup
            .notes
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .contains("couldn't be cut off again (the test made it fail)")
    );
    for n in 4..6 {
        assert_eq!(server.log.write(fields(0, n), &notes), None);
        assert_eq!(length(), torn);
    }
    assert!(!server.log.resume(NOW, &notes));
    assert_eq!(length(), torn);
    assert!(
        setup
            .notes
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .contains("may end with part of a line that couldn't be written, and cutting it off")
    );

    watch.log_cut_fails.store(false, Ordering::SeqCst);
    assert!(server.log.resume(NOW, &notes));
    assert!(setup.log_text().starts_with(&whole));
    server.wait_for_anchors();
    drop(server);
    let lines = setup.log_lines();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[3]["event"], "resumed");
    assert_eq!(check_log(&setup.log_path(), &[], &[]).unwrap().lines, 4);
}

#[test]
fn a_writer_that_panics_leaves_no_one_waiting() {
    let setup = Setup::new("groups-panic");
    let server = setup.start(&config_text()).unwrap();
    let notes = notes_of(&setup);
    let watch = &setup.watch;
    let keys = log_verifiers(&server);

    watch.log_gate.close();
    std::thread::scope(|s| {
        let first = s.spawn(|| server.log.write(fields(0, 0), &notes));
        watch.log_gate.wait_for_one_held();
        let rest: Vec<_> = (1..=3)
            .map(|t| {
                let notes = &notes;
                let server = &server;
                s.spawn(move || server.log.write(fields(t, 0), notes))
            })
            .collect();
        wait_for_waiting(&server, 3);
        watch.log_sync_panics.store(true, Ordering::SeqCst);
        watch.log_gate.open();

        // The writer's own line fails; the others are written by the next.
        assert_eq!(first.join().unwrap(), None);
        for thread in rest {
            check_receipt(&keys, &thread.join().unwrap().unwrap());
        }
    });
    assert!(server.log.is_broken());
    assert_eq!(noted(&setup, "the writer stopped unexpectedly"), 1);
    assert!(server.log.resume(NOW, &notes));
    server.wait_for_anchors();
    drop(server);
    // What the writer had written before it stopped was cut off.
    let lines = setup.log_lines();
    assert_eq!(lines.len(), 4);
    assert!(lines.iter().all(|l| l["line"] != "0.0"));
    assert_eq!(check_log(&setup.log_path(), &[], &[]).unwrap().lines, 4);
}

#[test]
fn a_checkpoint_and_its_proof_agree_while_lines_are_written() {
    let setup = Setup::new("groups-consistency");
    let server = setup.start(&config_text()).unwrap();
    let keys = log_verifiers(&server);
    setup.watch.log_sync_ms.store(2, Ordering::SeqCst);
    let writing = AtomicBool::new(true);
    std::thread::scope(|s| {
        let reader = s.spawn(|| {
            let mut held = opened(&server.log_checkpoint(), &keys);
            let mut answers = 0;
            while writing.load(Ordering::SeqCst) || answers < 10 {
                let answer = server.log_consistency(held.size);
                let checkpoint = opened(&answer.checkpoint, &keys);
                assert_eq!(checkpoint.size, answer.size);
                assert!(tlog::verify_consistency(
                    held.size,
                    answer.size,
                    &held.root,
                    &checkpoint.root,
                    &answer.proof.unwrap(),
                ));
                let latest = opened(&server.log_checkpoint(), &keys);
                assert!(latest.size >= checkpoint.size);
                held = checkpoint;
                answers += 1;
            }
            answers
        });
        write_at_once(&setup, &server, 8, 15);
        writing.store(false, Ordering::SeqCst);
        assert!(reader.join().unwrap() >= 10);
    });
}

#[test]
fn no_signature_is_released_without_a_proof_while_groups_are_written() {
    use base64ct::{Base64, Encoding};

    let setup = Setup::new("groups-server");
    let server = setup.start(&concurrent(4, 16)).unwrap();
    let who = principal(&server);
    let keys = log_verifiers(&server);
    let watch = &setup.watch;
    watch.log_sync_ms.store(3, Ordering::SeqCst);
    watch.gate.close();
    let views = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for t in 0..4 {
            let (server, who, views) = (&server, &who, &views);
            s.spawn(move || {
                for n in 0..3 {
                    let items = hashes(12, t * 3 + n);
                    let view = server.submit(who, "mini", items, None, LONG, &peer());
                    views.lock().unwrap().push(view.unwrap());
                }
            });
        }
        // Four signatures finish at once, and the first group fails.
        watch.gate.wait_for_held(4);
        watch.log_fails_next.store(1, Ordering::SeqCst);
        watch.gate.open();
    });

    let unrecorded = ItemState::Failed {
        message: "the signature couldn't be recorded in the audit log, so it isn't released".into(),
    };
    let mut released = Vec::new();
    let mut failed = 0;
    for view in views.into_inner().unwrap() {
        assert!(view.finished);
        for item in view.items {
            match item {
                ItemState::Done { signature, receipt } => {
                    check_receipt(&keys, &receipt);
                    let line: Value = serde_json::from_str(&receipt.line).unwrap();
                    assert_eq!(line["signature"], Base64::encode_string(&signature));
                    released.push(Base64::encode_string(&signature));
                }
                other => {
                    assert_eq!(other, unrecorded);
                    failed += 1;
                }
            }
        }
    }
    assert_eq!(released.len() + failed, 4 * 3 * 12);
    assert!((1..=4).contains(&failed), "{failed} failed");
    assert_eq!(noted(&setup, "error: writing the audit log"), 1);
    server.wait_for_anchors();
    drop(server);

    // Exactly the signatures released are in the log, which is whole.
    let mut logged: Vec<String> = setup
        .log_lines()
        .iter()
        .filter(|l| l["event"] == "signed")
        .map(|l| l["signature"].as_str().unwrap().to_string())
        .collect();
    released.sort();
    logged.sort();
    assert!(logged == released, "the signed lines aren't those released");
    check_log(&setup.log_path(), &[], &[]).unwrap();
}

/// The test configuration with the Minisign key signing `key` at once and
/// the server `server` at once.
fn concurrent(key: u32, server: u32) -> String {
    let text = config_text();
    assert!(text.contains("concurrent = 1\n"));
    text.replacen("concurrent = 1\n", &format!("concurrent = {key}\n"), 1)
        .replacen(
            "log = \"audit.jsonl\"\n",
            &format!("log = \"audit.jsonl\"\nconcurrent = {server}\n"),
            1,
        )
}

/// `count` Minisign hashes, each told apart by `seed` and its place.
fn hashes(count: usize, seed: usize) -> Vec<Item> {
    (0..count)
        .map(|i| {
            let mut hash = [0; 64];
            hash[..8].copy_from_slice(&(seed as u64).to_be_bytes());
            hash[8..16].copy_from_slice(&(i as u64).to_be_bytes());
            Item {
                scheme: Scheme::Ed25519,
                request: OwnedRequest::MinisignHash { hash },
                file: None,
            }
        })
        .collect()
}

/// How fast signatures go through the log when many arrive at once. It
/// only prints what it measured, so it is ignored; run it in a release
/// build:
///
/// `cargo test -p endorse-server --release -- --ignored log_throughput --nocapture`
#[test]
#[ignore]
#[allow(clippy::print_stdout)]
fn log_throughput() {
    const THREADS: usize = 8;
    const TICKETS: usize = 8;
    const ITEMS: usize = 64;
    let setup = Setup::new("log-throughput");
    let server = setup.start(&concurrent(8, 16)).unwrap();
    let who = principal(&server);
    let (syncs, checkpoints) = server.log.counts();
    let began = Instant::now();
    std::thread::scope(|s| {
        for t in 0..THREADS {
            let (server, who) = (&server, &who);
            s.spawn(move || {
                for n in 0..TICKETS {
                    let items = hashes(ITEMS, t * TICKETS + n);
                    let view = server
                        .submit(who, "mini", items, None, Duration::from_secs(600), &peer())
                        .unwrap();
                    assert!(view.finished);
                    assert!(
                        view.items
                            .iter()
                            .all(|i| matches!(i, ItemState::Done { .. }))
                    );
                }
            });
        }
    });
    let took = began.elapsed();
    let (synced, signed) = server.log.counts();
    let total = THREADS * TICKETS * ITEMS;
    println!(
        "{total} signatures in {took:.2?}: {:.0} a second, {} syncs, {} checkpoints, {} processors",
        total as f64 / took.as_secs_f64(),
        synced - syncs,
        signed - checkpoints,
        std::thread::available_parallelism().map_or(1, usize::from),
    );
}
