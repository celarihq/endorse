//! The audit log's tree and checkpoints: the proof that comes with each
//! signature, the anchors, and the checks at start and in `check-log`.

use std::sync::atomic::Ordering;

use endorse_core::tlog::{self, Checkpoint, Signer, Verifier};
use serde_json::{Map, Value};

use super::*;
use crate::audit::{beside, hex};

const LONG: Duration = Duration::from_secs(10);

fn hash_item(byte: u8) -> Vec<Item> {
    vec![Item {
        scheme: Scheme::Ed25519,
        request: OwnedRequest::MinisignHash { hash: [byte; 64] },
        file: None,
    }]
}

/// Signs one Minisign hash; its receipt.
fn sign(server: &Server, byte: u8) -> Receipt {
    let who = principal(server);
    let view = server
        .submit(&who, "mini", hash_item(byte), None, LONG, &peer())
        .unwrap();
    match view.items.as_slice() {
        [ItemState::Done { receipt, .. }] => receipt.clone(),
        other => panic!("{other:?}"),
    }
}

/// Checks `receipt` as a client would, with the key the server gives.
fn check_receipt(server: &Server, receipt: &Receipt) -> Checkpoint {
    let key = Verifier::parse(&server.log_key()).unwrap();
    let text = tlog::open_note(&receipt.checkpoint, &[&key]).unwrap();
    let checkpoint = Checkpoint::parse(text).unwrap();
    assert_eq!(checkpoint.origin, "sign.example.com");
    assert_eq!(checkpoint.size, receipt.size);
    assert_eq!(receipt.size, receipt.index + 1);
    assert!(tlog::verify_inclusion(
        receipt.index,
        receipt.size,
        &tlog::leaf_hash(receipt.line.as_bytes()),
        &receipt.proof,
        &checkpoint.root
    ));
    checkpoint
}

fn checkpoint_file(setup: &Setup) -> PathBuf {
    beside(&setup.log_path(), "checkpoint")
}

fn key_file(setup: &Setup) -> PathBuf {
    beside(&setup.log_path(), "key")
}

/// The test configuration with a file anchor in `backup/`.
fn with_anchor() -> String {
    format!(
        "{}\n[[anchors]]\ntype = \"file\"\npath = \"backup/endorse.checkpoint\"\n",
        config_text()
    )
}

fn sha256_hex(text: &str) -> String {
    hex(RustCrypto::digest(endorse_core::DigestAlgorithm::Sha256, text.as_bytes()).as_bytes())
}

/// `lines` with each `prev` set again, so the chain holds whatever was
/// changed.
fn rechained(lines: &[String]) -> String {
    let mut prev = "0".repeat(64);
    let mut out = String::new();
    for line in lines {
        let mut fields: Map<String, Value> = serde_json::from_str(line).unwrap();
        fields.insert("prev".into(), prev.clone().into());
        let line = Value::Object(fields).to_string();
        prev = sha256_hex(&line);
        out.push_str(&line);
        out.push('\n');
    }
    out
}

fn lines_of(setup: &Setup) -> Vec<String> {
    setup.log_text().lines().map(str::to_string).collect()
}

#[test]
fn a_receipt_proves_the_line_is_in_the_log() {
    let setup = Setup::new("tlog-receipt");
    std::fs::create_dir_all(setup.dir.0.join("backup")).unwrap();
    let server = setup.start(&with_anchor()).unwrap();
    let key = server.log_key();
    assert!(key.starts_with("sign.example.com+"), "{key}");
    let notes = setup.notes.lock().unwrap().clone();
    assert!(
        notes.contains(&format!("the audit log's public key: {key}")),
        "{notes:?}"
    );

    let first = sign(&server, 1);
    let second = sign(&server, 2);
    assert_eq!((first.index, second.index), (0, 1));
    let checkpoint = check_receipt(&server, &second);
    check_receipt(&server, &first);
    assert_eq!(server.log_checkpoint(), second.checkpoint);

    // The line is the log's own, and records the signature.
    let lines = lines_of(&setup);
    assert_eq!(lines[1], second.line);
    let line: Value = serde_json::from_str(&second.line).unwrap();
    assert_eq!(line["event"], "signed");

    // The later checkpoint keeps the earlier one's lines.
    let first_root = Checkpoint::parse(
        tlog::open_note(&first.checkpoint, &[&Verifier::parse(&key).unwrap()]).unwrap(),
    )
    .unwrap()
    .root;
    let mut tree = tlog::Tree::new();
    for line in &lines {
        tree.push(tlog::leaf_hash(line.as_bytes()));
    }
    assert!(tlog::verify_consistency(
        1,
        2,
        &first_root,
        &checkpoint.root,
        &tree.consistency_proof(1, 2).unwrap()
    ));

    // The anchors hold the latest.
    server.wait_for_anchors();
    for file in [
        checkpoint_file(&setup),
        setup.dir.0.join("backup/endorse.checkpoint"),
    ] {
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            second.checkpoint,
            "{}",
            file.display()
        );
    }
    assert_eq!(
        setup.anchor.kept.lock().unwrap().last(),
        Some(&second.checkpoint)
    );

    // The key file holds the signing key, which opens what it signs.
    let signer = Signer::parse(std::fs::read_to_string(key_file(&setup)).unwrap().trim()).unwrap();
    assert_eq!(signer.verifier().to_text(), key);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(key_file(&setup))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let shown = notes.join("\n");
    assert!(!shown.contains("PRIVATE+KEY"), "{shown}");
}

#[test]
fn a_restart_carries_the_tree_on() {
    let setup = Setup::new("tlog-restart");
    let server = setup.start(&config_text()).unwrap();
    let key = server.log_key();
    sign(&server, 1);
    sign(&server, 2);
    drop(server);

    let server = setup.start(&config_text()).unwrap();
    assert_eq!(server.log_key(), key);
    let third = sign(&server, 3);
    assert_eq!(third.index, 2);
    check_receipt(&server, &third);
    drop(server);

    // With the checkpoint files gone, it starts and says so.
    std::fs::remove_file(checkpoint_file(&setup)).unwrap();
    setup.notes.lock().unwrap().clear();
    let server = setup.start(&config_text()).unwrap();
    let notes = setup.notes.lock().unwrap().join("\n");
    assert!(
        notes.contains(&format!(
            "there's no checkpoint in {} yet to check the audit log against",
            checkpoint_file(&setup).display()
        )),
        "{notes}"
    );
    assert_eq!(sign(&server, 4).index, 3);
}

/// Starts a server, signs three times, stops it, and hands the log's lines
/// to `spoil`; then the error starting again, which must hold `expected`.
fn refused_after(name: &str, spoil: impl FnOnce(&Setup, Vec<String>), expected: &str) -> String {
    let setup = Setup::new(name);
    let server = setup.start(&config_text()).unwrap();
    for byte in 1..=3 {
        sign(&server, byte);
    }
    drop(server);
    spoil(&setup, lines_of(&setup));
    let err = setup.start(&config_text()).err().unwrap().to_string();
    assert!(err.contains(expected), "expected {expected:?} in: {err}");
    err
}

#[test]
fn a_changed_line_is_found_at_start() {
    // The chain alone finds it.
    refused_after(
        "tlog-changed",
        |setup, mut lines| {
            lines[1] = lines[1].replace("\"signed\"", "\"failed\"");
            std::fs::write(setup.log_path(), lines.join("\n") + "\n").unwrap();
        },
        "the audit log's chain is broken, so the server won't start",
    );

    // With every `prev` after it made right again, the checkpoint does.
    let err = refused_after(
        "tlog-rechained",
        |setup, mut lines| {
            lines[1] = lines[1].replace("\"signed\"", "\"failed\"");
            let text = rechained(&lines);
            std::fs::write(setup.log_path(), text).unwrap();
            assert_eq!(verify(&setup.log_path()), Ok(3));
        },
        "the log's first 3 lines aren't the ones the checkpoint was made over, so a line was \
         changed or replaced",
    );
    assert!(err.contains("audit.jsonl.checkpoint"), "{err}");
}

#[test]
fn lines_cut_from_the_end_are_found_at_start() {
    refused_after(
        "tlog-cut",
        |setup, lines| {
            std::fs::write(setup.log_path(), lines[..2].join("\n") + "\n").unwrap();
            assert_eq!(verify(&setup.log_path()), Ok(2));
        },
        "the checkpoint is for 3 lines but the log has 2, so lines were removed from the end",
    );
}

#[test]
fn another_log_of_the_same_length_is_found_at_start() {
    let other = Setup::new("tlog-other-log");
    let server = other.start(&config_text()).unwrap();
    for byte in 7..=9 {
        sign(&server, byte);
    }
    drop(server);
    let replacement = other.log_text();
    refused_after(
        "tlog-replaced",
        |setup, _| std::fs::write(setup.log_path(), &replacement).unwrap(),
        "the log's first 3 lines aren't the ones the checkpoint was made over",
    );
}

#[test]
fn a_log_whose_key_is_gone_is_refused() {
    let err = refused_after(
        "tlog-no-key",
        |setup, _| std::fs::remove_file(key_file(setup)).unwrap(),
        "has 3 lines, but its key",
    );
    assert!(
        err.contains(
            "audit.jsonl.key is missing; restore the key, or move the log aside to start a new one"
        ),
        "{err}"
    );
}

#[test]
fn a_checkpoint_signed_by_another_key_is_refused() {
    refused_after(
        "tlog-other-key",
        |setup, lines| {
            let mut tree = tlog::Tree::new();
            for line in &lines {
                tree.push(tlog::leaf_hash(line.as_bytes()));
            }
            let checkpoint = Checkpoint {
                origin: "sign.example.com".into(),
                size: 3,
                root: tree.root(),
            };
            let other = Signer::from_seed("sign.example.com", &[3; 32]).unwrap();
            let note = tlog::sign_note(&checkpoint.to_text(), &[&other]).unwrap();
            std::fs::write(checkpoint_file(setup), note).unwrap();
        },
        "the checkpoint isn't signed by this log's key",
    );
}

#[test]
fn a_failing_anchor_neither_stops_nor_slows_signing() {
    let setup = Setup::new("tlog-anchor-fails");
    let server = setup.start(&config_text()).unwrap();
    let anchor = &setup.anchor;

    // Held at its gate, the anchor keeps none of these from being signed.
    anchor.gate.close();
    sign(&server, 1);
    anchor.gate.wait_for_one_held();
    for byte in 2..=4 {
        sign(&server, byte);
    }

    // Failing, it is written down once, however much is signed after.
    anchor.fail.store(true, Ordering::SeqCst);
    anchor.gate.open();
    server.wait_for_anchors();
    for byte in 5..=7 {
        sign(&server, byte);
        server.wait_for_anchors();
    }
    let events = |setup: &Setup, event: &str| {
        setup
            .log_lines()
            .into_iter()
            .filter(|l| l["event"] == event)
            .collect::<Vec<_>>()
    };
    let failed = events(&setup, "anchor_failed");
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0]["anchor"], "the test's anchor");
    assert_eq!(failed[0]["reason"], "the test made it fail");
    assert_eq!(failed[0]["time"], NOW);
    let notes = setup.notes.lock().unwrap().join("\n");
    assert!(
        notes.contains(
            "warning: the checkpoint couldn't be copied to the anchor the test's anchor: the \
             test made it fail"
        ),
        "{notes}"
    );

    // Working again, that is written down once too.
    anchor.fail.store(false, Ordering::SeqCst);
    sign(&server, 8);
    server.wait_for_anchors();
    sign(&server, 9);
    server.wait_for_anchors();
    assert_eq!(events(&setup, "anchor_resumed").len(), 1);
    assert_eq!(events(&setup, "anchor_failed").len(), 1);
    assert_eq!(events(&setup, "signed").len(), 9);
    assert_eq!(
        anchor.kept.lock().unwrap().last(),
        Some(&server.log_checkpoint())
    );
    drop(server);
    assert_eq!(verify(&setup.log_path()), Ok(11));
}

#[test]
fn check_log_matches_the_log_with_its_checkpoints() {
    let setup = Setup::new("tlog-check-log");
    let server = setup.start(&config_text()).unwrap();
    let key = server.log_key();
    let first = sign(&server, 1);
    sign(&server, 2);
    drop(server);
    let path = setup.log_path();
    let saved = setup.dir.0.join("saved.checkpoint");
    std::fs::write(&saved, &first.checkpoint).unwrap();

    // With the key file beside the log.
    let found = check_log(&path, std::slice::from_ref(&saved), None).unwrap();
    assert_eq!(found.lines, 2);
    assert_eq!(
        found.checkpoints,
        [(checkpoint_file(&setup), 2), (saved.clone(), 1)]
    );
    assert_eq!(found.key.as_deref(), Some(key.as_str()));
    let mut tree = tlog::Tree::new();
    for line in lines_of(&setup) {
        tree.push(tlog::leaf_hash(line.as_bytes()));
    }
    assert_eq!(found.root, tree.root());

    // With the key given, and with none at all.
    let found = check_log(&path, std::slice::from_ref(&saved), Some(&key)).unwrap();
    assert_eq!(found.key.as_deref(), Some(key.as_str()));
    let other = Signer::from_seed("sign.example.com", &[3; 32])
        .unwrap()
        .verifier()
        .to_text();
    let err = check_log(&path, &[], Some(&other)).unwrap_err().to_string();
    assert!(
        err.contains("the checkpoint isn't signed by this log's key"),
        "{err}"
    );
    let err = check_log(&path, &[], Some("not a key"))
        .unwrap_err()
        .to_string();
    assert!(err.starts_with("--key: not a log's public key"), "{err}");
    std::fs::remove_file(key_file(&setup)).unwrap();
    let found = check_log(&path, std::slice::from_ref(&saved), None).unwrap();
    assert_eq!(found.key, None);
    assert_eq!(found.checkpoints.len(), 2);

    // A log changed under its checkpoints, with and without the key.
    let good = setup.log_text();
    let mut lines = lines_of(&setup);
    lines[0] = lines[0].replace("\"signed\"", "\"failed\"");
    std::fs::write(&path, rechained(&lines)).unwrap();
    for key in [None, Some(key.as_str())] {
        let err = check_log(&path, &[], key).unwrap_err().to_string();
        assert!(
            err.contains(&format!(
                "doesn't match {}: the log's first 2 lines aren't the ones",
                checkpoint_file(&setup).display()
            )),
            "{err}"
        );
    }
    // The first line alone.
    std::fs::write(&path, good.lines().next().unwrap().to_string() + "\n").unwrap();
    let err = check_log(&path, &[], None).unwrap_err().to_string();
    assert!(err.contains("lines were removed from the end"), "{err}");
    let found = check_log(&path, std::slice::from_ref(&saved), None);
    assert!(found.is_err());
    std::fs::remove_file(checkpoint_file(&setup)).unwrap();
    let found = check_log(&path, std::slice::from_ref(&saved), None).unwrap();
    assert_eq!(found.checkpoints, [(saved, 1)]);
}
