//! The audit log's tree and checkpoints: the proof that comes with each
//! signature, the anchors, and the checks at start and in `check-log`.

use std::sync::atomic::Ordering;

use endorse_core::tlog::{self, Algorithm, Checkpoint, Signer, Verifier};
use serde_json::{Map, Value};

use super::*;
use crate::audit::{beside, hex};

const LONG: Duration = Duration::from_secs(10);

/// The server's log keys, Ed25519 first.
fn log_verifiers(server: &Server) -> Vec<Verifier> {
    server
        .log_keys()
        .iter()
        .map(|k| Verifier::parse(k).unwrap())
        .collect()
}

/// The text of `note` once every one of `keys` signed it.
fn opened_by_all<'a>(note: &'a str, keys: &[Verifier]) -> &'a str {
    tlog::open_note_by_all(note, &keys.iter().collect::<Vec<_>>()).unwrap()
}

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

/// Checks `receipt` as a client would, with the keys the server gives,
/// every one of which must have signed its checkpoint.
fn check_receipt(server: &Server, receipt: &Receipt) -> Checkpoint {
    let text = opened_by_all(&receipt.checkpoint, &log_verifiers(server));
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
    let keys = server.log_keys();
    let verifiers = log_verifiers(&server);
    assert_eq!(keys.len(), 2);
    assert_eq!(verifiers[0].algorithm(), Algorithm::Ed25519);
    assert_eq!(verifiers[1].algorithm(), Algorithm::MlDsa44);
    for key in &keys {
        assert!(key.starts_with("sign.example.com+"), "{key}");
    }
    let notes = setup.notes.lock().unwrap().clone();
    assert!(
        notes.contains(&format!(
            "the audit log's public keys:\n{}\n{}",
            keys[0], keys[1]
        )),
        "{notes:?}"
    );
    assert!(
        notes.contains(&format!(
            "made new keys for the audit log: {}",
            key_file(&setup).display()
        )),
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
    let first_root = Checkpoint::parse(opened_by_all(&first.checkpoint, &verifiers))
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

    // The key file holds both signing keys, one on each line, Ed25519
    // first, and the checkpoint is signed with each at the server's time.
    let text = std::fs::read_to_string(key_file(&setup)).unwrap();
    let signers: Vec<Signer> = text.lines().map(|l| Signer::parse(l).unwrap()).collect();
    let public: Vec<String> = signers.iter().map(|s| s.verifier().to_text()).collect();
    assert_eq!(public, keys);
    assert!(text.ends_with('\n') && !text.contains("\r"), "{text}");
    let (_, signatures) = tlog::split_note(&second.checkpoint).unwrap();
    assert_eq!(signatures.len(), 2);
    assert_eq!(signatures[1].signature[..8], NOW.to_be_bytes());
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
    let keys = server.log_keys();
    sign(&server, 1);
    sign(&server, 2);
    drop(server);

    let server = setup.start(&config_text()).unwrap();
    assert_eq!(server.log_keys(), keys);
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
            let other =
                Signer::from_seed("sign.example.com", Algorithm::Ed25519, &[3; 32]).unwrap();
            let note = tlog::sign_note(&checkpoint.to_text(), &[&other], NOW).unwrap();
            std::fs::write(checkpoint_file(setup), note).unwrap();
        },
        "the checkpoint isn't signed by this log's keys",
    );
}

/// The log's checkpoint of its lines now, signed by `signers`.
fn checkpoint_of(setup: &Setup, signers: &[&Signer]) -> String {
    let mut tree = tlog::Tree::new();
    for line in lines_of(setup) {
        tree.push(tlog::leaf_hash(line.as_bytes()));
    }
    let checkpoint = Checkpoint {
        origin: "sign.example.com".into(),
        size: tree.size(),
        root: tree.root(),
    };
    tlog::sign_note(&checkpoint.to_text(), signers, NOW).unwrap()
}

/// The signing keys in the log's key file.
fn key_file_signers(setup: &Setup) -> Vec<Signer> {
    std::fs::read_to_string(key_file(setup))
        .unwrap()
        .lines()
        .map(|l| Signer::parse(l).unwrap())
        .collect()
}

#[test]
fn a_log_with_only_its_ed25519_key_gains_an_ml_dsa_key() {
    let setup = Setup::new("tlog-upgrade");
    let server = setup.start(&config_text()).unwrap();
    sign(&server, 1);
    sign(&server, 2);
    drop(server);

    // As a log from before the second key: its key file holds the Ed25519
    // key alone, and its checkpoint that key's signature alone.
    let ed = key_file_signers(&setup).remove(0);
    assert_eq!(ed.algorithm(), Algorithm::Ed25519);
    std::fs::write(key_file(&setup), format!("{}\n", *ed.to_text())).unwrap();
    let old = checkpoint_of(&setup, &[&ed]);
    std::fs::write(checkpoint_file(&setup), &old).unwrap();
    let saved = setup.dir.0.join("saved.checkpoint");
    std::fs::write(&saved, &old).unwrap();

    setup.notes.lock().unwrap().clear();
    let server = setup.start(&config_text()).unwrap();
    let notes = setup.notes.lock().unwrap().join("\n");
    assert!(
        notes.contains(&format!(
            "made a post-quantum (ML-DSA-44) key for the audit log, which signs its checkpoints \
             beside the Ed25519 key from now on: {}",
            key_file(&setup).display()
        )),
        "{notes}"
    );
    assert!(!notes.contains("PRIVATE+KEY"), "{notes}");
    let signers = key_file_signers(&setup);
    assert_eq!(signers.len(), 2);
    assert_eq!(*signers[0].to_text(), *ed.to_text());
    assert_eq!(signers[1].algorithm(), Algorithm::MlDsa44);
    assert_eq!(signers[1].name(), "sign.example.com");
    let keys = server.log_keys();
    assert_eq!(keys[0], ed.verifier().to_text());
    assert_eq!(keys[1], signers[1].verifier().to_text());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(key_file(&setup))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // The anchors' thread writes its checkpoint through a `.new` file of
    // its own; once it has caught up, none is left by anyone.
    server.wait_for_anchors();
    let left: Vec<String> = std::fs::read_dir(&setup.dir.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".new"))
        .collect();
    assert!(left.is_empty(), "{left:?}");

    // From now on both keys sign, and the old checkpoint still checks out.
    let third = sign(&server, 3);
    check_receipt(&server, &third);
    drop(server);
    let found = check_log(&setup.log_path(), &[saved], &[]).unwrap();
    assert_eq!(found.checkpoints.len(), 2);
    assert_eq!(found.keys.len(), 2);

    // Started again, nothing more is made.
    setup.notes.lock().unwrap().clear();
    let server = setup.start(&config_text()).unwrap();
    assert_eq!(server.log_keys(), keys);
    let notes = setup.notes.lock().unwrap().join("\n");
    assert!(!notes.contains("made"), "{notes}");
}

#[test]
fn a_checkpoint_whose_ml_dsa_line_doesnt_verify_is_refused_at_start() {
    refused_after(
        "tlog-bad-ml-dsa",
        |setup, _| {
            // The log's own checkpoint with the time in the ML-DSA-44 line
            // changed, so that line no longer verifies while the Ed25519
            // one does.
            let signers = key_file_signers(setup);
            let note = checkpoint_of(setup, &[&signers[0], &signers[1]]);
            let (text, lines) = note.split_once("\n\n").unwrap();
            let (ed_line, ml_line) = lines.trim_end().split_once('\n').unwrap();
            let (ml_name, ml_signature) = ml_line.rsplit_once(' ').unwrap();
            let mut bytes = base64ct::Base64::decode_vec(ml_signature).unwrap();
            bytes[4 + 7] ^= 1;
            let spoilt = format!(
                "{text}\n\n{ed_line}\n{ml_name} {}\n",
                base64ct::Base64::encode_string(&bytes)
            );
            std::fs::write(checkpoint_file(setup), spoilt).unwrap();
        },
        "the note's ML-DSA-44 signature by the key sign.example.com doesn't verify",
    );
}

#[test]
fn a_key_file_that_isnt_one_logs_keys_is_refused() {
    let setup = Setup::new("tlog-key-files");
    drop(setup.start(&config_text()).unwrap());
    let signers = key_file_signers(&setup);
    let (ed, ml) = (&signers[0], &signers[1]);
    let other = |name: &str, algorithm| Signer::from_seed(name, algorithm, &[4; 32]).unwrap();
    let ed2 = other("sign.example.com", Algorithm::Ed25519);
    let ml2 = other("sign.example.com", Algorithm::MlDsa44);
    let renamed = other("other.example.com", Algorithm::MlDsa44);
    let path = key_file(&setup);
    let shown = path.display().to_string();
    for (lines, expected) in [
        (
            vec![ed, &ed2, ml],
            format!("{shown} holds 2 Ed25519 keys, but an audit log has one"),
        ),
        (
            vec![ed, ml, &ml2],
            format!("{shown} holds 2 ML-DSA-44 keys, but an audit log has one at most"),
        ),
        (
            vec![ed, &renamed],
            format!(
                "{shown} holds keys named \"sign.example.com\" and \"other.example.com\", but an \
                 audit log's keys all have its name"
            ),
        ),
        (
            vec![ml],
            format!("{shown} holds no Ed25519 key, which every audit log has"),
        ),
    ] {
        let text: String = lines
            .iter()
            .map(|s| format!("{}\n", *s.to_text()))
            .collect();
        std::fs::write(&path, &text).unwrap();
        let err = setup.start(&config_text()).err().unwrap().to_string();
        assert!(err.contains(&expected), "expected {expected:?} in: {err}");
        assert!(!err.contains("PRIVATE+KEY"), "{err}");
        // Nothing was added to it.
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    }
    std::fs::write(
        &path,
        format!("{}\nnot a key\n{}\n", *ed.to_text(), *ml.to_text()),
    )
    .unwrap();
    let err = setup.start(&config_text()).err().unwrap().to_string();
    assert!(
        err.contains(&format!(
            "{shown}: line 2: not a log's signing key: it doesn't start with PRIVATE+KEY+"
        )),
        "{err}"
    );

    // In either order, the file is the log's.
    std::fs::write(&path, format!("{}\n{}\n", *ml.to_text(), *ed.to_text())).unwrap();
    let server = setup.start(&config_text()).unwrap();
    assert_eq!(server.log_keys()[0], ed.verifier().to_text());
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

fn anchor_file(setup: &Setup) -> PathBuf {
    setup.dir.0.join("backup/endorse.checkpoint")
}

/// Starts a server with a file anchor, signs twice, and puts `planted`,
/// given the setup, in the anchor while it runs; then signs twice more.
/// The anchor must keep what was planted, and the log record the failure
/// once, with a reason that holds `expected`.
fn kept_after(name: &str, planted: impl FnOnce(&Setup) -> String, expected: &str) {
    let setup = Setup::new(name);
    std::fs::create_dir_all(setup.dir.0.join("backup")).unwrap();
    let server = setup.start(&with_anchor()).unwrap();
    sign(&server, 1);
    sign(&server, 2);
    server.wait_for_anchors();
    let planted = planted(&setup);
    std::fs::write(anchor_file(&setup), &planted).unwrap();
    for byte in 3..=4 {
        sign(&server, byte);
        server.wait_for_anchors();
    }
    assert_eq!(
        std::fs::read_to_string(anchor_file(&setup)).unwrap(),
        planted
    );
    let failed: Vec<Value> = setup
        .log_lines()
        .into_iter()
        .filter(|l| l["event"] == "anchor_failed")
        .collect();
    assert_eq!(failed.len(), 1, "{failed:?}");
    assert_eq!(
        failed[0]["anchor"],
        anchor_file(&setup).display().to_string()
    );
    let reason = failed[0]["reason"].as_str().unwrap();
    assert!(
        reason.starts_with(
            "the checkpoint there isn't an earlier state of this log, so it's left as it is: "
        ),
        "{reason}"
    );
    assert!(
        reason.contains(expected),
        "expected {expected:?} in: {reason}"
    );
    let notes = setup.notes.lock().unwrap().join("\n");
    assert!(
        notes.contains(&format!(
            "warning: the checkpoint couldn't be copied to the anchor {}: the checkpoint there \
             isn't an earlier state of this log",
            anchor_file(&setup).display()
        )),
        "{notes}"
    );
    // The log's own checkpoint file, which held an earlier state, went on.
    assert_eq!(
        std::fs::read_to_string(checkpoint_file(&setup)).unwrap(),
        server.log_checkpoint()
    );

    // Once the file is taken away, the anchor is written again.
    std::fs::remove_file(anchor_file(&setup)).unwrap();
    sign(&server, 5);
    server.wait_for_anchors();
    assert_eq!(
        std::fs::read_to_string(anchor_file(&setup)).unwrap(),
        server.log_checkpoint()
    );
    let resumed = setup
        .log_lines()
        .into_iter()
        .filter(|l| l["event"] == "anchor_resumed")
        .count();
    assert_eq!(resumed, 1);
}

#[test]
fn an_anchor_holding_a_larger_checkpoint_isnt_rolled_back() {
    kept_after(
        "tlog-anchor-larger",
        |setup| {
            // Signed by the log's own keys, for more lines than it has.
            let signers = key_file_signers(setup);
            let checkpoint = Checkpoint {
                origin: "sign.example.com".into(),
                size: 50,
                root: [7; 32],
            };
            tlog::sign_note(&checkpoint.to_text(), &[&signers[0], &signers[1]], NOW).unwrap()
        },
        "it's for 50 lines, more than the",
    );
}

#[test]
fn an_anchor_holding_another_logs_lines_isnt_replaced() {
    kept_after(
        "tlog-anchor-other-lines",
        |setup| {
            // Signed by the log's own keys, over lines it doesn't have.
            let signers = key_file_signers(setup);
            let checkpoint = Checkpoint {
                origin: "sign.example.com".into(),
                size: 2,
                root: [7; 32],
            };
            tlog::sign_note(&checkpoint.to_text(), &[&signers[0], &signers[1]], NOW).unwrap()
        },
        "this log's first 2 lines aren't the ones it was made over",
    );
}

#[test]
fn an_anchor_holding_another_logs_checkpoint_isnt_replaced() {
    let other = Setup::new("tlog-anchor-other-server");
    let server = other.start(&config_text()).unwrap();
    sign(&server, 9);
    let theirs = server.log_checkpoint();
    drop(server);
    kept_after(
        "tlog-anchor-other-log",
        |_| theirs,
        "the checkpoint isn't signed by this log's keys",
    );
}

#[test]
fn an_anchor_holding_an_unsigned_checkpoint_isnt_replaced() {
    kept_after(
        "tlog-anchor-unsigned",
        |setup| {
            // The log's own lines, with no signature at all.
            let mut tree = tlog::Tree::new();
            for line in lines_of(setup) {
                tree.push(tlog::leaf_hash(line.as_bytes()));
            }
            let checkpoint = Checkpoint {
                origin: "sign.example.com".into(),
                size: tree.size(),
                root: tree.root(),
            };
            checkpoint.to_text()
        },
        "the checkpoint isn't signed by this log's keys",
    );
}

#[cfg(unix)]
#[test]
fn a_link_at_an_anchors_temporary_path_isnt_followed() {
    let setup = Setup::new("tlog-anchor-link");
    std::fs::create_dir_all(setup.dir.0.join("backup")).unwrap();
    let elsewhere = setup.dir.0.join("elsewhere.txt");
    std::fs::write(&elsewhere, "someone else's").unwrap();
    let temporary = setup.dir.0.join("backup/.endorse.checkpoint.new");
    std::os::unix::fs::symlink(&elsewhere, &temporary).unwrap();
    let server = setup.start(&with_anchor()).unwrap();
    let receipt = sign(&server, 1);
    server.wait_for_anchors();
    assert_eq!(
        std::fs::read_to_string(&elsewhere).unwrap(),
        "someone else's"
    );
    assert_eq!(
        std::fs::read_to_string(anchor_file(&setup)).unwrap(),
        receipt.checkpoint
    );
    assert!(
        !std::fs::symlink_metadata(anchor_file(&setup))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(std::fs::symlink_metadata(&temporary).is_err());
}

#[test]
fn an_anchor_with_no_checkpoint_must_be_named_new() {
    let setup = Setup::new("tlog-anchor-new");
    std::fs::create_dir_all(setup.dir.0.join("backup")).unwrap();
    let anchor = anchor_file(&setup);
    // No anchor yet: a log with lines and its own checkpoint.
    let server = setup.start(&config_text()).unwrap();
    sign(&server, 1);
    sign(&server, 2);
    drop(server);

    let err = setup.start(&with_anchor()).err().unwrap().to_string();
    assert_eq!(
        err,
        format!(
            "there's no checkpoint in the anchor {anchor}, though the audit log {log} has 2 \
             lines, so the server won't start; if the anchor is new, name it with --new-anchor \
             PATH: --new-anchor {anchor}",
            anchor = anchor.display(),
            log = setup.log_path().display()
        )
    );
    assert!(!anchor.exists());

    // A path that isn't a configured anchor is refused, whatever is there.
    let elsewhere = setup.dir.0.join("elsewhere.checkpoint");
    let err = setup
        .start_with_new_anchors(&with_anchor(), std::slice::from_ref(&elsewhere))
        .err()
        .unwrap()
        .to_string();
    assert_eq!(
        err,
        format!(
            "--new-anchor {} isn't one of the anchors in {}; they are: {}",
            elsewhere.display(),
            setup.config_path().display(),
            anchor.display()
        )
    );

    // Named new, by any spelling, it is taken and written.
    let spelled = setup.dir.0.join("backup/../backup/endorse.checkpoint");
    let server = setup
        .start_with_new_anchors(&with_anchor(), &[spelled])
        .unwrap();
    let third = sign(&server, 3);
    server.wait_for_anchors();
    assert_eq!(std::fs::read_to_string(&anchor).unwrap(), third.checkpoint);
    drop(server);

    // From then on it starts as any other anchor does.
    let server = setup.start(&with_anchor()).unwrap();
    assert_eq!(sign(&server, 4).index, 3);
    drop(server);
    // The log's own checkpoint file, missing, is still only noted.
    std::fs::remove_file(checkpoint_file(&setup)).unwrap();
    setup.notes.lock().unwrap().clear();
    drop(setup.start(&with_anchor()).unwrap());
    let notes = setup.notes.lock().unwrap().join("\n");
    assert!(notes.contains("there's no checkpoint in"), "{notes}");
}

#[test]
fn a_second_server_on_one_log_doesnt_start() {
    let setup = Setup::new("tlog-one-writer");
    let first = setup.start(&config_text()).unwrap();
    sign(&first, 1);
    let key = std::fs::read_to_string(key_file(&setup)).unwrap();
    let err = setup.start(&config_text()).err().unwrap().to_string();
    assert_eq!(
        err,
        format!(
            "another endorse-server has the audit log {} open, so this one won't start: a log \
             has one writer",
            setup.log_path().display()
        )
    );
    // It changed nothing, and the first goes on, while check-log, which
    // takes no lock, reads the log.
    assert_eq!(std::fs::read_to_string(key_file(&setup)).unwrap(), key);
    assert_eq!(sign(&first, 2).index, 1);
    first.wait_for_anchors();
    assert_eq!(check_log(&setup.log_path(), &[], &[]).unwrap().lines, 2);
    drop(first);

    // Once the first has stopped, another may start.
    let server = setup.start(&config_text()).unwrap();
    assert_eq!(sign(&server, 3).index, 2);
}

#[cfg(unix)]
#[test]
fn the_logs_files_are_its_owners_alone() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let setup = Setup::new("tlog-modes");
    std::fs::create_dir_all(setup.dir.0.join("backup")).unwrap();
    let server = setup.start(&with_anchor()).unwrap();
    sign(&server, 1);
    server.wait_for_anchors();
    let files = [
        setup.log_path(),
        checkpoint_file(&setup),
        anchor_file(&setup),
        key_file(&setup),
    ];
    for file in &files {
        assert_eq!(mode(file), 0o600, "{}", file.display());
    }

    // A mode its owner gives one is kept, as the checkpoints are replaced.
    for file in &files[..3] {
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o640)).unwrap();
    }
    sign(&server, 2);
    server.wait_for_anchors();
    drop(server);
    let server = setup.start(&with_anchor()).unwrap();
    sign(&server, 3);
    server.wait_for_anchors();
    for file in &files[..3] {
        assert_eq!(mode(file), 0o640, "{}", file.display());
    }
}

#[test]
fn check_log_matches_the_log_with_its_checkpoints() {
    let setup = Setup::new("tlog-check-log");
    let server = setup.start(&config_text()).unwrap();
    let keys = server.log_keys();
    let verifiers = log_verifiers(&server);
    let first = sign(&server, 1);
    sign(&server, 2);
    drop(server);
    let path = setup.log_path();
    let saved = setup.dir.0.join("saved.checkpoint");
    std::fs::write(&saved, &first.checkpoint).unwrap();

    // With the key file beside the log.
    let found = check_log(&path, std::slice::from_ref(&saved), &[]).unwrap();
    assert_eq!(found.lines, 2);
    assert_eq!(
        found.checkpoints,
        [(checkpoint_file(&setup), 2), (saved.clone(), 1)]
    );
    assert_eq!(found.keys, verifiers);
    let mut tree = tlog::Tree::new();
    for line in lines_of(&setup) {
        tree.push(tlog::leaf_hash(line.as_bytes()));
    }
    assert_eq!(found.root, tree.root());

    // With the keys given, one or both, and with none at all.
    for given in [&keys[..], &keys[..1], &keys[1..]] {
        let found = check_log(&path, std::slice::from_ref(&saved), given).unwrap();
        let texts: Vec<String> = found.keys.iter().map(Verifier::to_text).collect();
        assert_eq!(texts, given);
        assert_eq!(found.checkpoints.len(), 2);
    }
    let other = Signer::from_seed("sign.example.com", Algorithm::Ed25519, &[3; 32])
        .unwrap()
        .verifier()
        .to_text();
    let err = check_log(&path, &[], std::slice::from_ref(&other))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("the checkpoint isn't signed by this log's keys"),
        "{err}"
    );
    // A wrong ML-DSA-44 key: alone it opens nothing, beside the Ed25519 key
    // the Ed25519 line is enough.
    let wrong_ml = Signer::from_seed("sign.example.com", Algorithm::MlDsa44, &[3; 32])
        .unwrap()
        .verifier()
        .to_text();
    let err = check_log(&path, &[], std::slice::from_ref(&wrong_ml))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("the checkpoint isn't signed by this log's keys"),
        "{err}"
    );
    assert!(!err.contains(&wrong_ml[100..]), "{err}");
    check_log(&path, &[], &[keys[0].clone(), wrong_ml]).unwrap();
    let err = check_log(&path, &[], &["not a key".to_string()])
        .unwrap_err()
        .to_string();
    assert!(err.starts_with("--key: not a log's public key"), "{err}");
    let renamed = Signer::from_seed("other.example.com", Algorithm::MlDsa44, &[3; 32])
        .unwrap()
        .verifier()
        .to_text();
    let err = check_log(&path, &[], &[keys[0].clone(), renamed])
        .unwrap_err()
        .to_string();
    assert!(
        err.starts_with("--key: the keys are named \"sign.example.com\" and \"other.example.com\""),
        "{err}"
    );
    let key_text = std::fs::read_to_string(key_file(&setup)).unwrap();
    std::fs::remove_file(key_file(&setup)).unwrap();
    let found = check_log(&path, std::slice::from_ref(&saved), &[]).unwrap();
    assert!(found.keys.is_empty());
    assert_eq!(found.checkpoints.len(), 2);
    // A key file that isn't a log's is refused here too.
    std::fs::write(key_file(&setup), "not a key\n").unwrap();
    let err = check_log(&path, &[], &[]).unwrap_err().to_string();
    assert!(
        err.contains("audit.jsonl.key: line 1: not a log's signing key"),
        "{err}"
    );
    std::fs::write(key_file(&setup), key_text).unwrap();

    // A log changed under its checkpoints, with and without the keys.
    let good = setup.log_text();
    let mut lines = lines_of(&setup);
    lines[0] = lines[0].replace("\"signed\"", "\"failed\"");
    std::fs::write(&path, rechained(&lines)).unwrap();
    for given in [&[][..], &keys[..]] {
        let err = check_log(&path, &[], given).unwrap_err().to_string();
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
    let err = check_log(&path, &[], &[]).unwrap_err().to_string();
    assert!(err.contains("lines were removed from the end"), "{err}");
    let found = check_log(&path, std::slice::from_ref(&saved), &[]);
    assert!(found.is_err());
    std::fs::remove_file(checkpoint_file(&setup)).unwrap();
    let found = check_log(&path, std::slice::from_ref(&saved), &[]).unwrap();
    assert_eq!(found.checkpoints, [(saved, 1)]);
}

/// `text` with `log_name` set to `name` in `[server]`.
fn with_log_name(text: &str, name: &str) -> String {
    let log = "log = \"audit.jsonl\"\n";
    assert!(text.contains(log));
    text.replacen(log, &format!("{log}log_name = \"{name}\"\n"), 1)
}

/// `text` with the server's address `url`.
fn with_url(text: &str, url: &str) -> String {
    let from = "url = \"https://sign.example.com\"";
    assert!(text.contains(from));
    text.replacen(from, &format!("url = \"{url}\""), 1)
}

/// The origin of a checkpoint, once every one of `server`'s log keys has
/// signed it.
fn origin_of(server: &Server, note: &str) -> String {
    Checkpoint::parse(opened_by_all(note, &log_verifiers(server)))
        .unwrap()
        .origin
}

/// What the server notes when the log's name isn't what its address gives.
fn name_notice(setup: &Setup, name: &str, url: &str) -> String {
    format!(
        "the audit log {} is named \"{name}\", not after the server's address {url}: its name was \
         fixed when its keys were made; that's harmless, since the name is a label and clients \
         check the keys they pinned, but it can be made explicit with log_name = \"{name}\" in \
         [server]",
        setup.log_path().display()
    )
}

/// The notes that speak of the log's name.
fn name_notes(setup: &Setup) -> Vec<String> {
    setup
        .notes
        .lock()
        .unwrap()
        .iter()
        .filter(|n| n.contains("is named") || n.contains("log_name"))
        .cloned()
        .collect()
}

#[test]
fn new_keys_are_named_after_log_name_or_else_the_address() {
    for (name, text) in [
        (
            "audit.example.org",
            with_log_name(&config_text(), "audit.example.org"),
        ),
        ("sign.example.com", config_text()),
    ] {
        let setup = Setup::new(&format!("tlog-name-{name}"));
        let server = setup.start(&text).unwrap();
        for key in server.log_keys() {
            assert!(key.starts_with(&format!("{name}+")), "{key}");
        }
        assert!(
            key_file_signers(&setup)
                .iter()
                .all(|signer| signer.name() == name)
        );
        // The checkpoint signed at start, and the one with a line.
        assert_eq!(origin_of(&server, &server.log_checkpoint()), name);
        let receipt = sign(&server, 1);
        assert_eq!(origin_of(&server, &receipt.checkpoint), name);
        // Keys made now are named as asked, so there's nothing to say.
        assert_eq!(name_notes(&setup), Vec::<String>::new());
    }
}

#[test]
fn a_log_name_other_than_the_keys_is_refused() {
    let setup = Setup::new("tlog-name-changed");
    let server = setup.start(&config_text()).unwrap();
    sign(&server, 1);
    drop(server);
    let keys = std::fs::read_to_string(key_file(&setup)).unwrap();
    let log = setup.log_text();

    let err = setup
        .start(&with_log_name(&config_text(), "audit.example.org"))
        .err()
        .unwrap()
        .to_string();
    for expected in [
        format!("the audit log {}", setup.log_path().display()),
        "is named \"sign.example.com\"".to_string(),
        "`log_name` in [server] is \"audit.example.org\", so the server won't start".to_string(),
        "a log's name can't change once its keys exist".to_string(),
        "leave `log_name` out, set it to \"sign.example.com\", or start a new log".to_string(),
    ] {
        assert!(err.contains(&expected), "expected {expected:?} in: {err}");
    }
    // Nothing was changed.
    assert_eq!(std::fs::read_to_string(key_file(&setup)).unwrap(), keys);
    assert_eq!(setup.log_text(), log);

    // The name the keys have starts quietly, even at another address.
    for text in [
        with_log_name(&config_text(), "sign.example.com"),
        with_url(
            &with_log_name(&config_text(), "sign.example.com"),
            "https://signing.example.net",
        ),
    ] {
        setup.notes.lock().unwrap().clear();
        let server = setup.start(&text).unwrap();
        assert!(server.log_keys()[0].starts_with("sign.example.com+"));
        assert_eq!(name_notes(&setup), Vec::<String>::new());
    }
}

#[test]
fn a_log_not_named_after_the_address_is_noted_once_at_start() {
    let setup = Setup::new("tlog-name-moved");
    drop(setup.start(&config_text()).unwrap());

    setup.notes.lock().unwrap().clear();
    let moved = with_url(&config_text(), "https://signing.example.net");
    let server = setup.start(&moved).unwrap();
    assert!(server.log_keys()[0].starts_with("sign.example.com+"));
    assert_eq!(
        name_notes(&setup),
        [name_notice(
            &setup,
            "sign.example.com",
            "https://signing.example.net"
        )]
    );
    drop(server);

    // Back at the address that named it, nothing is said.
    setup.notes.lock().unwrap().clear();
    drop(setup.start(&config_text()).unwrap());
    assert_eq!(name_notes(&setup), Vec::<String>::new());
}

#[test]
fn a_log_from_before_the_second_key_keeps_its_name() {
    let name = "audit.example.org";
    for log_name in [None, Some(name)] {
        let setup = Setup::new(&format!("tlog-name-upgrade-{}", log_name.is_some()));
        drop(setup.start(&with_log_name(&config_text(), name)).unwrap());
        // As a log from before the second key.
        let ed = key_file_signers(&setup).remove(0);
        std::fs::write(key_file(&setup), format!("{}\n", *ed.to_text())).unwrap();
        std::fs::write(checkpoint_file(&setup), checkpoint_named(&setup, name, &ed)).unwrap();

        setup.notes.lock().unwrap().clear();
        let text = match log_name {
            None => config_text(),
            Some(log_name) => with_log_name(&config_text(), log_name),
        };
        let server = setup.start(&text).unwrap();
        let signers = key_file_signers(&setup);
        assert_eq!(signers.len(), 2);
        assert_eq!(*signers[0].to_text(), *ed.to_text());
        assert_eq!(signers[1].algorithm(), Algorithm::MlDsa44);
        assert_eq!(signers[1].name(), name);
        let receipt = sign(&server, 1);
        assert_eq!(origin_of(&server, &receipt.checkpoint), name);
        // Without `log_name`, the address names it otherwise, which is said.
        let expected = match log_name {
            None => vec![name_notice(&setup, name, "https://sign.example.com")],
            Some(_) => Vec::new(),
        };
        assert_eq!(name_notes(&setup), expected);
    }
}

/// The log's checkpoint of its lines now, with the origin `name`, signed by
/// `signer` alone.
fn checkpoint_named(setup: &Setup, name: &str, signer: &Signer) -> String {
    let mut tree = tlog::Tree::new();
    for line in lines_of(setup) {
        tree.push(tlog::leaf_hash(line.as_bytes()));
    }
    let checkpoint = Checkpoint {
        origin: name.into(),
        size: tree.size(),
        root: tree.root(),
    };
    tlog::sign_note(&checkpoint.to_text(), &[signer], NOW).unwrap()
}
