//! The Merkle tree, checkpoints and signed notes against what Go's
//! `golang.org/x/mod/sumdb`, `filippo.io/torchwood` and `crypto/mldsa`
//! made for the same entries and keys (`fixtures/tlog.json`, from
//! `make.sh tlog`), and a note endorse signed that the same run checks
//! with Go (`fixtures/tlog-endorse.note`).
#![cfg(feature = "tlog")]

use base64ct::{Base64, Encoding};
use endorse_core::tlog::{
    self, Algorithm, Checkpoint, Hash, Signer, Tree, Verifier, leaf_hash, node_hash, open_note,
    open_note_by_all, sign_note, split_note, verify_consistency, verify_inclusion,
};
use serde_json::Value;

/// The entries the fixture's tree holds.
const LEAVES: u64 = 1000;

/// The seed of the ML-DSA-44 test key, as `fixtures/tlog/main.go` has it.
/// It signs nothing real.
const ML_DSA_SEED: &str = "656e646f7273652d746573742d6d6c2d6473612d34342d736565642d30303031";

/// When endorse signed `fixtures/tlog-endorse.note`.
const ENDORSE_NOTE_TIME: u64 = 1_765_000_000;

const ED25519: Algorithm = Algorithm::Ed25519;
const ML_DSA_44: Algorithm = Algorithm::MlDsa44;

fn fixture() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/tlog.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn leaf(i: u64) -> Vec<u8> {
    format!("leaf {i}").into_bytes()
}

fn tree() -> Tree {
    let mut tree = Tree::new();
    for i in 0..LEAVES {
        tree.push(leaf_hash(&leaf(i)));
    }
    tree
}

fn hash(value: &Value) -> Hash {
    Base64::decode_vec(value.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn hashes(value: &Value) -> Vec<Hash> {
    value.as_array().unwrap().iter().map(hash).collect()
}

fn number(value: &Value) -> u64 {
    value.as_u64().unwrap()
}

/// The proof with one change each: every bit flipped in turn (one per
/// element, to keep it quick), the last element dropped, one appended.
fn spoiled(proof: &[Hash]) -> Vec<Vec<Hash>> {
    let mut out = Vec::new();
    for i in 0..proof.len() {
        let mut p = proof.to_vec();
        p[i][i % 32] ^= 1 << (i % 8);
        out.push(p);
    }
    if !proof.is_empty() {
        out.push(proof[..proof.len() - 1].to_vec());
    }
    let mut longer = proof.to_vec();
    longer.push([0x42; 32]);
    out.push(longer);
    out
}

#[test]
fn roots_match_gos() {
    let tree = tree();
    let fixture = fixture();
    let roots = fixture["roots"].as_array().unwrap();
    assert_eq!(roots.len(), 75);
    for r in roots {
        let size = number(&r["size"]);
        assert_eq!(tree.root_at(size), Some(hash(&r["root"])), "size {size}");
    }
    assert_eq!(tree.root(), tree.root_at(LEAVES).unwrap());
    assert_eq!(tree.root_at(LEAVES + 1), None);
}

#[test]
fn inclusion_proofs_match_gos_and_fail_when_changed() {
    let tree = tree();
    let fixture = fixture();
    let cases = fixture["inclusion"].as_array().unwrap();
    assert!(cases.len() > 600);
    for case in cases {
        let (index, size) = (number(&case["index"]), number(&case["size"]));
        let proof = hashes(&case["proof"]);
        let what = format!("index {index}, size {size}");
        assert_eq!(
            tree.inclusion_proof(index, size).as_ref(),
            Some(&proof),
            "{what}"
        );
        let root = tree.root_at(size).unwrap();
        let leaf = leaf_hash(&leaf(index));
        assert!(
            verify_inclusion(index, size, &leaf, &proof, &root),
            "{what}"
        );

        for bad in spoiled(&proof) {
            assert!(!verify_inclusion(index, size, &leaf, &bad, &root), "{what}");
        }
        let other = if index + 1 < size {
            index + 1
        } else {
            index.wrapping_sub(1)
        };
        if other < size {
            assert!(
                !verify_inclusion(other, size, &leaf, &proof, &root),
                "{what}"
            );
        }
        // Another size, with that tree's own root.
        for other in [size + 1, size - 1] {
            if other > index
                && other <= LEAVES
                && let Some(other_root) = tree.root_at(other)
            {
                assert!(
                    !verify_inclusion(index, other, &leaf, &proof, &other_root),
                    "{what}: size {other}"
                );
            }
        }
        assert!(!verify_inclusion(size, size, &leaf, &proof, &root));
        assert!(!verify_inclusion(
            index,
            size,
            &leaf_hash(b"x"),
            &proof,
            &root
        ));
    }
    assert_eq!(tree.inclusion_proof(5, 5), None);
    assert_eq!(tree.inclusion_proof(0, LEAVES + 1), None);
}

#[test]
fn consistency_proofs_match_gos_and_fail_when_changed() {
    let tree = tree();
    let fixture = fixture();
    let cases = fixture["consistency"].as_array().unwrap();
    assert!(cases.len() > 600);
    for case in cases {
        let (old, new) = (number(&case["old"]), number(&case["new"]));
        let proof = hashes(&case["proof"]);
        let what = format!("{old} to {new}");
        assert_eq!(
            tree.consistency_proof(old, new).as_ref(),
            Some(&proof),
            "{what}"
        );
        let (old_root, new_root) = (tree.root_at(old).unwrap(), tree.root_at(new).unwrap());
        assert!(
            verify_consistency(old, new, &old_root, &new_root, &proof),
            "{what}"
        );

        for bad in spoiled(&proof) {
            assert!(
                !verify_consistency(old, new, &old_root, &new_root, &bad),
                "{what}"
            );
        }
        for (o, n) in [
            (old + 1, new),
            (old - 1, new),
            (old, new + 1),
            (old, new - 1),
        ] {
            // Any tree extends the empty one, which takes the empty proof.
            if (o, n) == (old, new) || o == 0 || o > n || n > LEAVES {
                continue;
            }
            let (or, nr) = (tree.root_at(o).unwrap(), tree.root_at(n).unwrap());
            assert!(
                !verify_consistency(o, n, &or, &nr, &proof),
                "{what}: as {o} to {n}"
            );
        }
        if old != new {
            assert!(!verify_consistency(old, new, &new_root, &new_root, &proof));
            assert!(!verify_consistency(new, old, &new_root, &old_root, &proof));
        }
    }
}

#[test]
fn trees_of_size_zero_and_equal_sizes() {
    let tree = tree();
    let empty = tlog::empty_root();
    let root = tree.root_at(7).unwrap();
    assert_eq!(tree.consistency_proof(0, 7), Some(Vec::new()));
    assert!(verify_consistency(0, 7, &empty, &root, &[]));
    assert!(!verify_consistency(0, 7, &root, &root, &[]));
    assert!(!verify_consistency(0, 7, &empty, &root, &[root]));
    assert!(verify_consistency(7, 7, &root, &root, &[]));
    assert!(!verify_consistency(7, 7, &root, &empty, &[]));
    assert!(!verify_consistency(7, 7, &root, &root, &[root]));
    assert!(!verify_consistency(8, 7, &root, &root, &[]));
    assert_eq!(tree.consistency_proof(8, 7), None);
    assert!(!verify_inclusion(0, 0, &leaf_hash(b"x"), &[], &empty));
}

/// The root of `leaves` straight from RFC 6962's definition.
fn naive_root(leaves: &[Vec<u8>]) -> Hash {
    match leaves.len() {
        0 => tlog::empty_root(),
        1 => leaf_hash(&leaves[0]),
        n => {
            let mut k = 1;
            while k * 2 < n {
                k *= 2;
            }
            node_hash(&naive_root(&leaves[..k]), &naive_root(&leaves[k..]))
        }
    }
}

#[test]
fn roots_follow_the_rfcs_definition() {
    let tree = tree();
    let leaves: Vec<Vec<u8>> = (0..300).map(leaf).collect();
    for size in 0..=300 {
        assert_eq!(
            tree.root_at(size as u64),
            Some(naive_root(&leaves[..size])),
            "size {size}"
        );
    }
}

#[test]
fn our_proofs_check_out_at_every_size() {
    let tree = tree();
    for size in 1..=130 {
        let root = tree.root_at(size).unwrap();
        for index in 0..size {
            let proof = tree.inclusion_proof(index, size).unwrap();
            assert!(verify_inclusion(
                index,
                size,
                &leaf_hash(&leaf(index)),
                &proof,
                &root
            ));
        }
        for old in 1..=size {
            let proof = tree.consistency_proof(old, size).unwrap();
            let old_root = tree.root_at(old).unwrap();
            assert!(verify_consistency(old, size, &old_root, &root, &proof));
        }
    }
}

#[test]
fn notes_match_gos_byte_for_byte() {
    let fixture = fixture();
    let note = &fixture["note"];
    let (signer_text, verifier_text) = (
        note["signer"].as_str().unwrap(),
        note["verifier"].as_str().unwrap(),
    );
    let (text, signed) = (
        note["text"].as_str().unwrap(),
        note["note"].as_str().unwrap(),
    );

    let signer = Signer::parse(signer_text).unwrap();
    assert_eq!(signer.to_text().as_str(), signer_text);
    assert_eq!(signer.name(), "endorse-test-log");
    assert_eq!(signer.verifier().to_text(), verifier_text);
    let verifier = Verifier::parse(verifier_text).unwrap();
    assert_eq!(verifier, signer.verifier());
    assert_eq!(verifier.to_text(), verifier_text);
    assert_eq!(verifier.name(), "endorse-test-log");
    assert_eq!(
        format!("{signer:?}"),
        "Signer(endorse-test-log+fc218395, Ed25519)"
    );
    assert_eq!(verifier.algorithm(), ED25519);

    // An Ed25519 key signs the text alone, so the time changes nothing.
    assert_eq!(sign_note(text, &[&signer], 0).unwrap(), signed);
    assert_eq!(sign_note(text, &[&signer], 1_765_000_000).unwrap(), signed);
    assert_eq!(open_note(signed, &[&verifier]), Ok(text));
    let (split_text, signatures) = split_note(signed).unwrap();
    assert_eq!(split_text, text);
    assert_eq!(signatures.len(), 1);
    assert_eq!(signatures[0].name, "endorse-test-log");
    assert_eq!(signatures[0].id, verifier.id());

    let checkpoint = Checkpoint::parse(text).unwrap();
    assert_eq!(checkpoint.origin, "endorse-test-log");
    assert_eq!(checkpoint.size, 42);
    assert_eq!(Some(checkpoint.root), tree().root_at(42));
    assert_eq!(checkpoint.to_text(), text);
}

#[test]
fn notes_that_dont_check_out_are_refused() {
    let fixture = fixture();
    let signed = fixture["note"]["note"].as_str().unwrap();
    let verifier = Verifier::parse(fixture["note"]["verifier"].as_str().unwrap()).unwrap();

    // A changed text.
    let changed = signed.replacen("\n42\n", "\n43\n", 1);
    let err = open_note(&changed, &[&verifier]).unwrap_err().to_string();
    assert!(err.contains("doesn't verify"), "{err}");

    // A changed signature.
    let (text, line) = signed.rsplit_once(' ').unwrap();
    let mut bytes = Base64::decode_vec(line.trim_end()).unwrap();
    bytes[10] ^= 1;
    let changed = format!("{text} {}\n", Base64::encode_string(&bytes));
    let err = open_note(&changed, &[&verifier]).unwrap_err().to_string();
    assert!(err.contains("doesn't verify"), "{err}");

    // Another key, and one with the same name but another ID.
    let other = Signer::from_seed("another-log", ED25519, &[7; 32])
        .unwrap()
        .verifier();
    let err = open_note(signed, &[&other]).unwrap_err().to_string();
    assert!(
        err.contains("isn't signed by the key another-log+"),
        "{err}"
    );
    let same_name = Signer::from_seed("endorse-test-log", ED25519, &[7; 32])
        .unwrap()
        .verifier();
    assert_ne!(same_name.id(), verifier.id());
    assert!(open_note(signed, &[&same_name]).is_err());

    // A signature by a key no one asked about is passed over.
    let stranger = Signer::from_seed("stranger", ED25519, &[9; 32]).unwrap();
    let text = fixture["note"]["text"].as_str().unwrap();
    let both = sign_note(
        text,
        &[
            &stranger,
            &Signer::parse(fixture["note"]["signer"].as_str().unwrap()).unwrap(),
        ],
        0,
    )
    .unwrap();
    assert_eq!(open_note(&both, &[&verifier]), Ok(text));
    assert_eq!(open_note(&both, &[&same_name, &verifier]), Ok(text));

    // Notes that aren't notes.
    for bad in [
        "",
        "text\n",
        "text\n\n",
        "text\n\n\u{2014} endorse-test-log AAAA\n",
        "text\n\n- endorse-test-log AAAAAAAAAAA=\n",
        "text\n\n\u{2014} endorse-test-log AAAAAAAAAAA=",
        "te\u{1}xt\n\n\u{2014} endorse-test-log AAAAAAAAAAA=\n",
    ] {
        assert!(split_note(bad).is_err(), "{bad:?}");
    }
    assert!(sign_note("no line break", &[&stranger], 0).is_err());
}

#[test]
fn keys_that_arent_keys_are_refused() {
    let fixture = fixture();
    let verifier = fixture["note"]["verifier"].as_str().unwrap();
    let signer = fixture["note"]["signer"].as_str().unwrap();
    for bad in [
        "",
        "endorse-test-log",
        "endorse-test-log+fc218395",
        &verifier.replace("+fc218395+", "+fc218396+"),
        &verifier.replace("+fc218395+", "+fc21839+"),
        &verifier.replace("endorse-test-log", "endorse test log"),
        &verifier.replace("AQhc", "AghC"),
        signer,
    ] {
        assert!(Verifier::parse(bad).is_err(), "{bad:?}");
    }
    for bad in [
        "",
        verifier,
        &signer.replace("+fc218395+", "+fc218396+"),
        &signer.replace("PRIVATE+KEY+", "PRIVATE+"),
        &signer[..signer.len() - 4],
    ] {
        let err = Signer::parse(bad).unwrap_err().to_string();
        assert!(!err.contains("Acy0XyvS"), "{err}");
    }
    assert!(Signer::from_seed("a+b", ED25519, &[1; 32]).is_err());
    for algorithm in [ED25519, ML_DSA_44] {
        let made = Signer::generate("sign.example.com", algorithm).unwrap();
        assert_eq!(made.algorithm(), algorithm);
        let again = Signer::parse(&made.to_text()).unwrap();
        assert_eq!(again.verifier(), made.verifier());
        assert_eq!(again.to_text(), made.to_text());
        assert_ne!(
            Signer::generate("sign.example.com", algorithm)
                .unwrap()
                .verifier(),
            made.verifier()
        );
    }
}

#[test]
fn checkpoints_round_trip_and_refuse_what_isnt_one() {
    let root = tree().root_at(3).unwrap();
    let checkpoint = Checkpoint {
        origin: "sign.example.com".into(),
        size: 3,
        root,
    };
    let text = checkpoint.to_text();
    assert_eq!(
        text,
        format!("sign.example.com\n3\n{}\n", Base64::encode_string(&root))
    );
    assert_eq!(Checkpoint::parse(&text), Ok(checkpoint.clone()));
    // Extension lines are passed over.
    assert_eq!(
        Checkpoint::parse(&format!("{text}an extension\n")),
        Ok(checkpoint.clone())
    );
    let zero = Checkpoint {
        size: 0,
        root: tlog::empty_root(),
        ..checkpoint.clone()
    };
    assert_eq!(Checkpoint::parse(&zero.to_text()), Ok(zero));

    let root64 = Base64::encode_string(&root);
    for bad in [
        String::new(),
        format!("sign.example.com\n3\n{root64}"),
        format!("\n3\n{root64}\n"),
        format!("sign.example.com\n03\n{root64}\n"),
        format!("sign.example.com\n+3\n{root64}\n"),
        format!("sign.example.com\n\n{root64}\n"),
        format!(
            "sign.example.com\n3\n{}\n",
            Base64::encode_string(&root[..31])
        ),
        format!("sign.example.com\n3\n{root64}\n\n"),
        format!("sign.example.com\n3\n{root64}\nextension\n\n"),
        "sign.example.com\n3\n".to_string(),
        format!("sign.example.com\n99999999999999999999999\n{root64}\n"),
    ] {
        assert!(Checkpoint::parse(&bad).is_err(), "{bad:?}");
    }
}

fn ml_dsa_seed() -> [u8; 32] {
    let bytes: Vec<u8> = (0..ML_DSA_SEED.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&ML_DSA_SEED[i..i + 2], 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

/// The two test keys: Go's Ed25519 one, and the ML-DSA-44 one from the
/// seed in `fixtures/tlog/main.go`.
fn test_signers() -> (Signer, Signer) {
    let fixture = fixture();
    let ed = Signer::parse(fixture["note"]["signer"].as_str().unwrap()).unwrap();
    let ml = Signer::from_seed("endorse-test-log", ML_DSA_44, &ml_dsa_seed()).unwrap();
    (ed, ml)
}

/// The note's signature lines; the last is the ML-DSA-44 one.
fn signature_lines(note: &str) -> (&str, Vec<&str>) {
    let (text, lines) = note.rsplit_once("\n\n").unwrap();
    (text, lines.lines().collect())
}

/// `note` with its signature line `line` changed by `change`, which is
/// given the line's bytes: key ID, then the signature.
fn with_changed_line(note: &str, line: usize, change: impl FnOnce(&mut Vec<u8>)) -> String {
    let (text, mut lines) = signature_lines(note);
    let (name, encoded) = lines[line].rsplit_once(' ').unwrap();
    let mut bytes = Base64::decode_vec(encoded).unwrap();
    change(&mut bytes);
    let changed = format!("{name} {}", Base64::encode_string(&bytes));
    lines[line] = &changed;
    format!("{text}\n\n{}\n", lines.join("\n"))
}

/// `note` without its signature line `line`.
fn without_line(note: &str, line: usize) -> String {
    let (text, mut lines) = signature_lines(note);
    lines.remove(line);
    format!("{text}\n\n{}\n", lines.join("\n"))
}

#[test]
fn ml_dsa_keys_match_gos() {
    let fixture = fixture();
    let ml = &fixture["mldsa"];
    assert_eq!(
        Base64::decode_vec(ml["seed"].as_str().unwrap()).unwrap(),
        ml_dsa_seed()
    );
    let (_, signer) = test_signers();
    let vkey = ml["verifier"].as_str().unwrap();
    assert_eq!(signer.verifier().to_text(), vkey);
    let verifier = Verifier::parse(vkey).unwrap();
    assert_eq!(verifier, signer.verifier());
    assert_eq!(verifier.to_text(), vkey);
    assert_eq!(verifier.algorithm(), ML_DSA_44);
    assert_eq!(verifier.name(), "endorse-test-log");
    // Base64 has + in it too.
    let key = vkey.splitn(3, '+').nth(2).unwrap();
    let key = Base64::decode_vec(key).unwrap();
    assert_eq!(key[0], 0x06);
    assert_eq!(
        key[1..],
        Base64::decode_vec(ml["public_key"].as_str().unwrap()).unwrap()
    );
    assert_eq!(key.len(), 1 + 1312);
    assert_eq!(
        format!("{signer:?}"),
        format!("Signer(endorse-test-log+{:08x}, ML-DSA-44)", verifier.id())
    );
    assert_eq!(
        verifier.describe(),
        format!("endorse-test-log+{:08x} (ML-DSA-44)", verifier.id())
    );
}

#[test]
fn gos_two_signature_note_opens() {
    let fixture = fixture();
    let text = fixture["note"]["text"].as_str().unwrap();
    let note = fixture["mldsa"]["note"].as_str().unwrap();
    let (ed, ml) = test_signers();
    let (ed, ml) = (ed.verifier(), ml.verifier());
    for keys in [vec![&ed, &ml], vec![&ml, &ed], vec![&ml], vec![&ed]] {
        assert_eq!(open_note(note, &keys), Ok(text));
        assert_eq!(open_note_by_all(note, &keys), Ok(text));
    }
    let (split_text, signatures) = split_note(note).unwrap();
    assert_eq!(split_text, text);
    assert_eq!(signatures.len(), 2);
    assert_eq!(signatures[0].id, ed.id());
    assert_eq!(signatures[1].id, ml.id());
    assert_eq!(signatures[1].signature.len(), 8 + 2420);
}

#[test]
fn two_signature_notes_that_dont_check_out_are_refused() {
    let fixture = fixture();
    let text = fixture["note"]["text"].as_str().unwrap();
    let note = fixture["mldsa"]["note"].as_str().unwrap();
    let (ed, ml) = test_signers();
    let (ed, ml) = (ed.verifier(), ml.verifier());
    let both = [&ed, &ml];
    let doesnt_verify = |changed: &str, algorithm: &str| {
        for keys in [&both[..], &[&ml]] {
            let err = open_note(changed, keys).unwrap_err().to_string();
            assert!(
                err.contains(&format!("the note's {algorithm} signature by the key")),
                "{err}"
            );
            assert!(err.contains("doesn't verify"), "{err}");
            assert!(open_note_by_all(changed, keys).is_err());
        }
    };

    // A changed checkpoint: both lines fail, the first to be checked named.
    let changed = note.replacen("\n42\n", "\n43\n", 1);
    assert!(open_note(&changed, &[&ml]).is_err());
    assert!(open_note(&changed, &both).is_err());
    let err = open_note(&changed, &[&ml]).unwrap_err().to_string();
    assert!(err.contains("ML-DSA-44 signature"), "{err}");

    // A changed time, a changed signature, a line cut short.
    let changes: [fn(&mut Vec<u8>); 5] = [
        |b| b[4 + 7] ^= 1,
        |b| b[4 + 8 + 100] ^= 1,
        |b| b.truncate(b.len() - 1),
        |b| b.truncate(4 + 64),
        // A time past what a signature can hold.
        |b| b[4] = 0x80,
    ];
    for change in changes {
        doesnt_verify(&with_changed_line(note, 1, change), "ML-DSA-44");
    }

    // Another ML-DSA-44 key with the same name.
    let wrong = Signer::from_seed("endorse-test-log", ML_DSA_44, &[7; 32])
        .unwrap()
        .verifier();
    assert_ne!(wrong.id(), ml.id());
    let err = open_note(note, &[&wrong]).unwrap_err().to_string();
    assert!(
        err.contains("isn't signed by the key endorse-test-log+"),
        "{err}"
    );
    assert!(err.contains("(ML-DSA-44)"), "{err}");
    assert_eq!(open_note(note, &[&ed, &wrong]), Ok(text));
    let err = open_note_by_all(note, &[&ed, &wrong])
        .unwrap_err()
        .to_string();
    assert_eq!(
        err,
        format!("the note isn't signed by the key {}", wrong.describe())
    );

    // A line taken out: one key is still enough for open_note, not for
    // open_note_by_all, which names the key with no line.
    for (line, missing) in [(1, &ml), (0, &ed)] {
        let short = without_line(note, line);
        assert_eq!(open_note(&short, &both), Ok(text));
        let err = open_note_by_all(&short, &both).unwrap_err().to_string();
        assert_eq!(
            err,
            format!("the note isn't signed by the key {}", missing.describe())
        );
        assert!(err.contains(&missing.algorithm().to_string()), "{err}");
    }
    assert!(open_note_by_all(note, &[]).is_err());
}

#[test]
fn ml_dsa_signs_only_a_bare_checkpoint() {
    let fixture = fixture();
    let text = fixture["note"]["text"].as_str().unwrap();
    let (ed, ml) = test_signers();
    for bad in [format!("{text}an extension\n"), "hello\n".to_string()] {
        let err = sign_note(&bad, &[&ml], 0).unwrap_err().to_string();
        assert!(
            err.contains("an ML-DSA-44 key signs only a checkpoint with no extension lines"),
            "{err}"
        );
        assert!(sign_note(&bad, &[&ed, &ml], 0).is_err());
        // Ed25519 signs any text, and an ML-DSA-44 key can't vouch for one
        // that isn't a bare checkpoint.
        let signed = sign_note(&bad, &[&ed], 0).unwrap();
        assert!(open_note(&signed, &[&ed.verifier()]).is_ok());
    }
    // The ML-DSA-44 line of a checkpoint, put under the same checkpoint
    // with an extension line, doesn't verify there.
    let signed = sign_note(text, &[&ml], 0).unwrap();
    let (_, lines) = signature_lines(&signed);
    let extended = format!("{text}an extension\n\n{}\n", lines[0]);
    assert!(open_note(&extended, &[&ml.verifier()]).is_err());
    assert!(sign_note(text, &[&ml], u64::MAX).is_err());
}

#[test]
fn names_over_255_bytes_are_refused_for_ml_dsa() {
    let long = "a".repeat(256);
    let err = Signer::from_seed(&long, ML_DSA_44, &[1; 32])
        .unwrap_err()
        .to_string();
    assert!(err.contains("at most 255"), "{err}");
    let longest = "a".repeat(255);
    let signer = Signer::from_seed(&longest, ML_DSA_44, &[1; 32]).unwrap();
    let checkpoint = Checkpoint {
        origin: longest.clone(),
        size: 3,
        root: tree().root_at(3).unwrap(),
    };
    let note = sign_note(&checkpoint.to_text(), &[&signer], 5).unwrap();
    assert!(open_note_by_all(&note, &[&signer.verifier()]).is_ok());
    // A log's name, which goes in behind a length byte too.
    let checkpoint = Checkpoint {
        origin: long.clone(),
        ..checkpoint
    };
    let err = sign_note(&checkpoint.to_text(), &[&signer], 5)
        .unwrap_err()
        .to_string();
    assert!(err.contains("1 to 255"), "{err}");
    // An Ed25519 key's name has no such limit.
    assert!(Signer::from_seed(&long, ED25519, &[1; 32]).is_ok());
}

#[test]
fn key_texts_of_both_kinds_round_trip_and_refuse_wrong_types_and_lengths() {
    let (ed, ml) = test_signers();
    for signer in [&ed, &ml] {
        let text = signer.to_text();
        let again = Signer::parse(&text).unwrap();
        assert_eq!(again.to_text(), text);
        assert_eq!(again.algorithm(), signer.algorithm());
        let public = signer.verifier().to_text();
        assert_eq!(Verifier::parse(&public).unwrap().to_text(), public);
    }
    assert!(ml.to_text().contains(&format!("+{:08x}+Bm", ml.id())));

    let key = |kind: u8, len: usize| {
        let mut bytes = vec![kind];
        bytes.resize(1 + len, 7);
        format!(
            "endorse-test-log+0000abcd+{}",
            Base64::encode_string(&bytes)
        )
    };
    for (bad, expected) in [
        (
            key(0x02, 32),
            "its key's type is 0x02, not Ed25519 (0x01) or ML-DSA-44 (0x06)",
        ),
        (key(0x04, 32), "its key's type is 0x04"),
        (key(0x01, 1312), "its Ed25519 key isn't 32 bytes"),
        (key(0x06, 32), "its ML-DSA-44 key isn't 1312 bytes"),
        (key(0x06, 1311), "its ML-DSA-44 key isn't 1312 bytes"),
        (key(0x06, 1313), "its ML-DSA-44 key isn't 1312 bytes"),
        (key(0x06, 1312), "its key ID doesn't match its name and key"),
        ("endorse-test-log+0000abcd+".to_string(), "its key is empty"),
    ] {
        let err = Verifier::parse(&bad).unwrap_err().to_string();
        assert!(err.contains(expected), "{expected:?} in {err}");
        assert!(!err.contains("BwcH"), "{err}");
    }

    let seed = |kind: u8, len: usize| {
        let mut bytes = vec![kind];
        bytes.resize(1 + len, 7);
        format!(
            "PRIVATE+KEY+endorse-test-log+0000abcd+{}",
            Base64::encode_string(&bytes)
        )
    };
    for bad in [
        seed(0x02, 32),
        seed(0x04, 32),
        seed(0x06, 31),
        seed(0x06, 33),
        seed(0x06, 1312),
    ] {
        let err = Signer::parse(&bad).unwrap_err().to_string();
        assert!(
            err.contains("its key isn't a 32-byte Ed25519 or ML-DSA-44 seed"),
            "{err}"
        );
        assert!(!err.contains("BwcH"), "{err}");
    }
    let err = Signer::parse(&seed(0x06, 32)).unwrap_err().to_string();
    assert!(err.contains("its key ID doesn't match"), "{err}");
}

/// The note endorse signs over the fixture's checkpoint with both test
/// keys, Ed25519 first.
fn endorse_note() -> String {
    let fixture = fixture();
    let text = fixture["note"]["text"].as_str().unwrap();
    let (ed, ml) = test_signers();
    sign_note(text, &[&ed, &ml], ENDORSE_NOTE_TIME).unwrap()
}

/// `make.sh tlog` opens this file with Go, so what endorse signs is checked
/// by code it didn't write. With `ENDORSE_WRITE_FIXTURES=1` the test writes
/// the file instead of comparing.
#[test]
fn the_committed_endorse_note_is_what_endorse_signs() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/tlog-endorse.note"
    );
    let note = endorse_note();
    if std::env::var_os("ENDORSE_WRITE_FIXTURES").is_some_and(|v| v == "1") {
        std::fs::write(path, &note).unwrap();
    }
    assert_eq!(std::fs::read_to_string(path).unwrap(), note);

    let (ed, ml) = test_signers();
    let text = fixture()["note"]["text"].as_str().unwrap().to_string();
    assert_eq!(
        open_note_by_all(&note, &[&ed.verifier(), &ml.verifier()]),
        Ok(text.as_str())
    );
    let (_, signatures) = split_note(&note).unwrap();
    assert_eq!(
        signatures[1].signature[..8],
        ENDORSE_NOTE_TIME.to_be_bytes()
    );
}

#[test]
fn ml_dsa_signing_is_deterministic() {
    assert_eq!(endorse_note(), endorse_note());
    let fixture = fixture();
    let text = fixture["note"]["text"].as_str().unwrap();
    let (_, ml) = test_signers();
    // Another time is another message, so another signature.
    assert_ne!(
        sign_note(text, &[&ml], 1).unwrap(),
        sign_note(text, &[&ml], 2).unwrap()
    );
}

#[test]
fn a_note_holds_no_control_or_formatting_character_but_line_breaks() {
    let signer = Signer::from_seed("endorse-test-log", ED25519, &[1; 32]).unwrap();
    // Signed by hand, since sign_note refuses such text too.
    let note = |text: &str| {
        let good = sign_note("x\n1\nAA==\n", &[&signer], 0).unwrap();
        let (_, signatures) = good.split_once("\n\n").unwrap();
        format!("{text}\n{signatures}")
    };
    split_note(&note("plain text, ü and \u{2014}\n")).unwrap();
    for c in [
        '\u{0}', '\t', '\r', '\u{1b}', '\u{7f}', '\u{80}', '\u{85}', '\u{9b}', '\u{9f}',
        '\u{200e}', '\u{200f}', '\u{202a}', '\u{202e}', '\u{2066}', '\u{2069}', '\u{feff}',
    ] {
        let text = format!("zq{c}zq\n");
        let err = split_note(&note(&text)).unwrap_err().to_string();
        assert!(
            err.contains("a control or formatting character other than a line break"),
            "{c:?}: {err}"
        );
        assert!(!err.contains("zq"), "{c:?}: {err}");
        assert!(sign_note(&text, &[&signer], 0).is_err(), "{c:?}");
    }
}

#[test]
fn only_a_bare_checkpoint_is_printable() {
    let signer = Signer::from_seed("endorse-test-log", ED25519, &[1; 32]).unwrap();
    let ml = Signer::from_seed("endorse-test-log", ML_DSA_44, &[2; 32]).unwrap();
    let checkpoint = |origin: &str| Checkpoint {
        origin: origin.into(),
        size: 3,
        root: [7; 32],
    };
    let bare = checkpoint("endorse-test-log").to_text();
    tlog::check_printable(&sign_note(&bare, &[&signer, &ml], 0).unwrap()).unwrap();

    // An extension line, a line that starts with ::, and a note that isn't
    // a checkpoint at all.
    let extended = format!("{bare}zq-more\n");
    let command = checkpoint("::error::zq").to_text();
    for text in [extended.as_str(), command.as_str(), "zq\n"] {
        let note = sign_note(text, &[&signer], 0).unwrap();
        let err = tlog::check_printable(&note).unwrap_err().to_string();
        assert!(!err.contains("zq"), "{err}");
    }
    // A key's name that starts with :: is in a signature line, which starts
    // with an em dash, so it starts no line.
    let named = Signer::from_seed("::warning::x", ED25519, &[1; 32]).unwrap();
    tlog::check_printable(&sign_note(&bare, &[&named], 0).unwrap()).unwrap();
}
