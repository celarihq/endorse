//! The Merkle tree, checkpoints and signed notes against what Go's
//! `golang.org/x/mod/sumdb` made for the same entries and key
//! (`fixtures/tlog.json`, from `make.sh tlog`).
#![cfg(feature = "tlog")]

use base64ct::{Base64, Encoding};
use endorse_core::tlog::{
    self, Checkpoint, Hash, Signer, Tree, Verifier, leaf_hash, node_hash, open_note, sign_note,
    split_note, verify_consistency, verify_inclusion,
};
use serde_json::Value;

/// The entries the fixture's tree holds.
const LEAVES: u64 = 1000;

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
    assert_eq!(format!("{signer:?}"), "Signer(endorse-test-log+fc218395)");

    assert_eq!(sign_note(text, &[&signer]).unwrap(), signed);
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
    let other = Signer::from_seed("another-log", &[7; 32])
        .unwrap()
        .verifier();
    let err = open_note(signed, &[&other]).unwrap_err().to_string();
    assert!(
        err.contains("isn't signed by the key another-log+"),
        "{err}"
    );
    let same_name = Signer::from_seed("endorse-test-log", &[7; 32])
        .unwrap()
        .verifier();
    assert_ne!(same_name.id(), verifier.id());
    assert!(open_note(signed, &[&same_name]).is_err());

    // A signature by a key no one asked about is passed over.
    let stranger = Signer::from_seed("stranger", &[9; 32]).unwrap();
    let text = fixture["note"]["text"].as_str().unwrap();
    let both = sign_note(
        text,
        &[
            &stranger,
            &Signer::parse(fixture["note"]["signer"].as_str().unwrap()).unwrap(),
        ],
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
    assert!(sign_note("no line break", &[&stranger]).is_err());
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
    assert!(Signer::from_seed("a+b", &[1; 32]).is_err());
    let made = Signer::generate("sign.example.com").unwrap();
    let again = Signer::parse(&made.to_text()).unwrap();
    assert_eq!(again.verifier(), made.verifier());
    assert_ne!(
        Signer::generate("sign.example.com").unwrap().verifier(),
        made.verifier()
    );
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
