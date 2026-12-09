//! The `endorse-server` binary, run as a person would run it.

use std::path::PathBuf;
use std::process::{Command, Output};

use base64ct::{Base64, Encoding};
use endorse_core::DigestAlgorithm;
use endorse_core::backend::{CryptoBackend, RustCrypto};
use endorse_core::tlog::{self, Tree};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_endorse-server"))
        .args(args)
        .output()
        .unwrap()
}

/// A folder of its own for one test, removed afterwards.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("endorse-server-bin-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hash(line: &str) -> String {
    RustCrypto::digest(DigestAlgorithm::Sha256, line.as_bytes())
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A log of `events`, each line holding the hash of the one before.
fn chained(events: &[&str]) -> Vec<String> {
    let mut prev = "0".repeat(64);
    let mut lines = Vec::new();
    for event in events {
        let line = format!(r#"{{"event":"{event}","time":1800000000,"prev":"{prev}"}}"#);
        prev = hash(&line);
        lines.push(line);
    }
    lines
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn check_log_counts_a_whole_log_and_finds_a_break() {
    let dir = TempDir::new("check-log");
    let path = dir.0.join("audit.jsonl");
    let shown = path.to_str().unwrap();

    let mut lines = chained(&["signed", "refused", "failed"]);
    std::fs::write(&path, lines.join("\n") + "\n").unwrap();
    let out = run(&["check-log", shown]);
    assert!(out.status.success(), "{}", stderr(&out));
    let mut tree = Tree::new();
    for line in &lines {
        tree.push(tlog::leaf_hash(line.as_bytes()));
    }
    assert_eq!(
        stdout(&out),
        format!(
            "{shown}: 3 lines, chained; the root of their tree is {}\n",
            Base64::encode_string(&tree.root())
        )
    );

    lines[1] = lines[1].replace("refused", "signed");
    std::fs::write(&path, lines.join("\n") + "\n").unwrap();
    let out = run(&["check-log", shown]);
    assert!(!out.status.success());
    assert_eq!(stdout(&out), "");
    let err = stderr(&out);
    assert!(
        err.starts_with(&format!("error: {shown}: line 3: `prev` isn't the hash")),
        "{err}"
    );
    assert_eq!(err.lines().count(), 1, "{err}");
}

#[test]
fn check_log_warns_when_nothing_guards_the_end_of_the_log() {
    let dir = TempDir::new("check-log-unguarded");
    let path = dir.0.join("audit.jsonl");
    let shown = path.to_str().unwrap();
    let lines = chained(&["signed", "refused"]);
    std::fs::write(&path, lines.join("\n") + "\n").unwrap();
    let warning = format!(
        "warning: there's no checkpoint to check {shown} against, so nothing shows whether lines \
         were removed from its end; keep {shown}.checkpoint beside it, or pass --checkpoint with \
         one saved earlier\n"
    );

    // Still a success: the lines are chained.
    let out = run(&["check-log", shown]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("2 lines, chained"),
        "{}",
        stdout(&out)
    );
    assert_eq!(stderr(&out), warning);

    // With a checkpoint, saved or beside the log, there's no warning.
    let mut tree = Tree::new();
    for line in &lines {
        tree.push(tlog::leaf_hash(line.as_bytes()));
    }
    let signer =
        tlog::Signer::from_seed("sign.example.com", tlog::Algorithm::Ed25519, &[5; 32]).unwrap();
    let checkpoint = tlog::Checkpoint {
        origin: "sign.example.com".into(),
        size: 2,
        root: tree.root(),
    };
    let note = tlog::sign_note(&checkpoint.to_text(), &[&signer], 1_800_000_000).unwrap();
    let saved = dir.0.join("saved.checkpoint");
    std::fs::write(&saved, &note).unwrap();
    let out = run(&["check-log", "--checkpoint", saved.to_str().unwrap(), shown]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stderr(&out), "");
    std::fs::write(dir.0.join("audit.jsonl.checkpoint"), &note).unwrap();
    let out = run(&["check-log", shown]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stderr(&out), "");
}

/// A server's configuration with one file anchor, `backup.checkpoint`,
/// listening on `address`, and no keys.
fn anchored_config(address: &str) -> String {
    format!(
        "[server]\nurl = \"https://sign.example.com\"\nlog = \"audit.jsonl\"\n\n\
         [[listen]]\naddress = \"{address}\"\ntls = \"off\"\n\n\
         [[anchors]]\ntype = \"file\"\npath = \"backup.checkpoint\"\n"
    )
}

#[test]
fn a_new_anchor_is_named_with_new_anchor() {
    let dir = TempDir::new("new-anchor");
    // A log with lines and its key, made as a server would have.
    let lines = chained(&["signed", "refused"]);
    std::fs::write(dir.0.join("audit.jsonl"), lines.join("\n") + "\n").unwrap();
    let signer =
        tlog::Signer::from_seed("sign.example.com", tlog::Algorithm::Ed25519, &[6; 32]).unwrap();
    std::fs::write(
        dir.0.join("audit.jsonl.key"),
        format!("{}\n", *signer.to_text()),
    )
    .unwrap();
    // The address is taken, so a server that gets past its checks stops
    // there, rather than serve.
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let config = dir.0.join("endorse-server.toml");
    std::fs::write(
        &config,
        anchored_config(&taken.local_addr().unwrap().to_string()),
    )
    .unwrap();
    let config = config.to_str().unwrap();
    let anchor = dir.0.join("backup.checkpoint");

    let out = run(&["--config", config]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains(&format!(
            "error: there's no checkpoint in the anchor {}, though the audit log",
            anchor.display()
        )),
        "{err}"
    );
    assert!(
        err.contains(&format!("--new-anchor {}", anchor.display())),
        "{err}"
    );
    assert!(!anchor.exists());

    let elsewhere = dir.0.join("elsewhere.checkpoint");
    let out = run(&[
        "--config",
        config,
        "--new-anchor",
        elsewhere.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains(&format!(
            "error: --new-anchor {} isn't one of the anchors in {config}",
            elsewhere.display()
        )),
        "{err}"
    );

    // Named new, it gets as far as listening, and the checkpoint is
    // written there as the server stops.
    let out = run(&["--config", config, "--new-anchor", anchor.to_str().unwrap()]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("error: listening on"), "{err}");
    assert!(anchor.exists());
    // And from then on it needs no flag.
    let out = run(&["--config", config]);
    let err = stderr(&out);
    assert!(err.contains("error: listening on"), "{err}");
    drop(taken);
}

#[test]
fn a_config_that_isnt_there_is_one_line_and_a_failure() {
    let dir = TempDir::new("no-config");
    let path = dir.0.join("endorse-server.toml");
    let out = run(&["--config", path.to_str().unwrap()]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert_eq!(err.lines().count(), 1, "{err}");
    assert!(
        err.starts_with(&format!("error: reading {}: ", path.display())),
        "{err}"
    );
}
