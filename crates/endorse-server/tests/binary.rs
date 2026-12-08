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
