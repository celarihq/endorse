//! The audit log: one JSON object per line, only ever appended. Each line
//! holds `prev`, the SHA-256 of the line before it, so a line taken out or
//! changed breaks the chain at the line after it.
//!
//! The lines are also the entries of a Merkle tree ([`endorse_core::tlog`]),
//! held in memory. After each line the server signs a checkpoint, the
//! tree's size and root, with the log's own key, kept in `<log>.key`; the
//! latest is in `<log>.checkpoint` and the anchors. A checkpoint commits the
//! log to every line it covers, so whoever holds one can tell if any of
//! them was changed, replaced or removed since, even with the chain made
//! whole again. At start the log is checked against the checkpoints it can
//! find.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use endorse_core::DigestAlgorithm;
use endorse_core::backend::{CryptoBackend, RustCrypto};
use endorse_core::tlog::{self, Checkpoint, Hash, Signer, Tree, Verifier};
use endorse_keys::redact;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::anchors::{Anchor, Queue};
use crate::keys::lock;
use crate::{Error, Receipt};

/// `prev` on the first line.
const FIRST_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Says whether a write should fail as if the disk had refused it.
pub(crate) type FailWrites = std::sync::Arc<dyn Fn() -> bool + Send + Sync>;

/// `path` with `.extension` added to its name: `audit.jsonl.key`.
pub(crate) fn beside(path: &Path, extension: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".");
    name.push(extension);
    PathBuf::from(name)
}

/// What changes with each line.
struct State {
    file: File,
    /// The hash of the last line.
    prev: String,
    tree: Tree,
    /// The latest checkpoint, signed.
    checkpoint: String,
}

/// The log, open for appending.
pub(crate) struct Log {
    path: PathBuf,
    state: Mutex<State>,
    /// Set when a line couldn't be written, until a `resumed` line is.
    broken: AtomicBool,
    fail_writes: Option<FailWrites>,
    signer: Signer,
    queue: Queue,
}

impl Log {
    /// Opens the log at `path`, making it and its key if it isn't there.
    /// Checks its chain and the checkpoints `anchors` hold, builds its tree,
    /// and hands a checkpoint of it to `queue`. A new key is named after
    /// `url`, without its scheme.
    pub fn open(
        path: &Path,
        url: &str,
        anchors: &[Box<dyn Anchor>],
        queue: Queue,
        fail_writes: Option<FailWrites>,
        notes: &dyn Fn(&str),
    ) -> Result<Self, Error> {
        let shown = path.display();
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(Error(format!("reading the audit log {shown}: {e}"))),
        };
        if !bytes.is_empty() && !bytes.ends_with(b"\n") {
            return Err(Error(format!(
                "the audit log {shown} doesn't end with a line break, so its last line may be \
                 cut short; check it with the log's chain before starting again"
            )));
        }
        let lines = chain(&bytes, &shown.to_string()).map_err(|e| {
            Error(format!(
                "the audit log's chain is broken, so the server won't start: {e}"
            ))
        })?;
        let prev = lines
            .last()
            .map_or_else(|| FIRST_PREV.to_string(), |l| hash(l));
        let signer = open_key(path, url, lines.len(), notes)?;
        let mut tree = Tree::new();
        for line in &lines {
            tree.push(tlog::leaf_hash(line));
        }
        let verifier = signer.verifier();
        for anchor in anchors {
            let name = anchor.name();
            match anchor.stored() {
                Ok(Some(note)) => {
                    check_checkpoint(&note, Some(&verifier), &tree).map_err(|e| {
                        Error(format!(
                            "the audit log {shown} doesn't match the checkpoint in {name}, so the \
                             server won't start: {e}"
                        ))
                    })?;
                }
                Ok(None) if !lines.is_empty() => notes(&format!(
                    "there's no checkpoint in {name} yet to check the audit log against"
                )),
                Ok(None) => {}
                Err(e) => {
                    return Err(Error(format!(
                        "reading the checkpoint in {name} to check the audit log against: {e}"
                    )));
                }
            }
        }

        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| Error(format!("opening the audit log {shown}: {e}")))?;
        let checkpoint = sign_checkpoint(&signer, &tree);
        queue.send(checkpoint.clone());
        Ok(Self {
            path: path.to_path_buf(),
            state: Mutex::new(State {
                file,
                prev,
                tree,
                checkpoint,
            }),
            broken: AtomicBool::new(false),
            fail_writes,
            signer,
            queue,
        })
    }

    /// Appends `fields` as one line, with `prev`, and has it on disk before
    /// returning the proof that it is in the log, under a new checkpoint
    /// that the anchors are sent. A line that can't be written is reported
    /// through `notes`, leaves the log broken, and gives `None`.
    pub fn write(&self, mut fields: Map<String, Value>, notes: &dyn Fn(&str)) -> Option<Receipt> {
        // Whatever the line quotes (a key's name, a reason, a claim) may
        // hold a value the server filled in from its environment.
        for value in fields.values_mut() {
            redact_strings(value);
        }
        let mut state = lock(&self.state);
        fields.insert("prev".into(), Value::String(state.prev.clone()));
        let line = Value::Object(fields).to_string();
        let hashed = hash(line.as_bytes());
        let written = if self.fail_writes.as_ref().is_some_and(|fail| fail()) {
            Err(std::io::Error::other("the test made it fail"))
        } else {
            let file = &mut state.file;
            file.write_all(line.as_bytes())
                .and_then(|()| file.write_all(b"\n"))
                .and_then(|()| file.flush())
                .and_then(|()| file.sync_data())
        };
        match written {
            Ok(()) => {
                state.prev = hashed;
                state.tree.push(tlog::leaf_hash(line.as_bytes()));
                let size = state.tree.size();
                let index = size - 1;
                let proof = state.tree.inclusion_proof(index, size).unwrap_or_default();
                let checkpoint = sign_checkpoint(&self.signer, &state.tree);
                state.checkpoint = checkpoint.clone();
                self.queue.send(checkpoint.clone());
                Some(Receipt {
                    index,
                    size,
                    line,
                    proof,
                    checkpoint,
                })
            }
            Err(e) => {
                self.broken.store(true, Ordering::SeqCst);
                notes(&format!(
                    "error: writing the audit log {}: {e}",
                    self.path.display()
                ));
                None
            }
        }
    }

    /// Whether a line couldn't be written since the log was last whole.
    pub fn is_broken(&self) -> bool {
        self.broken.load(Ordering::SeqCst)
    }

    /// Tries to write a `resumed` line; the log is whole again if it can.
    pub fn resume(&self, now: u64, notes: &dyn Fn(&str)) -> bool {
        let mut fields = Map::new();
        fields.insert("time".into(), now.into());
        fields.insert("event".into(), "resumed".into());
        if self.write(fields, notes).is_some() {
            self.broken.store(false, Ordering::SeqCst);
            true
        } else {
            false
        }
    }

    /// The log's public key, as Go's `sumdb/note` writes it.
    pub fn public_key(&self) -> String {
        self.signer.verifier().to_text()
    }

    /// The latest checkpoint, signed.
    pub fn checkpoint(&self) -> String {
        lock(&self.state).checkpoint.clone()
    }

    /// The log's size, its latest checkpoint and the proof that the tree of
    /// its first `from` lines is the start of it, read under one lock so
    /// that the proof leads to the checkpoint's root. No proof when `from`
    /// is more lines than the log has.
    pub fn consistency(&self, from: u64) -> (u64, Option<Vec<Hash>>, String) {
        let state = lock(&self.state);
        let size = state.tree.size();
        let proof = state.tree.consistency_proof(from, size);
        (size, proof, state.checkpoint.clone())
    }

    /// Waits until the anchors have been given the latest checkpoint.
    #[cfg(test)]
    pub fn wait_for_anchors(&self) {
        self.queue.wait();
    }
}

/// The log's key from `<log>.key`. With no such file, a log with no lines
/// gets a new key, named after `url`; one with lines is refused, since its
/// checkpoints could no longer be checked or carried on.
fn open_key(log: &Path, url: &str, lines: usize, notes: &dyn Fn(&str)) -> Result<Signer, Error> {
    let path = beside(log, "key");
    let shown = path.display();
    match std::fs::read_to_string(&path).map(Zeroizing::new) {
        Ok(text) => Signer::parse(text.trim_end()).map_err(|e| Error(format!("{shown}: {e}"))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if lines > 0 {
                return Err(Error(format!(
                    "the audit log {} has {lines} lines, but its key {shown} is missing; restore \
                     the key, or move the log aside to start a new one",
                    log.display()
                )));
            }
            let name = url
                .split_once("://")
                .map_or(url, |(_, rest)| rest)
                .trim_end_matches('/');
            let signer = Signer::generate(name)
                .map_err(|e| Error(format!("making a key for the audit log: {e}")))?;
            write_new_key(&path, &signer.to_text())
                .map_err(|e| Error(format!("writing the audit log's key {shown}: {e}")))?;
            notes(&format!("made a new key for the audit log: {shown}"));
            Ok(signer)
        }
        Err(e) => Err(Error(format!("reading the audit log's key {shown}: {e}"))),
    }
}

/// Writes a new key file, which only its owner may read where the system
/// says who may.
fn write_new_key(path: &Path, text: &str) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(text.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()
}

/// A checkpoint of `tree`, signed with `signer`, whose name is the origin.
fn sign_checkpoint(signer: &Signer, tree: &Tree) -> String {
    let checkpoint = Checkpoint {
        origin: signer.name().to_string(),
        size: tree.size(),
        root: tree.root(),
    };
    tlog::sign_note(&checkpoint.to_text(), &[signer])
        .expect("a checkpoint's text is a note's text: a key's name and two numbers")
}

/// Checks the log, as `tree`, against a signed checkpoint: that it is
/// signed with `verifier`, when given, and that the log's first lines are
/// those it was made over.
fn check_checkpoint(
    note: &str,
    verifier: Option<&Verifier>,
    tree: &Tree,
) -> Result<Checkpoint, String> {
    let text = match verifier {
        Some(verifier) => tlog::open_note(note, &[verifier])
            .map_err(|e| format!("the checkpoint isn't signed by this log's key: {e}"))?,
        None => tlog::split_note(note).map_err(|e| e.to_string())?.0,
    };
    let checkpoint = Checkpoint::parse(text).map_err(|e| e.to_string())?;
    if let Some(verifier) = verifier
        && checkpoint.origin != verifier.name()
    {
        return Err(format!(
            "the checkpoint is for the log {:?}, but this log's key is named {:?}",
            checkpoint.origin,
            verifier.name()
        ));
    }
    let lines = tree.size();
    if checkpoint.size > lines {
        return Err(format!(
            "the checkpoint is for {} lines but the log has {lines}, so lines were removed from \
             the end",
            checkpoint.size
        ));
    }
    if tree.root_at(checkpoint.size) != Some(checkpoint.root) {
        return Err(format!(
            "the log's first {} lines aren't the ones the checkpoint was made over, so a line \
             was changed or replaced",
            checkpoint.size
        ));
    }
    Ok(checkpoint)
}

/// Every string in `value`, however deep, through [`redact::text`].
fn redact_strings(value: &mut Value) {
    match value {
        Value::String(s) => *s = redact::text(s),
        Value::Array(values) => values.iter_mut().for_each(redact_strings),
        Value::Object(map) => map.values_mut().for_each(redact_strings),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Lowercase hex of the SHA-256 of `bytes`.
fn hash(bytes: &[u8]) -> String {
    hex(RustCrypto::digest(DigestAlgorithm::Sha256, bytes).as_bytes())
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The lines of a log read as `bytes` from `shown`, each without its line
/// break, once its chain is checked: an error names the first line where
/// it breaks. A line changed or taken out shows at the line after it, whose
/// `prev` no longer matches.
fn chain<'a>(bytes: &'a [u8], shown: &str) -> Result<Vec<&'a [u8]>, Error> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let Some(body) = bytes.strip_suffix(b"\n") else {
        return Err(Error(format!(
            "{shown}: the last line doesn't end with a line break, so it may be cut short"
        )));
    };
    let mut expected = FIRST_PREV.to_string();
    let mut lines = Vec::new();
    for (i, line) in body.split(|b| *b == b'\n').enumerate() {
        let number = i + 1;
        let broken = |what: &str| Error(format!("{shown}: line {number}: {what}"));
        let value: Value = serde_json::from_slice(line)
            .map_err(|_| broken("isn't a JSON object, as every line of the log is"))?;
        let prev = value
            .get("prev")
            .and_then(Value::as_str)
            .ok_or_else(|| broken("has no `prev`"))?;
        if prev != expected {
            return Err(broken(if number == 1 {
                "`prev` isn't all zeros, so lines before it were taken out"
            } else {
                "`prev` isn't the hash of the line before it, so that line was changed or lines \
                 between them were taken out"
            }));
        }
        expected = hash(line);
        lines.push(line);
    }
    Ok(lines)
}

/// Reads the audit log at `path` and checks its chain: the number of lines,
/// or the first line where it breaks. A line changed or taken out shows at
/// the line after it, whose `prev` no longer matches.
pub fn verify(path: &Path) -> Result<u64, Error> {
    let shown = path.display().to_string();
    let bytes = std::fs::read(path).map_err(|e| Error(format!("reading {shown}: {e}")))?;
    Ok(chain(&bytes, &shown)?.len() as u64)
}

/// What [`check_log`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogCheck {
    pub lines: u64,
    /// The root of the tree over every line.
    pub root: Hash,
    /// Each checkpoint file the log matched, and how many of its lines the
    /// checkpoint covers.
    pub checkpoints: Vec<(PathBuf, u64)>,
    /// The key the checkpoints' signatures were checked with; `None` when
    /// there was none to check them with.
    pub key: Option<String>,
}

/// Checks the audit log at `path`: its chain, as [`verify`] does, then the
/// log against `<path>.checkpoint`, if there is one, and each of
/// `checkpoints`, as the server does at start. Signatures are checked with
/// `key` (a public key as `GET /v1/log` gives it), else with the public
/// half of `<path>.key`, if there is one; else they aren't.
pub fn check_log(
    path: &Path,
    checkpoints: &[PathBuf],
    key: Option<&str>,
) -> Result<LogCheck, Error> {
    let shown = path.display().to_string();
    let bytes = std::fs::read(path).map_err(|e| Error(format!("reading {shown}: {e}")))?;
    let lines = chain(&bytes, &shown)?;
    let mut tree = Tree::new();
    for line in &lines {
        tree.push(tlog::leaf_hash(line));
    }
    let verifier = match key {
        Some(text) => Some(Verifier::parse(text).map_err(|e| Error(format!("--key: {e}")))?),
        None => {
            let key_path = beside(path, "key");
            match std::fs::read_to_string(&key_path).map(Zeroizing::new) {
                Ok(text) => Some(
                    Signer::parse(text.trim_end())
                        .map_err(|e| Error(format!("{}: {e}", key_path.display())))?
                        .verifier(),
                ),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(Error(format!("reading {}: {e}", key_path.display()))),
            }
        }
    };
    let own = beside(path, "checkpoint");
    let mut files = Vec::new();
    if own.exists() {
        files.push(own);
    }
    files.extend(checkpoints.iter().cloned());
    let mut matched = Vec::new();
    for file in files {
        let note = std::fs::read_to_string(&file)
            .map_err(|e| Error(format!("reading {}: {e}", file.display())))?;
        let checkpoint = check_checkpoint(&note, verifier.as_ref(), &tree)
            .map_err(|e| Error(format!("{shown} doesn't match {}: {e}", file.display())))?;
        matched.push((file, checkpoint.size));
    }
    Ok(LogCheck {
        lines: lines.len() as u64,
        root: tree.root(),
        checkpoints: matched,
        key: verifier.map(|v| v.to_text()),
    })
}
