//! The audit log: one JSON object per line, only ever appended. Each line
//! holds `prev`, the SHA-256 of the line before it, so a line taken out or
//! changed breaks the chain at the line after it.
//!
//! The lines are also the entries of a Merkle tree ([`endorse_core::tlog`]),
//! held in memory. After each line the server signs a checkpoint, the
//! tree's size and root, with the log's own keys, kept in `<log>.key`: an
//! Ed25519 key, and an ML-DSA-44 key beside it, whose signature still holds
//! if Ed25519 falls to a quantum computer, and which a log from before it
//! gains at its next start. The latest checkpoint is in `<log>.checkpoint`
//! and the anchors. A checkpoint commits the log to every line it covers,
//! so whoever holds one can tell if any of them was changed, replaced or
//! removed since, even with the chain made whole again. At start the log
//! is checked against the checkpoints it can find.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use endorse_core::DigestAlgorithm;
use endorse_core::backend::{CryptoBackend, RustCrypto};
use endorse_core::tlog::{self, Algorithm, Checkpoint, Hash, Signer, Tree, Verifier};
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
    /// Ed25519 first, then ML-DSA-44.
    signers: Vec<Signer>,
    /// The time an ML-DSA-44 signature is made at, in seconds since 1970.
    now: Arc<dyn Fn() -> u64 + Send + Sync>,
    queue: Queue,
}

impl Log {
    /// Opens the log at `path`, making it and its keys if it isn't there.
    /// Checks its chain and the checkpoints `anchors` hold, builds its tree,
    /// and hands a checkpoint of it, signed at `now`, to `queue`. New keys
    /// are named after `url`, without its scheme.
    pub fn open(
        path: &Path,
        url: &str,
        anchors: &[Box<dyn Anchor>],
        queue: Queue,
        fail_writes: Option<FailWrites>,
        now: Arc<dyn Fn() -> u64 + Send + Sync>,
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
        let signers = open_keys(path, url, lines.len(), notes)?;
        let mut tree = Tree::new();
        for line in &lines {
            tree.push(tlog::leaf_hash(line));
        }
        let verifiers: Vec<Verifier> = signers.iter().map(Signer::verifier).collect();
        for anchor in anchors {
            let name = anchor.name();
            match anchor.stored() {
                Ok(Some(note)) => {
                    check_checkpoint(&note, &verifiers, &tree).map_err(|e| {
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
        let checkpoint = sign_checkpoint(&signers, &tree, now());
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
            signers,
            now,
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
                let checkpoint = sign_checkpoint(&self.signers, &state.tree, (self.now)());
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

    /// The log's public keys as C2SP signed-note writes them, Ed25519
    /// first.
    pub fn public_keys(&self) -> Vec<String> {
        self.signers
            .iter()
            .map(|signer| signer.verifier().to_text())
            .collect()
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

/// The log's keys from `<log>.key`, Ed25519 first. With no such file, a log
/// with no lines gets new keys, named after `url`; one with lines is
/// refused, since its checkpoints could no longer be checked or carried on.
/// A file with only the Ed25519 key, from before logs had two, gains an
/// ML-DSA-44 key by the same name.
fn open_keys(
    log: &Path,
    url: &str,
    lines: usize,
    notes: &dyn Fn(&str),
) -> Result<Vec<Signer>, Error> {
    let path = beside(log, "key");
    let shown = path.display();
    match std::fs::read_to_string(&path).map(Zeroizing::new) {
        Ok(text) => {
            let mut signers = read_keys(&text, &shown.to_string())?;
            if signers.len() == 1 {
                let ml_dsa = Signer::generate(signers[0].name(), Algorithm::MlDsa44)
                    .map_err(|e| Error(format!("making a key for the audit log: {e}")))?;
                signers.push(ml_dsa);
                replace_key_file(&path, &key_file_text(&signers))
                    .map_err(|e| Error(format!("writing the audit log's keys {shown}: {e}")))?;
                notes(&format!(
                    "made a post-quantum (ML-DSA-44) key for the audit log, which signs its \
                     checkpoints beside the Ed25519 key from now on: {shown}"
                ));
            }
            Ok(signers)
        }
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
            let signers = [Algorithm::Ed25519, Algorithm::MlDsa44]
                .into_iter()
                .map(|algorithm| Signer::generate(name, algorithm))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| Error(format!("making a key for the audit log: {e}")))?;
            write_new_key(&path, &key_file_text(&signers))
                .map_err(|e| Error(format!("writing the audit log's keys {shown}: {e}")))?;
            notes(&format!("made new keys for the audit log: {shown}"));
            Ok(signers)
        }
        Err(e) => Err(Error(format!("reading the audit log's key {shown}: {e}"))),
    }
}

/// The keys a key file's `text` holds, Ed25519 first: exactly one Ed25519
/// key and at most one ML-DSA-44 key, by the same name. An error names the
/// file as `shown` and never quotes a key.
fn read_keys(text: &str, shown: &str) -> Result<Vec<Signer>, Error> {
    let mut signers = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim_end();
        if line.is_empty() {
            continue;
        }
        let signer =
            Signer::parse(line).map_err(|e| Error(format!("{shown}: line {}: {e}", i + 1)))?;
        signers.push(signer);
    }
    let count = |algorithm| {
        signers
            .iter()
            .filter(|s: &&Signer| s.algorithm() == algorithm)
            .count()
    };
    match count(Algorithm::Ed25519) {
        1 => {}
        0 => {
            return Err(Error(format!(
                "{shown} holds no Ed25519 key, which every audit log has"
            )));
        }
        n => {
            return Err(Error(format!(
                "{shown} holds {n} Ed25519 keys, but an audit log has one"
            )));
        }
    }
    let ml_dsa = count(Algorithm::MlDsa44);
    if ml_dsa > 1 {
        return Err(Error(format!(
            "{shown} holds {ml_dsa} ML-DSA-44 keys, but an audit log has one at most"
        )));
    }
    if let Some(other) = signers.iter().find(|s| s.name() != signers[0].name()) {
        return Err(Error(format!(
            "{shown} holds keys named {:?} and {:?}, but an audit log's keys all have its name",
            signers[0].name(),
            other.name()
        )));
    }
    signers.sort_by_key(Signer::algorithm);
    Ok(signers)
}

/// A key file's text: one key on each line.
fn key_file_text(signers: &[Signer]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::new());
    for signer in signers {
        text.push_str(&signer.to_text());
        text.push('\n');
    }
    text
}

/// The options for a key file, which only its owner may read where the
/// system says who may.
fn key_file_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

/// Writes a new key file.
fn write_new_key(path: &Path, text: &str) -> std::io::Result<()> {
    let mut file = key_file_options().open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()
}

/// Replaces a key file with `text`: written beside it and renamed over it,
/// so a start cut short leaves the old file or the new one, never part of
/// either, and no key is lost.
fn replace_key_file(path: &Path, text: &str) -> std::io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("it isn't a file's path"))?;
    let mut temporary_name = std::ffi::OsString::from(".");
    temporary_name.push(name);
    temporary_name.push(".new");
    let temporary = path.with_file_name(temporary_name);
    // One left by a start cut short holds nothing the key file doesn't.
    let _ = std::fs::remove_file(&temporary);
    let written = write_new_key(&temporary, text).and_then(|()| std::fs::rename(&temporary, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written
}

/// A checkpoint of `tree`, signed with each of `signers`, whose name is the
/// origin, at `time`.
fn sign_checkpoint(signers: &[Signer], tree: &Tree, time: u64) -> String {
    let checkpoint = Checkpoint {
        origin: signers[0].name().to_string(),
        size: tree.size(),
        root: tree.root(),
    };
    let signers: Vec<&Signer> = signers.iter().collect();
    tlog::sign_note(&checkpoint.to_text(), &signers, time).expect(
        "a checkpoint with no extension lines is a note's text, which every key signs, at any \
         time a clock gives",
    )
}

/// Checks the log, as `tree`, against a signed checkpoint: that it is
/// signed by one of `verifiers`, when there are any, with no line by
/// another of them that doesn't verify, and that the log's first lines are
/// those it was made over. One signature is enough: a checkpoint from
/// before the log had its ML-DSA-44 key has only the Ed25519 one.
fn check_checkpoint(note: &str, verifiers: &[Verifier], tree: &Tree) -> Result<Checkpoint, String> {
    let text = match verifiers.first() {
        Some(_) => tlog::open_note(note, &verifiers.iter().collect::<Vec<_>>())
            .map_err(|e| format!("the checkpoint isn't signed by this log's keys: {e}"))?,
        None => tlog::split_note(note).map_err(|e| e.to_string())?.0,
    };
    let checkpoint = Checkpoint::parse(text).map_err(|e| e.to_string())?;
    if let Some(verifier) = verifiers.first()
        && checkpoint.origin != verifier.name()
    {
        return Err(format!(
            "the checkpoint is for the log {:?}, but this log's keys are named {:?}",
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
    /// The keys the checkpoints' signatures were checked with; empty when
    /// there were none to check them with.
    pub keys: Vec<Verifier>,
}

/// Checks the audit log at `path`: its chain, as [`verify`] does, then the
/// log against `<path>.checkpoint`, if there is one, and each of
/// `checkpoints`, as the server does at start. Signatures are checked with
/// `keys` (public keys as `GET /v1/log` gives them), else with the public
/// halves of `<path>.key`, if there is one; else they aren't. Each
/// checkpoint must be signed by one of the keys at least, since one from
/// before the log's ML-DSA-44 key has only the Ed25519 signature, and no
/// line by one of them may fail.
pub fn check_log(path: &Path, checkpoints: &[PathBuf], keys: &[String]) -> Result<LogCheck, Error> {
    let shown = path.display().to_string();
    let bytes = std::fs::read(path).map_err(|e| Error(format!("reading {shown}: {e}")))?;
    let lines = chain(&bytes, &shown)?;
    let mut tree = Tree::new();
    for line in &lines {
        tree.push(tlog::leaf_hash(line));
    }
    let verifiers = if keys.is_empty() {
        let key_path = beside(path, "key");
        match std::fs::read_to_string(&key_path).map(Zeroizing::new) {
            Ok(text) => read_keys(&text, &key_path.display().to_string())?
                .iter()
                .map(Signer::verifier)
                .collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(Error(format!("reading {}: {e}", key_path.display()))),
        }
    } else {
        let given = keys
            .iter()
            .map(|text| Verifier::parse(text).map_err(|e| Error(format!("--key: {e}"))))
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(other) = given.iter().find(|k| k.name() != given[0].name()) {
            return Err(Error(format!(
                "--key: the keys are named {:?} and {:?}, but a log's keys all have its name",
                given[0].name(),
                other.name()
            )));
        }
        given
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
        let checkpoint = check_checkpoint(&note, &verifiers, &tree)
            .map_err(|e| Error(format!("{shown} doesn't match {}: {e}", file.display())))?;
        matched.push((file, checkpoint.size));
    }
    Ok(LogCheck {
        lines: lines.len() as u64,
        root: tree.root(),
        checkpoints: matched,
        keys: verifiers,
    })
}
