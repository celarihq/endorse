//! The audit log: one JSON object per line, only ever appended. Each line
//! holds `prev`, the SHA-256 of the line before it, so a line taken out or
//! changed breaks the chain at the line after it.
//!
//! Lines are written by one caller at a time. Those that arrive while a
//! write is in progress wait, and the next write takes them all: one write
//! and one sync to disk for the group, so a busy server isn't held to one
//! sync for each line. A line's caller gets its proof only once the line is
//! on disk; a group that can't be written fails every line in it and leaves
//! the file as it was.
//!
//! The lines are also the entries of a Merkle tree ([`endorse_core::tlog`]),
//! held in memory. After each write the server signs a checkpoint, the
//! tree's size and root, with the log's own keys, kept in `<log>.key`: an
//! Ed25519 key, and an ML-DSA-44 key beside it, whose signature still holds
//! if Ed25519 falls to a quantum computer, and which a log from before it
//! gains at its next start. The latest checkpoint is in `<log>.checkpoint`
//! and the anchors. A checkpoint commits the log to every line it covers,
//! so whoever holds one can tell if any of them was changed, replaced or
//! removed since, even with the chain made whole again. At start the log
//! is checked against the checkpoints it can find.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use endorse_core::DigestAlgorithm;
use endorse_core::backend::{CryptoBackend, RustCrypto};
use endorse_core::tlog::{self, Algorithm, Checkpoint, Hash, Signer, Tree, Verifier};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::anchors::{Anchor, Queue};
use crate::keys::lock;
use crate::{Error, Receipt};

/// `prev` on the first line.
const FIRST_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Says whether something should fail, for a test.
pub(crate) type FailWrites = std::sync::Arc<dyn Fn() -> bool + Send + Sync>;

/// Ways for tests to make the log's disk fail or slow down; none in a real
/// server.
#[derive(Clone, Default)]
pub(crate) struct LogHooks {
    /// Makes a group's write fail as if the disk had refused it, while it
    /// says so. Asked once for each group.
    pub fail_writes: Option<FailWrites>,
    /// Makes a group's write leave half its bytes in the file, then fail.
    pub tear_writes: Option<FailWrites>,
    /// Makes cutting the file back after a failed write fail.
    pub fail_cuts: Option<FailWrites>,
    /// Called before each sync, to make it slow, or to panic.
    pub before_sync: Option<Arc<dyn Fn() + Send + Sync>>,
}

/// `path` with `.extension` added to its name: `audit.jsonl.key`.
pub(crate) fn beside(path: &Path, extension: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".");
    name.push(extension);
    PathBuf::from(name)
}

/// Opens the log at `path` to read and write, making it if it isn't there,
/// readable and writable by its owner alone where the system says who may,
/// and has it to itself for as long as the file is open: lines from two
/// servers would break each other's chain. Others may still read it, as
/// `check-log` does.
///
/// On Unix that is an exclusive lock, which other readers don't take. On
/// Windows a lock would keep everyone else from reading the file too, so
/// the file is opened instead in a way that lets no one else open it to
/// write while it is open.
fn open_log(path: &Path) -> Result<File, Error> {
    let shown = path.display();
    let held = || {
        Error(format!(
            "another endorse-server has the audit log {shown} open, so this one won't start: a \
             log has one writer"
        ))
    };
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ | FILE_SHARE_DELETE: not FILE_SHARE_WRITE.
        options.share_mode(0x1 | 0x4);
    }
    let file = options.open(path).map_err(|e| {
        // ERROR_SHARING_VIOLATION: someone has it open to write.
        if cfg!(windows) && e.raw_os_error() == Some(32) {
            held()
        } else {
            Error(format!("opening the audit log {shown}: {e}"))
        }
    })?;
    #[cfg(unix)]
    match file.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => return Err(held()),
        Err(std::fs::TryLockError::Error(e)) => {
            return Err(Error(format!("locking the audit log {shown}: {e}")));
        }
    }
    Ok(file)
}

/// What callers of [`Log::write`] share: the lines waiting to be written,
/// and the results of those written.
#[derive(Default)]
struct Lines {
    /// Lines handed over and not yet taken by a writer, each by its number,
    /// in the order they came.
    waiting: Vec<(u64, Map<String, Value>)>,
    /// The numbers of the lines the writer has in hand.
    in_hand: Vec<u64>,
    /// Whether a caller is writing; the others wait for it.
    writing: bool,
    /// Each line's result, until its caller takes it.
    results: HashMap<u64, Option<Receipt>>,
    /// The number the next line gets.
    next: u64,
}

/// The file and what only the writer uses. The state lock isn't held while
/// the disk is busy, so callers can queue lines meanwhile.
struct Disk {
    /// The log, held by this server alone while it runs ([`open_log`]).
    /// Each write goes at `end`.
    file: File,
    /// Where the last line written whole ends.
    end: u64,
    /// The hash of the last line.
    prev: String,
    /// Set while the file may hold part of a write that failed past `end`;
    /// nothing more is written until it is cut back there.
    torn: bool,
    /// Set while a group's lines are on disk but not yet in the tree. Left
    /// set, a writer stopped there, and the tree can't be trusted to match
    /// the file until the server starts again.
    unsettled: bool,
}

/// What the readers see, changed only together.
struct State {
    tree: Tree,
    /// The latest checkpoint, signed.
    checkpoint: String,
    /// The number of lines the latest checkpoint covers.
    size: u64,
}

/// The log, open for appending.
pub(crate) struct Log {
    path: PathBuf,
    lines: Mutex<Lines>,
    /// Told when a result is ready or the writer stops.
    changed: Condvar,
    disk: Mutex<Disk>,
    state: Mutex<State>,
    /// Set when a line couldn't be written, until a `resumed` line is.
    broken: AtomicBool,
    hooks: LogHooks,
    /// Ed25519 first, then ML-DSA-44.
    signers: Vec<Signer>,
    /// The time an ML-DSA-44 signature is made at, in seconds since 1970.
    now: Arc<dyn Fn() -> u64 + Send + Sync>,
    queue: Queue,
    #[cfg(test)]
    counts: Counts,
}

/// What the log has done since it opened, for tests to count.
#[cfg(test)]
#[derive(Default)]
struct Counts {
    syncs: std::sync::atomic::AtomicU64,
    /// Checkpoints signed for lines written, not the one at start.
    checkpoints: std::sync::atomic::AtomicU64,
}

impl Log {
    /// Opens the log at `path`, making it and its keys if it isn't there.
    /// Checks its chain and the checkpoints `anchors` hold, builds its tree,
    /// and hands a checkpoint of it, signed at `now`, to `queue`. New keys
    /// are named as `naming` says.
    pub fn open(
        path: &Path,
        naming: Naming<'_>,
        anchors: &[Box<dyn Anchor>],
        queue: Queue,
        hooks: LogHooks,
        now: Arc<dyn Fn() -> u64 + Send + Sync>,
        notes: &dyn Fn(&str),
    ) -> Result<Self, Error> {
        let shown = path.display();
        // Opened, and held, before anything else is read or written, so a
        // second server started on the log changes nothing, not even its
        // key file, before it stops.
        let mut file = open_log(path)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|e| Error(format!("reading the audit log {shown}: {e}")))?;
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
        let signers = open_keys(path, naming, lines.len(), notes)?;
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
                // A configured anchor with nothing in it, when the log has
                // lines, may have been emptied to hide lines taken from the
                // end; only a new one is taken as it is.
                Ok(None) if !lines.is_empty() && anchor.expected() => {
                    return Err(Error(format!(
                        "there's no checkpoint in the anchor {name}, though the audit log {shown} \
                         has {} lines, so the server won't start; if the anchor is new, name it \
                         with --new-anchor PATH: --new-anchor {name}",
                        lines.len()
                    )));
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

        let checkpoint = sign_checkpoint(&signers, &tree, now());
        queue.send(tree.size(), checkpoint.clone());
        Ok(Self {
            path: path.to_path_buf(),
            lines: Mutex::new(Lines::default()),
            changed: Condvar::new(),
            disk: Mutex::new(Disk {
                file,
                end: bytes.len() as u64,
                prev,
                torn: false,
                unsettled: false,
            }),
            state: Mutex::new(State {
                size: tree.size(),
                tree,
                checkpoint,
            }),
            broken: AtomicBool::new(false),
            hooks,
            signers,
            now,
            queue,
            #[cfg(test)]
            counts: Counts::default(),
        })
    }

    /// Appends `fields` as one line, with `prev`, and has it on disk before
    /// returning the proof that it is in the log, under a new checkpoint
    /// that the anchors are sent. If another caller is writing, the line
    /// waits and goes with the next group, whose checkpoint it shares. A
    /// line that can't be written is reported through `notes`, leaves the
    /// log broken, and gives `None`.
    ///
    /// The line is written as given. Its callers hide filled-in values in
    /// the error text they put in it, where that text is made: hiding them
    /// here would also change what a caller sent, which would tell the
    /// caller when a guess was a secret, and could change a signature.
    pub fn write(&self, fields: Map<String, Value>, notes: &dyn Fn(&str)) -> Option<Receipt> {
        let mut lines = lock(&self.lines);
        let number = lines.next;
        lines.next += 1;
        lines.waiting.push((number, fields));
        loop {
            if let Some(result) = lines.results.remove(&number) {
                return result;
            }
            if lines.writing {
                lines = self.changed.wait(lines).unwrap_or_else(|e| e.into_inner());
                continue;
            }
            lines.writing = true;
            drop(lines);
            // A writer that panics must not leave the callers it took lines
            // from waiting for ever.
            let wrote = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.write_waiting(notes);
            }));
            if wrote.is_err() {
                self.writer_stopped(notes);
            }
            lines = lock(&self.lines);
        }
    }

    /// Writes the lines waiting, all of them as one group, then stops being
    /// the writer. Lines that came meanwhile are written by one of their own
    /// callers: a writer that kept going for as long as lines kept coming
    /// would keep its own caller from its receipt all that time.
    fn write_waiting(&self, notes: &dyn Fn(&str)) {
        let group = {
            let mut lines = lock(&self.lines);
            let group = std::mem::take(&mut lines.waiting);
            lines.in_hand = group.iter().map(|(number, _)| *number).collect();
            group
        };
        let (numbers, fields): (Vec<u64>, Vec<_>) = group.into_iter().unzip();
        let results = if fields.is_empty() {
            Vec::new()
        } else {
            self.write_group(fields, notes)
        };
        let mut lines = lock(&self.lines);
        lines.in_hand.clear();
        lines.results.extend(numbers.into_iter().zip(results));
        lines.writing = false;
        drop(lines);
        self.changed.notify_all();
    }

    /// Fails the lines a writer that panicked had in hand, and lets another
    /// caller write those still waiting.
    fn writer_stopped(&self, notes: &dyn Fn(&str)) {
        let mut lines = lock(&self.lines);
        let in_hand = std::mem::take(&mut lines.in_hand);
        lines
            .results
            .extend(in_hand.into_iter().map(|number| (number, None)));
        lines.writing = false;
        drop(lines);
        self.broken.store(true, Ordering::SeqCst);
        notes(&format!(
            "error: writing the audit log {}: the writer stopped unexpectedly, so the lines it \
             held weren't recorded",
            self.path.display()
        ));
        self.changed.notify_all();
    }

    /// Writes `group` as one write and one sync, chained in its order, and
    /// gives each line its receipt under one checkpoint; or, if it can't be
    /// written, `None` for each, with the file and the state as they were.
    fn write_group(
        &self,
        group: Vec<Map<String, Value>>,
        notes: &dyn Fn(&str),
    ) -> Vec<Option<Receipt>> {
        let count = group.len();
        let shown = self.path.display();
        let failed = |message: String| {
            self.broken.store(true, Ordering::SeqCst);
            notes(&message);
            vec![None; count]
        };
        let mut disk = lock(&self.disk);
        if disk.unsettled {
            return failed(format!(
                "error: the audit log {shown} was left part way through a write, so nothing more \
                 is written to it until the server starts again"
            ));
        }
        if disk.torn
            && let Err(e) = self.cut_back(&mut disk)
        {
            return failed(format!(
                "error: the audit log {shown} may end with part of a line that couldn't be \
                 written, and cutting it off failed: {e}; nothing more is written to it until it \
                 can be"
            ));
        }

        let mut prev = disk.prev.clone();
        let mut bytes = Vec::new();
        let mut lines = Vec::with_capacity(count);
        for mut fields in group {
            fields.insert("prev".into(), Value::String(prev));
            let line = Value::Object(fields).to_string();
            prev = hash(line.as_bytes());
            bytes.extend_from_slice(line.as_bytes());
            bytes.push(b'\n');
            lines.push(line);
        }
        disk.torn = true;
        let end = disk.end;
        if let Err(e) = self.put(&mut disk.file, end, &bytes) {
            return failed(match self.cut_back(&mut disk) {
                Ok(()) => format!("error: writing the audit log {shown}: {e}"),
                Err(cut) => format!(
                    "error: writing the audit log {shown}: {e}; what was written of it couldn't \
                     be cut off again ({cut}), so nothing more is written to it until it can be"
                ),
            });
        }
        disk.torn = false;
        disk.end += bytes.len() as u64;
        disk.prev = prev;
        disk.unsettled = true;
        let receipts = self.settle(lines);
        disk.unsettled = false;
        receipts.into_iter().map(Some).collect()
    }

    /// Writes `bytes` at `end`, the end of the file's last whole line, and
    /// has them on disk.
    fn put(&self, file: &mut File, end: u64, bytes: &[u8]) -> std::io::Result<()> {
        let asked = |hook: &Option<FailWrites>| hook.as_ref().is_some_and(|says| says());
        if asked(&self.hooks.fail_writes) {
            return Err(std::io::Error::other("the test made it fail"));
        }
        file.seek(SeekFrom::Start(end))?;
        if asked(&self.hooks.tear_writes) {
            file.write_all(&bytes[..bytes.len() / 2])?;
            return Err(std::io::Error::other("the test cut the write short"));
        }
        file.write_all(bytes)?;
        file.flush()?;
        if let Some(before_sync) = &self.hooks.before_sync {
            before_sync();
        }
        #[cfg(test)]
        self.counts.syncs.fetch_add(1, Ordering::SeqCst);
        file.sync_data()
    }

    /// Cuts the file back to the end of its last whole line, after a write
    /// that failed may have left part of itself there; the next line would
    /// follow it and break the log for good.
    fn cut_back(&self, disk: &mut Disk) -> std::io::Result<()> {
        if self.hooks.fail_cuts.as_ref().is_some_and(|fail| fail()) {
            return Err(std::io::Error::other("the test made it fail"));
        }
        // Never longer: a file shorter than it was isn't this write's doing.
        if disk.file.metadata()?.len() > disk.end {
            disk.file.set_len(disk.end)?;
            disk.file.sync_data()?;
        }
        disk.torn = false;
        Ok(())
    }

    /// Puts `lines`, just written, into the tree, signs one checkpoint that
    /// covers them all, and gives each its receipt. The state is locked
    /// throughout, so no one sees a tree and a checkpoint that disagree.
    fn settle(&self, lines: Vec<String>) -> Vec<Receipt> {
        let mut state = lock(&self.state);
        let first = state.tree.size();
        for line in &lines {
            state.tree.push(tlog::leaf_hash(line.as_bytes()));
        }
        let size = state.tree.size();
        let checkpoint = sign_checkpoint(&self.signers, &state.tree, (self.now)());
        #[cfg(test)]
        self.counts.checkpoints.fetch_add(1, Ordering::SeqCst);
        let receipts = lines
            .into_iter()
            .zip(first..)
            .map(|(line, index)| Receipt {
                index,
                size,
                proof: state.tree.inclusion_proof(index, size).unwrap_or_default(),
                line,
                checkpoint: checkpoint.clone(),
            })
            .collect();
        state.checkpoint = checkpoint.clone();
        state.size = size;
        self.queue.send(size, checkpoint);
        receipts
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

    /// Whether `note`, a checkpoint an anchor holds, is an earlier state of
    /// this log than the checkpoint of `size` lines that would replace it:
    /// signed by one of the log's keys, for no more lines than that, and
    /// over the lines the log has.
    pub fn holds_earlier(&self, note: &str, size: u64) -> Result<(), String> {
        let verifiers: Vec<Verifier> = self.signers.iter().map(Signer::verifier).collect();
        let checkpoint = open_checkpoint(note, &verifiers)?;
        if checkpoint.size > size {
            return Err(format!(
                "it's for {} lines, more than the {size} of the checkpoint that would replace it",
                checkpoint.size
            ));
        }
        let state = lock(&self.state);
        if state.tree.root_at(checkpoint.size) != Some(checkpoint.root) {
            return Err(format!(
                "this log's first {} lines aren't the ones it was made over",
                checkpoint.size
            ));
        }
        Ok(())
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
        // The checkpoint's size, not the tree's: they differ only if a
        // writer stopped part way, and the answer must match the checkpoint.
        let proof = state.tree.consistency_proof(from, state.size);
        (state.size, proof, state.checkpoint.clone())
    }

    /// Waits until the anchors have been given the latest checkpoint.
    #[cfg(test)]
    pub fn wait_for_anchors(&self) {
        self.queue.wait();
    }

    /// How many times the log was synced to disk, and how many checkpoints
    /// it signed for lines, since it opened.
    #[cfg(test)]
    pub fn counts(&self) -> (u64, u64) {
        (
            self.counts.syncs.load(Ordering::SeqCst),
            self.counts.checkpoints.load(Ordering::SeqCst),
        )
    }

    /// How many lines are waiting for a writer.
    #[cfg(test)]
    pub fn waiting(&self) -> usize {
        lock(&self.lines).waiting.len()
    }
}

/// What names the log: `[server]`'s `url` and `log_name`.
#[derive(Clone, Copy)]
pub(crate) struct Naming<'a> {
    /// The server's address, which names new keys when `log_name` doesn't.
    pub url: &'a str,
    pub log_name: Option<&'a str>,
}

impl Naming<'_> {
    /// The name new keys get: `log_name`, else `url` without its scheme.
    fn new_name(&self) -> &str {
        self.log_name.unwrap_or_else(|| {
            self.url
                .split_once("://")
                .map_or(self.url, |(_, rest)| rest)
                .trim_end_matches('/')
        })
    }
}

/// The log's keys from `<log>.key`, Ed25519 first. With no such file, a log
/// with no lines gets new keys, named as `naming` says; one with lines is
/// refused, since its checkpoints could no longer be checked or carried on.
/// A file with only the Ed25519 key, from before logs had two, gains an
/// ML-DSA-44 key by the same name.
///
/// Keys that exist keep their name, which is the log's: every checkpoint
/// carries it, and clients pin keys by it. So a `log_name` that differs
/// stops the server, and an address that no longer gives it is only noted.
fn open_keys(
    log: &Path,
    naming: Naming<'_>,
    lines: usize,
    notes: &dyn Fn(&str),
) -> Result<Vec<Signer>, Error> {
    let path = beside(log, "key");
    let shown = path.display();
    match std::fs::read_to_string(&path).map(Zeroizing::new) {
        Ok(text) => {
            let mut signers = read_keys(&text, &shown.to_string())?;
            let name = signers[0].name().to_string();
            match naming.log_name {
                // Checked before the key file can gain a key, so a server
                // that won't start leaves it as it was.
                Some(asked) if asked != name => {
                    return Err(Error(format!(
                        "the audit log {} is named {name:?}, as its keys {shown} are, but \
                         `log_name` in [server] is {asked:?}, so the server won't start: a log's \
                         name can't change once its keys exist; leave `log_name` out, set it to \
                         {name:?}, or start a new log",
                        log.display()
                    )));
                }
                Some(_) => {}
                None if naming.new_name() != name => notes(&format!(
                    "the audit log {} is named {name:?}, not after the server's address {}: its \
                     name was fixed when its keys were made; that's harmless, since the name is \
                     a label and clients check the keys they pinned, but it can be made explicit \
                     with log_name = {name:?} in [server]",
                    log.display(),
                    naming.url
                )),
                None => {}
            }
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
            let name = naming.new_name();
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

/// The options for a new file that only its owner may read and write,
/// where the system says who may: the log's key file, and each copy of its
/// checkpoint. A file already at the path is an error, never followed.
pub(crate) fn private_file() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

/// Gives `file`, made to be renamed over `path`, the mode of the file at
/// `path`, if there is one, so a file replaced keeps the mode its owner
/// gave it.
pub(crate) fn keep_mode(path: &Path, file: &File) -> std::io::Result<()> {
    #[cfg(unix)]
    match std::fs::metadata(path) {
        Ok(metadata) => file.set_permissions(metadata.permissions())?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    #[cfg(not(unix))]
    let _ = (path, file);
    Ok(())
}

/// Writes a new key file.
fn write_new_key(path: &Path, text: &str) -> std::io::Result<()> {
    let mut file = private_file().open(path)?;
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
    let checkpoint = open_checkpoint(note, verifiers)?;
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

/// The checkpoint in `note`, once it is found to be signed by one of
/// `verifiers`, when there are any, with no line by another of them that
/// doesn't verify, and to name their log.
fn open_checkpoint(note: &str, verifiers: &[Verifier]) -> Result<Checkpoint, String> {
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
    Ok(checkpoint)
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
