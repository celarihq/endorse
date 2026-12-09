//! Anchors: places outside the audit log that each new checkpoint is
//! copied to, so the log can be checked against them later. One thread
//! owns them all and is sent every checkpoint; it works on the newest it
//! has and skips the rest, so an anchor that is slow or failing falls
//! behind but never holds up signing.

use std::io::Write;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;

use serde_json::Map;

use crate::Error;
use crate::audit::{Log, keep_mode, private_file};
use crate::keys::lock;

/// Somewhere a checkpoint is kept.
pub(crate) trait Anchor: Send {
    /// What messages and the log call it.
    fn name(&self) -> String;
    /// Keeps `note`, a signed checkpoint, in place of the one before.
    fn put(&self, note: &str) -> Result<(), String>;
    /// The checkpoint kept here; `None` when there's none yet.
    fn stored(&self) -> Result<Option<String>, String>;
    /// Whether a log with lines must find a checkpoint here at start: one
    /// missing may have been taken away to hide lines removed from the end.
    fn expected(&self) -> bool {
        false
    }
}

impl<T: Anchor + Sync + ?Sized> Anchor for Arc<T> {
    fn name(&self) -> String {
        (**self).name()
    }

    fn put(&self, note: &str) -> Result<(), String> {
        (**self).put(note)
    }

    fn stored(&self) -> Result<Option<String>, String> {
        (**self).stored()
    }

    fn expected(&self) -> bool {
        (**self).expected()
    }
}

/// A file that holds the latest checkpoint.
pub(crate) struct FileAnchor {
    pub path: PathBuf,
    /// Set for a configured anchor not named new as the server starts.
    pub expected: bool,
}

impl Anchor for FileAnchor {
    fn name(&self) -> String {
        self.path.display().to_string()
    }

    fn put(&self, note: &str) -> Result<(), String> {
        // Written beside the file and renamed over it, so whoever reads it
        // finds the old checkpoint or the new one, never part of one.
        let name = self
            .path
            .file_name()
            .ok_or_else(|| "it isn't a file's path".to_string())?;
        let mut temporary_name = std::ffi::OsString::from(".");
        temporary_name.push(name);
        temporary_name.push(".new");
        let temporary = self.path.with_file_name(temporary_name);
        // Whatever is there, a link planted to send the checkpoint over
        // another file included, goes first; the file is then made new, so
        // nothing at that path is followed.
        let _ = std::fs::remove_file(&temporary);
        let written = private_file()
            .open(&temporary)
            .and_then(|mut file| {
                keep_mode(&self.path, &file)?;
                file.write_all(note.as_bytes())?;
                file.sync_data()
            })
            .and_then(|()| std::fs::rename(&temporary, &self.path));
        written.map_err(|e| {
            let _ = std::fs::remove_file(&temporary);
            e.to_string()
        })
    }

    fn expected(&self) -> bool {
        self.expected
    }

    fn stored(&self) -> Result<Option<String>, String> {
        match std::fs::read_to_string(&self.path) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// What the anchors' thread is sent.
pub(crate) enum Message {
    /// A signed checkpoint, numbered in the order they were made, and the
    /// number of lines it covers.
    Checkpoint(u64, u64, String),
    Stop,
}

/// How many checkpoints were sent, and the number of the last one the
/// anchors were given.
#[derive(Default)]
struct Progress {
    counts: Mutex<(u64, u64)>,
    changed: Condvar,
}

/// The log's end of the channel to the anchors' thread.
pub(crate) struct Queue {
    sender: Sender<Message>,
    progress: Arc<Progress>,
}

impl Queue {
    pub fn new() -> (Self, Receiver<Message>) {
        let (sender, receiver) = mpsc::channel();
        let queue = Self {
            sender,
            progress: Arc::new(Progress::default()),
        };
        (queue, receiver)
    }

    /// Another end of the same channel.
    pub fn handle(&self) -> Self {
        Self {
            sender: self.sender.clone(),
            progress: self.progress.clone(),
        }
    }

    /// Hands `note`, a checkpoint of `size` lines, to the anchors' thread,
    /// without waiting for it.
    pub fn send(&self, size: u64, note: String) {
        let number = {
            let mut counts = lock(&self.progress.counts);
            counts.0 += 1;
            counts.0
        };
        // Once the thread has stopped, there's no one left to tell.
        let _ = self.sender.send(Message::Checkpoint(number, size, note));
    }

    /// Waits until the anchors have been given the latest checkpoint.
    #[cfg(test)]
    pub fn wait(&self) {
        let mut counts = lock(&self.progress.counts);
        while counts.1 < counts.0 {
            counts = self
                .progress
                .changed
                .wait(counts)
                .unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// The anchors' thread. Dropping it lets the thread give the anchors the
/// latest checkpoint, then stops it and waits.
pub(crate) struct Anchoring {
    stop: Sender<Message>,
    thread: Option<JoinHandle<()>>,
}

impl Anchoring {
    /// Starts the thread that gives each checkpoint on `receiver` to every
    /// one of `anchors`. A change in whether an anchor works is said in
    /// `notes` and written to `log`.
    pub fn start(
        anchors: Vec<Box<dyn Anchor>>,
        queue: &Queue,
        receiver: Receiver<Message>,
        log: Arc<Log>,
        now: Arc<dyn Fn() -> u64 + Send + Sync>,
        notes: Arc<dyn Fn(&str) + Send + Sync>,
    ) -> Result<Self, Error> {
        let progress = queue.progress.clone();
        let thread = std::thread::Builder::new()
            .name("anchors".into())
            .spawn(move || run(&anchors, &receiver, &log, &progress, &*now, &*notes))
            .map_err(|e| Error(format!("starting the thread for the anchors: {e}")))?;
        Ok(Self {
            stop: queue.sender.clone(),
            thread: Some(thread),
        })
    }
}

impl Drop for Anchoring {
    fn drop(&mut self) {
        let _ = self.stop.send(Message::Stop);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Puts `note`, a checkpoint of `size` lines, in `anchor`, once the
/// checkpoint there, if any, is found to be an earlier state of `log`. One
/// that isn't (larger, from another log, not signed by the log's keys) is
/// left as it is, since replacing it would roll the anchor back or carry
/// on a copy someone else has made, and hide whatever it shows.
fn replace(anchor: &dyn Anchor, log: &Log, size: u64, note: &str) -> Result<(), String> {
    let stored = anchor
        .stored()
        .map_err(|e| format!("reading the checkpoint there: {e}"))?;
    if let Some(stored) = stored {
        log.holds_earlier(&stored, size).map_err(|e| {
            format!(
                "the checkpoint there isn't an earlier state of this log, so it's left as it is: \
                 {e}"
            )
        })?;
    }
    anchor.put(note)
}

fn run(
    anchors: &[Box<dyn Anchor>],
    receiver: &Receiver<Message>,
    log: &Log,
    progress: &Progress,
    now: &dyn Fn() -> u64,
    notes: &dyn Fn(&str),
) {
    let mut working = vec![true; anchors.len()];
    while let Ok(first) = receiver.recv() {
        let mut newest = None;
        let mut stop = false;
        for message in std::iter::once(first).chain(receiver.try_iter()) {
            match message {
                Message::Checkpoint(number, size, note) => newest = Some((number, size, note)),
                Message::Stop => stop = true,
            }
        }
        if let Some((number, size, note)) = newest {
            for (anchor, working) in anchors.iter().zip(&mut working) {
                // Only a change is told, so the lines these write, each
                // with a checkpoint of its own, can't set off more.
                match (replace(anchor.as_ref(), log, size, &note), *working) {
                    (Err(reason), true) => {
                        *working = false;
                        let name = anchor.name();
                        notes(&format!(
                            "warning: the checkpoint couldn't be copied to the anchor {name}: \
                             {reason}; signing goes on, and each new checkpoint is tried there"
                        ));
                        let mut fields = Map::new();
                        fields.insert("time".into(), now().into());
                        fields.insert("event".into(), "anchor_failed".into());
                        fields.insert("anchor".into(), name.into());
                        fields.insert("reason".into(), reason.into());
                        log.write(fields, notes);
                    }
                    (Ok(()), false) => {
                        *working = true;
                        let name = anchor.name();
                        notes(&format!(
                            "checkpoints are copied to the anchor {name} again"
                        ));
                        let mut fields = Map::new();
                        fields.insert("time".into(), now().into());
                        fields.insert("event".into(), "anchor_resumed".into());
                        fields.insert("anchor".into(), name.into());
                        log.write(fields, notes);
                    }
                    _ => {}
                }
            }
            let mut counts = lock(&progress.counts);
            counts.1 = counts.1.max(number);
            drop(counts);
            progress.changed.notify_all();
        }
        if stop {
            break;
        }
    }
}
