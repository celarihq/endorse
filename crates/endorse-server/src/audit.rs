//! The audit log: one JSON object per line, only ever appended. Each line
//! holds `prev`, the SHA-256 of the line before it, so a line taken out or
//! changed breaks the chain at the line after it.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use endorse_core::DigestAlgorithm;
use endorse_core::backend::{CryptoBackend, RustCrypto};
use endorse_keys::redact;
use serde_json::{Map, Value};

use crate::Error;

/// `prev` on the first line.
const FIRST_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Says whether a write should fail as if the disk had refused it.
pub(crate) type FailWrites = Arc<dyn Fn() -> bool + Send + Sync>;

/// The log, open for appending.
pub(crate) struct Log {
    path: PathBuf,
    /// The file, and the hash of its last line.
    file: Mutex<(File, String)>,
    /// Set when a line couldn't be written, until a `resumed` line is.
    broken: AtomicBool,
    fail_writes: Option<FailWrites>,
}

impl Log {
    /// Opens the log at `path`, making it if it isn't there, and reads its
    /// last line to carry on the chain.
    pub fn open(path: &Path, fail_writes: Option<FailWrites>) -> Result<Self, Error> {
        let shown = path.display();
        let prev = match std::fs::read(path) {
            Ok(bytes) if bytes.is_empty() => FIRST_PREV.to_string(),
            Ok(bytes) => {
                let Some(body) = bytes.strip_suffix(b"\n") else {
                    return Err(Error(format!(
                        "the audit log {shown} doesn't end with a line break, so its last line \
                         may be cut short; check it with the log's chain before starting again"
                    )));
                };
                let last = body.rsplit(|b| *b == b'\n').next().unwrap_or(body);
                hash(last)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => FIRST_PREV.to_string(),
            Err(e) => return Err(Error(format!("reading the audit log {shown}: {e}"))),
        };
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| Error(format!("opening the audit log {shown}: {e}")))?;
        Ok(Self {
            path: path.to_path_buf(),
            file: Mutex::new((file, prev)),
            broken: AtomicBool::new(false),
            fail_writes,
        })
    }

    /// Appends `fields` as one line, with `prev`, and has it on disk before
    /// returning `true`. A line that can't be written is reported through
    /// `notes` and leaves the log broken.
    pub fn write(&self, mut fields: Map<String, Value>, notes: &dyn Fn(&str)) -> bool {
        // Whatever the line quotes (a key's name, a reason, a claim) may
        // hold a value the server filled in from its environment.
        for value in fields.values_mut() {
            redact_strings(value);
        }
        let mut guard = self.file.lock().unwrap_or_else(|e| e.into_inner());
        let (file, prev) = &mut *guard;
        fields.insert("prev".into(), Value::String(prev.clone()));
        let mut line = Value::Object(fields).to_string().into_bytes();
        let hashed = hash(&line);
        line.push(b'\n');
        let written = if self.fail_writes.as_ref().is_some_and(|fail| fail()) {
            Err(std::io::Error::other("the test made it fail"))
        } else {
            file.write_all(&line)
                .and_then(|()| file.flush())
                .and_then(|()| file.sync_data())
        };
        match written {
            Ok(()) => {
                *prev = hashed;
                true
            }
            Err(e) => {
                self.broken.store(true, Ordering::SeqCst);
                notes(&format!(
                    "error: writing the audit log {}: {e}",
                    self.path.display()
                ));
                false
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
        if self.write(fields, notes) {
            self.broken.store(false, Ordering::SeqCst);
            true
        } else {
            false
        }
    }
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

/// Reads the audit log at `path` and checks its chain: the number of lines,
/// or the first line where it breaks. A line changed or taken out shows at
/// the line after it, whose `prev` no longer matches.
pub fn verify(path: &Path) -> Result<u64, Error> {
    let shown = path.display();
    let bytes = std::fs::read(path).map_err(|e| Error(format!("reading {shown}: {e}")))?;
    if bytes.is_empty() {
        return Ok(0);
    }
    let Some(body) = bytes.strip_suffix(b"\n") else {
        return Err(Error(format!(
            "{shown}: the last line doesn't end with a line break, so it may be cut short"
        )));
    };
    let mut expected = FIRST_PREV.to_string();
    let mut count = 0u64;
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
        count += 1;
    }
    Ok(count)
}
