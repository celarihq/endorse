//! Refusal lines in the audit log, limited by who is refused. Every line
//! is synced to disk and signed into a checkpoint, so without a limit a
//! caller with no token, or with one that matches no workload, could grow
//! the log as fast as it can send requests.
//!
//! Each owner (issuer, subject and workloads) has its own allowance of
//! lines a minute, and every refusal with no owner shares one, "nobody".
//! Refusals past the allowance are counted, and once the minute is over one
//! line says how many there were and why.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::{Map, Value};

use crate::Error;
use crate::audit::Log;
use crate::keys::lock;
use crate::tickets::Owner;

/// How long a window of refusals lasts, in seconds by the server's clock.
const WINDOW_SECS: u64 = 60;
/// The lines written in full in a window for refusals with no owner.
const NOBODY_LINES: u32 = 1;
/// The lines written in full in a window for one owner's refusals.
const OWNER_LINES: u32 = 10;
/// The most owners tracked at once; refusals for more count as nobody's.
const MAX_OWNERS: usize = 1024;
/// The most distinct reasons a summary names; the rest are summed.
const MAX_REASONS: usize = 16;
/// The most distinct peers a summary for nobody names.
const MAX_PEERS: usize = 8;
/// How often, in real time, a window with refusals counted is looked at,
/// so its summary is written soon after it ends even if no one else is
/// refused.
const LOOK_EVERY: Duration = Duration::from_secs(1);

/// Whose allowance a refusal comes out of.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Whose {
    Nobody,
    Owner(Owner),
}

/// One key's refusals in the current window.
struct Window {
    /// When it began, in seconds since 1970.
    from: u64,
    /// Lines written in full.
    written: u32,
    /// Refusals counted and not written.
    count: u64,
    reasons: BTreeMap<String, u64>,
    /// Refusals whose reason came after the first [`MAX_REASONS`].
    other: u64,
    peers: Vec<Value>,
    /// Whether more peers were seen than [`MAX_PEERS`].
    more_peers: bool,
}

impl Window {
    fn new(from: u64) -> Self {
        Self {
            from,
            written: 0,
            count: 0,
            reasons: BTreeMap::new(),
            other: 0,
            peers: Vec::new(),
            more_peers: false,
        }
    }

    fn count(&mut self, reason: &str, peer: Option<&Value>) {
        self.count += 1;
        if let Some(n) = self.reasons.get_mut(reason) {
            *n += 1;
        } else if self.reasons.len() < MAX_REASONS {
            self.reasons.insert(reason.to_string(), 1);
        } else {
            self.other += 1;
        }
        if let Some(peer) = peer
            && !self.peers.contains(peer)
        {
            if self.peers.len() < MAX_PEERS {
                self.peers.push(peer.clone());
            } else {
                self.more_peers = true;
            }
        }
    }

    fn ended(&self, now: u64) -> bool {
        now >= self.from.saturating_add(WINDOW_SECS)
    }

    /// The line that says what was counted; `None` if nothing was.
    fn summary(&self, whose: &Whose, now: u64) -> Option<Map<String, Value>> {
        if self.count == 0 {
            return None;
        }
        let mut record = Map::new();
        record.insert("time".into(), now.into());
        record.insert("event".into(), "refused".into());
        record.insert(
            "reason".into(),
            format!(
                "{} more requests were refused in the minute before",
                self.count
            )
            .into(),
        );
        record.insert("count".into(), self.count.into());
        record.insert("from".into(), self.from.into());
        // A summary written as the server stops covers only the window so
        // far.
        let to = self
            .from
            .saturating_add(WINDOW_SECS)
            .min(now.max(self.from));
        record.insert("to".into(), to.into());
        let mut reasons: Map<String, Value> = self
            .reasons
            .iter()
            .map(|(reason, n)| (reason.clone(), (*n).into()))
            .collect();
        if self.other > 0 {
            reasons.insert("other".into(), self.other.into());
        }
        record.insert("reasons".into(), reasons.into());
        match whose {
            Whose::Owner((issuer, subject, _)) => {
                let mut who = Map::new();
                who.insert("issuer".into(), issuer.as_str().into());
                who.insert("sub".into(), subject.as_str().into());
                record.insert("who".into(), who.into());
            }
            Whose::Nobody => {
                record.insert("peers".into(), self.peers.clone().into());
                if self.more_peers {
                    record.insert("more_peers".into(), true.into());
                }
            }
        }
        Some(record)
    }
}

#[derive(Default)]
struct State {
    windows: HashMap<Whose, Window>,
    stopping: bool,
}

impl State {
    /// Takes the windows that have ended and gives the summaries of those
    /// that counted anything.
    fn take_ended(&mut self, now: u64) -> Vec<Map<String, Value>> {
        let mut summaries = Vec::new();
        self.windows.retain(|whose, window| {
            if !window.ended(now) {
                return true;
            }
            summaries.extend(window.summary(whose, now));
            false
        });
        summaries
    }

    fn counting(&self) -> bool {
        self.windows.values().any(|w| w.count > 0)
    }
}

struct Inner {
    state: Mutex<State>,
    changed: Condvar,
    log: Arc<Log>,
    now: Arc<dyn Fn() -> u64 + Send + Sync>,
    notes: Arc<dyn Fn(&str) + Send + Sync>,
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    fn write(&self, records: Vec<Map<String, Value>>) {
        for record in records {
            self.log.write(record, &*self.notes);
        }
    }
}

/// The limiter, with a thread that writes a window's summary once it has
/// ended. Dropping it writes every summary still to come.
pub(crate) struct Refusals {
    inner: Arc<Inner>,
    thread: Option<JoinHandle<()>>,
}

impl Refusals {
    pub fn start(
        log: Arc<Log>,
        now: Arc<dyn Fn() -> u64 + Send + Sync>,
        notes: Arc<dyn Fn(&str) + Send + Sync>,
    ) -> Result<Self, Error> {
        let inner = Arc::new(Inner {
            state: Mutex::new(State::default()),
            changed: Condvar::new(),
            log,
            now,
            notes,
        });
        let thread = {
            let inner = inner.clone();
            std::thread::Builder::new()
                .name("refusals".into())
                .spawn(move || look(&inner))
                .map_err(|e| Error(format!("starting the thread for refusals: {e}")))?
        };
        Ok(Self {
            inner,
            thread: Some(thread),
        })
    }

    /// Writes `record`, a refusal of `owner`'s request or of one with no
    /// owner, if its allowance for this window has room; else counts it for
    /// the window's summary.
    pub fn refused(&self, owner: Option<&Owner>, record: Map<String, Value>) {
        let inner = &self.inner;
        let now = (inner.now)();
        let (ended, write) = {
            let mut state = inner.lock();
            let ended = state.take_ended(now);
            let mut whose = owner.map_or(Whose::Nobody, |o| Whose::Owner(o.clone()));
            if matches!(whose, Whose::Owner(_)) && !state.windows.contains_key(&whose) {
                let owners = state
                    .windows
                    .keys()
                    .filter(|w| matches!(w, Whose::Owner(_)))
                    .count();
                if owners >= MAX_OWNERS {
                    whose = Whose::Nobody;
                }
            }
            let allowed = match whose {
                Whose::Nobody => NOBODY_LINES,
                Whose::Owner(_) => OWNER_LINES,
            };
            let nobody = whose == Whose::Nobody;
            let window = state
                .windows
                .entry(whose)
                .or_insert_with(|| Window::new(now));
            let write = window.written < allowed;
            if write {
                window.written += 1;
            } else {
                let reason = record
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let peer = nobody.then(|| record.get("peer")).flatten();
                let first = window.count == 0;
                window.count(reason, peer);
                if first {
                    // The thread looks at it from now on.
                    inner.changed.notify_all();
                }
            }
            (ended, write)
        };
        inner.write(ended);
        if write {
            inner.log.write(record, &*inner.notes);
        }
    }

    /// The refusals counted and not yet written, for tests.
    #[cfg(test)]
    pub fn counted(&self) -> u64 {
        self.inner.lock().windows.values().map(|w| w.count).sum()
    }
}

impl Drop for Refusals {
    fn drop(&mut self) {
        self.inner.lock().stopping = true;
        self.inner.changed.notify_all();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let now = (self.inner.now)();
        let summaries: Vec<_> = {
            let mut state = self.inner.lock();
            state
                .windows
                .drain()
                .filter_map(|(whose, window)| window.summary(&whose, now))
                .collect()
        };
        self.inner.write(summaries);
    }
}

/// The thread: while a window has counted refusals, looks every
/// [`LOOK_EVERY`] for windows that have ended and writes their summaries;
/// otherwise sleeps until one counts.
fn look(inner: &Inner) {
    let mut state = inner.lock();
    loop {
        if state.stopping {
            return;
        }
        state = if state.counting() {
            inner
                .changed
                .wait_timeout(state, LOOK_EVERY)
                .unwrap_or_else(|e| e.into_inner())
                .0
        } else {
            inner.changed.wait(state).unwrap_or_else(|e| e.into_inner())
        };
        if state.stopping {
            return;
        }
        let ended = state.take_ended((inner.now)());
        if !ended.is_empty() {
            drop(state);
            inner.write(ended);
            state = inner.lock();
        }
    }
}
