//! The keys: each is opened once and shared by a pool of worker threads,
//! as many as the signatures that may be asked of it at once (for Certum,
//! its tasks in flight times the digests one task carries). Submitting a
//! ticket queues one job for each of its items on its key, first come first
//! served, so several workers may sign items of one ticket side by side. A
//! worker takes a job, then one of the server's places (`[server]
//! concurrent`, across all keys), then the ticket's next waiting item; it
//! signs it, writes its line to the audit log, and only then releases it.
//! While the log can't be written, the item fails without the key.
//!
//! When a key's login has ended, the first worker to need it opens it again
//! while the others wait for it, so one key never logs in twice at once.
//! If that fails, nothing tries again for a minute, so a login that keeps
//! failing isn't tried again for every ticket.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use endorse_config::{Environment, Format, Provider};
use endorse_core::pace::{Limits, Pacer};
use endorse_core::{DigestAlgorithm, KeySource, minisign};
use endorse_keys::{Notes, open_provider, redact};
use serde_json::Value;
use x509_cert::der::Encode;

use crate::audit::{Log, hex};
use crate::config::Settings;
use crate::tickets::{SlotState, Started, Tickets};
use crate::{Error, Hooks, KeyInfo, LOG_BROKEN, Receipt};

/// How many of a key's latest signatures its average is taken over.
const MEASURED: usize = 8;
/// The most workers a key file gets when its profile doesn't say.
const MAX_FILE_WORKERS: usize = 64;
/// The most workers a Certum key gets, whatever its `concurrent` and
/// `batch`.
const MAX_CERTUM_WORKERS: usize = 64;
/// How long after a failed opening the key isn't tried again, in seconds.
const REOPEN_PAUSE_SECS: u64 = 60;

/// What a request to a key is checked against, from when it was opened.
#[derive(Clone)]
pub(crate) struct Facts {
    pub info: KeyInfo,
    /// The profile's fixed `digest`, `description` and `url`, which every
    /// Authenticode request must use when set.
    pub digest: Option<DigestAlgorithm>,
    pub description: Option<String>,
    pub url: Option<String>,
    /// The signing certificate's serial number in hex, for the log.
    pub serial: Option<String>,
}

/// How long a key's latest signatures took.
#[derive(Default)]
pub(crate) struct Stats {
    recent: VecDeque<Duration>,
}

impl Stats {
    fn record(&mut self, took: Duration) {
        if self.recent.len() == MEASURED {
            self.recent.pop_front();
        }
        self.recent.push_back(took);
    }

    /// The average of the latest signatures, once there is one.
    pub fn average(&self) -> Option<Duration> {
        let count = u32::try_from(self.recent.len()).ok().filter(|n| *n > 0)?;
        Some(self.recent.iter().sum::<Duration>() / count)
    }
}

/// A key's jobs: a ticket ID for each item to sign, first come first
/// served.
#[derive(Default)]
struct Queue {
    state: Mutex<QueueState>,
    ready: Condvar,
}

#[derive(Default)]
struct QueueState {
    jobs: VecDeque<String>,
    /// Set when the server stops: the workers take nothing more.
    closed: bool,
}

impl Queue {
    /// Queues `count` jobs for ticket `id`; `false` once closed.
    fn push(&self, id: &str, count: usize) -> bool {
        let mut state = lock(&self.state);
        if state.closed {
            return false;
        }
        state
            .jobs
            .extend(std::iter::repeat_n(id.to_string(), count));
        drop(state);
        self.ready.notify_all();
        true
    }

    /// The next job, once there is one; `None` once closed.
    fn pop(&self) -> Option<String> {
        let mut state = lock(&self.state);
        loop {
            if state.closed {
                return None;
            }
            if let Some(id) = state.jobs.pop_front() {
                return Some(id);
            }
            state = self.ready.wait(state).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn close(&self) {
        lock(&self.state).closed = true;
        self.ready.notify_all();
    }
}

/// A key's pool of workers.
pub(crate) struct Handle {
    pub facts: Arc<Mutex<Facts>>,
    pub stats: Arc<Mutex<Stats>>,
    /// The signatures it may have in progress at once.
    pub workers: usize,
    queue: Arc<Queue>,
    threads: Vec<JoinHandle<()>>,
}

/// The opened key, as its workers share it.
struct Shared {
    /// `None` once its login has ended, or opening it again failed.
    key: Option<Arc<dyn KeySource>>,
    expires_at: Option<u64>,
    /// The last failure to open the key: the ticket whose item it was, when
    /// by the key's clock, and why. That ticket's other items fail with it,
    /// and so does every item for [`REOPEN_PAUSE_SECS`] after, rather than
    /// try again: opening a key can be a login that spends a one-time code.
    failed: Option<Failed>,
}

struct Failed {
    ticket: String,
    at: u64,
    message: String,
}

/// What a key's workers share with each other and with the server.
struct Context {
    name: String,
    settings: Arc<Settings>,
    tickets: Arc<Tickets>,
    log: Arc<Log>,
    facts: Arc<Mutex<Facts>>,
    stats: Arc<Mutex<Stats>>,
    /// Held while the key is opened again, so its workers wait for that.
    shared: Mutex<Shared>,
    queue: Arc<Queue>,
    /// The server's places, shared by every key.
    places: Pacer,
    now: Arc<dyn Fn() -> u64 + Send + Sync>,
    notes: Arc<dyn Fn(&str) + Send + Sync>,
    hooks: Hooks,
}

/// The keys' pools, by key name. Dropping it stops them and waits.
pub(crate) struct Keys {
    handles: BTreeMap<String, Handle>,
    closed: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl Keys {
    /// Opens each key some `[[allow]]` names and starts its workers, one
    /// key after another: each key is opened before the next key's workers
    /// start. Opening a PKCS#11 key sets environment variables, which is
    /// only safe while no other thread is busy.
    pub fn start(
        settings: &Arc<Settings>,
        tickets: &Arc<Tickets>,
        log: &Arc<Log>,
        deps: &crate::Deps,
        hooks: &Hooks,
    ) -> Result<Self, Error> {
        let mut keys = Self {
            handles: BTreeMap::new(),
            closed: hooks.closed.clone(),
        };
        let places = Pacer::new(Limits {
            concurrent: settings.concurrent,
            attempts: 1,
            backoff: Duration::ZERO,
            max_wait: Duration::ZERO,
        });
        for name in &settings.granted_keys {
            let cant_open = |reason: String| {
                Error(format!(
                    "{}: can't open the key of profile \"{name}\": {reason}",
                    settings.path.display()
                ))
            };
            let opened = open_key(name, settings, hooks, &deps.notes).map_err(cant_open)?;
            (deps.notes)(&format!("opened the key of profile \"{name}\""));
            let facts = Arc::new(Mutex::new(opened.facts));
            let stats = Arc::new(Mutex::new(Stats::default()));
            let queue = Arc::new(Queue::default());
            let context = Arc::new(Context {
                name: name.clone(),
                settings: settings.clone(),
                tickets: tickets.clone(),
                log: log.clone(),
                facts: facts.clone(),
                stats: stats.clone(),
                shared: Mutex::new(Shared {
                    key: Some(Arc::from(opened.key)),
                    expires_at: opened.expires_at,
                    failed: None,
                }),
                queue: queue.clone(),
                places: places.clone(),
                now: deps.now.clone(),
                notes: deps.notes.clone(),
                hooks: hooks.clone(),
            });
            let mut handle = Handle {
                facts,
                stats,
                workers: opened.workers,
                queue,
                threads: Vec::with_capacity(opened.workers),
            };
            for i in 0..opened.workers {
                let context = context.clone();
                let spawned = std::thread::Builder::new()
                    .name(format!("key {name} {}", i + 1))
                    .spawn(move || work(&context));
                match spawned {
                    Ok(thread) => handle.threads.push(thread),
                    Err(e) => {
                        // The handle stops the workers already started.
                        keys.handles.insert(name.clone(), handle);
                        return Err(Error(format!("starting a thread for key \"{name}\": {e}")));
                    }
                }
            }
            keys.handles.insert(name.clone(), handle);
        }
        Ok(keys)
    }

    pub fn get(&self, name: &str) -> Option<&Handle> {
        self.handles.get(name)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &Handle)> {
        self.handles.iter()
    }

    /// Queues a job for each of the `items` of ticket `id` on key `name`;
    /// `false` if its workers have stopped.
    pub fn send(&self, name: &str, id: &str, items: usize) -> bool {
        self.handles
            .get(name)
            .is_some_and(|h| h.queue.push(id, items))
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        // Every queue is closed first, so the pools stop side by side, each
        // worker once the item in hand is finished.
        for handle in self.handles.values() {
            handle.queue.close();
        }
        if let Some(closed) = &self.closed {
            closed();
        }
        for handle in self.handles.values_mut() {
            for thread in handle.threads.drain(..) {
                let _ = thread.join();
            }
        }
    }
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// A worker: takes the key's jobs until its queue closes. Each job is one
/// item; one whose ticket has nothing left waiting (withdrawn, or failed
/// with the others) is skipped.
fn work(context: &Context) {
    let now = || (context.now)();
    while let Some(id) = context.queue.pop() {
        // Asked for with the job in hand, so a worker with nothing to do
        // never keeps a place from another key's.
        let _place = context.places.enter();
        let Some(started) = context.tickets.start_next(&id, now()) else {
            continue;
        };
        // An item queued before the log broke is held to what a new request
        // is: a signature the log can't record is never released, so the
        // key isn't used for it, nor opened again.
        if context.log.is_broken() && !context.log.resume(now(), &*context.notes) {
            write_ended(context, started.record, Err(LOG_BROKEN));
            context.tickets.finish(
                &id,
                started.index,
                SlotState::Failed(LOG_BROKEN.into()),
                now(),
            );
            continue;
        }
        match key_for(context, &id) {
            Ok(key) => sign_item(context, key.as_ref(), &id, started),
            Err(message) => {
                // This item fails, and so does the rest of its ticket; the
                // first ticket's item a minute later tries again.
                write_ended(context, started.record, Err(&message));
                context.tickets.finish(
                    &id,
                    started.index,
                    SlotState::Failed(message.clone()),
                    now(),
                );
                for ended in context.tickets.fail_waiting(&id, &message, now()) {
                    write_ended(context, ended.record, Err(&message));
                }
            }
        }
    }
}

/// The key, opened again first if its login has ended. The lock is held
/// while it opens, so the other workers wait for it rather than log in too.
fn key_for(context: &Context, id: &str) -> Result<Arc<dyn KeySource>, String> {
    let mut shared = lock(&context.shared);
    let now = (context.now)();
    if shared.expires_at.is_some_and(|t| now >= t) {
        shared.key = None;
        shared.expires_at = None;
    }
    if let Some(key) = &shared.key {
        return Ok(key.clone());
    }
    if let Some(failed) = &shared.failed
        && (failed.ticket == id || now < failed.at.saturating_add(REOPEN_PAUSE_SECS))
    {
        return Err(failed.message.clone());
    }
    match open_key(
        &context.name,
        &context.settings,
        &context.hooks,
        &context.notes,
    ) {
        Ok(opened) => {
            *lock(&context.facts) = opened.facts;
            let key: Arc<dyn KeySource> = Arc::from(opened.key);
            shared.key = Some(key.clone());
            shared.expires_at = opened.expires_at;
            shared.failed = None;
            Ok(key)
        }
        Err(e) => {
            // The error is the provider's or the system's, and may quote a
            // value filled in from the environment. It alone is hidden: the
            // item's slot and its log line both take this message.
            let message = format!("the key couldn't be opened again: {}", redact::text(&e));
            shared.failed = Some(Failed {
                ticket: id.to_string(),
                at: now,
                message: message.clone(),
            });
            Err(message)
        }
    }
}

/// Signs item `started` of ticket `id`, writes its line, and finishes it.
fn sign_item(context: &Context, key: &dyn KeySource, id: &str, started: Started) {
    let now = || (context.now)();
    let began = Instant::now();
    // A key source that panics fails its item and the worker lives on: a
    // lost worker would leave the item being signed for ever, and the pool
    // one short.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        key.sign_request(started.scheme, &started.request.as_request())
    }))
    .unwrap_or_else(|_| {
        Err(endorse_core::Error::Provider(
            "the key's code stopped unexpectedly while signing".into(),
        ))
    });
    let mut took = began.elapsed();
    if let Some(measure) = &context.hooks.measure {
        took = measure(took);
    }
    // Logged before the caller can see it, so whatever a caller has been
    // given is in the log; a signature that can't be logged is never given.
    let outcome = match result {
        Ok(signature) => {
            lock(&context.stats).record(took);
            if let Some(receipt) = write_ended(context, started.record, Ok(&signature)) {
                SlotState::Done(signature, receipt)
            } else {
                (context.notes)(&format!(
                    "key \"{}\": a signature for ticket {id}, item {}, was made but couldn't be \
                     recorded in the audit log, so it wasn't released",
                    context.name,
                    started.index + 1
                ));
                SlotState::Failed(
                    "the signature couldn't be recorded in the audit log, so it isn't released"
                        .into(),
                )
            }
        }
        Err(e) => {
            // The key's own error may quote a value filled in from the
            // environment; hidden once, for the slot and the log line alike.
            let message = redact::text(&e.to_string());
            write_ended(context, started.record, Err(&message));
            SlotState::Failed(message)
        }
    };
    context.tickets.finish(id, started.index, outcome, now());
}

/// Writes the log line for an item that was signed or failed, and gives
/// the proof that it is in the log; `None` if it couldn't be written.
fn write_ended(
    context: &Context,
    mut record: serde_json::Map<String, Value>,
    outcome: Result<&[u8], &str>,
) -> Option<Receipt> {
    use base64ct::{Base64, Encoding};
    record.insert("time".into(), Value::from((context.now)()));
    match outcome {
        Ok(signature) => {
            record.insert("event".into(), "signed".into());
            record.insert("signature".into(), Base64::encode_string(signature).into());
        }
        Err(reason) => {
            record.insert("event".into(), "failed".into());
            record.insert("reason".into(), reason.into());
        }
    }
    context.log.write(record, &*context.notes)
}

/// A key just opened.
struct Opening {
    key: Box<dyn KeySource>,
    /// When its login ends, in seconds since 1970.
    expires_at: Option<u64>,
    facts: Facts,
    /// The signatures it may have in progress at once.
    workers: usize,
}

/// Opens the key of profile `name`, prompting for nothing and reading
/// inputs from the process's environment, each value recorded so that no
/// message shows it.
fn open_key(
    name: &str,
    settings: &Settings,
    hooks: &Hooks,
    notes: &Arc<dyn Fn(&str) + Send + Sync>,
) -> Result<Opening, String> {
    let profile = settings
        .profiles
        .profile(Some(name))
        .map_err(|e| e.to_string())?;
    let overrides = BTreeMap::new();
    let env = Environment {
        note: &redact::note,
        var: &redact::var,
        interactive: false,
        prompter: None,
        overrides: &overrides,
    };
    let resolved = profile.resolve_key(&env).map_err(|e| e.to_string())?;
    let login_code = || profile.login_code(&env).map_err(|e| e.to_string());
    let say = |message: &str| notes(&format!("key \"{name}\": {message}"));
    let (key, mut expires_at) =
        open_provider(&resolved.provider, &login_code, &Notes::new(&say, false))?;
    if let Some(opened) = &hooks.opened {
        expires_at = opened(expires_at)?;
    }
    let key = match &hooks.wrap {
        Some(wrap) => wrap(key),
        None => key,
    };
    // A wrong key file shows now, not in a signature that doesn't verify.
    if let Some(path) = &resolved.public_key {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("reading {}: {e}", path.display()))?;
        let public = minisign::PublicKey::from_text(&text)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        minisign::check_key(key.as_ref(), &public)
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    let certificates = key
        .certificates()
        .iter()
        .map(|c| c.to_der().map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    let serial = key
        .certificates()
        .first()
        .map(|c| hex(c.tbs_certificate().serial_number().as_bytes()));
    let facts = Facts {
        info: KeyInfo {
            name: name.to_string(),
            format: resolved.format,
            algorithm: key.key_algorithm(),
            public_key: key.public_key().to_vec(),
            certificates,
        },
        digest: resolved.digest,
        description: resolved.description.clone(),
        url: resolved.url.clone(),
        serial,
    };
    Ok(Opening {
        key,
        expires_at,
        facts,
        workers: workers_for(&resolved.provider, cpus()),
    })
}

/// The machine's processors, as far as it says.
fn cpus() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from)
}

/// How many signatures a key may have asked for at once: a cloud key's
/// `concurrent`, or its provider's own limit, and for Certum that times
/// its `batch`, up to 64, so that signatures asked for together can share
/// a task while the key's own pacer keeps `concurrent` tasks in flight; a
/// key file's `concurrent`, or one for each of the machine's `cpus`, up to
/// 64; a token, one.
pub(crate) fn workers_for(provider: &Provider, cpus: usize) -> usize {
    let set = |concurrent: Option<u32>| concurrent.map(|n| n as usize);
    match provider {
        Provider::Certum { pacing, batch, .. } => {
            let tasks = set(pacing.concurrent).unwrap_or(endorse_core::certum::LIMITS.concurrent);
            let batch = set(*batch).unwrap_or(endorse_core::certum::BATCH);
            tasks.saturating_mul(batch).min(MAX_CERTUM_WORKERS)
        }
        Provider::Azure { pacing, .. } => {
            set(pacing.concurrent).unwrap_or(endorse_core::azure::LIMITS.concurrent)
        }
        Provider::File { concurrent, .. } => {
            set(*concurrent).unwrap_or_else(|| cpus.min(MAX_FILE_WORKERS))
        }
        Provider::Pkcs11 { .. } | Provider::Agent | Provider::Remote { .. } => 1,
    }
    .max(1)
}

/// The format a request is for.
pub(crate) fn format_of(request: &crate::OwnedRequest) -> Format {
    match request {
        crate::OwnedRequest::Authenticode { .. } => Format::Authenticode,
        crate::OwnedRequest::MinisignHash { .. } | crate::OwnedRequest::MinisignGlobal { .. } => {
            Format::Minisign
        }
    }
}
