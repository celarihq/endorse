//! The keys: one thread for each, which opens it, keeps it, and signs the
//! items of each ticket sent to it in turn. The key never leaves its
//! thread, so its signatures are made one at a time.

use std::collections::{BTreeMap, VecDeque};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use endorse_config::{Environment, Format};
use endorse_core::{DigestAlgorithm, KeySource, minisign};
use endorse_keys::{Notes, Opened, open_provider, redact};
use serde_json::Value;
use x509_cert::der::Encode;

use crate::audit::{Log, hex};
use crate::config::Settings;
use crate::tickets::{SlotState, Tickets};
use crate::{Error, Hooks, KeyInfo, Receipt};

/// How many of a key's latest signatures its average is taken over.
const MEASURED: usize = 8;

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

/// A running key thread.
pub(crate) struct Handle {
    pub facts: Arc<Mutex<Facts>>,
    pub stats: Arc<Mutex<Stats>>,
    /// Ticket IDs, first come first served. Dropped to stop the thread.
    jobs: Option<Sender<String>>,
    thread: Option<JoinHandle<()>>,
}

/// What a key thread shares with the server.
struct Context {
    name: String,
    settings: Arc<Settings>,
    tickets: Arc<Tickets>,
    log: Arc<Log>,
    stats: Arc<Mutex<Stats>>,
    now: Arc<dyn Fn() -> u64 + Send + Sync>,
    notes: Arc<dyn Fn(&str) + Send + Sync>,
    hooks: Hooks,
}

/// The key threads, by key name. Dropping it stops them and waits.
pub(crate) struct Keys {
    handles: BTreeMap<String, Handle>,
}

impl Keys {
    /// Starts a thread for each key some `[[allow]]` names, one after
    /// another: each opens its key before the next starts. Opening a
    /// PKCS#11 key sets environment variables, which is only safe while no
    /// other thread is busy.
    pub fn start(
        settings: &Arc<Settings>,
        tickets: &Arc<Tickets>,
        log: &Arc<Log>,
        deps: &crate::Deps,
        hooks: &Hooks,
    ) -> Result<Self, Error> {
        let mut keys = Self {
            handles: BTreeMap::new(),
        };
        for name in &settings.granted_keys {
            let stats = Arc::new(Mutex::new(Stats::default()));
            let context = Context {
                name: name.clone(),
                settings: settings.clone(),
                tickets: tickets.clone(),
                log: log.clone(),
                stats: stats.clone(),
                now: deps.now.clone(),
                notes: deps.notes.clone(),
                hooks: hooks.clone(),
            };
            let (ready, opened) = mpsc::sync_channel(1);
            let (jobs, queue) = mpsc::channel();
            let thread = std::thread::Builder::new()
                .name(format!("key {name}"))
                .spawn(move || serve(context, ready, queue))
                .map_err(|e| Error(format!("starting a thread for key \"{name}\": {e}")))?;
            match opened.recv() {
                Ok(Ok(facts)) => {
                    (deps.notes)(&format!("opened the key of profile \"{name}\""));
                    keys.handles.insert(
                        name.clone(),
                        Handle {
                            facts,
                            stats,
                            jobs: Some(jobs),
                            thread: Some(thread),
                        },
                    );
                }
                result => {
                    let _ = thread.join();
                    let reason = match result {
                        Ok(Err(e)) => e,
                        _ => "its thread stopped".into(),
                    };
                    return Err(Error(format!(
                        "{}: can't open the key of profile \"{name}\": {reason}",
                        settings.path.display()
                    )));
                }
            }
        }
        Ok(keys)
    }

    pub fn get(&self, name: &str) -> Option<&Handle> {
        self.handles.get(name)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &Handle)> {
        self.handles.iter()
    }

    /// Queues ticket `id` on key `name`; `false` if its thread has stopped.
    pub fn send(&self, name: &str, id: &str) -> bool {
        self.handles
            .get(name)
            .and_then(|h| h.jobs.as_ref())
            .is_some_and(|jobs| jobs.send(id.to_string()).is_ok())
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        // Every queue is closed first, so the threads stop side by side.
        for handle in self.handles.values_mut() {
            handle.jobs = None;
        }
        for handle in self.handles.values_mut() {
            if let Some(thread) = handle.thread.take() {
                let _ = thread.join();
            }
        }
    }
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// A key thread: opens the key, says so on `ready`, then signs the tickets
/// queued on `jobs` until the queue closes.
fn serve(
    context: Context,
    ready: mpsc::SyncSender<Result<Arc<Mutex<Facts>>, String>>,
    jobs: Receiver<String>,
) {
    let (mut key, mut expires_at, facts) = match open(&context) {
        Ok(((key, expires_at), facts)) => (Some(key), expires_at, Arc::new(Mutex::new(facts))),
        Err(e) => {
            let _ = ready.send(Err(e));
            return;
        }
    };
    if ready.send(Ok(facts.clone())).is_err() {
        return;
    }
    let now = || (context.now)();
    for id in jobs {
        if expires_at.is_some_and(|t| now() >= t) {
            // The login has ended: the next job opens the key again.
            key = None;
        }
        if key.is_none() {
            match open(&context) {
                Ok(((opened, ends), new_facts)) => {
                    *lock(&facts) = new_facts;
                    key = Some(opened);
                    expires_at = ends;
                }
                Err(e) => {
                    // This job fails; the next one tries again.
                    let message = format!("the key couldn't be opened again: {e}");
                    for ended in context.tickets.fail_waiting(&id, &message, now()) {
                        write_ended(&context, ended.record, Err(&message));
                    }
                    continue;
                }
            }
        }
        if let Some(key) = key.as_deref() {
            sign_ticket(&context, key, &id);
        }
    }
}

/// Signs the waiting items of ticket `id`, one after another.
fn sign_ticket(context: &Context, key: &dyn KeySource, id: &str) {
    let now = || (context.now)();
    while let Some(started) = context.tickets.start_next(id, now()) {
        let began = Instant::now();
        let result = key.sign_request(started.scheme, &started.request.as_request());
        let mut took = began.elapsed();
        if let Some(measure) = &context.hooks.measure {
            took = measure(took);
        }
        // Logged before the caller can see it, so whatever a caller has
        // been given is in the log; a signature that can't be logged is
        // never given.
        let outcome = match result {
            Ok(signature) => {
                lock(&context.stats).record(took);
                if let Some(receipt) = write_ended(context, started.record, Ok(&signature)) {
                    SlotState::Done(signature, receipt)
                } else {
                    (context.notes)(&format!(
                        "key \"{}\": a signature for ticket {id}, item {}, was made but \
                         couldn't be recorded in the audit log, so it wasn't released",
                        context.name,
                        started.index + 1
                    ));
                    SlotState::Failed(
                        "the signature couldn't be recorded in the audit log, so it isn't \
                         released"
                            .into(),
                    )
                }
            }
            Err(e) => {
                let message = e.to_string();
                write_ended(context, started.record, Err(&message));
                SlotState::Failed(message)
            }
        };
        context.tickets.finish(id, started.index, outcome, now());
    }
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

/// Opens the key of profile `context.name`, prompting for nothing and
/// reading inputs from the process's environment, each value recorded so
/// that no message shows it.
fn open(context: &Context) -> Result<(Opened, Facts), String> {
    let name = context.name.as_str();
    let profile = context
        .settings
        .profiles
        .profile(Some(name))
        .map_err(|e| e.to_string())?;
    let overrides = BTreeMap::new();
    let env = Environment {
        var: &redact::var,
        interactive: false,
        prompter: None,
        overrides: &overrides,
    };
    let resolved = profile.resolve_key(&env).map_err(|e| e.to_string())?;
    let login_code = || profile.login_code(&env).map_err(|e| e.to_string());
    let notes = &context.notes;
    let say = |message: &str| notes(&format!("key \"{name}\": {message}"));
    let (key, mut expires_at) =
        open_provider(&resolved.provider, &login_code, &Notes::new(&say, false))?;
    if let Some(opened) = &context.hooks.opened {
        expires_at = opened(expires_at)?;
    }
    let key = match &context.hooks.wrap {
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
    Ok(((key, expires_at), facts))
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
