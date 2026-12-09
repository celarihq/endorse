#![deny(clippy::print_stdout, clippy::print_stderr)]
//! A server that signs for endorse clients with keys it holds: the core,
//! and [`http`], which serves it.
//!
//! A caller proves who it is with an OpenID Connect ID token from an
//! issuer the configuration names (GitHub Actions, say), and the token's
//! claims make it one or more workloads. `[[allow]]` grants workloads, or
//! groups of them, the use of keys; policies can refuse it. A signing
//! request is checked as endorse's agent checks one, rebuilt and compared
//! ([`endorse_core::request::check`]), and against the key's profile,
//! before anything is queued; then each key's workers sign the queued
//! items, up to the key's limit at once. Everything signed or failed is
//! written to an audit log, and refusals up to a limit a minute for each
//! caller, with a count of the rest. The log's lines are
//! chained by hash ([`verify`]) and held in a Merkle tree,
//! whose checkpoints the server signs and copies to its anchors. Each
//! signature goes out with the proof that its line is in the log
//! ([`Receipt`]), and the log is checked against its checkpoints at start
//! and by [`check_log`].
//!
//! Nothing here prints: messages go to the sink the caller gives in
//! [`Deps`], and no secret (a token, a PIN, a password) reaches one, an
//! error or the log. A profile's values filled in from the environment are
//! recorded as they are read. What the server tells the person who runs it
//! goes through [`endorse_keys::redact::text`] whole. Answers and log lines
//! don't: only the error text of the server's own work (a key, the system,
//! the network) goes through it, where that text is made, so what a caller
//! sent comes back as sent and never tells it whether a guess was a secret.

mod anchors;
mod audit;
mod config;
pub mod http;
mod identity;
mod keys;
mod refusals;
#[cfg(test)]
mod tests;
mod tickets;

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use endorse_config::Format;
use endorse_core::backend::{CryptoBackend, RustCrypto};
use endorse_core::request::{self, Checked, Request};
use endorse_core::tlog::Hash;
use endorse_core::web::Web;
use endorse_core::{KeyAlgorithm, KeySource, Scheme};
use endorse_keys::redact;
use serde_json::{Map, Value};
use x509_cert::Certificate;

pub use audit::{LogCheck, check_log, verify};
pub use identity::Principal;

use anchors::{Anchor, Anchoring, FileAnchor, Queue};
use audit::{Log, Naming, beside, hex};
use config::{Settings, Strictness, resolved};
use identity::Issuers;
use keys::{Facts, Keys, lock};
use refusals::Refusals;
use tickets::{Added, Owner, Slot, SlotState, Ticket, Tickets};

/// The most items one request may hold.
const MAX_ITEMS: usize = 64;
/// The most items that may wait on one key, across all tickets.
const MAX_WAITING: u64 = 1024;
/// The longest key name taken from a caller, in characters; a longer one
/// is refused as a key that isn't there.
const MAX_KEY_NAME: usize = 128;
/// The most polls of tickets that may wait at once, in all and for one
/// owner. Each waits on a thread of its own, which a caller that hangs up
/// doesn't free; a poll past either limit answers at once.
const MAX_POLLS: usize = 64;
const MAX_POLLS_PER_OWNER: usize = 8;
/// What a request is told, and an item queued before the log broke fails
/// with, while the audit log can't be written.
pub(crate) const LOG_BROKEN: &str =
    "the audit log can't be written, so nothing is signed until it can";

/// A problem starting the server or reading its log, worded for the person
/// who runs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<endorse_config::Error> for Error {
    fn from(e: endorse_config::Error) -> Self {
        Self(e.to_string())
    }
}

/// An address to serve on, from `[[listen]]`. This version serves plain
/// HTTP behind a proxy that ends TLS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listen {
    pub address: SocketAddr,
    /// The proxy whose word on the client's address is taken.
    pub trusted_proxy: Option<IpAddr>,
    /// The header, in lowercase, that the proxies in front set to the
    /// client's address and overwrite whatever the client sent in it; read
    /// in place of `X-Forwarded-For`, and only from `trusted_proxy`.
    pub client_address_header: Option<String>,
}

/// Where a request came from, for the audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// The address the connection came from.
    pub address: SocketAddr,
    /// The client's address as a trusted proxy said it is: its claim, not
    /// something the server saw.
    pub forwarded_for: Option<IpAddr>,
}

/// What the server needs from its caller.
#[derive(Clone)]
pub struct Deps {
    /// For fetching issuers' keys.
    pub web: Arc<dyn Web + Send + Sync>,
    /// The time, in seconds since 1970.
    pub now: Arc<dyn Fn() -> u64 + Send + Sync>,
    /// Where messages go; never given a secret.
    pub notes: Arc<dyn Fn(&str) + Send + Sync>,
}

/// Ways for tests to watch and slow down a key; none in a real server.
#[derive(Clone, Default)]
pub(crate) struct Hooks {
    /// Wraps each key once it is opened, before its workers share it.
    #[allow(clippy::type_complexity)]
    pub wrap: Option<Arc<dyn Fn(Box<dyn KeySource>) -> Box<dyn KeySource> + Send + Sync>>,
    /// Says how long a signature took, given how long it really took.
    pub measure: Option<Arc<dyn Fn(Duration) -> Duration + Send + Sync>>,
    /// Told of each opening and the login's end it reported; gives the end
    /// to use instead, or makes the opening fail.
    #[allow(clippy::type_complexity)]
    pub opened: Option<Arc<dyn Fn(Option<u64>) -> Result<Option<u64>, String> + Send + Sync>>,
    /// Makes the audit log's disk fail or slow down.
    pub log: audit::LogHooks,
    /// An anchor after the configured ones.
    pub anchor: Option<Arc<dyn Anchor + Sync>>,
    /// Told when the keys' queues have closed, as the server stops.
    pub closed: Option<Arc<dyn Fn() + Send + Sync>>,
}

/// Why a request was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub kind: RefusalKind,
    pub message: String,
}

impl Refusal {
    fn new(kind: RefusalKind, message: &str) -> Self {
        Self {
            kind,
            message: message.to_string(),
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalKind {
    /// No token, or one that wasn't accepted.
    Unauthenticated,
    /// The caller may not do this.
    Forbidden,
    /// No such ticket, or not the caller's.
    NotFound,
    /// The request isn't one the server signs.
    BadRequest,
    /// Something the server needs (an issuer's keys) can't be had now.
    Unavailable,
}

/// [`Request`] with its bytes owned, so it can wait in a queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnedRequest {
    Authenticode {
        content: Vec<u8>,
        attributes: Vec<u8>,
    },
    MinisignHash {
        hash: [u8; 64],
    },
    MinisignGlobal {
        hash: [u8; 64],
        signature: [u8; 64],
        trusted_comment: String,
    },
}

impl OwnedRequest {
    pub fn as_request(&self) -> Request<'_> {
        match self {
            Self::Authenticode {
                content,
                attributes,
            } => Request::Authenticode {
                content,
                attributes,
            },
            Self::MinisignHash { hash } => Request::MinisignHash { hash },
            Self::MinisignGlobal {
                hash,
                signature,
                trusted_comment,
            } => Request::MinisignGlobal {
                hash,
                signature,
                trusted_comment,
            },
        }
    }
}

impl From<&Request<'_>> for OwnedRequest {
    fn from(request: &Request<'_>) -> Self {
        match *request {
            Request::Authenticode {
                content,
                attributes,
            } => Self::Authenticode {
                content: content.to_vec(),
                attributes: attributes.to_vec(),
            },
            Request::MinisignHash { hash } => Self::MinisignHash { hash: *hash },
            Request::MinisignGlobal {
                hash,
                signature,
                trusted_comment,
            } => Self::MinisignGlobal {
                hash: *hash,
                signature: *signature,
                trusted_comment: trusted_comment.to_string(),
            },
        }
    }
}

/// One signature asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub scheme: Scheme,
    pub request: OwnedRequest,
    /// The file's name as the client says it; for the log, unchecked.
    pub file: Option<String>,
}

/// A key a caller may sign with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    /// The profile's name.
    pub name: String,
    pub format: Format,
    pub algorithm: KeyAlgorithm,
    /// The DER SubjectPublicKeyInfo.
    pub public_key: Vec<u8>,
    /// DER, the signing certificate first; empty for a key with none.
    pub certificates: Vec<Vec<u8>>,
}

/// A ticket as its owner sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketView {
    /// 32 hex characters.
    pub id: String,
    pub finished: bool,
    pub items: Vec<ItemState>,
    /// When it isn't finished: in how many seconds to check back.
    pub check_back: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemState {
    Waiting,
    Done {
        signature: Vec<u8>,
        receipt: Receipt,
    },
    Failed {
        message: String,
    },
}

/// The proof that a signature was written to the audit log: its line, and
/// the line's place in the log's tree under a checkpoint signed when it
/// was written. Lines written together share one checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    /// The line's place in the log, from 0.
    pub index: u64,
    /// The number of lines the checkpoint covers: at least `index + 1`,
    /// more when lines after this one were written with it.
    pub size: u64,
    /// The line, without its line break.
    pub line: String,
    /// The inclusion proof of the line in the tree of `size` lines.
    pub proof: Vec<Hash>,
    /// The checkpoint, as a signed note.
    pub checkpoint: String,
}

/// What the audit log says to someone who holds an older checkpoint of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consistency {
    /// The number of lines the log has.
    pub size: u64,
    /// The consistency proof from the older size to `size`; `None` when the
    /// older size is more than the log has.
    pub proof: Option<Vec<Hash>>,
    /// The checkpoint for `size` lines, as a signed note.
    pub checkpoint: String,
}

/// The signing server.
pub struct Server {
    settings: Arc<Settings>,
    deps: Deps,
    issuers: Issuers,
    tickets: Arc<Tickets>,
    log: Arc<Log>,
    /// Dropped before the anchors' thread stops, so the summaries it
    /// writes then are in the last checkpoint.
    refusals: Refusals,
    keys: Keys,
    /// Kept only to be dropped, which stops the anchors' thread. Last, so
    /// the keys' workers have stopped, and written what they will, before the
    /// anchors are given the last checkpoint.
    _anchoring: Anchoring,
}

impl Server {
    /// Reads the configuration, opens the keys and the log.
    pub fn start(config_path: &Path, deps: Deps) -> Result<Server, Error> {
        Self::start_with_new_anchors(config_path, deps, &[])
    }

    /// As [`Server::start`], with `new_anchors` taken to be new: each must
    /// be one of the configured anchors, and may hold no checkpoint yet
    /// though the log has lines. Any other configured anchor that holds
    /// none then stops the server from starting, since the checkpoint there
    /// may have been taken away.
    pub fn start_with_new_anchors(
        config_path: &Path,
        deps: Deps,
        new_anchors: &[PathBuf],
    ) -> Result<Server, Error> {
        Self::start_with(config_path, deps, new_anchors, Hooks::default())
    }

    fn start_with(
        config_path: &Path,
        deps: Deps,
        new_anchors: &[PathBuf],
        hooks: Hooks,
    ) -> Result<Server, Error> {
        let notes = deps.notes.clone();
        let deps = Deps {
            notes: Arc::new(move |message: &str| notes(&redact::text(message))),
            ..deps
        };
        Self::open(config_path, deps, new_anchors, hooks).map_err(|e| Error(redact::text(&e.0)))
    }

    fn open(
        config_path: &Path,
        deps: Deps,
        new_anchors: &[PathBuf],
        hooks: Hooks,
    ) -> Result<Server, Error> {
        let settings = Arc::new(Settings::load(config_path)?);
        let configured: Vec<PathBuf> = settings.anchors.iter().map(|p| resolved(p)).collect();
        let mut new = Vec::new();
        for path in new_anchors {
            match configured.iter().position(|c| *c == resolved(path)) {
                Some(i) => new.push(i),
                None => {
                    let names: Vec<String> = settings
                        .anchors
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect();
                    return Err(Error(format!(
                        "--new-anchor {} isn't one of the anchors in {}; they are: {}",
                        path.display(),
                        settings.path.display(),
                        if names.is_empty() {
                            "none".to_string()
                        } else {
                            names.join(", ")
                        }
                    )));
                }
            }
        }
        let mut anchors: Vec<Box<dyn Anchor>> = vec![Box::new(FileAnchor {
            path: beside(&settings.log, "checkpoint"),
            expected: false,
        })];
        for (i, path) in settings.anchors.iter().enumerate() {
            anchors.push(Box::new(FileAnchor {
                path: path.clone(),
                expected: !new.contains(&i),
            }));
        }
        if let Some(anchor) = &hooks.anchor {
            anchors.push(Box::new(anchor.clone()));
        }
        let (queue, receiver) = Queue::new();
        let anchoring_queue = queue.handle();
        let log = Arc::new(Log::open(
            &settings.log,
            Naming {
                url: &settings.url,
                log_name: settings.log_name.as_deref(),
            },
            &anchors,
            queue,
            hooks.log.clone(),
            deps.now.clone(),
            &*deps.notes,
        )?);
        let anchoring = Anchoring::start(
            anchors,
            &anchoring_queue,
            receiver,
            log.clone(),
            deps.now.clone(),
            deps.notes.clone(),
        )?;
        (deps.notes)(&format!(
            "the audit log's public keys:\n{}",
            log.public_keys().join("\n")
        ));
        let tickets = Arc::new(Tickets::new());
        let keys = Keys::start(&settings, &tickets, &log, &deps, &hooks)?;
        // After the keys, which are opened while no other thread is busy.
        let refusals = Refusals::start(log.clone(), deps.now.clone(), deps.notes.clone())?;
        Ok(Server {
            issuers: Issuers::new(&settings),
            settings,
            deps,
            tickets,
            log,
            refusals,
            keys,
            _anchoring: anchoring,
        })
    }

    /// The audit log's public keys, which open its checkpoints, as C2SP
    /// signed-note writes them: Ed25519, then ML-DSA-44.
    pub fn log_keys(&self) -> Vec<String> {
        self.log.public_keys()
    }

    /// The audit log's latest checkpoint, as a signed note.
    pub fn log_checkpoint(&self) -> String {
        self.log.checkpoint()
    }

    /// The proof that the audit log's first `from` lines are the start of
    /// the log as it is now, with the checkpoint it leads to.
    pub fn log_consistency(&self, from: u64) -> Consistency {
        let (size, proof, checkpoint) = self.log.consistency(from);
        Consistency {
            size,
            proof,
            checkpoint,
        }
    }

    /// Waits until the anchors have been given the latest checkpoint.
    #[cfg(test)]
    pub(crate) fn wait_for_anchors(&self) {
        self.log.wait_for_anchors();
    }

    /// The addresses to serve on.
    pub fn listeners(&self) -> &[Listen] {
        &self.settings.listen
    }

    /// Checks a bearer token and says whose it is.
    pub fn authenticate(&self, bearer: &str, peer: &Peer) -> Result<Principal, Refusal> {
        self.issuers
            .authenticate(&self.settings, &*self.deps.web, bearer, self.now())
            .map_err(|(refusal, reason)| {
                self.log_refusal(&reason, None, None, peer);
                refusal
            })
    }

    /// The keys `who` may sign with.
    pub fn keys(&self, who: &Principal) -> Vec<KeyInfo> {
        self.keys
            .iter()
            .filter(|(name, _)| {
                self.may_sign(who, name) && self.strictness(who, name) == Strictness::Allow
            })
            .map(|(_, handle)| lock(&handle.facts).info.clone())
            .collect()
    }

    /// Checks `items` and queues them on `key` as a new ticket, then waits
    /// up to `wait` for it to finish. A repeat with the same
    /// `idempotency_key` from the same caller for the same key returns the
    /// ticket made the first time and signs nothing new.
    pub fn submit(
        &self,
        who: &Principal,
        key: &str,
        items: Vec<Item>,
        idempotency_key: Option<&str>,
        wait: Duration,
        peer: &Peer,
    ) -> Result<TicketView, Refusal> {
        let refuse = |kind: RefusalKind, message: String| {
            self.log_refusal(&message, Some(key), Some(who), peer);
            Refusal { kind, message }
        };
        // Nothing is signed that the log can't record.
        if self.log.is_broken() && !self.log.resume(self.now(), &*self.deps.notes) {
            return Err(Refusal::new(RefusalKind::Unavailable, LOG_BROKEN));
        }
        // An unknown key gets the same answer as one the caller may not
        // use, so key names aren't given away. The name is the caller's
        // text, so it is cut short wherever it is echoed.
        let shown = short(key);
        let handle = match self.keys.get(key) {
            Some(handle) if key.chars().count() <= MAX_KEY_NAME && self.may_sign(who, key) => {
                handle
            }
            _ => {
                return Err(refuse(
                    RefusalKind::Forbidden,
                    format!("you may not sign with the key \"{shown}\""),
                ));
            }
        };
        match self.strictness(who, key) {
            Strictness::Allow => {}
            Strictness::Deny => {
                return Err(refuse(
                    RefusalKind::Forbidden,
                    format!("a policy refuses your workloads the use of the key \"{shown}\""),
                ));
            }
            Strictness::Approve => {
                return Err(refuse(
                    RefusalKind::Forbidden,
                    format!(
                        "signing with the key \"{shown}\" needs someone's approval, which this \
                         version of the server can't ask for yet"
                    ),
                ));
            }
        }
        if items.is_empty() || items.len() > MAX_ITEMS {
            return Err(refuse(
                RefusalKind::BadRequest,
                format!(
                    "a request holds from 1 to {MAX_ITEMS} items, not {}",
                    items.len()
                ),
            ));
        }

        let id = new_id().map_err(|e| {
            Refusal::new(
                RefusalKind::Unavailable,
                &format!(
                    "no random numbers for a ticket: {}",
                    redact::text(&e.to_string())
                ),
            )
        })?;
        let facts = lock(&handle.facts).clone();
        let mut slots = Vec::with_capacity(items.len());
        for (i, item) in items.into_iter().enumerate() {
            let checked = check_item(&facts, &item)
                .map_err(|e| refuse(RefusalKind::BadRequest, format!("item {}: {e}", i + 1)))?;
            let record = self.item_record(&id, &facts, &item, &checked, who, peer);
            slots.push(Slot {
                scheme: item.scheme,
                request: Some(item.request),
                record,
                state: SlotState::Waiting,
            });
        }

        let owner = owner_of(who);
        let count = slots.len();
        let fingerprint = fingerprint(&slots);
        let ticket = Ticket::new(owner.clone(), key, idempotency_key, fingerprint, slots);
        let (id, new) = match self.tickets.add(id, ticket, MAX_WAITING, self.now()) {
            Added::New(id) => (id, true),
            Added::Repeat(id) => (id, false),
            Added::DifferentRepeat => {
                return Err(refuse(
                    RefusalKind::BadRequest,
                    "this idempotency key was already used for a different request".into(),
                ));
            }
            Added::Full => {
                return Err(refuse(
                    RefusalKind::Unavailable,
                    "the key has too much waiting; try again shortly".into(),
                ));
            }
        };
        if new && !self.keys.send(key, &id, count) {
            let message = "the key's workers have stopped";
            for ended in self.tickets.fail_waiting(&id, message, self.now()) {
                let mut record = ended.record;
                record.insert("time".into(), self.now().into());
                record.insert("event".into(), "failed".into());
                record.insert("reason".into(), message.into());
                self.log.write(record, &*self.deps.notes);
            }
        }
        // The first wait for a new ticket holds a thread as a poll does, so
        // it takes a place as one.
        self.wait_for(&owner, &id, wait)
    }

    /// The ticket `id`, once finished or after `wait`. Only its owner may
    /// see it.
    pub fn ticket(&self, who: &Principal, id: &str, wait: Duration) -> Result<TicketView, Refusal> {
        self.wait_for(&owner_of(who), id, wait)
    }

    /// The view of `owner`'s ticket `id`, once finished or after `wait`. A
    /// wait that would pass [`MAX_POLLS`] waiting, or [`MAX_POLLS_PER_OWNER`]
    /// of its owner's, answers at once instead.
    fn wait_for(&self, owner: &Owner, id: &str, wait: Duration) -> Result<TicketView, Refusal> {
        let poll = (!wait.is_zero())
            .then(|| self.tickets.polls.enter(owner))
            .flatten();
        let wait = if poll.is_some() { wait } else { Duration::ZERO };
        self.view(owner, id, wait)
    }

    /// Withdraws the items of ticket `id` that haven't started; one being
    /// signed finishes.
    pub fn cancel(&self, who: &Principal, id: &str) -> Result<TicketView, Refusal> {
        let owner = owner_of(who);
        self.tickets
            .cancel(&owner, id, self.now())
            .ok_or_else(not_found)?;
        self.view(&owner, id, Duration::ZERO)
    }

    fn view(&self, owner: &Owner, id: &str, wait: Duration) -> Result<TicketView, Refusal> {
        let now = || (self.deps.now)();
        let pace = |key: &str| {
            self.keys.get(key).map_or((None, 1), |handle| {
                (lock(&handle.stats).average(), handle.workers)
            })
        };
        self.tickets
            .view(owner, id, wait, &now, &pace)
            .ok_or_else(not_found)
    }

    fn now(&self) -> u64 {
        (self.deps.now)()
    }

    /// Passes `message` to the caller's sink, which hides filled-in values.
    pub(crate) fn note(&self, message: &str) {
        (self.deps.notes)(message);
    }

    /// The workloads of `who` and every group they are in.
    fn names_of(&self, who: &Principal) -> BTreeSet<String> {
        let mut names: BTreeSet<String> = who.workloads.iter().cloned().collect();
        for workload in &who.workloads {
            if let Some(groups) = self.settings.groups_of.get(workload) {
                names.extend(groups.iter().cloned());
            }
        }
        names
    }

    fn may_sign(&self, who: &Principal, key: &str) -> bool {
        let names = self.names_of(who);
        self.settings
            .grants
            .iter()
            .any(|(whos, keys)| keys.contains(key) && !whos.is_disjoint(&names))
    }

    /// The strictest of the key's policy and those of the groups `who` is in.
    fn strictness(&self, who: &Principal, key: &str) -> Strictness {
        let names = self.names_of(who);
        self.settings
            .key_policies
            .get(key)
            .into_iter()
            .chain(
                names
                    .iter()
                    .filter_map(|n| self.settings.group_policies.get(n)),
            )
            .copied()
            .max()
            .unwrap_or(Strictness::Allow)
    }

    /// Writes a refusal's line, or counts it once its owner, or everyone
    /// with no owner, has had their lines for the minute.
    fn log_refusal(&self, reason: &str, key: Option<&str>, who: Option<&Principal>, peer: &Peer) {
        let mut record = Map::new();
        record.insert("time".into(), self.now().into());
        record.insert("event".into(), "refused".into());
        record.insert("reason".into(), reason.into());
        if let Some(key) = key {
            record.insert("key".into(), short(key).into());
        }
        if let Some(who) = who {
            record.insert("who".into(), who_json(who));
        }
        record.insert("peer".into(), peer_json(peer));
        self.refusals.refused(who.map(owner_of).as_ref(), record);
    }

    /// What the log says of an item, whatever becomes of it.
    fn item_record(
        &self,
        ticket: &str,
        facts: &Facts,
        item: &Item,
        checked: &Checked,
        who: &Principal,
        peer: &Peer,
    ) -> Map<String, Value> {
        let mut record = Map::new();
        let mut put = |name: &str, value: Value| {
            record.insert(name.to_string(), value);
        };
        put("ticket", ticket.into());
        put("key", facts.info.name.as_str().into());
        if let Some(serial) = &facts.serial {
            put("certificate", serial.as_str().into());
        }
        put("format", facts.info.format.name().into());
        put("scheme", item.scheme.to_string().into());
        match checked {
            Checked::Authenticode {
                file_digest,
                description,
                url,
                sequence_number,
                ..
            } => {
                put("file_digest", hex(file_digest).into());
                if let Some(d) = description {
                    put("description", d.as_str().into());
                }
                if let Some(u) = url {
                    put("url", u.as_str().into());
                }
                if let Some(n) = sequence_number {
                    put("sequence_number", (*n).into());
                }
            }
            Checked::Minisign {
                hash,
                trusted_comment,
            } => {
                put("file_digest", hex(hash).into());
                if let Some(c) = trusted_comment {
                    put("trusted_comment", c.as_str().into());
                }
            }
        }
        if let Some(file) = &item.file {
            put("file", file.as_str().into());
            put("file_checked", false.into());
        }
        put("who", who_json(who));
        put("peer", peer_json(peer));
        record
    }
}

/// Checks an item against the key it is for, before it is queued: that it
/// is a request endorse would make for this key, in the profile's format,
/// with the profile's fixed digest, description and URL when it has them.
fn check_item(facts: &Facts, item: &Item) -> Result<Checked, String> {
    let wanted = keys::format_of(&item.request);
    if wanted != facts.info.format {
        return Err(format!(
            "it asks for a {wanted} signature, but the key \"{}\" makes {} signatures",
            facts.info.name, facts.info.format
        ));
    }
    let described = Described(&facts.info);
    let checked = request::check::<RustCrypto>(&item.request.as_request(), item.scheme, &described)
        .map_err(|e| e.to_string())?;
    if let Checked::Authenticode {
        digest,
        description,
        url,
        ..
    } = &checked
    {
        if let Some(fixed) = facts.digest
            && *digest != fixed
        {
            return Err(format!(
                "the key \"{}\" signs only {fixed} digests, not {digest}",
                facts.info.name
            ));
        }
        for (setting, fixed, asked) in [
            ("description", &facts.description, description),
            ("url", &facts.url, url),
        ] {
            if let Some(fixed) = fixed
                && asked.as_ref() != Some(fixed)
            {
                return Err(format!(
                    "the key \"{}\" signs only with the {setting} {fixed:?}",
                    facts.info.name
                ));
            }
        }
    }
    Ok(checked)
}

/// A SHA-256 over the items' schemes and requests, so a repeat with the
/// same idempotency key can be told to be the same request.
fn fingerprint(slots: &[Slot]) -> String {
    let mut bytes = Vec::new();
    let mut field = |data: &[u8]| {
        bytes.extend_from_slice(&(data.len() as u64).to_be_bytes());
        bytes.extend_from_slice(data);
    };
    for slot in slots {
        field(slot.scheme.to_string().as_bytes());
        match &slot.request {
            Some(OwnedRequest::Authenticode {
                content,
                attributes,
            }) => {
                field(b"authenticode");
                field(content);
                field(attributes);
            }
            Some(OwnedRequest::MinisignHash { hash }) => {
                field(b"minisign-hash");
                field(hash);
            }
            Some(OwnedRequest::MinisignGlobal {
                hash,
                signature,
                trusted_comment,
            }) => {
                field(b"minisign-global");
                field(hash);
                field(signature);
                field(trusted_comment.as_bytes());
            }
            None => field(b""),
        }
    }
    hex(RustCrypto::digest(endorse_core::DigestAlgorithm::Sha256, &bytes).as_bytes())
}

/// A key as [`request::check`] sees it: its type and public key. It never
/// signs.
struct Described<'a>(&'a KeyInfo);

impl KeySource for Described<'_> {
    fn public_key(&self) -> &[u8] {
        &self.0.public_key
    }

    fn key_algorithm(&self) -> KeyAlgorithm {
        self.0.algorithm
    }

    fn certificates(&self) -> &[Certificate] {
        &[]
    }

    fn sign(&self, _: Scheme, _: &[u8]) -> Result<Vec<u8>, endorse_core::Error> {
        Err(endorse_core::Error::Provider(
            "a request is only checked here; the key's workers sign it".into(),
        ))
    }
}

/// The first 64 characters of `text`, a caller's own, to echo back in an
/// answer or put in a log line, as [`endorse_core::oidc`] cuts the token
/// header's values.
pub(crate) fn short(text: &str) -> String {
    text.chars().take(64).collect()
}

/// Whose a ticket is: the whole caller, so two workloads whose tokens share
/// a subject, as GitHub's often do, don't share their tickets.
fn owner_of(who: &Principal) -> Owner {
    let mut workloads = who.workloads.clone();
    workloads.sort();
    workloads.dedup();
    (who.issuer.clone(), who.subject.clone(), workloads)
}

fn not_found() -> Refusal {
    Refusal::new(RefusalKind::NotFound, "there's no such ticket")
}

/// A ticket ID: 16 random bytes in hex.
fn new_id() -> Result<String, getrandom::Error> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)?;
    Ok(hex(&bytes))
}

fn who_json(who: &Principal) -> Value {
    let mut out = Map::new();
    out.insert("workloads".into(), who.workloads.clone().into());
    out.insert("issuer".into(), who.issuer.as_str().into());
    out.insert("sub".into(), who.subject.as_str().into());
    if !who.claims.is_empty() {
        let claims: Map<String, Value> = who
            .claims
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().into()))
            .collect();
        out.insert("claims".into(), claims.into());
    }
    Value::Object(out)
}

fn peer_json(peer: &Peer) -> Value {
    let mut out = Map::new();
    out.insert("address".into(), peer.address.to_string().into());
    if let Some(forwarded) = peer.forwarded_for {
        // The proxy's word, not something the server saw.
        out.insert(
            "client_address_by_proxy".into(),
            forwarded.to_string().into(),
        );
    }
    Value::Object(out)
}
