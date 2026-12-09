//! Who is asking: a bearer token checked against the issuer it names, and
//! the workloads whose claims it matches.

use std::collections::BTreeMap;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use endorse_core::oidc::{self, Claims, Issuer};
use endorse_core::web::Web;
use endorse_keys::redact;
use serde_json::Value;

use crate::config::Settings;
use crate::{Refusal, RefusalKind};

/// How long after trying to fetch an issuer's keys, whether that worked or
/// not, the server may try again. A token can name any key ID, so without a
/// limit anyone could make the server fetch on every request.
const REFETCH_SECS: u64 = 60;
/// How old an issuer's keys may be before the next token checked with them
/// fetches them again; if that fails, they're used as they are.
const MAX_AGE_SECS: u64 = 60 * 60;
/// How old an issuer's keys may be before they're no longer used at all.
const MAX_STALE_SECS: u64 = 24 * 60 * 60;

/// What a caller is told when the issuer's keys can't be had; what went
/// wrong is in the log.
const UNAVAILABLE: &str = "the server can't check tokens from this issuer right now";

/// Claims kept for the audit log, when a token has them.
const LOGGED_CLAIMS: &[&str] = &[
    "repository",
    "repository_id",
    "repository_owner_id",
    "ref",
    "sha",
    "run_id",
    "run_attempt",
    "workflow_ref",
    "job_workflow_ref",
    "environment",
    "actor",
];

/// A caller whose token was accepted. It never holds the token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub(crate) workloads: Vec<String>,
    pub(crate) issuer: String,
    pub(crate) subject: String,
    pub(crate) expires_at: u64,
    pub(crate) claims: BTreeMap<String, String>,
}

impl Principal {
    /// The workloads the token matched, in name order; never empty.
    pub fn workloads(&self) -> &[String] {
        &self.workloads
    }

    /// The name of the issuer, as the configuration gives it.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The token's `sub`.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// When the token ends, in seconds since 1970.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// The claims the audit log records, as text.
    pub fn claims(&self) -> &BTreeMap<String, String> {
        &self.claims
    }
}

/// An issuer, and its keys once fetched.
struct Entry {
    url: String,
    /// Never held across a fetch, so a slow issuer holds up only the
    /// callers that need what it fetches.
    cached: Mutex<Cached>,
}

#[derive(Default)]
struct Cached {
    issuer: Option<Arc<Issuer>>,
    /// When its keys were last fetched, in seconds since 1970.
    fetched_at: u64,
    /// When a fetch was last tried, whatever came of it.
    tried_at: Option<u64>,
    /// Why the last fetch failed; `None` once one works.
    failed: Option<String>,
    /// The fetch under way, which callers that need it wait for.
    fetching: Option<Arc<Fetch>>,
}

/// A fetch of an issuer's keys, whose one result its callers share.
#[derive(Default)]
struct Fetch {
    result: Mutex<Option<Result<Arc<Issuer>, String>>>,
    done: Condvar,
}

impl Fetch {
    fn wait(&self) -> Result<Arc<Issuer>, String> {
        let mut result = lock(&self.result);
        loop {
            if let Some(result) = &*result {
                return result.clone();
            }
            result = self.done.wait(result).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// Ends a fetch when dropped, failed if it didn't finish, so that a fetch
/// that panics never leaves its callers waiting.
struct Fetching<'a> {
    entry: &'a Entry,
    fetch: Arc<Fetch>,
    now: u64,
    result: Option<Result<Arc<Issuer>, String>>,
}

impl Drop for Fetching<'_> {
    fn drop(&mut self) {
        let result = self
            .result
            .take()
            .unwrap_or_else(|| Err("fetching the keys stopped unexpectedly".into()));
        let mut cached = lock(&self.entry.cached);
        match &result {
            Ok(issuer) => {
                cached.issuer = Some(issuer.clone());
                cached.fetched_at = self.now;
                cached.failed = None;
            }
            Err(e) => cached.failed = Some(e.clone()),
        }
        cached.fetching = None;
        drop(cached);
        *lock(&self.fetch.result) = Some(result);
        self.fetch.done.notify_all();
    }
}

/// What a caller does about an issuer's keys.
enum Plan {
    /// Checks the token with these.
    Use(Arc<Issuer>),
    /// Fetches them itself, then checks with what it got, or with these
    /// keys it holds already if the fetch fails.
    Fetch(Arc<Fetch>, Option<Arc<Issuer>>),
    /// Waits for the fetch under way.
    Wait(Arc<Fetch>),
    /// Is told the issuer is unavailable, for this reason.
    Unavailable(String),
}

/// The configured issuers, each with its keys once fetched.
pub(crate) struct Issuers {
    // One lock per issuer, so a slow fetch holds up only its own tokens.
    by_name: BTreeMap<String, Entry>,
}

impl Issuers {
    pub fn new(settings: &Settings) -> Self {
        Self {
            by_name: settings
                .issuers
                .iter()
                .map(|(name, url)| {
                    (
                        name.clone(),
                        Entry {
                            url: url.clone(),
                            cached: Mutex::new(Cached::default()),
                        },
                    )
                })
                .collect(),
        }
    }

    /// Checks `token` and says whose it is; or why not, with the reason
    /// for the audit log, which holds nothing taken from the token.
    pub fn authenticate(
        &self,
        settings: &Settings,
        web: &(dyn Web + Send + Sync),
        token: &str,
        now: u64,
    ) -> Result<Principal, (Refusal, String)> {
        let refused = |message: &str| {
            (
                Refusal::new(RefusalKind::Unauthenticated, message),
                message.to_string(),
            )
        };
        let iss = oidc::issuer_of(token)
            .ok_or_else(|| refused("the bearer token isn't an ID token that names its issuer"))?;
        let (name, entry) = self
            .by_name
            .iter()
            .find(|(_, e)| e.url == iss)
            .ok_or_else(|| refused("the token's issuer isn't one this server trusts"))?;

        // The caller is told only that the issuer can't be had now; the log
        // line says why.
        let unavailable = |reason: &str| {
            (
                Refusal::new(RefusalKind::Unavailable, UNAVAILABLE),
                format!("can't get the keys of the issuer \"{name}\": {reason}"),
            )
        };
        let kid = oidc::key_id(token);
        let issuer = match plan(entry, kid.as_deref(), now) {
            Plan::Use(issuer) => issuer,
            Plan::Wait(fetch) => fetch.wait().map_err(|e| unavailable(&e))?,
            Plan::Fetch(fetch, held) => {
                let mut fetching = Fetching {
                    entry,
                    fetch,
                    now,
                    result: None,
                };
                // The network's error may quote a value filled in from the
                // environment; it alone is hidden, for every caller of the
                // fetch and the log line alike.
                let result = Issuer::fetch(&web, &entry.url)
                    .map(Arc::new)
                    .map_err(|e| redact::text(&e.to_string()));
                fetching.result = Some(result.clone());
                drop(fetching);
                match (result, held) {
                    (Ok(issuer), _) | (Err(_), Some(issuer)) => issuer,
                    (Err(e), None) => return Err(unavailable(&e)),
                }
            }
            Plan::Unavailable(reason) => return Err(unavailable(&reason)),
        };

        let claims = issuer.verify(token, &settings.url, now).map_err(|e| {
            // The message may quote the key ID or algorithm the token's
            // header names; the log keeps none of the token.
            let message = e.to_string();
            let logged = unquoted(&message);
            (refused(&message).0, logged)
        })?;
        let subject = claims
            .subject()
            .ok_or_else(|| refused("the token has no subject (sub)"))?
            .to_string();
        let workloads: Vec<String> = settings
            .workloads
            .iter()
            .filter(|(_, w)| &w.issuer == name)
            .filter(|(_, w)| {
                w.claims.iter().all(|(claim, pattern)| {
                    claim_text(&claims, claim).is_some_and(|value| matches(pattern, &value))
                })
            })
            .map(|(workload, _)| workload.clone())
            .collect();
        if workloads.is_empty() {
            return Err(refused(&format!(
                "the token from the issuer \"{name}\" matches no workload this server knows"
            )));
        }
        Ok(Principal {
            workloads,
            issuer: name.clone(),
            subject,
            expires_at: claims.expires_at(),
            claims: LOGGED_CLAIMS
                .iter()
                .filter_map(|c| Some((c.to_string(), claim_text(&claims, c)?)))
                .collect(),
        })
    }
}

/// What a caller whose token names key `kid` does about `entry`'s keys at
/// `now`: uses those held when they have the key and are fresh, or when no
/// fetch may start; else fetches, or waits for the fetch under way. One
/// whose key is held never waits.
fn plan(entry: &Entry, kid: Option<&str>, now: u64) -> Plan {
    let mut cached = lock(&entry.cached);
    let held = cached
        .issuer
        .clone()
        .filter(|_| now < cached.fetched_at.saturating_add(MAX_STALE_SECS));
    let fresh = now < cached.fetched_at.saturating_add(MAX_AGE_SECS);
    let may_try = cached
        .tried_at
        .is_none_or(|at| now >= at.saturating_add(REFETCH_SECS));
    match held {
        Some(issuer) if kid.is_none_or(|kid| issuer.has_key(kid)) => {
            if fresh || !may_try || cached.fetching.is_some() {
                return Plan::Use(issuer);
            }
            Plan::Fetch(start(&mut cached, now), Some(issuer))
        }
        held => {
            if let Some(fetch) = &cached.fetching {
                return Plan::Wait(fetch.clone());
            }
            if !may_try {
                if let Some(reason) = &cached.failed {
                    return Plan::Unavailable(format!(
                        "{reason}; not tried again until {REFETCH_SECS} seconds after the last try"
                    ));
                }
                // Fetched less than a minute ago: the key isn't the
                // issuer's, and checking the token says so.
                if let Some(issuer) = held {
                    return Plan::Use(issuer);
                }
            }
            Plan::Fetch(start(&mut cached, now), None)
        }
    }
}

/// Marks a fetch begun at `now`, for others to wait for.
fn start(cached: &mut Cached, now: u64) -> Arc<Fetch> {
    let fetch = Arc::new(Fetch::default());
    cached.fetching = Some(fetch.clone());
    cached.tried_at = Some(now);
    fetch
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// `text` with whatever is between double quotes left out. A quoted value
/// is written as Rust's `{:?}` writes it, so `\"` inside doesn't end it.
fn unquoted(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        out.push(c);
        if c == '"' {
            out.push_str("…\"");
            while let Some(c) = chars.next() {
                match c {
                    '\\' => {
                        chars.next();
                    }
                    '"' => break,
                    _ => {}
                }
            }
        }
    }
    out
}

/// A claim that is a string, or a number as its text.
fn claim_text(claims: &Claims, name: &str) -> Option<String> {
    match claims.get(name)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Whether `value` matches `pattern`, in which `*` stands for any run of
/// characters, none included, and everything else is itself.
pub(crate) fn matches(pattern: &str, value: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let value: Vec<char> = value.chars().collect();
    let (mut p, mut v) = (0, 0);
    // The last `*` seen, and where in `value` it was last tried up to.
    let mut star: Option<(usize, usize)> = None;
    while v < value.len() {
        if p < pattern.len() && pattern[p] == '*' {
            star = Some((p, v));
            p += 1;
        } else if p < pattern.len() && pattern[p] == value[v] {
            p += 1;
            v += 1;
        } else if let Some((sp, sv)) = star {
            // Let the `*` take one more character and try again.
            p = sp + 1;
            v = sv + 1;
            star = Some((sp, sv + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
}
