//! Who is asking: a bearer token checked against the issuer it names, and
//! the workloads whose claims it matches.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use endorse_core::oidc::{self, Claims, Issuer};
use endorse_core::web::Web;
use endorse_keys::redact;
use serde_json::Value;

use crate::config::Settings;
use crate::{Refusal, RefusalKind};

/// How long after fetching an issuer's keys a token naming a key it doesn't
/// have makes the server fetch them again. A token can name any key ID, so
/// without a limit anyone could make the server fetch on every request.
const REFETCH_SECS: u64 = 60;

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
    cached: Mutex<Cached>,
}

struct Cached {
    issuer: Option<Arc<Issuer>>,
    /// When its keys were last fetched, in seconds since 1970.
    fetched_at: u64,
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
                            cached: Mutex::new(Cached {
                                issuer: None,
                                fetched_at: 0,
                            }),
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

        let issuer = {
            let mut cached = entry.cached.lock().unwrap_or_else(|e| e.into_inner());
            let refetch = match &cached.issuer {
                None => true,
                Some(issuer) => {
                    oidc::key_id(token).is_some_and(|kid| !issuer.has_key(&kid))
                        && now >= cached.fetched_at.saturating_add(REFETCH_SECS)
                }
            };
            if refetch {
                let fetched = Issuer::fetch(&web, &entry.url).map_err(|e| {
                    // The network's error may quote a value filled in from
                    // the environment; it alone is hidden, for the answer
                    // and the log line alike.
                    let message = format!(
                        "can't get the keys of the issuer \"{name}\": {}",
                        redact::text(&e.to_string())
                    );
                    (Refusal::new(RefusalKind::Unavailable, &message), message)
                })?;
                cached.issuer = Some(Arc::new(fetched));
                cached.fetched_at = now;
            }
            cached.issuer.clone().expect("fetched above")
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
