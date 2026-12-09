//! Signing through an endorse-server: the key stays on the server's
//! machine, and this side sends it what each signature is made from.
//!
//! 1. `GET /v1/keys` lists the keys the caller may use; the named one's
//!    type, public key and certificates are kept.
//! 2. Signatures go in a `POST /v1/keys/{name}/signatures`, each item the
//!    request itself ([`crate::request::Request`]), which the server
//!    rebuilds and compares before it signs, never bare bytes. The server
//!    answers with the signatures, or with a ticket to check back on.
//!    Signatures asked for together, from several threads, go as one list
//!    of up to 64: the first waits a moment ([`GATHER_WAIT`]) for the
//!    others, sends them, and hands each caller its own result, checked by
//!    itself. Those asked for while a list is in flight form the next.
//!
//! Before a signature is used, the proof that comes with it is checked: the
//! server's audit log line for it, which must name the key asked for and
//! the digest of the file the request signs, the line's place in the log's
//! Merkle tree, and the checkpoint the tree's root is signed in
//! ([`crate::tlog`]), with every key the profile's `log_key` pins when it
//! has any.
//!
//! [`RemoteLog`] asks about the log itself, with no key needed: its keys and
//! latest checkpoint (`GET /v1/log`), and the proof that it still starts
//! with the lines a checkpoint kept from earlier covers
//! (`GET /v1/log/consistency?from=N`).
//!
//! The caller proves who it is with a bearer token: one it was given, or
//! GitHub Actions' ID token made out to the server's URL, which only that
//! server can use. Tokens and the configured header values are credentials:
//! no error from here quotes one. Text the server writes (its messages, its
//! keys' names) reaches the person only through [`one_line`], so a server,
//! or anything answering in its place, can't act on their terminal or
//! start a line of its own. HTTP goes through
//! [`Web`](crate::web::Web), which the caller provides; every request goes
//! to the server, or for GitHub's token to the runner's ID token URL.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use der::Decode;
use serde_json::{Map, Value, json};
use x509_cert::Certificate;
use zeroize::Zeroizing;

use crate::mark::written;
use crate::request::Request as SignRequest;
use crate::tlog::{self, Checkpoint, Hash, Verifier};
use crate::web::{Method, Request, Response, Web, percent_encode};
use crate::{DigestAlgorithm, Error, KeyAlgorithm, KeySource, Scheme, one_line};

/// How long one signature may take, ticket and all, before it is withdrawn.
const LIMIT_SECS: u64 = 30 * 60;
/// How long the first of the signatures asked for together waits for the
/// others before they go as one list.
pub const GATHER_WAIT: Duration = Duration::from_millis(5);
/// The most items the server takes in one request.
const MAX_ITEMS: usize = 64;
/// GitHub's ID tokens last minutes; one older than this is fetched again.
const TOKEN_AGE_SECS: u64 = 60;
/// Tries again after `503 Service Unavailable`, with the same request.
const MAX_UNAVAILABLE: usize = 5;
/// The wait before checking a ticket again when the server doesn't say.
const DEFAULT_WAIT_SECS: u64 = 2;
/// The shortest and longest wait taken from the server.
const MIN_WAIT_SECS: u64 = 1;
const MAX_WAIT_SECS: u64 = 30;
/// The most of a server's message an error quotes.
const MAX_MESSAGE: usize = 500;
/// The most hashes an inclusion proof may hold: one per level of a tree of
/// up to 2^64 lines.
const MAX_PROOF: usize = 64;

/// The signing schemes by their names on the wire.
const SCHEMES: [(&str, Scheme); 7] = [
    (
        "rsa-pkcs1-sha256",
        Scheme::RsaPkcs1v15(DigestAlgorithm::Sha256),
    ),
    (
        "rsa-pkcs1-sha384",
        Scheme::RsaPkcs1v15(DigestAlgorithm::Sha384),
    ),
    (
        "rsa-pkcs1-sha512",
        Scheme::RsaPkcs1v15(DigestAlgorithm::Sha512),
    ),
    ("ecdsa-sha256", Scheme::Ecdsa(DigestAlgorithm::Sha256)),
    ("ecdsa-sha384", Scheme::Ecdsa(DigestAlgorithm::Sha384)),
    ("ecdsa-sha512", Scheme::Ecdsa(DigestAlgorithm::Sha512)),
    ("ed25519", Scheme::Ed25519),
];

/// The key types by their names on the wire.
const ALGORITHMS: [(&str, KeyAlgorithm); 4] = [
    ("rsa", KeyAlgorithm::Rsa),
    ("ec-p256", KeyAlgorithm::EcP256),
    ("ec-p384", KeyAlgorithm::EcP384),
    ("ed25519", KeyAlgorithm::Ed25519),
];

pub struct RemoteOptions {
    /// The server's URL, such as `https://sign.example.com`.
    pub server: String,
    /// The key's name on the server.
    pub key: String,
    pub token: TokenSource,
    /// Sent with every request to the server, for a proxy in front of it.
    pub headers: Vec<(String, Zeroizing<String>)>,
    /// The server's audit log keys, all with the log's name; empty when the
    /// profile pins none. With them, every signature must come with a proof
    /// that it is in the log, under a checkpoint signed by every one.
    pub log_keys: Vec<Verifier>,
    /// How long the first of the signatures asked for together waits for
    /// the others; [`GATHER_WAIT`] unless a test needs longer.
    pub gather_wait: Duration,
}

/// Where the bearer token comes from.
pub enum TokenSource {
    /// A token given to endorse, used as it is.
    Fixed(Zeroizing<String>),
    /// GitHub Actions' ID token, made out to the server's URL. The request
    /// URL and token are the runner's `ACTIONS_ID_TOKEN_REQUEST_URL` and
    /// `ACTIONS_ID_TOKEN_REQUEST_TOKEN`.
    GitHubActions {
        request_url: String,
        request_token: Zeroizing<String>,
    },
}

/// GitHub's token, and when it was fetched (seconds since 1970).
struct Held {
    token: Zeroizing<String>,
    fetched_at: u64,
}

/// What every request to a signing server takes, whatever it asks: the
/// token, the configured headers, trying again, and errors that quote no
/// secret.
struct Client<W> {
    web: W,
    /// Without a slash at the end.
    server: String,
    source: TokenSource,
    held: Mutex<Option<Held>>,
    headers: Vec<(String, Zeroizing<String>)>,
    sleep: fn(Duration),
    now: fn() -> u64,
}

/// A key on a signing server, listed and ready to sign.
pub struct RemoteKey<W> {
    client: Client<W>,
    key: String,
    algorithm: KeyAlgorithm,
    public: Vec<u8>,
    chain: Vec<Certificate>,
    log_keys: Vec<Verifier>,
    /// The checkpoint, with its size, of the largest log a signature was
    /// proved to be in.
    checkpoint: Mutex<Option<(u64, String)>>,
    gather_wait: Duration,
    /// The signatures asked for and not yet sent.
    gathering: Mutex<Gathering>,
    /// What the gatherer's moment is waited on; nothing cuts it short.
    moment: Condvar,
}

impl<W: Web> RemoteKey<W> {
    /// Finds the key among those the server lets the caller use.
    pub fn open(web: W, options: &RemoteOptions) -> Result<Self, Error> {
        Self::open_with(web, options, std::thread::sleep, now)
    }

    /// As [`open`](Self::open), waiting with `sleep` and telling the time
    /// (seconds since 1970) with `now`.
    pub fn open_with(
        web: W,
        options: &RemoteOptions,
        sleep: fn(Duration),
        now: fn() -> u64,
    ) -> Result<Self, Error> {
        let mut key = Self {
            client: Client::new(web, options, sleep, now)?,
            key: options.key.clone(),
            algorithm: KeyAlgorithm::Rsa,
            public: Vec::new(),
            chain: Vec::new(),
            log_keys: options.log_keys.clone(),
            checkpoint: Mutex::new(None),
            gather_wait: options.gather_wait,
            gathering: Mutex::new(Gathering::default()),
            moment: Condvar::new(),
        };
        key.find_key()?;
        Ok(key)
    }

    /// Reads the key's type, public key and certificates from the list of
    /// keys the server lets the caller use.
    fn find_key(&mut self) -> Result<(), Error> {
        let client = &self.client;
        let url = format!("{}/v1/keys", client.server);
        let response = client.call(Method::Get, &url, None, None)?;
        let reply = client.expect(&response, 200)?;
        let keys = reply
            .get("keys")
            .and_then(Value::as_array)
            .ok_or_else(|| client.unexpected("its list of keys"))?;
        let names: Vec<String> = keys
            .iter()
            .filter_map(|k| k.get("name").and_then(Value::as_str))
            .map(|name| written(&one_line(name)))
            .collect();
        let Some(entry) = keys
            .iter()
            .find(|k| k.get("name").and_then(Value::as_str) == Some(self.key.as_str()))
        else {
            let usable = if names.is_empty() {
                "it lets you use none".to_string()
            } else {
                format!("the server lets you use: {}", names.join(", "))
            };
            return Err(Error::Provider(format!(
                "the signing server at {} has no key \"{}\" for you; {usable}",
                client.server, self.key
            )));
        };
        let bad = || client.unexpected(&format!("the key \"{}\"", self.key));
        let algorithm = entry
            .get("algorithm")
            .and_then(Value::as_str)
            .and_then(|name| ALGORITHMS.iter().find(|(n, _)| *n == name))
            .map(|(_, a)| *a)
            .ok_or_else(|| {
                Error::Provider(format!(
                    "the signing server's key \"{}\" is of a type this version of endorse can't \
                     use",
                    self.key
                ))
            })?;
        let public = entry
            .get("public_key")
            .and_then(Value::as_str)
            .and_then(|b| Base64::decode_vec(b).ok())
            .filter(|spki| KeyAlgorithm::of_spki(spki) == Some(algorithm))
            .ok_or_else(bad)?;
        let chain = entry
            .get("certificates")
            .and_then(Value::as_array)
            .ok_or_else(bad)?
            .iter()
            .map(|der| {
                der.as_str()
                    .and_then(|b| Base64::decode_vec(b).ok())
                    .and_then(|der| Certificate::from_der(&der).ok())
                    .ok_or_else(bad)
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.algorithm = algorithm;
        self.public = public;
        self.chain = chain;
        Ok(())
    }
}

impl<W: Web> Client<W> {
    fn new(
        web: W,
        options: &RemoteOptions,
        sleep: fn(Duration),
        now: fn() -> u64,
    ) -> Result<Self, Error> {
        let server = options
            .server
            .strip_suffix('/')
            .unwrap_or(&options.server)
            .to_string();
        let source = match &options.token {
            TokenSource::Fixed(token) => {
                if token.is_empty() {
                    return Err(Error::Provider(format!(
                        "the token for the signing server at {server} is empty"
                    )));
                }
                TokenSource::Fixed(token.clone())
            }
            TokenSource::GitHubActions {
                request_url,
                request_token,
            } => TokenSource::GitHubActions {
                request_url: request_url.clone(),
                request_token: request_token.clone(),
            },
        };
        Ok(Self {
            web,
            server,
            source,
            held: Mutex::new(None),
            headers: options.headers.clone(),
            sleep,
            now,
        })
    }

    fn held(&self) -> MutexGuard<'_, Option<Held>> {
        // A panic while holding the lock leaves the token as it was.
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The token to present; for GitHub's, a fresh one when `fresh` or
    /// when the one held is more than a minute old.
    fn token(&self, fresh: bool) -> Result<Zeroizing<String>, Error> {
        let (request_url, request_token) = match &self.source {
            TokenSource::Fixed(token) => return Ok(token.clone()),
            TokenSource::GitHubActions {
                request_url,
                request_token,
            } => (request_url, request_token),
        };
        let now = (self.now)();
        let mut held = self.held();
        if let Some(h) = held.as_ref()
            && !fresh
            && now.saturating_sub(h.fetched_at) <= TOKEN_AGE_SECS
        {
            return Ok(h.token.clone());
        }
        let token =
            crate::oidc::github_actions_token(&self.web, request_url, request_token, &self.server)?;
        *held = Some(Held {
            token: token.clone(),
            fetched_at: now,
        });
        Ok(token)
    }

    /// Sends a request to the server. A `401` gets one more try with a
    /// fresh GitHub token, and a `503` that says when to come back up to
    /// [`MAX_UNAVAILABLE`] more; each with the same idempotency key, so the
    /// server signs nothing twice.
    fn call(
        &self,
        method: Method,
        url: &str,
        body: Option<&[u8]>,
        idempotency_key: Option<&str>,
    ) -> Result<Response, Error> {
        let mut token = self.token(false)?;
        let mut refreshed = false;
        let mut unavailable = 0;
        loop {
            let request = self.request(method, url, &token, body, idempotency_key);
            let response = self.web.send(&request).map_err(|e| {
                Error::Provider(one_line(&self.hide_secrets(&format!(
                    "can't reach the signing server at {}: {e}",
                    self.server
                ))))
            })?;
            match response.status {
                401 if !refreshed && matches!(self.source, TokenSource::GitHubActions { .. }) => {
                    refreshed = true;
                    token = self.token(true)?;
                }
                503 if unavailable < MAX_UNAVAILABLE => match seconds(&response) {
                    Some(secs) => {
                        unavailable += 1;
                        (self.sleep)(Duration::from_secs(secs));
                    }
                    None => return Ok(response),
                },
                _ => return Ok(response),
            }
        }
    }

    fn request(
        &self,
        method: Method,
        url: &str,
        token: &str,
        body: Option<&[u8]>,
        idempotency_key: Option<&str>,
    ) -> Request {
        let mut headers: Vec<(Cow<'static, str>, Zeroizing<String>)> = self
            .headers
            .iter()
            .map(|(name, value)| (Cow::Owned(name.clone()), value.clone()))
            .collect();
        headers.push((
            "Authorization".into(),
            Zeroizing::new(format!("Bearer {token}")),
        ));
        headers.push(("Accept".into(), Zeroizing::new("application/json".into())));
        if body.is_some() {
            headers.push((
                "Content-Type".into(),
                Zeroizing::new("application/json".into()),
            ));
        }
        if let Some(key) = idempotency_key {
            headers.push(("Idempotency-Key".into(), Zeroizing::new(key.to_string())));
        }
        Request {
            method,
            url: Zeroizing::new(url.to_string()),
            headers,
            body: Zeroizing::new(body.map(<[u8]>::to_vec).unwrap_or_default()),
        }
    }

    /// The server's JSON reply when its status is `ok`; else the server's
    /// error. Anything that isn't the server's own JSON (a proxy's page, a
    /// redirect) is never quoted.
    fn expect(&self, response: &Response, ok: u16) -> Result<Map<String, Value>, Error> {
        let not_ours = || {
            Error::Provider(format!(
                "the signing server at {} answered HTTP {} with something that isn't its own \
                 reply; a proxy in front of it may have refused the request",
                self.server, response.status
            ))
        };
        let json = response.header("Content-Type").is_some_and(|t| {
            t.trim()
                .to_ascii_lowercase()
                .starts_with("application/json")
        });
        let reply = match serde_json::from_slice(&response.body) {
            Ok(Value::Object(reply)) if json => reply,
            _ => return Err(not_ours()),
        };
        if response.status == ok {
            return Ok(reply);
        }
        match reply.get("error").and_then(Value::as_str) {
            Some(message) => Err(self.server_error(message)),
            None => Err(not_ours()),
        }
    }

    /// An error with the server's own message, on one line and with
    /// nothing in it that could act on a terminal.
    fn server_error(&self, message: &str) -> Error {
        let message: String = message.chars().take(MAX_MESSAGE).collect();
        Error::Provider(format!(
            "the signing server: {}",
            written(&one_line(&self.hide_secrets(&message)))
        ))
    }

    fn unexpected(&self, what: &str) -> Error {
        Error::Provider(format!(
            "the signing server at {} answered, but {what} isn't what endorse expects",
            self.server
        ))
    }

    /// `text` with the token and the configured header values taken out,
    /// should a server or a proxy have repeated one.
    fn hide_secrets(&self, text: &str) -> String {
        let mut secrets: Vec<Zeroizing<String>> =
            self.headers.iter().map(|(_, v)| v.clone()).collect();
        match &self.source {
            TokenSource::Fixed(token) => secrets.push(token.clone()),
            TokenSource::GitHubActions { request_token, .. } => {
                secrets.push(request_token.clone());
                if let Some(h) = self.held().as_ref() {
                    secrets.push(h.token.clone());
                }
            }
        }
        secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        let mut out = text.to_string();
        // Shorter values would mangle the message more than they hide.
        for secret in secrets.iter().filter(|s| s.chars().count() >= 4) {
            out = out.replace(secret.as_str(), "[hidden]");
        }
        out
    }

    /// `error` with any secret taken out of its message.
    fn hide_error(&self, error: Error) -> Error {
        match error {
            Error::Provider(message) => Error::Provider(self.hide_secrets(&message)),
            other => other,
        }
    }
}

impl<W: Web> RemoteKey<W> {
    /// Each item's signature in a finished ticket of the items `sent`, in
    /// order; an error for all of them when the ticket holds another
    /// number of items.
    fn signatures(
        &self,
        reply: &Map<String, Value>,
        sent: &[Arc<Call>],
    ) -> Result<Vec<Result<Vec<u8>, Error>>, Error> {
        match reply.get("items").and_then(Value::as_array) {
            Some(items) if items.len() == sent.len() => Ok(items
                .iter()
                .zip(sent)
                .map(|(item, call)| self.signature(item, call))
                .collect()),
            _ => Err(self.client.unexpected("its finished ticket")),
        }
    }

    /// The signature in one item of a finished ticket, the answer to `call`.
    fn signature(&self, item: &Value, call: &Call) -> Result<Vec<u8>, Error> {
        let client = &self.client;
        match item.get("state").and_then(Value::as_str) {
            Some("done") => {
                let signature = item
                    .get("signature")
                    .and_then(Value::as_str)
                    .and_then(|b| Base64::decode_vec(b).ok())
                    .ok_or_else(|| client.unexpected("the signature"))?;
                self.check_recorded(item, &signature, call.file_digest.as_deref())?;
                Ok(signature)
            }
            Some("failed") => Err(client.server_error(
                item.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("signing failed"),
            )),
            _ => Err(client.unexpected("its finished ticket")),
        }
    }

    /// Checks the proof in a done item's `log` that `signature` was written
    /// to the server's audit log: its line records this signature, made
    /// with the key asked for over the file whose digest (in hex) is
    /// `file_digest`, and the line is in the tree whose root the checkpoint
    /// signs. Then keeps the checkpoint, if it covers more of the log than
    /// the one held. With `log_key`, the checkpoint must be signed by every
    /// key it pins. With none, the checkpoint's signatures can't be
    /// checked, and an item with no proof is taken as servers before the
    /// log had proofs sent it.
    fn check_recorded(
        &self,
        item: &Value,
        signature: &[u8],
        file_digest: Option<&str>,
    ) -> Result<(), Error> {
        let not_proved = |why: &str| {
            Error::Provider(self.client.hide_secrets(&format!(
                "the signing server's answer doesn't prove the signature was recorded in its \
                 audit log: {why}"
            )))
        };
        let Some(log) = item.get("log") else {
            return if self.log_keys.is_empty() {
                Ok(())
            } else {
                Err(not_proved(
                    "the server gave no proof, and the profile's `log_key` asks for one",
                ))
            };
        };
        let field = |name: &str| {
            log.get(name)
                .ok_or_else(|| not_proved(&format!("it has no `{name}`")))
        };
        let index = field("index")?
            .as_u64()
            .ok_or_else(|| not_proved("`index` isn't a whole number"))?;
        let size = field("size")?
            .as_u64()
            .ok_or_else(|| not_proved("`size` isn't a whole number"))?;
        let line = field("line")?
            .as_str()
            .ok_or_else(|| not_proved("`line` isn't text"))?;
        let note = field("checkpoint")?
            .as_str()
            .ok_or_else(|| not_proved("`checkpoint` isn't text"))?;
        let proof = field("proof")?
            .as_array()
            .ok_or_else(|| not_proved("`proof` isn't a list"))?;
        let proof = hashes(proof).map_err(|e| not_proved(&e))?;

        let record = match serde_json::from_str(line) {
            Ok(Value::Object(record)) => record,
            _ => return Err(not_proved("its log line isn't a JSON object")),
        };
        if record.get("event").and_then(Value::as_str) != Some("signed") {
            return Err(not_proved("its log line doesn't record a signature"));
        }
        let logged = record
            .get("signature")
            .and_then(Value::as_str)
            .and_then(|b| Base64::decode_vec(b).ok());
        if logged.as_deref() != Some(signature) {
            return Err(not_proved("its log line records another signature"));
        }
        // A line that records this signature for another request would
        // prove nothing about this one.
        if record.get("key").and_then(Value::as_str) != Some(self.key.as_str()) {
            return Err(not_proved("its log line is for another key"));
        }
        let logged_digest = record.get("file_digest").and_then(Value::as_str);
        if !matches!(
            (logged_digest, file_digest),
            (Some(logged), Some(asked)) if logged.eq_ignore_ascii_case(asked)
        ) {
            return Err(not_proved(
                "its log line is for another file's digest than the one this request signs",
            ));
        }

        let text = if self.log_keys.is_empty() {
            tlog::split_note(note)
                .map_err(|e| not_proved(&format!("its checkpoint: {}", written(&e.to_string()))))?
                .0
        } else {
            tlog::open_note_by_all(note, &self.log_keys.iter().collect::<Vec<_>>())
                .map_err(|e| not_proved(&format!("its checkpoint: {}", written(&e.to_string()))))?
        };
        let checkpoint = Checkpoint::parse(text)
            .map_err(|e| not_proved(&format!("its checkpoint: {}", written(&e.to_string()))))?;
        if let Some(key) = self.log_keys.first()
            && checkpoint.origin != key.name()
        {
            return Err(not_proved(&format!(
                "its checkpoint is for the log {}, not {} as the profile's `log_key` says",
                written(&format!("{:?}", checkpoint.origin)),
                written(&format!("{:?}", key.name()))
            )));
        }
        if checkpoint.size != size {
            return Err(not_proved(&format!(
                "its checkpoint is for {} lines, but its proof for {size}",
                checkpoint.size
            )));
        }
        if !tlog::verify_inclusion(
            index,
            size,
            &tlog::leaf_hash(line.as_bytes()),
            &proof,
            &checkpoint.root,
        ) {
            return Err(not_proved(&format!(
                "its proof doesn't place its log line at line {} of the checkpoint's tree",
                index.saturating_add(1)
            )));
        }
        let mut held = self.checkpoint.lock().unwrap_or_else(|e| e.into_inner());
        if held.as_ref().is_none_or(|(held_size, _)| size > *held_size) {
            *held = Some((size, note.to_string()));
        }
        Ok(())
    }
}

impl<W: Web> KeySource for RemoteKey<W> {
    fn public_key(&self) -> &[u8] {
        &self.public
    }

    fn key_algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }

    fn certificates(&self) -> &[Certificate] {
        &self.chain
    }

    fn sign(&self, _: Scheme, _: &[u8]) -> Result<Vec<u8>, Error> {
        Err(Error::Provider(
            "the signing server signs only requests it can check, not bare bytes".into(),
        ))
    }

    fn sign_request(&self, scheme: Scheme, request: &SignRequest<'_>) -> Result<Vec<u8>, Error> {
        if !scheme.fits(self.algorithm) {
            return Err(scheme.unfit(self.algorithm));
        }
        let call = Arc::new(Call {
            item: item(scheme, request)?,
            file_digest: request.file_digest(scheme).ok().map(|d| hex(&d)),
            state: Mutex::new(CallState::Waiting),
            changed: Condvar::new(),
        });
        let lead = {
            let mut gathering = lock(&self.gathering);
            gathering.waiting.push_back(call.clone());
            !std::mem::replace(&mut gathering.gatherer, true)
        };
        if lead {
            self.gather(true);
        }
        loop {
            let mut state = lock(&call.state);
            while matches!(*state, CallState::Waiting) {
                state = call.changed.wait(state).unwrap_or_else(|e| e.into_inner());
            }
            match std::mem::replace(&mut *state, CallState::Waiting) {
                CallState::Done(result) => return result,
                // More than a list was waiting, and this call heads the
                // rest: it sends them now.
                CallState::Lead | CallState::Waiting => {
                    drop(state);
                    self.gather(false);
                }
            }
        }
    }

    fn log_checkpoint(&self) -> Option<String> {
        let held = self.checkpoint.lock().unwrap_or_else(|e| e.into_inner());
        held.as_ref().map(|(_, note)| note.clone())
    }

    /// `N signatures in M requests`, once it has sent any.
    fn usage(&self) -> Option<String> {
        let gathering = lock(&self.gathering);
        (gathering.requests > 0).then(|| {
            format!(
                "{} in {}",
                crate::counted(gathering.signatures, "signature"),
                crate::counted(gathering.requests, "request")
            )
        })
    }
}

/// One caller's item, waiting to be sent in a list, and then its result.
struct Call {
    item: Value,
    /// The digest of the file the request signs, in hex, which the log
    /// line that proves the signature must hold; `None` when the request's
    /// content can't be read for it, so no line can prove it.
    file_digest: Option<String>,
    state: Mutex<CallState>,
    changed: Condvar,
}

enum CallState {
    Waiting,
    /// This caller is to send the next list, without waiting.
    Lead,
    Done(Result<Vec<u8>, Error>),
}

impl Call {
    fn finish(&self, result: Result<Vec<u8>, Error>) {
        *lock(&self.state) = CallState::Done(result);
        self.changed.notify_all();
    }
}

/// The calls waiting to be sent, and whether one of them is gathering
/// the next list.
#[derive(Default)]
struct Gathering {
    waiting: VecDeque<Arc<Call>>,
    gatherer: bool,
    /// The signatures sent so far, and the requests they went in.
    signatures: usize,
    requests: usize,
}

/// The calls of a list in flight. Should the caller sending it panic,
/// each call not yet given its result gets an error rather than waiting
/// for ever.
struct InFlight(Vec<Arc<Call>>);

impl Drop for InFlight {
    fn drop(&mut self) {
        for call in &self.0 {
            let mut state = lock(&call.state);
            if !matches!(*state, CallState::Done(_)) {
                *state = CallState::Done(Err(Error::Provider(
                    "endorse stopped while it was sending this signature's request to the \
                     signing server"
                        .into(),
                )));
                drop(state);
                call.changed.notify_all();
            }
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl<W: Web> RemoteKey<W> {
    /// The signatures asked for that are waiting to be sent in a list.
    pub fn waiting(&self) -> usize {
        lock(&self.gathering).waiting.len()
    }

    /// Gathers the calls waiting, up to [`MAX_ITEMS`] in the order they
    /// came, after a moment's wait for more when `wait`; sends them as one
    /// list and gives each call its own result. Calls that arrive while the
    /// list is in flight form the next one.
    fn gather(&self, wait: bool) {
        let mut gathering = lock(&self.gathering);
        if wait {
            // A real wait, not the injected sleep: it is too short to count
            // as one of the waits a ticket makes.
            let deadline = Instant::now() + self.gather_wait;
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                gathering = self
                    .moment
                    .wait_timeout(gathering, left)
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
        }
        let count = gathering.waiting.len().min(MAX_ITEMS);
        let list = InFlight(gathering.waiting.drain(..count).collect());
        gathering.signatures += count;
        gathering.requests += 1;
        match gathering.waiting.front() {
            // The rest go next, at once; they have waited already.
            Some(next) => {
                *lock(&next.state) = CallState::Lead;
                next.changed.notify_all();
            }
            None => gathering.gatherer = false,
        }
        drop(gathering);
        match self.send_list(&list.0) {
            Ok(results) => {
                for (call, result) in list.0.iter().zip(results) {
                    call.finish(result);
                }
            }
            Err(error) => {
                for call in &list.0 {
                    call.finish(Err(error.copied()));
                }
            }
        }
    }

    /// Sends the items of `calls` as one request and follows its ticket
    /// until it finishes: each item's result, or the error that ended the
    /// request.
    fn send_list(&self, calls: &[Arc<Call>]) -> Result<Vec<Result<Vec<u8>, Error>>, Error> {
        let items: Vec<&Value> = calls.iter().map(|call| &call.item).collect();
        let body = json!({ "items": items }).to_string().into_bytes();
        let idempotency_key = idempotency_key()?;
        let client = &self.client;
        let mut name = String::new();
        percent_encode(&self.key, &mut name);
        let url = format!("{}/v1/keys/{name}/signatures", client.server);
        let started = (client.now)();
        let mut response = client.call(Method::Post, &url, Some(&body), Some(&idempotency_key))?;
        loop {
            if response.status == 200 {
                let reply = client.expect(&response, 200)?;
                return self.signatures(&reply, calls);
            }
            let reply = client.expect(&response, 202)?;
            let ticket = reply
                .get("ticket")
                .and_then(Value::as_str)
                .filter(|t| {
                    !t.is_empty()
                        && t.len() <= 128
                        && t.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                })
                .ok_or_else(|| client.unexpected("its ticket"))?;
            let ticket_url = format!("{}/v1/tickets/{ticket}", client.server);
            if (client.now)().saturating_sub(started) >= LIMIT_SECS {
                // What hasn't started is withdrawn; if that fails too, the
                // server lets the ticket lapse on its own.
                let _ = client.call(Method::Delete, &ticket_url, None, None);
                return Err(Error::Provider(format!(
                    "the signing server at {} didn't finish signing within {} minutes, so \
                     endorse withdrew the request (ticket {ticket}); try again later, or ask \
                     whoever runs the server",
                    client.server,
                    LIMIT_SECS / 60
                )));
            }
            (client.sleep)(check_back(&reply, &response));
            response = client.call(Method::Get, &ticket_url, None, None)?;
        }
    }
}

/// What a signing server says of its audit log now.
#[derive(Debug, Clone)]
pub struct LogState {
    /// The log's public keys, as the server gave them: Ed25519 first from
    /// an endorse-server.
    pub keys: Vec<Verifier>,
    /// Those of `keys` the profile's `log_key` doesn't pin: all of them
    /// when it pins none.
    pub unpinned: Vec<Verifier>,
    pub checkpoint: Checkpoint,
    /// The checkpoint as the signed note it came in.
    pub note: String,
    /// Whether the profile's `log_key` pins any of the server's keys.
    /// Without, the keys the server stated are all there is to go by.
    pub signature_checked: bool,
}

/// What became of the lines a saved checkpoint covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The log still starts with them, and may have more.
    Grown,
    /// The log has fewer lines than the saved checkpoint.
    Removed,
    /// The log's first lines aren't the ones the checkpoint was made over.
    Changed,
}

/// The log as a saved checkpoint finds it.
#[derive(Debug, Clone)]
pub struct LogCheck {
    pub saved: Checkpoint,
    /// The server's latest checkpoint.
    pub current: Checkpoint,
    /// `current` as the signed note it came in.
    pub current_note: String,
    /// Whether both checkpoints' signatures were checked with the profile's
    /// `log_key`.
    pub signatures_checked: bool,
    pub outcome: Outcome,
}

/// A signing server's audit log, asked about through the same token,
/// headers and tries again as a [`RemoteKey`]; no key need be granted.
pub struct RemoteLog<W> {
    client: Client<W>,
    log_keys: Vec<Verifier>,
}

impl<W: Web> RemoteLog<W> {
    /// Asks nothing yet; `options.key` isn't used.
    pub fn open(web: W, options: &RemoteOptions) -> Result<Self, Error> {
        Self::open_with(web, options, std::thread::sleep, now)
    }

    /// As [`open`](Self::open), waiting with `sleep` and telling the time
    /// (seconds since 1970) with `now`.
    pub fn open_with(
        web: W,
        options: &RemoteOptions,
        sleep: fn(Duration),
        now: fn() -> u64,
    ) -> Result<Self, Error> {
        Ok(Self {
            client: Client::new(web, options, sleep, now)?,
            log_keys: options.log_keys.clone(),
        })
    }

    /// The log's keys and latest checkpoint, from `GET /v1/log`, which must
    /// be signed by every key the server states. With `log_key`, each key
    /// it pins must be among them.
    pub fn show(&self) -> Result<LogState, Error> {
        self.read_state().map_err(|e| self.client.hide_error(e))
    }

    fn read_state(&self) -> Result<LogState, Error> {
        let client = &self.client;
        let url = format!("{}/v1/log", client.server);
        let response = client.call(Method::Get, &url, None, None)?;
        let reply = client.expect(&response, 200)?;
        let keys = reply
            .get("keys")
            .and_then(Value::as_array)
            .filter(|keys| !keys.is_empty())
            .ok_or_else(|| client.unexpected("its audit log's keys"))?;
        let note = reply
            .get("checkpoint")
            .and_then(Value::as_str)
            .ok_or_else(|| client.unexpected("its audit log's checkpoint"))?;
        let keys = keys
            .iter()
            .map(|key| {
                let text = key
                    .as_str()
                    .ok_or_else(|| client.unexpected("its audit log's keys"))?;
                Verifier::parse(text).map_err(|e| {
                    Error::Provider(format!(
                        "the signing server at {} gave a key for its audit log that endorse \
                         can't read: {}",
                        client.server,
                        written(&one_line(&e.to_string()))
                    ))
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let name = keys[0].name();
        if let Some(other) = keys.iter().find(|k| k.name() != name) {
            return Err(Error::Provider(format!(
                "the signing server at {} gave keys for its audit log with different names, \"{}\" \
                 and \"{}\", where a log has one",
                client.server,
                written(&one_line(name)),
                written(&one_line(other.name()))
            )));
        }
        for pinned in &self.log_keys {
            if !keys.contains(pinned) {
                let stated: Vec<String> = keys
                    .iter()
                    .map(|k| written(&one_line(&k.describe())))
                    .collect();
                return Err(Error::Provider(format!(
                    "the signing server at {} gives {} as its audit log's keys, but the profile's \
                     `log_key` pins {}, which isn't among them: the server's log isn't the one \
                     the profile's `log_key` names",
                    client.server,
                    stated.join(" and "),
                    pinned.describe()
                )));
            }
        }
        let bad = |why: String| {
            Error::Provider(format!(
                "the signing server at {} gave a checkpoint of its audit log that {why}",
                client.server
            ))
        };
        // Every pinned key is among these, so the note is signed by each.
        let text = tlog::open_note_by_all(note, &keys.iter().collect::<Vec<_>>()).map_err(|e| {
            bad(format!(
                "doesn't open with the keys it gave: {}",
                written(&one_line(&e.to_string()))
            ))
        })?;
        let checkpoint =
            Checkpoint::parse(text).map_err(|e| bad(format!("endorse can't read: {e}")))?;
        if checkpoint.origin != name {
            return Err(bad(format!(
                "is for the log {}, though its keys are named {}",
                written(&format!("{:?}", checkpoint.origin)),
                written(&format!("{name:?}")),
            )));
        }
        let unpinned = keys
            .iter()
            .filter(|key| !self.log_keys.contains(key))
            .cloned()
            .collect();
        Ok(LogState {
            keys,
            unpinned,
            checkpoint,
            note: note.to_string(),
            signature_checked: !self.log_keys.is_empty(),
        })
    }

    /// Asks the server to prove that its log still starts with the lines
    /// `saved_note`, a checkpoint kept from earlier, covers. With
    /// `log_key`, the saved checkpoint must be signed by one of its keys,
    /// since it may be from before the log had them all, and the server's
    /// by every one; without, their signatures aren't checked. A proof
    /// that doesn't hold is the outcome [`Outcome::Changed`], not an error.
    pub fn check(&self, saved_note: &str) -> Result<LogCheck, Error> {
        self.compare(saved_note)
            .map_err(|e| self.client.hide_error(e))
    }

    fn compare(&self, saved_note: &str) -> Result<LogCheck, Error> {
        let client = &self.client;
        let saved = self.read_saved(saved_note)?;
        let url = format!("{}/v1/log/consistency?from={}", client.server, saved.size);
        let response = client.call(Method::Get, &url, None, None)?;
        let not_proved = |why: &str| {
            Error::Provider(format!(
                "the signing server's answer doesn't show what became of the lines the saved \
                 checkpoint covers: {why}"
            ))
        };
        let check = |current: Checkpoint, note: &str, outcome| LogCheck {
            saved: saved.clone(),
            current,
            current_note: note.to_string(),
            signatures_checked: !self.log_keys.is_empty(),
            outcome,
        };

        if response.status == 409 {
            let reply = client.expect(&response, 409)?;
            let Some(note) = reply.get("checkpoint").and_then(Value::as_str) else {
                return Err(match reply.get("error").and_then(Value::as_str) {
                    Some(message) => client.server_error(message),
                    None => client.unexpected("its answer about its audit log"),
                });
            };
            let current = self.read_current(note).map_err(|e| not_proved(&e))?;
            if current.origin != saved.origin {
                return Err(not_proved(&format!(
                    "its checkpoint is for the log {}, and the saved one for {:?}",
                    written(&format!("{:?}", current.origin)),
                    saved.origin
                )));
            }
            if current.size >= saved.size {
                return Err(not_proved(&format!(
                    "it says the log has fewer than {} lines, but its checkpoint is for {}",
                    saved.size, current.size
                )));
            }
            return Ok(check(current, note, Outcome::Removed));
        }

        let reply = client.expect(&response, 200)?;
        let field = |name: &str| {
            reply
                .get(name)
                .ok_or_else(|| not_proved(&format!("it has no `{name}`")))
        };
        let from = field("from")?
            .as_u64()
            .ok_or_else(|| not_proved("`from` isn't a whole number"))?;
        let size = field("size")?
            .as_u64()
            .ok_or_else(|| not_proved("`size` isn't a whole number"))?;
        let note = field("checkpoint")?
            .as_str()
            .ok_or_else(|| not_proved("`checkpoint` isn't text"))?;
        let proof = field("proof")?
            .as_array()
            .ok_or_else(|| not_proved("`proof` isn't a list"))?;
        let proof = hashes(proof).map_err(|e| not_proved(&e))?;
        let current = self.read_current(note).map_err(|e| not_proved(&e))?;
        if from != saved.size {
            return Err(not_proved(&format!(
                "its proof starts from {from} lines, not the saved checkpoint's {}",
                saved.size
            )));
        }
        if current.origin != saved.origin {
            return Err(not_proved(&format!(
                "its checkpoint is for the log {}, and the saved one for {:?}",
                written(&format!("{:?}", current.origin)),
                saved.origin
            )));
        }
        if current.size != size {
            return Err(not_proved(&format!(
                "its checkpoint is for {} lines, but its proof for {size}",
                current.size
            )));
        }
        if size < saved.size {
            return Err(not_proved(&format!(
                "its proof is for {size} lines, fewer than the saved checkpoint's {}",
                saved.size
            )));
        }
        let outcome =
            if tlog::verify_consistency(saved.size, size, &saved.root, &current.root, &proof) {
                Outcome::Grown
            } else {
                Outcome::Changed
            };
        Ok(check(current, note, outcome))
    }

    /// The checkpoint in a saved note; with `log_key`, one signed by one of
    /// its keys at least: a checkpoint saved before the log had its
    /// ML-DSA-44 key has only the Ed25519 signature.
    fn read_saved(&self, note: &str) -> Result<Checkpoint, Error> {
        let not_a_checkpoint = |e: tlog::Error| {
            Error::Provider(format!(
                "the file to check against isn't a saved checkpoint: {e}"
            ))
        };
        let (text, _) = tlog::split_note(note).map_err(not_a_checkpoint)?;
        let checkpoint = Checkpoint::parse(text).map_err(not_a_checkpoint)?;
        if let Some(key) = self.log_keys.first() {
            let not_ours = |why: String| {
                Error::Provider(format!(
                    "the saved checkpoint isn't one of this log's: {why}"
                ))
            };
            tlog::open_note(note, &self.log_keys.iter().collect::<Vec<_>>())
                .map_err(|e| not_ours(e.to_string()))?;
            if checkpoint.origin != key.name() {
                return Err(not_ours(format!(
                    "it is for the log {:?}, and the profile's `log_key` for {:?}",
                    checkpoint.origin,
                    key.name()
                )));
            }
        }
        Ok(checkpoint)
    }

    /// The checkpoint in the server's note; with `log_key`, one signed by
    /// every key it pins.
    fn read_current(&self, note: &str) -> Result<Checkpoint, String> {
        let text = if self.log_keys.is_empty() {
            tlog::split_note(note)
                .map_err(|e| format!("its checkpoint: {}", written(&e.to_string())))?
                .0
        } else {
            tlog::open_note_by_all(note, &self.log_keys.iter().collect::<Vec<_>>())
                .map_err(|e| format!("its checkpoint: {}", written(&e.to_string())))?
        };
        Checkpoint::parse(text).map_err(|e| format!("its checkpoint: {}", written(&e.to_string())))
    }
}

/// The hashes of a proof, at most [`MAX_PROOF`] of them.
fn hashes(proof: &[Value]) -> Result<Vec<Hash>, String> {
    if proof.len() > MAX_PROOF {
        return Err(format!(
            "its proof has {} hashes, more than any log could need",
            proof.len()
        ));
    }
    proof
        .iter()
        .map(|hash| {
            hash.as_str()
                .and_then(|b| Base64::decode_vec(b).ok())
                .and_then(|b| Hash::try_from(b).ok())
                .ok_or_else(|| "a hash in its proof isn't 32 bytes in base64".to_string())
        })
        .collect()
}

/// A request as the wire carries it, in one item.
fn item(scheme: Scheme, request: &SignRequest<'_>) -> Result<Value, Error> {
    let name = SCHEMES
        .iter()
        .find(|(_, s)| *s == scheme)
        .map(|(name, _)| *name)
        .ok_or_else(|| {
            Error::Provider(format!(
                "the signing server can't be asked for {scheme} signatures"
            ))
        })?;
    Ok(match *request {
        SignRequest::Authenticode {
            content,
            attributes,
        } => json!({
            "scheme": name,
            "format": "authenticode",
            "content": Base64::encode_string(content),
            "attributes": Base64::encode_string(attributes),
        }),
        SignRequest::MinisignHash { hash } => json!({
            "scheme": name,
            "format": "minisign-hash",
            "hash": Base64::encode_string(hash),
        }),
        SignRequest::MinisignGlobal {
            hash,
            signature,
            trusted_comment,
        } => json!({
            "scheme": name,
            "format": "minisign-global",
            "hash": Base64::encode_string(hash),
            "signature": Base64::encode_string(signature),
            "trusted_comment": trusted_comment,
        }),
    })
}

/// 16 random bytes in hex, so a request sent again is known as the same.
fn idempotency_key() -> Result<String, Error> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|e| Error::Provider(format!("no random numbers for a request's key: {e}")))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// How long to wait before checking a ticket again: what the reply says,
/// else its `Retry-After`, else two seconds, kept within 1 to 30 seconds.
fn check_back(reply: &Map<String, Value>, response: &Response) -> Duration {
    let secs = reply
        .get("check_back")
        .and_then(Value::as_u64)
        .or_else(|| seconds(response))
        .unwrap_or(DEFAULT_WAIT_SECS);
    Duration::from_secs(secs.clamp(MIN_WAIT_SECS, MAX_WAIT_SECS))
}

/// A `Retry-After` of whole seconds, kept within 1 to 30.
fn seconds(response: &Response) -> Option<u64> {
    let value = response.header("Retry-After")?.trim();
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs = value.parse::<u64>().unwrap_or(MAX_WAIT_SECS);
    Some(secs.clamp(MIN_WAIT_SECS, MAX_WAIT_SECS))
}

/// `bytes` in lowercase hex, as a signer's audit log writes a digest.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(headers: &[(&str, &str)]) -> Response {
        Response {
            status: 202,
            headers: headers
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
            body: Zeroizing::new(Vec::new()),
        }
    }

    #[test]
    fn waits_are_kept_within_bounds() {
        let none = Map::new();
        assert_eq!(check_back(&none, &response(&[])), Duration::from_secs(2));
        assert_eq!(
            check_back(&none, &response(&[("retry-after", "7")])),
            Duration::from_secs(7)
        );
        let mut reply = Map::new();
        reply.insert("check_back".into(), 0.into());
        assert_eq!(
            check_back(&reply, &response(&[("retry-after", "7")])),
            Duration::from_secs(1)
        );
        reply.insert("check_back".into(), 600.into());
        assert_eq!(check_back(&reply, &response(&[])), Duration::from_secs(30));
        assert_eq!(seconds(&response(&[("Retry-After", "soon")])), None);
        assert_eq!(
            seconds(&response(&[("Retry-After", "99999999999999999999999")])),
            Some(30)
        );
    }

    #[test]
    fn idempotency_keys_are_32_hex_characters() {
        let a = idempotency_key().unwrap();
        let b = idempotency_key().unwrap();
        assert_eq!(a.len(), 32);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }
}
