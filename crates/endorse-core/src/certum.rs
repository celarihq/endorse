//! Certum SimplySign: code signing certificates whose keys stay in
//! Certum's cloud HSM.
//!
//! The flow is the one SimplySign Desktop uses, as documented by ssign
//! (github.com/Le-Syl21/ssign):
//!
//! 1. Log in through Certum's CAS server with the account's e-mail and a
//!    one-time code (OAuth 2.0 authorization code), and exchange the code
//!    for a bearer token. The OAuth client ID and secret are the caller's.
//! 2. List the "cards" (one per certificate) and fetch the certificate.
//! 3. For each signature, send the digest; Certum signs it in the HSM. One
//!    task can carry several digests, up to [`CertumOptions::batch`].
//!
//! Card, certificate and signature requests are asynchronous tasks: a
//! POST answers with a link to poll, and the poll ends at the result.
//!
//! HTTP goes through [`Web`](crate::web::Web), which the caller provides; it must send each
//! request as given, without following redirects or keeping cookies. This
//! module follows redirects itself and only within the endpoint's origin,
//! so the login form, cookies and token never go anywhere else.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use der::{Decode, DecodePem, Encode};
use serde_json::Value;
use x509_cert::Certificate;
use zeroize::Zeroizing;

use crate::backend::{CryptoBackend, RustCrypto};
use crate::pace::{Attempt, Limits, Pacer, Stopped};
use crate::totp::Totp;
use crate::web::form_encode;
pub use crate::web::{Method, Request, Response, Web};
use crate::{DigestAlgorithm, Error, KeyAlgorithm, KeySource, Scheme};

/// Certum's SimplySign service.
pub const ENDPOINT: &str = "https://cloudsign.webnotarius.pl";

/// Redirects followed during login before giving up.
const MAX_REDIRECTS: usize = 20;
/// Polls of one task before giving up (with waits of up to 2 s each).
const MAX_POLLS: usize = 120;
/// A saved session is only resumed with at least this long left.
const RESUME_MARGIN_SECS: u64 = 60;

/// How endorse paces one Certum key: one signature at a time, and up to
/// three tries when Certum says to slow down, waiting as long as it asks
/// up to 30 s.
pub const LIMITS: Limits = Limits {
    concurrent: 1,
    attempts: 3,
    backoff: Duration::from_secs(1),
    max_wait: Duration::from_secs(30),
};

/// The most digests one signature task carries. Certum's request takes a
/// list and its reply is keyed by digest. Sixteen is the most that has been
/// tried against the live service (December 2026); whether it takes more
/// isn't known.
pub const BATCH: usize = 16;

/// Where the one-time code for the login comes from.
pub enum Otp<'a> {
    /// A code someone read off their authenticator app.
    Code(Zeroizing<String>),
    /// The TOTP seed (base32 or an `otpauth://` URI); the code is made now.
    Seed(Zeroizing<String>),
    /// Asked for only if a login is needed, so a resumed session doesn't
    /// use up a code (or a prompt). Must give a `Code` or a `Seed`.
    Later(Box<dyn Fn() -> Result<Otp<'static>, String> + 'a>),
}

/// A logged-in session, as a caller may keep it between runs.
pub struct SavedSession {
    /// The bearer token.
    pub token: Zeroizing<String>,
    /// When the token expires, in seconds since 1970, as Certum said.
    pub expires_at: u64,
    pub card: String,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct CertumOptions<'a> {
    /// Normally [`ENDPOINT`].
    pub endpoint: String,
    /// The SimplySign account's e-mail.
    pub email: String,
    pub otp: Otp<'a>,
    pub client_id: Zeroizing<String>,
    pub client_secret: Zeroizing<String>,
    /// The card number, when the account has more than one.
    pub card: Option<String>,
    /// Intermediate certificates to send with signatures.
    pub extra_certificates: Vec<Certificate>,
    /// Normally [`LIMITS`].
    pub limits: Limits,
    /// The most digests one task carries; normally [`BATCH`], and 0
    /// counts as 1. Digests gather only while a task is in flight: a
    /// signature never waits for others to join it.
    pub batch: usize,
}

fn provider_err(msg: impl Into<String>) -> Error {
    Error::Provider(format!("Certum: {}", msg.into()))
}

/// A Certum certificate, logged in and ready to sign.
pub struct CertumKey<W> {
    session: Session<W>,
    resumed: bool,
    card: String,
    /// The certificate exactly as Certum sent it; signature requests must
    /// send it back unchanged.
    certificate: Vec<u8>,
    /// The certificate's DER SubjectPublicKeyInfo.
    public: Vec<u8>,
    chain: Vec<Certificate>,
    /// At least 1.
    batch: usize,
    signing: Mutex<Signing>,
}

/// The signatures waiting for a task to carry them, oldest first, and what
/// the key has done so far.
#[derive(Default)]
struct Signing {
    waiting: VecDeque<Arc<Call>>,
    signatures: usize,
    tasks: usize,
}

/// One caller's digest, and then its result. A call is in `waiting` until
/// a task takes it.
struct Call {
    algorithm: DigestAlgorithm,
    digest_hex: String,
    result: Mutex<Option<Result<Vec<u8>, Error>>>,
    done: Condvar,
}

impl Call {
    fn finish(&self, result: Result<Vec<u8>, Error>) {
        *lock(&self.result) = Some(result);
        self.done.notify_all();
    }

    /// Waits for the result. Every call taken by a task gets one, even if
    /// the caller running it panics ([`InFlight`]).
    fn wait(&self) -> Result<Vec<u8>, Error> {
        let mut result = lock(&self.result);
        loop {
            if let Some(done) = result.take() {
                return done;
            }
            result = self.done.wait(result).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// The calls of a task in flight. Should the caller running it panic,
/// each call not yet given its result gets an error rather than waiting
/// for ever.
struct InFlight(Vec<Option<Arc<Call>>>);

impl InFlight {
    fn calls(&self) -> impl Iterator<Item = &Arc<Call>> {
        self.0.iter().flatten()
    }

    /// Gives each call the result `of` it.
    fn finish(mut self, of: impl Fn(&Call) -> Result<Vec<u8>, Error>) {
        for call in self.0.iter_mut().filter_map(Option::take) {
            call.finish(of(&call));
        }
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        for call in self.0.iter_mut().filter_map(Option::take) {
            call.finish(Err(provider_err(
                "endorse stopped while it was asking for this signature",
            )));
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl<W: Web> CertumKey<W> {
    /// Logs in and fetches the certificate.
    pub fn open(web: W, options: &CertumOptions<'_>) -> Result<Self, Error> {
        Self::open_with(web, options, None, std::thread::sleep)
    }

    /// As [`open`](Self::open), waiting between task polls with `sleep`.
    pub fn open_with_sleep(
        web: W,
        options: &CertumOptions<'_>,
        sleep: fn(Duration),
    ) -> Result<Self, Error> {
        Self::open_with(web, options, None, sleep)
    }

    /// Resumes `saved` when it has a minute or more left and Certum still
    /// accepts it; otherwise logs in. Only a login asks for the code.
    pub fn open_with(
        web: W,
        options: &CertumOptions<'_>,
        saved: Option<SavedSession>,
        sleep: fn(Duration),
    ) -> Result<Self, Error> {
        let origin = Origin::parse(&options.endpoint)?;
        let mut session = Session {
            web,
            origin,
            token: Zeroizing::new(String::new()),
            expires_at: 0,
            refused: AtomicBool::new(false),
            sleep,
            pacer: Pacer::new(options.limits).with_sleep(Arc::new(sleep)),
        };
        let usable = saved.filter(|s| {
            s.expires_at > now() + RESUME_MARGIN_SECS
                && options.card.as_ref().is_none_or(|c| *c == s.card)
        });
        let mut resumed = None;
        if let Some(saved) = usable {
            session.token = saved.token;
            session.expires_at = saved.expires_at;
            match session.certificate(&saved.card) {
                Ok(certificate) => resumed = Some((saved.card, certificate)),
                // Revoked or ended early at Certum's end: log in instead.
                Err(_) if session.refused.load(Ordering::Relaxed) => {
                    session.refused.store(false, Ordering::Relaxed);
                }
                Err(e) => return Err(e),
            }
        }
        let was_resumed = resumed.is_some();
        let (card, certificate) = match resumed {
            Some(found) => found,
            None => {
                let code = login_code(&options.otp)?;
                let (token, lifetime) = session.login(options, &code)?;
                session.token = token;
                session.expires_at = now() + lifetime;
                let card = session.choose_card(options.card.as_deref())?;
                let certificate = session.certificate(&card)?;
                (card, certificate)
            }
        };
        let leaf = parse_certificate(&certificate)?;
        let public = leaf
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .map_err(|e| provider_err(format!("reading the certificate's key: {e}")))?;
        let algorithm = KeyAlgorithm::of_spki(&public);
        if algorithm != Some(KeyAlgorithm::Rsa) {
            return Err(provider_err(
                "the certificate's key isn't RSA; endorse only signs with RSA Certum keys so far",
            ));
        }
        let mut all = vec![leaf];
        for c in &options.extra_certificates {
            if !all.contains(c) {
                all.push(c.clone());
            }
        }
        let chain = crate::chain::order_chain(all, 0);
        Ok(Self {
            session,
            resumed: was_resumed,
            card,
            certificate,
            public,
            chain,
            batch: options.batch.max(1),
            signing: Mutex::new(Signing::default()),
        })
    }

    /// The signatures asked for that are waiting for a task to carry them.
    pub fn waiting(&self) -> usize {
        lock(&self.signing).waiting.len()
    }

    /// The card number in use.
    pub fn card(&self) -> &str {
        &self.card
    }

    /// Whether a saved session was resumed rather than a new login made.
    pub fn resumed(&self) -> bool {
        self.resumed
    }

    /// The session, for a caller to keep and resume later.
    pub fn session(&self) -> SavedSession {
        SavedSession {
            token: self.session.token.clone(),
            expires_at: self.session.expires_at,
            card: self.card.clone(),
        }
    }
}

/// The one-time code for a login.
fn login_code(otp: &Otp<'_>) -> Result<Zeroizing<String>, Error> {
    match otp {
        Otp::Code(code) => Ok(code.clone()),
        Otp::Seed(seed) => Ok(Totp::parse(seed)?.now()),
        Otp::Later(ask) => match ask().map_err(provider_err)? {
            Otp::Later(_) => Err(provider_err("the one-time code source gave another source")),
            given => login_code(&given),
        },
    }
}

impl<W: Web> KeySource for CertumKey<W> {
    fn public_key(&self) -> &[u8] {
        &self.public
    }

    fn key_algorithm(&self) -> KeyAlgorithm {
        KeyAlgorithm::Rsa
    }

    fn certificates(&self) -> &[Certificate] {
        &self.chain
    }

    /// The message is hashed here; Certum signs the bare digest with
    /// PKCS#1 v1.5, adding the DigestInfo itself.
    ///
    /// The digest waits for one of the pacer's slots. With it, the call
    /// runs one task for its own digest and the oldest others of the same
    /// type waiting, up to `batch`, and gives each its result; or returns
    /// at once if another caller's task has carried its digest already.
    fn sign(&self, scheme: Scheme, message: &[u8]) -> Result<Vec<u8>, Error> {
        let Scheme::RsaPkcs1v15(algorithm) = scheme else {
            return Err(scheme.unfit(KeyAlgorithm::Rsa));
        };
        let digest = RustCrypto::digest(algorithm, message);
        let call = Arc::new(Call {
            algorithm,
            digest_hex: hex(digest.as_bytes()),
            result: Mutex::new(None),
            done: Condvar::new(),
        });
        lock(&self.signing).waiting.push_back(call.clone());
        let slot = self.session.pacer.enter();
        let task = {
            let mut signing = lock(&self.signing);
            match signing.waiting.iter().position(|c| Arc::ptr_eq(c, &call)) {
                Some(at) => {
                    signing.waiting.remove(at);
                    let mut calls = vec![Some(call.clone())];
                    let mut i = 0;
                    while calls.len() < self.batch && i < signing.waiting.len() {
                        if signing.waiting[i].algorithm == algorithm {
                            calls.push(signing.waiting.remove(i));
                        } else {
                            i += 1;
                        }
                    }
                    signing.signatures += calls.len();
                    signing.tasks += 1;
                    Some(InFlight(calls))
                }
                // Another caller's task took it, and has given or will
                // give it its result.
                None => None,
            }
        };
        let Some(task) = task else {
            drop(slot);
            return call.wait();
        };
        match self.run_signature_task(algorithm, &task) {
            Ok(result) => task.finish(|c| signature_for(&result, &c.digest_hex)),
            Err(error) => task.finish(|_| Err(error.copied())),
        }
        drop(slot);
        call.wait()
    }

    /// `N signatures in M tasks`, once it has signed anything.
    fn usage(&self) -> Option<String> {
        let signing = lock(&self.signing);
        (signing.tasks > 0).then(|| {
            format!(
                "{} in {}",
                crate::counted(signing.signatures, "signature"),
                crate::counted(signing.tasks, "task")
            )
        })
    }
}

impl<W: Web> CertumKey<W> {
    /// Runs one signature task for the digests of `task`'s calls, all of
    /// `algorithm`, each sent once: the task's result.
    fn run_signature_task(
        &self,
        algorithm: DigestAlgorithm,
        task: &InFlight,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut digests: Vec<&str> = Vec::new();
        for call in task.calls() {
            if !digests.contains(&call.digest_hex.as_str()) {
                digests.push(&call.digest_hex);
            }
        }
        let digest_type = match algorithm {
            DigestAlgorithm::Sha256 => "SHA256",
            DigestAlgorithm::Sha384 => "SHA384",
            DigestAlgorithm::Sha512 => "SHA512",
        };
        let req = serde_json::json!({ "digests": digests, "digesttype": digest_type });
        let (content_type, body) = multipart(&[
            Part {
                name: "req",
                file_name: None,
                content_type: "application/json;charset=UTF-8",
                data: req.to_string().as_bytes(),
            },
            Part {
                name: "certificate",
                file_name: Some("blob"),
                content_type: "application/octet-stream",
                data: &self.certificate,
            },
        ]);
        let url = format!(
            "{}/card/v1/cards/{}/certificates/signature",
            self.session.origin.text, self.card
        );
        let (_, result) = self
            .session
            .run_task(
                self.session
                    .api(Method::Post, url, Some(&content_type), body),
                Some(&self.session.pacer),
            )
            .map_err(|e| match e {
                Error::Provider(m) => Error::Provider(format!("{m} (while signing)")),
                other => other,
            })?;
        Ok(result)
    }
}

struct Session<W> {
    web: W,
    origin: Origin,
    token: Zeroizing<String>,
    /// Seconds since 1970.
    expires_at: u64,
    /// Set when Certum refused the token (HTTP 401).
    refused: AtomicBool,
    sleep: fn(Duration),
    /// Paces the signatures.
    pacer: Pacer,
}

/// Where a run of redirects ended.
enum Landing {
    /// A page (2xx) at this URL.
    Page {
        url: Zeroizing<String>,
        body: Zeroizing<Vec<u8>>,
    },
    /// A redirect to our redirect URI, carrying the authorization code.
    Code(Zeroizing<String>),
}

impl<W: Web> Session<W> {
    fn send(&self, request: &Request) -> Result<Response, Error> {
        self.web
            .send(request)
            .map_err(|e| provider_err(format!("can't reach {}: {e}", self.origin.text)))
    }

    /// A request to the card service, with the bearer token.
    fn api(
        &self,
        method: Method,
        url: String,
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> Request {
        let mut headers = vec![
            (
                "Authorization".into(),
                Zeroizing::new(format!("Bearer {}", self.token.as_str())),
            ),
            (
                "Accept".into(),
                Zeroizing::new("multipart/form-data, application/json".to_string()),
            ),
        ];
        if let Some(ct) = content_type {
            headers.push(("Content-Type".into(), Zeroizing::new(ct.to_string())));
        }
        Request {
            method,
            url: Zeroizing::new(url),
            headers,
            body: Zeroizing::new(body),
        }
    }

    /// The CAS login and the token exchange: the token and its lifetime
    /// in seconds.
    fn login(
        &self,
        options: &CertumOptions<'_>,
        code: &str,
    ) -> Result<(Zeroizing<String>, u64), Error> {
        let ep = &self.origin.text;
        let redirect_uri = format!("{ep}/redirect");
        let scope = format!("{ep}/idp/oauth2.0/profile");
        let jar = Jar::default();

        let authorize = Zeroizing::new(format!(
            "{ep}/idp/oauth2.0/authorize?{}",
            form_encode(&[
                ("response_type", "code"),
                ("client_id", &options.client_id),
                ("redirect_uri", &redirect_uri),
                ("scope", &scope),
                ("api_key", ""),
            ])
            .as_str()
        ));
        let (login_url, page) = match self.follow(&jar, get(authorize), &redirect_uri)? {
            Landing::Page { url, body } => (url, body),
            Landing::Code(_) => {
                return Err(provider_err(
                    "the login page was skipped, which a fresh login never does",
                ));
            }
        };
        let page = String::from_utf8_lossy(&page);
        let execution = hidden_input(&page, "execution").ok_or_else(|| {
            provider_err("the login page has no `execution` field: check the client ID (or Certum's login has changed)")
        })?;

        let form = form_encode(&[
            ("username", &options.email),
            ("password", code),
            ("execution", &execution),
            ("_eventId", "submit"),
            ("geolocation", ""),
            ("submit", "LOGIN"),
            ("lt", ""),
        ]);
        let post = Request {
            method: Method::Post,
            url: login_url,
            headers: vec![(
                "Content-Type".into(),
                Zeroizing::new("application/x-www-form-urlencoded".to_string()),
            )],
            body: Zeroizing::new(form.as_bytes().to_vec()),
        };
        let auth_code = match self.follow(&jar, post, &redirect_uri)? {
            Landing::Code(c) => c,
            Landing::Page { .. } => {
                return Err(provider_err(
                    "the login was refused: check the e-mail and the one-time code. \
                     A code works only once, so after a login wait for the next one",
                ));
            }
        };

        let token_url = Zeroizing::new(format!(
            "{ep}/idp/oauth2.0/accessToken?{}",
            form_encode(&[
                ("client_id", &options.client_id),
                ("client_secret", &options.client_secret),
                ("scope", &scope),
                ("code", &auth_code),
                ("redirect_uri", &redirect_uri),
                ("grant_type", "authorization_code"),
            ])
            .as_str()
        ));
        let response = self.send(&Request {
            method: Method::Post,
            url: token_url,
            headers: vec![(
                "Accept".into(),
                Zeroizing::new("application/json".to_string()),
            )],
            body: Zeroizing::new(Vec::new()),
        })?;
        let json: Value = serde_json::from_slice(&response.body).map_err(|_| {
            provider_err(format!(
                "the token request failed (HTTP {}); check the client ID and secret",
                response.status
            ))
        })?;
        match json.get("access_token").and_then(Value::as_str) {
            Some(token) if response.status == 200 && !token.is_empty() => {
                // Certum says 1800; without a figure, assume less.
                let lifetime = json
                    .get("expires_in")
                    .and_then(Value::as_u64)
                    .unwrap_or(900);
                Ok((Zeroizing::new(token.to_string()), lifetime))
            }
            _ => Err(provider_err(format!(
                "the token request failed (HTTP {}): {}; check the client ID and secret",
                response.status,
                json.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("no token in the reply")
            ))),
        }
    }

    /// Sends `request` and follows redirects within the origin, keeping
    /// cookies in `jar`, until a page or a redirect to `redirect_uri`.
    fn follow(&self, jar: &Jar, first: Request, redirect_uri: &str) -> Result<Landing, Error> {
        let mut request = first;
        for _ in 0..MAX_REDIRECTS {
            if let Some(cookie) = jar.header() {
                request.headers.retain(|(n, _)| *n != "Cookie");
                request.headers.push(("Cookie".into(), cookie));
            }
            let response = self.send(&request)?;
            jar.store(&response);
            match response.status {
                200..=299 => {
                    return Ok(Landing::Page {
                        url: request.url,
                        body: response.body,
                    });
                }
                301 | 302 | 303 | 307 | 308 => {
                    let location = response.header("Location").ok_or_else(|| {
                        provider_err(format!("HTTP {} without a Location", response.status))
                    })?;
                    let next = Zeroizing::new(self.origin.resolve(&request.url, location)?);
                    if let Some(rest) = next.strip_prefix(redirect_uri)
                        && (rest.is_empty() || rest.starts_with('?'))
                    {
                        return query_param(&next, "code")
                            .map(Landing::Code)
                            .ok_or_else(|| {
                                provider_err(match query_param(&next, "error") {
                                    Some(e) => format!("the login was refused: {}", e.as_str()),
                                    None => "the login ended without an authorization code".into(),
                                })
                            });
                    }
                    request = if matches!(response.status, 307 | 308) {
                        // Same method and body, and only to our origin.
                        Request {
                            url: next,
                            ..request
                        }
                    } else {
                        get(next)
                    };
                }
                status => {
                    return Err(provider_err(format!(
                        "the login failed with HTTP {status}{}",
                        message_of(&response.body)
                            .map(|m| format!(": {m}"))
                            .unwrap_or_default()
                    )));
                }
            }
        }
        Err(provider_err("the login redirected too many times"))
    }

    /// Sends a request of a task through `pacer`, trying it again when
    /// Certum says to slow down (HTTP 429), and a poll also after HTTP 503.
    /// A 429 means the request was refused, so sending it again is safe;
    /// after a 503 the first request may still have started a signature,
    /// and a second would spend another. Without a pacer, sends it once.
    fn send_paced(
        &self,
        request: &Request,
        pacer: Option<&Pacer>,
        poll: bool,
    ) -> Result<Response, Error> {
        let Some(pacer) = pacer else {
            return self.send(request);
        };
        pacer
            .attempt(|_| match self.send(request) {
                Err(e) => Attempt::Failed(e),
                Ok(r) if r.status == 429 || (poll && r.status == 503) => {
                    Attempt::Wait(status_error(&r), r.retry_after())
                }
                Ok(r) => Attempt::Done(r),
            })
            .map_err(Stopped::into_noted)
    }

    /// Runs an asynchronous task to its result: the content type and body.
    /// With a `pacer` (when signing), its requests are paced.
    fn run_task(
        &self,
        first: Request,
        pacer: Option<&Pacer>,
    ) -> Result<(String, Zeroizing<Vec<u8>>), Error> {
        let mut url = first.url.clone();
        let mut response = self.send_paced(&first, pacer, false)?;
        for _ in 0..MAX_POLLS {
            if response.status == 401 {
                self.refused.store(true, Ordering::Relaxed);
                return Err(provider_err(
                    "the session was refused (HTTP 401); it may have expired",
                ));
            }
            if response.status >= 400 {
                return Err(status_error(&response));
            }
            let content_type = response.header("Content-Type").unwrap_or("").to_string();
            let mut next = None;
            let mut wait = Duration::ZERO;
            if !content_type.contains("multipart")
                && let Ok(json) = serde_json::from_slice::<Value>(&response.body)
            {
                if json.get("state").and_then(Value::as_str) == Some("failed") {
                    return Err(provider_err(format!(
                        "the task failed{}",
                        json.get("message")
                            .and_then(Value::as_str)
                            .map(|m| format!(": {m}"))
                            .unwrap_or_default()
                    )));
                }
                if let Some(link) = json.get("atom:link").and_then(Value::as_str) {
                    let ping = json.get("ping-after").and_then(Value::as_u64).unwrap_or(0);
                    wait = Duration::from_millis(ping.clamp(200, 2000));
                    next = Some(link.to_string());
                }
            }
            if next.is_none() && (300..400).contains(&response.status) {
                next = response.header("Location").map(str::to_string);
            }
            let Some(link) = next else {
                return Ok((content_type, response.body));
            };
            let resolved = self.origin.resolve(&url, &link)?;
            if !wait.is_zero() {
                (self.sleep)(wait);
            }
            let poll = self.api(Method::Get, resolved, None, Vec::new());
            url = poll.url.clone();
            response = self.send_paced(&poll, pacer, true)?;
        }
        Err(provider_err("a task didn't finish"))
    }

    /// The card to use: the one named, or the only one.
    fn choose_card(&self, wanted: Option<&str>) -> Result<String, Error> {
        let url = format!("{}/card/v1/cards/tasks", self.origin.text);
        let (_, body) = self
            .run_task(
                self.api(Method::Post, url, Some("application/json"), Vec::new()),
                None,
            )
            .map_err(|e| match e {
                Error::Provider(m) => Error::Provider(format!("{m} (listing cards)")),
                other => other,
            })?;
        let json: Value =
            serde_json::from_slice(&body).map_err(|_| provider_err("the card list isn't JSON"))?;
        let cards: Vec<(String, String)> = json
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|c| {
                        let no = match c.get("cardno")? {
                            Value::String(s) => s.clone(),
                            Value::Number(n) => n.to_string(),
                            _ => return None,
                        };
                        let label = c.get("label").and_then(Value::as_str).unwrap_or("");
                        let profile = c.get("profile").and_then(Value::as_str).unwrap_or("");
                        Some((no, format!("{label} (profile {profile})")))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let listed = || {
            cards
                .iter()
                .map(|(no, about)| format!("{no} {about}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let card = match (wanted, cards.as_slice()) {
            (_, []) => return Err(provider_err("the account has no cards")),
            (Some(w), _) => cards
                .iter()
                .find(|(no, _)| no == w)
                .ok_or_else(|| provider_err(format!("no card {w}; the account has: {}", listed())))?
                .0
                .clone(),
            (None, [(no, _)]) => no.clone(),
            (None, _) => {
                return Err(provider_err(format!(
                    "the account has several cards; choose one with `card`: {}",
                    listed()
                )));
            }
        };
        if card.is_empty()
            || !card
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(provider_err("a card number has unexpected characters"));
        }
        Ok(card)
    }

    /// The card's certificate, as Certum sends it.
    fn certificate(&self, card: &str) -> Result<Vec<u8>, Error> {
        let url = format!(
            "{}/card/v1/cards/{card}/certificates/tasks",
            self.origin.text
        );
        let (content_type, body) = self
            .run_task(
                self.api(Method::Post, url, Some("application/json"), Vec::new()),
                None,
            )
            .map_err(|e| match e {
                Error::Provider(m) => Error::Provider(format!("{m} (fetching the certificate)")),
                other => other,
            })?;
        multipart_part(&content_type, &body, "certificate")
            .ok_or_else(|| provider_err("the certificate reply has no `certificate` part"))
    }
}

fn get(url: Zeroizing<String>) -> Request {
    Request {
        method: Method::Get,
        url,
        headers: Vec::new(),
        body: Zeroizing::new(Vec::new()),
    }
}

fn parse_certificate(bytes: &[u8]) -> Result<Certificate, Error> {
    let text = std::str::from_utf8(bytes).unwrap_or("");
    let parsed = if text.trim_start().starts_with("-----BEGIN") {
        Certificate::from_pem(text.trim())
    } else {
        Certificate::from_der(bytes)
    };
    parsed.map_err(|e| provider_err(format!("reading the certificate: {e}")))
}

/// The signature for `digest_hex` in a result like
/// `[{"<digest>": "<signature>"}]`.
fn signature_for(result: &[u8], digest_hex: &str) -> Result<Vec<u8>, Error> {
    let json: Value = serde_json::from_slice(result)
        .map_err(|_| provider_err("the signature reply isn't JSON"))?;
    let maps: Vec<&serde_json::Map<String, Value>> = match &json {
        Value::Array(items) => items.iter().filter_map(Value::as_object).collect(),
        Value::Object(map) => vec![map],
        _ => Vec::new(),
    };
    let sig = maps
        .iter()
        .flat_map(|m| m.iter())
        .find(|(digest, _)| digest.eq_ignore_ascii_case(digest_hex))
        .and_then(|(_, sig)| sig.as_str())
        .ok_or_else(|| provider_err("the signature reply has no signature for our digest"))?;
    unhex(sig).ok_or_else(|| provider_err("the signature isn't hex"))
}

/// The error for a task request Certum answered with an HTTP error.
fn status_error(response: &Response) -> Error {
    provider_err(format!(
        "HTTP {}{}",
        response.status,
        message_of(&response.body)
            .map(|m| format!(": {m}"))
            .unwrap_or_default()
    ))
}

/// A short message from an error body: its JSON `message`, if any.
fn message_of(body: &[u8]) -> Option<String> {
    let json: Value = serde_json::from_slice(body).ok()?;
    json.get("message")
        .and_then(Value::as_str)
        .map(|m| m.chars().take(200).collect())
}

/// The scheme, host and port that every request must stay on.
#[derive(Debug)]
struct Origin {
    scheme: String,
    authority: String,
    /// `scheme://authority`, lowercase, no trailing slash.
    text: String,
}

impl Origin {
    fn parse(endpoint: &str) -> Result<Self, Error> {
        let bad = || {
            Error::Key(format!(
                "the Certum endpoint {endpoint:?} isn't a URL like {ENDPOINT}"
            ))
        };
        let trimmed = endpoint.trim_end_matches('/');
        let (scheme, authority) = trimmed.split_once("://").ok_or_else(bad)?;
        let scheme = scheme.to_ascii_lowercase();
        if !matches!(scheme.as_str(), "https" | "http")
            || authority.is_empty()
            || authority
                .bytes()
                .any(|b| matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\') || !b.is_ascii_graphic())
        {
            return Err(bad());
        }
        let authority = authority.to_ascii_lowercase();
        Ok(Self {
            text: format!("{scheme}://{authority}"),
            scheme,
            authority,
        })
    }

    fn default_port(&self) -> &'static str {
        if self.scheme == "https" { "443" } else { "80" }
    }

    /// Resolves `link` (from a Location header or a task) against
    /// `current`, refusing anything outside this origin.
    fn resolve(&self, current: &str, link: &str) -> Result<String, Error> {
        let refuse = || {
            provider_err(format!(
                "refusing to follow a link outside {}: {}",
                self.text,
                link.chars().take(100).collect::<String>()
            ))
        };
        if link.is_empty() || link.bytes().any(|b| b == b'\\' || !b.is_ascii_graphic()) {
            return Err(refuse());
        }
        if link.starts_with("//") {
            return Err(refuse());
        }
        if link.starts_with('/') {
            return Ok(format!("{}{link}", self.text));
        }
        let first_special = link.find(['/', '?', '#']).unwrap_or(link.len());
        if let Some(colon) = link[..first_special].find(':') {
            // Has a scheme: must be ours, with our host and port.
            let scheme = &link[..colon];
            let Some(after) = link[colon + 1..].strip_prefix("//") else {
                return Err(refuse());
            };
            let end = after.find(['/', '?', '#']).unwrap_or(after.len());
            let authority = after[..end].to_ascii_lowercase();
            let rest = &after[end..];
            let ours = authority == self.authority
                || authority == format!("{}:{}", self.authority, self.default_port());
            if !scheme.eq_ignore_ascii_case(&self.scheme) || !ours || authority.contains('@') {
                return Err(refuse());
            }
            let rest = if rest.starts_with('/') {
                rest.to_string()
            } else {
                format!("/{rest}")
            };
            return Ok(format!("{}{rest}", self.text));
        }
        // Relative: against the current URL's path.
        let path_start = self.text.len();
        let current_path = current
            .get(path_start..)
            .filter(|_| current.starts_with(&self.text))
            .unwrap_or("/");
        let current_path = current_path
            .split(['?', '#'])
            .next()
            .filter(|p| !p.is_empty())
            .unwrap_or("/");
        if link.starts_with('?') {
            return Ok(format!("{}{current_path}{link}", self.text));
        }
        let dir = &current_path[..current_path.rfind('/').map_or(0, |i| i + 1)];
        let dir = if dir.is_empty() { "/" } else { dir };
        Ok(format!("{}{dir}{link}", self.text))
    }
}

/// Cookies for the login, which happens on one origin.
#[derive(Default)]
struct Jar(RefCell<Vec<(String, Zeroizing<String>)>>);

impl Jar {
    fn store(&self, response: &Response) {
        let mut cookies = self.0.borrow_mut();
        for set in response.headers_named("Set-Cookie") {
            let mut attributes = set.split(';');
            let Some((name, value)) = attributes.next().and_then(|p| p.split_once('=')) else {
                continue;
            };
            let name = name.trim().to_string();
            let removed = attributes.any(|a| {
                let a = a.trim().to_ascii_lowercase();
                a == "max-age=0" || a.starts_with("max-age=-")
            });
            cookies.retain(|(n, _)| *n != name);
            if !removed {
                cookies.push((name, Zeroizing::new(value.trim().to_string())));
            }
        }
    }

    fn header(&self) -> Option<Zeroizing<String>> {
        let cookies = self.0.borrow();
        if cookies.is_empty() {
            return None;
        }
        let mut out = Zeroizing::new(String::new());
        for (i, (name, value)) in cookies.iter().enumerate() {
            if i > 0 {
                out.push_str("; ");
            }
            out.push_str(name);
            out.push('=');
            out.push_str(value);
        }
        Some(out)
    }
}

/// The decoded value of query parameter `name` in `url`.
fn query_param(url: &str, name: &str) -> Option<Zeroizing<String>> {
    let query = url.split_once('?')?.1;
    let query = query.split('#').next().unwrap_or("");
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        (k == name).then(|| Zeroizing::new(percent_decode(v)))
    })
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                match (hex_digit(bytes[i + 1]), hex_digit(bytes[i + 2])) {
                    (Some(hi), Some(lo)) => {
                        out.push(hi << 4 | lo);
                        i += 3;
                        continue;
                    }
                    _ => out.push(b'%'),
                }
            }
            b'+' => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_digit(b: u8) -> Option<u8> {
    char::from(b).to_digit(16).map(|d| d as u8)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let bytes = text.trim().as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return None;
    }
    bytes
        .chunks(2)
        .map(|p| Some(hex_digit(p[0])? << 4 | hex_digit(p[1])?))
        .collect()
}

/// The `value` of `<input name="…">` in an HTML page.
fn hidden_input(html: &str, name: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let mut from = 0;
    while let Some(start) = lower[from..].find("<input").map(|i| i + from) {
        let end = lower[start..].find('>').map_or(lower.len(), |i| i + start);
        let tag = &html[start..end];
        from = end;
        if attribute(tag, "name").as_deref() == Some(name) {
            return attribute(tag, "value").map(|v| html_unescape(&v));
        }
    }
    None
}

/// An attribute's raw value in a tag: `name="v"`, `name='v'` or `name=v`.
fn attribute(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = lower[from..].find(name).map(|i| i + from) {
        from = i + name.len();
        let before_ok = i > 0 && lower.as_bytes()[i - 1].is_ascii_whitespace();
        let after = lower[from..].trim_start();
        if !before_ok || !after.starts_with('=') {
            continue;
        }
        let value_start = tag.len() - after.len() + 1;
        let rest = tag[value_start..].trim_start();
        return Some(match rest.chars().next()? {
            q @ ('"' | '\'') => rest[1..].split(q).next()?.to_string(),
            _ => rest
                .split(|c: char| c.is_ascii_whitespace() || c == '/')
                .next()?
                .to_string(),
        });
    }
    None
}

fn html_unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(end) = rest.find(';').filter(|&e| e <= 10) else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let entity = &rest[1..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| entity.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

struct Part<'a> {
    name: &'a str,
    file_name: Option<&'a str>,
    content_type: &'a str,
    data: &'a [u8],
}

/// A `multipart/form-data` body and its Content-Type.
fn multipart(parts: &[Part<'_>]) -> (String, Vec<u8>) {
    let mut random = [0u8; 16];
    // A fixed boundary would still work for our own parts; randomness only
    // keeps it from appearing inside the data.
    let _ = getrandom::fill(&mut random);
    let boundary = format!("endorse-{}", hex(&random));
    let mut body = Vec::new();
    for part in parts {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        let file = part
            .file_name
            .map(|f| format!("; filename=\"{f}\""))
            .unwrap_or_default();
        body.extend_from_slice(
            format!(
                "Content-Disposition: form-data; name=\"{}\"{file}\r\nContent-Type: {}\r\n\r\n",
                part.name, part.content_type
            )
            .as_bytes(),
        );
        body.extend_from_slice(part.data);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

/// The data of part `name` in a multipart body. The boundary comes from
/// the Content-Type, or else the body's first line.
fn multipart_part(content_type: &str, body: &[u8], name: &str) -> Option<Vec<u8>> {
    let from_header = content_type.split(';').find_map(|p| {
        let (k, v) = p.trim().split_once('=')?;
        k.eq_ignore_ascii_case("boundary")
            .then(|| format!("--{}", v.trim_matches('"')))
    });
    let delimiter = match from_header {
        Some(d) => d.into_bytes(),
        None => {
            let line_end = find(body, b"\r\n")?;
            let first = &body[..line_end];
            first.starts_with(b"--").then(|| first.to_vec())?
        }
    };
    let wanted = format!("name=\"{name}\"");
    let mut rest = body;
    while let Some(at) = find(rest, &delimiter) {
        rest = &rest[at + delimiter.len()..];
        if rest.starts_with(b"--") {
            break;
        }
        let rest_part = rest.strip_prefix(b"\r\n").unwrap_or(rest);
        let headers_end = find(rest_part, b"\r\n\r\n")?;
        let headers = String::from_utf8_lossy(&rest_part[..headers_end]);
        let data_start = &rest_part[headers_end + 4..];
        let data_end = find(data_start, &delimiter).unwrap_or(data_start.len());
        let data = &data_start[..data_end];
        let data = data.strip_suffix(b"\r\n").unwrap_or(data);
        let is_ours = headers.lines().any(|l| {
            l.to_ascii_lowercase().starts_with("content-disposition") && l.contains(&wanted)
        });
        if is_ours {
            return Some(data.to_vec());
        }
        rest = data_start;
    }
    None
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin() -> Origin {
        Origin::parse("https://cloudsign.webnotarius.pl/").unwrap()
    }

    #[test]
    fn links_inside_the_origin_resolve() {
        let o = origin();
        let here = "https://cloudsign.webnotarius.pl/idp/login?service=x";
        for (link, expected) in [
            (
                "/scs1/task/1",
                "https://cloudsign.webnotarius.pl/scs1/task/1",
            ),
            (
                "https://CLOUDSIGN.webnotarius.pl:443/a?b=c",
                "https://cloudsign.webnotarius.pl/a?b=c",
            ),
            (
                "HTTPS://cloudsign.webnotarius.pl",
                "https://cloudsign.webnotarius.pl/",
            ),
            ("other", "https://cloudsign.webnotarius.pl/idp/other"),
            ("?a=b", "https://cloudsign.webnotarius.pl/idp/login?a=b"),
        ] {
            assert_eq!(o.resolve(here, link).unwrap(), expected, "{link}");
        }
    }

    #[test]
    fn links_outside_the_origin_are_refused() {
        let o = origin();
        let here = "https://cloudsign.webnotarius.pl/idp/login";
        for link in [
            "https://evil.example/poll",
            "http://cloudsign.webnotarius.pl/poll",
            "//evil.example/poll",
            "https:\\\\evil.example/poll",
            "https://cloudsign.webnotarius.pl.evil.com/poll",
            "https://cloudsign.webnotarius.pl@evil.example/poll",
            "https://user:pw@cloudsign.webnotarius.pl/poll",
            "https://cloudsign.webnotarius.pl:8443/poll",
            "https://cloudsign.webnotarius.pl./poll",
            "https://cloudsign.webnotarius.pl%2Eevil.com/poll",
            "https:evil.example/poll",
            "javascript:alert(1)",
            "ftp://cloudsign.webnotarius.pl/poll",
            "/a b",
            "",
        ] {
            assert!(o.resolve(here, link).is_err(), "{link:?} was accepted");
        }
    }

    #[test]
    fn endpoints_must_be_bare_origins() {
        for bad in [
            "cloudsign.webnotarius.pl",
            "ftp://x",
            "https://",
            "https://x/path",
            "https://u@x",
        ] {
            assert!(Origin::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(
            Origin::parse("HTTP://Localhost:8080").unwrap().text,
            "http://localhost:8080"
        );
    }

    #[test]
    fn hidden_inputs() {
        let html = r#"<form><INPUT type="hidden" value='a&amp;b&#x3D;' name="execution"/>
            <input name=lt value=LT-1><input name="executionX" value="no"></form>"#;
        assert_eq!(hidden_input(html, "execution").as_deref(), Some("a&b="));
        assert_eq!(hidden_input(html, "lt").as_deref(), Some("LT-1"));
        assert_eq!(hidden_input(html, "missing"), None);
    }

    #[test]
    fn cookies_are_kept_replaced_and_removed() {
        let jar = Jar::default();
        let response = |cookies: &[&str]| Response {
            status: 302,
            headers: cookies
                .iter()
                .map(|c| ("set-cookie".to_string(), (*c).to_string()))
                .collect(),
            body: Zeroizing::new(Vec::new()),
        };
        jar.store(&response(&["A=1; Path=/; HttpOnly", "B=2"]));
        assert_eq!(jar.header().unwrap().as_str(), "A=1; B=2");
        jar.store(&response(&["A=3", "B=; Max-Age=0"]));
        assert_eq!(jar.header().unwrap().as_str(), "A=3");
    }

    #[test]
    fn form_and_query() {
        let q = form_encode(&[("a b", "c&d=é"), ("e", "")]);
        assert_eq!(q.as_str(), "a%20b=c%26d%3D%C3%A9&e=");
        let url = format!("https://x/redirect?{}", q.as_str());
        assert_eq!(
            query_param(&url, "a b").as_deref().map(String::as_str),
            None
        );
        assert_eq!(
            query_param(&url, "a%20b").as_deref().map(String::as_str),
            Some("c&d=é")
        );
        assert_eq!(
            query_param("https://x/r?code=OC-1+2#f", "code")
                .as_deref()
                .map(String::as_str),
            Some("OC-1 2")
        );
    }

    #[test]
    fn multipart_round_trip() {
        let (ct, body) = multipart(&[
            Part {
                name: "req",
                file_name: None,
                content_type: "application/json",
                data: b"{}",
            },
            Part {
                name: "certificate",
                file_name: Some("blob"),
                content_type: "application/octet-stream",
                data: b"line1\r\nline2",
            },
        ]);
        assert_eq!(multipart_part(&ct, &body, "req").unwrap(), b"{}");
        assert_eq!(
            multipart_part(&ct, &body, "certificate").unwrap(),
            b"line1\r\nline2"
        );
        // Without a Content-Type, the first line gives the boundary.
        assert_eq!(multipart_part("", &body, "req").unwrap(), b"{}");
        assert_eq!(multipart_part(&ct, &body, "nope"), None);
    }

    #[test]
    fn signature_replies() {
        assert_eq!(
            signature_for(br#"[{"other":"aa","ABCD":"0b0c"}]"#, "abcd").unwrap(),
            vec![0x0b, 0x0c]
        );
        assert_eq!(
            signature_for(br#"{"abcd":"ff"}"#, "abcd").unwrap(),
            vec![0xff]
        );
        assert!(signature_for(br#"[{"other":"aa"}]"#, "abcd").is_err());
        assert!(signature_for(br#"[{"abcd":"xyz"}]"#, "abcd").is_err());
    }
}
