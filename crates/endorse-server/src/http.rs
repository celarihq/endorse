//! HTTP/1.1 in front of a [`Server`]. It serves plain HTTP: a proxy in
//! front of it ends TLS. Every answer is JSON, never cached, and binary
//! values in it are standard base64 with padding.
//!
//! | Request | Answer |
//! |---|---|
//! | `GET /v1/health` | `{"ok":true}`, with no token needed |
//! | `GET /v1/keys` | the keys the caller may sign with |
//! | `POST /v1/keys/{name}/signatures` | a new ticket |
//! | `GET /v1/tickets/{id}` | the ticket, once finished or after a wait |
//! | `DELETE /v1/tickets/{id}` | the ticket, its waiting items withdrawn |
//! | `GET /v1/log` | the audit log's public keys and latest checkpoint |
//! | `GET /v1/log/consistency?from=N` | the proof that the log's first N lines are the start of it now, and its latest checkpoint |
//!
//! A signed item comes with `log`: its audit log line, the line's place in
//! the log's tree, the inclusion proof and the checkpoint it is under.
//!
//! Every call into the core runs on a blocking thread: checking a token can
//! fetch an issuer's keys, and a submission waits for its signatures.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64ct::{Base64, Encoding};
use endorse_core::{DigestAlgorithm, KeyAlgorithm, Scheme};
use endorse_keys::redact;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::{Body, Bytes, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::{
    Consistency, Error, Item, ItemState, KeyInfo, Listen, OwnedRequest, Peer, Refusal, RefusalKind,
    Server, TicketView, short,
};

/// The largest request body taken.
const MAX_BODY: usize = 1024 * 1024;
/// How long a client has to send a request's headers.
const HEADERS_TIME: Duration = Duration::from_secs(10);
/// How long a client has to send a request's body.
const BODY_TIME: Duration = Duration::from_secs(30);
/// The most connections served at once; more wait to be accepted.
const MAX_CONNECTIONS: usize = 256;
/// The longest `Idempotency-Key`, in characters.
const MAX_IDEMPOTENCY_KEY: usize = 128;
/// The longest file name an item may give, in bytes.
const MAX_FILE: usize = 1024;
/// The most an Authenticode item's signed attributes and content may be,
/// in bytes once decoded. endorse's attributes are a few hundred bytes,
/// most of it the description and URL; its content, the file's digest and
/// what kind of file it is, about a hundred.
const MAX_ATTRIBUTES: usize = 4096;
const MAX_CONTENT: usize = 512;
/// The most of serde's message about a body that isn't JSON that is echoed,
/// in characters: it may quote the body.
const MAX_JSON_ERROR: usize = 200;
/// When to try again after `503 Service Unavailable`, in seconds.
const UNAVAILABLE_RETRY_SECS: u64 = 5;
/// What a caller is told when a handler fails; what went wrong is the
/// server's to know.
const INTERNAL: &str = "the server failed to handle the request";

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

/// A scheme's name on the wire, such as `rsa-pkcs1-sha256`; `None` for a
/// scheme the wire has no name for.
pub fn scheme_name(scheme: Scheme) -> Option<&'static str> {
    SCHEMES
        .iter()
        .find(|(_, s)| *s == scheme)
        .map(|(name, _)| *name)
}

/// The scheme a name on the wire stands for.
pub fn parse_scheme(name: &str) -> Option<Scheme> {
    SCHEMES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, scheme)| *scheme)
}

fn algorithm_name(algorithm: KeyAlgorithm) -> Option<&'static str> {
    ALGORITHMS
        .iter()
        .find(|(_, a)| *a == algorithm)
        .map(|(name, _)| *name)
}

/// How the server answers.
#[derive(Debug, Clone)]
pub struct Options {
    /// How long a submission, or a look at a ticket, waits for the ticket
    /// to finish before answering with what it has.
    pub wait: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            wait: Duration::from_secs(20),
        }
    }
}

/// Serves `server` on each of its `[[listen]]` addresses until the process
/// ends. An error only if an address can't be listened on.
pub async fn serve(server: Arc<Server>, options: Options) -> Result<(), Error> {
    Listening::bind(server, options).await?.run().await;
    Ok(())
}

/// A server's addresses, listened on but not yet served.
pub struct Listening {
    shared: Arc<Shared>,
    listeners: Vec<(TcpListener, Arc<Listen>)>,
}

/// What every request needs.
struct Shared {
    server: Arc<Server>,
    wait: Duration,
}

impl Listening {
    /// Listens on each of the server's `[[listen]]` addresses.
    pub async fn bind(server: Arc<Server>, options: Options) -> Result<Self, Error> {
        let mut listeners = Vec::new();
        for listen in server.listeners() {
            let failed = |e: std::io::Error| {
                Error(redact::text(&format!(
                    "listening on {}: {e}",
                    listen.address
                )))
            };
            let listener = TcpListener::bind(listen.address).await.map_err(failed)?;
            let address = listener.local_addr().map_err(failed)?;
            server.note(&format!("serving plain HTTP on {address}"));
            if !address.ip().is_loopback() {
                server.note(&format!(
                    "warning: {address} isn't a loopback address, and this server serves plain \
                     HTTP there; only the proxy that ends TLS should be able to reach it"
                ));
            }
            listeners.push((listener, Arc::new(listen.clone())));
        }
        Ok(Self {
            shared: Arc::new(Shared {
                server,
                wait: options.wait,
            }),
            listeners,
        })
    }

    /// The addresses listened on, with the ports the system chose for any
    /// given as 0.
    pub fn addresses(&self) -> Vec<SocketAddr> {
        self.listeners
            .iter()
            .filter_map(|(listener, _)| listener.local_addr().ok())
            .collect()
    }

    /// Serves until the process ends.
    pub async fn run(self) {
        self.run_until(std::future::pending()).await;
    }

    /// Serves until `stop` finishes; connections already open carry on as
    /// long as the runtime does.
    pub(crate) async fn run_until(self, stop: impl Future<Output = ()>) {
        let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let tasks: Vec<_> = self
            .listeners
            .into_iter()
            .map(|(listener, listen)| {
                tokio::spawn(accept(
                    listener,
                    listen,
                    self.shared.clone(),
                    connections.clone(),
                ))
            })
            .collect();
        stop.await;
        for task in tasks {
            task.abort();
        }
    }
}

/// Accepts connections on `listener` for as long as it is polled.
async fn accept(
    listener: TcpListener,
    listen: Arc<Listen>,
    shared: Arc<Shared>,
    connections: Arc<Semaphore>,
) {
    loop {
        // Past the limit, a connection waits in the listener's backlog.
        let Ok(permit) = connections.clone().acquire_owned().await else {
            return;
        };
        let (stream, remote) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                shared
                    .server
                    .note(&format!("error: accepting a connection: {e}"));
                // Out of file handles, say: a moment's pause rather than a
                // loop that spins.
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let shared = shared.clone();
        let listen = listen.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let service = service_fn(move |request| {
                let shared = shared.clone();
                let listen = listen.clone();
                async move { Ok::<_, Infallible>(shared.answer(request, remote, &listen).await) }
            });
            let mut builder = http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(HEADERS_TIME);
            // Without `with_upgrades`, a request to upgrade the connection
            // is answered as any other. An error here is the client's: a
            // request that isn't HTTP, a timeout, a connection dropped.
            let _ = builder
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

type Answer = Response<Full<Bytes>>;

/// What a request asks for, by its path.
enum Route {
    Health,
    Keys,
    Sign(String),
    Ticket(String),
    Log,
    Consistency,
}

impl Route {
    fn parse(path: &str) -> Option<Self> {
        let parts: Vec<&str> = path.strip_prefix("/v1/")?.split('/').collect();
        Some(match parts.as_slice() {
            ["health"] => Self::Health,
            ["keys"] => Self::Keys,
            ["log"] => Self::Log,
            ["log", "consistency"] => Self::Consistency,
            ["keys", name, "signatures"] => Self::Sign(decode(name)?),
            ["tickets", id] => Self::Ticket(decode(id)?),
            _ => return None,
        })
    }

    fn methods(&self) -> &'static [Method] {
        match self {
            Self::Health | Self::Keys | Self::Log | Self::Consistency => &[Method::GET],
            Self::Sign(_) => &[Method::POST],
            Self::Ticket(_) => &[Method::GET, Method::DELETE],
        }
    }
}

/// A path segment with its percent-escapes decoded; `None` if it is empty,
/// badly escaped or not UTF-8.
fn decode(segment: &str) -> Option<String> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes.get(i + 1..i + 3)?;
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            out.push(u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok().filter(|s| !s.is_empty())
}

impl Shared {
    async fn answer(
        self: Arc<Self>,
        request: Request<Incoming>,
        remote: SocketAddr,
        listen: &Listen,
    ) -> Answer {
        match self.route(request, remote, listen).await {
            Ok(answer) | Err(answer) => answer,
        }
    }

    async fn route(
        &self,
        request: Request<Incoming>,
        remote: SocketAddr,
        listen: &Listen,
    ) -> Result<Answer, Answer> {
        let (parts, body) = request.into_parts();
        let Some(route) = Route::parse(parts.uri.path()) else {
            return Err(error(StatusCode::NOT_FOUND, "there's nothing at this path"));
        };
        let methods = route.methods();
        if !methods.contains(&parts.method) {
            let names: Vec<&str> = methods.iter().map(Method::as_str).collect();
            let allow = names.join(", ");
            let mut answer = error(
                StatusCode::METHOD_NOT_ALLOWED,
                &format!("this path takes only {}", names.join(" or ")),
            );
            set(&mut answer, header::ALLOW, &allow);
            return Err(answer);
        }
        if let Route::Health = route {
            return Ok(health());
        }

        let peer = peer_of(remote, listen, &parts.headers);
        let bearer = bearer(&parts.headers)?;
        let who = {
            let peer = peer.clone();
            self.blocking(move |server| server.authenticate(&bearer, &peer))
                .await?
                .map_err(refused)?
        };
        let wait = self.wait;
        match route {
            Route::Health => Ok(health()),
            Route::Keys => {
                let keys = self.blocking(move |server| server.keys(&who)).await?;
                let keys: Vec<Value> = keys.iter().filter_map(key_json).collect();
                Ok(json(StatusCode::OK, &json!({ "keys": keys })))
            }
            Route::Log => {
                let (keys, checkpoint) = self
                    .blocking(|server| (server.log_keys(), server.log_checkpoint()))
                    .await?;
                Ok(json(
                    StatusCode::OK,
                    &json!({ "keys": keys, "checkpoint": checkpoint }),
                ))
            }
            Route::Consistency => {
                let from = consistency_from(parts.uri.query())
                    .map_err(|e| error(StatusCode::BAD_REQUEST, &e))?;
                let found = self
                    .blocking(move |server| server.log_consistency(from))
                    .await?;
                Ok(consistency(from, found))
            }
            Route::Sign(key) => {
                let idempotency_key = idempotency_key(&parts.headers)?;
                let body = read_body(body).await?;
                let items = items(&body).map_err(|e| error(StatusCode::BAD_REQUEST, &e))?;
                self.blocking(move |server| {
                    server.submit(&who, &key, items, idempotency_key.as_deref(), wait, &peer)
                })
                .await?
                .map(ticket)
                .map_err(refused)
            }
            Route::Ticket(id) => {
                let cancel = parts.method == Method::DELETE;
                self.blocking(move |server| {
                    if cancel {
                        server.cancel(&who, &id)
                    } else {
                        server.ticket(&who, &id, wait)
                    }
                })
                .await?
                .map(ticket)
                .map_err(refused)
            }
        }
    }

    /// Runs `f` on a blocking thread. A panic in it is the server's
    /// failure, told to the caller in a fixed message.
    async fn blocking<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Server) -> T + Send + 'static,
    ) -> Result<T, Answer> {
        let server = self.server.clone();
        tokio::task::spawn_blocking(move || f(&server))
            .await
            .map_err(|_| {
                self.server.note(
                    "error: handling a request failed unexpectedly; the caller was told the \
                     server failed",
                );
                error(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL)
            })
    }
}

/// Where a request came from: the connection's address and, when that is
/// the listener's trusted proxy, the client's address as the proxy says it.
/// That is the listener's `client_address_header`, when it names one, and
/// nothing unless the request has exactly one of it holding an IP address;
/// otherwise the last entry of the last `X-Forwarded-For`, the one the
/// proxy added itself. Entries before it are whatever the client sent.
fn peer_of(remote: SocketAddr, listen: &Listen, headers: &HeaderMap) -> Peer {
    // A proxy reaching a dual-stack listener over IPv4 shows as an
    // IPv4-mapped IPv6 address.
    let from_proxy = listen
        .trusted_proxy
        .is_some_and(|proxy| proxy == remote.ip().to_canonical());
    let forwarded_for = from_proxy
        .then(|| match &listen.client_address_header {
            Some(name) => {
                let mut values = headers.get_all(name.as_str()).iter();
                let value = values.next()?;
                if values.next().is_some() {
                    return None;
                }
                value.to_str().ok()?.trim().parse().ok()
            }
            None => headers
                .get_all("x-forwarded-for")
                .iter()
                .next_back()?
                .to_str()
                .ok()?
                .rsplit(',')
                .next()?
                .trim()
                .parse()
                .ok(),
        })
        .flatten();
    Peer {
        address: remote,
        forwarded_for,
    }
}

/// The token of an `Authorization: Bearer` header, wiped when dropped.
fn bearer(headers: &HeaderMap) -> Result<Zeroizing<String>, Answer> {
    let unauthenticated = |message: &str| unauthenticated(error(StatusCode::UNAUTHORIZED, message));
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Err(unauthenticated(
            "this needs a bearer token in the Authorization header",
        ));
    };
    if values.next().is_some() {
        return Err(unauthenticated(
            "give one Authorization header, not several",
        ));
    }
    let token = value
        .to_str()
        .ok()
        .and_then(|text| text.split_once(' '))
        .filter(|(scheme, token)| {
            scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() && !token.contains(' ')
        })
        .map(|(_, token)| Zeroizing::new(token.to_string()));
    token.ok_or_else(|| {
        unauthenticated("the Authorization header must be \"Bearer\", a space and the token")
    })
}

/// The `Idempotency-Key` header, if there is one.
fn idempotency_key(headers: &HeaderMap) -> Result<Option<String>, Answer> {
    let mut values = headers.get_all("idempotency-key").iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let bad = || {
        error(
            StatusCode::BAD_REQUEST,
            &format!(
                "the Idempotency-Key header must be 1 to {MAX_IDEMPOTENCY_KEY} printable ASCII \
                 characters"
            ),
        )
    };
    if values.next().is_some() {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "give one Idempotency-Key header, not several",
        ));
    }
    let bytes = value.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_IDEMPOTENCY_KEY
        || !bytes.iter().all(|b| (b' '..=b'~').contains(b))
    {
        return Err(bad());
    }
    std::str::from_utf8(bytes)
        .map(|key| Some(key.to_string()))
        .map_err(|_| bad())
}

/// The whole of a request's body, up to [`MAX_BODY`] and [`BODY_TIME`].
async fn read_body(body: Incoming) -> Result<Bytes, Answer> {
    let too_large = || {
        error(
            StatusCode::PAYLOAD_TOO_LARGE,
            &format!("the request's body is over {MAX_BODY} bytes"),
        )
    };
    // A body whose Content-Length is too much is refused before any of it
    // arrives; one sent in chunks, once it passes the limit.
    if body.size_hint().lower() > MAX_BODY as u64 {
        return Err(too_large());
    }
    let read = Limited::new(body, MAX_BODY).collect();
    match tokio::time::timeout(BODY_TIME, read).await {
        Ok(Ok(collected)) => Ok(collected.to_bytes()),
        Ok(Err(e)) if e.downcast_ref::<LengthLimitError>().is_some() => Err(too_large()),
        Ok(Err(_)) => Err(error(
            StatusCode::BAD_REQUEST,
            "the request's body couldn't be read",
        )),
        Err(_) => Err(error(
            StatusCode::REQUEST_TIMEOUT,
            &format!(
                "the request's body took more than {} seconds to arrive",
                BODY_TIME.as_secs()
            ),
        )),
    }
}

fn health() -> Answer {
    json(StatusCode::OK, &json!({ "ok": true }))
}

/// What `from` must be, said whenever it isn't.
const FROM: &str = "`from` must be the number of lines of a checkpoint you hold: a whole number \
                    in decimal, with no sign, up to 18446744073709551615";

/// The `from` of `GET /v1/log/consistency`, its only parameter.
fn consistency_from(query: Option<&str>) -> Result<u64, String> {
    let mut from = None;
    for pair in query
        .unwrap_or_default()
        .split('&')
        .filter(|p| !p.is_empty())
    {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if name != "from" {
            let name: String = name.chars().take(100).collect();
            return Err(format!("this path takes only `from`, not {name:?}"));
        }
        if from.replace(value).is_some() {
            return Err(format!("give `from` once, not several times; {FROM}"));
        }
    }
    let value = from.ok_or_else(|| format!("this path needs `from`: {FROM}"))?;
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FROM.into());
    }
    value.parse().map_err(|_| FROM.into())
}

/// The answer to someone who holds a checkpoint of `from` lines: the proof
/// from it to the log now, or 409 when the log has fewer lines than that.
/// Either way with the latest checkpoint, the server's own signed word on
/// how many lines the log has.
fn consistency(from: u64, found: Consistency) -> Answer {
    let Consistency {
        size,
        proof,
        checkpoint,
    } = found;
    match proof {
        Some(proof) => json(
            StatusCode::OK,
            &json!({
                "from": from,
                "size": size,
                "proof": proof
                    .iter()
                    .map(|hash| Base64::encode_string(hash))
                    .collect::<Vec<_>>(),
                "checkpoint": checkpoint,
            }),
        ),
        None => json(
            StatusCode::CONFLICT,
            &json!({
                "error": format!("the log has {size} lines, fewer than the {from} asked about"),
                "size": size,
                "checkpoint": checkpoint,
            }),
        ),
    }
}

/// A signing request's body.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignBody {
    items: Vec<WireItem>,
}

/// An item as sent; which fields it needs depends on its format.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireItem {
    scheme: String,
    format: String,
    content: Option<String>,
    attributes: Option<String>,
    hash: Option<String>,
    signature: Option<String>,
    trusted_comment: Option<String>,
    file: Option<String>,
}

/// The items of a signing request's body.
fn items(body: &[u8]) -> Result<Vec<Item>, String> {
    let body: SignBody = serde_json::from_slice(body).map_err(|e| {
        let e: String = e.to_string().chars().take(MAX_JSON_ERROR).collect();
        format!("the body isn't a signing request's JSON: {e}")
    })?;
    body.items
        .into_iter()
        .enumerate()
        .map(|(i, wire)| item(wire).map_err(|e| format!("item {}: {e}", i + 1)))
        .collect()
}

fn item(wire: WireItem) -> Result<Item, String> {
    let scheme = parse_scheme(&wire.scheme).ok_or_else(|| {
        let names: Vec<&str> = SCHEMES.iter().map(|(name, _)| *name).collect();
        format!(
            "the scheme {:?} isn't one of {}",
            short(&wire.scheme),
            names.join(", ")
        )
    })?;
    let format = wire.format.as_str();
    let needs: &[&str] = match format {
        "authenticode" => &["content", "attributes"],
        "minisign-hash" => &["hash"],
        "minisign-global" => &["hash", "signature", "trusted_comment"],
        _ => {
            return Err(format!(
                "the format {:?} isn't \"authenticode\", \"minisign-hash\" or \
                 \"minisign-global\"",
                short(format)
            ));
        }
    };
    for (field, given) in [
        ("content", wire.content.is_some()),
        ("attributes", wire.attributes.is_some()),
        ("hash", wire.hash.is_some()),
        ("signature", wire.signature.is_some()),
        ("trusted_comment", wire.trusted_comment.is_some()),
    ] {
        match (needs.contains(&field), given) {
            (true, false) => return Err(format!("a {format} item needs `{field}`")),
            (false, true) => return Err(format!("a {format} item has no `{field}`")),
            _ => {}
        }
    }
    let bytes = |field: &str, value: Option<&str>| {
        Base64::decode_vec(value.unwrap_or_default())
            .map_err(|_| format!("`{field}` isn't standard base64 with padding"))
    };
    let exactly_64 = |field: &str, value: Option<&str>| -> Result<[u8; 64], String> {
        bytes(field, value)?
            .try_into()
            .map_err(|v: Vec<u8>| format!("`{field}` is {} bytes, not 64", v.len()))
    };
    // An item waits in memory until it is signed, up to 1024 of them on a
    // key, so what it carries is held to what endorse sends, with room.
    let at_most = |field: &str, value: Option<&str>, limit: usize| {
        let decoded = bytes(field, value)?;
        if decoded.len() > limit {
            return Err(format!(
                "`{field}` is {} bytes once decoded, more than the {limit} it may be",
                decoded.len()
            ));
        }
        Ok(decoded)
    };
    let request = match format {
        "authenticode" => OwnedRequest::Authenticode {
            content: at_most("content", wire.content.as_deref(), MAX_CONTENT)?,
            attributes: at_most("attributes", wire.attributes.as_deref(), MAX_ATTRIBUTES)?,
        },
        "minisign-hash" => OwnedRequest::MinisignHash {
            hash: exactly_64("hash", wire.hash.as_deref())?,
        },
        _ => OwnedRequest::MinisignGlobal {
            hash: exactly_64("hash", wire.hash.as_deref())?,
            signature: exactly_64("signature", wire.signature.as_deref())?,
            trusted_comment: wire.trusted_comment.unwrap_or_default(),
        },
    };
    // The name goes into the log line as given, so it is kept short and to
    // one line.
    if let Some(file) = &wire.file {
        if file.len() > MAX_FILE {
            return Err(format!(
                "`file` is {} bytes, more than the {MAX_FILE} it may be",
                file.len()
            ));
        }
        if file.chars().any(char::is_control) {
            return Err("`file` holds a control character".into());
        }
    }
    Ok(Item {
        scheme,
        request,
        file: wire.file,
    })
}

/// A key as `GET /v1/keys` lists it; `None` for a key of a type the wire
/// has no name for, which no client could use.
fn key_json(key: &KeyInfo) -> Option<Value> {
    Some(json!({
        "name": key.name,
        "format": key.format.name(),
        "algorithm": algorithm_name(key.algorithm)?,
        "public_key": Base64::encode_string(&key.public_key),
        "certificates": key
            .certificates
            .iter()
            .map(|der| Base64::encode_string(der))
            .collect::<Vec<_>>(),
    }))
}

/// A ticket: 200 once finished, else 202 with when to check back.
fn ticket(view: TicketView) -> Answer {
    let items: Vec<Value> = view
        .items
        .iter()
        .map(|item| match item {
            ItemState::Waiting => json!({ "state": "waiting" }),
            // The line goes as it is in the log: any change would spoil
            // its proof.
            ItemState::Done { signature, receipt } => json!({
                "state": "done",
                "signature": Base64::encode_string(signature),
                "log": {
                    "index": receipt.index,
                    "size": receipt.size,
                    "line": receipt.line,
                    "proof": receipt
                        .proof
                        .iter()
                        .map(|hash| Base64::encode_string(hash))
                        .collect::<Vec<_>>(),
                    "checkpoint": receipt.checkpoint,
                },
            }),
            // Hidden where it was made, by the key's worker.
            ItemState::Failed { message } => json!({
                "state": "failed",
                "message": message,
            }),
        })
        .collect();
    let mut body = json!({
        "ticket": view.id,
        "finished": view.finished,
        "items": items,
    });
    if view.finished {
        return json(StatusCode::OK, &body);
    }
    let check_back = view.check_back.unwrap_or(1);
    body["check_back"] = check_back.into();
    let mut answer = json(StatusCode::ACCEPTED, &body);
    set(&mut answer, header::RETRY_AFTER, &check_back.to_string());
    answer
}

/// A refusal from the core, as an answer.
fn refused(refusal: Refusal) -> Answer {
    let status = match refusal.kind {
        RefusalKind::Unauthenticated => StatusCode::UNAUTHORIZED,
        RefusalKind::Forbidden => StatusCode::FORBIDDEN,
        RefusalKind::NotFound => StatusCode::NOT_FOUND,
        RefusalKind::BadRequest => StatusCode::BAD_REQUEST,
        RefusalKind::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
    };
    let mut answer = error(status, &refusal.message);
    match refusal.kind {
        RefusalKind::Unauthenticated => answer = unauthenticated(answer),
        RefusalKind::Unavailable => {
            set(
                &mut answer,
                header::RETRY_AFTER,
                &UNAVAILABLE_RETRY_SECS.to_string(),
            );
        }
        RefusalKind::Forbidden | RefusalKind::NotFound | RefusalKind::BadRequest => {}
    }
    answer
}

fn unauthenticated(mut answer: Answer) -> Answer {
    set(&mut answer, header::WWW_AUTHENTICATE, "Bearer");
    answer
}

/// `{"error": message}`, as it is. Values the server filled in are hidden
/// where an error from its own work is made into text; hiding them here
/// would also change what the caller sent, and so tell the caller when a
/// guess it sent was one of them.
fn error(status: StatusCode, message: &str) -> Answer {
    json(status, &json!({ "error": message }))
}

fn json(status: StatusCode, body: &Value) -> Answer {
    let mut answer = Response::new(Full::new(Bytes::from(body.to_string())));
    *answer.status_mut() = status;
    set(&mut answer, header::CONTENT_TYPE, "application/json");
    set(&mut answer, header::CACHE_CONTROL, "no-store");
    answer
}

fn set(answer: &mut Answer, name: HeaderName, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        answer.headers_mut().insert(name, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheme_names_round_trip() {
        for (name, scheme) in SCHEMES {
            assert_eq!(scheme_name(scheme), Some(name));
            assert_eq!(parse_scheme(name), Some(scheme));
        }
        let mut names: Vec<&str> = SCHEMES.iter().map(|(name, _)| *name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), SCHEMES.len());
        for name in ["RSA-PKCS1-SHA256", "ecdsa", "", "ed25519 "] {
            assert_eq!(parse_scheme(name), None, "{name:?}");
        }
    }

    #[test]
    fn path_segments_are_decoded() {
        assert_eq!(decode("my%20key").as_deref(), Some("my key"));
        assert_eq!(decode("r%C3%A9").as_deref(), Some("ré"));
        for bad in ["", "%", "%2", "%zz", "%+1", "%FF"] {
            assert_eq!(decode(bad), None, "{bad:?}");
        }
    }
}
