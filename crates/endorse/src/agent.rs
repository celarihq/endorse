//! `endorse agent`: a background process that holds a profile's open key
//! (a Certum login, a token's PIN, a PFX password) for `endorse sign`
//! runs, as ssh-agent holds keys for ssh.
//!
//! An agent starts empty. The first client that finds it so gathers the
//! profile's inputs (at its terminal, or from the environment) and hands
//! them over; the agent opens the key with them and keeps it. Later
//! clients just sign. When a Certum login ends, the agent is empty again
//! and the next client logs in through it.
//!
//! Clients reach it over a Unix socket (Windows 10 1803 and later have
//! them too) in a folder only this user can open: `$XDG_RUNTIME_DIR` or
//! `~/.cache` on Linux, `$TMPDIR` on macOS, `%LOCALAPPDATA%` on Windows,
//! or `ENDORSE_AGENT_DIR` (which on Windows must be private already, since
//! only Unix gets its permissions set). There's one socket per
//! configuration file and profile. What's to be signed (a signature's
//! attributes, not the file) goes to the agent and signatures come back;
//! the key, PINs and tokens stay in its memory. It exits when stopped or
//! after a spell with nothing to do, never while it's answering a request.
//!
//! A client sends the structures a signature is made from (an Authenticode
//! signature's content and signed attributes, or Minisign's hash, first
//! signature and trusted comment), and the agent builds them again with
//! endorse's own code ([`endorse_core::request::check`]); anything that
//! comes out different is refused. For Authenticode, that means a process
//! that can reach the socket can have the key sign only what endorse
//! builds. For Minisign it can have any 64-byte value signed, since that is
//! what a Minisign signature of a file is made over, and so any file.
//!
//! Each connection is served on a thread of its own, up to
//! [`MAX_CONNECTIONS`] at once, so one client can't hold the agent for
//! another, even by sending part of a frame and stopping.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

use endorse_core::backend::{CryptoBackend, RustCrypto};
use endorse_core::request::{self, Request};
use endorse_core::{DigestAlgorithm, Error, KeyAlgorithm, KeySource, Scheme};
#[cfg(windows)]
use uds_windows::{UnixListener, UnixStream};
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};
use zeroize::Zeroizing;

/// Largest frame either side accepts.
const MAX_FRAME: usize = 1024 * 1024;
/// How long a frame may take to arrive once its first byte has, how long a
/// connection may wait between frames, and how long a reply may take to be
/// written. Opening a key (a Certum login) can take a while, and a client
/// waits through it for its reply, so this is generous.
const IO_TIMEOUT: Duration = Duration::from_secs(120);
/// The most connections the agent serves at once; one more is closed at
/// once.
const MAX_CONNECTIONS: usize = 32;

const OP_INFO: u8 = 1;
// 2 was a signature over a digest; it's retired, so an agent from an older
// build answers a signature request with "unknown request" rather than
// misreading it.
const OP_STOP: u8 = 3;
const OP_OPEN: u8 = 4;
// 5 was a signature over any message; it's retired too, so an older client
// gets "unknown request" and an agent signs only what it can check.
/// A signature over a request the agent checks first: the scheme, a
/// format byte, then the request (see `encode_request`).
const OP_SIGN_REQUEST: u8 = 6;

/// An Authenticode request: the content's length (u32, big-endian), the
/// content, then the attributes to the end of the frame.
const FORMAT_AUTHENTICODE: u8 = 1;
/// Minisign's first signature: the 64-byte hash.
const FORMAT_MINISIGN_HASH: u8 = 2;
/// Minisign's second: the hash, the first signature (64 bytes each), then
/// the trusted comment as UTF-8 to the end of the frame.
const FORMAT_MINISIGN_GLOBAL: u8 = 3;

const OK: u8 = 0;
const FAILED: u8 = 1;
/// The agent holds no key yet: a client should log in through it.
const EMPTY: u8 = 2;

/// The folder sockets live in. On Unix it's made private to this user; on
/// Windows its permissions are left as they are, which for the default
/// folder, in the user's own profile, are private already.
pub fn socket_dir() -> Result<PathBuf, String> {
    let dir = if let Some(dir) = std::env::var_os("ENDORSE_AGENT_DIR") {
        PathBuf::from(dir)
    } else {
        default_dir()
            .ok_or("there's no per-user folder for agent sockets; set ENDORSE_AGENT_DIR")?
    };
    std::fs::create_dir_all(&dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("making {} private: {e}", dir.display()))?;
    }
    Ok(dir)
}

fn default_dir() -> Option<PathBuf> {
    let from = |var: &str| {
        std::env::var_os(var)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if cfg!(windows) {
        from("LOCALAPPDATA").map(|d| d.join("endorse").join("agents"))
    } else if cfg!(target_os = "macos") {
        from("TMPDIR").map(|d| d.join("endorse-agents"))
    } else {
        from("XDG_RUNTIME_DIR")
            .map(|d| d.join("endorse"))
            .or_else(|| from("HOME").map(|d| d.join(".cache").join("endorse").join("agents")))
    }
}

/// The socket for `profile` of the configuration at `config`.
pub fn socket_path(config: &Path, profile: &str) -> Result<PathBuf, String> {
    let config = config
        .canonicalize()
        .unwrap_or_else(|_| config.to_path_buf());
    let id = format!("{}\n{profile}", config.display());
    let digest = RustCrypto::digest(DigestAlgorithm::Sha256, id.as_bytes());
    let short: String = digest.as_bytes()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let path = socket_dir()?.join(format!("agent-{short}.sock"));
    // sockaddr_un holds 108 bytes, ending with a NUL.
    let len = path.as_os_str().len();
    if len > 107 {
        return Err(format!(
            "the agent's socket path is {len} characters, more than Unix sockets allow (107); set ENDORSE_AGENT_DIR to a shorter folder"
        ));
    }
    Ok(path)
}

fn algorithm_code(a: KeyAlgorithm) -> u8 {
    match a {
        KeyAlgorithm::Rsa => 1,
        KeyAlgorithm::EcP256 => 2,
        KeyAlgorithm::EcP384 => 3,
        KeyAlgorithm::Ed25519 => 4,
        _ => 0,
    }
}

fn algorithm_of(code: u8) -> Option<KeyAlgorithm> {
    match code {
        1 => Some(KeyAlgorithm::Rsa),
        2 => Some(KeyAlgorithm::EcP256),
        3 => Some(KeyAlgorithm::EcP384),
        4 => Some(KeyAlgorithm::Ed25519),
        _ => None,
    }
}

fn digest_code(d: DigestAlgorithm) -> Option<u8> {
    match d {
        DigestAlgorithm::Sha256 => Some(1),
        DigestAlgorithm::Sha384 => Some(2),
        DigestAlgorithm::Sha512 => Some(3),
        _ => None,
    }
}

fn digest_of(code: u8) -> Option<DigestAlgorithm> {
    match code {
        1 => Some(DigestAlgorithm::Sha256),
        2 => Some(DigestAlgorithm::Sha384),
        3 => Some(DigestAlgorithm::Sha512),
        _ => None,
    }
}

/// A scheme on the wire: its kind, then its digest (0 for none).
fn scheme_code(scheme: Scheme) -> Option<[u8; 2]> {
    match scheme {
        Scheme::RsaPkcs1v15(d) => Some([1, digest_code(d)?]),
        Scheme::Ecdsa(d) => Some([2, digest_code(d)?]),
        Scheme::Ed25519 => Some([3, 0]),
        _ => None,
    }
}

fn scheme_of(kind: u8, digest: u8) -> Option<Scheme> {
    match kind {
        1 => Some(Scheme::RsaPkcs1v15(digest_of(digest)?)),
        2 => Some(Scheme::Ecdsa(digest_of(digest)?)),
        3 => (digest == 0).then_some(Scheme::Ed25519),
        _ => None,
    }
}

/// The whole `OP_SIGN_REQUEST` frame for `request` under `scheme`.
fn encode_request(scheme: Scheme, request: &Request<'_>) -> Result<Vec<u8>, Error> {
    let code = scheme_code(scheme).ok_or_else(|| {
        Error::Provider(format!("the agent can't be asked for {scheme} signatures"))
    })?;
    let mut out = vec![OP_SIGN_REQUEST];
    out.extend_from_slice(&code);
    match request {
        Request::Authenticode {
            content,
            attributes,
        } => {
            let len = u32::try_from(content.len()).map_err(|_| too_long())?;
            out.push(FORMAT_AUTHENTICODE);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(content);
            out.extend_from_slice(attributes);
        }
        Request::MinisignHash { hash } => {
            out.push(FORMAT_MINISIGN_HASH);
            out.extend_from_slice(&hash[..]);
        }
        Request::MinisignGlobal {
            hash,
            signature,
            trusted_comment,
        } => {
            out.push(FORMAT_MINISIGN_GLOBAL);
            out.extend_from_slice(&hash[..]);
            out.extend_from_slice(&signature[..]);
            out.extend_from_slice(trusted_comment.as_bytes());
        }
    }
    Ok(out)
}

fn too_long() -> Error {
    Error::Provider("the request is too long to sign through the agent".into())
}

/// The scheme and request in an `OP_SIGN_REQUEST` frame, after the op byte.
fn decode_request(payload: &[u8]) -> Result<(Scheme, Request<'_>), &'static str> {
    let [kind, digest, format, rest @ ..] = payload else {
        return Err("malformed request");
    };
    let scheme = scheme_of(*kind, *digest).ok_or("unknown signature scheme")?;
    let request = match *format {
        FORMAT_AUTHENTICODE => {
            let (len, rest) = rest.split_first_chunk::<4>().ok_or("malformed request")?;
            let len = u32::from_be_bytes(*len) as usize;
            if rest.len() < len {
                return Err("malformed request");
            }
            let (content, attributes) = rest.split_at(len);
            Request::Authenticode {
                content,
                attributes,
            }
        }
        FORMAT_MINISIGN_HASH => Request::MinisignHash {
            hash: rest.try_into().map_err(|_| "malformed request")?,
        },
        FORMAT_MINISIGN_GLOBAL => {
            let (hash, rest) = rest.split_first_chunk::<64>().ok_or("malformed request")?;
            let (signature, comment) = rest.split_first_chunk::<64>().ok_or("malformed request")?;
            Request::MinisignGlobal {
                hash,
                signature,
                trusted_comment: std::str::from_utf8(comment).map_err(|_| "malformed request")?,
            }
        }
        _ => return Err("malformed request"),
    };
    Ok((scheme, request))
}

fn write_frame(stream: &mut UnixStream, payload: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(payload.len()).map_err(|_| std::io::ErrorKind::InvalidInput)?;
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(payload)?;
    stream.flush()
}

/// The next frame, or `None` when the other side closed cleanly between
/// frames. Its first byte is waited for up to `timeout`; from then on the
/// whole frame must arrive within `timeout`, however it's split, so a
/// sender can't keep the wait going a byte at a time.
fn read_frame(
    stream: &mut UnixStream,
    timeout: Duration,
) -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut len = [0u8; 4];
    wait_up_to(stream, timeout);
    loop {
        match stream.read(&mut len[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let deadline = Instant::now() + timeout;
    read_by(stream, &mut len[1..], deadline)?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "bad frame length",
        ));
    }
    // Frames can carry inputs (a PIN, a code), so they're wiped after use.
    let mut payload = Zeroizing::new(vec![0u8; len]);
    read_by(stream, &mut payload, deadline)?;
    Ok(Some(payload))
}

/// Sets how long the next read of `stream` may wait. macOS refuses this
/// once the other side has closed, though what it sent can still be read:
/// the agent answers a request to stop and is gone before the reply is
/// read. So a refusal is left for the read to report, which then gives the
/// rest of what was sent, or the end.
fn wait_up_to(stream: &UnixStream, timeout: Duration) {
    let _ = stream.set_read_timeout(Some(timeout));
}

/// Fills `buf` from `stream` before `deadline`.
fn read_by(stream: &mut UnixStream, buf: &mut [u8], deadline: Instant) -> std::io::Result<()> {
    let mut at = 0;
    while at < buf.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the frame didn't arrive in time",
            ));
        }
        // A timeout below a millisecond could round to none, which waits
        // for ever.
        wait_up_to(stream, left.max(Duration::from_millis(1)));
        match stream.read(&mut buf[at..]) {
            Ok(0) => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => at += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// What `info` reports about the agent's key.
pub struct Info {
    pub algorithm: KeyAlgorithm,
    /// The key's DER SubjectPublicKeyInfo.
    pub public_key: Vec<u8>,
    /// Empty for a key with no certificate.
    pub chain: Vec<Certificate>,
    /// When its login ends, in seconds since 1970; then it's empty again.
    pub expires_at: Option<u64>,
    /// When it exits if nothing more is asked of it.
    pub idle_until: u64,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---- the agent ----

/// Binds the socket at `path`. An agent already listening there is an
/// error; a socket file left by one that died is replaced.
pub fn bind(path: &Path) -> Result<UnixListener, String> {
    if path.exists() {
        if UnixStream::connect(path).is_ok() {
            return Err("an agent is already running for this profile".into());
        }
        std::fs::remove_file(path)
            .map_err(|e| format!("removing the old socket {}: {e}", path.display()))?;
    }
    UnixListener::bind(path).map_err(|e| format!("listening on {}: {e}", path.display()))
}

/// Opens the profile's key from the inputs a client sent: the key, and
/// when its login ends.
pub type Opener<'a> = dyn FnMut(&[(String, Zeroizing<String>)]) -> Result<(Box<dyn KeySource>, Option<u64>), String>
    + Send
    + 'a;

/// The key the agent holds.
struct Held {
    key: Box<dyn KeySource>,
    chain: Vec<Vec<u8>>,
    expires_at: Option<u64>,
}

/// The key, if one is open, and what opens it.
struct KeyState<'a, 'o> {
    open: &'a mut Opener<'o>,
    /// Shared, so a signature is made without holding the lock.
    held: Option<Arc<Held>>,
}

impl KeyState<'_, '_> {
    /// Drops a login that has ended; the next client logs in.
    fn drop_ended(&mut self) {
        if self
            .held
            .as_ref()
            .is_some_and(|h| h.expires_at.is_some_and(|t| now() >= t))
        {
            self.held = None;
        }
    }
}

/// When the agent was last asked something, and how many requests it is
/// answering now.
struct Activity {
    /// Seconds since 1970.
    last_used: u64,
    busy: usize,
}

/// Whether the agent has had nothing to do for `idle` by `now`: it is
/// answering no request, and the last one ended that long ago.
fn idle_over(activity: &Activity, idle: Duration, now: u64) -> bool {
    activity.busy == 0 && now >= activity.last_used.saturating_add(idle.as_secs())
}

/// What the agent's connections share.
struct Agent<'a, 'o> {
    idle: Duration,
    io_timeout: Duration,
    /// A login holds this lock until it ends, and every request that needs
    /// the key takes it first, so a client that arrives during a login
    /// waits for it and finds the key open: only one login happens at a
    /// time.
    key: Mutex<KeyState<'a, 'o>>,
    activity: Mutex<Activity>,
    connections: AtomicUsize,
    /// Removes the socket and exits; a test's does nothing.
    stop: &'a (dyn Fn() + Sync),
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic in one connection's request leaves the state as it was.
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Closes its connection's place among the [`MAX_CONNECTIONS`] when the
/// connection ends, however it ends.
struct Counted<'a>(&'a AtomicUsize);

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Marks a request as being answered while it lives, so the idle watchdog
/// leaves the agent running.
struct Busy<'a>(&'a Mutex<Activity>);

impl<'a> Busy<'a> {
    fn start(activity: &'a Mutex<Activity>) -> Self {
        let mut a = lock(activity);
        a.busy += 1;
        a.last_used = now();
        drop(a);
        Self(activity)
    }
}

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        let mut a = lock(self.0);
        a.busy -= 1;
        a.last_used = now();
    }
}

impl<'a, 'o> Agent<'a, 'o> {
    fn new(
        idle: Duration,
        io_timeout: Duration,
        open: &'a mut Opener<'o>,
        stop: &'a (dyn Fn() + Sync),
    ) -> Self {
        Self {
            idle,
            io_timeout,
            key: Mutex::new(KeyState { open, held: None }),
            activity: Mutex::new(Activity {
                last_used: now(),
                busy: 0,
            }),
            connections: AtomicUsize::new(0),
            stop,
        }
    }

    /// Serves each connection on `listener` on a thread of its own, up to
    /// [`MAX_CONNECTIONS`] at once; returns only if the listener fails.
    fn run(&self, listener: UnixListener) {
        std::thread::scope(|s| {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                // Only this loop adds to the count, so it can't pass the
                // limit between the check and the add.
                if self.connections.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
                    drop(stream);
                    continue;
                }
                self.connections.fetch_add(1, Ordering::SeqCst);
                let counted = Counted(&self.connections);
                s.spawn(move || {
                    let _counted = counted;
                    self.connection(stream);
                });
            }
        });
    }

    /// Answers one client's requests until it closes the connection, waits
    /// longer than the timeout between frames, or sends one too slowly.
    fn connection(&self, mut stream: UnixStream) {
        let _ = stream.set_write_timeout(Some(self.io_timeout));
        while let Ok(Some(request)) = read_frame(&mut stream, self.io_timeout) {
            let busy = Busy::start(&self.activity);
            let (reply, stop) = self.answer(&request);
            let _ = write_frame(&mut stream, &reply);
            drop(busy);
            if stop {
                (self.stop)();
            }
        }
    }

    /// Exits once the agent has had nothing to do for its idle time.
    fn watch(&self) {
        loop {
            std::thread::sleep(Duration::from_secs(1));
            let activity = lock(&self.activity);
            if idle_over(&activity, self.idle, now()) {
                // Still holding the lock, so no request starts meanwhile.
                (self.stop)();
            }
        }
    }

    /// The key, once any login in progress has ended; `None` if none is
    /// open.
    fn held(&self) -> Option<Arc<Held>> {
        let mut state = lock(&self.key);
        state.drop_ended();
        state.held.clone()
    }
}

/// Serves on `listener`, opening the key with `open` when a client asks,
/// until stopped or idle for `idle`; then removes the socket and exits.
/// Clients are served at once, each on its own connection; only one login
/// happens at a time, and a client that finds the agent empty while
/// another logs in waits for it and finds the key open.
pub fn serve(listener: UnixListener, path: PathBuf, idle: Duration, open: &mut Opener<'_>) -> ! {
    let stop = || {
        let _ = std::fs::remove_file(&path);
        std::process::exit(0);
    };
    let agent = Agent::new(idle, IO_TIMEOUT, open, &stop);
    std::thread::scope(|s| {
        s.spawn(|| agent.watch());
        // Only a listener that fails ends this; nothing more can be served.
        agent.run(listener);
        stop();
    });
    std::process::exit(0)
}

/// A failure reply. Every message the agent sends a client is built here,
/// so this is where the values it filled in are kept out of them.
fn failed(message: &str) -> Vec<u8> {
    let mut out = vec![FAILED];
    out.extend_from_slice(crate::redact::text(message).as_bytes());
    out
}

impl Agent<'_, '_> {
    /// The reply to one request, and whether to stop afterwards.
    fn answer(&self, request: &[u8]) -> (Vec<u8>, bool) {
        match request.split_first() {
            Some((&OP_INFO, [])) => (self.info(), false),
            Some((&OP_SIGN_REQUEST, payload)) => (self.sign(payload), false),
            Some((&OP_OPEN, inputs)) => (self.log_in(inputs), false),
            Some((&OP_STOP, [])) => (vec![OK], true),
            _ => (failed("unknown request"), false),
        }
    }

    fn info(&self) -> Vec<u8> {
        let Some(h) = self.held() else {
            return vec![EMPTY];
        };
        // OK, key type, login end, idle end, public key, certificates.
        let mut out = vec![OK, algorithm_code(h.key.key_algorithm())];
        out.extend_from_slice(&h.expires_at.unwrap_or(0).to_be_bytes());
        let idle_until = lock(&self.activity).last_used + self.idle.as_secs();
        out.extend_from_slice(&idle_until.to_be_bytes());
        let public = h.key.public_key();
        out.extend_from_slice(&(public.len() as u32).to_be_bytes());
        out.extend_from_slice(public);
        out.extend_from_slice(&(h.chain.len() as u16).to_be_bytes());
        for der in &h.chain {
            out.extend_from_slice(&(der.len() as u32).to_be_bytes());
            out.extend_from_slice(der);
        }
        out
    }

    /// Signs a request once it's checked, without holding the key's lock,
    /// so clients sign at once.
    fn sign(&self, payload: &[u8]) -> Vec<u8> {
        let Some(h) = self.held() else {
            return vec![EMPTY];
        };
        let (scheme, request) = match decode_request(payload) {
            Ok(r) => r,
            Err(e) => return failed(e),
        };
        if let Err(e) = request::check::<RustCrypto>(&request, scheme, h.key.as_ref()) {
            return failed(&e.marked());
        }
        match h.key.sign_request(scheme, &request) {
            Ok(signature) => {
                let mut out = vec![OK];
                out.extend_from_slice(&signature);
                out
            }
            Err(e) => failed(&e.marked()),
        }
    }

    /// Opens the key with a client's inputs, holding the key's lock until
    /// the login ends.
    fn log_in(&self, inputs: &[u8]) -> Vec<u8> {
        let mut state = lock(&self.key);
        state.drop_ended();
        if state.held.is_some() {
            // Someone else logged in first; these inputs aren't needed.
            return vec![OK];
        }
        let inputs = match std::str::from_utf8(inputs)
            .map_err(|_| "malformed inputs".to_string())
            .and_then(decode_inputs)
        {
            Ok(i) => i,
            Err(e) => return failed(&e),
        };
        let opened = (state.open)(&inputs).and_then(|(key, expires_at)| {
            let chain = key
                .certificates()
                .iter()
                .map(|c| c.to_der().map_err(|e| e.to_string()))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Held {
                key,
                chain,
                expires_at,
            })
        });
        match opened {
            Ok(h) => {
                state.held = Some(Arc::new(h));
                vec![OK]
            }
            Err(e) => failed(&e),
        }
    }
}

// ---- clients ----

/// A reply from the agent.
enum Reply {
    Ok(Vec<u8>),
    /// It holds no key yet.
    Empty,
}

fn not_running(profile: &str) -> String {
    format!(
        "no agent is running for profile \"{}\"",
        endorse_core::mark::written(profile)
    )
}

fn connect(path: &Path, profile: &str) -> Result<UnixStream, String> {
    let stream = UnixStream::connect(path).map_err(|_| not_running(profile))?;
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .and_then(|()| stream.set_write_timeout(Some(IO_TIMEOUT)))
        .map_err(|e| format!("the agent's socket: {e}"))?;
    Ok(stream)
}

/// Whether an agent answers at `path`.
pub fn running(path: &Path) -> bool {
    UnixStream::connect(path).is_ok()
}

/// Sends one request and returns the reply.
fn call(stream: &mut UnixStream, request: &[u8]) -> Result<Reply, String> {
    write_frame(stream, request).map_err(|e| format!("talking to the agent: {e}"))?;
    let reply = read_frame(stream, IO_TIMEOUT)
        .map_err(|e| format!("talking to the agent: {e}"))?
        .ok_or("the agent closed the connection")?;
    match reply.split_first() {
        Some((&OK, rest)) => Ok(Reply::Ok(rest.to_vec())),
        Some((&EMPTY, [])) => Ok(Reply::Empty),
        // The agent took the values it filled in out of its message itself
        // ([`failed`]), and the marks around its files' text went with
        // them; so all of it is taken as written here, and this process's
        // own record isn't compared with the files' text it quotes.
        Some((&FAILED, message)) => Err(endorse_core::mark::written(&String::from_utf8_lossy(
            message,
        ))),
        _ => Err("the agent's reply isn't understood".into()),
    }
}

fn parse_info(reply: &[u8]) -> Option<Info> {
    let (&alg, rest) = reply.split_first()?;
    let algorithm = algorithm_of(alg)?;
    let expires_at = u64::from_be_bytes(rest.get(..8)?.try_into().ok()?);
    let idle_until = u64::from_be_bytes(rest.get(8..16)?.try_into().ok()?);
    let public_len = u32::from_be_bytes(rest.get(16..20)?.try_into().ok()?) as usize;
    let mut at: usize = 20;
    let public_key = rest.get(at..at.checked_add(public_len)?)?.to_vec();
    at += public_len;
    if KeyAlgorithm::of_spki(&public_key) != Some(algorithm) {
        return None;
    }
    let count = u16::from_be_bytes(rest.get(at..at + 2)?.try_into().ok()?);
    at += 2;
    let mut chain = Vec::new();
    for _ in 0..count {
        let len = u32::from_be_bytes(rest.get(at..at + 4)?.try_into().ok()?) as usize;
        at += 4;
        chain.push(Certificate::from_der(rest.get(at..at.checked_add(len)?)?).ok()?);
        at += len;
    }
    (at == rest.len()).then_some(Info {
        algorithm,
        public_key,
        chain,
        expires_at: (expires_at != 0).then_some(expires_at),
        idle_until,
    })
}

/// What the agent for `profile` holds: `None` if it's empty.
pub fn info(path: &Path, profile: &str) -> Result<Option<Info>, String> {
    let mut stream = connect(path, profile)?;
    match call(&mut stream, &[OP_INFO])? {
        Reply::Empty => Ok(None),
        Reply::Ok(reply) => parse_info(&reply)
            .map(Some)
            .ok_or_else(|| "the agent's reply isn't understood".into()),
    }
}

/// Logs in through the agent: hands it the profile's inputs, and it opens
/// the key. If it already holds one, the inputs are discarded.
pub fn open<'a>(
    path: &Path,
    profile: &str,
    inputs: impl Iterator<Item = (&'a str, &'a str)>,
) -> Result<(), String> {
    let mut stream = connect(path, profile)?;
    let encoded = encode_inputs(inputs);
    let mut request = Zeroizing::new(vec![OP_OPEN]);
    request.extend_from_slice(encoded.as_bytes());
    call(&mut stream, &request).map(|_| ())
}

/// Stops the agent for `profile`; `false` if none was running.
pub fn stop(path: &Path, profile: &str) -> Result<bool, String> {
    let Ok(mut stream) = connect(path, profile) else {
        return Ok(false);
    };
    call(&mut stream, &[OP_STOP])?;
    Ok(true)
}

/// A key held by an agent, signing over its socket.
pub struct AgentKey {
    stream: Mutex<UnixStream>,
    algorithm: KeyAlgorithm,
    public: Vec<u8>,
    chain: Vec<Certificate>,
}

impl AgentKey {
    /// The agent's key, or `None` if it holds none yet.
    pub fn connect(path: &Path, profile: &str) -> Result<Option<Self>, String> {
        let mut stream = connect(path, profile)?;
        let reply = match call(&mut stream, &[OP_INFO])? {
            Reply::Empty => return Ok(None),
            Reply::Ok(reply) => reply,
        };
        let info = parse_info(&reply).ok_or("the agent's reply isn't understood")?;
        Ok(Some(Self {
            stream: Mutex::new(stream),
            algorithm: info.algorithm,
            public: info.public_key,
            chain: info.chain,
        }))
    }
}

impl KeySource for AgentKey {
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
            "the agent signs only requests it can check, not bare bytes".into(),
        ))
    }

    fn sign_request(&self, scheme: Scheme, request: &Request<'_>) -> Result<Vec<u8>, Error> {
        if !scheme.fits(self.algorithm) {
            return Err(scheme.unfit(self.algorithm));
        }
        let frame = encode_request(scheme, request)?;
        // The frame's length is checked when it's read; refuse here what
        // the agent would refuse.
        if frame.len() > MAX_FRAME {
            return Err(too_long());
        }
        // One connection carries one request at a time.
        let Ok(mut stream) = self.stream.lock() else {
            return Err(Error::Provider(
                "the connection to the agent broke during an earlier request; run again".into(),
            ));
        };
        match call(&mut stream, &frame) {
            Ok(Reply::Ok(signature)) => Ok(signature),
            Ok(Reply::Empty) => Err(Error::Provider(
                "the agent's login ended while signing; run again to log in".into(),
            )),
            // An agent from before requests were checked knows no op 6.
            Err(e) if endorse_core::mark::plain(&e) == "unknown request" => Err(Error::Provider(
                "the running agent is from an older endorse; stop it with `endorse agent stop` \
                 and run again"
                    .into(),
            )),
            Err(e) => Err(Error::Provider(format!("the agent: {e}"))),
        }
    }
}

/// Parses an idle time: `15m`, `30s`, `2h` or plain minutes, as
/// [`endorse_config::parse_duration`] reads them, and more than zero.
pub fn parse_duration(text: &str) -> Result<Duration, String> {
    let idle = endorse_config::parse_duration(text)?;
    if idle.is_zero() {
        return Err("the idle time must be more than zero".into());
    }
    Ok(idle)
}

/// Inputs as sent to the agent: one `name=value` line each, both hex, so
/// any value survives.
pub fn encode_inputs<'a>(inputs: impl Iterator<Item = (&'a str, &'a str)>) -> Zeroizing<String> {
    let hex = |s: &str| s.bytes().map(|b| format!("{b:02x}")).collect::<String>();
    let mut out = Zeroizing::new(String::new());
    for (name, value) in inputs {
        out.push_str(&hex(name));
        out.push('=');
        out.push_str(&Zeroizing::new(hex(value)));
        out.push('\n');
    }
    out
}

/// The inputs `encode_inputs` wrote.
pub fn decode_inputs(text: &str) -> Result<Vec<(String, Zeroizing<String>)>, String> {
    let unhex = |s: &str| -> Option<Vec<u8>> {
        if !s.len().is_multiple_of(2) {
            return None;
        }
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
            .collect()
    };
    text.lines()
        .filter(|l| !l.is_empty())
        .map(|line| {
            let (name, value) = line.split_once('=').ok_or("malformed inputs")?;
            let name = String::from_utf8(unhex(name).ok_or("malformed inputs")?)
                .map_err(|_| "malformed inputs")?;
            let value = Zeroizing::new(unhex(value).ok_or("malformed inputs")?);
            let value = String::from_utf8(value.to_vec()).map_err(|_| "malformed inputs")?;
            Ok((name, Zeroizing::new(value)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("15").unwrap(), Duration::from_secs(900));
        assert_eq!(parse_duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration("2h").unwrap(), Duration::from_secs(7200));
        for bad in ["", "0", "5d", "m", "-1m"] {
            assert!(parse_duration(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn schemes_round_trip() {
        for d in [
            DigestAlgorithm::Sha256,
            DigestAlgorithm::Sha384,
            DigestAlgorithm::Sha512,
        ] {
            for scheme in [Scheme::RsaPkcs1v15(d), Scheme::Ecdsa(d)] {
                let [kind, digest] = scheme_code(scheme).unwrap();
                assert_eq!(scheme_of(kind, digest), Some(scheme));
            }
        }
        assert_eq!(scheme_of(9, 1), None);
        assert_eq!(scheme_of(1, 9), None);
        // Ed25519 has no digest, and a digest given with it is refused.
        assert_eq!(scheme_code(Scheme::Ed25519), Some([3, 0]));
        assert_eq!(scheme_of(3, 0), Some(Scheme::Ed25519));
        assert_eq!(scheme_of(3, 1), None);
        assert_eq!(scheme_of(1, 0), None);
    }

    #[test]
    fn key_types_round_trip() {
        for a in [
            KeyAlgorithm::Rsa,
            KeyAlgorithm::EcP256,
            KeyAlgorithm::EcP384,
            KeyAlgorithm::Ed25519,
        ] {
            assert_eq!(algorithm_of(algorithm_code(a)), Some(a), "{a}");
        }
        assert_eq!(algorithm_code(KeyAlgorithm::Ed25519), 4);
        assert_eq!(algorithm_of(0), None);
        assert_eq!(algorithm_of(5), None);
    }

    #[test]
    fn info_with_an_ed25519_key() {
        let mut spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        spki.extend_from_slice(&[7; 32]);
        let info = parse_info(&info_reply(4, &spki, &[])).unwrap();
        assert_eq!(info.algorithm, KeyAlgorithm::Ed25519);
        assert_eq!(info.public_key, spki);
        assert!(info.chain.is_empty());
        // The type code must agree with the public key.
        assert!(parse_info(&info_reply(1, &spki, &[])).is_none());
    }

    /// An INFO reply as the agent writes it.
    fn info_reply(algorithm: u8, public: &[u8], chain: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![algorithm];
        out.extend_from_slice(&5u64.to_be_bytes());
        out.extend_from_slice(&7u64.to_be_bytes());
        out.extend_from_slice(&(public.len() as u32).to_be_bytes());
        out.extend_from_slice(public);
        out.extend_from_slice(&(chain.len() as u16).to_be_bytes());
        for der in chain {
            out.extend_from_slice(&(der.len() as u32).to_be_bytes());
            out.extend_from_slice(der);
        }
        out
    }

    #[test]
    fn info_with_and_without_certificates() {
        use x509_cert::der::DecodePem;
        let pem = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../endorse-core/tests/fixtures/leaf.pem"
        ))
        .unwrap();
        let cert = Certificate::from_pem(pem).unwrap();
        let spki = cert
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .unwrap();
        let der = cert.to_der().unwrap();

        let info = parse_info(&info_reply(1, &spki, std::slice::from_ref(&der))).unwrap();
        assert_eq!(info.algorithm, KeyAlgorithm::Rsa);
        assert_eq!(info.public_key, spki);
        assert_eq!(info.chain, [cert]);
        assert_eq!((info.expires_at, info.idle_until), (Some(5), 7));

        let info = parse_info(&info_reply(1, &spki, &[])).unwrap();
        assert!(info.chain.is_empty());
        assert_eq!(info.public_key, spki);

        // A public key of another type, a short or a long reply.
        assert!(parse_info(&info_reply(2, &spki, &[])).is_none());
        let reply = info_reply(1, &spki, &[der]);
        assert!(parse_info(&reply[..reply.len() - 1]).is_none());
        let mut long = reply.clone();
        long.push(0);
        assert!(parse_info(&long).is_none());
    }

    #[test]
    fn requests_round_trip() {
        let hash = [1u8; 64];
        let signature = [2u8; 64];
        let rsa = Scheme::RsaPkcs1v15(DigestAlgorithm::Sha384);
        let cases = [
            (
                rsa,
                Request::Authenticode {
                    content: b"content",
                    attributes: b"attributes",
                },
            ),
            (
                Scheme::Ecdsa(DigestAlgorithm::Sha256),
                Request::Authenticode {
                    content: b"",
                    attributes: b"",
                },
            ),
            (Scheme::Ed25519, Request::MinisignHash { hash: &hash }),
            (
                Scheme::Ed25519,
                Request::MinisignGlobal {
                    hash: &hash,
                    signature: &signature,
                    trusted_comment: "timestamp:1\tfile:é",
                },
            ),
            (
                Scheme::Ed25519,
                Request::MinisignGlobal {
                    hash: &hash,
                    signature: &signature,
                    trusted_comment: "",
                },
            ),
        ];
        for (scheme, request) in cases {
            let frame = encode_request(scheme, &request).unwrap();
            assert_eq!(frame[0], OP_SIGN_REQUEST);
            assert_eq!(decode_request(&frame[1..]), Ok((scheme, request)));
        }

        // Anything that doesn't parse exactly is malformed.
        let hash_frame =
            encode_request(Scheme::Ed25519, &Request::MinisignHash { hash: &hash }).unwrap();
        let global_frame = encode_request(
            Scheme::Ed25519,
            &Request::MinisignGlobal {
                hash: &hash,
                signature: &signature,
                trusted_comment: "x",
            },
        )
        .unwrap();
        let mut long_hash = hash_frame.clone();
        long_hash.push(0);
        let mut bad_utf8 = global_frame.clone();
        *bad_utf8.last_mut().unwrap() = 0xff;
        let mut unknown_format = hash_frame.clone();
        unknown_format[3] = 9;
        for bad in [
            &hash_frame[..hash_frame.len() - 1],
            &long_hash[..],
            &global_frame[..4 + 127],
            &bad_utf8[..],
            &unknown_format[..],
            &[OP_SIGN_REQUEST, 1, 1, FORMAT_AUTHENTICODE, 0, 0, 0, 5, 1, 2][..],
            &[OP_SIGN_REQUEST, 1, 1, FORMAT_AUTHENTICODE, 0, 0][..],
            &[OP_SIGN_REQUEST, 1, 1][..],
        ] {
            assert_eq!(
                decode_request(&bad[1..]),
                Err("malformed request"),
                "{bad:?}"
            );
        }
        assert_eq!(
            decode_request(&[9, 1, FORMAT_MINISIGN_HASH]),
            Err("unknown signature scheme")
        );
    }

    /// A key that keeps the frame for each request it signs.
    struct Recording {
        key: endorse_core::file_key::FileKey,
        frames: Mutex<Vec<Vec<u8>>>,
    }

    impl KeySource for Recording {
        fn public_key(&self) -> &[u8] {
            self.key.public_key()
        }
        fn key_algorithm(&self) -> KeyAlgorithm {
            self.key.key_algorithm()
        }
        fn certificates(&self) -> &[Certificate] {
            self.key.certificates()
        }
        fn sign(&self, _: Scheme, _: &[u8]) -> Result<Vec<u8>, Error> {
            panic!("only requests are signed")
        }
        fn sign_request(&self, scheme: Scheme, request: &Request<'_>) -> Result<Vec<u8>, Error> {
            self.frames
                .lock()
                .unwrap()
                .push(encode_request(scheme, request).unwrap());
            self.key.sign_request(scheme, request)
        }
        fn usage(&self) -> Option<String> {
            self.key.usage()
        }
    }

    fn fixture_key() -> endorse_core::file_key::FileKey {
        let dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../endorse-core/tests/fixtures"
        );
        endorse_core::file_key::FileKey::from_pem(
            &std::fs::read_to_string(format!("{dir}/leaf.key")).unwrap(),
            &std::fs::read_to_string(format!("{dir}/chain.pem")).unwrap(),
        )
        .unwrap()
    }

    fn answer_with(held: &mut Option<Held>, request: &[u8]) -> Vec<u8> {
        let mut open = |_: &[(String, Zeroizing<String>)]| -> Result<(Box<dyn KeySource>, Option<u64>), String> {
            Err("not in this test".into())
        };
        let stop = || panic!("nothing stops the agent in this test");
        let agent = Agent::new(Duration::from_secs(60), IO_TIMEOUT, &mut open, &stop);
        lock(&agent.key).held = held.take().map(Arc::new);
        let (reply, stop) = agent.answer(request);
        *held = lock(&agent.key)
            .held
            .take()
            .map(|h| Arc::into_inner(h).expect("no one else holds the key"));
        assert!(!stop);
        reply
    }

    #[test]
    fn the_agent_signs_only_requests_it_can_check() {
        use endorse_core::authenticode::{self, SignOptions, Subject};

        // The frame a client sends for a real signature.
        let recording = Recording {
            key: fixture_key(),
            frames: Mutex::new(Vec::new()),
        };
        let options = SignOptions {
            description: Some("My App".into()),
            ..SignOptions::default()
        };
        let signed = authenticode::sign::<RustCrypto>(
            Subject::PeImage,
            &[0x5a; 32],
            DigestAlgorithm::Sha256,
            &recording,
            &options,
            None,
        )
        .unwrap();
        let frame = recording.frames.lock().unwrap().pop().unwrap();

        let mut held = Some(Held {
            key: Box::new(fixture_key()),
            chain: Vec::new(),
            expires_at: None,
        });
        let reply = answer_with(&mut held, &frame);
        assert_eq!(reply[0], OK, "{}", String::from_utf8_lossy(&reply[1..]));
        assert_eq!(reply[1..], signed.signature_value);

        // One byte of the attributes changed: refused, and not signed.
        let mut tampered = frame.clone();
        *tampered.last_mut().unwrap() ^= 1;
        let reply = answer_with(&mut held, &tampered);
        assert_eq!(reply[0], FAILED);
        assert!(
            String::from_utf8_lossy(&reply[1..]).contains("the request's"),
            "{}",
            String::from_utf8_lossy(&reply[1..])
        );

        // The retired signature over any message.
        let mut raw = vec![5, 1, 1];
        raw.extend_from_slice(b"anything at all");
        let reply = answer_with(&mut held, &raw);
        assert_eq!(reply, failed("unknown request"));

        // With no key, the client is told to log in, whatever it asks.
        assert_eq!(answer_with(&mut None, &frame), [EMPTY]);
    }

    #[test]
    fn inputs_round_trip() {
        let encoded = encode_inputs(
            [("pin", "12=34\nx"), ("otp", ""), ("é", "ü")]
                .iter()
                .map(|(a, b)| (*a, *b)),
        );
        let back = decode_inputs(&encoded).unwrap();
        let back: Vec<(&str, &str)> = back.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
        assert_eq!(back, [("pin", "12=34\nx"), ("otp", ""), ("é", "ü")]);
        assert!(decode_inputs("zz=00\n").is_err());
    }

    // ---- serving ----

    /// The longest any test waits for the agent: well past what each
    /// should take, so a broken agent fails the test rather than hang it.
    const WAIT: Duration = Duration::from_secs(10);

    /// A fresh socket path for a test: short, since socket paths are.
    fn socket(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("endorse-a{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{name}.sock"));
        let _ = std::fs::remove_file(&path);
        path
    }

    /// An agent on a thread of its own, serving at a fresh socket with
    /// `io_timeout`, opening the fixture key with `open`; it serves until
    /// the tests end.
    fn start(
        name: &str,
        io_timeout: Duration,
        mut open: impl FnMut(&[(String, Zeroizing<String>)]) -> Opened + Send + 'static,
    ) -> PathBuf {
        let path = socket(name);
        let listener = UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            let stop = || {};
            let agent = Agent::new(Duration::from_secs(3600), io_timeout, &mut open, &stop);
            agent.run(listener);
        });
        path
    }

    /// What an opener gives: the key, and when its login ends.
    type Opened = Result<(Box<dyn KeySource>, Option<u64>), String>;

    /// Opens the fixture key, taking `takes` and counting each login.
    fn counting(
        logins: Arc<AtomicUsize>,
        takes: Duration,
    ) -> impl FnMut(&[(String, Zeroizing<String>)]) -> Opened + Send + 'static {
        move |_| {
            logins.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(takes);
            Ok((Box::new(fixture_key()) as Box<dyn KeySource>, None))
        }
    }

    fn client(path: &Path) -> UnixStream {
        let stream = UnixStream::connect(path).unwrap();
        stream.set_write_timeout(Some(WAIT)).unwrap();
        stream
    }

    /// Sends `request` and waits up to [`WAIT`] for the reply.
    fn ask(stream: &mut UnixStream, request: &[u8]) -> Vec<u8> {
        write_frame(stream, request).unwrap();
        read_frame(stream, WAIT)
            .unwrap()
            .expect("an answer, not a closed connection")
            .to_vec()
    }

    /// Whether the agent closed `stream` within [`WAIT`], reading (and
    /// throwing away) anything it sent first; how long that took.
    fn closed_within_wait(stream: &mut UnixStream) -> (bool, Duration) {
        let started = Instant::now();
        wait_up_to(stream, WAIT);
        let mut buf = [0u8; 64];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => return (true, started.elapsed()),
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    return (false, started.elapsed());
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                // Windows may report a closed socket as reset.
                Err(_) => return (true, started.elapsed()),
            }
        }
    }

    fn open_request() -> Vec<u8> {
        let mut request = vec![OP_OPEN];
        request.extend_from_slice(encode_inputs(std::iter::empty()).as_bytes());
        request
    }

    #[test]
    fn two_clients_are_answered_while_the_first_stays_connected() {
        let logins = Arc::new(AtomicUsize::new(0));
        let path = start("two", IO_TIMEOUT, counting(logins.clone(), Duration::ZERO));
        let mut first = client(&path);
        assert_eq!(ask(&mut first, &[OP_INFO]), [EMPTY]);
        assert_eq!(ask(&mut first, &open_request()), [OK]);
        // The first keeps its connection, as a run does; the second is
        // answered all the same, and then the first again.
        let mut second = client(&path);
        assert_eq!(ask(&mut second, &[OP_INFO])[0], OK);
        assert_eq!(ask(&mut first, &[OP_INFO])[0], OK);
        assert_eq!(ask(&mut second, &[OP_INFO])[0], OK);
        assert_eq!(logins.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_client_that_sends_part_of_a_frame_holds_no_one_up_and_is_dropped() {
        let timeout = Duration::from_secs(2);
        let path = start("part", timeout, counting(Arc::default(), Duration::ZERO));
        let mut stalled = client(&path);
        stalled.write_all(&[0, 0, 0, 9, OP_INFO]).unwrap();
        let sent = Instant::now();

        let mut other = client(&path);
        assert_eq!(ask(&mut other, &[OP_INFO]), [EMPTY]);
        assert!(sent.elapsed() < timeout, "{:?}", sent.elapsed());

        let (closed, _) = closed_within_wait(&mut stalled);
        assert!(closed, "the stalled client is dropped");
        let waited = sent.elapsed();
        assert!(waited >= timeout - Duration::from_millis(100), "{waited:?}");
        // The agent still serves. (The other connection has been idle as
        // long, so it's gone too.)
        assert_eq!(ask(&mut client(&path), &[OP_INFO]), [EMPTY]);
    }

    #[test]
    fn a_frame_must_arrive_whole_within_the_timeout_of_its_first_byte() {
        // Each byte comes well within the timeout of the last, but the
        // frame takes three times the timeout in all.
        let timeout = Duration::from_millis(600);
        let path = start("drip", timeout, counting(Arc::default(), Duration::ZERO));
        let mut dripping = client(&path);
        let mut writer = dripping.try_clone().unwrap();
        let started = Instant::now();
        let drip = std::thread::spawn(move || {
            for byte in [0, 0, 0, 8, OP_INFO, 0, 0, 0, 0, 0, 0, 0] {
                if writer.write_all(&[byte]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(150));
            }
        });
        let (closed, _) = closed_within_wait(&mut dripping);
        let took = started.elapsed();
        assert!(closed, "dropped, not answered");
        assert!(took < Duration::from_millis(1500), "{took:?}");
        drip.join().unwrap();
    }

    #[test]
    fn an_idle_connection_is_dropped_after_the_timeout() {
        let timeout = Duration::from_millis(500);
        let path = start("idle", timeout, counting(Arc::default(), Duration::ZERO));
        let mut idle = client(&path);
        assert_eq!(ask(&mut idle, &[OP_INFO]), [EMPTY]);
        let (closed, took) = closed_within_wait(&mut idle);
        assert!(closed);
        assert!(took >= timeout - Duration::from_millis(100), "{took:?}");
    }

    #[test]
    fn the_33rd_connection_is_closed_at_once() {
        let path = start("many", IO_TIMEOUT, counting(Arc::default(), Duration::ZERO));
        let mut held: Vec<UnixStream> = (0..MAX_CONNECTIONS)
            .map(|_| {
                let mut c = client(&path);
                // Answered, so the agent counts it.
                assert_eq!(ask(&mut c, &[OP_INFO]), [EMPTY]);
                c
            })
            .collect();
        let mut extra = client(&path);
        // It may get the request in before it's closed; no answer comes.
        let _ = write_frame(&mut extra, &[OP_INFO]);
        let (closed, took) = closed_within_wait(&mut extra);
        assert!(closed, "the 33rd is closed");
        assert!(took < WAIT / 2, "{took:?}");

        // Once one leaves, another is served.
        drop(held.pop());
        let limit = Instant::now() + WAIT;
        loop {
            let mut c = client(&path);
            if write_frame(&mut c, &[OP_INFO]).is_ok()
                && let Ok(Some(reply)) = read_frame(&mut c, WAIT)
            {
                assert_eq!(*reply, [EMPTY]);
                break;
            }
            assert!(Instant::now() < limit, "no place came free");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn two_clients_that_arrive_together_log_in_once() {
        let logins = Arc::new(AtomicUsize::new(0));
        let path = start(
            "login",
            IO_TIMEOUT,
            counting(logins.clone(), Duration::from_millis(500)),
        );
        let gate = Arc::new(std::sync::Barrier::new(2));
        let both: Vec<_> = (0..2)
            .map(|_| {
                let (path, gate) = (path.clone(), gate.clone());
                std::thread::spawn(move || {
                    let mut c = client(&path);
                    gate.wait();
                    ask(&mut c, &open_request())
                })
            })
            .collect();

        // A client that asks while the login is under way waits for it and
        // finds the key open, rather than being told to log in itself.
        let limit = Instant::now() + WAIT;
        while logins.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < limit, "no login started");
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut during = client(&path);
        assert_eq!(ask(&mut during, &[OP_INFO])[0], OK);

        for c in both {
            assert_eq!(c.join().unwrap(), [OK]);
        }
        assert_eq!(logins.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn the_idle_watchdog_waits_for_requests_being_answered() {
        let idle = Duration::from_secs(60);
        let quiet = Activity {
            last_used: 1000,
            busy: 0,
        };
        assert!(!idle_over(&quiet, idle, 1059));
        assert!(idle_over(&quiet, idle, 1060));
        // A request that began long ago, such as a slow login, is still
        // being answered.
        let busy = Activity {
            last_used: 1000,
            busy: 1,
        };
        assert!(!idle_over(&busy, idle, 5000));
    }
}
