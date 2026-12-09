use std::path::Path;
use std::time::Duration;

use endorse_config::{
    AzureLogin, CodeSource, Pacing, Provider, Resolved, SessionMode, TimestampSettings,
    TokenChoice, UserConfig, process_var,
};
use endorse_core::KeySource;
use endorse_core::aia::{self, WithChain};
use endorse_core::azure::{AzureKey, AzureOptions, Credential};
use endorse_core::backend::RustCrypto;
use endorse_core::certum::{CertumKey, CertumOptions, Otp};
use endorse_core::file_key::FileKey;
use endorse_core::minisign;
use endorse_core::pace::{Limits, Pacer};
use endorse_core::pkcs11::{KeySelector, Pkcs11Key, Pkcs11Options, TokenSelector};
use endorse_core::remote::{RemoteKey, RemoteOptions, TokenSource};
use endorse_core::timestamp::Rfc3161;
use zeroize::Zeroizing;

use crate::Notes;
use crate::http::{Http, ServiceWeb};
use crate::{azure_cli, session_cache};

fn is_pfx(path: &Path, data: &[u8]) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    matches!(ext.as_deref(), Some("pfx" | "p12")) || data.first() == Some(&0x30)
}

/// A key loaded from a file.
pub enum LoadedKey {
    /// PEM or PFX: RSA or ECDSA, for Authenticode.
    File(FileKey),
    /// A minisign secret key: Ed25519, for Minisign.
    Minisign(minisign::SecretKey),
}

impl LoadedKey {
    fn into_key_source(self) -> Box<dyn KeySource> {
        match self {
            Self::File(k) => Box::new(k),
            Self::Minisign(k) => Box::new(k),
        }
    }
}

/// Loads a key file: a minisign secret key (told by its content), PFX or
/// PEM.
pub fn load_key_file(
    key: &Path,
    cert: Option<&Path>,
    password: Option<&str>,
) -> Result<LoadedKey, String> {
    let data =
        Zeroizing::new(std::fs::read(key).map_err(|e| format!("reading {}: {e}", key.display()))?);
    if let Ok(text) = std::str::from_utf8(&data)
        && minisign::is_secret_key(text)
    {
        if cert.is_some() {
            return Err(format!(
                "{} is a minisign key, which has no certificate; leave out the certificate file",
                key.display()
            ));
        }
        return minisign::SecretKey::from_text(text, password)
            .map(LoadedKey::Minisign)
            .map_err(|e| format!("{}: {e}", key.display()));
    }
    load_file_key(key, &data, cert, password).map(LoadedKey::File)
}

/// Loads a PEM or PFX key file, read into `data`.
fn load_file_key(
    key: &Path,
    data: &[u8],
    cert: Option<&Path>,
    password: Option<&str>,
) -> Result<FileKey, String> {
    if is_pfx(key, data) {
        if cert.is_some() {
            return Err("a certificate file is only for PEM keys; a PFX file holds its own".into());
        }
        return FileKey::from_pfx(data, password.unwrap_or_default())
            .map_err(|e| format!("{}: {e}", key.display()));
    }
    let key_pem =
        std::str::from_utf8(data).map_err(|_| format!("{} isn't PEM text", key.display()))?;
    let certs = match cert {
        Some(path) => Zeroizing::new(
            std::fs::read_to_string(path)
                .map_err(|e| format!("reading {}: {e}", path.display()))?,
        ),
        None => Zeroizing::new(key_pem.to_owned()),
    };
    FileKey::from_pem_with_password(key_pem, &certs, password)
        .map_err(|e| format!("{}: {e}", key.display()))
}

/// Reads the PEM certificates in a file.
fn load_certificates(path: &Path) -> Result<Vec<x509_cert::Certificate>, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    x509_cert::Certificate::load_pem_chain(text.as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Opens the key a profile names.
/// The key and, when its login ends, that time in seconds since 1970.
pub type Opened = (Box<dyn KeySource>, Option<u64>);

/// `login_code` gives a Certum profile's one-time code or seed, and is
/// called only if a login is needed. An error is plain text, with no
/// marks: see [`open_profile`] for one that shows the profile's settings
/// as written.
pub fn open_provider(
    provider: &Provider,
    login_code: &dyn Fn() -> Result<Zeroizing<String>, String>,
    notes: &Notes<'_>,
) -> Result<Opened, String> {
    open(provider, login_code, notes).map_err(|e| endorse_core::mark::plain(&e))
}

/// Opens the key `resolved` names, as [`open_provider`] does. An error is
/// for printing through [`redact`](crate::redact): what a server wrote is
/// marked, and so is each place it quotes the profile's settings, which it
/// shows as the files wrote them ([`redact::quoted`](crate::redact::quoted)).
pub fn open_profile(
    resolved: &Resolved,
    login_code: &dyn Fn() -> Result<Zeroizing<String>, String>,
    notes: &Notes<'_>,
) -> Result<Opened, String> {
    open(&resolved.provider, login_code, notes)
        .map_err(|e| crate::redact::quoted(&e, &resolved.written))
}

/// As [`open_provider`], with the text a server wrote still marked.
fn open(
    provider: &Provider,
    login_code: &dyn Fn() -> Result<Zeroizing<String>, String>,
    notes: &Notes<'_>,
) -> Result<Opened, String> {
    match provider {
        Provider::Agent => Err("the key is held by the agent".into()),
        Provider::File {
            key,
            cert,
            password,
            concurrent,
        } => Ok((
            limited(
                load_key_file(key, cert.as_deref(), password.as_ref().map(|p| p.as_str()))?
                    .into_key_source(),
                *concurrent,
            ),
            None,
        )),
        Provider::Pkcs11 {
            module,
            token,
            key_label,
            key_id,
            cert,
            pin,
            env,
        } => {
            #[cfg_attr(not(windows), allow(unused_mut))]
            let mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = env
                .iter()
                .map(|(name, value)| (name.into(), value.as_str().into()))
                .collect();
            // Windows looks for the DLLs a module needs (Yubico's needs
            // libykpiv.dll and OpenSSL beside it) in endorse's folder and on
            // PATH, not the module's folder; so that folder goes first on PATH.
            #[cfg(windows)]
            if let Some(dir) = module.parent().filter(|d| !d.as_os_str().is_empty()) {
                let mut paths = vec![dir.to_path_buf()];
                if let Some(old) = std::env::var_os("PATH") {
                    paths.extend(std::env::split_paths(&old));
                }
                if let Ok(joined) = std::env::join_paths(paths) {
                    vars.push(("PATH".into(), joined));
                }
            }
            for (name, value) in vars {
                // SAFETY: set_var races with other threads reading the
                // environment. In the CLI and the agent this runs on the
                // main thread before the module is loaded, and their only
                // other thread, an agent's idle watchdog, never reads the
                // environment. The server opens its keys one at a time,
                // each waiting for the last, before it serves anything, and
                // never opens a PKCS#11 key again: such a key has no login
                // that ends.
                #[allow(unsafe_code)]
                unsafe {
                    std::env::set_var(name, value);
                }
            }
            let options = Pkcs11Options {
                module: module.clone(),
                token: match token {
                    TokenChoice::Only => TokenSelector::Only,
                    TokenChoice::Label(l) => TokenSelector::Label(l.clone()),
                    TokenChoice::Serial(s) => TokenSelector::Serial(s.clone()),
                    TokenChoice::Slot(n) => TokenSelector::Slot(*n),
                },
                key: KeySelector {
                    label: key_label.clone(),
                    id: key_id.clone(),
                },
                pin: pin.clone(),
                extra_certificates: match cert {
                    Some(path) => load_certificates(path)?,
                    None => Vec::new(),
                },
            };
            Ok((
                Box::new(
                    Pkcs11Key::open(&options)
                        .map_err(|e| format!("{}: {}", module.display(), e.marked()))?,
                ),
                None,
            ))
        }
        Provider::Certum {
            endpoint,
            email,
            code,
            session,
            client_id,
            client_secret,
            card,
            cert,
            pacing,
            batch,
        } => {
            let source = *code;
            let otp = Otp::Later(Box::new(move || {
                let value = login_code()?;
                Ok(match source {
                    CodeSource::Otp => Otp::Code(value),
                    CodeSource::Seed => Otp::Seed(value),
                })
            }));
            let options = CertumOptions {
                endpoint: endpoint
                    .clone()
                    .unwrap_or_else(|| endorse_core::certum::ENDPOINT.to_string()),
                email: email.clone(),
                otp,
                client_id: client_id.clone(),
                client_secret: client_secret.clone(),
                card: card.clone(),
                extra_certificates: match cert {
                    Some(path) => load_certificates(path)?,
                    None => Vec::new(),
                },
                limits: paced(endorse_core::certum::LIMITS, pacing),
                batch: certum_batch(*batch),
            };
            let cache = (*session == SessionMode::Cache)
                .then(|| session_cache::entry_name(&options.endpoint, email, client_id));
            let store = session_cache::store_name();
            let saved = match (&cache, store) {
                (Some(_), None) => {
                    notes.say(
                        "warning: there's no keystore here to keep the Certum session in; logging in",
                    );
                    None
                }
                (Some(name), Some(store)) => session_cache::load(name).unwrap_or_else(|e| {
                    notes.say(&format!(
                        "warning: reading the saved Certum session from {store}: {e}"
                    ));
                    None
                }),
                (None, _) => None,
            };
            let key = CertumKey::open_with(ServiceWeb::new(), &options, saved, std::thread::sleep)
                .map_err(|e| e.marked())?;
            if let (Some(name), Some(store)) = (&cache, store) {
                let minutes = key.session().expires_at.saturating_sub(unix_now()) / 60;
                if key.resumed() {
                    notes.detail(&format!(
                        "reusing the saved Certum session ({minutes} min left)"
                    ));
                } else {
                    match session_cache::save(name, &key.session()) {
                        Ok(()) => notes.detail(&format!(
                            "kept the Certum session in {store} for {minutes} min"
                        )),
                        Err(e) => notes.say(&format!(
                            "warning: keeping the Certum session in {store}: {e}"
                        )),
                    }
                }
            }
            let expires_at = key.session().expires_at;
            Ok((Box::new(key), Some(expires_at)))
        }
        Provider::Azure {
            endpoint,
            account,
            certificate_profile,
            login,
            pacing,
        } => {
            let credential = match login {
                AzureLogin::ClientSecret {
                    tenant_id,
                    client_id,
                    client_secret,
                } => Credential::ClientSecret {
                    tenant_id: tenant_id.clone(),
                    client_id: client_id.clone(),
                    secret: client_secret.clone(),
                },
                AzureLogin::GitHubOidc {
                    tenant_id,
                    client_id,
                } => {
                    let (Some(request_url), Some(request_token)) = (
                        process_var("ACTIONS_ID_TOKEN_REQUEST_URL"),
                        process_var("ACTIONS_ID_TOKEN_REQUEST_TOKEN"),
                    ) else {
                        return Err(
                            "`auth = \"github-oidc\"` works only in a GitHub Actions job with \
                             `permissions: id-token: write`; ACTIONS_ID_TOKEN_REQUEST_URL and \
                             ACTIONS_ID_TOKEN_REQUEST_TOKEN aren't set"
                                .into(),
                        );
                    };
                    Credential::GitHubActions {
                        tenant_id: tenant_id.clone(),
                        client_id: client_id.clone(),
                        request_url,
                        request_token: Zeroizing::new(request_token),
                    }
                }
                AzureLogin::AzureCli { tenant_id } => {
                    let (token, expires_at) = azure_cli::token(tenant_id.as_deref())?;
                    Credential::AccessToken { token, expires_at }
                }
            };
            let options = AzureOptions {
                endpoint: endpoint.clone(),
                account: account.clone(),
                profile: certificate_profile.clone(),
                credential,
                authority: endorse_core::azure::AUTHORITY.to_string(),
                limits: paced(endorse_core::azure::LIMITS, pacing),
            };
            let key = AzureKey::open(ServiceWeb::new(), &options).map_err(|e| e.marked())?;
            let expires_at = key.expires_at();
            Ok((Box::new(key), Some(expires_at)))
        }
        Provider::Remote { .. } => {
            let options = remote_options(provider)?;
            // ServiceWeb follows no redirects, so neither the token nor a
            // header goes anywhere but the server.
            let key = RemoteKey::open(ServiceWeb::new(), &options).map_err(|e| e.marked())?;
            Ok((Box::new(key), None))
        }
    }
}

/// How to reach a remote profile's signing server: its URL, the key's
/// name, the profile's headers and `log_key`, and the token from the user's
/// file or, in a GitHub Actions job, GitHub's.
pub fn remote_options(provider: &Provider) -> Result<RemoteOptions, String> {
    let Provider::Remote {
        server,
        key,
        token,
        headers,
        log_keys,
    } = provider
    else {
        return Err("the profile doesn't sign through a server".into());
    };
    let token = match token {
        Some(token) => TokenSource::Fixed(token.clone()),
        None => match (
            process_var("ACTIONS_ID_TOKEN_REQUEST_URL"),
            process_var("ACTIONS_ID_TOKEN_REQUEST_TOKEN"),
        ) {
            (Some(request_url), Some(request_token)) => TokenSource::GitHubActions {
                request_url,
                request_token: Zeroizing::new(request_token),
            },
            _ => {
                let own = UserConfig::default_path(&process_var)
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "endorse's config.toml".into());
                return Err(format!(
                    "the signing server needs a token: in a GitHub Actions job give it \
                     `permissions: id-token: write`; elsewhere put the token under \
                     [servers.\"{server}\"] in your own file ({own})"
                ));
            }
        },
    };
    Ok(RemoteOptions {
        server: server.clone(),
        key: key.clone(),
        token,
        headers: headers.clone(),
        log_keys: log_keys.clone(),
        gather_wait: endorse_core::remote::GATHER_WAIT,
    })
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `key`, kept to at most `concurrent` signatures in progress at once when
/// a key file's profile sets it; as it is when it doesn't.
pub fn limited(key: Box<dyn KeySource>, concurrent: Option<u32>) -> Box<dyn KeySource> {
    match concurrent {
        Some(n) => Box::new(Limited {
            inner: key,
            pacer: Pacer::new(Limits {
                concurrent: n as usize,
                attempts: 1,
                backoff: Duration::ZERO,
                max_wait: Duration::ZERO,
            }),
        }),
        None => key,
    }
}

/// A key whose signatures wait for one of the pacer's places; everything
/// else is the key's own.
struct Limited {
    inner: Box<dyn KeySource>,
    pacer: Pacer,
}

impl KeySource for Limited {
    fn public_key(&self) -> &[u8] {
        self.inner.public_key()
    }

    fn key_algorithm(&self) -> endorse_core::KeyAlgorithm {
        self.inner.key_algorithm()
    }

    fn certificates(&self) -> &[x509_cert::Certificate] {
        self.inner.certificates()
    }

    fn sign(
        &self,
        scheme: endorse_core::Scheme,
        message: &[u8],
    ) -> Result<Vec<u8>, endorse_core::Error> {
        let _place = self.pacer.enter();
        self.inner.sign(scheme, message)
    }

    fn sign_request(
        &self,
        scheme: endorse_core::Scheme,
        request: &endorse_core::request::Request<'_>,
    ) -> Result<Vec<u8>, endorse_core::Error> {
        let _place = self.pacer.enter();
        self.inner.sign_request(scheme, request)
    }

    fn log_checkpoint(&self) -> Option<String> {
        self.inner.log_checkpoint()
    }

    fn usage(&self) -> Option<String> {
        self.inner.usage()
    }
}

/// A provider's own `defaults`, with what the profile's pacing settings
/// change.
fn paced(defaults: Limits, pacing: &Pacing) -> Limits {
    Limits {
        concurrent: pacing
            .concurrent
            .map_or(defaults.concurrent, |n| n as usize),
        attempts: pacing.retries.unwrap_or(defaults.attempts),
        backoff: pacing.retry_wait.unwrap_or(defaults.backoff),
        max_wait: pacing.max_wait.unwrap_or(defaults.max_wait),
    }
}

/// The digests one Certum task carries: the profile's `batch`, or
/// endorse's own default.
fn certum_batch(batch: Option<u32>) -> usize {
    batch.map_or(endorse_core::certum::BATCH, |n| n as usize)
}

/// A client for `settings.servers`, tried in order, paced as the settings
/// say or as the client does by default.
pub fn timestamp_client(settings: &TimestampSettings) -> Rfc3161<RustCrypto, Http> {
    let client = Rfc3161::new(settings.servers.clone(), Http::new());
    let defaults = client.limits();
    let limits = paced(
        defaults,
        &Pacing {
            concurrent: settings.concurrent,
            retries: settings.retries,
            retry_wait: settings.retry_wait,
            max_wait: settings.max_wait,
        },
    );
    client
        .with_attempts(limits.attempts)
        .with_concurrent(limits.concurrent)
        .with_backoff(limits.backoff)
        .with_max_wait(limits.max_wait)
}

/// Adds intermediates from the signing certificate's AIA link when the key
/// came without them. A gap that remains is a warning, not an error:
/// Windows may still find the intermediates itself when it checks.
pub fn complete_chain(key: Box<dyn KeySource>, notes: &Notes<'_>) -> Box<dyn KeySource> {
    let done = aia::complete::<RustCrypto>(key.certificates().to_vec(), &Http::new());
    for url in &done.fetched {
        // The certificate named it: someone else's text.
        notes.detail(&format!(
            "fetched an issuer certificate from {}",
            endorse_core::mark::written(url)
        ));
    }
    if let Some(problem) = &done.problem {
        notes.say(&format!(
            "warning: the signature may lack intermediate certificates: {problem}. Add them with --cert or the profile's `cert`"
        ));
    }
    if done.chain.len() == key.certificates().len() {
        key
    } else {
        Box::new(WithChain::new(key, done.chain))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use endorse_config::{Config, Environment};
    use endorse_core::pace::Pacer;

    use super::*;

    /// The pacing a profile in `toml` resolves to, as `open_provider` turns
    /// it into its provider's limits.
    fn limits_of(toml: &str) -> Limits {
        let config = Config::parse(toml, Path::new("/project/endorse.toml")).unwrap();
        let overrides = std::collections::BTreeMap::new();
        let env = Environment {
            note: &|_, _| {},
            var: &|_| None,
            interactive: false,
            prompter: None,
            overrides: &overrides,
        };
        let resolved = config.profile(None).unwrap().resolve(&env).unwrap();
        match &resolved.provider {
            Provider::Certum { pacing, .. } => paced(endorse_core::certum::LIMITS, pacing),
            Provider::Azure { pacing, .. } => paced(endorse_core::azure::LIMITS, pacing),
            other => panic!("{other:?}"),
        }
    }

    const CERTUM: &str = "[profiles.p]\nprovider = \"certum\"\nemail = \"e\"\nclient_id = \"i\"\n\
                          client_secret = \"s\"\notp = \"1\"\n";
    const AZURE: &str = "[profiles.p]\nprovider = \"azure\"\nauth = \"azure-cli\"\n\
                         endpoint = \"https://eus.codesigning.azure.net\"\naccount = \"a\"\n\
                         certificate_profile = \"c\"\n";

    /// The digests one task carries for a certum profile in `toml`, as
    /// `open_provider` gives them to the key.
    fn batch_of(toml: &str) -> usize {
        let config = Config::parse(toml, Path::new("/project/endorse.toml")).unwrap();
        let overrides = std::collections::BTreeMap::new();
        let env = Environment {
            note: &|_, _| {},
            var: &|_| None,
            interactive: false,
            prompter: None,
            overrides: &overrides,
        };
        let resolved = config.profile(None).unwrap().resolve(&env).unwrap();
        match &resolved.provider {
            Provider::Certum { batch, .. } => certum_batch(*batch),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_certum_profiles_batch_reaches_the_key() {
        assert_eq!(batch_of(CERTUM), endorse_core::certum::BATCH);
        assert_eq!(endorse_core::certum::BATCH, 16);
        assert_eq!(batch_of(&format!("{CERTUM}batch = 8\n")), 8);
        // The pacing is its own.
        assert_eq!(
            limits_of(&format!("{CERTUM}batch = 8\n")),
            endorse_core::certum::LIMITS
        );
    }

    #[test]
    fn unwritten_pacing_keeps_each_providers_limits() {
        assert_eq!(limits_of(CERTUM), endorse_core::certum::LIMITS);
        assert_eq!(limits_of(AZURE), endorse_core::azure::LIMITS);
        assert_eq!(endorse_core::certum::LIMITS.concurrent, 1);
        assert_eq!(endorse_core::azure::LIMITS.concurrent, 4);
    }

    #[test]
    fn written_pacing_reaches_the_providers_limits() {
        let settings = "concurrent = 2\nretries = 5\nretry_wait = \"250ms\"\nmax_wait = \"2m\"\n";
        for base in [CERTUM, AZURE] {
            assert_eq!(
                limits_of(&format!("{base}{settings}")),
                Limits {
                    concurrent: 2,
                    attempts: 5,
                    backoff: Duration::from_millis(250),
                    max_wait: Duration::from_secs(120),
                }
            );
        }
        // One setting alone changes only itself.
        let one = limits_of(&format!("{AZURE}retries = 1\n"));
        assert_eq!(
            one,
            Limits {
                attempts: 1,
                ..endorse_core::azure::LIMITS
            }
        );
    }

    /// Whether two callers can hold a slot of a pacer with `limits` at
    /// once: the second tries while the first holds one.
    fn two_at_once(limits: Limits) -> bool {
        let pacer = Pacer::new(limits);
        let held = pacer.enter();
        let other = pacer.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _slot = other.enter();
            let _ = tx.send(());
        });
        // Long enough for a free slot to be taken; when it isn't free,
        // the whole wait passes.
        let got_in = rx.recv_timeout(Duration::from_millis(500)).is_ok();
        drop(held);
        got_in
    }

    #[test]
    fn concurrent_lets_certum_overlap_and_caps_azure() {
        // Certum signs one at a time unless the profile says otherwise.
        assert!(!two_at_once(limits_of(CERTUM)));
        assert!(two_at_once(limits_of(&format!("{CERTUM}concurrent = 2\n"))));
        // Azure allows four, unless the profile caps it.
        assert!(two_at_once(limits_of(AZURE)));
        assert!(!two_at_once(limits_of(&format!("{AZURE}concurrent = 1\n"))));
    }

    /// A key that counts the signatures in progress, keeps the most seen,
    /// and holds each until another arrives.
    struct Busy {
        inside: std::sync::atomic::AtomicUsize,
        most: std::sync::atomic::AtomicUsize,
        pairs: std::sync::Barrier,
    }

    impl KeySource for Busy {
        fn public_key(&self) -> &[u8] {
            b"public"
        }
        fn key_algorithm(&self) -> endorse_core::KeyAlgorithm {
            endorse_core::KeyAlgorithm::Ed25519
        }
        fn certificates(&self) -> &[x509_cert::Certificate] {
            &[]
        }
        fn sign(&self, _: endorse_core::Scheme, _: &[u8]) -> Result<Vec<u8>, endorse_core::Error> {
            use std::sync::atomic::Ordering;
            let now = self.inside.fetch_add(1, Ordering::SeqCst) + 1;
            self.most.fetch_max(now, Ordering::SeqCst);
            // Two get in together, or this waits for ever.
            self.pairs.wait();
            std::thread::sleep(Duration::from_millis(5));
            self.inside.fetch_sub(1, Ordering::SeqCst);
            Ok(vec![1])
        }
        fn log_checkpoint(&self) -> Option<String> {
            Some("checkpoint".into())
        }
        fn usage(&self) -> Option<String> {
            Some("busy".into())
        }
    }

    #[test]
    fn a_key_files_concurrent_caps_its_signatures() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let busy = Arc::new(Busy {
            inside: AtomicUsize::new(0),
            most: AtomicUsize::new(0),
            pairs: std::sync::Barrier::new(2),
        });
        struct Shared(Arc<Busy>);
        impl KeySource for Shared {
            fn public_key(&self) -> &[u8] {
                self.0.public_key()
            }
            fn key_algorithm(&self) -> endorse_core::KeyAlgorithm {
                self.0.key_algorithm()
            }
            fn certificates(&self) -> &[x509_cert::Certificate] {
                self.0.certificates()
            }
            fn sign(
                &self,
                scheme: endorse_core::Scheme,
                message: &[u8],
            ) -> Result<Vec<u8>, endorse_core::Error> {
                self.0.sign(scheme, message)
            }
            fn log_checkpoint(&self) -> Option<String> {
                self.0.log_checkpoint()
            }
            fn usage(&self) -> Option<String> {
                self.0.usage()
            }
        }
        let key = limited(Box::new(Shared(busy.clone())), Some(2));
        assert_eq!(key.public_key(), b"public");
        assert_eq!(key.log_checkpoint().as_deref(), Some("checkpoint"));
        assert_eq!(key.usage().as_deref(), Some("busy"));
        let request = endorse_core::request::Request::MinisignHash { hash: &[0; 64] };
        // One call for each thread, and an even number of them. The barrier
        // holds a call until another arrives, so a thread that made two
        // could be left waiting for its own second call when the others
        // had finished first.
        std::thread::scope(|s| {
            for i in 0..8 {
                let (key, request) = (&key, &request);
                s.spawn(move || {
                    if i % 2 == 0 {
                        key.sign_request(endorse_core::Scheme::Ed25519, request)
                            .unwrap();
                    } else {
                        key.sign(endorse_core::Scheme::Ed25519, b"m").unwrap();
                    }
                });
            }
        });
        // The barrier lets none through alone, so two were in at once, and
        // the limit kept a third out.
        assert_eq!(busy.most.load(Ordering::SeqCst), 2);

        // Without the setting, the key is as it was.
        let plain = limited(Box::new(Shared(busy)), None);
        assert_eq!(plain.log_checkpoint().as_deref(), Some("checkpoint"));
    }

    #[test]
    fn timestamp_settings_reach_the_client() {
        let default = timestamp_client(&TimestampSettings::default()).limits();
        assert_eq!(
            default,
            Limits {
                concurrent: endorse_core::timestamp::CONCURRENT_PER_SERVER,
                attempts: 3,
                backoff: Duration::from_secs(1),
                max_wait: endorse_core::timestamp::MAX_RETRY_AFTER,
            }
        );
        assert_eq!(default.concurrent, 2);
        let set = TimestampSettings {
            retries: Some(4),
            concurrent: Some(1),
            retry_wait: Some(Duration::from_millis(500)),
            max_wait: Some(Duration::from_secs(90)),
            ..TimestampSettings::default()
        };
        assert_eq!(
            timestamp_client(&set).limits(),
            Limits {
                concurrent: 1,
                attempts: 4,
                backoff: Duration::from_millis(500),
                max_wait: Duration::from_secs(90),
            }
        );
    }
}
