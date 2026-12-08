use std::path::Path;

use endorse_config::{
    AzureLogin, CodeSource, Provider, SessionMode, TimestampSettings, TokenChoice, UserConfig,
    process_var,
};
use endorse_core::KeySource;
use endorse_core::aia::{self, WithChain};
use endorse_core::azure::{AzureKey, AzureOptions, Credential};
use endorse_core::backend::RustCrypto;
use endorse_core::certum::{CertumKey, CertumOptions, Otp};
use endorse_core::file_key::FileKey;
use endorse_core::minisign;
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
/// called only if a login is needed.
pub fn open_provider(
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
        } => Ok((
            load_key_file(key, cert.as_deref(), password.as_ref().map(|p| p.as_str()))?
                .into_key_source(),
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
                    Pkcs11Key::open(&options).map_err(|e| format!("{}: {e}", module.display()))?,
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
                limits: endorse_core::certum::LIMITS,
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
                .map_err(|e| e.to_string())?;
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
                limits: endorse_core::azure::LIMITS,
            };
            let key = AzureKey::open(ServiceWeb::new(), &options).map_err(|e| e.to_string())?;
            let expires_at = key.expires_at();
            Ok((Box::new(key), Some(expires_at)))
        }
        Provider::Remote { .. } => {
            let options = remote_options(provider)?;
            // ServiceWeb follows no redirects, so neither the token nor a
            // header goes anywhere but the server.
            let key = RemoteKey::open(ServiceWeb::new(), &options).map_err(|e| e.to_string())?;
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
    })
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A client for `settings.servers`, tried in order.
pub fn timestamp_client(settings: &TimestampSettings) -> Rfc3161<RustCrypto, Http> {
    Rfc3161::new(settings.servers.clone(), Http::new()).with_attempts(settings.retries.unwrap_or(3))
}

/// Adds intermediates from the signing certificate's AIA link when the key
/// came without them. A gap that remains is a warning, not an error:
/// Windows may still find the intermediates itself when it checks.
pub fn complete_chain(key: Box<dyn KeySource>, notes: &Notes<'_>) -> Box<dyn KeySource> {
    let done = aia::complete::<RustCrypto>(key.certificates().to_vec(), &Http::new());
    for url in &done.fetched {
        notes.detail(&format!("fetched an issuer certificate from {url}"));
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
