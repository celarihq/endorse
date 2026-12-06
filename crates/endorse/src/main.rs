mod http;
mod prompt;
mod session_cache;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use endorse_config::{
    CodeSource, Config, Environment, Provider, SessionMode, TimestampSettings, TokenChoice,
    process_var,
};
use endorse_core::KeySource;
use endorse_core::aia::{self, WithChain};
use endorse_core::authenticode::SignOptions;
use endorse_core::backend::RustCrypto;
use endorse_core::certum::{CertumKey, CertumOptions, Otp};
use endorse_core::file_key::FileKey;
use endorse_core::pkcs11::{KeySelector, Pkcs11Key, Pkcs11Options, TokenSelector};
use endorse_core::timestamp::{DEFAULT_SERVERS, Rfc3161, Timestamper};
use endorse_core::{DigestAlgorithm, pe};
use zeroize::Zeroizing;

use http::{CertumWeb, Http};

/// Sign files with keys from files, PKCS#11 tokens or cloud services.
#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Say what was done for each file, and which timestamp server stamped it.
    #[arg(short, long, global = true)]
    verbose: bool,

    /// Configuration file. Default: ENDORSE_CONFIG, or the nearest
    /// endorse.toml in this folder or one above it.
    #[arg(long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Profile from the configuration file. Default: ENDORSE_PROFILE, the
    /// file's `default`, or its only profile.
    #[arg(short, long, global = true, value_name = "NAME")]
    profile: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Sign PE files (EXE, DLL, SYS, ...) in place, or to -o.
    Sign(SignArgs),
    /// Add or replace the timestamp on signed PE files, without the key.
    Timestamp(TimestampCommandArgs),
    /// Forget the profile's saved Certum session (`session = "cache"`).
    Logout,
}

#[derive(Args)]
struct SignArgs {
    /// Key file, instead of a profile: PEM (PKCS#8 or PKCS#1, unencrypted)
    /// or PFX/PKCS#12.
    #[arg(long, value_name = "FILE", conflicts_with = "input")]
    key: Option<PathBuf>,

    /// PEM file with the signing certificate and intermediates, when the
    /// key file is PEM and doesn't hold them itself. Only with --key.
    #[arg(long, value_name = "FILE", requires = "key")]
    cert: Option<PathBuf>,

    /// Environment variable holding the PFX password. Only with --key.
    #[arg(long, value_name = "NAME", requires = "key")]
    password_env: Option<String>,

    /// Value for one of the profile's inputs, as NAME=VALUE. Repeatable.
    /// Prefer the input's environment variable for secrets: command lines
    /// can be seen by other programs.
    #[arg(long, value_name = "NAME=VALUE", value_parser = parse_input)]
    input: Vec<(String, String)>,

    /// Digest algorithm: sha256 (the default), sha384 or sha512.
    #[arg(long, value_parser = parse_digest)]
    digest: Option<DigestAlgorithm>,

    /// Program name shown by Windows (signtool's /d).
    #[arg(long)]
    description: Option<String>,

    /// URL with more information (signtool's /du).
    #[arg(long)]
    url: Option<String>,

    #[command(flatten)]
    timestamp: TimestampArgs,

    /// Sign without a timestamp. The signature then stops verifying when the
    /// certificate expires; `endorse timestamp` can add one later.
    #[arg(long, conflicts_with_all = ["timestamp_url", "timestamp_digest", "timestamp_retries", "no_preflight"])]
    no_timestamp: bool,

    /// Don't check that a timestamp server answers before the key is used.
    #[arg(long)]
    no_preflight: bool,

    /// Don't download missing intermediate certificates. Normally, when the
    /// key comes with only its own certificate, endorse fetches the issuers
    /// from the certificate's AIA link, as Windows does.
    #[arg(long)]
    no_aia: bool,

    /// Write the signed file here instead of replacing the input. Only with
    /// one input file.
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,

    /// Files to sign.
    #[arg(required = true)]
    files: Vec<PathBuf>,
}

#[derive(Args)]
struct TimestampCommandArgs {
    #[command(flatten)]
    timestamp: TimestampArgs,

    /// Write the result here instead of replacing the input. Only with one
    /// input file.
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,

    /// Signed files to timestamp.
    #[arg(required = true)]
    files: Vec<PathBuf>,
}

#[derive(Args)]
struct TimestampArgs {
    /// RFC 3161 timestamp server, HTTP or HTTPS. Repeat to give fallbacks,
    /// tried in order; replaces the profile's servers. Default: the
    /// profile's, or Certum, then DigiCert, then Sectigo.
    #[arg(long, value_name = "URL")]
    timestamp_url: Vec<String>,

    /// Digest for the timestamp request (signtool's /td). Defaults to the
    /// signature's digest.
    #[arg(long, value_name = "DIGEST", value_parser = parse_digest)]
    timestamp_digest: Option<DigestAlgorithm>,

    /// Attempts per server when it can't be reached, waiting 1 s, 2 s, ...
    /// between them. Default 3.
    #[arg(long, value_name = "N")]
    timestamp_retries: Option<u32>,
}

fn parse_digest(s: &str) -> Result<DigestAlgorithm, String> {
    DigestAlgorithm::from_name(s)
        .ok_or_else(|| format!("unknown digest {s:?}; use sha256, sha384 or sha512"))
}

fn parse_input(s: &str) -> Result<(String, String), String> {
    s.split_once('=')
        .filter(|(name, _)| !name.is_empty())
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .ok_or_else(|| format!("{s:?} isn't NAME=VALUE"))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match &cli.command {
        Command::Sign(args) => sign(&cli, args),
        Command::Timestamp(args) => timestamp(&cli, args),
        Command::Logout => logout(&cli),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

/// The configuration for this run, if any: --config, ENDORSE_CONFIG, or
/// the nearest endorse.toml.
fn load_config(cli: &Cli) -> Result<Option<Config>, String> {
    let from_env = process_var("ENDORSE_CONFIG").map(PathBuf::from);
    let cwd = std::env::current_dir().map_err(|e| format!("finding the current folder: {e}"))?;
    Config::discover(cli.config.as_deref(), from_env.as_deref(), &cwd).map_err(|e| e.to_string())
}

fn profile_name(cli: &Cli) -> Option<String> {
    cli.profile
        .clone()
        .or_else(|| process_var("ENDORSE_PROFILE"))
}

fn is_pfx(path: &Path, data: &[u8]) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    matches!(ext.as_deref(), Some("pfx" | "p12")) || data.first() == Some(&0x30)
}

/// Loads a PEM or PFX key file.
fn load_file_key(
    key: &Path,
    cert: Option<&Path>,
    password: Option<&str>,
) -> Result<FileKey, String> {
    let data =
        Zeroizing::new(std::fs::read(key).map_err(|e| format!("reading {}: {e}", key.display()))?);
    if is_pfx(key, &data) {
        if cert.is_some() {
            return Err("a certificate file is only for PEM keys; a PFX file holds its own".into());
        }
        return FileKey::from_pfx(&data, password.unwrap_or_default())
            .map_err(|e| format!("{}: {e}", key.display()));
    }
    let key_pem =
        std::str::from_utf8(&data).map_err(|_| format!("{} isn't PEM text", key.display()))?;
    let certs = match cert {
        Some(path) => Zeroizing::new(
            std::fs::read_to_string(path)
                .map_err(|e| format!("reading {}: {e}", path.display()))?,
        ),
        None => Zeroizing::new(key_pem.to_owned()),
    };
    FileKey::from_pem(key_pem, &certs).map_err(|e| format!("{}: {e}", key.display()))
}

/// Reads the PEM certificates in a file.
fn load_certificates(path: &Path) -> Result<Vec<x509_cert::Certificate>, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    x509_cert::Certificate::load_pem_chain(text.as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Opens the key a profile names.
/// `login_code` gives a Certum profile's one-time code or seed, and is
/// called only if a login is needed.
fn open_provider(
    provider: &Provider,
    login_code: &dyn Fn() -> Result<Zeroizing<String>, String>,
    verbose: bool,
) -> Result<Box<dyn KeySource>, String> {
    match provider {
        Provider::File {
            key,
            cert,
            password,
        } => Ok(Box::new(load_file_key(
            key,
            cert.as_deref(),
            password.as_ref().map(|p| p.as_str()),
        )?)),
        Provider::Pkcs11 {
            module,
            token,
            key_label,
            key_id,
            cert,
            pin,
            env,
        } => {
            for (name, value) in env {
                // SAFETY: set_var races with other threads reading the
                // environment. This runs on the main thread before any
                // other thread exists: before the module is loaded, and
                // endorse starts none of its own.
                #[allow(unsafe_code)]
                unsafe {
                    std::env::set_var(name, value.as_str());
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
            Ok(Box::new(
                Pkcs11Key::open(&options).map_err(|e| format!("{}: {e}", module.display()))?,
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
            };
            let cache = (*session == SessionMode::Cache)
                .then(|| session_cache::entry_name(&options.endpoint, email, client_id));
            let store = session_cache::store_name();
            let saved = match (&cache, store) {
                (Some(_), None) => {
                    eprintln!(
                        "warning: there's no keystore here to keep the Certum session in; logging in"
                    );
                    None
                }
                (Some(name), Some(store)) => session_cache::load(name).unwrap_or_else(|e| {
                    eprintln!("warning: reading the saved Certum session from {store}: {e}");
                    None
                }),
                (None, _) => None,
            };
            let key = CertumKey::open_with(CertumWeb::new(), &options, saved, std::thread::sleep)
                .map_err(|e| e.to_string())?;
            if let (Some(name), Some(store)) = (&cache, store) {
                let minutes = key.session().expires_at.saturating_sub(unix_now()) / 60;
                if key.resumed() {
                    if verbose {
                        eprintln!("reusing the saved Certum session ({minutes} min left)");
                    }
                } else {
                    match session_cache::save(name, &key.session()) {
                        Ok(()) if verbose => {
                            eprintln!("kept the Certum session in {store} for {minutes} min")
                        }
                        Ok(()) => {}
                        Err(e) => eprintln!("warning: keeping the Certum session in {store}: {e}"),
                    }
                }
            }
            Ok(Box::new(key))
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Timestamp settings after the command line has had its say.
fn apply_flags(mut settings: TimestampSettings, args: &TimestampArgs) -> TimestampSettings {
    if !args.timestamp_url.is_empty() {
        settings.urls.clone_from(&args.timestamp_url);
        settings.fallback = false;
    }
    if args.timestamp_digest.is_some() {
        settings.digest = args.timestamp_digest;
    }
    if args.timestamp_retries.is_some() {
        settings.retries = args.timestamp_retries;
    }
    settings
}

fn timestamp_client(settings: &TimestampSettings) -> Rfc3161<RustCrypto, Http> {
    let mut urls = settings.urls.clone();
    if settings.fallback {
        for server in DEFAULT_SERVERS {
            if !urls.iter().any(|u| u == server) {
                urls.push(server.to_string());
            }
        }
    }
    Rfc3161::new(urls, Http::new()).with_attempts(settings.retries.unwrap_or(3))
}

fn check_output(output: Option<&PathBuf>, files: &[PathBuf]) -> Result<(), String> {
    if output.is_some() && files.len() != 1 {
        return Err("-o can only be used with one input file".into());
    }
    Ok(())
}

/// Everything `sign` needs, from flags and, without --key, a profile.
struct Plan {
    key: Box<dyn KeySource>,
    digest: DigestAlgorithm,
    options: SignOptions,
    timestamp: TimestampSettings,
}

fn plan_signing(cli: &Cli, args: &SignArgs) -> Result<Plan, String> {
    let profile_settings;
    let key;
    if let Some(key_path) = &args.key {
        if cli.profile.is_some() {
            return Err("--key and --profile can't be used together".into());
        }
        let password = args
            .password_env
            .as_deref()
            .or(Some("ENDORSE_KEY_PASSWORD"))
            .and_then(process_var)
            .map(Zeroizing::new);
        key = Box::new(load_file_key(
            key_path,
            args.cert.as_deref(),
            password.as_deref().map(|p| p.as_str()),
        )?) as Box<dyn KeySource>;
        profile_settings = None;
    } else {
        let config = load_config(cli)?.ok_or(
            "nothing to sign with: pass --key, or add an endorse.toml with a profile (see the README)",
        )?;
        let profile = config
            .profile(profile_name(cli).as_deref())
            .map_err(|e| e.to_string())?;
        let overrides: BTreeMap<String, String> = args.input.iter().cloned().collect();
        let prompter = prompt::Terminal;
        let env = Environment {
            var: &process_var,
            interactive: prompt::interactive(),
            prompter: Some(&prompter),
            overrides: &overrides,
        };
        let resolved = profile.resolve(&env).map_err(|e| e.to_string())?;
        let login_code = || profile.login_code(&env).map_err(|e| e.to_string());
        key = open_provider(&resolved.provider, &login_code, cli.verbose)?;
        profile_settings = Some(resolved);
    }
    let key = if args.no_aia {
        key
    } else {
        complete_chain(key, cli.verbose)
    };
    let profile = profile_settings.as_ref();
    let mut timestamp = apply_flags(
        profile.map(|p| p.timestamp.clone()).unwrap_or_default(),
        &args.timestamp,
    );
    if args.no_timestamp {
        timestamp.enabled = false;
    }
    if args.no_preflight {
        timestamp.preflight = false;
    }
    Ok(Plan {
        key,
        digest: args
            .digest
            .or(profile.and_then(|p| p.digest))
            .unwrap_or(DigestAlgorithm::Sha256),
        options: SignOptions {
            description: args
                .description
                .clone()
                .or_else(|| profile.and_then(|p| p.description.clone())),
            url: args
                .url
                .clone()
                .or_else(|| profile.and_then(|p| p.url.clone())),
            timestamp_digest: timestamp.digest,
        },
        timestamp,
    })
}

/// Adds intermediates from the signing certificate's AIA link when the key
/// came without them. A gap that remains is a warning, not an error:
/// Windows may still find the intermediates itself when it checks.
fn complete_chain(key: Box<dyn KeySource>, verbose: bool) -> Box<dyn KeySource> {
    let done = aia::complete::<RustCrypto>(key.certificates().to_vec(), &Http::new());
    if verbose {
        for url in &done.fetched {
            eprintln!("fetched an issuer certificate from {url}");
        }
    }
    if let Some(problem) = &done.problem {
        eprintln!(
            "warning: the signature may lack intermediate certificates: {problem}.              Add them with --cert or the profile's `cert`"
        );
    }
    if done.chain.len() == key.certificates().len() {
        key
    } else {
        Box::new(WithChain::new(key, done.chain))
    }
}

fn sign(cli: &Cli, args: &SignArgs) -> Result<(), String> {
    check_output(args.output.as_ref(), &args.files)?;
    let plan = plan_signing(cli, args)?;
    let tsa = timestamp_client(&plan.timestamp);
    if plan.timestamp.enabled && plan.timestamp.preflight {
        // Before the key is used: no signature is spent if no server answers.
        let server = tsa.preflight().map_err(|e| match e {
            endorse_core::Error::Timestamp(msg) => {
                format!("no timestamp server answered, so nothing was signed: {msg}")
            }
            other => format!("checking the timestamp servers: {other}"),
        })?;
        if cli.verbose {
            eprintln!("timestamp server answering: {server}");
        }
    }
    let timestamper: Option<&dyn Timestamper> = if plan.timestamp.enabled {
        Some(&tsa)
    } else {
        None
    };
    for file in &args.files {
        let output = args.output.as_deref().unwrap_or(file);
        let report = pe::sign_file::<RustCrypto>(
            file,
            output,
            plan.digest,
            plan.key.as_ref(),
            &plan.options,
            timestamper,
        )
        .map_err(|e| format!("{}: {e}", file.display()))?;
        if cli.verbose {
            match report.timestamp_server {
                Some(server) => eprintln!("signed {} (timestamp: {server})", output.display()),
                None => eprintln!("signed {} (no timestamp)", output.display()),
            }
        }
    }
    Ok(())
}

/// Deletes the profile's saved Certum session.
fn logout(cli: &Cli) -> Result<(), String> {
    let config = load_config(cli)?.ok_or("no endorse.toml, so no profile to log out of")?;
    let profile = config
        .profile(profile_name(cli).as_deref())
        .map_err(|e| e.to_string())?;
    let overrides = BTreeMap::new();
    let prompter = prompt::Terminal;
    let env = Environment {
        var: &process_var,
        interactive: prompt::interactive(),
        prompter: Some(&prompter),
        overrides: &overrides,
    };
    let resolved = profile
        .resolve_without_code(&env)
        .map_err(|e| e.to_string())?;
    let Provider::Certum {
        endpoint,
        email,
        client_id,
        ..
    } = &resolved.provider
    else {
        return Err(format!(
            "profile \"{}\" isn't a certum profile; only those keep a session",
            resolved.name
        ));
    };
    let endpoint = endpoint
        .clone()
        .unwrap_or_else(|| endorse_core::certum::ENDPOINT.to_string());
    let name = session_cache::entry_name(&endpoint, email, client_id);
    match session_cache::delete(&name)? {
        true => eprintln!("forgot the saved Certum session for {email}"),
        false => eprintln!("there was no saved Certum session for {email}"),
    }
    Ok(())
}

fn timestamp(cli: &Cli, args: &TimestampCommandArgs) -> Result<(), String> {
    check_output(args.output.as_ref(), &args.files)?;
    // A profile's timestamp settings apply, but its key inputs aren't
    // needed. Without --profile, a file with no usable profile is fine.
    let named = profile_name(cli);
    let mut settings = TimestampSettings::default();
    if let Some(config) = load_config(cli)? {
        let profile = match config.profile(named.as_deref()) {
            Ok(p) => Some(p),
            Err(e) if named.is_some() => return Err(e.to_string()),
            Err(_) => None,
        };
        if let Some(profile) = profile {
            let overrides = BTreeMap::new();
            let prompter = prompt::Terminal;
            let env = Environment {
                var: &process_var,
                interactive: prompt::interactive(),
                prompter: Some(&prompter),
                overrides: &overrides,
            };
            settings = profile.timestamp(&env).map_err(|e| e.to_string())?;
        }
    } else if let Some(name) = named {
        return Err(format!(
            "profile \"{name}\" asked for, but there's no endorse.toml"
        ));
    }
    let settings = apply_flags(settings, &args.timestamp);
    let tsa = timestamp_client(&settings);
    for file in &args.files {
        let output = args.output.as_deref().unwrap_or(file);
        let report = pe::timestamp_file::<RustCrypto>(file, output, &tsa, settings.digest)
            .map_err(|e| format!("{}: {e}", file.display()))?;
        if cli.verbose
            && let Some(server) = report.timestamp_server
        {
            eprintln!("timestamped {} ({server})", output.display());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_servers_are_plain_http() {
        assert!(DEFAULT_SERVERS.iter().all(|s| s.starts_with("http://")));
    }

    #[test]
    fn cli_definition_is_valid() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn inputs_parse() {
        assert_eq!(
            parse_input("pw=a=b").unwrap(),
            ("pw".to_string(), "a=b".to_string())
        );
        assert!(parse_input("=x").is_err());
        assert!(parse_input("novalue").is_err());
    }

    #[test]
    fn flags_override_profile_timestamps() {
        let profile = TimestampSettings {
            urls: vec!["http://a".into()],
            fallback: true,
            retries: Some(5),
            ..TimestampSettings::default()
        };
        let args = TimestampArgs {
            timestamp_url: vec!["http://b".into()],
            timestamp_digest: None,
            timestamp_retries: None,
        };
        let s = apply_flags(profile.clone(), &args);
        assert_eq!(s.urls, ["http://b"]);
        assert!(
            !s.fallback,
            "named servers on the command line mean only those"
        );
        assert_eq!(s.retries, Some(5));

        let client = timestamp_client(&profile);
        assert_eq!(client.urls()[0], "http://a");
        assert_eq!(&client.urls()[1..], DEFAULT_SERVERS);
    }
}
