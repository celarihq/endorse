// First, so its `eprintln!` and the other printing macros, which never
// print a filled-in value, replace the standard ones in every module below.
#[macro_use]
mod redact;

mod agent;
mod prompt;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use endorse_config::AsWritten;
use endorse_config::{
    Config, Environment, Format, IfSigned, Profile, Provider, Resolved, TimestampSettings,
    UserConfig, process_var,
};
use endorse_core::DigestAlgorithm;
use endorse_core::KeySource;
use endorse_core::authenticode::{self, SignOptions};
use endorse_core::backend::RustCrypto;
use endorse_core::mark::written;
use endorse_core::minisign;
use endorse_core::remote::{Outcome, RemoteLog};
use endorse_core::timestamp::{Rfc3161, Timestamper};
use endorse_core::tlog;
use endorse_keys::http::{Http, ServiceWeb};
use endorse_keys::{
    LoadedKey, Notes, Opened, complete_chain, limited, load_key_file, open_profile, remote_options,
    session_cache, timestamp_client, unix_now,
};
use zeroize::Zeroizing;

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

    /// Profile or flow from the configuration file. Default: ENDORSE_PROFILE,
    /// the file's `default`, or its only profile. `sign` takes several, comma-
    /// separated or repeated, and applies them in order: `-p release,updates`
    /// signs with Authenticode, then with Minisign over the signed file.
    #[arg(short, long, global = true, value_name = "NAME", value_delimiter = ',')]
    profile: Vec<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Sign PE files (EXE, DLL, SYS, ...) and MSIs in place, or to -o; or,
    /// with --format minisign, write a Minisign signature beside any file.
    Sign(Box<SignArgs>),
    /// Add or replace the timestamp on signed PE files, without the key.
    Timestamp(TimestampCommandArgs),
    /// Forget the profile's saved Certum session (`session = "cache"`).
    Logout,
    /// Keep a profile's key open in the background for later runs
    /// (`session = "agent"`).
    #[command(subcommand)]
    Agent(AgentCommand),
    /// Show the audit log of the profile's signing server, or check it
    /// against a checkpoint kept from earlier (`provider = "remote"`).
    #[command(subcommand)]
    Log(LogCommand),
}

#[derive(Subcommand)]
enum LogCommand {
    /// Print the `log_key` setting for the profile, then the log's latest
    /// checkpoint.
    Show(LogShowArgs),
    /// Check that the log still holds the lines a saved checkpoint covers.
    Check(LogCheckArgs),
}

#[derive(Args)]
struct LogShowArgs {
    /// A value for one of the profile's inputs, as NAME=VALUE. Repeatable.
    #[arg(long, value_name = "NAME=VALUE", value_parser = parse_input)]
    input: Vec<(String, String)>,
}

#[derive(Args)]
struct LogCheckArgs {
    /// A value for one of the profile's inputs, as NAME=VALUE. Repeatable.
    #[arg(long, value_name = "NAME=VALUE", value_parser = parse_input)]
    input: Vec<(String, String)>,

    /// Once the check holds, replace FILE with the log's latest checkpoint,
    /// for the next run to check against; when FILE doesn't exist, save the
    /// latest checkpoint there.
    #[arg(long)]
    update: bool,

    /// A checkpoint kept from earlier, as `endorse sign` or `endorse log
    /// show` printed it; - reads standard input.
    file: PathBuf,
}

#[derive(Subcommand)]
enum AgentCommand {
    /// Log in through the profile's agent now, starting it if need be:
    /// asks for the PIN, password or code here. (`endorse sign` does this
    /// itself when the agent holds no key.)
    Start(AgentStartArgs),
    /// Stop the profile's agent, forgetting the key.
    Stop,
    /// Say what the profile's agent holds and when it will stop.
    Status,
    /// Run the agent itself; `start` and `sign` launch this.
    #[command(hide = true)]
    Serve(AgentServeArgs),
}

#[derive(Args)]
struct AgentStartArgs {
    /// Stop after this long with nothing to sign: 30s, 15m, 2h.
    #[arg(long, default_value = "15m", value_parser = agent::parse_duration)]
    idle: std::time::Duration,

    /// A value for one of the profile's inputs, as NAME=VALUE. Repeatable.
    #[arg(long, value_name = "NAME=VALUE", value_parser = parse_input)]
    input: Vec<(String, String)>,
}

#[derive(Args)]
struct AgentServeArgs {
    #[arg(long, value_parser = agent::parse_duration)]
    idle: std::time::Duration,
}

#[derive(Args)]
struct SignArgs {
    /// Signature format: authenticode (the default), embedded in PE and MSI
    /// files; or minisign, a FILE.minisig beside each file, made with a
    /// minisign secret key. Replaces the profile's `format`.
    #[arg(long, value_name = "FORMAT", value_parser = parse_format)]
    format: Option<Format>,

    /// What to do with a file that already has a signature of a step's
    /// kind: replace it (the default), refuse (fail before anything is
    /// signed), skip (leave that file alone for that step) or append (add
    /// the new signature beside the ones a PE file has). Replaces every
    /// profile's `if_signed`. With several Authenticode profiles, it
    /// decides for the first; the later ones add theirs beside it.
    #[arg(long, value_name = "MODE", value_parser = parse_if_signed)]
    if_signed: Option<IfSigned>,

    /// Key file, instead of a profile: PEM (PKCS#8, PKCS#1 or SEC1, maybe
    /// encrypted), PFX/PKCS#12, or a minisign secret key.
    #[arg(long, value_name = "FILE", conflicts_with = "input")]
    key: Option<PathBuf>,

    /// Minisign: the key's .pub file. The signer must match it. Needed when
    /// signing through the agent; otherwise read from the secret key.
    #[arg(long, value_name = "FILE")]
    public_key: Option<PathBuf>,

    /// Minisign: the trusted comment, signed with the file. Default:
    /// "timestamp:<seconds>\tfile:<name>\thashed", as minisign writes it.
    #[arg(long, value_name = "TEXT")]
    trusted_comment: Option<String>,

    /// PEM file with the signing certificate and intermediates, when the
    /// key file is PEM and doesn't hold them itself. Only with --key.
    #[arg(long, value_name = "FILE", requires = "key")]
    cert: Option<PathBuf>,

    /// Environment variable holding the key's password (PFX or encrypted PEM). Only with --key.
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

    /// Write the signed file here instead of replacing the input (Minisign
    /// alone: the signature file, instead of FILE.minisig; after an
    /// Authenticode profile, Minisign signs this file, in FILE.minisig).
    /// Only with one input file.
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,

    /// How many files to work on at once, 1 to 64. What each prints comes
    /// out in the order the files were given.
    #[arg(
        short,
        long,
        value_name = "N",
        default_value_t = 8,
        value_parser = clap::value_parser!(u32).range(1..=64)
    )]
    jobs: u32,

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

    /// How many files to work on at once, 1 to 64. What each prints comes
    /// out in the order the files were given.
    #[arg(
        short,
        long,
        value_name = "N",
        default_value_t = 8,
        value_parser = clap::value_parser!(u32).range(1..=64)
    )]
    jobs: u32,

    /// Signed files to timestamp.
    #[arg(required = true)]
    files: Vec<PathBuf>,
}

#[derive(Args)]
struct TimestampArgs {
    /// RFC 3161 timestamp server, HTTP or HTTPS. Repeat to give fallbacks,
    /// tried in order; replaces the profile's servers. Default: the
    /// profile's servers (its provider's, then the other profiles', then
    /// DigiCert's), or with --key, DigiCert's.
    #[arg(long, value_name = "URL")]
    timestamp_url: Vec<String>,

    /// Digest for the timestamp request (signtool's /td). Defaults to the
    /// signature's digest.
    #[arg(long, value_name = "DIGEST", value_parser = parse_digest)]
    timestamp_digest: Option<DigestAlgorithm>,

    /// Attempts per server when it can't be reached, waiting 1 s, 2 s, ...
    /// between them: up to 10, the first included; 0 and 1 both mean one.
    /// Default 3.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(0..=10))]
    timestamp_retries: Option<u32>,
}

fn parse_digest(s: &str) -> Result<DigestAlgorithm, String> {
    DigestAlgorithm::from_name(s)
        .ok_or_else(|| format!("unknown digest {s:?}; use sha256, sha384 or sha512"))
}

fn parse_format(s: &str) -> Result<Format, String> {
    Format::from_name(s)
        .ok_or_else(|| format!("unknown format {s:?}; use authenticode or minisign"))
}

fn parse_if_signed(s: &str) -> Result<IfSigned, String> {
    IfSigned::parse(s)
}

fn parse_input(s: &str) -> Result<(String, String), String> {
    s.split_once('=')
        .filter(|(name, _)| !name.is_empty())
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .ok_or_else(|| format!("{s:?} isn't NAME=VALUE"))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let inputs = match &cli.command {
        Command::Sign(args) => args.input.as_slice(),
        Command::Agent(AgentCommand::Start(args)) => args.input.as_slice(),
        _ => &[],
    };
    for (name, value) in inputs {
        redact::note(&format!("${{input.{name}}}"), value);
    }
    let result = match &cli.command {
        Command::Sign(args) => sign(&cli, args),
        Command::Timestamp(args) => timestamp(&cli, args),
        Command::Logout => logout(&cli),
        Command::Agent(AgentCommand::Start(args)) => agent_start(&cli, args),
        Command::Agent(AgentCommand::Stop) => agent_stop(&cli),
        Command::Agent(AgentCommand::Status) => agent_status(&cli),
        Command::Agent(AgentCommand::Serve(args)) => agent_serve(&cli, args),
        Command::Log(LogCommand::Show(args)) => log_show(&cli, args),
        Command::Log(LogCommand::Check(args)) => match log_check(&cli, args) {
            Ok(true) => Ok(()),
            // Said already.
            Ok(false) => return ExitCode::FAILURE,
            Err(msg) => Err(msg),
        },
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

/// A configuration error's message, with the files' own text marked so
/// that it is printed as written ([`endorse_core::mark`]).
fn config_error(e: endorse_config::Error) -> String {
    e.marked().to_string()
}

/// The configuration for this run, if any: --config, ENDORSE_CONFIG, or
/// the nearest endorse.toml.
fn load_config(cli: &Cli) -> Result<Option<Config>, String> {
    let from_env = process_var("ENDORSE_CONFIG").map(PathBuf::from);
    let cwd = std::env::current_dir().map_err(|e| format!("finding the current folder: {e}"))?;
    let user = match UserConfig::default_path(&process_var) {
        Some(path) => UserConfig::load(&path).map_err(config_error)?,
        None => None,
    };
    Config::discover(
        cli.config.as_deref(),
        from_env.as_deref(),
        &cwd,
        user.as_ref(),
    )
    .map_err(config_error)
}

/// The profiles asked for, in order: from --profile (comma-separated, maybe
/// repeated), else ENDORSE_PROFILE (comma-separated too). Empty when
/// neither names any.
fn profile_names(cli: &Cli) -> Result<Vec<String>, String> {
    let (names, from) = if !cli.profile.is_empty() {
        (cli.profile.clone(), "--profile")
    } else if let Some(value) = process_var("ENDORSE_PROFILE") {
        (
            value.split(',').map(String::from).collect(),
            "ENDORSE_PROFILE",
        )
    } else {
        return Ok(Vec::new());
    };
    let names: Vec<String> = names.iter().map(|n| n.trim().to_string()).collect();
    if names.iter().any(String::is_empty) {
        return Err(format!(
            "{from} has an empty profile name; separate names with single commas, as in \
             release,updates"
        ));
    }
    Ok(names)
}

/// The profile for a command that works with one: `command` names it in
/// the error when several are given.
fn profile_name(cli: &Cli, command: &str) -> Result<Option<String>, String> {
    let mut names = profile_names(cli)?;
    if names.len() > 1 {
        return Err(format!(
            "`endorse {command}` works with one profile, and {} were given ({}); only `endorse \
             sign` takes several",
            names.len(),
            names.join(", ")
        ));
    }
    Ok(names.pop())
}

/// Timestamp settings after the command line has had its say. Servers
/// given with --timestamp-url replace the whole list.
fn apply_flags(mut settings: TimestampSettings, args: &TimestampArgs) -> TimestampSettings {
    if !args.timestamp_url.is_empty() {
        settings.servers.clone_from(&args.timestamp_url);
    }
    if args.timestamp_digest.is_some() {
        settings.digest = args.timestamp_digest;
    }
    if args.timestamp_retries.is_some() {
        settings.retries = args.timestamp_retries;
    }
    settings
}

fn check_output(output: Option<&PathBuf>, files: &[PathBuf]) -> Result<(), String> {
    if output.is_some() && files.len() != 1 {
        return Err("-o can only be used with one input file".into());
    }
    Ok(())
}

/// Everything `sign` needs, from flags and, without --key, its profiles.
/// A run with several profiles has passed [`endorse_config::check_flow`],
/// so it has any number of Authenticode steps, which change the file and
/// come first, then at most one Minisign step.
struct Plan {
    /// The Authenticode steps in run order; empty when the run has none.
    authenticode: Vec<AuthenticodePlan>,
    minisign: Option<MinisignPlan>,
}

struct AuthenticodePlan {
    key: Box<dyn KeySource>,
    digest: DigestAlgorithm,
    options: SignOptions,
    timestamp: TimestampSettings,
    /// Add the signature beside the ones a file has, rather than replace
    /// them: the first step's `if_signed = "append"`, and always for a
    /// later step, which adds to what the earlier ones made.
    append: bool,
    /// The profile it comes from, for messages; `None` with --key.
    profile: Option<String>,
    server: Option<SigningServer>,
    /// The profile's settings as written, for messages; empty with --key.
    written: AsWritten,
}

struct MinisignPlan {
    key: Box<dyn KeySource>,
    /// The key ID and public key the signatures name.
    public: minisign::PublicKey,
    options: minisign::SignOptions,
    /// The profile it comes from, for messages; `None` with --key.
    profile: Option<String>,
    server: Option<SigningServer>,
    /// The profile's settings as written, for messages; empty with --key.
    written: AsWritten,
}

/// The signing server a step's key is on, whose audit log records its
/// signatures.
struct SigningServer {
    url: String,
    profile: String,
    /// Whether the profile names the log's keys, which every checkpoint is
    /// then checked with.
    log_key: bool,
}

impl SigningServer {
    fn of(resolved: &Resolved) -> Option<Self> {
        match &resolved.provider {
            Provider::Remote {
                server, log_keys, ..
            } => Some(Self {
                url: server.clone(),
                profile: resolved.name.clone(),
                log_key: !log_keys.is_empty(),
            }),
            _ => None,
        }
    }
}

/// Refuses flags for a format the run has no step in, before anything is
/// opened. A flag for a format the run does sign in goes to that step.
fn refuse_flags(args: &SignArgs, formats: &[Format]) -> Result<(), String> {
    use Format::{Authenticode, Minisign};
    let t = &args.timestamp;
    let flags: &[(&str, bool, Format)] = &[
        ("--cert", args.cert.is_some(), Authenticode),
        ("--digest", args.digest.is_some(), Authenticode),
        ("--description", args.description.is_some(), Authenticode),
        ("--url", args.url.is_some(), Authenticode),
        ("--timestamp-url", !t.timestamp_url.is_empty(), Authenticode),
        (
            "--timestamp-digest",
            t.timestamp_digest.is_some(),
            Authenticode,
        ),
        (
            "--timestamp-retries",
            t.timestamp_retries.is_some(),
            Authenticode,
        ),
        ("--no-timestamp", args.no_timestamp, Authenticode),
        ("--no-preflight", args.no_preflight, Authenticode),
        ("--no-aia", args.no_aia, Authenticode),
        ("--public-key", args.public_key.is_some(), Minisign),
        (
            "--trusted-comment",
            args.trusted_comment.is_some(),
            Minisign,
        ),
    ];
    for absent in [Authenticode, Minisign] {
        if formats.contains(&absent) {
            continue;
        }
        let stray: Vec<&str> = flags
            .iter()
            .filter(|(_, set, only)| *set && *only == absent)
            .map(|(name, ..)| *name)
            .collect();
        if stray.is_empty() {
            continue;
        }
        let are = if stray.len() == 1 { "is" } else { "are" };
        let stray = stray.join(", ");
        return Err(match absent {
            Authenticode => format!(
                "{stray} {are} for Authenticode; a Minisign signature has no certificate, digest \
                 choice or timestamp"
            ),
            Minisign => format!(
                "{stray} {are} for Minisign signatures; add --format minisign (or set \
                 `format = \"minisign\"` in the profile)"
            ),
        });
    }
    Ok(())
}

fn not_a_minisign_key(path: &Path) -> String {
    format!(
        "{}: --format minisign needs a minisign secret key (made by `minisign -G`); this is a PEM \
         or PFX key, which signs Authenticode",
        path.display()
    )
}

/// Reads a minisign `.pub` file.
fn read_public_key(path: &Path) -> Result<minisign::PublicKey, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    minisign::PublicKey::from_text(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// One step of a run, chosen before anything is resolved or opened.
struct Step<'c> {
    format: Format,
    /// The profile it comes from; `None` with --key.
    profile: Option<Profile<'c>>,
    /// What it does with a file that already has its kind of signature.
    if_signed: IfSigned,
}

/// The run's steps in order: the --key step, or one per profile (with
/// `config`). The order and the flags are checked here; nothing is
/// resolved or opened.
fn select_steps<'c>(
    args: &SignArgs,
    config: Option<&'c Config>,
    names: &[String],
) -> Result<Vec<Step<'c>>, String> {
    let steps = match config {
        None => {
            let format = args.format.unwrap_or_default();
            refuse_flags(args, &[format])?;
            vec![Step {
                format,
                profile: None,
                if_signed: args.if_signed.unwrap_or_default(),
            }]
        }
        Some(config) => profile_steps(args, config, names)?,
    };
    // A profile can't say this (its file is refused when read), but
    // --if-signed applies to the Minisign step too.
    if steps
        .iter()
        .any(|s| s.format == Format::Minisign && s.if_signed == IfSigned::Append)
    {
        return Err(
            "--if-signed append is for Authenticode; a Minisign signature is a file of its own, \
             so there is nothing to add to"
                .into(),
        );
    }
    Ok(steps)
}

/// The steps for the run's profiles, checked as [`select_steps`] says.
fn profile_steps<'c>(
    args: &SignArgs,
    config: &'c Config,
    names: &[String],
) -> Result<Vec<Step<'c>>, String> {
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let profiles = config.steps(&names).map_err(config_error)?;
    // A flow named once can still give several profiles.
    if profiles.len() > 1 && args.format.is_some() {
        return Err(
            "--format can't be used with several profiles; each signs in the format its profile \
             sets"
                .into(),
        );
    }
    // --format replaces a single profile's own.
    let formats: Vec<Format> = match (profiles.as_slice(), args.format) {
        ([_], Some(format)) => vec![format],
        _ => profiles.iter().map(Profile::format).collect(),
    };
    let flow: Vec<(&str, Format)> = profiles
        .iter()
        .map(Profile::name)
        .zip(formats.iter().copied())
        .collect();
    endorse_config::check_flow(&flow).map_err(config_error)?;
    refuse_flags(args, &formats)?;
    let mut authenticode_seen = false;
    Ok(profiles
        .into_iter()
        .zip(formats)
        .map(|(profile, format)| {
            // --if-signed replaces every profile's own.
            let mut if_signed = args.if_signed.unwrap_or_else(|| profile.if_signed());
            if format == Format::Authenticode {
                // A later Authenticode step adds its signature beside the
                // ones the earlier steps made in this run. `if_signed` is
                // about signatures a file had before the run, which the
                // first Authenticode step decides for all of them.
                if authenticode_seen {
                    if_signed = IfSigned::Append;
                }
                authenticode_seen = true;
            }
            Step {
                format,
                if_signed,
                profile: Some(profile),
            }
        })
        .collect())
}

/// What the steps do with one file: sign it, or leave it alone. `false`
/// too for a step the run doesn't have.
#[derive(Debug, Clone, Copy, Default)]
struct ToDo {
    authenticode: bool,
    minisign: bool,
}

impl ToDo {
    fn signs(self, format: Format) -> bool {
        match format {
            Format::Authenticode => self.authenticode,
            Format::Minisign => self.minisign,
        }
    }
}

/// The file a run leaves signed: the input, or -o when the run has an
/// Authenticode step.
fn artifact<'a>(args: &'a SignArgs, authenticode_in_run: bool, file: &'a Path) -> &'a Path {
    match (authenticode_in_run, &args.output) {
        (true, Some(output)) => output,
        _ => file,
    }
}

/// Where the Minisign step writes `file`'s signature: -o in a run with no
/// Authenticode step, else FILE.minisig beside the signed file.
fn minisign_output(args: &SignArgs, authenticode_in_run: bool, file: &Path) -> PathBuf {
    match (authenticode_in_run, &args.output) {
        (false, Some(output)) => output.clone(),
        _ => minisig_path(artifact(args, authenticode_in_run, file)),
    }
}

/// The signature of `format` that `file` already has, described for
/// messages, or `None`. Only presence counts: a signature isn't checked.
fn existing_signature(
    args: &SignArgs,
    format: Format,
    authenticode_in_run: bool,
    file: &Path,
) -> Result<Option<String>, String> {
    match format {
        Format::Authenticode => endorse_core::is_signed(file)
            .map(|signed| signed.then(|| "Authenticode".to_string()))
            .map_err(|e| format!("{}: {e}", file.display())),
        Format::Minisign => {
            let signature = minisign_output(args, authenticode_in_run, file);
            Ok(signature
                .exists()
                .then(|| format!("Minisign, {}", signature.display())))
        }
    }
}

/// Decides what every step does with every file, before any input is
/// resolved, agent started or key opened. The Authenticode steps share one
/// decision, made with the first one's mode. A step whose mode is `replace`
/// signs without looking; one whose mode is `append` signs every file, but
/// looks for signed MSIs, which can hold only one signature. Files a step
/// refuses, signed MSIs it would append to, and MSIs a run with several
/// Authenticode steps would sign fail the run here, each kind named in one
/// error, so nothing is signed; files it skips are reported with -v.
fn decide(cli: &Cli, args: &SignArgs, steps: &[Step<'_>]) -> Result<Vec<ToDo>, String> {
    let authenticode_in_run = steps.iter().any(|s| s.format == Format::Authenticode);
    let authenticode_steps = steps
        .iter()
        .filter(|s| s.format == Format::Authenticode)
        .count();
    // The first Authenticode step decides for the later ones, which only
    // add to what it makes.
    let mut authenticode_seen = false;
    let deciding: Vec<&Step<'_>> = steps
        .iter()
        .filter(|s| {
            if s.format != Format::Authenticode {
                return true;
            }
            let first = !authenticode_seen;
            authenticode_seen = true;
            first
        })
        .collect();
    let mut todo = Vec::with_capacity(args.files.len());
    let mut refused = Vec::new();
    let mut skipped = Vec::new();
    let mut signed_msis = Vec::new();
    let mut msis_to_sign = Vec::new();
    for file in &args.files {
        let mut work = ToDo::default();
        for step in &deciding {
            let sign = match step.if_signed {
                IfSigned::Replace => true,
                // select_steps has refused it for a Minisign step.
                IfSigned::Append => {
                    if is_signed_msi(file)? {
                        signed_msis.push(file.display().to_string());
                    }
                    true
                }
                mode => match existing_signature(args, step.format, authenticode_in_run, file)? {
                    None => true,
                    Some(what) => {
                        let found = (file.display().to_string(), what);
                        match mode {
                            IfSigned::Refuse => refused.push(found),
                            _ => skipped.push(found),
                        }
                        false
                    }
                },
            };
            match step.format {
                Format::Authenticode => work.authenticode = sign,
                Format::Minisign => work.minisign = sign,
            }
        }
        if authenticode_steps > 1 && work.authenticode && is_msi(file)? {
            msis_to_sign.push(file.display().to_string());
        }
        todo.push(work);
    }
    if !refused.is_empty() {
        let refused: Vec<String> = refused
            .iter()
            .map(|(file, what)| format!("{file} ({what})"))
            .collect();
        return Err(format!(
            "nothing was signed, because this run refuses files that are already signed: {}",
            refused.join(", ")
        ));
    }
    if !signed_msis.is_empty() {
        return Err(format!(
            "nothing was signed: a signature can't be added to an MSI that is already signed, \
             because Windows Installer files hold one signature: {}",
            signed_msis.join(", ")
        ));
    }
    if !msis_to_sign.is_empty() {
        return Err(format!(
            "nothing was signed: this run makes {authenticode_steps} Authenticode signatures, and \
             a Windows Installer file holds one: {}. Sign MSIs with one profile",
            msis_to_sign.join(", ")
        ));
    }
    if cli.verbose {
        for (file, what) in &skipped {
            eprintln!("left {file} alone: already signed ({what})");
        }
    }
    Ok(todo)
}

/// Whether `file` is an MSI with a signature already. Only presence counts.
fn is_signed_msi(file: &Path) -> Result<bool, String> {
    if !is_msi(file)? {
        return Ok(false);
    }
    endorse_core::is_signed(file).map_err(|e| format!("{}: {e}", file.display()))
}

/// Whether `file` is a Windows Installer file.
fn is_msi(file: &Path) -> Result<bool, String> {
    endorse_core::FileFormat::detect(file)
        .map(|format| format == endorse_core::FileFormat::Msi)
        .map_err(|e| format!("{}: {e}", file.display()))
}

/// The keys and settings for the steps that have something to do.
fn plan_signing(
    cli: &Cli,
    args: &SignArgs,
    config: Option<&Config>,
    steps: &[Step<'_>],
) -> Result<Plan, String> {
    match config {
        Some(config) => plan_profiles(cli, args, config, steps),
        None => plan_key(cli, args, steps.first().ok_or("checked: a run has a step")?),
    }
}

/// The plan for --key: one step.
fn plan_key(cli: &Cli, args: &SignArgs, step: &Step<'_>) -> Result<Plan, String> {
    let format = step.format;
    let key_path = args
        .key
        .as_ref()
        .ok_or("checked: a run without a profile has --key")?;
    let password = args
        .password_env
        .as_deref()
        .or(Some("ENDORSE_KEY_PASSWORD"))
        .and_then(process_var)
        .map(Zeroizing::new);
    let loaded = load_key_file(
        key_path,
        args.cert.as_deref(),
        password.as_deref().map(|p| p.as_str()),
    )?;
    match (format, loaded) {
        (Format::Minisign, LoadedKey::Minisign(key)) => {
            let public = match &args.public_key {
                Some(path) => read_public_key(path)?,
                None => key.public(),
            };
            check_minisign_key(&key, &public, Some(key_path))?;
            Ok(Plan {
                authenticode: Vec::new(),
                minisign: Some(MinisignPlan {
                    key: Box::new(key),
                    public,
                    options: minisign::SignOptions {
                        trusted_comment: args.trusted_comment.clone(),
                        untrusted_comment: None,
                    },
                    profile: None,
                    server: None,
                    written: AsWritten::default(),
                }),
            })
        }
        (Format::Minisign, LoadedKey::File(_)) => Err(not_a_minisign_key(key_path)),
        (Format::Authenticode, LoadedKey::Minisign(_)) => Err(format!(
            "{} is a minisign secret key, which makes Minisign signatures; add --format minisign",
            key_path.display()
        )),
        (Format::Authenticode, LoadedKey::File(key)) => {
            let key: Box<dyn KeySource> = Box::new(key);
            check_signing_certificate(key.as_ref(), Some(key_path))?;
            Ok(Plan {
                authenticode: vec![authenticode_plan(
                    cli,
                    args,
                    key,
                    None,
                    step.if_signed == IfSigned::Append,
                )],
                minisign: None,
            })
        }
    }
}

/// The plan for the run's profiles, one or several, applied in order: the
/// steps [`select_steps`] chose (and checked), less those [`decide`] found
/// nothing to do for. Each stage is done for every profile before the next
/// begins, so nothing is opened for one profile that another could have
/// refused first: every input is resolved, then the keys are opened, then
/// checked, all before any file is signed.
fn plan_profiles(
    cli: &Cli,
    args: &SignArgs,
    config: &Config,
    steps: &[Step<'_>],
) -> Result<Plan, String> {
    let profiles: Vec<&Profile<'_>> = steps
        .iter()
        .map(|s| s.profile.as_ref())
        .collect::<Option<_>>()
        .ok_or("checked: a run with profiles has one for every step")?;
    let formats: Vec<Format> = steps.iter().map(|s| s.format).collect();

    // An --input goes to every profile that has an input of that name.
    let overrides: BTreeMap<String, String> = args.input.iter().cloned().collect();
    let prompter = prompt::Terminal;
    let env = Environment {
        note: &redact::note,
        var: &redact::var,
        interactive: prompt::interactive(),
        prompter: Some(&prompter),
        overrides: &overrides,
    };
    let mut resolved = Vec::with_capacity(profiles.len());
    let mut problems = Vec::new();
    for profile in &profiles {
        match profile.resolve(&env) {
            Ok(r) => resolved.push(r),
            Err(e) => problems.push(config_error(e)),
        }
    }
    if !problems.is_empty() {
        return Err(problems.join("\n"));
    }

    // Minisign's public key, read before any key is opened or agent started.
    let mut publics = Vec::with_capacity(resolved.len());
    for (r, format) in resolved.iter().zip(&formats) {
        let public = match (format, &args.public_key, &r.public_key) {
            (Format::Authenticode, ..) => None,
            (Format::Minisign, Some(flag), _) => Some(read_public_key(flag)?),
            // The profile's path is shown as its file wrote it.
            (Format::Minisign, None, Some(path)) => {
                Some(read_public_key(path).map_err(|e| redact::quoted(&e, &r.written))?)
            }
            (Format::Minisign, None, None) => None,
        };
        let through = match r.provider {
            Provider::Agent => Some("the agent"),
            Provider::Remote { .. } => Some("a signing server"),
            _ => None,
        };
        if *format == Format::Minisign
            && public.is_none()
            && let Some(through) = through
        {
            return Err(format!(
                "profile \"{}\" signs through {through}, so this run never opens the minisign key \
                 and can't learn its key ID; set `public_key` in the profile to the key's .pub \
                 file, or pass --public-key",
                written(&r.name)
            ));
        }
        publics.push(public);
    }

    // The keys, in the profiles' order.
    let mut authenticode = Vec::new();
    let mut minisign = None;
    for ((((profile, r), format), public), step) in profiles
        .iter()
        .zip(&resolved)
        .zip(&formats)
        .zip(publics)
        .zip(steps)
    {
        match format {
            Format::Authenticode => {
                let key = open_authenticode_key(config, profile, r, &env, cli.verbose)?;
                // A later step's mode was set to append by profile_steps.
                authenticode.push((key, r, step.if_signed == IfSigned::Append));
            }
            Format::Minisign => {
                let (key, public) =
                    open_minisign_key(config, profile, r, public, &env, cli.verbose)?;
                minisign = Some((key, public, r));
            }
        }
    }

    // Each key is checked before any is asked to sign. The key's file or
    // module is shown as the profile wrote it.
    for (key, r, _) in &authenticode {
        check_signing_certificate(key.as_ref(), key_origin(&r.provider))
            .map_err(|e| redact::quoted(&e, &r.written))?;
    }
    if let Some((key, public, r)) = &minisign {
        check_minisign_key(key.as_ref(), public, key_origin(&r.provider))
            .map_err(|e| redact::quoted(&e, &r.written))?;
    }
    Ok(Plan {
        authenticode: authenticode
            .into_iter()
            .map(|(key, r, append)| authenticode_plan(cli, args, key, Some(r), append))
            .collect(),
        minisign: minisign.map(|(key, public, r)| MinisignPlan {
            key,
            public,
            options: minisign::SignOptions {
                trusted_comment: args
                    .trusted_comment
                    .clone()
                    .or_else(|| r.trusted_comment.clone()),
                untrusted_comment: None,
            },
            profile: Some(r.name.clone()),
            server: SigningServer::of(r),
            written: r.written.clone(),
        }),
    })
}

/// What a key's errors are prefixed with: its file or PKCS#11 module, as
/// when the key source itself reports a problem.
fn key_origin(provider: &Provider) -> Option<&Path> {
    match provider {
        Provider::File { key, .. } => Some(key.as_path()),
        Provider::Pkcs11 { module, .. } => Some(module.as_path()),
        _ => None,
    }
}

/// Opens an Authenticode profile's key, through its agent if it has one.
fn open_authenticode_key(
    config: &Config,
    profile: &Profile<'_>,
    resolved: &Resolved,
    env: &Environment<'_>,
    verbose: bool,
) -> Result<Box<dyn KeySource>, String> {
    if matches!(resolved.provider, Provider::Agent) {
        return Ok(Box::new(agent_key(config, profile, env, verbose)?));
    }
    let login_code = || profile.login_code(env).map_err(config_error);
    let say = |m: &str| eprintln!("{m}");
    Ok(open_profile(resolved, &login_code, &Notes::new(&say, verbose))?.0)
}

/// Opens a Minisign profile's key, through its agent if it has one, with
/// the public key the signatures name: `public_file` if given (it must be,
/// for an agent), else the secret key's own.
fn open_minisign_key(
    config: &Config,
    profile: &Profile<'_>,
    resolved: &Resolved,
    public_file: Option<minisign::PublicKey>,
    env: &Environment<'_>,
    verbose: bool,
) -> Result<(Box<dyn KeySource>, minisign::PublicKey), String> {
    match &resolved.provider {
        Provider::Agent => {
            let public = public_file.ok_or("checked: an agent's profile names its public key")?;
            Ok((Box::new(agent_key(config, profile, env, verbose)?), public))
        }
        Provider::File {
            key,
            cert,
            password,
            concurrent,
        } => {
            // The key's file is shown as the profile wrote it.
            let quoted = |e: String| redact::quoted(&e, &resolved.written);
            match load_key_file(key, cert.as_deref(), password.as_ref().map(|p| p.as_str()))
                .map_err(quoted)?
            {
                LoadedKey::Minisign(secret) => {
                    let public = public_file.unwrap_or_else(|| secret.public());
                    Ok((limited(Box::new(secret), *concurrent), public))
                }
                LoadedKey::File(_) => Err(quoted(not_a_minisign_key(key))),
            }
        }
        Provider::Remote { .. } => {
            let public = public_file.ok_or("checked: a remote profile names its public key")?;
            let no_login = || Err("a signing server needs no login code".to_string());
            let say = |m: &str| eprintln!("{m}");
            let (key, _) = open_profile(resolved, &no_login, &Notes::new(&say, verbose))?;
            Ok((key, public))
        }
        _ => Err(format!(
            "Minisign signs with a minisign key file for now; profile \"{}\" doesn't use the file \
             provider",
            written(&resolved.name)
        )),
    }
}

/// Refuses a key that can't make Minisign signatures `public` verifies,
/// before it's asked to sign. `origin` (the key file) prefixes the error.
fn check_minisign_key(
    key: &dyn KeySource,
    public: &minisign::PublicKey,
    origin: Option<&Path>,
) -> Result<(), String> {
    minisign::check_key(key, public).map_err(|e| match origin {
        Some(path) => format!("{}: {}", path.display(), e.marked()),
        None => e.marked(),
    })
}

/// The Authenticode settings, from flags over the profile's. `append` says
/// whether the step adds its signature beside existing ones.
fn authenticode_plan(
    cli: &Cli,
    args: &SignArgs,
    key: Box<dyn KeySource>,
    profile: Option<&endorse_config::Resolved>,
    append: bool,
) -> AuthenticodePlan {
    let key = if args.no_aia {
        key
    } else {
        complete_chain(key, &Notes::new(&|m| eprintln!("{m}"), cli.verbose))
    };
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
    AuthenticodePlan {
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
            // Set by endorse_core when it adds a signature.
            sequence_number: None,
        },
        timestamp,
        append,
        profile: profile.map(|p| p.name.clone()),
        server: profile.and_then(SigningServer::of),
        written: profile.map(|p| p.written.clone()).unwrap_or_default(),
    }
}

/// Refuses a key Authenticode can't sign with (no certificate, or one that
/// isn't for code signing) as soon as it's open: before the timestamp
/// preflight and before any file is touched. `origin` (the key file or
/// PKCS#11 module) prefixes the error.
fn check_signing_certificate(key: &dyn KeySource, origin: Option<&Path>) -> Result<(), String> {
    authenticode::signing_certificate(key)
        .map(|_| ())
        .map_err(|e| match origin {
            Some(path) => format!("{}: {}", path.display(), e.marked()),
            None => e.marked(),
        })
}

/// Signs every file. First, with nothing resolved or opened: the steps are
/// chosen and checked ([`select_steps`]), then what each does with each
/// file is decided ([`decide`]), which may refuse the run. A step with
/// nothing to do is dropped, so its inputs aren't resolved and its key
/// isn't opened; with no step left, the run is done. Then the keys are
/// opened ([`plan_signing`]), the timestamp servers checked, and each file
/// signed as decided.
fn sign(cli: &Cli, args: &SignArgs) -> Result<(), String> {
    check_output(args.output.as_ref(), &args.files)?;
    let (config, names) = match &args.key {
        Some(_) => {
            if !cli.profile.is_empty() {
                return Err("--key and --profile can't be used together".into());
            }
            (None, Vec::new())
        }
        None => {
            let names = profile_names(cli)?;
            let config = load_config(cli)?.ok_or(
                "nothing to sign with: pass --key, or add an endorse.toml with a profile (see the \
                 README)",
            )?;
            (Some(config), names)
        }
    };
    let steps = select_steps(args, config.as_ref(), &names)?;
    let authenticode_in_run = steps.iter().any(|s| s.format == Format::Authenticode);
    // The first Authenticode step's mode is the one that can skip a file.
    if args.output.is_some()
        && steps
            .iter()
            .find(|s| s.format == Format::Authenticode)
            .is_some_and(|s| s.if_signed == IfSigned::Skip)
    {
        return Err(
            "-o can't be used when the Authenticode step skips files that are already signed \
             (if_signed = \"skip\"): a skipped file would leave nothing at the output"
                .into(),
        );
    }
    let todo = decide(cli, args, &steps)?;
    let steps: Vec<Step<'_>> = steps
        .into_iter()
        .filter(|s| todo.iter().any(|t| t.signs(s.format)))
        .collect();
    if steps.is_empty() {
        if cli.verbose {
            eprintln!("nothing to sign: every file is already signed");
        }
        return Ok(());
    }
    let plan = plan_signing(cli, args, config.as_ref(), &steps)?;
    // Each Authenticode step has its own timestamp client, from its own
    // settings.
    let clients: Vec<Option<Rfc3161<RustCrypto, Http>>> = plan
        .authenticode
        .iter()
        .map(|a| a.timestamp.enabled.then(|| timestamp_client(&a.timestamp)))
        .collect();
    if cli.verbose {
        // With several Authenticode steps, each line names its profile.
        let several = plan.authenticode.len() > 1;
        for a in plan.authenticode.iter().filter(|a| a.timestamp.enabled) {
            // Each server as the files wrote it.
            let servers = redact::quoted(&a.timestamp.servers.join(", "), &a.written);
            match &a.profile {
                Some(name) if several => {
                    eprintln!("timestamp servers for \"{}\": {servers}", written(name))
                }
                _ => eprintln!("timestamp servers: {servers}"),
            }
        }
    }
    // Before any key is used: no signature is spent if no server answers.
    // Steps with the same servers share one check.
    let mut checked: Vec<&TimestampSettings> = Vec::new();
    for (a, client) in plan.authenticode.iter().zip(&clients) {
        let Some(client) = client.as_ref().filter(|_| a.timestamp.preflight) else {
            continue;
        };
        if checked.iter().any(|t| same_servers(t, &a.timestamp)) {
            continue;
        }
        let server = client.preflight().map_err(|e| match e {
            endorse_core::Error::Timestamp(msg) => format!(
                "no timestamp server answered, so nothing was signed: {}",
                redact::quoted(&msg, &a.written)
            ),
            other => format!(
                "checking the timestamp servers: {}",
                redact::quoted(&other.marked(), &a.written)
            ),
        })?;
        if cli.verbose {
            eprintln!(
                "timestamp server answering: {}",
                redact::quoted(&server, &a.written)
            );
        }
        checked.push(&a.timestamp);
    }
    let timestampers: Vec<Option<&dyn Timestamper>> = clients
        .iter()
        .map(|c| c.as_ref().map(|t| t as &dyn Timestamper))
        .collect();
    let signed = sign_files(cli, args, &plan, &timestampers, &todo, authenticode_in_run);
    if cli.verbose {
        show_usage(args, &plan);
    }
    // Also after a failure: what was signed is in the log.
    show_checkpoints(cli, &plan);
    signed
}

/// For each key of the run that says, what it was asked for: a line such
/// as `release: 12 signatures in 3 tasks`.
fn show_usage(args: &SignArgs, plan: &Plan) {
    let keys = plan
        .authenticode
        .iter()
        .map(|a| (a.key.as_ref(), a.profile.as_deref()))
        .chain(
            plan.minisign
                .iter()
                .map(|m| (m.key.as_ref(), m.profile.as_deref())),
        );
    for (key, profile) in keys {
        let Some(usage) = key.usage() else {
            continue;
        };
        match (profile, &args.key) {
            (Some(name), _) => eprintln!("{}: {usage}", written(name)),
            (None, Some(path)) => eprintln!("{}: {usage}", path.display()),
            (None, None) => eprintln!("the key: {usage}"),
        }
    }
}

/// The files, by their place in the list, in groups that are worked on one
/// after the other, in the order given: files whose result goes to the same
/// place (`places`, one per file), which two at once would overwrite. Every
/// other file is a group of its own. Groups come in the order of their
/// first file.
fn units<'a>(places: impl Iterator<Item = &'a Path>) -> Vec<Vec<usize>> {
    let mut units: Vec<Vec<usize>> = Vec::new();
    let mut by_place: std::collections::HashMap<PathBuf, usize> = Default::default();
    for (i, place) in places.enumerate() {
        // The same file can be named in several ways: `app.exe`,
        // `./app.exe`, or through a link.
        let place = std::fs::canonicalize(place).unwrap_or_else(|_| place.to_path_buf());
        match by_place.get(&place) {
            Some(&unit) => units[unit].push(i),
            None => {
                by_place.insert(place, units.len());
                units.push(vec![i]);
            }
        }
    }
    units
}

/// What each file's work printed, kept until every file before it is
/// done, so the output reads file by file in the order given.
struct InOrder {
    /// Each file's lines and, if it failed, its error, until printed.
    waiting: Vec<Option<(Vec<String>, Option<String>)>>,
    /// The first file not printed yet.
    next: usize,
    errors: Vec<String>,
}

impl InOrder {
    fn new(files: usize) -> Self {
        Self {
            waiting: (0..files).map(|_| None).collect(),
            next: 0,
            errors: Vec::new(),
        }
    }

    /// Keeps what file `index` printed, then prints every file that is
    /// now next in line. A run of one file leaves its error to `main`, to
    /// print as it always has.
    fn done(&mut self, index: usize, said: Vec<String>, result: Result<(), String>) {
        self.waiting[index] = Some((said, result.err()));
        let several = self.waiting.len() > 1;
        while let Some(slot) = self.waiting.get_mut(self.next) {
            let Some((said, error)) = slot.take() else {
                break;
            };
            for line in said {
                eprintln!("{line}");
            }
            if let Some(error) = error {
                if several {
                    eprintln!("error: {error}");
                }
                self.errors.push(error);
            }
            self.next += 1;
        }
    }
}

/// Does `work` for each of `files` files, by its place in the list, up to
/// `jobs` at once. Each file is worked on by itself, so no more than that
/// many are held at once; files in one of `units` take turns. A file that
/// fails doesn't stop the others. What each prints (`work` puts it in its
/// second argument) comes out in the order the files were given, each
/// failure's error in its place; with several files, the result is then an
/// error that counts the files that weren't `done`.
fn each_file(
    files: usize,
    units: &[Vec<usize>],
    jobs: u32,
    done: &str,
    work: impl Fn(usize, &mut Vec<String>) -> Result<(), String> + Sync,
) -> Result<(), String> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Mutex, PoisonError};

    let printer = Mutex::new(InOrder::new(files));
    let next_unit = AtomicUsize::new(0);
    let workers = (jobs as usize).min(units.len());
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                while let Some(unit) = units.get(next_unit.fetch_add(1, Ordering::Relaxed)) {
                    for &i in unit {
                        let mut said = Vec::new();
                        let result = work(i, &mut said);
                        printer
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .done(i, said, result);
                    }
                }
            });
        }
    });
    let mut errors = printer
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner)
        .errors;
    match (files, errors.len()) {
        (_, 0) => Ok(()),
        (1, _) => Err(errors.remove(0)),
        (files, failed) => Err(format!("{failed} of {files} files weren't {done}")),
    }
}

/// Signs every file as `todo` says, --jobs at a time ([`each_file`]).
/// Files whose signed result goes to the same place take turns.
fn sign_files(
    cli: &Cli,
    args: &SignArgs,
    plan: &Plan,
    timestampers: &[Option<&dyn Timestamper>],
    todo: &[ToDo],
    authenticode_in_run: bool,
) -> Result<(), String> {
    let run = Run {
        cli,
        args,
        plan,
        timestampers,
        authenticode_in_run,
    };
    let units = units(
        args.files
            .iter()
            .map(|file| artifact(args, authenticode_in_run, file)),
    );
    each_file(args.files.len(), &units, args.jobs, "signed", |i, said| {
        sign_one(&run, &args.files[i], todo[i], said)
    })
}

/// For each signing server this run signed through, the checkpoint of its
/// audit log that the signatures were proved to be in, printed whole so it
/// can be kept and the log checked against it later.
fn show_checkpoints(cli: &Cli, plan: &Plan) {
    let steps = plan
        .authenticode
        .iter()
        .map(|a| (a.key.as_ref(), a.server.as_ref()))
        .chain(
            plan.minisign
                .iter()
                .map(|m| (m.key.as_ref(), m.server.as_ref())),
        );
    // One for each server: the one that covers the most of its log.
    let mut latest: Vec<(&SigningServer, String, u64)> = Vec::new();
    for (key, server) in steps {
        let (Some(server), Some(note)) = (server, key.log_checkpoint()) else {
            continue;
        };
        let size = tlog::split_note(&note)
            .ok()
            .and_then(|(text, _)| tlog::Checkpoint::parse(text).ok())
            .map_or(0, |c| c.size);
        match latest.iter_mut().find(|(s, _, _)| s.url == server.url) {
            Some(held) if held.2 >= size => {}
            Some(held) => *held = (server, note, size),
            None => latest.push((server, note, size)),
        }
    }
    for (server, note, _) in latest {
        // The profile's file wrote the URL.
        let url = written(&server.url);
        // The signatures are good, and stay; only the checkpoint, which
        // the server wrote, isn't shown.
        if tlog::check_printable(&note).is_err() {
            eprintln!(
                "{url} recorded these signatures in its audit log, but its checkpoint isn't one \
                 endorse can show, so it isn't printed"
            );
            continue;
        }
        eprintln!(
            "{url} recorded these signatures in its audit log; keep this checkpoint to check the \
             log against later:"
        );
        // The server wrote it, and it is printed as it is, to be kept.
        eprint!("{}", written(&note));
        if cli.verbose && !server.log_key {
            eprintln!(
                "the checkpoint's signatures weren't checked, since profile \"{}\" has no \
                 `log_key`; `endorse log show` prints it, from GET {url}/v1/log",
                written(&server.profile)
            );
        }
    }
}

/// Whether two steps' timestamp settings name the same servers, tried the
/// same way, so that one preflight answers for both.
fn same_servers(a: &TimestampSettings, b: &TimestampSettings) -> bool {
    a.servers == b.servers && a.retries == b.retries
}

/// What every file of a run is signed with.
struct Run<'a> {
    cli: &'a Cli,
    args: &'a SignArgs,
    plan: &'a Plan,
    /// One entry per Authenticode step of the plan.
    timestampers: &'a [Option<&'a dyn Timestamper>],
    /// Whether the run has an Authenticode step, even one with nothing to
    /// do for a file: with -o, it decides where things go.
    authenticode_in_run: bool,
}

/// Signs one file with the steps of the plan that `todo` says sign it.
/// Each step's result waits beside its destination until all of them have
/// been made and checked; only then is the signed file put in place, then
/// its `.minisig`. A failure before that leaves everything as it was.
/// What it has to say goes in `said`, a line each, for the caller to print
/// in turn.
fn sign_one(run: &Run<'_>, file: &Path, todo: ToDo, said: &mut Vec<String>) -> Result<(), String> {
    let Run {
        cli,
        args,
        plan,
        timestampers,
        authenticode_in_run,
    } = *run;
    // An error from a step's key or timestamp servers shows its profile's
    // settings as written; the file's name is the run's own.
    let failed_with = |e: endorse_core::Error, w: &AsWritten| {
        format!("{}: {}", file.display(), redact::quoted(&e.marked(), w))
    };
    let failed = |e: endorse_core::Error| format!("{}: {}", file.display(), e.marked());
    // The signed file: replacing the input, or at -o. A Minisign signature
    // signs its final bytes and goes beside it.
    let artifact = artifact(args, authenticode_in_run, file);
    let authenticode: &[AuthenticodePlan] = if todo.authenticode {
        &plan.authenticode
    } else {
        &[]
    };
    let minisign = plan.minisign.as_ref().filter(|_| todo.minisign);
    // Each Authenticode step signs the file the step before it staged, the
    // first the input. A staged file is dropped, which removes it, once the
    // next one exists; on a failure, the one in hand is dropped too.
    let mut signed: Option<endorse_core::Staged> = None;
    let mut reports = Vec::with_capacity(authenticode.len());
    for (a, timestamper) in authenticode.iter().zip(timestampers) {
        let stage = if a.append {
            endorse_core::stage_append::<RustCrypto>
        } else {
            endorse_core::stage_file::<RustCrypto>
        };
        let input = signed.as_ref().map_or(file, |staged| staged.path());
        let (staged, report) = stage(
            input,
            artifact,
            a.digest,
            a.key.as_ref(),
            &a.options,
            *timestamper,
        )
        .map_err(|e| failed_with(e, &a.written))?;
        signed = Some(staged);
        reports.push((a, report));
    }
    let signature = match minisign {
        Some(m) => {
            let output = minisign_output(args, authenticode_in_run, file);
            // The bytes Authenticode has staged, if it ran; they're signed
            // under the name they'll have.
            let bytes = signed.as_ref().map_or(file, |staged| staged.path());
            let staged = minisign::stage_file(
                bytes,
                artifact,
                &output,
                m.key.as_ref(),
                &m.public,
                &m.options,
            )
            .map_err(|e| failed_with(e, &m.written))?;
            Some((staged, m.public.key_id_hex()))
        }
        None => None,
    };

    if let Some(staged) = signed {
        // Found out before the rename, while both versions exist: signing
        // again with the same key and no timestamp gives the same bytes,
        // and a `.minisig` beside them then still matches. A Minisign step
        // that skipped this file (its `.minisig` was there) makes no new
        // signature, so it's checked the same way.
        let stale = signature.is_none()
            && minisig_path(artifact).exists()
            && !same_bytes(staged.path(), artifact);
        staged.commit().map_err(failed)?;
        if cli.verbose {
            // With several Authenticode steps, each line names its profile.
            let several = plan.authenticode.len() > 1;
            for (a, report) in &reports {
                let done = if report.added {
                    "added a signature to"
                } else {
                    "signed"
                };
                let with = match &a.profile {
                    Some(name) if several => format!(" with \"{}\"", written(name)),
                    _ => String::new(),
                };
                said.push(match &report.timestamp_server {
                    Some(server) => format!(
                        "{done} {}{with} (timestamp: {})",
                        artifact.display(),
                        redact::quoted(server, &a.written)
                    ),
                    None => format!("{done} {}{with} (no timestamp)", artifact.display()),
                });
            }
        }
        if stale {
            said.push(minisig_stale(artifact));
        }
    }
    if let Some((staged, key_id)) = signature {
        let output = staged.destination().to_path_buf();
        staged.commit().map_err(|e| {
            if !authenticode.is_empty() {
                format!(
                    "{} is signed, but its Minisign signature wasn't written ({e}); run the same \
                     command again to sign it again and write both",
                    artifact.display()
                )
            } else {
                failed(e)
            }
        })?;
        if cli.verbose {
            said.push(format!(
                "signed {} (Minisign, key ID {key_id}): {}",
                artifact.display(),
                output.display()
            ));
        }
    }
    Ok(())
}

/// The warning that the `.minisig` beside `file` no longer matches it:
/// this run changed the file and didn't make a new one.
fn minisig_stale(file: &Path) -> String {
    format!(
        "warning: {} no longer matches {}, which this run changed; make that Minisign signature \
         again",
        minisig_path(file).display(),
        file.display()
    )
}

/// Whether two files hold the same bytes. Files that can't both be read
/// count as different.
fn same_bytes(a: &Path, b: &Path) -> bool {
    use std::io::Read;

    let (Ok(mut a), Ok(mut b)) = (std::fs::File::open(a), std::fs::File::open(b)) else {
        return false;
    };
    match (a.metadata(), b.metadata()) {
        (Ok(ma), Ok(mb)) if ma.len() == mb.len() => {}
        _ => return false,
    }
    let mut buf_a = vec![0u8; 64 * 1024];
    let mut buf_b = vec![0u8; 64 * 1024];
    loop {
        let Ok(n) = a.read(&mut buf_a) else {
            return false;
        };
        if n == 0 {
            // The lengths are equal, so `b` has ended too.
            return true;
        }
        if b.read_exact(&mut buf_b[..n]).is_err() || buf_a[..n] != buf_b[..n] {
            return false;
        }
    }
}

/// Where a file's Minisign signature goes: beside it, named after it.
fn minisig_path(file: &Path) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(".");
    name.push(minisign::EXTENSION);
    PathBuf::from(name)
}

/// The configuration and the chosen profile's name, which identify an
/// agent. `command` names the agent command in errors.
fn agent_profile(cli: &Cli, command: &str) -> Result<(Config, String), String> {
    let named = profile_name(cli, command)?;
    let config = load_config(cli)?.ok_or("no endorse.toml, so no profile for an agent")?;
    let name = config
        .profile(named.as_deref())
        .map_err(config_error)?
        .name()
        .to_string();
    Ok((config, name))
}

fn subject(cert: &x509_cert::Certificate) -> String {
    cert.tbs_certificate().subject().to_string()
}

/// The agent's key, by its certificate's subject, or by its type when it
/// has no certificate. Whoever issued the certificate wrote the subject,
/// so it is marked.
fn describe_agent_key(info: &agent::Info) -> String {
    match info.chain.first() {
        Some(cert) => written(&subject(cert)),
        None => format!("an {} key with no certificate", info.algorithm),
    }
}

fn minutes_until(t: u64) -> u64 {
    t.saturating_sub(unix_now()).div_ceil(60)
}

/// How long an agent that `endorse sign` starts waits with nothing to do.
const AGENT_IDLE: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// The socket of the profile's agent, starting an empty one if none is
/// listening.
fn ensure_agent(
    config: &Config,
    name: &str,
    idle: std::time::Duration,
    verbose: bool,
) -> Result<PathBuf, String> {
    use std::io::BufRead;

    let path = agent::socket_path(config.path(), name)?;
    if agent::running(&path) {
        return Ok(path);
    }
    let exe = std::env::current_exe().map_err(|e| format!("finding endorse itself: {e}"))?;
    let mut command = std::process::Command::new(exe);
    command
        .arg("--config")
        .arg(config.path())
        .args(["--profile", name, "agent", "serve", "--idle"])
        .arg(format!("{}s", idle.as_secs()))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    // Its own process group, so Ctrl+C at this terminal doesn't reach it,
    // and on Windows no console window.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
        keep_std_handles_from_children();
    }
    let mut child = command
        .spawn()
        .map_err(|e| format!("starting the agent: {e}"))?;
    let mut line = String::new();
    let stdout = child.stdout.take().expect("piped");
    std::io::BufReader::new(stdout)
        .read_line(&mut line)
        .map_err(|e| format!("waiting for the agent: {e}"))?;
    let line = line.trim_end();
    if line == "ready" {
        if verbose {
            eprintln!("started an agent for profile \"{}\"", written(name));
        }
        return Ok(path);
    }
    let _ = child.wait();
    // Another run may have started one at the same moment.
    if agent::running(&path) {
        return Ok(path);
    }
    // The agent took the values it filled in out of its message itself;
    // it comes without marks, so here it is all taken as written.
    Err(match line.strip_prefix("error\t") {
        Some(message) => written(message),
        None => "the agent didn't start".to_string(),
    })
}

/// Logs in through the agent: the profile's inputs are gathered here,
/// where there may be a terminal, and the agent opens the key with them.
fn login_through_agent(
    path: &Path,
    name: &str,
    profile: &endorse_config::Profile<'_>,
    env: &Environment<'_>,
) -> Result<(), String> {
    let inputs = profile.input_values(env).map_err(config_error)?;
    agent::open(
        path,
        name,
        inputs.iter().map(|(n, v)| (n.as_str(), v.as_str())),
    )
}

/// The key held by the profile's agent, starting the agent and logging in
/// through it if need be.
fn agent_key(
    config: &Config,
    profile: &endorse_config::Profile<'_>,
    env: &Environment<'_>,
    verbose: bool,
) -> Result<agent::AgentKey, String> {
    let name = profile.name();
    let path = ensure_agent(config, name, AGENT_IDLE, verbose)?;
    if let Some(key) = agent::AgentKey::connect(&path, name)? {
        if verbose {
            eprintln!(
                "signing through the agent for profile \"{}\"",
                written(name)
            );
        }
        return Ok(key);
    }
    if verbose {
        eprintln!(
            "logging in through the agent for profile \"{}\"",
            written(name)
        );
    }
    login_through_agent(&path, name, profile, env)?;
    agent::AgentKey::connect(&path, name)?.ok_or_else(|| "the agent's login didn't hold".into())
}

fn agent_start(cli: &Cli, args: &AgentStartArgs) -> Result<(), String> {
    let (config, name) = agent_profile(cli, "agent start")?;
    let profile = config.profile(Some(&name)).map_err(config_error)?;
    // The profile's name, as its file wrote it.
    let shown = written(&name);
    if !profile.uses_agent() {
        eprintln!(
            "note: profile \"{shown}\" doesn't have `session = \"agent\"`, so `endorse sign` won't use this agent"
        );
    }
    let path = ensure_agent(&config, &name, args.idle, false)?;
    if let Some(info) = agent::info(&path, &name)? {
        eprintln!(
            "the agent for profile \"{shown}\" is already logged in: {}",
            describe_agent_key(&info)
        );
        return Ok(());
    }
    let overrides: BTreeMap<String, String> = args.input.iter().cloned().collect();
    let prompter = prompt::Terminal;
    let env = Environment {
        note: &redact::note,
        var: &redact::var,
        interactive: prompt::interactive(),
        prompter: Some(&prompter),
        overrides: &overrides,
    };
    login_through_agent(&path, &name, &profile, &env)?;
    let info = agent::info(&path, &name)?.ok_or("the agent's login didn't hold")?;
    eprintln!(
        "logged in through the agent for profile \"{shown}\": {}",
        describe_agent_key(&info)
    );
    match info.expires_at {
        Some(t) => eprintln!(
            "the login ends in {} min; the agent stops after {} min with nothing to sign, or on `endorse agent stop`",
            minutes_until(t),
            minutes_until(info.idle_until)
        ),
        None => eprintln!(
            "the agent stops after {} min with nothing to sign, or on `endorse agent stop`",
            minutes_until(info.idle_until)
        ),
    }
    Ok(())
}

/// Windows gives a new process every inheritable handle its parent holds,
/// not just its stdio. When whoever ran `endorse agent start` captures its
/// output (a CI step, Velopack, a test), our stdout and stderr are their
/// pipes; an agent holding copies would keep those pipes open, and the
/// caller waiting, until the agent exits. So they're made non-inheritable
/// before the agent is launched. (Its own stdio are fresh handles that the
/// standard library makes inheritable for it.)
#[cfg(windows)]
fn keep_std_handles_from_children() {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};

    for handle in [
        std::io::stdin().as_raw_handle(),
        std::io::stdout().as_raw_handle(),
        std::io::stderr().as_raw_handle(),
    ] {
        if handle.is_null() {
            continue;
        }
        // SAFETY: SetHandleInformation only reads and changes the flags of
        // the handle it's given; these are this process's standard handles,
        // which stay open for its whole life. An invalid one (no console)
        // makes the call fail, which is harmless, so the result is ignored.
        #[allow(unsafe_code)]
        unsafe {
            SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0);
        }
    }
}

/// The agent itself, launched by `ensure_agent`. It reports "ready" or
/// "error" on stdout once listening, then serves, opening the key when a
/// client hands it the profile's inputs.
fn agent_serve(cli: &Cli, args: &AgentServeArgs) -> Result<(), String> {
    use std::io::Write;

    let report = |line: &str| {
        let mut out = std::io::stdout();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    };
    let bound = (|| -> Result<_, String> {
        let (config, name) = agent_profile(cli, "agent serve")?;
        let path = agent::socket_path(config.path(), &name)?;
        let listener = agent::bind(&path)?;
        Ok((config, name, path, listener))
    })();
    let (config, name, path, listener) = match bound {
        Ok(b) => b,
        Err(e) => {
            report(&redact::text(&format!(
                "error\t{}",
                e.replace(['\n', '\t'], " ")
            )));
            return Err(e);
        }
    };
    report("ready");
    let mut open = |inputs: &[(String, Zeroizing<String>)]| -> Result<Opened, String> {
        let profile = config.profile(Some(&name)).map_err(config_error)?;
        for (n, v) in inputs {
            redact::note(&format!("${{input.{n}}}"), v);
        }
        let overrides: BTreeMap<String, String> = inputs
            .iter()
            .map(|(n, v)| (n.clone(), v.to_string()))
            .collect();
        let env = Environment {
            note: &redact::note,
            var: &redact::var,
            interactive: false,
            prompter: None,
            overrides: &overrides,
        };
        let resolved = profile.resolve_key(&env).map_err(config_error)?;
        let login_code = || profile.login_code(&env).map_err(config_error);
        open_profile(
            &resolved,
            &login_code,
            &Notes::new(&|m| eprintln!("{m}"), false),
        )
    };
    agent::serve(listener, path, args.idle, &mut open)
}

fn agent_stop(cli: &Cli) -> Result<(), String> {
    let (config, name) = agent_profile(cli, "agent stop")?;
    let path = agent::socket_path(config.path(), &name)?;
    let shown = written(&name);
    if agent::stop(&path, &name)? {
        eprintln!("stopped the agent for profile \"{shown}\"");
    } else {
        eprintln!("no agent was running for profile \"{shown}\"");
    }
    Ok(())
}

fn agent_status(cli: &Cli) -> Result<(), String> {
    let (config, name) = agent_profile(cli, "agent status")?;
    let path = agent::socket_path(config.path(), &name)?;
    let shown = written(&name);
    let Some(info) = agent::info(&path, &name)? else {
        eprintln!(
            "the agent for profile \"{shown}\" is running, but nobody has logged in through it yet"
        );
        return Ok(());
    };
    eprintln!(
        "agent for profile \"{shown}\": {}",
        describe_agent_key(&info)
    );
    eprintln!(
        "stops in {} min with nothing to sign{}",
        minutes_until(info.idle_until),
        info.expires_at
            .map(|t| format!("; its login ends in {} min", minutes_until(t)))
            .unwrap_or_default()
    );
    Ok(())
}

/// Deletes the profile's saved Certum session.
fn logout(cli: &Cli) -> Result<(), String> {
    let named = profile_name(cli, "logout")?;
    let config = load_config(cli)?.ok_or("no endorse.toml, so no profile to log out of")?;
    let profile = config.profile(named.as_deref()).map_err(config_error)?;
    let overrides = BTreeMap::new();
    let prompter = prompt::Terminal;
    let env = Environment {
        note: &redact::note,
        var: &redact::var,
        interactive: prompt::interactive(),
        prompter: Some(&prompter),
        overrides: &overrides,
    };
    let resolved = profile.resolve_without_code(&env).map_err(config_error)?;
    let Provider::Certum {
        endpoint,
        email,
        client_id,
        ..
    } = &resolved.provider
    else {
        return Err(format!(
            "profile \"{}\" isn't a certum profile; only those keep a session",
            written(&resolved.name)
        ));
    };
    let endpoint = endpoint
        .clone()
        .unwrap_or_else(|| endorse_core::certum::ENDPOINT.to_string());
    let name = session_cache::entry_name(&endpoint, email, client_id);
    // The account as the profile wrote it, not as it was filled in.
    let shown = redact::quoted(email, &resolved.written);
    match session_cache::delete(&name)? {
        true => eprintln!("forgot the saved Certum session for {shown}"),
        false => eprintln!("there was no saved Certum session for {shown}"),
    }
    Ok(())
}

/// The audit log of the signing server a remote profile signs through.
struct ServerLog {
    /// The server's URL, as messages give it: as the profile's file wrote
    /// it, marked.
    url: String,
    /// The profile's name, marked.
    profile: String,
    /// The profile's settings as written.
    written: AsWritten,
    log: RemoteLog<ServiceWeb>,
}

impl ServerLog {
    /// An error from the server's log, for a message.
    fn quote(&self, e: &endorse_core::Error) -> String {
        redact::quoted(&e.marked(), &self.written)
    }
}

/// The chosen profile's signing server's log, for `endorse log`. Only the
/// settings that reach the server are resolved, so only an input its token
/// or headers use is needed, from `input` or, at a terminal, by asking. No
/// key file is read. `command` names the command in errors.
fn server_log(cli: &Cli, command: &str, input: &[(String, String)]) -> Result<ServerLog, String> {
    let named = profile_name(cli, command)?;
    let config =
        load_config(cli)?.ok_or("no endorse.toml, so no profile whose signing server to ask")?;
    let profile = config.profile(named.as_deref()).map_err(config_error)?;
    if profile.provider() != "remote" {
        return Err(format!(
            "profile \"{}\" signs with the {} provider, not through a signing server, so it has \
             no audit log to check",
            written(profile.name()),
            written(profile.provider())
        ));
    }
    // Only what the files wrote plainly: nothing else is resolved here.
    let as_written = profile.written_plainly();
    let overrides: BTreeMap<String, String> = input.iter().cloned().collect();
    let prompter = prompt::Terminal;
    let env = Environment {
        note: &redact::note,
        var: &redact::var,
        interactive: prompt::interactive(),
        prompter: Some(&prompter),
        overrides: &overrides,
    };
    let provider = profile.resolve_provider(&env).map_err(config_error)?;
    let Provider::Remote { server, .. } = &provider else {
        return Err("checked: a remote profile resolves to a signing server".into());
    };
    let quote = |e: String| redact::quoted(&e, &as_written);
    let options = remote_options(&provider).map_err(quote)?;
    // ServiceWeb follows no redirects, so neither the token nor a header
    // goes anywhere but the server.
    let log = RemoteLog::open(ServiceWeb::new(), &options).map_err(|e| quote(e.marked()))?;
    Ok(ServerLog {
        url: written(server),
        profile: written(profile.name()),
        written: as_written.clone(),
        log,
    })
}

/// `n` lines, or one.
fn lines(n: u64) -> String {
    match n {
        1 => "1 line".into(),
        n => format!("{n} lines"),
    }
}

/// Prints the `log_key` setting for the profile and the log's latest
/// checkpoint, both to standard output, as they'd be kept.
fn log_show(cli: &Cli, args: &LogShowArgs) -> Result<(), String> {
    let server = server_log(cli, "log show", &args.input)?;
    let state = server.log.show().map_err(|e| server.quote(&e))?;
    printable_checkpoint(&server, &state.note)?;
    eprintln!("{}'s audit log", server.url);
    if !state.signature_checked {
        eprintln!(
            "the keys are as the server states them; add the `log_key` setting below to profile \
             \"{}\" and endorse holds the server to them",
            server.profile
        );
    } else if !state.unpinned.is_empty() {
        let kinds: Vec<String> = state
            .unpinned
            .iter()
            .map(|k| k.algorithm().to_string())
            .collect();
        eprintln!(
            "the log also signs with {} {} key that profile \"{}\" doesn't pin; the `log_key` \
             setting below pins all of them",
            if state.unpinned.len() == 1 {
                "an"
            } else {
                "the"
            },
            kinds.join(" and "),
            server.profile
        );
    }
    // The server wrote its keys' names and its checkpoint, which are
    // printed as they are, to be kept.
    print!("{}", written(&log_key_setting(&state.keys)));
    println!();
    print!("{}", written(&state.note));
    Ok(())
}

/// Refuses a checkpoint from `server` that endorse can't print or save as
/// it is ([`tlog::check_printable`]), without quoting it: the server wrote
/// it, and it could act on the terminal or the CI job that shows it.
fn printable_checkpoint(server: &ServerLog, note: &str) -> Result<(), String> {
    tlog::check_printable(note).map_err(|_| {
        format!(
            "{}: the server's checkpoint isn't one endorse can show, so it isn't printed or saved",
            server.url
        )
    })
}

/// The longest key text written as one string; an ML-DSA-44 key, at some
/// 1,800 characters, is wrapped.
const LOG_KEY_ONE_LINE: usize = 100;
/// The width a long key is wrapped at.
const LOG_KEY_WRAP: usize = 72;

/// `log_key = [...]` for a profile, holding `keys`. A long key is a TOML
/// multi-line string whose lines end with a backslash, which TOML joins
/// with nothing between, so the file stays readable and the key whole.
fn log_key_setting(keys: &[endorse_core::tlog::Verifier]) -> String {
    let mut out = String::from("log_key = [\n");
    for key in keys {
        // A key's name may hold anything but spaces and +, so each
        // character is escaped as TOML needs, and never split from its
        // escape.
        let units: Vec<String> = key
            .to_text()
            .chars()
            .map(|c| match c {
                '"' | '\\' => format!("\\{c}"),
                c => c.to_string(),
            })
            .collect();
        if units.len() <= LOG_KEY_ONE_LINE {
            out.push_str(&format!("  \"{}\",\n", units.concat()));
            continue;
        }
        out.push_str("  \"\"\"\\\n");
        for line in units.chunks(LOG_KEY_WRAP) {
            out.push_str(&format!("    {}\\\n", line.concat()));
        }
        out.push_str("    \"\"\",\n");
    }
    out.push_str("]\n");
    out
}

/// Checks the log against a saved checkpoint: `false` when it no longer
/// holds the lines the checkpoint covers, which has been said.
fn log_check(cli: &Cli, args: &LogCheckArgs) -> Result<bool, String> {
    use std::io::Read;

    let stdin = args.file.as_os_str() == "-";
    if args.update && stdin {
        use clap::CommandFactory;
        Cli::command()
            .error(
                clap::error::ErrorKind::ArgumentConflict,
                "--update replaces the checkpoint's file, so it can't be used with -",
            )
            .exit();
    }
    let server = server_log(cli, "log check", &args.input)?;
    let shown = args.file.display();
    let saved = if stdin {
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .map_err(|e| format!("reading the checkpoint from standard input: {e}"))?;
        text
    } else {
        match std::fs::read_to_string(&args.file) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && args.update => {
                let state = server.log.show().map_err(|e| server.quote(&e))?;
                printable_checkpoint(&server, &state.note)?;
                replace_file(&args.file, &state.note)?;
                println!(
                    "{}: the log's checkpoint ({}) was saved to {shown}; later runs check \
                     against it",
                    server.url,
                    lines(state.checkpoint.size)
                );
                if !state.signature_checked {
                    eprintln!(
                        "the checkpoint's signatures were checked only with the keys the server \
                         states, since profile \"{}\" has no `log_key`; `endorse log show` prints \
                         the setting to add",
                        server.profile
                    );
                }
                return Ok(true);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(format!(
                    "{shown} doesn't exist; to start keeping the log's checkpoint there, add \
                     --update"
                ));
            }
            Err(e) => return Err(format!("reading {shown}: {e}")),
        }
    };
    // A file whose line breaks an editor or a checkout turned into CRLF
    // holds the same note.
    let saved = saved.replace("\r\n", "\n");
    let check = server.log.check(&saved).map_err(|e| server.quote(&e))?;
    let (had, has) = (check.saved.size, check.current.size);
    let held = match check.outcome {
        Outcome::Grown => {
            let said = if had == 0 {
                match has {
                    0 => "this checkpoint covers no lines, and the log has none yet".to_string(),
                    _ => format!(
                        "this checkpoint covers no lines; the log has {} now",
                        lines(has)
                    ),
                }
            } else if had == has {
                format!(
                    "the log still holds the {} this checkpoint covers, and has none since",
                    lines(had)
                )
            } else {
                format!(
                    "the log still holds the {} this checkpoint covers, and has {has} now",
                    lines(had)
                )
            };
            println!("{}: {said}", server.url);
            true
        }
        Outcome::Removed => {
            let why = if check.signatures_checked {
                "; both checkpoints are signed by the log's keys, so lines were removed"
            } else {
                ", so lines were removed or this checkpoint isn't this log's"
            };
            eprintln!(
                "error: {}: the log has {}, fewer than the {had} this checkpoint covers{why}",
                server.url,
                lines(has)
            );
            false
        }
        Outcome::Changed => {
            let first = match had {
                1 => "first line isn't the one".to_string(),
                n => format!("first {n} lines aren't the ones"),
            };
            eprintln!(
                "error: {}: the log's {first} this checkpoint was made over",
                server.url
            );
            false
        }
    };
    if !check.signatures_checked {
        eprintln!(
            "the checkpoints' signatures weren't checked, since profile \"{}\" has no `log_key`; \
             `endorse log show` prints the setting to add",
            server.profile
        );
    }
    if held && args.update {
        printable_checkpoint(&server, &check.current_note)?;
        replace_file(&args.file, &check.current_note)?;
        if cli.verbose {
            eprintln!("saved the log's checkpoint ({}) to {shown}", lines(has));
        }
    }
    Ok(held)
}

/// Writes `text` beside `path`, then renames it over `path`, so a run cut
/// short leaves the old file or the new one, never half of either.
fn replace_file(path: &Path, text: &str) -> Result<(), String> {
    let shown = path.display();
    let mut name = path
        .file_name()
        .ok_or_else(|| format!("{shown} isn't a file's name"))?
        .to_os_string();
    name.push(".new");
    let temp = path.with_file_name(name);
    std::fs::write(&temp, text).map_err(|e| format!("writing {}: {e}", temp.display()))?;
    std::fs::rename(&temp, path).map_err(|e| {
        let _ = std::fs::remove_file(&temp);
        format!("replacing {shown}: {e}")
    })
}

fn timestamp(cli: &Cli, args: &TimestampCommandArgs) -> Result<(), String> {
    check_output(args.output.as_ref(), &args.files)?;
    // A profile's timestamp settings apply, but its key inputs aren't
    // needed. Without --profile, a file with no usable profile is fine. A
    // flow's settings are its first Authenticode profile's.
    let named = profile_name(cli, "timestamp")?;
    let mut settings = TimestampSettings::default();
    // The servers as the files wrote them, for messages.
    let mut servers = AsWritten::default();
    if let Some(config) = load_config(cli)? {
        let names: Vec<&str> = named.as_deref().into_iter().collect();
        let profile = match config.steps(&names) {
            Ok(steps) if steps.len() == 1 => steps.into_iter().next(),
            Ok(steps) => steps
                .into_iter()
                .find(|p| p.format() == Format::Authenticode),
            Err(e) if named.is_some() => return Err(config_error(e)),
            Err(_) => None,
        };
        if let Some(profile) = profile {
            let overrides = BTreeMap::new();
            let prompter = prompt::Terminal;
            let env = Environment {
                note: &redact::note,
                var: &redact::var,
                interactive: prompt::interactive(),
                prompter: Some(&prompter),
                overrides: &overrides,
            };
            (settings, servers) = profile.timestamp_as_written(&env).map_err(config_error)?;
        }
    } else if let Some(name) = named {
        return Err(format!(
            "profile \"{name}\" asked for, but there's no endorse.toml"
        ));
    }
    let settings = apply_flags(settings, &args.timestamp);
    let tsa = timestamp_client(&settings);
    let outputs: Vec<PathBuf> = args
        .files
        .iter()
        .map(|file| args.output.clone().unwrap_or_else(|| file.clone()))
        .collect();
    let units = units(outputs.iter().map(PathBuf::as_path));
    each_file(
        args.files.len(),
        &units,
        args.jobs,
        "timestamped",
        |i, said| {
            let (file, output) = (&args.files[i], &outputs[i]);
            let report =
                endorse_core::timestamp_file::<RustCrypto>(file, output, &tsa, settings.digest)
                    .map_err(|e| {
                        format!(
                            "{}: {}",
                            file.display(),
                            redact::quoted(&e.marked(), &servers)
                        )
                    })?;
            if cli.verbose
                && let Some(server) = report.timestamp_server
            {
                said.push(format!(
                    "timestamped {} ({})",
                    output.display(),
                    redact::quoted(&server, &servers)
                ));
            }
            // A new timestamp always changes the file.
            if minisig_path(output).exists() {
                said.push(minisig_stale(output));
            }
            Ok(())
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use endorse_core::timestamp::DEFAULT_SERVERS;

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
            servers: vec!["http://a".into(), DEFAULT_SERVERS[0].into()],
            retries: Some(5),
            ..TimestampSettings::default()
        };
        let args = TimestampArgs {
            timestamp_url: vec!["http://b".into(), "http://c".into()],
            timestamp_digest: None,
            timestamp_retries: None,
        };
        let s = apply_flags(profile.clone(), &args);
        assert_eq!(
            s.servers,
            ["http://b", "http://c"],
            "named servers on the command line mean only those"
        );
        assert_eq!(s.retries, Some(5));

        // Without --timestamp-url, the profile's list stays.
        let none = TimestampArgs {
            timestamp_url: Vec::new(),
            timestamp_digest: None,
            timestamp_retries: None,
        };
        assert_eq!(apply_flags(profile.clone(), &none), profile);
    }

    #[test]
    fn the_client_tries_the_settings_servers() {
        let profile = TimestampSettings {
            servers: vec!["http://a".into(), "http://b".into()],
            ..TimestampSettings::default()
        };
        assert_eq!(timestamp_client(&profile).urls(), profile.servers);
        let default = TimestampSettings::default();
        assert_eq!(timestamp_client(&default).urls(), DEFAULT_SERVERS);
    }

    #[test]
    fn steps_share_a_preflight_only_with_the_same_servers() {
        let a = TimestampSettings {
            servers: vec!["http://a".into(), "http://b".into()],
            ..TimestampSettings::default()
        };
        assert!(same_servers(&a, &a.clone()));
        let reordered = TimestampSettings {
            servers: vec!["http://b".into(), "http://a".into()],
            ..a.clone()
        };
        assert!(!same_servers(&a, &reordered), "the order counts");
        let retried = TimestampSettings {
            retries: Some(1),
            ..a.clone()
        };
        assert!(!same_servers(&a, &retried));
        let other_digest = TimestampSettings {
            digest: Some(DigestAlgorithm::Sha512),
            ..a.clone()
        };
        assert!(
            same_servers(&a, &other_digest),
            "the digest doesn't change who answers"
        );
    }
}
