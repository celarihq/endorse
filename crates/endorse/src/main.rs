use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use endorse_core::authenticode::SignOptions;
use endorse_core::backend::RustCrypto;
use endorse_core::file_key::FileKey;
use endorse_core::timestamp::{Rfc3161, Timestamper, Transport, TransportError};
use endorse_core::{DigestAlgorithm, pe};
use zeroize::Zeroizing;

/// Sign files with keys from files, PKCS#11 tokens or cloud services.
#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Say what was done for each file, and which timestamp server stamped it.
    #[arg(short, long, global = true)]
    verbose: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Sign PE files (EXE, DLL, SYS, ...) in place, or to -o.
    Sign(SignArgs),
    /// Add or replace the timestamp on signed PE files, without the key.
    Timestamp(TimestampCommandArgs),
}

#[derive(Args)]
struct SignArgs {
    /// Key file: PEM (PKCS#8 or PKCS#1, unencrypted) or PFX/PKCS#12.
    #[arg(long, value_name = "FILE")]
    key: PathBuf,

    /// PEM file with the signing certificate and intermediates, when the
    /// key file is PEM and doesn't hold them itself.
    #[arg(long, value_name = "FILE")]
    cert: Option<PathBuf>,

    /// Environment variable holding the PFX password.
    #[arg(long, value_name = "NAME", default_value = "ENDORSE_KEY_PASSWORD")]
    password_env: String,

    /// Digest algorithm: sha256, sha384 or sha512.
    #[arg(long, default_value = "sha256", value_parser = parse_digest)]
    digest: DigestAlgorithm,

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
    /// RFC 3161 timestamp server, plain HTTP. Repeat to give fallbacks,
    /// tried in order. Without it: Certum, then DigiCert, then Sectigo.
    #[arg(long, value_name = "URL")]
    timestamp_url: Vec<String>,

    /// Digest for the timestamp request (signtool's /td). Defaults to the
    /// signature's digest.
    #[arg(long, value_name = "DIGEST", value_parser = parse_digest)]
    timestamp_digest: Option<DigestAlgorithm>,

    /// Attempts per server when it can't be reached, waiting 1 s, 2 s, ...
    /// between them.
    #[arg(long, value_name = "N", default_value_t = 3)]
    timestamp_retries: u32,
}

/// How long one timestamp request may take.
const TSA_TIMEOUT: Duration = Duration::from_secs(30);

/// Plain-HTTP transport for timestamp requests.
struct Http {
    agent: ureq::Agent,
}

impl Http {
    fn new() -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(TSA_TIMEOUT))
            .http_status_as_error(false)
            .user_agent(concat!("endorse/", env!("CARGO_PKG_VERSION")))
            .build();
        Self {
            agent: ureq::Agent::new_with_config(config),
        }
    }
}

impl Transport for Http {
    fn post(&self, url: &str, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        if url.starts_with("https://") {
            return Err(TransportError::permanent(
                "HTTPS timestamp servers aren't supported yet; use the server's http:// URL",
            ));
        }
        // Connection, timeout and transfer errors may pass; retry them.
        let mut response = self
            .agent
            .post(url)
            .header("Content-Type", "application/timestamp-query")
            .send(request)
            .map_err(|e| TransportError::retryable(e.to_string()))?;
        let status = response.status();
        if status.is_server_error() {
            return Err(TransportError::retryable(format!("HTTP {status}")));
        }
        if !status.is_success() {
            return Err(TransportError::permanent(format!("HTTP {status}")));
        }
        response
            .body_mut()
            .read_to_vec()
            .map_err(|e| TransportError::retryable(e.to_string()))
    }
}

fn parse_digest(s: &str) -> Result<DigestAlgorithm, String> {
    DigestAlgorithm::from_name(s)
        .ok_or_else(|| format!("unknown digest {s:?}; use sha256, sha384 or sha512"))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Sign(args) => sign(&args, cli.verbose),
        Command::Timestamp(args) => timestamp(&args, cli.verbose),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn is_pfx(path: &Path, data: &[u8]) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    matches!(ext.as_deref(), Some("pfx" | "p12")) || data.first() == Some(&0x30)
}

fn load_key(args: &SignArgs) -> Result<FileKey, String> {
    let data = Zeroizing::new(
        std::fs::read(&args.key).map_err(|e| format!("reading {}: {e}", args.key.display()))?,
    );
    if is_pfx(&args.key, &data) {
        if args.cert.is_some() {
            return Err(
                "--cert is only for PEM keys; a PFX file holds its own certificates".into(),
            );
        }
        let password = Zeroizing::new(std::env::var(&args.password_env).unwrap_or_default());
        return FileKey::from_pfx(&data, &password).map_err(|e| e.to_string());
    }
    let key_pem =
        std::str::from_utf8(&data).map_err(|_| format!("{} isn't PEM text", args.key.display()))?;
    let certs = match &args.cert {
        Some(path) => Zeroizing::new(
            std::fs::read_to_string(path)
                .map_err(|e| format!("reading {}: {e}", path.display()))?,
        ),
        None => Zeroizing::new(key_pem.to_owned()),
    };
    FileKey::from_pem(key_pem, &certs).map_err(|e| e.to_string())
}

fn timestamp_client(args: &TimestampArgs) -> Rfc3161<RustCrypto, Http> {
    Rfc3161::new(args.timestamp_url.clone(), Http::new()).with_attempts(args.timestamp_retries)
}

fn check_output(output: Option<&PathBuf>, files: &[PathBuf]) -> Result<(), String> {
    if output.is_some() && files.len() != 1 {
        return Err("-o can only be used with one input file".into());
    }
    Ok(())
}

fn sign(args: &SignArgs, verbose: bool) -> Result<(), String> {
    check_output(args.output.as_ref(), &args.files)?;
    let key = load_key(args)?;
    let options = SignOptions {
        description: args.description.clone(),
        url: args.url.clone(),
        timestamp_digest: args.timestamp.timestamp_digest,
    };
    let tsa = timestamp_client(&args.timestamp);
    if !args.no_timestamp && !args.no_preflight {
        // Before the key is used: no signature is spent if no server answers.
        let server = tsa.preflight().map_err(|e| match e {
            endorse_core::Error::Timestamp(msg) => {
                format!("no timestamp server answered, so nothing was signed: {msg}")
            }
            other => format!("checking the timestamp servers: {other}"),
        })?;
        if verbose {
            eprintln!("timestamp server answering: {server}");
        }
    }
    let timestamper: Option<&dyn Timestamper> = if args.no_timestamp { None } else { Some(&tsa) };
    for file in &args.files {
        let output = args.output.as_deref().unwrap_or(file);
        let report =
            pe::sign_file::<RustCrypto>(file, output, args.digest, &key, &options, timestamper)
                .map_err(|e| format!("{}: {e}", file.display()))?;
        if verbose {
            match report.timestamp_server {
                Some(server) => eprintln!("signed {} (timestamp: {server})", output.display()),
                None => eprintln!("signed {} (no timestamp)", output.display()),
            }
        }
    }
    Ok(())
}

fn timestamp(args: &TimestampCommandArgs, verbose: bool) -> Result<(), String> {
    check_output(args.output.as_ref(), &args.files)?;
    let tsa = timestamp_client(&args.timestamp);
    for file in &args.files {
        let output = args.output.as_deref().unwrap_or(file);
        let report =
            pe::timestamp_file::<RustCrypto>(file, output, &tsa, args.timestamp.timestamp_digest)
                .map_err(|e| format!("{}: {e}", file.display()))?;
        if verbose && let Some(server) = report.timestamp_server {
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
        use endorse_core::timestamp::DEFAULT_SERVERS;
        assert!(DEFAULT_SERVERS.iter().all(|s| s.starts_with("http://")));
    }

    #[test]
    fn cli_definition_is_valid() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
