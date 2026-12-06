use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use endorse_core::authenticode::SignOptions;
use endorse_core::backend::RustCrypto;
use endorse_core::file_key::FileKey;
use endorse_core::timestamp::{Rfc3161, Timestamper, Transport};
use endorse_core::{DigestAlgorithm, pe};
use zeroize::Zeroizing;

/// Sign files with keys from files, PKCS#11 tokens or cloud services.
#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Sign PE files (EXE, DLL, SYS, ...) in place, or to -o.
    Sign(SignArgs),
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

    /// RFC 3161 timestamp server. Repeat to give fallbacks, tried in order.
    /// Plain HTTP only for now.
    #[arg(long, value_name = "URL", default_value = DEFAULT_TSA)]
    timestamp_url: Vec<String>,

    /// Digest for the timestamp request (signtool's /td); defaults to --digest.
    #[arg(long, value_name = "DIGEST", value_parser = parse_digest)]
    timestamp_digest: Option<DigestAlgorithm>,

    /// Sign without a timestamp. The signature then stops verifying when the
    /// certificate expires.
    #[arg(long, conflicts_with_all = ["timestamp_url", "timestamp_digest"])]
    no_timestamp: bool,

    /// Write the signed file here instead of replacing the input. Only with
    /// one input file.
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,

    /// Files to sign.
    #[arg(required = true)]
    files: Vec<PathBuf>,
}

/// Certum's public timestamp server.
const DEFAULT_TSA: &str = "http://time.certum.pl";

/// How long one timestamp request may take before the next server is tried.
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
    fn post(&self, url: &str, request: &[u8]) -> Result<Vec<u8>, String> {
        if url.starts_with("https://") {
            return Err(
                "HTTPS timestamp servers aren't supported yet; use the server's http:// URL".into(),
            );
        }
        let mut response = self
            .agent
            .post(url)
            .header("Content-Type", "application/timestamp-query")
            .send(request)
            .map_err(|e| e.to_string())?;
        let status = response.status();
        if !status.is_success() {
            return Err(format!("HTTP {status}"));
        }
        response.body_mut().read_to_vec().map_err(|e| e.to_string())
    }
}

fn parse_digest(s: &str) -> Result<DigestAlgorithm, String> {
    DigestAlgorithm::from_name(s)
        .ok_or_else(|| format!("unknown digest {s:?}; use sha256, sha384 or sha512"))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Sign(args) => sign(&args),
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

fn sign(args: &SignArgs) -> Result<(), String> {
    if args.output.is_some() && args.files.len() != 1 {
        return Err("-o can only be used with one input file".into());
    }
    let key = load_key(args)?;
    let options = SignOptions {
        description: args.description.clone(),
        url: args.url.clone(),
        timestamp_digest: args.timestamp_digest,
    };
    let tsa = Rfc3161::<RustCrypto, _>::new(args.timestamp_url.clone(), Http::new());
    let timestamper: Option<&dyn Timestamper> = if args.no_timestamp { None } else { Some(&tsa) };
    for file in &args.files {
        let output = args.output.as_deref().unwrap_or(file);
        pe::sign_file::<RustCrypto>(file, output, args.digest, &key, &options, timestamper)
            .map_err(|e| format!("{}: {e}", file.display()))?;
    }
    Ok(())
}
