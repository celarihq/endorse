//! `endorse-server`: serves the signing server, or checks its audit log.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use base64ct::{Base64, Encoding};
use clap::{Parser, Subcommand};
use endorse_keys::http::ServiceWeb;
use endorse_keys::{redact, unix_now};
use endorse_server::http::{self, Options};
use endorse_server::{Deps, Server, check_log};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// The server's configuration.
    #[arg(long, value_name = "FILE", default_value = "endorse-server.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Checks that the audit log's lines are chained, none changed or taken
    /// out, and that it holds the lines its checkpoints were made over:
    /// LOG.checkpoint, if it is there, and any given.
    CheckLog {
        /// The audit log.
        path: PathBuf,
        /// A checkpoint saved earlier, such as one endorse printed after
        /// signing. May be given more than once.
        #[arg(long = "checkpoint", value_name = "FILE")]
        checkpoints: Vec<PathBuf>,
        /// The log's public key, as `GET /v1/log` gives it, to check the
        /// checkpoints' signatures with. Default: the public half of
        /// LOG.key, if it is there.
        #[arg(long, value_name = "KEY")]
        key: Option<String>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Some(Command::CheckLog {
            path,
            checkpoints,
            key,
        }) => run_check_log(&path, &checkpoints, key.as_deref()),
        None => run(&cli.config),
    }
}

fn run_check_log(path: &std::path::Path, checkpoints: &[PathBuf], key: Option<&str>) -> ExitCode {
    match check_log(path, checkpoints, key) {
        Ok(found) => {
            println!(
                "{}: {} lines, chained; the root of their tree is {}",
                path.display(),
                found.lines,
                Base64::encode_string(&found.root)
            );
            for (file, size) in &found.checkpoints {
                println!(
                    "{}: the log's first {size} lines are the ones it was made over",
                    file.display()
                );
            }
            if !found.checkpoints.is_empty() {
                match &found.key {
                    Some(key) => println!("their signatures were checked with {key}"),
                    None => println!(
                        "their signatures weren't checked: pass --key with the log's public key, \
                         or keep {}.key beside the log",
                        path.display()
                    ),
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{}", redact::text(&format!("error: {e}")));
            ExitCode::FAILURE
        }
    }
}

fn run(config: &std::path::Path) -> ExitCode {
    let deps = Deps {
        web: Arc::new(ServiceWeb::new()),
        now: Arc::new(unix_now),
        notes: Arc::new(|message| eprintln!("{}", redact::text(message))),
    };
    // The keys are opened before any other thread starts: opening a
    // PKCS#11 key sets environment variables.
    let server = match Server::start(config, deps) {
        Ok(server) => Arc::new(server),
        Err(e) => {
            eprintln!("{}", redact::text(&format!("error: {e}")));
            return ExitCode::FAILURE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("error: starting the server's threads: {e}");
            return ExitCode::FAILURE;
        }
    };
    // There is no signal handling: the process stops when it is ended. That
    // loses nothing the log should hold, since every log line is on disk
    // before the signature it records is released.
    match runtime.block_on(http::serve(server, Options::default())) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{}", redact::text(&format!("error: {e}")));
            ExitCode::FAILURE
        }
    }
}
