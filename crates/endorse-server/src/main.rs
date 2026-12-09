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
    /// An anchor from the configuration that is new, so it holds no
    /// checkpoint yet though the log has lines; may be given more than
    /// once. Without it, such an anchor stops the server from starting,
    /// since its checkpoint may have been taken away.
    #[arg(long = "new-anchor", value_name = "PATH")]
    new_anchors: Vec<PathBuf>,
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
        /// One of the log's public keys, as `GET /v1/log` gives them, to
        /// check the checkpoints' signatures with; may be given more than
        /// once. Default: the public halves of LOG.key, if it is there.
        #[arg(long = "key", value_name = "KEY")]
        keys: Vec<String>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Some(Command::CheckLog {
            path,
            checkpoints,
            keys,
        }) => run_check_log(&path, &checkpoints, &keys),
        None => run(&cli.config, &cli.new_anchors),
    }
}

fn run_check_log(path: &std::path::Path, checkpoints: &[PathBuf], keys: &[String]) -> ExitCode {
    match check_log(path, checkpoints, keys) {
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
            if found.checkpoints.is_empty() {
                // The chain shows a line changed or taken out between
                // others, but not lines cut from the end: only a checkpoint
                // made before they were removed does.
                eprintln!(
                    "warning: there's no checkpoint to check {} against, so nothing shows \
                     whether lines were removed from its end; keep {}.checkpoint beside it, or \
                     pass --checkpoint with one saved earlier",
                    path.display(),
                    path.display()
                );
            } else if found.keys.is_empty() {
                println!(
                    "their signatures weren't checked: pass --key with each of the log's public \
                     keys, or keep {}.key beside the log",
                    path.display()
                );
            } else {
                let keys: Vec<String> = found.keys.iter().map(|k| k.describe()).collect();
                println!(
                    "their signatures were checked with {}, each signed by one of them at least",
                    keys.join(" and ")
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{}", redact::text(&format!("error: {e}")));
            ExitCode::FAILURE
        }
    }
}

fn run(config: &std::path::Path, new_anchors: &[PathBuf]) -> ExitCode {
    let deps = Deps {
        web: Arc::new(ServiceWeb::new()),
        now: Arc::new(unix_now),
        notes: Arc::new(|message| eprintln!("{}", redact::text(message))),
    };
    // The keys are opened before any other thread starts: opening a
    // PKCS#11 key sets environment variables.
    let server = match Server::start_with_new_anchors(config, deps, new_anchors) {
        Ok(server) => Arc::new(server),
        Err(e) => {
            eprintln!("{}", redact::text(&format!("error: {e}")));
            return ExitCode::FAILURE;
        }
    };
    // Every call into the server runs on a blocking thread. Each of the 256
    // connections served at once has one call in hand at most, and a poll of
    // a ticket can go on waiting after its caller hangs up, up to 64 of them
    // in all. So 256 + 64 threads are enough that a connection's call never
    // waits behind polls left over; past that, calls queue for a thread
    // rather than each start one.
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .max_blocking_threads(320)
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
