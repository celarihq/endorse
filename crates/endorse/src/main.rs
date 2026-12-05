use clap::Parser;

/// Sign files with keys from files, PKCS#11 tokens or cloud services.
#[derive(Parser)]
#[command(version, about)]
struct Cli {}

fn main() {
    let _cli = Cli::parse();
}
