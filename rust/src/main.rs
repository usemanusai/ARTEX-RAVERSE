//! Binary entry point.

use clap::Parser;

use artex_universal::cli::Cli;

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(err) = cli.run().await {
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
}
