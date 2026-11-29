//! `veil` binary: argument parsing, logging setup and command dispatch only.

mod keygen;
mod probe;
mod run;
mod shutdown;

use std::net::Ipv4Addr;
use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

/// QUIC-based L3 tunnel.
#[derive(Debug, Parser)]
#[command(name = "veil", version, about)]
struct Cli {
    /// Log filter (tracing `EnvFilter` syntax), e.g. `info` or `veil_node=debug`.
    #[arg(long, global = true, env = "VEIL_LOG", default_value = "info")]
    log: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate a self-signed CA, a server certificate and client certificates.
    Keygen {
        /// Output directory.
        #[arg(long, default_value = "pki")]
        out: PathBuf,
        /// Name clients use to verify the server (`server_name` in client config).
        #[arg(long, default_value = "veil-server")]
        server_name: String,
        /// Comma-separated client device ids.
        #[arg(long, value_delimiter = ',', required = true)]
        clients: Vec<String>,
        /// Certificate validity in days.
        #[arg(long, default_value_t = 825)]
        days: i64,
        /// Overwrite existing files.
        #[arg(long)]
        force: bool,
    },
    /// Run the server (requires root for utun).
    Server {
        /// Path to the server TOML config.
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Run a client (requires root for utun).
    Client {
        /// Path to the client TOML config.
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Local utun smoke test: answer pings to `--peer` on a fresh interface.
    Probe {
        /// Interface address with prefix.
        #[arg(long, default_value = "10.10.0.1/24")]
        addr: String,
        /// Fake peer address whose echo requests are answered.
        #[arg(long, default_value = "10.10.0.2")]
        peer: Ipv4Addr,
        /// Interface MTU.
        #[arg(long, default_value_t = veil_proto::DEFAULT_TUN_MTU)]
        mtu: u16,
    },
}

fn init_logging(filter: &str) -> Result<()> {
    let filter = EnvFilter::try_new(filter)?;
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .try_init()
        .map_err(|e| anyhow::anyhow!("logging init: {e}"))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    init_logging(&cli.log)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(dispatch(cli.command))
}

async fn dispatch(command: Command) -> Result<()> {
    match command {
        Command::Keygen {
            out,
            server_name,
            clients,
            days,
            force,
        } => keygen::run(&keygen::Options {
            out,
            server_name,
            clients,
            days,
            force,
        }),
        Command::Server { config } => run::server(&config).await,
        Command::Client { config } => run::client(&config).await,
        Command::Probe { addr, peer, mtu } => probe::run(&addr, peer, mtu).await,
    }
}
