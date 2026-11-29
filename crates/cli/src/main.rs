//! `veil` binary: argument parsing, logging setup and command dispatch only.

mod keygen;
mod logging;
mod platform;
mod probe;
mod run;

use std::net::Ipv4Addr;
use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};

/// QUIC-based L3 tunnel.
#[derive(Debug, Parser)]
#[command(name = "veil", version, about)]
struct Cli {
    /// Log filter (tracing `EnvFilter` syntax), e.g. `info` or `veil_node=debug`.
    #[arg(long, global = true, env = "VEIL_LOG", default_value = "info")]
    log: String,

    /// Append logs to this file instead of stderr (used by services).
    #[arg(long, global = true, env = "VEIL_LOG_FILE")]
    log_file: Option<PathBuf>,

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
        /// Issue only the given clients from the existing CA in `--out`
        /// (`ca.crt` + `ca.key`), e.g. for a device added on the dashboard.
        #[arg(long)]
        add: bool,
        /// Certificate validity in days.
        #[arg(long, default_value_t = 825)]
        days: i64,
        /// Overwrite existing files.
        #[arg(long)]
        force: bool,
    },
    /// Run the server in the foreground (needs root / Administrator).
    Server {
        /// Path to the server TOML config.
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Run a client in the foreground (needs root / Administrator).
    Client {
        /// Path to the client TOML config.
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Validate a config file and its TLS material without starting anything.
    Check {
        /// Which kind of config this is.
        #[arg(long, value_enum)]
        role: run::Role,
        /// Path to the TOML config.
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Local TUN smoke test: answer pings to `--peer` on a fresh interface.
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
        /// Interface name (macOS: `utunN`).
        #[arg(long)]
        name: Option<String>,
        /// Windows: path to `wintun.dll`.
        #[arg(long)]
        wintun_dll: Option<PathBuf>,
    },
    /// Manage the Windows service (install / uninstall).
    #[cfg(windows)]
    Service {
        #[command(subcommand)]
        action: platform::windows_service::Action,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    logging::init(&cli.log, cli.log_file.as_deref())?;
    // The SCM dispatcher owns the main thread and builds its own runtime.
    #[cfg(windows)]
    let command = match cli.command {
        Command::Service { action } => return platform::windows_service::dispatch(action),
        other => other,
    };
    #[cfg(not(windows))]
    let command = cli.command;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(dispatch(command))
}

async fn dispatch(command: Command) -> Result<()> {
    match command {
        Command::Keygen {
            out,
            server_name,
            clients,
            days,
            force,
            add,
        } => keygen::run(&keygen::Options {
            out,
            server_name,
            clients,
            days,
            force,
            add,
        }),
        Command::Server { config } => {
            run::run_role(run::Role::Server, &config, platform::shutdown_on_signal()).await
        }
        Command::Client { config } => {
            run::run_role(run::Role::Client, &config, platform::shutdown_on_signal()).await
        }
        Command::Check { role, config } => run::check_config(role, &config),
        Command::Probe {
            addr,
            peer,
            mtu,
            name,
            wintun_dll,
        } => probe::run(&addr, peer, mtu, name, wintun_dll).await,
        #[cfg(windows)]
        Command::Service { .. } => Ok(()), // handled in main() before the runtime starts
    }
}
