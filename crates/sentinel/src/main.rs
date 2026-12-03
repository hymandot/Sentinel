use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Result, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use ipnet::IpNet;
use sentinel_engine::{Config, Metrics};
use sentinel_storage::{Export, Filter, Format, Store};
use serde::Serialize;

#[derive(Parser)]
#[command(
    version,
    about = "Passive network intrusion detection and evidence analysis"
)]
struct Cli {
    #[arg(
        long,
        global = true,
        default_value = "sentinel.sqlite3",
        help = "SQLite database path"
    )]
    db: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(about = "Stream and analyze an authorized PCAP or PCAPNG file")]
    Analyze {
        #[arg(value_name = "CAPTURE")]
        input: PathBuf,
        #[command(flatten)]
        options: Analysis,
    },
    #[cfg(feature = "live")]
    #[command(about = "Passively monitor an authorized interface and explicit CIDRs")]
    Live {
        #[arg(long)]
        interface: String,
        #[command(flatten)]
        options: Analysis,
    },
    #[command(about = "Serve the read-only dashboard and API")]
    Serve {
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: SocketAddr,
        #[arg(
            long,
            help = "Permit non-loopback bindings for explicitly controlled deployments"
        )]
        expose: bool,
    },
    #[command(about = "Stream alert evidence to standard output")]
    Export {
        #[arg(long, value_enum, default_value = "json")]
        format: Output,
        #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
        run_id: Option<i64>,
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=100))]
        min_score: Option<u8>,
    },
    #[command(about = "Delete completed runs and their evidence after a retention period")]
    Purge {
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
        older_than_days: u16,
    },
}

#[derive(Args)]
struct Analysis {
    #[arg(
        long,
        help = "Attest that you have permission to monitor or analyze this traffic"
    )]
    authorized: bool,
    #[arg(
        long = "scope",
        value_name = "CIDR",
        help = "Accept packets with either endpoint in an authorized CIDR. Repeat for multiple CIDRs."
    )]
    scope: Vec<IpNet>,
    #[arg(long, default_value_t = 50_000, value_parser = clap::value_parser!(u32).range(1..=250_000))]
    max_flows: u32,
    #[arg(long, default_value_t = 12_000, value_parser = clap::value_parser!(u32).range(1..=50_000))]
    max_sources: u32,
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=86_400))]
    idle_seconds: u64,
    #[arg(long, default_value_t = 900, value_parser = clap::value_parser!(u64).range(1..=86_400))]
    max_flow_seconds: u64,
    #[arg(long, help = "Use rule-based detection only")]
    rules_only: bool,
}

impl Analysis {
    fn config(self) -> Result<Config> {
        ensure!(
            self.authorized,
            "pass --authorized only for traffic you are permitted to analyze"
        );
        Ok(Config {
            scope: self.scope,
            max_flows: self.max_flows as usize,
            max_sources: self.max_sources as usize,
            idle_seconds: self.idle_seconds,
            max_flow_seconds: self.max_flow_seconds,
            anomaly: !self.rules_only,
        })
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum Output {
    Json,
    Csv,
}

impl From<Output> for Format {
    fn from(output: Output) -> Self {
        match output {
            Output::Json => Self::Json,
            Output::Csv => Self::Csv,
        }
    }
}

#[derive(Serialize)]
struct Report {
    run_id: i64,
    metrics: Metrics,
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    let Cli { db, command } = Cli::parse();
    match command {
        Command::Analyze { input, options } => {
            let config = options.config()?;
            let store = Store::open(&db).await?;
            let (run_id, metrics) = sentinel::ingest::offline(store, config, input).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&Report { run_id, metrics })?
            );
        }
        #[cfg(feature = "live")]
        Command::Live { interface, options } => {
            let config = options.config()?;
            let store = Store::open(&db).await?;
            let (run_id, metrics) = sentinel::live::capture(store, config, interface).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&Report { run_id, metrics })?
            );
        }
        Command::Serve { bind, expose } => {
            ensure!(
                bind.ip().is_loopback() || expose,
                "non-loopback bindings require --expose"
            );
            sentinel::api::serve(Store::open(&db).await?, bind, expose).await?;
        }
        Command::Export {
            format,
            run_id,
            min_score,
        } => {
            let store = Store::open(&db).await?;
            let mut export = Export::new(
                format.into(),
                Filter {
                    run_id,
                    min_score,
                    ..Filter::default()
                },
            );
            let mut output = io::stdout().lock();
            while let Some(chunk) = export.next(&store).await? {
                output.write_all(&chunk)?;
            }
            output.flush()?;
        }
        Command::Purge { older_than_days } => {
            let removed = Store::open(&db).await?.purge(older_than_days).await?;
            println!("Removed {removed} runs and their evidence.");
        }
    }
    Ok(())
}
