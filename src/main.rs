use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};

use p2p_link::agent::PeerAgent;
use p2p_link::bench::{run_bench_command, run_env_command, run_report_command};
use p2p_link::config::{
    load_json_file, AgentConfig, BenchConfig, ClientConfig, SignalServerConfig,
};
use p2p_link::error::Result;
use p2p_link::proxy::{run_forward, run_socks5, run_ssh_proxy};
use p2p_link::signal::SignalServer;

#[derive(Parser, Debug)]
#[command(
    name = "p2p-link",
    version,
    about = "IPv6 P2P-first SSH/SOCKS5/TCP connector, signaling relay, and benchmark suite"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run signaling and fallback relay hub
    Signal {
        #[arg(long)]
        config: PathBuf,
    },
    /// Run peer agent daemon (registers with signal hub & bridges local ports)
    Agent {
        #[arg(long)]
        config: PathBuf,
    },
    /// OpenSSH ProxyCommand helper (Tier-1 IPv6 P2P -> Tier-2 Relay -> Tier-3 Fallback)
    SshProxy {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        peer: String,
        #[arg(long, default_value_t = 22)]
        port: u16,
        #[arg(long, default_value = "")]
        fallback_host: String,
        #[arg(long, default_value = "")]
        fallback_socks: String,
    },
    /// Persistent local TCP port forwarder over P2P-link (e.g. VNC 15900 -> 5900)
    Forward {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        peer: String,
        #[arg(long)]
        port: u16,
        #[arg(long, default_value = "127.0.0.1:15900")]
        listen: String,
        #[arg(long, default_value = "")]
        fallback_host: String,
        #[arg(long, default_value = "")]
        fallback_socks: String,
    },
    /// Persistent local SOCKS5 proxy forwarding traffic through peer over P2P-link
    Socks5 {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        peer: String,
        #[arg(long, default_value = "127.0.0.1:10822")]
        listen: String,
        #[arg(long, default_value = "")]
        fallback_host: String,
        #[arg(long, default_value = "")]
        fallback_socks: String,
    },
    /// Probe physical NICs, IPv6 reachability, NAT/STUN behavior, and relay connectivity
    Env {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        json_out: Option<PathBuf>,
    },
    /// Run end-to-end probe/benchmark and generate report
    Bench {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        out_json: Option<PathBuf>,
        #[arg(long)]
        report_md: Option<PathBuf>,
        #[arg(long)]
        sanitize: bool,
    },
    /// Render sanitized or full Markdown report from an existing JSON run file
    Report {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        sanitize: bool,
    },
}

async fn dispatch(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Signal { config } => {
            let cfg: SignalServerConfig = load_json_file(&config)?;
            SignalServer::serve_forever(cfg).await
        }
        Commands::Agent { config } => {
            let cfg: AgentConfig = load_json_file(&config)?;
            PeerAgent::run_forever(cfg).await
        }
        Commands::SshProxy {
            config,
            peer,
            port,
            fallback_host,
            fallback_socks,
        } => {
            let cfg: ClientConfig = load_json_file(&config)?;
            run_ssh_proxy(&cfg, &peer, port, &fallback_host, &fallback_socks).await
        }
        Commands::Forward {
            config,
            peer,
            port,
            listen,
            fallback_host,
            fallback_socks,
        } => {
            let cfg = Arc::new(load_json_file::<ClientConfig>(&config)?);
            run_forward(cfg, peer, port, &listen, fallback_host, fallback_socks).await
        }
        Commands::Socks5 {
            config,
            peer,
            listen,
            fallback_host,
            fallback_socks,
        } => {
            let cfg = Arc::new(load_json_file::<ClientConfig>(&config)?);
            run_socks5(cfg, peer, &listen, fallback_host, fallback_socks).await
        }
        Commands::Env { config, json_out } => {
            let cfg: BenchConfig = load_json_file(&config)?;
            run_env_command(&cfg, json_out.as_deref()).await
        }
        Commands::Bench {
            config,
            out_json,
            report_md,
            sanitize,
        } => {
            let cfg: BenchConfig = load_json_file(&config)?;
            run_bench_command(&cfg, out_json.as_deref(), report_md.as_deref(), sanitize).await
        }
        Commands::Report {
            input,
            output,
            sanitize,
        } => run_report_command(&input, output.as_deref(), sanitize),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("p2p-link runtime init failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    let res = rt.block_on(dispatch(cli));
    rt.shutdown_timeout(std::time::Duration::from_millis(50));

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("p2p-link error: {e}");
            ExitCode::FAILURE
        }
    }
}
