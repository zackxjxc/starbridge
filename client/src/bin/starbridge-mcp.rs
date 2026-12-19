use clap::{Parser, Subcommand};
use starbridge_client::{data_directory, mcp};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "starbridge-mcp",
    version,
    about = "StarBridge MCP stdio server and SSH ProxyCommand bridge"
)]
struct Cli {
    /// Optional explicit StarBridge user data directory.
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Bridge SSH ProxyCommand stdio to the target Tailscale peer via local userspace SOCKS5.
    Proxy {
        /// Target peer_id, display_name, or Tailscale IPv4.
        host: String,
        /// Target TCP port (typically 22).
        port: u16,
    },
}

#[tokio::main]
async fn main() {
    // Strictly route any diagnostic logs to stderr so stdout remains pure for MCP JSON-RPC / SSH stream.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();

    if let Err(error) = run().await {
        eprintln!("starbridge-mcp: {error:#}");
        std::process::exit(1);
    }
}

async fn run() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let explicit_dir = match &cli.data_dir {
        Some(p) => Some(std::path::absolute(p)?),
        None => None,
    };
    let root = data_directory::resolve_root(cli.data_dir)?;

    match cli.command {
        Some(Commands::Proxy { host, port }) => mcp::run_proxy(&root, &host, port).await,
        None => mcp::run_mcp_stdio(&root, explicit_dir.as_deref()).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_default_mcp_mode_and_proxy_subcommand() {
        let mcp_mode = Cli::try_parse_from(["starbridge-mcp"]).unwrap();
        assert!(mcp_mode.command.is_none());
        assert!(mcp_mode.data_dir.is_none());

        let proxy_mode = Cli::try_parse_from([
            "starbridge-mcp",
            "--data-dir",
            "state/dev",
            "proxy",
            "win-9c4e12",
            "22",
        ])
        .unwrap();
        assert_eq!(proxy_mode.data_dir, Some(PathBuf::from("state/dev")));
        match proxy_mode.command {
            Some(Commands::Proxy { host, port }) => {
                assert_eq!(host, "win-9c4e12");
                assert_eq!(port, 22);
            }
            None => panic!("expected proxy subcommand"),
        }
    }
}
