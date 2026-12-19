use clap::Parser;
use starbridge_server::{AppState, ServerConfig, app};
use std::{net::SocketAddr, path::PathBuf};
use tracing::info;

#[derive(Parser, Debug)]
#[command(name = "starbridge-server", version, about = "StarBridge minimal Headscale gateway")]
struct Args {
    #[arg(long, env = "STARBRIDGE_LISTEN", default_value = "127.0.0.1:17850")]
    listen: SocketAddr,
    #[arg(long, env = "STARBRIDGE_DATA_DIR", default_value = "state/server")]
    data_dir: PathBuf,
    #[arg(
        long,
        env = "STARBRIDGE_HEADSCALE_API_URL",
        default_value = "http://127.0.0.1:8080"
    )]
    headscale_api_url: String,
    #[arg(long, env = "STARBRIDGE_HEADSCALE_CONTROL_URL", default_value = "")]
    headscale_control_url: String,
    #[arg(long, env = "STARBRIDGE_HEADSCALE_API_KEY", default_value = "")]
    headscale_api_key: String,
    #[arg(long, env = "STARBRIDGE_ALLOW_REGISTRATION", default_value_t = false)]
    allow_registration: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_ansi(false)
        .init();
    let args = Args::parse();
    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    info!(address = %listener.local_addr()?, "StarBridge server listening");
    let state = AppState::new(ServerConfig {
        data_dir: args.data_dir,
        headscale_api_url: args.headscale_api_url,
        headscale_control_url: args.headscale_control_url,
        headscale_api_key: args.headscale_api_key,
        allow_registration: args.allow_registration,
    });
    axum::serve(listener, app(state))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let (Ok(mut term), Ok(mut hangup)) = (
            signal(SignalKind::terminate()),
            signal(SignalKind::hangup()),
        ) else {
            tokio::signal::ctrl_c().await.ok();
            return;
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
            _ = hangup.recv() => {}
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await.ok();
}
