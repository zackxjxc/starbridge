#![cfg_attr(
    all(windows, feature = "desktop", not(debug_assertions)),
    windows_subsystem = "windows"
)]

use clap::Parser;
use starbridge_client::{ClientApp, data_directory};
use std::{net::SocketAddr, path::PathBuf};
use tracing::info;

#[derive(Parser, Debug)]
#[command(name = "starbridge", version, about = "StarBridge minimal SSH tray client")]
struct Args {
    /// Used only in headless mode.
    #[arg(long, default_value = "127.0.0.1:0")]
    listen: SocketAddr,
    /// Optional explicit user data directory.
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// Run headless local HTTP service without desktop window.
    #[arg(long)]
    headless: bool,
    /// Start hidden in the system tray (used by OS autostart).
    #[arg(long)]
    minimized: bool,
    /// Internal elevated updater helper: staged payload directory.
    #[arg(long, hide = true)]
    apply_update_from: Option<PathBuf>,
    /// Internal elevated updater helper: target installation directory.
    #[arg(long, hide = true)]
    apply_update_to: Option<PathBuf>,
    /// Internal updater relaunch helper: wait for previous process PID to exit before locking data dir.
    #[arg(long, hide = true)]
    wait_pid: Option<u32>,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("StarBridge 启动失败：{error:#}");
        #[cfg(all(windows, feature = "desktop", not(debug_assertions)))]
        if !std::env::args().any(|arg| arg == "--headless") {
            show_error(&format!("StarBridge 启动失败：{error:#}"));
        }
        std::process::exit(1);
    }
}

fn run() -> anyhow::Result<()> {
    let args = Args::parse();
    if let (Some(from), Some(to)) = (&args.apply_update_from, &args.apply_update_to) {
        starbridge_client::updater::apply_staged_update(from, to)?;
        return Ok(());
    }
    // 提前初始化多进程安全日志，确保 --wait-pid 等待超时或单实例锁冲突等早期失败也能落盘排查（不影响 instance.lock 语义）。
    if let Ok(log_root) = data_directory::resolve_root(args.data_dir.clone()) {
        starbridge_client::logging::init_client_logging(&log_root);
    }
    if let Some(prev_pid) = args.wait_pid {
        info!(
            pid = std::process::id(),
            wait_pid = prev_pid,
            version = env!("CARGO_PKG_VERSION"),
            "新版客户端启动，等待旧进程退出释放数据目录锁"
        );
        let started = std::time::Instant::now();
        starbridge_client::updater::wait_for_process_exit(
            prev_pid,
            std::time::Duration::from_secs(15),
        );
        info!(
            pid = std::process::id(),
            wait_pid = prev_pid,
            waited_ms = started.elapsed().as_millis(),
            "旧进程退出等待结束，继续获取数据目录锁"
        );
    }
    let headless = args.headless || !cfg!(feature = "desktop");
    let explicit_dir = match &args.data_dir {
        Some(p) => Some(std::path::absolute(p)?),
        None => None,
    };
    let instance = match data_directory::prepare(args.data_dir) {
        Ok(inst) => inst,
        Err(err) => {
            tracing::error!(
                pid = std::process::id(),
                wait_pid = ?args.wait_pid,
                version = env!("CARGO_PKG_VERSION"),
                error = %err,
                "客户端早期启动失败：无法获取数据目录单实例锁"
            );
            return Err(err);
        }
    };
    let root = instance.root.clone();
    let runtime = tokio::runtime::Runtime::new()?;
    let app = runtime.block_on(ClientApp::load_with_explicit_dir(root.clone(), explicit_dir))?;
    let _guard = runtime.enter();
    app.start_background_tasks();
    let result = if headless {
        runtime.block_on(serve(&app, args.listen))
    } else {
        #[cfg(feature = "desktop")]
        {
            tauri::async_runtime::set(runtime.handle().clone());
            starbridge_client::desktop::run(app.clone(), root, args.minimized)
        }
        #[cfg(not(feature = "desktop"))]
        unreachable!()
    };
    runtime.block_on(app.shutdown());
    result
}

async fn serve(app: &ClientApp, listen: SocketAddr) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(listen).await?;
    let address = listener.local_addr()?;
    info!(url = %format!("http://{address}"), "StarBridge headless client listening");
    axum::serve(listener, app.router())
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

#[cfg(all(windows, feature = "desktop", not(debug_assertions)))]
fn show_error(message: &str) {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn MessageBoxW(
            window: *mut std::ffi::c_void,
            text: *const u16,
            caption: *const u16,
            flags: u32,
        ) -> i32;
    }
    let text: Vec<u16> = message.encode_utf16().chain(Some(0)).collect();
    let title: Vec<u16> = "StarBridge".encode_utf16().chain(Some(0)).collect();
    unsafe {
        MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), 0x10);
    }
}
