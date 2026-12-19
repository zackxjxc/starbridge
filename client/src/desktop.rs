use crate::ClientApp;
use starbridge_protocol::HealthResponse;
use std::path::PathBuf;
use tauri::{WebviewUrl, WebviewWindowBuilder};

#[tauri::command]
async fn client_version() -> HealthResponse {
    HealthResponse::ok(env!("CARGO_PKG_VERSION"), false)
}

pub fn run(app: ClientApp, root: PathBuf, minimized: bool) -> anyhow::Result<()> {
    let desktop = tauri::Builder::default()
        .manage(app)
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec!["--minimized"]),
        ))
        .plugin(tauri_plugin_clipboard_manager::init())
        .invoke_handler(tauri::generate_handler![client_version])
        .build(tauri::generate_context!())?;

    let builder = WebviewWindowBuilder::new(&desktop, "main", WebviewUrl::App("index.html".into()))
        .title("StarBridge")
        .inner_size(480.0, 600.0)
        .min_inner_size(400.0, 480.0)
        .resizable(true)
        .visible(!minimized)
        .data_directory(root.join("webview"));
    builder.build()?;
    desktop.run(|_handle, _event| {});
    Ok(())
}
