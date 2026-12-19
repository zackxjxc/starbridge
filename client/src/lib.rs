use axum::{Json, Router, routing::get};
use serde::{Deserialize, Serialize};
use starbridge_protocol::HealthResponse;
use std::{path::PathBuf, sync::Arc};
use tokio::sync::RwLock;

pub mod account;
pub mod data_directory;
#[cfg(feature = "desktop")]
pub mod desktop;
pub mod identity;
pub mod mcp;
pub mod process;
pub mod secure_store;
pub mod tailscale;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct ClientConfig {
    pub server_url: String,
    pub last_username: String,
}

#[derive(Clone)]
pub struct ClientApp {
    pub root: PathBuf,
    pub config: Arc<RwLock<ClientConfig>>,
    pub identity: Arc<RwLock<identity::LocalIdentity>>,
    _job: Arc<process::ProcessJob>,
}

impl ClientApp {
    pub async fn load(root: PathBuf) -> anyhow::Result<Self> {
        let config_path = root.join("config.json");
        let mut config: ClientConfig = match tokio::fs::read(&config_path).await {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
            Err(_) => ClientConfig::default(),
        };
        if config.server_url.is_empty() {
            if let Ok(env_url) = std::env::var("STARBRIDGE_SERVER_URL") {
                config.server_url = env_url.trim().trim_end_matches('/').to_string();
            }
        }
        let local_id = identity::load_or_init_identity(&root).await?;
        let job = process::ProcessJob::new()?;
        Ok(Self {
            root,
            config: Arc::new(RwLock::new(config)),
            identity: Arc::new(RwLock::new(local_id)),
            _job: Arc::new(job),
        })
    }

    pub fn router(&self) -> Router {
        Router::new().route(
            "/api/health",
            get(|| async { Json(HealthResponse::ok(env!("CARGO_PKG_VERSION"), false)) }),
        )
    }

    pub async fn shutdown(&self) {}
}
