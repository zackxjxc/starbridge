use axum::{Json, Router, routing::get};
use starbridge_protocol::HealthResponse;
use std::{path::PathBuf, sync::Arc};

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub data_dir: PathBuf,
    pub headscale_api_url: String,
    pub headscale_control_url: String,
    pub headscale_api_key: String,
    pub allow_registration: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("state/server"),
            headscale_api_url: "http://127.0.0.1:8080".into(),
            headscale_control_url: String::new(),
            headscale_api_key: String::new(),
            allow_registration: false,
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    config: Arc<ServerConfig>,
}

impl AppState {
    pub fn new(config: ServerConfig) -> Self {
        Self {
            config: Arc::new(config),
        }
    }

    pub fn allow_registration(&self) -> bool {
        self.config.allow_registration
    }
}

pub fn app(state: AppState) -> Router {
    Router::new()
        .route(
            "/api/health",
            get(|axum::extract::State(state): axum::extract::State<AppState>| async move {
                Json(HealthResponse::ok(
                    env!("CARGO_PKG_VERSION"),
                    state.allow_registration(),
                ))
            }),
        )
        .with_state(state)
}
