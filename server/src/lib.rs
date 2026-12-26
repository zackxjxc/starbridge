pub mod headscale;

use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use headscale::{HeadscaleClient, HeadscaleError, derive_hs_user_name, sha256_hex};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use starbridge_protocol::{
    AuthLogoutRequest, AuthLogoutResponse, AuthRequest, AuthResponse,
    DEFAULT_GITHUB_UPDATE_MANIFEST_URL, DeviceProfile, DeviceProfileUpdateRequest,
    DeviceProfilesResponse, ErrorResponse, HealthResponse, TailscaleBootstrapRequest,
    TailscaleBootstrapResponse, UpdateManifest, new_token, now_unix,
};
use std::{
    collections::HashMap,
    path::{Path as FsPath, PathBuf},
    sync::Arc,
};
use tokio::sync::{Mutex, RwLock};

const SESSION_TTL_SECS: u64 = 90 * 86_400;
const UPDATE_MANIFEST_CACHE_TTL_SECS: u64 = 600;

#[derive(Clone, Debug)]
struct CachedUpdateManifest {
    manifest: UpdateManifest,
    fetched_at: u64,
}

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

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AccountRecord {
    pub password_hash: String,
    #[serde(default)]
    pub hs_user_name: Option<String>,
    #[serde(default)]
    pub hs_user_id: Option<u64>,
    #[serde(default)]
    pub device_profiles: HashMap<String, DeviceProfile>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TokenSession {
    pub username: String,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct PersistedState {
    #[serde(default)]
    pub accounts: HashMap<String, AccountRecord>,
    #[serde(default)]
    pub sessions: HashMap<String, TokenSession>,
}

#[derive(Clone)]
pub struct AppState {
    config: Arc<ServerConfig>,
    headscale: HeadscaleClient,
    state: Arc<RwLock<PersistedState>>,
    persist_lock: Arc<Mutex<()>>,
    update_http: reqwest::Client,
    update_manifest_url: Arc<String>,
    update_cache: Arc<RwLock<Option<CachedUpdateManifest>>>,
    update_download_lock: Arc<Mutex<()>>,
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
    fn bad_request(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, msg)
    }
    fn unauthorized(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, msg)
    }
    fn forbidden(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, msg)
    }
    fn not_found(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, msg)
    }
    fn conflict(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, msg)
    }
    fn bad_gateway(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_GATEWAY, msg)
    }
    fn internal(err: impl std::fmt::Display) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, format!("内部服务错误: {err}"))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ErrorResponse {
                error: self.message,
            }),
        )
            .into_response()
    }
}

impl From<HeadscaleError> for ApiError {
    fn from(err: HeadscaleError) -> Self {
        match err {
            HeadscaleError::NodeOnline(msg) => Self::conflict(msg),
            HeadscaleError::Upstream(msg) => Self::bad_gateway(msg),
        }
    }
}

impl AppState {
    pub fn new(config: ServerConfig) -> Self {
        let headscale = HeadscaleClient::new(&config.headscale_api_url, &config.headscale_api_key);
        let update_manifest_url = std::env::var("STARBRIDGE_UPDATE_MANIFEST_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_GITHUB_UPDATE_MANIFEST_URL.to_string());
        let update_http = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(15))
            .read_timeout(std::time::Duration::from_secs(60))
            .user_agent(format!("starbridge-server/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            config: Arc::new(config),
            headscale,
            state: Arc::new(RwLock::new(PersistedState::default())),
            persist_lock: Arc::new(Mutex::new(())),
            update_http,
            update_manifest_url: Arc::new(update_manifest_url),
            update_cache: Arc::new(RwLock::new(None)),
            update_download_lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn with_update_manifest_url(mut self, url: impl Into<String>) -> Self {
        self.update_manifest_url = Arc::new(url.into());
        self
    }

    pub async fn load(config: ServerConfig) -> anyhow::Result<Self> {
        let path = config.data_dir.join("server-state.json");
        let loaded = match tokio::fs::read(&path).await {
            Ok(bytes) => serde_json::from_slice::<PersistedState>(&bytes)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => PersistedState::default(),
            Err(err) => return Err(err.into()),
        };
        let app = Self::new(config);
        *app.state.write().await = loaded;
        Ok(app)
    }

    pub fn allow_registration(&self) -> bool {
        self.config.allow_registration
    }

    fn state_file_path(&self) -> PathBuf {
        self.config.data_dir.join("server-state.json")
    }

    async fn persist(&self) -> Result<(), ApiError> {
        let _guard = self.persist_lock.lock().await;
        let snapshot = self.state.read().await.clone();
        let bytes = serde_json::to_vec_pretty(&snapshot).map_err(ApiError::internal)?;
        write_atomic(&self.state_file_path(), &bytes)
            .await
            .map_err(ApiError::internal)
    }

    async fn authenticate(&self, headers: &HeaderMap) -> Result<(String, String), ApiError> {
        let raw_header = headers
            .get(header::AUTHORIZATION)
            .and_then(|val| val.to_str().ok())
            .ok_or_else(|| ApiError::unauthorized("缺少 Bearer 访问令牌"))?;
        let token = raw_header
            .strip_prefix("Bearer ")
            .or_else(|| raw_header.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ApiError::unauthorized("无效的 Authorization 头部格式"))?;

        let token_hash = sha256_hex(token);
        let now = now_unix();
        let guard = self.state.read().await;
        let session = guard
            .sessions
            .get(&token_hash)
            .ok_or_else(|| ApiError::unauthorized("登录已失效，请重新登录"))?;
        if session.expires_at <= now {
            return Err(ApiError::unauthorized("登录令牌已过期，请重新登录"));
        }
        if !guard.accounts.contains_key(&session.username) {
            return Err(ApiError::unauthorized("账号不存在，请重新登录"));
        }
        Ok((session.username.clone(), token_hash))
    }
}

async fn write_atomic(path: &FsPath, bytes: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let pending = path.with_extension("json.pending");
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&pending).await?;
    use tokio::io::AsyncWriteExt;
    file.write_all(bytes).await?;
    file.sync_all().await?;
    drop(file);
    tokio::fs::rename(&pending, path).await?;
    Ok(())
}

fn validate_username(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if !(2..=32).contains(&count) {
        return Err(ApiError::bad_request("用户名长度须在 2 到 32 个字符之间"));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(ApiError::bad_request("用户名不能包含控制字符"));
    }
    Ok(trimmed.to_string())
}

fn validate_password(password: &str) -> Result<(), ApiError> {
    if password.chars().count() < 6 {
        return Err(ApiError::bad_request("密码长度至少为 6 位"));
    }
    Ok(())
}

pub fn is_valid_rfc1123_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn sanitize_note(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(ApiError::bad_request("设备备注仅支持单行文本"));
    }
    if trimmed.chars().count() > 120 {
        return Err(ApiError::bad_request("设备备注最多 120 个字符"));
    }
    Ok(trimmed.to_string())
}

fn hash_password(password: String) -> Result<String, ApiError> {
    let mut salt_bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes).map_err(ApiError::internal)?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(ApiError::internal)
}

fn verify_password(password: String, password_hash: String) -> Result<(), ApiError> {
    let parsed = PasswordHash::new(&password_hash)
        .map_err(|_| ApiError::unauthorized("用户名或密码错误"))?;
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .map_err(|_| ApiError::unauthorized("用户名或密码错误"))
}

fn unique_initial_display_name(
    existing: &HashMap<String, DeviceProfile>,
    raw_hostname: &str,
    peer_name: &str,
) -> String {
    let base_raw = raw_hostname
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(56)
        .collect::<String>();
    let base = if base_raw.trim().is_empty() {
        peer_name.to_string()
    } else {
        base_raw.trim().to_string()
    };
    let taken = |candidate: &str| existing.values().any(|p| p.display_name == candidate);
    if !taken(&base) {
        return base;
    }
    let mut suffix = 2usize;
    loop {
        let candidate = format!("{base}-{suffix}");
        if !taken(&candidate) {
            return candidate;
        }
        suffix += 1;
    }
}

async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse::ok(
        env!("CARGO_PKG_VERSION"),
        state.allow_registration(),
    ))
}

async fn register(
    State(state): State<AppState>,
    Json(req): Json<AuthRequest>,
) -> Result<Json<AuthResponse>, ApiError> {
    if !state.allow_registration() {
        return Err(ApiError::forbidden("当前服务器未开放公开注册"));
    }
    let username = validate_username(&req.username)?;
    validate_password(&req.password)?;

    {
        let guard = state.state.read().await;
        if guard
            .accounts
            .keys()
            .any(|existing| existing == &username || existing.eq_ignore_ascii_case(&username))
        {
            return Err(ApiError::conflict("该用户名已被注册"));
        }
    }

    let password = req.password;
    let password_hash = tokio::task::spawn_blocking(move || hash_password(password))
        .await
        .map_err(ApiError::internal)??;

    let access_token = new_token();
    let token_hash = sha256_hex(&access_token);
    let now = now_unix();
    let expires_at = now + SESSION_TTL_SECS;

    {
        let mut guard = state.state.write().await;
        if guard
            .accounts
            .keys()
            .any(|existing| existing == &username || existing.eq_ignore_ascii_case(&username))
        {
            return Err(ApiError::conflict("该用户名已被注册"));
        }
        guard.accounts.insert(
            username.clone(),
            AccountRecord {
                password_hash,
                hs_user_name: None,
                hs_user_id: None,
                device_profiles: HashMap::new(),
            },
        );
        guard.sessions.retain(|_, s| s.expires_at > now);
        guard.sessions.insert(
            token_hash,
            TokenSession {
                username: username.clone(),
                expires_at,
            },
        );
    }
    state.persist().await?;

    Ok(Json(AuthResponse {
        access_token,
        username,
        expires_at,
    }))
}

async fn login(
    State(state): State<AppState>,
    Json(req): Json<AuthRequest>,
) -> Result<Json<AuthResponse>, ApiError> {
    let username_input = req.username.trim();
    if username_input.is_empty() || req.password.is_empty() {
        return Err(ApiError::bad_request("请输入用户名和密码"));
    }

    let (canonical_username, stored_hash) = {
        let guard = state.state.read().await;
        let found = guard
            .accounts
            .get_key_value(username_input)
            .or_else(|| {
                guard
                    .accounts
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(username_input))
            })
            .ok_or_else(|| ApiError::unauthorized("用户名或密码错误"))?;
        (found.0.clone(), found.1.password_hash.clone())
    };

    let password = req.password;
    tokio::task::spawn_blocking(move || verify_password(password, stored_hash))
        .await
        .map_err(ApiError::internal)??;

    let access_token = new_token();
    let token_hash = sha256_hex(&access_token);
    let now = now_unix();
    let expires_at = now + SESSION_TTL_SECS;

    {
        let mut guard = state.state.write().await;
        guard.sessions.retain(|_, s| s.expires_at > now);
        guard.sessions.insert(
            token_hash,
            TokenSession {
                username: canonical_username.clone(),
                expires_at,
            },
        );
    }
    state.persist().await?;

    Ok(Json(AuthResponse {
        access_token,
        username: canonical_username,
        expires_at,
    }))
}

async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Option<Json<AuthLogoutRequest>>,
) -> Result<Json<AuthLogoutResponse>, ApiError> {
    let _ = body;
    let (_, token_hash) = state.authenticate(&headers).await?;
    {
        let mut guard = state.state.write().await;
        guard.sessions.remove(&token_hash);
    }
    state.persist().await?;
    Ok(Json(AuthLogoutResponse { ok: true }))
}

async fn tailscale_bootstrap(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<TailscaleBootstrapRequest>,
) -> Result<Json<TailscaleBootstrapResponse>, ApiError> {
    let (username, _) = state.authenticate(&headers).await?;
    let peer_name = req.peer_name.trim();
    if !is_valid_rfc1123_label(peer_name) {
        return Err(ApiError::bad_request(
            "peer_name 必须为符合 RFC 1123 的小写 DNS 标签 ([a-z0-9-])",
        ));
    }
    let ssh_user = req.ssh_user.trim();
    if ssh_user.chars().count() > 64 || ssh_user.chars().any(char::is_control) {
        return Err(ApiError::bad_request("无效的默认 SSH 用户名"));
    }

    let (existing_hs_name, existing_hs_id) = {
        let guard = state.state.read().await;
        let account = guard
            .accounts
            .get(&username)
            .ok_or_else(|| ApiError::unauthorized("账号不存在"))?;
        (account.hs_user_name.clone(), account.hs_user_id)
    };

    let hs_user_name = existing_hs_name.unwrap_or_else(|| derive_hs_user_name(&username));
    let hs_user_id = match existing_hs_id {
        Some(id) => id,
        None => state.headscale.ensure_user(&hs_user_name).await?,
    };

    let (pre_auth_key, expires_at) = if req.request_pre_auth_key {
        let (key, exp) = state.headscale.create_pre_auth_key(hs_user_id).await?;
        (Some(key), Some(exp))
    } else {
        (None, None)
    };

    let active_node_names = if !req.ssh_public_key.trim().is_empty() {
        state
            .headscale
            .list_user_node_effective_names(hs_user_id, &hs_user_name)
            .await
            .ok()
    } else {
        None
    };

    let profiles = {
        let mut guard = state.state.write().await;
        let account = guard
            .accounts
            .get_mut(&username)
            .ok_or_else(|| ApiError::unauthorized("账号不存在"))?;
        account.hs_user_name = Some(hs_user_name);
        account.hs_user_id = Some(hs_user_id);

        let ssh_public_key = req.ssh_public_key.trim();
        if !ssh_public_key.is_empty()
            && (ssh_public_key.len() > 256
                || ssh_public_key.chars().any(char::is_control)
                || !ssh_public_key.starts_with("ssh-ed25519 "))
        {
            return Err(ApiError::bad_request("无效的 Ed25519 SSH 公钥格式"));
        }

        // 仅清理同公钥且已不在 Headscale 节点列表中的孤儿旧档案，绝不误删真实在线/已注册节点。
        if let Some(ref live_names) = active_node_names {
            if !ssh_public_key.is_empty() {
                account.device_profiles.retain(|existing_peer, existing_prof| {
                    if existing_peer == peer_name || existing_prof.ssh_public_key != ssh_public_key {
                        return true;
                    }
                    live_names.contains(existing_peer)
                });
            }
        }

        let default_shell = req.default_shell.trim();
        if default_shell.chars().count() > 32 || default_shell.chars().any(char::is_control) {
            return Err(ApiError::bad_request("无效的默认 Shell 标识"));
        }
        let arch = req.arch.trim();
        if arch.chars().count() > 32 || arch.chars().any(char::is_control) {
            return Err(ApiError::bad_request("无效的系统架构标识"));
        }
        let os_version = req.os_version.trim();
        if os_version.chars().count() > 64 || os_version.chars().any(char::is_control) {
            return Err(ApiError::bad_request("无效的系统版本标识"));
        }
        let client_version = req.client_version.trim();
        if client_version.chars().count() > 32 || client_version.chars().any(char::is_control) {
            return Err(ApiError::bad_request("无效的客户端版本号"));
        }

        if let Some(existing) = account.device_profiles.get_mut(peer_name) {
            let collides_with_other_registered_node = !existing.ssh_public_key.is_empty()
                && !ssh_public_key.is_empty()
                && existing.ssh_public_key != ssh_public_key
                && active_node_names
                    .as_ref()
                    .is_some_and(|live| live.contains(peer_name));
            if !collides_with_other_registered_node {
                let mut changed = false;
                if existing.ssh_user.is_empty() && !ssh_user.is_empty() {
                    existing.ssh_user = ssh_user.to_string();
                    changed = true;
                }
                if !ssh_public_key.is_empty() && existing.ssh_public_key != ssh_public_key {
                    existing.ssh_public_key = ssh_public_key.to_string();
                    changed = true;
                }
                if !default_shell.is_empty() && existing.default_shell != default_shell {
                    existing.default_shell = default_shell.to_string();
                    changed = true;
                }
                if !arch.is_empty() && existing.arch != arch {
                    existing.arch = arch.to_string();
                    changed = true;
                }
                if !os_version.is_empty() && existing.os_version != os_version {
                    existing.os_version = os_version.to_string();
                    changed = true;
                }
                if !client_version.is_empty() && existing.client_version != client_version {
                    existing.client_version = client_version.to_string();
                    changed = true;
                }
                if changed {
                    existing.updated_at = now_unix();
                }
            }
        } else {
            let mut existing_peers: Vec<&str> =
                account.device_profiles.keys().map(String::as_str).collect();
            existing_peers.sort_unstable();
            let display_name =
                unique_initial_display_name(&account.device_profiles, &req.raw_hostname, peer_name);
            tracing::info!(
                username = %username,
                peer_name = %peer_name,
                raw_hostname = %req.raw_hostname.trim(),
                initial_display_name = %display_name,
                existing_peers = ?existing_peers,
                "设备 bootstrap 命中新建档案分支，已初始化设备档案"
            );
            account.device_profiles.insert(
                peer_name.to_string(),
                DeviceProfile {
                    peer_name: peer_name.to_string(),
                    display_name,
                    note: String::new(),
                    direct_only: false,
                    ssh_user: ssh_user.to_string(),
                    ssh_public_key: ssh_public_key.to_string(),
                    default_shell: default_shell.to_string(),
                    arch: arch.to_string(),
                    os_version: os_version.to_string(),
                    client_version: client_version.to_string(),
                    updated_at: now_unix(),
                },
            );
        }
        account.device_profiles.clone()
    };
    state.persist().await?;

    Ok(Json(TailscaleBootstrapResponse {
        control_url: state.config.headscale_control_url.clone(),
        pre_auth_key,
        expires_at,
        profiles,
    }))
}

async fn get_device_profiles(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<DeviceProfilesResponse>, ApiError> {
    let (username, _) = state.authenticate(&headers).await?;
    let guard = state.state.read().await;
    let account = guard
        .accounts
        .get(&username)
        .ok_or_else(|| ApiError::unauthorized("账号不存在"))?;
    Ok(Json(DeviceProfilesResponse {
        profiles: account.device_profiles.clone(),
    }))
}

async fn update_device_profile(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(peer_name): Path<String>,
    Json(req): Json<DeviceProfileUpdateRequest>,
) -> Result<Json<DeviceProfilesResponse>, ApiError> {
    let (username, _) = state.authenticate(&headers).await?;
    let peer_name = peer_name.trim();
    if !is_valid_rfc1123_label(peer_name) {
        return Err(ApiError::bad_request("无效的设备节点标识"));
    }

    let display_name = req.display_name.trim();
    let name_len = display_name.chars().count();
    if name_len == 0 || name_len > 64 || display_name.chars().any(char::is_control) {
        return Err(ApiError::bad_request("设备名称不能为空且最多 64 个字符"));
    }
    let note = sanitize_note(&req.note)?;
    let ssh_user = req.ssh_user.trim();
    if ssh_user.chars().count() > 64 || ssh_user.chars().any(char::is_control) {
        return Err(ApiError::bad_request("SSH 用户名最多 64 个字符且不能含控制字符"));
    }

    let profiles = {
        let mut guard = state.state.write().await;
        let account = guard
            .accounts
            .get_mut(&username)
            .ok_or_else(|| ApiError::unauthorized("账号不存在"))?;
        let duplicate = account
            .device_profiles
            .iter()
            .any(|(other_peer, profile)| other_peer != peer_name && profile.display_name == display_name);
        if duplicate {
            return Err(ApiError::conflict("同账号下已存在同名设备，请使用其他名称"));
        }

        let (
            preserved_pubkey,
            preserved_shell,
            preserved_arch,
            preserved_os_ver,
            preserved_client_ver,
        ) = account
            .device_profiles
            .get(peer_name)
            .map(|p| {
                (
                    p.ssh_public_key.clone(),
                    p.default_shell.clone(),
                    p.arch.clone(),
                    p.os_version.clone(),
                    p.client_version.clone(),
                )
            })
            .unwrap_or_default();
        account.device_profiles.insert(
            peer_name.to_string(),
            DeviceProfile {
                peer_name: peer_name.to_string(),
                display_name: display_name.to_string(),
                note,
                direct_only: req.direct_only,
                ssh_user: ssh_user.to_string(),
                ssh_public_key: preserved_pubkey,
                default_shell: preserved_shell,
                arch: preserved_arch,
                os_version: preserved_os_ver,
                client_version: preserved_client_ver,
                updated_at: now_unix(),
            },
        );
        account.device_profiles.clone()
    };
    state.persist().await?;

    Ok(Json(DeviceProfilesResponse { profiles }))
}

async fn delete_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(peer_name): Path<String>,
) -> Result<Json<DeviceProfilesResponse>, ApiError> {
    let (username, _) = state.authenticate(&headers).await?;
    let peer_name = peer_name.trim();
    if !is_valid_rfc1123_label(peer_name) {
        return Err(ApiError::bad_request("无效的设备节点标识"));
    }

    let (hs_user_id, hs_user_name) = {
        let guard = state.state.read().await;
        let account = guard
            .accounts
            .get(&username)
            .ok_or_else(|| ApiError::unauthorized("账号不存在"))?;
        (
            account.hs_user_id,
            account
                .hs_user_name
                .clone()
                .unwrap_or_else(|| derive_hs_user_name(&username)),
        )
    };

    let deleted_in_hs = if let Some(uid) = hs_user_id {
        state
            .headscale
            .delete_offline_peer_nodes(uid, &hs_user_name, peer_name)
            .await?
    } else {
        0
    };

    let (removed_profile, profiles) = {
        let mut guard = state.state.write().await;
        let account = guard
            .accounts
            .get_mut(&username)
            .ok_or_else(|| ApiError::unauthorized("账号不存在"))?;
        let removed = account.device_profiles.remove(peer_name).is_some();
        (removed, account.device_profiles.clone())
    };

    if deleted_in_hs == 0 && !removed_profile {
        return Err(ApiError::not_found("未找到指定的离线设备记录"));
    }
    state.persist().await?;

    Ok(Json(DeviceProfilesResponse { profiles }))
}

fn validate_upstream_update_manifest(manifest: &UpdateManifest) -> Result<(), ApiError> {
    let ver = manifest.version.trim();
    if starbridge_protocol::parse_semver_triple(ver).is_none()
        || ver != manifest.version
        || ver.contains('/')
        || ver.contains('\\')
        || ver.contains("..")
    {
        return Err(ApiError::bad_gateway("上游更新清单版本号格式非法"));
    }
    for asset in manifest.platforms.values() {
        let fname = asset.filename.trim();
        let valid_sha =
            asset.sha256.len() == 64 && asset.sha256.bytes().all(|b| b.is_ascii_hexdigit());
        if fname.is_empty()
            || fname != asset.filename
            || fname.contains('/')
            || fname.contains('\\')
            || fname.contains("..")
            || !valid_sha
        {
            return Err(ApiError::bad_gateway(
                "上游更新清单包含非法文件名或缺失有效的 SHA-256 校验值",
            ));
        }
    }
    Ok(())
}

async fn prune_old_update_caches(update_cache_root: &std::path::Path, keep_version: &str) {
    let Ok(mut entries) = tokio::fs::read_dir(update_cache_root).await else {
        return;
    };
    while let Ok(Some(entry)) = entries.next_entry().await {
        if entry.file_name().to_string_lossy() != keep_version {
            let _ = tokio::fs::remove_dir_all(entry.path()).await;
        }
    }
}

fn sha256_hex_bytes(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect::<String>()
}

async fn fetch_cached_update_manifest(state: &AppState) -> Result<UpdateManifest, ApiError> {
    let now = now_unix();
    if let Some(cached) = state.update_cache.read().await.as_ref() {
        if now.saturating_sub(cached.fetched_at) < UPDATE_MANIFEST_CACHE_TTL_SECS {
            return Ok(cached.manifest.clone());
        }
    }
    let resp = state
        .update_http
        .get(state.update_manifest_url.as_str())
        .send()
        .await
        .map_err(|err| ApiError::bad_gateway(format!("拉取上游更新清单失败: {err}")))?;
    if !resp.status().is_success() {
        return Err(ApiError::bad_gateway(format!(
            "上游更新清单返回异常状态: {}",
            resp.status()
        )));
    }
    let manifest: UpdateManifest = resp
        .json()
        .await
        .map_err(|err| ApiError::bad_gateway(format!("解析上游更新清单失败: {err}")))?;
    validate_upstream_update_manifest(&manifest)?;
    *state.update_cache.write().await = Some(CachedUpdateManifest {
        manifest: manifest.clone(),
        fetched_at: now,
    });
    Ok(manifest)
}

async fn get_latest_update_manifest(
    State(state): State<AppState>,
) -> Result<Json<UpdateManifest>, ApiError> {
    let mut manifest = fetch_cached_update_manifest(&state).await?;
    // 将各平台下载地址改写为服务端中转路径，客户端自动拼接当前 server_url 即可走海外服务器加速下载。
    for asset in manifest.platforms.values_mut() {
        asset.url = format!("/api/v1/updates/download/{}", asset.filename);
    }
    Ok(Json(manifest))
}

async fn download_update_asset(
    State(state): State<AppState>,
    Path(filename): Path<String>,
) -> Result<Response, ApiError> {
    let filename = filename.trim();
    if filename.is_empty()
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains("..")
    {
        return Err(ApiError::bad_request("无效的更新包文件名"));
    }
    let manifest = fetch_cached_update_manifest(&state).await?;
    let asset = manifest
        .platforms
        .values()
        .find(|a| a.filename == filename)
        .cloned()
        .ok_or_else(|| ApiError::not_found("未找到对应的更新包"))?;

    let cache_dir = state
        .config
        .data_dir
        .join("update-cache")
        .join(&manifest.version);
    let cache_path = cache_dir.join(&asset.filename);

    let cached_hit = if cache_path.is_file() {
        match tokio::fs::read(&cache_path).await {
            Ok(data) if sha256_hex_bytes(&data).eq_ignore_ascii_case(&asset.sha256) => Some(data),
            _ => {
                // 磁盘缓存与最新清单 SHA-256 不一致（如同版本号重新发布）时自动失效重拉。
                let _ = tokio::fs::remove_file(&cache_path).await;
                None
            }
        }
    } else {
        None
    };

    let bytes = if let Some(data) = cached_hit {
        data
    } else {
        let _guard = state.update_download_lock.lock().await;
        let locked_hit = if cache_path.is_file() {
            match tokio::fs::read(&cache_path).await {
                Ok(data) if sha256_hex_bytes(&data).eq_ignore_ascii_case(&asset.sha256) => {
                    Some(data)
                }
                _ => {
                    let _ = tokio::fs::remove_file(&cache_path).await;
                    None
                }
            }
        } else {
            None
        };
        if let Some(data) = locked_hit {
            data
        } else {
            let resp = state
                .update_http
                .get(&asset.url)
                .send()
                .await
                .map_err(|err| ApiError::bad_gateway(format!("从上游拉取更新包失败: {err}")))?;
            if !resp.status().is_success() {
                return Err(ApiError::bad_gateway(format!(
                    "上游更新包返回异常状态: {}",
                    resp.status()
                )));
            }
            let downloaded = resp
                .bytes()
                .await
                .map_err(|err| ApiError::bad_gateway(format!("读取上游更新包失败: {err}")))?;
            let actual_sha = sha256_hex_bytes(&downloaded);
            if !actual_sha.eq_ignore_ascii_case(&asset.sha256) {
                return Err(ApiError::bad_gateway(
                    "上游更新包 SHA-256 校验失败，已拒绝缓存",
                ));
            }
            let update_cache_root = state.config.data_dir.join("update-cache");
            tokio::fs::create_dir_all(&cache_dir)
                .await
                .map_err(ApiError::internal)?;
            let tmp_path = cache_dir.join(format!("{}.downloading", asset.filename));
            tokio::fs::write(&tmp_path, &downloaded)
                .await
                .map_err(ApiError::internal)?;
            tokio::fs::rename(&tmp_path, &cache_path)
                .await
                .map_err(ApiError::internal)?;
            prune_old_update_caches(&update_cache_root, &manifest.version).await;
            downloaded.to_vec()
        }
    };

    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        bytes,
    )
        .into_response())
}

pub fn app(state: AppState) -> Router {
    Router::new()
        .route("/api/health", get(health))
        .route("/api/v1/auth/register", post(register))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/tailscale/bootstrap", post(tailscale_bootstrap))
        .route("/api/v1/devices/profiles", get(get_device_profiles))
        .route("/api/v1/devices/profiles/{peer_name}", put(update_device_profile))
        .route("/api/v1/devices/{peer_name}", delete(delete_device))
        .route("/api/v1/updates/latest.json", get(get_latest_update_manifest))
        .route("/api/v1/updates/download/{filename}", get(download_update_asset))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::Query;

    #[derive(Clone, Default)]
    struct MockHeadscale {
        inner: Arc<Mutex<MockHeadscaleInner>>,
    }

    #[derive(Default)]
    struct MockHeadscaleInner {
        next_user_id: u64,
        next_key_id: u64,
        string_user_id_mode: bool,
        users: Vec<(u64, String)>,
        nodes: Vec<MockNode>,
        issued_keys: Vec<(u64, String)>,
    }

    #[derive(Clone)]
    struct MockNode {
        id: u64,
        user_id: u64,
        user_name: String,
        name: String,
        given_name: String,
        online: bool,
    }

    impl MockHeadscale {
        async fn spawn(expected_api_key: &'static str, string_user_id_mode: bool) -> (Self, String) {
            let mock = Self::default();
            {
                let mut inner = mock.inner.lock().await;
                inner.next_user_id = 10;
                inner.string_user_id_mode = string_user_id_mode;
            }
            let state = mock.clone();
            let router = Router::new()
                .route(
                    "/api/v1/user",
                    get({
                        let state = state.clone();
                        move |headers: HeaderMap, Query(q): Query<HashMap<String, String>>| {
                            let state = state.clone();
                            async move {
                                if headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok())
                                    != Some(&format!("Bearer {expected_api_key}"))
                                {
                                    return StatusCode::UNAUTHORIZED.into_response();
                                }
                                let inner = state.inner.lock().await;
                                let filter_name = q.get("name").cloned();
                                let users: Vec<serde_json::Value> = inner
                                    .users
                                    .iter()
                                    .filter(|(_, name)| {
                                        filter_name.as_deref().is_none_or(|f| f == name)
                                    })
                                    .map(|(id, name)| {
                                        if inner.string_user_id_mode {
                                            serde_json::json!({ "id": id.to_string(), "name": name })
                                        } else {
                                            serde_json::json!({ "id": id, "name": name })
                                        }
                                    })
                                    .collect();
                                Json(serde_json::json!({ "users": users })).into_response()
                            }
                        }
                    })
                    .post({
                        let state = state.clone();
                        move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                            let state = state.clone();
                            async move {
                                if headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok())
                                    != Some(&format!("Bearer {expected_api_key}"))
                                {
                                    return StatusCode::UNAUTHORIZED.into_response();
                                }
                                let name = body["name"].as_str().unwrap_or_default().to_string();
                                assert!(is_valid_rfc1123_label(&name), "Headscale user must be RFC 1123: {name}");
                                let mut inner = state.inner.lock().await;
                                inner.next_user_id += 1;
                                let id = inner.next_user_id;
                                inner.users.push((id, name.clone()));
                                let user_json = if inner.string_user_id_mode {
                                    serde_json::json!({ "id": id.to_string(), "name": name })
                                } else {
                                    serde_json::json!({ "id": id, "name": name })
                                };
                                Json(serde_json::json!({ "user": user_json })).into_response()
                            }
                        }
                    }),
                )
                .route(
                    "/api/v1/preauthkey",
                    post({
                        let state = state.clone();
                        move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                            let state = state.clone();
                            async move {
                                if headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok())
                                    != Some(&format!("Bearer {expected_api_key}"))
                                {
                                    return StatusCode::UNAUTHORIZED.into_response();
                                }
                                // Enforce Headscale v0.23+ strict uint64 number requirement for `"user"`!
                                let Some(uid) = body.get("user").and_then(serde_json::Value::as_u64) else {
                                    return (
                                        StatusCode::BAD_REQUEST,
                                        Json(serde_json::json!({"message": "user must be uint64 number"})),
                                    )
                                        .into_response();
                                };
                                assert_eq!(body["reusable"].as_bool(), Some(false));
                                assert_eq!(body["ephemeral"].as_bool(), Some(false));
                                assert!(body["expiration"].as_str().unwrap_or_default().ends_with('Z'));

                                let mut inner = state.inner.lock().await;
                                inner.next_key_id += 1;
                                let key = format!("tskey-preauth-{uid}-{}", inner.next_key_id);
                                inner.issued_keys.push((uid, key.clone()));
                                Json(serde_json::json!({
                                    "preAuthKey": {
                                        "id": inner.next_key_id.to_string(),
                                        "key": key
                                    }
                                }))
                                .into_response()
                            }
                        }
                    }),
                )
                .route(
                    "/api/v1/node",
                    get({
                        let state = state.clone();
                        move |headers: HeaderMap| {
                            let state = state.clone();
                            async move {
                                if headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok())
                                    != Some(&format!("Bearer {expected_api_key}"))
                                {
                                    return StatusCode::UNAUTHORIZED.into_response();
                                }
                                let inner = state.inner.lock().await;
                                let nodes: Vec<serde_json::Value> = inner
                                    .nodes
                                    .iter()
                                    .map(|n| {
                                        serde_json::json!({
                                            "id": n.id.to_string(),
                                            "name": n.name,
                                            "givenName": n.given_name,
                                            "online": n.online,
                                            "user": {
                                                "id": n.user_id.to_string(),
                                                "name": n.user_name,
                                            }
                                        })
                                    })
                                    .collect();
                                Json(serde_json::json!({ "nodes": nodes })).into_response()
                            }
                        }
                    }),
                )
                .route(
                    "/api/v1/node/{id}",
                    delete({
                        let state = state.clone();
                        move |headers: HeaderMap, Path(id): Path<u64>| {
                            let state = state.clone();
                            async move {
                                if headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok())
                                    != Some(&format!("Bearer {expected_api_key}"))
                                {
                                    return StatusCode::UNAUTHORIZED.into_response();
                                }
                                let mut inner = state.inner.lock().await;
                                let before = inner.nodes.len();
                                inner.nodes.retain(|n| n.id != id);
                                if inner.nodes.len() == before {
                                    StatusCode::NOT_FOUND.into_response()
                                } else {
                                    Json(serde_json::json!({})).into_response()
                                }
                            }
                        }
                    }),
                );

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move {
                axum::serve(listener, router).await.unwrap();
            });
            (mock, url)
        }
    }

    async fn spawn_starbridge(config: ServerConfig) -> String {
        let state = AppState::load(config).await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(listener, app(state)).await.unwrap();
        });
        url
    }

    #[tokio::test]
    async fn registration_switch_blocks_when_disabled() {
        let temp = std::env::temp_dir().join(format!("starbridge-srv-reg-{}", uuid::Uuid::new_v4()));
        let (_, hs_url) = MockHeadscale::spawn("hs-secret", true).await;
        let sb_url = spawn_starbridge(ServerConfig {
            data_dir: temp.clone(),
            headscale_api_url: hs_url,
            headscale_control_url: "https://hs.example.com".into(),
            headscale_api_key: "hs-secret".into(),
            allow_registration: false,
        })
        .await;

        let client = reqwest::Client::new();
        let health: HealthResponse = client
            .get(format!("{sb_url}/api/health"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(health.status, "ok");
        assert!(!health.allow_registration);

        let resp = client
            .post(format!("{sb_url}/api/v1/auth/register"))
            .json(&AuthRequest {
                username: "alice".into(),
                password: "password123".into(),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let _ = tokio::fs::remove_dir_all(temp).await;
    }

    #[tokio::test]
    async fn full_lifecycle_cjk_username_bootstrap_rename_and_offline_node_cleanup() {
        let temp = std::env::temp_dir().join(format!("starbridge-srv-full-{}", uuid::Uuid::new_v4()));
        let (mock_hs, hs_url) = MockHeadscale::spawn("hs-secret", true).await;
        let config = ServerConfig {
            data_dir: temp.clone(),
            headscale_api_url: hs_url,
            headscale_control_url: "https://control.example.com".into(),
            headscale_api_key: "hs-secret".into(),
            allow_registration: true,
        };
        let sb_url = spawn_starbridge(config.clone()).await;
        let client = reqwest::Client::new();

        // 1. Register Chinese username & another account for isolation testing.
        let auth_zh: AuthResponse = client
            .post(format!("{sb_url}/api/v1/auth/register"))
            .json(&AuthRequest {
                username: "侠客喵".into(),
                password: "strong-password".into(),
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(auth_zh.username, "侠客喵");

        let auth_other: AuthResponse = client
            .post(format!("{sb_url}/api/v1/auth/register"))
            .json(&AuthRequest {
                username: "bob".into(),
                password: "strong-password".into(),
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();

        // 2. Bootstrap first device with pre-auth key; verify Headscale user mapping & uint64 user id.
        let boot1: TailscaleBootstrapResponse = client
            .post(format!("{sb_url}/api/v1/tailscale/bootstrap"))
            .bearer_auth(&auth_zh.access_token)
            .json(&TailscaleBootstrapRequest {
                peer_name: "win-9c4e12".into(),
                raw_hostname: "Zack的MacBook".into(),
                ssh_user: "zack".into(),
                ssh_public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIWinTestKey".into(),
                default_shell: "powershell".into(),
                arch: "x86_64".into(),
                os_version: "Windows 11".into(),
                client_version: "0.3.3".into(),
                request_pre_auth_key: true,
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(boot1.control_url, "https://control.example.com");
        assert!(boot1.pre_auth_key.as_deref().unwrap().starts_with("tskey-preauth-"));
        assert!(boot1.expires_at.is_some());
        assert_eq!(boot1.profiles["win-9c4e12"].display_name, "Zack的MacBook");

        // 3. Second device with identical raw_hostname gets `-2` suffix automatically; request_pre_auth_key=false skips key creation.
        let boot2: TailscaleBootstrapResponse = client
            .post(format!("{sb_url}/api/v1/tailscale/bootstrap"))
            .bearer_auth(&auth_zh.access_token)
            .json(&TailscaleBootstrapRequest {
                peer_name: "mac-3a7f08".into(),
                raw_hostname: "Zack的MacBook".into(),
                ssh_user: "zack".into(),
                ssh_public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMacTestKey".into(),
                default_shell: "zsh".into(),
                arch: "aarch64".into(),
                os_version: "macOS 27".into(),
                client_version: "0.3.3".into(),
                request_pre_auth_key: false,
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(boot2.pre_auth_key.is_none());
        assert_eq!(boot2.profiles["mac-3a7f08"].display_name, "Zack的MacBook-2");
        assert_eq!(mock_hs.inner.lock().await.issued_keys.len(), 1);

        // 4. Rename uniqueness validation: colliding with `Zack的MacBook` returns 409 Conflict.
        let conflict = client
            .put(format!("{sb_url}/api/v1/devices/profiles/mac-3a7f08"))
            .bearer_auth(&auth_zh.access_token)
            .json(&DeviceProfileUpdateRequest {
                display_name: "Zack的MacBook".into(),
                note: String::new(),
                direct_only: true,
                ssh_user: "zack".into(),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(conflict.status(), StatusCode::CONFLICT);

        // Valid rename + note + direct_only succeeds.
        let updated: DeviceProfilesResponse = client
            .put(format!("{sb_url}/api/v1/devices/profiles/mac-3a7f08"))
            .bearer_auth(&auth_zh.access_token)
            .json(&DeviceProfileUpdateRequest {
                display_name: "公司内网机".into(),
                note: "RTX 4090 / 仅内网直连".into(),
                direct_only: true,
                ssh_user: "admin".into(),
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(updated.profiles["mac-3a7f08"].display_name, "公司内网机");
        assert_eq!(updated.profiles["mac-3a7f08"].note, "RTX 4090 / 仅内网直连");
        assert!(updated.profiles["mac-3a7f08"].direct_only);
        assert_eq!(
            updated.profiles["mac-3a7f08"].ssh_public_key,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMacTestKey"
        );
        assert_eq!(updated.profiles["mac-3a7f08"].default_shell, "zsh");
        assert_eq!(updated.profiles["mac-3a7f08"].arch, "aarch64");
        assert_eq!(updated.profiles["mac-3a7f08"].os_version, "macOS 27");
        assert_eq!(updated.profiles["mac-3a7f08"].client_version, "0.3.3");

        // 5. Seed Headscale nodes: one online node, one offline node for `侠客喵`, and a same-named offline node owned by `bob`.
        let _ = client
            .post(format!("{sb_url}/api/v1/tailscale/bootstrap"))
            .bearer_auth(&auth_other.access_token)
            .json(&TailscaleBootstrapRequest {
                peer_name: "mac-3a7f08".into(),
                raw_hostname: "BobMac".into(),
                ssh_user: "bob".into(),
                ssh_public_key: String::new(),
                default_shell: String::new(),
                arch: String::new(),
                os_version: String::new(),
                client_version: String::new(),
                request_pre_auth_key: false,
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        {
            let mut hs = mock_hs.inner.lock().await;
            let (zh_uid, zh_uname) = hs.users[0].clone();
            let (bob_uid, bob_uname) = hs.users[1].clone();
            hs.nodes.push(MockNode {
                id: 101,
                user_id: zh_uid,
                user_name: zh_uname.clone(),
                name: "win-9c4e12".into(),
                given_name: "win-9c4e12".into(),
                online: true,
            });
            hs.nodes.push(MockNode {
                id: 102,
                user_id: zh_uid,
                user_name: zh_uname,
                name: "mac-3a7f08".into(),
                given_name: "mac-3a7f08".into(),
                online: false,
            });
            hs.nodes.push(MockNode {
                id: 202,
                user_id: bob_uid,
                user_name: bob_uname,
                name: "mac-3a7f08".into(),
                given_name: "mac-3a7f08".into(),
                online: false,
            });
        }

        // Deleting an ONLINE node is rejected with 409 Conflict.
        let del_online = client
            .delete(format!("{sb_url}/api/v1/devices/win-9c4e12"))
            .bearer_auth(&auth_zh.access_token)
            .send()
            .await
            .unwrap();
        assert_eq!(del_online.status(), StatusCode::CONFLICT);

        // Deleting an OFFLINE node removes node 102 in Headscale and profile `mac-3a7f08`, leaving bob's node 202 untouched!
        let after_del: DeviceProfilesResponse = client
            .delete(format!("{sb_url}/api/v1/devices/mac-3a7f08"))
            .bearer_auth(&auth_zh.access_token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!after_del.profiles.contains_key("mac-3a7f08"));
        assert!(after_del.profiles.contains_key("win-9c4e12"));
        {
            let hs = mock_hs.inner.lock().await;
            let remaining_ids: Vec<u64> = hs.nodes.iter().map(|n| n.id).collect();
            assert_eq!(remaining_ids, vec![101, 202]);
        }

        // 6. State survives reload from `server-state.json` + login + logout revokes token.
        let reloaded_url = spawn_starbridge(config).await;
        let relogin: AuthResponse = client
            .post(format!("{reloaded_url}/api/v1/auth/login"))
            .json(&AuthRequest {
                username: "侠客喵".into(),
                password: "strong-password".into(),
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();

        let fetched: DeviceProfilesResponse = client
            .get(format!("{reloaded_url}/api/v1/devices/profiles"))
            .bearer_auth(&relogin.access_token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(fetched.profiles.len(), 1);
        assert_eq!(fetched.profiles["win-9c4e12"].display_name, "Zack的MacBook");

        let logged_out: AuthLogoutResponse = client
            .post(format!("{reloaded_url}/api/v1/auth/logout"))
            .bearer_auth(&relogin.access_token)
            .json(&AuthLogoutRequest {})
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(logged_out.ok);

        let after_logout = client
            .get(format!("{reloaded_url}/api/v1/devices/profiles"))
            .bearer_auth(&relogin.access_token)
            .send()
            .await
            .unwrap();
        assert_eq!(after_logout.status(), StatusCode::UNAUTHORIZED);

        let _ = tokio::fs::remove_dir_all(temp).await;
    }

    #[tokio::test]
    async fn update_proxy_caches_manifest_and_validates_downloads() {
        let payload = b"fake-starbridge-release-zip-bytes".to_vec();
        let payload_sha = {
            use sha2::{Digest, Sha256};
            Sha256::digest(&payload)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_base = format!("http://{}", upstream_listener.local_addr().unwrap());
        let manifest = UpdateManifest {
            version: "0.3.5".into(),
            published_at: "2026-12-26T00:00:00Z".into(),
            notes: "auto-update test".into(),
            platforms: HashMap::from([(
                "windows-x86_64".into(),
                starbridge_protocol::UpdateAsset {
                    filename: "StarBridge-client-0.3.5-windows-x86_64.zip".into(),
                    sha256: payload_sha,
                    size: payload.len() as u64,
                    url: format!("{upstream_base}/gh/StarBridge-client-0.3.5-windows-x86_64.zip"),
                },
            )]),
        };
        let payload_clone = payload.clone();
        let upstream_router = Router::new()
            .route(
                "/latest.json",
                get({
                    let manifest = manifest.clone();
                    move || {
                        let manifest = manifest.clone();
                        async move { Json(manifest) }
                    }
                }),
            )
            .route(
                "/gh/StarBridge-client-0.3.5-windows-x86_64.zip",
                get(move || {
                    let data = payload_clone.clone();
                    async move { data }
                }),
            );
        tokio::spawn(async move {
            axum::serve(upstream_listener, upstream_router).await.unwrap();
        });

        let temp = std::env::temp_dir().join(format!("starbridge-srv-upd-{}", uuid::Uuid::new_v4()));
        let state = AppState::load(ServerConfig {
            data_dir: temp.clone(),
            headscale_api_url: "http://127.0.0.1:1".into(),
            headscale_control_url: "https://hs.example.com".into(),
            headscale_api_key: String::new(),
            allow_registration: false,
        })
        .await
        .unwrap()
        .with_update_manifest_url(format!("{upstream_base}/latest.json"));
        let srv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_base = format!("http://{}", srv_listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(srv_listener, app(state)).await.unwrap();
        });

        let http = reqwest::Client::new();
        let proxied: UpdateManifest = http
            .get(format!("{srv_base}/api/v1/updates/latest.json"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(proxied.version, "0.3.5");
        assert_eq!(
            proxied.platforms["windows-x86_64"].url,
            "/api/v1/updates/download/StarBridge-client-0.3.5-windows-x86_64.zip"
        );

        let downloaded = http
            .get(format!("{srv_base}{}", proxied.platforms["windows-x86_64"].url))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(downloaded.as_ref(), payload.as_slice());
        assert!(temp
            .join("update-cache/0.3.5/StarBridge-client-0.3.5-windows-x86_64.zip")
            .is_file());

        // 非白名单文件名应返回 404
        let unknown = http
            .get(format!("{srv_base}/api/v1/updates/download/not-in-manifest.zip"))
            .send()
            .await
            .unwrap();
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

        let _ = tokio::fs::remove_dir_all(temp).await;
    }

    #[tokio::test]
    async fn unjoined_same_hostname_bootstrap_does_not_overwrite_existing_active_device_pubkey() {
        let temp = std::env::temp_dir().join(format!("starbridge-srv-dup-{}", uuid::Uuid::new_v4()));
        let (mock_hs, hs_url) = MockHeadscale::spawn("hs-secret", true).await;
        let sb_url = spawn_starbridge(ServerConfig {
            data_dir: temp.clone(),
            headscale_api_url: hs_url,
            headscale_control_url: "https://control.example.com".into(),
            headscale_api_key: "hs-secret".into(),
            allow_registration: true,
        })
        .await;
        let client = reqwest::Client::new();

        let auth: AuthResponse = client
            .post(format!("{sb_url}/api/v1/auth/register"))
            .json(&AuthRequest {
                username: "zack".into(),
                password: "strong-password".into(),
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();

        let key_a = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFirstOnlineMacKey";
        let key_b = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISecondNewMacKey";

        client
            .post(format!("{sb_url}/api/v1/tailscale/bootstrap"))
            .bearer_auth(&auth.access_token)
            .json(&TailscaleBootstrapRequest {
                peer_name: "macbook-pro".into(),
                raw_hostname: "MacBook-Pro".into(),
                ssh_user: "starbridge".into(),
                ssh_public_key: key_a.into(),
                default_shell: "zsh".into(),
                arch: "aarch64".into(),
                os_version: "macOS 15.2".into(),
                client_version: "0.3.5".into(),
                request_pre_auth_key: true,
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        {
            let mut hs = mock_hs.inner.lock().await;
            let (uid, uname) = hs.users[0].clone();
            hs.nodes.push(MockNode {
                id: 301,
                user_id: uid,
                user_name: uname,
                name: "macbook-pro".into(),
                given_name: "macbook-pro".into(),
                online: true,
            });
        }

        let boot_second: TailscaleBootstrapResponse = client
            .post(format!("{sb_url}/api/v1/tailscale/bootstrap"))
            .bearer_auth(&auth.access_token)
            .json(&TailscaleBootstrapRequest {
                peer_name: "macbook-pro".into(),
                raw_hostname: "MacBook-Pro".into(),
                ssh_user: "starbridge".into(),
                ssh_public_key: key_b.into(),
                default_shell: "zsh".into(),
                arch: "x86_64".into(),
                os_version: "macOS 13.6".into(),
                client_version: "0.3.5".into(),
                request_pre_auth_key: true,
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();

        assert_eq!(boot_second.profiles["macbook-pro"].ssh_public_key, key_a);
        assert_eq!(boot_second.profiles["macbook-pro"].arch, "aarch64");
        let _ = tokio::fs::remove_dir_all(temp).await;
    }

    #[tokio::test]
    async fn update_proxy_rejects_path_traversal_version_and_empty_sha256() {
        let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_base = format!("http://{}", upstream_listener.local_addr().unwrap());
        let bad_manifest = UpdateManifest {
            version: "../escaped".into(),
            published_at: "2026-12-26T00:00:00Z".into(),
            notes: String::new(),
            platforms: HashMap::from([(
                "windows-x86_64".into(),
                starbridge_protocol::UpdateAsset {
                    filename: "StarBridge-client.zip".into(),
                    sha256: String::new(),
                    size: 4,
                    url: format!("{upstream_base}/gh/StarBridge-client.zip"),
                },
            )]),
        };
        let upstream_router = Router::new()
            .route(
                "/latest.json",
                get({
                    let m = bad_manifest.clone();
                    move || {
                        let m = m.clone();
                        async move { Json(m) }
                    }
                }),
            )
            .route("/gh/StarBridge-client.zip", get(|| async { b"evil".to_vec() }));
        tokio::spawn(async move {
            axum::serve(upstream_listener, upstream_router).await.unwrap();
        });

        let temp = std::env::temp_dir().join(format!("starbridge-srv-badupd-{}", uuid::Uuid::new_v4()));
        let state = AppState::load(ServerConfig {
            data_dir: temp.clone(),
            headscale_api_url: "http://127.0.0.1:1".into(),
            headscale_control_url: "https://hs.example.com".into(),
            headscale_api_key: String::new(),
            allow_registration: false,
        })
        .await
        .unwrap()
        .with_update_manifest_url(format!("{upstream_base}/latest.json"));
        let srv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_base = format!("http://{}", srv_listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(srv_listener, app(state)).await.unwrap();
        });

        let resp = reqwest::Client::new()
            .get(format!("{srv_base}/api/v1/updates/latest.json"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        let _ = tokio::fs::remove_dir_all(temp).await;
    }
}
