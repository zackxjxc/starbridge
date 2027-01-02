use account::{
    DeleteDeviceForm, LoginForm, OpenSshForm, ProbeForm, RegisterForm, UpdateProfileForm,
    build_single_device_ssh_command, ensure_system_ssh_available, launch_system_ssh_terminal,
    normalize_server_url,
};
use axum::{
    Json, Router,
    extract::State,
    http::{StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use starbridge_protocol::{
    AuthLogoutRequest, AuthRequest, AuthResponse, DeviceProfile, DeviceProfileUpdateRequest,
    DeviceProfilesResponse, ErrorResponse, HealthResponse, TailscaleBootstrapRequest,
    TailscaleBootstrapResponse,
};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Mutex, Notify, RwLock};

pub mod account;
pub mod data_directory;
#[cfg(feature = "desktop")]
pub mod desktop;
pub mod identity;
pub mod logging;
pub mod mcp;
pub mod process;
pub mod secure_store;
pub mod sshd;
pub mod tailscale;
pub mod updater;

const CLIENT_HTML: &str = include_str!("../../client-ui/index.html");
const CLIENT_JS: &str = include_str!("../../client-ui/app.js");
const CLIENT_I18N: &str = include_str!("../../client-ui/i18n.js");
const CLIENT_CSS: &str = include_str!("../../client-ui/style.css");

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct ClientConfig {
    pub server_url: String,
    pub last_username: String,
    /// macOS 是否已自动弹过一次“创建本机签名证书”提示窗（整个软件生命周期仅自动弹一次）。
    pub macos_sign_prompted: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SelfDeviceView {
    pub peer_name: String,
    pub display_name: String,
    pub note: String,
    pub direct_only: bool,
    pub ssh_user: String,
    pub os: String,
    pub os_version: String,
    pub client_version: String,
    pub online: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PeerDeviceView {
    pub peer_name: String,
    pub display_name: String,
    pub note: String,
    pub os: String,
    pub os_version: String,
    pub client_version: String,
    pub online: bool,
    pub active_session: bool,
    pub connection_mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u32>,
    pub direct_only: bool,
    pub ssh_user: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ClientSnapshot {
    pub version: String,
    pub logged_in: bool,
    pub server_url: String,
    pub allow_registration: Option<bool>,
    pub username: Option<String>,
    pub last_username: String,
    pub network_state: String,
    pub last_error: Option<String>,
    pub tun_fake_ip_detected: bool,
    pub self_device: SelfDeviceView,
    pub peers: Vec<PeerDeviceView>,
    #[serde(default)]
    pub inbound_active_sessions: usize,
    #[serde(default)]
    pub macos_local_sign_needed: bool,
    #[serde(default)]
    pub macos_local_sign_prompted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update: Option<updater::UpdateStatusView>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct McpConfigPayload {
    pub mcp_binary: String,
    pub json: String,
}

const SELF_OFFLINE_HEAL_THRESHOLD_SECS: u64 = 60;
const SELF_STARTING_HEAL_THRESHOLD_SECS: u64 = 90;
const SELF_OFFLINE_HEAL_COOLDOWN_SECS: u64 = 300;
const SLEEP_JUMP_RESET_SECS: u64 = 20;

/// 监控 `tailscaled` 是否陷入“进程在跑但长期连不上控制面（Self.Online == false）”或长期卡在 Starting 的假死状态。
#[derive(Clone, Debug, Default)]
struct ControlPlaneWatchdog {
    offline_since: Option<u64>,
    starting_since: Option<u64>,
    last_tick_at: u64,
    last_heal_at: u64,
}

impl ControlPlaneWatchdog {
    #[cfg(test)]
    fn evaluate(&mut self, now: u64, backend_running: bool, self_online: bool) -> bool {
        let state = if backend_running { "Running" } else { "Stopped" };
        self.evaluate_with_state_inner(now, state, self_online, false)
    }

    fn evaluate_with_state(&mut self, now: u64, backend_state: &str, self_online: bool) -> bool {
        self.evaluate_with_state_inner(now, backend_state, self_online, true)
    }

    fn evaluate_with_state_inner(
        &mut self,
        now: u64,
        backend_state: &str,
        self_online: bool,
        detect_sleep_jump: bool,
    ) -> bool {
        // 检测到系统合盖休眠后刚唤醒（相邻两次 tick 挂钟跳变超过 20 秒），重置失联计时给足正常重连窗口。
        if detect_sleep_jump
            && self.last_tick_at > 0
            && now.saturating_sub(self.last_tick_at) > SLEEP_JUMP_RESET_SECS
        {
            self.offline_since = None;
            self.starting_since = None;
        }
        self.last_tick_at = now;

        let in_cooldown = self.last_heal_at > 0
            && now.saturating_sub(self.last_heal_at) < SELF_OFFLINE_HEAL_COOLDOWN_SECS;

        if backend_state == "Starting" {
            self.offline_since = None;
            let since = *self.starting_since.get_or_insert(now);
            return now.saturating_sub(since) >= SELF_STARTING_HEAL_THRESHOLD_SECS && !in_cooldown;
        }
        self.starting_since = None;

        if backend_state != "Running" || self_online {
            self.offline_since = None;
            return false;
        }
        let since = *self.offline_since.get_or_insert(now);
        if now.saturating_sub(since) < SELF_OFFLINE_HEAL_THRESHOLD_SECS {
            return false;
        }
        !in_cooldown
    }

    fn mark_healed(&mut self, now: u64) {
        self.offline_since = None;
        self.starting_since = None;
        self.last_heal_at = now;
    }

    fn reset(&mut self) {
        self.offline_since = None;
        self.starting_since = None;
        self.last_tick_at = 0;
    }
}

struct AppInner {
    config: ClientConfig,
    identity: identity::LocalIdentity,
    session: Option<secure_store::SavedSession>,
    allow_registration: Option<bool>,
    profiles: HashMap<String, DeviceProfile>,
    ping_probes: HashMap<String, tailscale::PeerPingProbe>,
    probing_peers: HashSet<String>,
    live_status: Option<tailscale::ParsedTailscaleStatus>,
    network_state: String,
    last_error: Option<String>,
    control_url: String,
    tun_fake_ip_detected: bool,
    bootstrapped_peers: HashSet<String>,
    client_pubkey: String,
    prepared_update: Option<updater::PreparedUpdate>,
    update_status: updater::UpdateStatusView,
    control_watchdog: ControlPlaneWatchdog,
    /// 首次观察到 tailscaled 处于 `NoState` 的时间（秒），用于给其自动重连留出缓冲，避免误触发 `tailscale up`。
    nostate_since: Option<u64>,
    /// 用户是否选择了“连接停止后自动重启升级”。
    restart_when_idle: bool,
    /// 连续观测到无活跃连接的起始时间戳（秒），用于 5 秒防抖。
    idle_since_unix: Option<u64>,
    /// 本机是否已安装并信任 macOS 本地签名证书（非 macOS 恒为 true）。
    macos_local_sign_installed: bool,
}

/// 进程启动后的“快速轮询窗口”，窗口内未组网完成时每秒检查一次状态。
const FAST_POLL_WINDOW: Duration = Duration::from_secs(45);
/// `NoState` 缓冲秒数：tailscaled 带着已保存登录态启动时会自行重连，期间不应重新 `up`。
const NOSTATE_GRACE_SECS: u64 = 12;
/// 空闲自动重启防抖秒数：连续 5 秒无活跃连接才触发重启，避免连续远程命令间隙误断。
const IDLE_RESTART_DEBOUNCE_SECS: u64 = 5;

/// 纯状态推进函数：计算“等待空闲自动重启”的防抖计时与是否触发重启。
fn evaluate_idle_restart(
    scheduled: bool,
    has_active: bool,
    idle_since: Option<u64>,
    now: u64,
    debounce_secs: u64,
) -> (Option<u64>, bool) {
    if !scheduled || has_active {
        return (None, false);
    }
    let since = idle_since.unwrap_or(now);
    let ready = now.saturating_sub(since) >= debounce_secs;
    (Some(since), ready)
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
struct TailscaleStateOwner {
    server_url: String,
    username: String,
}

const TAILSCALE_OWNER_FILE: &str = "owner.json";

/// 本机节点名与 `tailscaled` 自报信息同步决策（严格互斥，避免 `set --hostname` 与 `adopt_assigned_peer_name` 互相覆盖引发死循环）。
#[derive(Debug, Eq, PartialEq)]
enum SelfPeerSyncAction {
    None,
    AdoptAssigned(String),
    SyncHostname(String),
}

fn decide_self_peer_sync(
    local_peer: &str,
    self_peer_name: &str,
    self_host_name: &str,
) -> SelfPeerSyncAction {
    if !self_peer_name.is_empty()
        && self_peer_name != local_peer
        && !identity::is_placeholder_peer_name(self_peer_name)
    {
        return SelfPeerSyncAction::AdoptAssigned(self_peer_name.to_string());
    }
    let host_matches_peer = identity::sanitize_dns_label(self_host_name)
        .as_deref()
        .is_some_and(|label| label.eq_ignore_ascii_case(local_peer));
    if !self_host_name.trim().is_empty()
        && !host_matches_peer
        && !identity::is_placeholder_peer_name(local_peer)
    {
        return SelfPeerSyncAction::SyncHostname(local_peer.to_string());
    }
    SelfPeerSyncAction::None
}

#[derive(Clone)]
pub struct ClientApp {
    pub root: PathBuf,
    explicit_data_dir: Option<PathBuf>,
    http: reqwest::Client,
    inner: Arc<RwLock<AppInner>>,
    supervisor: Arc<Mutex<tailscale::TailscaleSupervisor>>,
    sshd: Arc<Mutex<Option<sshd::EmbeddedSshd>>>,
    update_apply_lock: Arc<Mutex<()>>,
    wakeup: Arc<Notify>,
    update_wakeup: Arc<Notify>,
    shutting_down: Arc<AtomicBool>,
    tasks_started: Arc<AtomicBool>,
    started_at_unix: u64,
    exit_hook: Arc<std::sync::Mutex<Option<Arc<dyn Fn() + Send + Sync>>>>,
}

#[derive(Debug)]
pub struct ClientError {
    pub status: StatusCode,
    pub message: String,
}

impl ClientError {
    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: msg.into(),
        }
    }
    pub fn unauthorized(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: msg.into(),
        }
    }
    pub fn conflict(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: msg.into(),
        }
    }
    pub fn network(err: impl std::fmt::Display) -> Self {
        Self {
            status: StatusCode::BAD_GATEWAY,
            message: format!("无法连接服务器: {err}"),
        }
    }
    pub fn internal(err: impl std::fmt::Display) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: err.to_string(),
        }
    }
}

impl IntoResponse for ClientError {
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

/// 判断 IP 是否属于代理软件 TUN Fake-IP 常用段 `198.18.0.0/15`（RFC 2544）。
pub fn is_fake_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets[0] == 198 && (octets[1] & 0xfe) == 18
        }
        std::net::IpAddr::V6(_) => false,
    }
}

fn extract_host_and_port(raw_url: &str) -> Option<(String, u16)> {
    let parsed = reqwest::Url::parse(raw_url.trim()).ok()?;
    let host = parsed.host_str()?.trim().to_string();
    if host.is_empty()
        || host.eq_ignore_ascii_case("localhost")
        || host.parse::<std::net::IpAddr>().is_ok()
    {
        return None;
    }
    let port = parsed.port_or_known_default().unwrap_or(443);
    Some((host, port))
}

/// 轻量非阻塞检测服务器域名是否被本机代理软件 TUN (Fake-IP) 劫持。
pub async fn detect_tun_fake_ip(urls: &[&str]) -> bool {
    let mut checked = HashSet::new();
    for raw in urls {
        let Some((host, port)) = extract_host_and_port(raw) else {
            continue;
        };
        if !checked.insert(host.clone()) {
            continue;
        }
        if let Ok(Ok(addrs)) =
            tokio::time::timeout(Duration::from_secs(2), tokio::net::lookup_host((host.as_str(), port)))
                .await
        {
            for addr in addrs {
                if is_fake_ip(addr.ip()) {
                    tracing::warn!(%host, ip = %addr.ip(), "检测到代理软件 TUN (Fake-IP) 劫持了服务器域名");
                    return true;
                }
            }
        }
    }
    false
}

fn apply_deleted_device_state(
    inner: &mut AppInner,
    peer_name: &str,
    updated_profiles: HashMap<String, DeviceProfile>,
) {
    inner.profiles = updated_profiles;
    // 同步剔除 tailscaled 内存缓存中的已删节点，避免收到 Headscale 删除推送前短暂回退显示裸节点名。
    if let Some(live) = inner.live_status.as_mut() {
        live.peers.retain(|p| p.peer_name != peer_name);
    }
    inner.ping_probes.remove(peer_name);
    inner.probing_peers.remove(peer_name);
    inner.bootstrapped_peers.remove(peer_name);
}

impl ClientApp {
    pub async fn load(root: PathBuf) -> anyhow::Result<Self> {
        Self::load_with_explicit_dir(root, None).await
    }

    pub async fn load_with_explicit_dir(
        root: PathBuf,
        explicit_data_dir: Option<PathBuf>,
    ) -> anyhow::Result<Self> {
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
        let (_, client_pubkey) = sshd::load_or_create_client_key(&root).await?;
        let session = secure_store::load_session(&root).await.unwrap_or(None);
        let ts_dir = root.join("tailscale");
        if let Some(saved) = &session {
            if config.server_url.is_empty() {
                config.server_url = saved.server_url.clone();
            }
            if config.last_username.is_empty() {
                config.last_username = saved.username.clone();
            }
            if let Ok(owner_bytes) = tokio::fs::read(ts_dir.join(TAILSCALE_OWNER_FILE)).await {
                if let Ok(owner) = serde_json::from_slice::<TailscaleStateOwner>(&owner_bytes) {
                    if owner.server_url != saved.server_url || owner.username != saved.username {
                        let _ = tokio::fs::remove_dir_all(&ts_dir).await;
                    }
                }
            }
        } else if ts_dir.exists() {
            // 会话不存在或已过期时同步清除残留的旧 tailscaled.state，防止下次登录其他账号发生虚拟网串号。
            let _ = tokio::fs::remove_dir_all(&ts_dir).await;
        }
        let profiles = if session.is_some() {
            tailscale::read_cached_profiles(&root).await.unwrap_or_default()
        } else {
            let _ = tokio::fs::remove_file(root.join(tailscale::DEVICE_PROFILES_JSON_FILE)).await;
            HashMap::new()
        };
        // 客户端重启后清空上次残留的测速缓存，不展示过期旧延迟。
        let ping_probes = HashMap::new();
        let _ = tailscale::write_ping_probes(&root, &ping_probes).await;
        let network_state = if session.is_some() {
            "connecting".to_string()
        } else {
            "offline".to_string()
        };

        let job = Arc::new(process::ProcessJob::new()?);
        let supervisor = tailscale::TailscaleSupervisor::new(root.clone(), job);
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(12))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let macos_local_sign_installed = tokio::task::spawn_blocking(updater::has_macos_local_signing_cert)
            .await
            .unwrap_or(true);

        Ok(Self {
            root,
            explicit_data_dir,
            http,
            inner: Arc::new(RwLock::new(AppInner {
                config,
                identity: local_id,
                session,
                allow_registration: None,
                profiles,
                ping_probes,
                probing_peers: HashSet::new(),
                live_status: None,
                network_state,
                last_error: None,
                control_url: String::new(),
                tun_fake_ip_detected: false,
                bootstrapped_peers: HashSet::new(),
                client_pubkey,
                prepared_update: None,
                update_status: updater::UpdateStatusView::idle(),
                control_watchdog: ControlPlaneWatchdog::default(),
                nostate_since: None,
                restart_when_idle: false,
                idle_since_unix: None,
                macos_local_sign_installed,
            })),
            supervisor: Arc::new(Mutex::new(supervisor)),
            sshd: Arc::new(Mutex::new(None)),
            update_apply_lock: Arc::new(Mutex::new(())),
            wakeup: Arc::new(Notify::new()),
            update_wakeup: Arc::new(Notify::new()),
            shutting_down: Arc::new(AtomicBool::new(false)),
            tasks_started: Arc::new(AtomicBool::new(false)),
            started_at_unix: starbridge_protocol::now_unix(),
            exit_hook: Arc::new(std::sync::Mutex::new(None)),
        })
    }

    /// 供桌面壳注册进程退出回调，用于后台“连接停止后自动重启升级”拉起新版后优雅退出旧进程。
    pub fn set_exit_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        if let Ok(mut guard) = self.exit_hook.lock() {
            *guard = Some(hook);
        }
    }

    fn trigger_exit_hook(&self) {
        let hook = self.exit_hook.lock().ok().and_then(|g| g.clone());
        if let Some(cb) = hook {
            cb();
        }
    }

    pub async fn inbound_active_sessions(&self) -> usize {
        self.sshd
            .lock()
            .await
            .as_ref()
            .map_or(0, |s| s.active_sessions_count())
    }

    pub async fn has_active_connections(&self) -> bool {
        !mcp::list_active_session_peers(&self.root).is_empty()
            || self.inbound_active_sessions().await > 0
    }

    pub fn start_background_tasks(&self) {
        if self.tasks_started.swap(true, Ordering::AcqRel) {
            return;
        }

        let sshd_app = self.clone();
        tokio::spawn(async move {
            sshd_app.ensure_embedded_sshd().await;
        });

        let updater_app = self.clone();
        tokio::spawn(async move {
            updater_app.background_update_loop().await;
        });

        let idle_restart_app = self.clone();
        tokio::spawn(async move {
            idle_restart_app.background_idle_restart_loop().await;
        });

        let watchdog_app = self.clone();
        tokio::spawn(async move {
            let mut tick_count = 0u64;
            let started = std::time::Instant::now();
            loop {
                if watchdog_app.shutting_down.load(Ordering::Acquire) {
                    break;
                }
                watchdog_app.watchdog_step(tick_count).await;
                tick_count = tick_count.wrapping_add(1);
                // 启动初期尚未组网完成时加快轮询，尽快反映真实状态；稳定后恢复 4 秒一次。
                let interval = {
                    let guard = watchdog_app.inner.read().await;
                    if guard.session.is_some()
                        && guard.network_state != "connected"
                        && started.elapsed() < FAST_POLL_WINDOW
                    {
                        Duration::from_secs(1)
                    } else {
                        Duration::from_secs(4)
                    }
                };
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    _ = watchdog_app.wakeup.notified() => {}
                }
            }
        });
    }

    async fn is_active_session_token(&self, token: &str) -> bool {
        self.inner
            .read()
            .await
            .session
            .as_ref()
            .is_some_and(|s| s.access_token == token)
    }

    async fn watchdog_step(&self, tick_count: u64) {
        self.ensure_embedded_sshd().await;

        let (session, peer_name, already_bootstrapped, control_url) = {
            let guard = self.inner.read().await;
            (
                guard.session.clone(),
                guard.identity.peer_name.clone(),
                guard.bootstrapped_peers.contains(&guard.identity.peer_name),
                guard.control_url.clone(),
            )
        };

        let Some(session) = session else {
            self.supervisor.lock().await.stop().await;
            let mut guard = self.inner.write().await;
            guard.control_watchdog.reset();
            return;
        };

        // 服务器注册/DNS 检测与拉起 tailscaled 互不依赖，并行执行以缩短启动耗时。
        let prepare_fut = async {
            if tick_count % 20 == 0 {
                let detected =
                    detect_tun_fake_ip(&[session.server_url.as_str(), control_url.as_str()]).await;
                self.inner.write().await.tun_fake_ip_detected = detected;
            }
            // Ensure initial DeviceProfile registration & periodic profile refresh from server.
            if !already_bootstrapped {
                let _ = self.call_bootstrap(&session, &peer_name, false).await;
            } else if tick_count % 4 == 0 {
                let _ = self.refresh_profiles_from_server(&session).await;
            }
        };
        let runtime_fut = async {
            let mut sup = self.supervisor.lock().await;
            if !self.is_active_session_token(&session.access_token).await {
                return Err(anyhow::anyhow!("会话已切换或已退出"));
            }
            sup.ensure_running(&peer_name).await
        };
        let (_, runtime) = tokio::join!(prepare_fut, runtime_fut);
        if !self.is_active_session_token(&session.access_token).await {
            return;
        }
        let runtime = match runtime {
            Ok(rt) => rt,
            Err(err) => {
                let mut guard = self.inner.write().await;
                if guard.session.is_some() {
                    guard.network_state = "reconnecting".into();
                    guard.last_error = Some(err.to_string());
                }
                return;
            }
        };

        let tailscale_bin = PathBuf::from(&runtime.tailscale_bin);
        let mut status =
            match tailscale::query_tailscale_status(&tailscale_bin, &runtime.socket_path).await {
                Ok(s) => s,
                Err(err) => {
                    let mut guard = self.inner.write().await;
                    if guard.session.is_some() {
                        guard.network_state = "reconnecting".into();
                        guard.last_error = Some(err.to_string());
                    }
                    return;
                }
            };

        // Sync Headscale-assigned DNS label (e.g. `macbook-pro-1`) if updated,
        // and clean up any temporary unjoined placeholder profile to avoid ghost offline entries.
        let mut active_peer_name = peer_name;
        if let Some(self_node) = &status.self_node {
            let dns_first = self_node
                .dns_name
                .trim()
                .trim_end_matches('.')
                .split('.')
                .next()
                .unwrap_or("")
                .trim();
            if !dns_first.is_empty() && !dns_first.eq_ignore_ascii_case(&active_peer_name) {
                tracing::warn!(
                    local_peer = %active_peer_name,
                    dns_name = %self_node.dns_name,
                    host_name = %self_node.host_name,
                    "检测到 Self.DNSName 与本地 identity.peer_name 不一致"
                );
            }
            match decide_self_peer_sync(
                &active_peer_name,
                &self_node.peer_name,
                &self_node.host_name,
            ) {
                SelfPeerSyncAction::AdoptAssigned(assigned) => {
                    let old_peer = active_peer_name.clone();
                    let old_is_real_peer = status.peers.iter().any(|p| p.peer_name == old_peer);
                    active_peer_name = assigned;
                    self.adopt_assigned_peer_name(
                        &session,
                        &old_peer,
                        &active_peer_name,
                        old_is_real_peer,
                    )
                    .await;
                }
                SelfPeerSyncAction::SyncHostname(target_host) => {
                    tracing::warn!(
                        local_peer = %target_host,
                        current_host_name = %self_node.host_name,
                        "检测到 tailscaled HostName 与本地 peer_name 不一致，正在通过 set --hostname 同步"
                    );
                    if let Err(err) = tailscale::run_tailscale_set_hostname(
                        &tailscale_bin,
                        &runtime.socket_path,
                        &target_host,
                    )
                    .await
                    {
                        tracing::warn!(%err, local_peer = %target_host, "同步 tailscaled hostname 失败");
                    }
                }
                SelfPeerSyncAction::None => {}
            }
        }

        // `NoState` 多见于 tailscaled 带着已保存登录态刚启动、正在自行重连；先给缓冲期，避免打断重连。
        let in_nostate_grace = {
            let now = starbridge_protocol::now_unix();
            let mut guard = self.inner.write().await;
            if status.backend_state == "NoState" {
                let since = *guard.nostate_since.get_or_insert(now);
                now.saturating_sub(since) < NOSTATE_GRACE_SECS
            } else {
                guard.nostate_since = None;
                false
            }
        };

        // Only request a one-time Pre-Auth Key on first login or when BackendState == NeedsLogin / NoState.
        if !in_nostate_grace
            && matches!(status.backend_state.as_str(), "NeedsLogin" | "NoState" | "Stopped")
        {
            {
                let mut guard = self.inner.write().await;
                if guard.session.is_some() {
                    guard.network_state = "connecting".into();
                }
            }
            match self.call_bootstrap(&session, &active_peer_name, true).await {
                Ok(boot) => {
                    if let Some(pre_auth_key) = boot.pre_auth_key {
                        if !boot.control_url.trim().is_empty() {
                            if let Err(err) = tailscale::run_tailscale_up(
                                &tailscale_bin,
                                &runtime.socket_path,
                                &boot.control_url,
                                &pre_auth_key,
                                &active_peer_name,
                            )
                            .await
                            {
                                let mut guard = self.inner.write().await;
                                guard.network_state = "reconnecting".into();
                                guard.last_error = Some(err.to_string());
                                return;
                            }
                            if let Ok(refreshed) = tailscale::query_tailscale_status(
                                &tailscale_bin,
                                &runtime.socket_path,
                            )
                            .await
                            {
                                status = refreshed;
                                if let Some(self_node) = &status.self_node {
                                    if !self_node.peer_name.is_empty()
                                        && self_node.peer_name != active_peer_name
                                        && !identity::is_placeholder_peer_name(&self_node.peer_name)
                                    {
                                        let old_peer = active_peer_name.clone();
                                        let old_is_real_peer = status
                                            .peers
                                            .iter()
                                            .any(|p| p.peer_name == old_peer);
                                        active_peer_name = self_node.peer_name.clone();
                                        self.adopt_assigned_peer_name(
                                            &session,
                                            &old_peer,
                                            &active_peer_name,
                                            old_is_real_peer,
                                        )
                                        .await;
                                    }
                                }
                            }
                        }
                    }
                }
                Err(err) => {
                    if err.status != StatusCode::UNAUTHORIZED {
                        let mut guard = self.inner.write().await;
                        guard.network_state = "reconnecting".into();
                        guard.last_error = Some(err.message);
                    }
                    return;
                }
            }
        }

        let backend_state_str = status.backend_state.clone();
        let backend_running = backend_state_str == "Running";
        let self_online = status
            .self_node
            .as_ref()
            .is_some_and(|n| n.online);
        let has_online_peer = status.peers.iter().any(|p| p.online);
        let now = starbridge_protocol::now_unix();
        let (should_check_heal, current_control_url) = {
            let mut guard = self.inner.write().await;
            if guard.session.is_none() {
                return;
            }
            for peer in &status.peers {
                if !peer.online {
                    // 设备离线后清除旧探测缓存，避免下次上线短暂残留过期状态。
                    guard.ping_probes.remove(&peer.peer_name);
                }
            }
            if backend_running && (self_online || has_online_peer) {
                guard.network_state = "connected".into();
                guard.last_error = None;
            } else if backend_running && now.saturating_sub(self.started_at_unix) < 60 {
                // 启动初期已连上本地 tailscaled、正在与控制服务器握手，属于正常组网中。
                guard.network_state = "connecting".into();
            } else if backend_running {
                guard.network_state = "reconnecting".into();
            } else {
                guard.network_state = "connecting".into();
            }
            guard.live_status = Some(status);
            let heal = guard
                .control_watchdog
                .evaluate_with_state(now, &backend_state_str, self_online);
            (heal, guard.control_url.clone())
        };

        if should_check_heal {
            // 若当前有活跃出站/入站 SSH 会话则暂缓重启，避免打断正在执行的远程任务。
            if self.has_active_connections().await {
                tracing::debug!("检测到 tailscaled 控制面失联，但存在活跃 SSH 会话，暂缓自动自愈重启");
                return;
            }
            // 先确认账号控制面与真实 Headscale 控制面本身可达，避免 Headscale 维护期间误杀活跃点对点直连。
            let server_health_ok = self
                .http
                .get(format!("{}/api/health", session.server_url))
                .timeout(Duration::from_secs(5))
                .send()
                .await
                .is_ok_and(|r| r.status().is_success());
            let control_health_ok = if current_control_url.trim().is_empty() {
                true
            } else {
                let probe_url = format!("{}/health", current_control_url.trim_end_matches('/'));
                self.http
                    .get(&probe_url)
                    .timeout(Duration::from_secs(5))
                    .send()
                    .await
                    .is_ok_and(|r| !r.status().is_server_error())
            };
            if server_health_ok
                && control_health_ok
                && self.is_active_session_token(&session.access_token).await
            {
                tracing::warn!(
                    peer = %active_peer_name,
                    "检测到 tailscaled 持续连不上控制面（Self.Online=false），但控制面健康接口正常，正在自动重启 tailscaled 自愈"
                );
                {
                    let mut sup = self.supervisor.lock().await;
                    sup.stop().await;
                    if self.is_active_session_token(&session.access_token).await {
                        let _ = sup.ensure_running(&active_peer_name).await;
                    }
                }
                {
                    let mut guard = self.inner.write().await;
                    if guard.session.as_ref().is_some_and(|s| s.access_token == session.access_token) {
                        guard.control_watchdog.mark_healed(starbridge_protocol::now_unix());
                        guard.network_state = "reconnecting".into();
                    }
                }
                self.wakeup.notify_one();
            }
        }
    }

    async fn adopt_assigned_peer_name(
        &self,
        session: &secure_store::SavedSession,
        old_peer: &str,
        assigned_peer: &str,
        old_is_real_peer: bool,
    ) {
        let new_id = identity::LocalIdentity {
            peer_name: assigned_peer.to_string(),
        };
        let _ = identity::save_identity(&self.root, &new_id).await;
        self.inner.write().await.identity = new_id;
        let _ = self
            .supervisor
            .lock()
            .await
            .ensure_running(assigned_peer)
            .await;
        let _ = self.call_bootstrap(session, assigned_peer, false).await;

        // 若旧节点名并非同账号下其他真实节点，说明只是入网前临时创建的占位 profile，顺手清理避免出现离线幽灵设备。
        if !old_is_real_peer && !old_peer.is_empty() && old_peer != assigned_peer {
            if let Ok(resp) = self
                .http
                .delete(format!("{}/api/v1/devices/{old_peer}", session.server_url))
                .bearer_auth(&session.access_token)
                .send()
                .await
            {
                if let Ok(updated) = Self::parse_api_response::<DeviceProfilesResponse>(resp).await {
                    let _ = tailscale::write_cached_profiles(&self.root, &updated.profiles).await;
                    self.inner.write().await.profiles = updated.profiles;
                }
            }
        }
    }

    async fn save_config(&self, config: &ClientConfig) -> anyhow::Result<()> {
        let bytes = serde_json::to_vec_pretty(config)?;
        secure_store::write_private(&self.root.join("config.json"), &bytes).await
    }

    async fn parse_api_response<T: serde::de::DeserializeOwned>(
        resp: reqwest::Response,
    ) -> Result<T, ClientError> {
        let status = resp.status();
        if !status.is_success() {
            let msg = resp
                .json::<ErrorResponse>()
                .await
                .map(|e| e.error)
                .unwrap_or_else(|_| format!("服务器返回错误状态 {status}"));
            return Err(ClientError {
                status,
                message: msg,
            });
        }
        resp.json::<T>().await.map_err(ClientError::network)
    }

    async fn collect_authorized_keys(&self) -> HashSet<String> {
        let guard = self.inner.read().await;
        let mut keys = HashSet::new();
        if let Some(norm) = sshd::normalize_openssh_pubkey(&guard.client_pubkey) {
            keys.insert(norm);
        }
        for prof in guard.profiles.values() {
            if let Some(norm) = sshd::normalize_openssh_pubkey(&prof.ssh_public_key) {
                keys.insert(norm);
            }
        }
        keys
    }

    async fn sync_sshd_authorized_keys(&self) {
        let keys = self.collect_authorized_keys().await;
        if let Some(server) = self.sshd.lock().await.as_ref() {
            server.update_authorized_keys(keys).await;
        }
    }

    async fn ensure_embedded_sshd(&self) {
        let mut guard = self.sshd.lock().await;
        if guard.is_some() {
            return;
        }
        let keys = self.collect_authorized_keys().await;
        let addr: SocketAddr = format!("127.0.0.1:{}", starbridge_protocol::EMBEDDED_SSH_PORT)
            .parse()
            .expect("valid embedded sshd loopback addr");
        match sshd::EmbeddedSshd::start(&self.root, addr, keys).await {
            Ok(server) => {
                *guard = Some(server);
            }
            Err(err) => {
                tracing::warn!(%addr, %err, "启动内置 SSHD 失败（可能已有另一实例占用该端口）");
            }
        }
    }

    async fn call_bootstrap(
        &self,
        session: &secure_store::SavedSession,
        peer_name: &str,
        request_pre_auth_key: bool,
    ) -> Result<TailscaleBootstrapResponse, ClientError> {
        let client_pubkey = {
            let existing = self.inner.read().await.client_pubkey.clone();
            if !existing.is_empty() {
                existing
            } else if let Ok((_, pk)) = sshd::load_or_create_client_key(&self.root).await {
                let mut guard = self.inner.write().await;
                if guard.session.as_ref().is_some_and(|s| s.access_token == session.access_token) {
                    guard.client_pubkey = pk.clone();
                }
                pk
            } else {
                String::new()
            }
        };
        let req = TailscaleBootstrapRequest {
            peer_name: peer_name.to_string(),
            raw_hostname: identity::raw_hostname(),
            ssh_user: starbridge_protocol::EMBEDDED_SSH_USER.to_string(),
            ssh_public_key: client_pubkey,
            default_shell: identity::current_default_shell(),
            arch: identity::current_arch(),
            os_version: identity::current_os_version(),
            client_version: env!("CARGO_PKG_VERSION").to_string(),
            request_pre_auth_key,
        };
        let resp = self
            .http
            .post(format!("{}/api/v1/tailscale/bootstrap", session.server_url))
            .bearer_auth(&session.access_token)
            .json(&req)
            .send()
            .await
            .map_err(ClientError::network)?;
        if resp.status() == StatusCode::UNAUTHORIZED {
            self.force_clear_invalid_session("登录凭证已过期，请重新登录").await;
            return Err(ClientError::unauthorized("登录凭证已过期，请重新登录"));
        }
        let boot: TailscaleBootstrapResponse = Self::parse_api_response(resp).await?;
        if !self.is_active_session_token(&session.access_token).await {
            return Ok(boot);
        }
        let detected_fake_ip =
            detect_tun_fake_ip(&[session.server_url.as_str(), boot.control_url.as_str()]).await;
        let still_active = {
            let mut guard = self.inner.write().await;
            if guard.session.as_ref().is_some_and(|s| s.access_token == session.access_token) {
                guard.profiles = boot.profiles.clone();
                guard.control_url = boot.control_url.clone();
                guard.tun_fake_ip_detected = detected_fake_ip;
                guard.bootstrapped_peers.insert(peer_name.to_string());
                true
            } else {
                false
            }
        };
        if still_active {
            let _ = tailscale::write_cached_profiles(&self.root, &boot.profiles).await;
            self.sync_sshd_authorized_keys().await;
        }
        Ok(boot)
    }

    async fn refresh_profiles_from_server(
        &self,
        session: &secure_store::SavedSession,
    ) -> Result<(), ClientError> {
        let resp = self
            .http
            .get(format!("{}/api/v1/devices/profiles", session.server_url))
            .bearer_auth(&session.access_token)
            .send()
            .await
            .map_err(ClientError::network)?;
        if resp.status() == StatusCode::UNAUTHORIZED {
            if self.is_active_session_token(&session.access_token).await {
                self.force_clear_invalid_session("登录凭证已过期，请重新登录").await;
            }
            return Err(ClientError::unauthorized("登录凭证已过期，请重新登录"));
        }
        let data: DeviceProfilesResponse = Self::parse_api_response(resp).await?;
        let still_active = {
            let mut guard = self.inner.write().await;
            if guard.session.as_ref().is_some_and(|s| s.access_token == session.access_token) {
                guard.profiles = data.profiles.clone();
                true
            } else {
                false
            }
        };
        if still_active {
            let _ = tailscale::write_cached_profiles(&self.root, &data.profiles).await;
            self.sync_sshd_authorized_keys().await;
        }
        Ok(())
    }

    async fn force_clear_invalid_session(&self, message: &str) {
        self.supervisor.lock().await.logout_and_cleanup().await;
        if let Some(server) = self.sshd.lock().await.as_ref() {
            server.update_authorized_keys(HashSet::new()).await;
        }
        let mut guard = self.inner.write().await;
        guard.session = None;
        guard.profiles.clear();
        guard.live_status = None;
        guard.bootstrapped_peers.clear();
        guard.network_state = "offline".into();
        guard.control_url.clear();
        guard.tun_fake_ip_detected = false;
        guard.last_error = Some(message.to_string());
    }

    pub async fn snapshot(&self) -> ClientSnapshot {
        let guard = self.inner.read().await;
        let self_peer = guard
            .live_status
            .as_ref()
            .and_then(|s| s.self_node.as_ref())
            .map(|n| n.peer_name.clone())
            .unwrap_or_else(|| guard.identity.peer_name.clone());
        let self_prof = guard.profiles.get(&self_peer);
        let default_ssh_user = identity::current_ssh_user();

        let self_device = SelfDeviceView {
            peer_name: self_peer.clone(),
            display_name: self_prof
                .map(|p| p.display_name.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(identity::raw_hostname),
            note: self_prof.map(|p| p.note.clone()).unwrap_or_default(),
            direct_only: self_prof.is_some_and(|p| p.direct_only),
            ssh_user: self_prof
                .map(|p| p.ssh_user.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| default_ssh_user.clone()),
            os: guard
                .live_status
                .as_ref()
                .and_then(|s| s.self_node.as_ref())
                .map(|n| n.os.clone())
                .unwrap_or_else(|| tailscale::normalize_os_label(std::env::consts::OS)),
            os_version: identity::current_os_version(),
            client_version: env!("CARGO_PKG_VERSION").to_string(),
            online: guard.network_state == "connected",
        };

        let now = starbridge_protocol::now_unix();
        let active_sessions = mcp::list_active_session_peers(&self.root);

        let mut seen = HashSet::new();
        let mut peers = Vec::new();
        if let Some(live) = &guard.live_status {
            for node in &live.peers {
                seen.insert(node.peer_name.clone());
                let prof = guard.profiles.get(&node.peer_name);
                let fresh_probe = guard
                    .ping_probes
                    .get(&node.peer_name)
                    .filter(|p| p.is_fresh(now));
                let is_active = node.online && active_sessions.contains(&node.peer_name);
                let is_probing = node.online && guard.probing_peers.contains(&node.peer_name);

                let connection_mode = if !node.online {
                    "offline".to_string()
                } else if is_active {
                    let resolved = node.resolve_connection_mode(fresh_probe);
                    match resolved {
                        "lan_direct" | "wan_direct" | "relay" => resolved.to_string(),
                        _ => "relay".to_string(),
                    }
                } else if is_probing {
                    "connecting".to_string()
                } else if let Some(probe) = fresh_probe {
                    probe.mode.clone()
                } else {
                    // 超过 2 分钟有效期且无活跃会话时收起待机标签，回归干净绿点。
                    "standby".to_string()
                };

                peers.push(PeerDeviceView {
                    peer_name: node.peer_name.clone(),
                    display_name: prof
                        .map(|p| p.display_name.clone())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| node.peer_name.clone()),
                    note: prof.map(|p| p.note.clone()).unwrap_or_default(),
                    os: node.os.clone(),
                    os_version: prof
                        .map(|p| p.os_version.trim().to_string())
                        .unwrap_or_default(),
                    client_version: prof
                        .map(|p| p.client_version.trim().to_string())
                        .unwrap_or_default(),
                    online: node.online,
                    active_session: is_active,
                    connection_mode,
                    latency_ms: if node.online && !is_probing {
                        fresh_probe.and_then(|p| p.latency_ms)
                    } else {
                        None
                    },
                    direct_only: prof.is_some_and(|p| p.direct_only),
                    ssh_user: prof
                        .map(|p| p.ssh_user.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| default_ssh_user.clone()),
                });
            }
        }

        for (peer_name, prof) in &guard.profiles {
            if peer_name == &self_peer || seen.contains(peer_name) {
                continue;
            }
            peers.push(PeerDeviceView {
                peer_name: peer_name.clone(),
                display_name: if prof.display_name.is_empty() {
                    peer_name.clone()
                } else {
                    prof.display_name.clone()
                },
                note: prof.note.clone(),
                os: "unknown".into(),
                os_version: prof.os_version.trim().to_string(),
                client_version: prof.client_version.trim().to_string(),
                online: false,
                active_session: false,
                connection_mode: "offline".into(),
                latency_ms: None,
                direct_only: prof.direct_only,
                ssh_user: if prof.ssh_user.trim().is_empty() {
                    default_ssh_user.clone()
                } else {
                    prof.ssh_user.trim().to_string()
                },
            });
        }
        peers.sort_by(|a, b| {
            b.online
                .cmp(&a.online)
                .then_with(|| a.display_name.cmp(&b.display_name))
        });

        let inbound_active_sessions = self.inbound_active_sessions().await;
        ClientSnapshot {
            version: env!("CARGO_PKG_VERSION").to_string(),
            logged_in: guard.session.is_some(),
            server_url: guard
                .session
                .as_ref()
                .map(|s| s.server_url.clone())
                .unwrap_or_else(|| guard.config.server_url.clone()),
            allow_registration: guard.allow_registration,
            username: guard.session.as_ref().map(|s| s.username.clone()),
            last_username: guard.config.last_username.clone(),
            network_state: guard.network_state.clone(),
            last_error: guard.last_error.clone(),
            tun_fake_ip_detected: guard.tun_fake_ip_detected,
            self_device,
            peers,
            inbound_active_sessions,
            macos_local_sign_needed: cfg!(target_os = "macos") && !guard.macos_local_sign_installed,
            macos_local_sign_prompted: guard.config.macos_sign_prompted,
            update: if guard.update_status.status == "idle" {
                None
            } else {
                Some(guard.update_status.clone())
            },
        }
    }

    async fn background_update_loop(&self) {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(install_dir) = updater::detect_install_dir(&exe) {
                updater::cleanup_old_update_files(&install_dir);
            }
        }
        let Some(platform_key) = updater::current_platform_key() else {
            return;
        };
        let initial_delay_secs = std::env::var("STARBRIDGE_UPDATE_INITIAL_DELAY_SECS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let check_interval = Duration::from_secs(4 * 3600);
        let mut consecutive_failures: u32 = 0;

        if initial_delay_secs > 0 {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(initial_delay_secs)) => {}
                _ = self.update_wakeup.notified() => {}
            }
        }
        loop {
            if self.shutting_down.load(Ordering::Acquire) {
                return;
            }
            let current_prepared_ver = {
                let guard = self.inner.read().await;
                guard.prepared_update.as_ref().map(|p| p.version.clone())
            };
            let current_ver = current_prepared_ver
                .as_deref()
                .unwrap_or(env!("CARGO_PKG_VERSION"));
            let mut failed_this_round = false;
            if let Ok(exe) = std::env::current_exe() {
                if let Some(install_dir) = updater::detect_install_dir(&exe) {
                    let can_write = updater::can_write_install_dir(&install_dir);
                    let manifest_url = updater::github_manifest_url();
                    let update_http = updater::build_update_http_client();
                    let inner_for_cb = self.inner.clone();
                    match updater::check_and_prepare_update(
                        &update_http,
                        current_ver,
                        platform_key,
                        &manifest_url,
                        &self.root,
                        &install_dir,
                        can_write,
                        |prog| {
                            if let Ok(mut guard) = inner_for_cb.try_write() {
                                if guard.prepared_update.is_none() {
                                    guard.update_status = updater::UpdateStatusView {
                                        status: "downloading".into(),
                                        version: prog.version,
                                        source: prog.source,
                                        needs_elevation: false,
                                        progress: prog.progress,
                                        downloaded_bytes: Some(prog.downloaded_bytes),
                                        total_bytes: prog.total_bytes,
                                        speed_bps: prog.speed_bps,
                                        scheduled_on_idle: false,
                                        error: None,
                                    };
                                }
                            }
                        },
                    )
                    .await
                    {
                        Ok(Some(prepared)) => {
                            consecutive_failures = 0;
                            let view = prepared.to_view();
                            let mut guard = self.inner.write().await;
                            guard.prepared_update = Some(prepared);
                            guard.update_status = view;
                        }
                        Ok(None) => {
                            consecutive_failures = 0;
                            let mut guard = self.inner.write().await;
                            if guard.prepared_update.is_none()
                                && guard.update_status.status == "downloading"
                            {
                                guard.update_status = updater::UpdateStatusView::idle();
                            }
                        }
                        Err(err) => {
                            failed_this_round = true;
                            consecutive_failures = consecutive_failures.saturating_add(1);
                            tracing::warn!(
                                error = %err,
                                consecutive_failures,
                                "后台自动更新检查或下载失败，将按短退避策略重试"
                            );
                            let mut guard = self.inner.write().await;
                            if guard.prepared_update.is_none()
                                && guard.update_status.status == "downloading"
                            {
                                guard.update_status = updater::UpdateStatusView::idle();
                            }
                        }
                    }
                }
            }
            let next_sleep = if failed_this_round {
                match consecutive_failures {
                    1 => Duration::from_secs(60),
                    2 => Duration::from_secs(300),
                    _ => Duration::from_secs(1800),
                }
            } else {
                check_interval
            };
            tokio::select! {
                _ = tokio::time::sleep(next_sleep) => {}
                _ = self.update_wakeup.notified() => {}
            }
        }
    }

    /// 后台监听“连接停止后自动重启升级”排队状态（即使窗口关闭最小化到托盘也会生效）。
    async fn background_idle_restart_loop(&self) {
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            if self.shutting_down.load(Ordering::Acquire) {
                return;
            }
            let scheduled = self.inner.read().await.restart_when_idle;
            if !scheduled {
                continue;
            }
            let has_active = self.has_active_connections().await;
            let now = starbridge_protocol::now_unix();
            let should_trigger = {
                let mut guard = self.inner.write().await;
                let (next_since, ready) = evaluate_idle_restart(
                    guard.restart_when_idle,
                    has_active,
                    guard.idle_since_unix,
                    now,
                    IDLE_RESTART_DEBOUNCE_SECS,
                );
                guard.idle_since_unix = next_since;
                if ready {
                    guard.restart_when_idle = false;
                    guard.update_status.scheduled_on_idle = false;
                    true
                } else {
                    false
                }
            };
            if should_trigger {
                tracing::info!("所有活跃连接已结束满 5 秒，自动执行排队中的升级重启");
                match self.apply_prepared_update().await {
                    Ok(()) => {
                        self.trigger_exit_hook();
                        return;
                    }
                    Err(err) => {
                        tracing::warn!(error = %err.message, "空闲自动重启升级失败");
                        let mut guard = self.inner.write().await;
                        guard.last_error = Some(err.message);
                    }
                }
            }
        }
    }

    /// 预约“所有活跃连接停止后自动重启升级”。
    pub async fn schedule_update_on_idle(&self) -> Result<ClientSnapshot, ClientError> {
        {
            let mut guard = self.inner.write().await;
            if guard.prepared_update.is_none() {
                return Err(ClientError::bad_request("当前没有待应用的更新版本"));
            }
            guard.restart_when_idle = true;
            guard.idle_since_unix = None;
            guard.update_status.scheduled_on_idle = true;
        }
        Ok(self.snapshot().await)
    }

    /// 取消“连接停止后自动重启升级”预约。
    pub async fn cancel_scheduled_update(&self) -> Result<ClientSnapshot, ClientError> {
        {
            let mut guard = self.inner.write().await;
            guard.restart_when_idle = false;
            guard.idle_since_unix = None;
            guard.update_status.scheduled_on_idle = false;
        }
        Ok(self.snapshot().await)
    }

    /// 标记 macOS 本地签名首次提示窗已弹出过（持久化写入 config.json，后续升级/重启不再自动弹）。
    pub async fn dismiss_macos_local_sign_prompt(&self) -> Result<ClientSnapshot, ClientError> {
        let cfg = {
            let mut guard = self.inner.write().await;
            guard.config.macos_sign_prompted = true;
            guard.config.clone()
        };
        let _ = self.save_config(&cfg).await;
        Ok(self.snapshot().await)
    }

    /// 创建并信任 macOS 本地代码签名证书，并立即对当前运行的 `.app` 包执行一次重签。
    pub async fn setup_macos_local_sign(&self) -> Result<ClientSnapshot, ClientError> {
        let cfg = {
            let mut guard = self.inner.write().await;
            guard.config.macos_sign_prompted = true;
            guard.config.clone()
        };
        let _ = self.save_config(&cfg).await;

        let current_exe = std::env::current_exe().map_err(ClientError::internal)?;
        tokio::task::spawn_blocking(move || updater::setup_macos_local_signing_cert(&current_exe))
            .await
            .map_err(ClientError::internal)?
            .map_err(|err| ClientError::bad_request(err.to_string()))?;

        let installed = tokio::task::spawn_blocking(updater::has_macos_local_signing_cert)
            .await
            .unwrap_or(true);
        self.inner.write().await.macos_local_sign_installed = installed;
        Ok(self.snapshot().await)
    }

    /// 用户主动点击顶部升级按钮时触发：
    /// - 无写权限（`needs_elevation`）：弹原生 UAC / macOS 授权框执行文件替换，完成后以普通权限拉起新版；
    /// - 有写权限（`ready_to_restart`）：文件已在后台预替换完成，直接以普通权限拉起新版。
    /// 调用方（桌面壳）随后应优雅退出当前旧进程。
    pub async fn apply_prepared_update(&self) -> Result<(), ClientError> {
        let Ok(_apply_guard) = self.update_apply_lock.try_lock() else {
            return Err(ClientError::bad_request("升级正在执行中，请勿重复点击"));
        };
        let prepared = self
            .inner
            .read()
            .await
            .prepared_update
            .clone()
            .ok_or_else(|| ClientError::bad_request("当前没有待应用的更新版本"))?;
        let current_exe = std::env::current_exe().map_err(ClientError::internal)?;
        tracing::info!(
            pid = std::process::id(),
            current_version = env!("CARGO_PKG_VERSION"),
            target_version = %prepared.version,
            install_dir = %prepared.install_dir.display(),
            needs_elevation = prepared.needs_elevation,
            "开始执行客户端升级重启"
        );

        if prepared.needs_elevation {
            let staging = prepared
                .staging_dir
                .clone()
                .ok_or_else(|| ClientError::internal("缺少待安装的临时更新目录"))?;
            let exe_clone = current_exe.clone();
            let install_clone = prepared.install_dir.clone();
            tokio::task::spawn_blocking(move || {
                updater::run_elevated_apply(&exe_clone, &staging, &install_clone)
            })
            .await
            .map_err(ClientError::internal)?
            .map_err(|err| {
                tracing::warn!(
                    target_version = %prepared.version,
                    error = %err,
                    "管理员提权替换更新文件失败"
                );
                ClientError::bad_request(err.to_string())
            })?;
            tracing::info!(
                target_version = %prepared.version,
                install_dir = %prepared.install_dir.display(),
                "管理员提权替换更新文件完成"
            );
            if let Some(cleanup_dir) = &prepared.cleanup_dir {
                let _ = tokio::fs::remove_dir_all(cleanup_dir).await;
            }
        }

        let exe_for_relaunch = current_exe.clone();
        let install_for_relaunch = prepared.install_dir.clone();
        let relaunch_res = tokio::task::spawn_blocking(move || {
            updater::relaunch_updated_app(&exe_for_relaunch, &install_for_relaunch)
        })
        .await
        .map_err(ClientError::internal)?;
        if let Err(err) = relaunch_res {
            tracing::warn!(
                target_version = %prepared.version,
                install_dir = %prepared.install_dir.display(),
                error = %err,
                "启动新版客户端失败，保持当前旧进程继续运行"
            );
            return Err(ClientError::internal(format!("启动新版客户端失败: {err}")));
        }
        tracing::info!(
            target_version = %prepared.version,
            install_dir = %prepared.install_dir.display(),
            "新版客户端已触发启动，即将优雅退出旧进程"
        );
        Ok(())
    }

    async fn enrich_network_error_with_fake_ip(
        &self,
        url: &str,
        err: reqwest::Error,
    ) -> ClientError {
        let mut base = ClientError::network(err);
        if detect_tun_fake_ip(&[url]).await {
            self.inner.write().await.tun_fake_ip_detected = true;
            base.message.push_str(
                "（检测到本机代理软件 TUN Fake-IP 劫持了该域名，请将其加入代理直连 / fake-ip-filter）",
            );
        }
        base
    }

    pub async fn probe_server(&self, form: ProbeForm) -> Result<HealthResponse, ClientError> {
        let url = normalize_server_url(&form.server_url)
            .map_err(|err| ClientError::bad_request(err.to_string()))?;
        let resp = match self.http.get(format!("{url}/api/health")).send().await {
            Ok(r) => r,
            Err(err) => return Err(self.enrich_network_error_with_fake_ip(&url, err).await),
        };
        let health: HealthResponse = Self::parse_api_response(resp).await?;
        let mut guard = self.inner.write().await;
        guard.tun_fake_ip_detected = false;
        guard.allow_registration = Some(health.allow_registration);
        if guard.session.is_none() {
            guard.config.server_url = url;
            let cfg = guard.config.clone();
            drop(guard);
            let _ = self.save_config(&cfg).await;
        }
        Ok(health)
    }

    pub async fn login(&self, form: LoginForm) -> Result<ClientSnapshot, ClientError> {
        self.authenticate(form.server_url, form.username, form.password, false)
            .await
    }

    pub async fn register(&self, form: RegisterForm) -> Result<ClientSnapshot, ClientError> {
        if !form.confirm_password.is_empty() && form.password != form.confirm_password {
            return Err(ClientError::bad_request("两次输入的密码不一致"));
        }
        self.authenticate(form.server_url, form.username, form.password, true)
            .await
    }

    async fn authenticate(
        &self,
        raw_url: String,
        raw_username: String,
        password: String,
        registering: bool,
    ) -> Result<ClientSnapshot, ClientError> {
        let server_url = normalize_server_url(&raw_url)
            .map_err(|err| ClientError::bad_request(err.to_string()))?;
        let username = raw_username.trim().to_string();
        if username.chars().count() < 2 || password.chars().count() < 6 {
            return Err(ClientError::bad_request("请输入用户名（2~32 字符）和至少 6 位密码"));
        }

        let endpoint = if registering { "register" } else { "login" };
        let resp = match self
            .http
            .post(format!("{server_url}/api/v1/auth/{endpoint}"))
            .json(&AuthRequest {
                username: username.clone(),
                password,
            })
            .send()
            .await
        {
            Ok(r) => r,
            Err(err) => {
                return Err(self.enrich_network_error_with_fake_ip(&server_url, err).await);
            }
        };
        let auth: AuthResponse = Self::parse_api_response(resp).await?;

        let ts_dir = self.root.join("tailscale");
        let owner_path = ts_dir.join(TAILSCALE_OWNER_FILE);
        let new_owner = TailscaleStateOwner {
            server_url: server_url.clone(),
            username: auth.username.clone(),
        };
        let should_wipe_tailscale = match tokio::fs::read(&owner_path).await {
            Ok(bytes) => serde_json::from_slice::<TailscaleStateOwner>(&bytes)
                .map(|old| old != new_owner)
                .unwrap_or(true),
            Err(_) => ts_dir.exists(),
        };
        if should_wipe_tailscale {
            self.supervisor.lock().await.logout_and_cleanup().await;
        }
        let _ = tokio::fs::create_dir_all(&ts_dir).await;
        if let Ok(owner_bytes) = serde_json::to_vec(&new_owner) {
            let _ = secure_store::write_private(&owner_path, &owner_bytes).await;
        }

        let saved = secure_store::SavedSession {
            server_url: server_url.clone(),
            username: auth.username.clone(),
            access_token: auth.access_token,
            expires_at: auth.expires_at,
        };
        secure_store::save_session(&self.root, &saved)
            .await
            .map_err(ClientError::internal)?;

        let peer_name = {
            let mut guard = self.inner.write().await;
            guard.config.server_url = server_url;
            guard.config.last_username = auth.username;
            guard.session = Some(saved.clone());
            guard.network_state = "connecting".into();
            guard.last_error = None;
            guard.bootstrapped_peers.clear();
            let cfg = guard.config.clone();
            let peer = guard.identity.peer_name.clone();
            drop(guard);
            let _ = self.save_config(&cfg).await;
            peer
        };

        let _ = self.call_bootstrap(&saved, &peer_name, false).await;
        self.wakeup.notify_one();
        self.update_wakeup.notify_one();
        Ok(self.snapshot().await)
    }

    pub async fn logout(&self) -> Result<ClientSnapshot, ClientError> {
        let session = self.inner.read().await.session.clone();
        if let Some(saved) = session {
            let _ = tokio::time::timeout(
                Duration::from_secs(3),
                self.http
                    .post(format!("{}/api/v1/auth/logout", saved.server_url))
                    .bearer_auth(&saved.access_token)
                    .json(&AuthLogoutRequest {})
                    .send(),
            )
            .await;
        }
        self.supervisor.lock().await.logout_and_cleanup().await;
        let _ = tokio::fs::remove_file(self.root.join(tailscale::PING_PROBES_JSON_FILE)).await;
        sshd::remove_client_key(&self.root).await;
        if let Some(server) = self.sshd.lock().await.as_ref() {
            server.update_authorized_keys(HashSet::new()).await;
        }
        {
            let mut guard = self.inner.write().await;
            guard.session = None;
            guard.profiles.clear();
            guard.ping_probes.clear();
            guard.probing_peers.clear();
            guard.live_status = None;
            guard.bootstrapped_peers.clear();
            guard.client_pubkey.clear();
            guard.network_state = "offline".into();
            guard.last_error = None;
        }
        Ok(self.snapshot().await)
    }

    pub async fn update_profile(&self, form: UpdateProfileForm) -> Result<ClientSnapshot, ClientError> {
        let session = self
            .inner
            .read()
            .await
            .session
            .clone()
            .ok_or_else(|| ClientError::unauthorized("请先登录账号"))?;
        let peer_name = form.peer_name.trim();
        if peer_name.is_empty() {
            return Err(ClientError::bad_request("缺少设备节点标识"));
        }
        let resp = self
            .http
            .put(format!("{}/api/v1/devices/profiles/{peer_name}", session.server_url))
            .bearer_auth(&session.access_token)
            .json(&DeviceProfileUpdateRequest {
                display_name: form.display_name,
                note: form.note,
                direct_only: form.direct_only,
                ssh_user: form.ssh_user,
            })
            .send()
            .await
            .map_err(ClientError::network)?;
        if resp.status() == StatusCode::UNAUTHORIZED {
            self.force_clear_invalid_session("登录凭证已过期，请重新登录").await;
            return Err(ClientError::unauthorized("登录凭证已过期，请重新登录"));
        }
        let updated: DeviceProfilesResponse = Self::parse_api_response(resp).await?;
        let _ = tailscale::write_cached_profiles(&self.root, &updated.profiles).await;
        self.inner.write().await.profiles = updated.profiles;
        Ok(self.snapshot().await)
    }

    pub async fn delete_offline_device(
        &self,
        form: DeleteDeviceForm,
    ) -> Result<ClientSnapshot, ClientError> {
        let peer_name = form.peer_name.trim().to_string();
        let session = {
            let guard = self.inner.read().await;
            let session = guard
                .session
                .clone()
                .ok_or_else(|| ClientError::unauthorized("请先登录账号"))?;
            let is_self = peer_name == guard.identity.peer_name;
            if is_self {
                return Err(ClientError::bad_request("不能在此移除本机设备"));
            }
            let is_online = guard
                .live_status
                .as_ref()
                .is_some_and(|s| s.peers.iter().any(|p| p.peer_name == peer_name && p.online));
            if is_online {
                return Err(ClientError::conflict("该设备当前在线，仅允许移除离线设备"));
            }
            session
        };

        let resp = self
            .http
            .delete(format!("{}/api/v1/devices/{peer_name}", session.server_url))
            .bearer_auth(&session.access_token)
            .send()
            .await
            .map_err(ClientError::network)?;
        if resp.status() == StatusCode::UNAUTHORIZED {
            self.force_clear_invalid_session("登录凭证已过期，请重新登录").await;
            return Err(ClientError::unauthorized("登录凭证已过期，请重新登录"));
        }
        let updated: DeviceProfilesResponse = Self::parse_api_response(resp).await?;
        let _ = tailscale::write_cached_profiles(&self.root, &updated.profiles).await;
        apply_deleted_device_state(&mut *self.inner.write().await, &peer_name, updated.profiles);
        Ok(self.snapshot().await)
    }

    pub async fn open_ssh(&self, form: OpenSshForm) -> Result<(), ClientError> {
        let display_name = {
            let guard = self.inner.read().await;
            if guard.session.is_none() {
                return Err(ClientError::unauthorized("请先登录账号"));
            }
            let prof = guard.profiles.get(form.peer_name.trim());
            prof.map(|p| p.display_name.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| form.peer_name.trim().to_string())
        };

        let ssh_exe = mcp::locate_system_ssh();
        if let Err(err) = ensure_system_ssh_available(&ssh_exe) {
            tracing::error!(ssh_exe = %ssh_exe.display(), error = %err, "打开 SSH 失败：未检测到系统原生 ssh 客户端");
            return Err(ClientError::bad_request(err.to_string()));
        }
        let mcp_exe = mcp::locate_mcp_binary().map_err(ClientError::internal)?;
        let (key_path, _) = sshd::load_or_create_client_key(&self.root)
            .await
            .map_err(ClientError::internal)?;
        launch_system_ssh_terminal(
            &ssh_exe,
            &mcp_exe,
            self.explicit_data_dir.as_deref(),
            &key_path,
            &display_name,
            form.peer_name.trim(),
        )
        .map_err(|err| {
            tracing::error!(peer = %form.peer_name.trim(), error = %err, "唤起系统 SSH 终端失败");
            ClientError::bad_request(err.to_string())
        })
    }

    /// 生成连接单台远端设备的 SSH 命令行（供单设备行「复制 SSH 命令」按钮使用）。
    pub async fn ssh_command(&self, form: OpenSshForm) -> Result<String, ClientError> {
        if self.inner.read().await.session.is_none() {
            return Err(ClientError::unauthorized("请先登录账号"));
        }
        let mcp_exe = mcp::locate_mcp_binary().map_err(ClientError::internal)?;
        let (key_path, _) = sshd::load_or_create_client_key(&self.root)
            .await
            .map_err(ClientError::internal)?;
        build_single_device_ssh_command(
            &mcp_exe,
            self.explicit_data_dir.as_deref(),
            &key_path,
            form.peer_name.trim(),
        )
        .map_err(|err| ClientError::bad_request(err.to_string()))
    }

    /// 按需并发对当前所有在线对端执行一次单包 `tailscale ping --c=1 --timeout=2s`，
    /// 严守后台藏托盘时 0 穿透包原则（仅在打开/恢复主窗口或点击「测速刷新」时调用）。
    pub async fn probe_online_peers(&self) -> ClientSnapshot {
        let targets: Vec<(String, std::net::Ipv4Addr)> = {
            let guard = self.inner.read().await;
            if guard.session.is_none() || guard.network_state != "connected" {
                return self.snapshot().await;
            }
            guard
                .live_status
                .as_ref()
                .map(|status| {
                    status
                        .peers
                        .iter()
                        .filter(|p| p.online)
                        .filter_map(|p| p.ipv4.map(|ip| (p.peer_name.clone(), ip)))
                        .collect()
                })
                .unwrap_or_default()
        };
        if targets.is_empty() {
            return self.snapshot().await;
        }
        self.probe_targets(targets).await
    }

    async fn probe_targets(&self, targets: Vec<(String, std::net::Ipv4Addr)>) -> ClientSnapshot {
        if targets.is_empty() {
            return self.snapshot().await;
        }

        let runtime = match tailscale::read_runtime_info(&self.root).await {
            Ok(rt) => rt,
            Err(_) => return self.snapshot().await,
        };
        let tailscale_bin = PathBuf::from(&runtime.tailscale_bin);
        let socket_path = runtime.socket_path.clone();

        let target_names: Vec<String> = targets.iter().map(|(n, _)| n.clone()).collect();
        {
            let mut guard = self.inner.write().await;
            for name in &target_names {
                guard.probing_peers.insert(name.clone());
            }
        }

        let mut join_set = tokio::task::JoinSet::new();
        for (peer_name, ip) in targets {
            let bin = tailscale_bin.clone();
            let sock = socket_path.clone();
            join_set.spawn(async move {
                let probe = tailscale::run_tailscale_ping(&bin, &sock, ip).await;
                (peer_name, probe)
            });
        }

        let mut updates = HashMap::new();
        while let Some(joined) = join_set.join_next().await {
            if let Ok((peer_name, maybe_probe)) = joined {
                let probe = maybe_probe.unwrap_or_else(|| tailscale::PeerPingProbe {
                    mode: "unreachable".into(),
                    latency_ms: None,
                    probed_at: starbridge_protocol::now_unix(),
                });
                updates.insert(peer_name, probe);
            }
        }

        let refreshed_status = tailscale::query_tailscale_status(&tailscale_bin, &socket_path)
            .await
            .ok();

        let persisted = {
            let mut guard = self.inner.write().await;
            for name in &target_names {
                guard.probing_peers.remove(name);
            }
            for (peer_name, probe) in updates {
                guard.ping_probes.insert(peer_name, probe);
            }
            if let Some(status) = refreshed_status {
                guard.live_status = Some(status);
            }
            guard.ping_probes.clone()
        };
        let _ = tailscale::write_ping_probes(&self.root, &persisted).await;
        self.snapshot().await
    }

    pub fn open_logs_dir(&self) -> Result<(), ClientError> {
        logging::open_logs_folder(&self.root).map_err(ClientError::internal)
    }

    pub fn mcp_config(&self) -> Result<McpConfigPayload, ClientError> {
        let mcp_exe = mcp::locate_mcp_binary().unwrap_or_else(|_| {
            let name = if cfg!(windows) {
                "starbridge-mcp.exe"
            } else {
                "starbridge-mcp"
            };
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join("bin").join(name)))
                .unwrap_or_else(|| PathBuf::from(name))
        });
        let args: Vec<String> = match &self.explicit_data_dir {
            Some(dir) => vec!["--data-dir".into(), dir.to_string_lossy().into_owned()],
            None => Vec::new(),
        };
        let mcp_str = mcp_exe.to_string_lossy().into_owned();
        let snippet = serde_json::json!({
            "mcpServers": {
                "starbridge": {
                    "command": mcp_str,
                    "args": args
                }
            }
        });
        let json = serde_json::to_string_pretty(&snippet).map_err(ClientError::internal)?;
        Ok(McpConfigPayload {
            mcp_binary: mcp_str,
            json,
        })
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route("/", get(|| async { Html(CLIENT_HTML) }))
            .route("/index.html", get(|| async { Html(CLIENT_HTML) }))
            .route(
                "/style.css",
                get(|| async { ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], CLIENT_CSS) }),
            )
            .route(
                "/i18n.js",
                get(|| async {
                    (
                        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                        CLIENT_I18N,
                    )
                }),
            )
            .route(
                "/app.js",
                get(|| async {
                    (
                        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                        CLIENT_JS,
                    )
                }),
            )
            .route(
                "/api/health",
                get(|| async { Json(HealthResponse::ok(env!("CARGO_PKG_VERSION"), false)) }),
            )
            .route(
                "/api/state",
                get(|State(app): State<ClientApp>| async move { Json(app.snapshot().await) }),
            )
            .route(
                "/api/probe",
                post(
                    |State(app): State<ClientApp>, Json(form): Json<ProbeForm>| async move {
                        app.probe_server(form).await.map(Json)
                    },
                ),
            )
            .route(
                "/api/login",
                post(
                    |State(app): State<ClientApp>, Json(form): Json<LoginForm>| async move {
                        app.login(form).await.map(Json)
                    },
                ),
            )
            .route(
                "/api/register",
                post(
                    |State(app): State<ClientApp>, Json(form): Json<RegisterForm>| async move {
                        app.register(form).await.map(Json)
                    },
                ),
            )
            .route(
                "/api/logout",
                post(|State(app): State<ClientApp>| async move { app.logout().await.map(Json) }),
            )
            .route(
                "/api/devices/profile",
                post(
                    |State(app): State<ClientApp>, Json(form): Json<UpdateProfileForm>| async move {
                        app.update_profile(form).await.map(Json)
                    },
                ),
            )
            .route(
                "/api/devices/delete",
                post(
                    |State(app): State<ClientApp>, Json(form): Json<DeleteDeviceForm>| async move {
                        app.delete_offline_device(form).await.map(Json)
                    },
                ),
            )
            .route(
                "/api/devices/ping",
                post(|State(app): State<ClientApp>| async move {
                    Json(app.probe_online_peers().await)
                }),
            )
            .route(
                "/api/ssh/open",
                post(
                    |State(app): State<ClientApp>, Json(form): Json<OpenSshForm>| async move {
                        app.open_ssh(form)
                            .await
                            .map(|()| Json(serde_json::json!({ "ok": true })))
                    },
                ),
            )
            .route(
                "/api/ssh/command",
                post(
                    |State(app): State<ClientApp>, Json(form): Json<OpenSshForm>| async move {
                        app.ssh_command(form)
                            .await
                            .map(|command| Json(serde_json::json!({ "command": command })))
                    },
                ),
            )
            .route(
                "/api/update/apply",
                post(|State(app): State<ClientApp>| async move {
                    app.apply_prepared_update()
                        .await
                        .map(|()| Json(serde_json::json!({ "ok": true })))
                }),
            )
            .route(
                "/api/update/schedule-idle",
                post(|State(app): State<ClientApp>| async move {
                    app.schedule_update_on_idle().await.map(Json)
                }),
            )
            .route(
                "/api/update/cancel-idle",
                post(|State(app): State<ClientApp>| async move {
                    app.cancel_scheduled_update().await.map(Json)
                }),
            )
            .route(
                "/api/macos/local-sign/setup",
                post(|State(app): State<ClientApp>| async move {
                    app.setup_macos_local_sign().await.map(Json)
                }),
            )
            .route(
                "/api/macos/local-sign/dismiss",
                post(|State(app): State<ClientApp>| async move {
                    app.dismiss_macos_local_sign_prompt().await.map(Json)
                }),
            )
            .route(
                "/api/mcp-config",
                get(|State(app): State<ClientApp>| async move { app.mcp_config().map(Json) }),
            )
            .route(
                "/api/logs/open",
                post(|State(app): State<ClientApp>| async move {
                    app.open_logs_dir()
                        .map(|()| Json(serde_json::json!({ "ok": true })))
                }),
            )
            .with_state(self.clone())
    }

    pub async fn shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
        self.wakeup.notify_waiters();
        self.update_wakeup.notify_waiters();
        if let Some(mut server) = self.sshd.lock().await.take() {
            server.stop();
        }
        self.supervisor.lock().await.stop().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn client_login_profile_sync_and_logout_against_server() {
        let temp = std::env::temp_dir().join(format!("starbridge-client-e2e-{}", uuid::Uuid::new_v4()));
        // Minimal mock Headscale for bootstrap
        let hs_router = Router::new().route(
            "/api/v1/user",
            get(|| async { Json(serde_json::json!({ "users": [{ "id": 1, "name": "u-alice-2bd806c9" }] })) })
                .post(|| async { Json(serde_json::json!({ "user": { "id": 1, "name": "u-alice-2bd806c9" } })) }),
        );
        let hs_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hs_url = format!("http://{}", hs_listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(hs_listener, hs_router).await.unwrap() });

        let srv_state = starbridge_server::AppState::load(starbridge_server::ServerConfig {
            data_dir: temp.join("server"),
            headscale_api_url: hs_url,
            headscale_control_url: "https://hs.example.com".into(),
            headscale_api_key: String::new(),
            allow_registration: true,
        })
        .await
        .unwrap();
        let srv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_url = format!("http://{}", srv_listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(srv_listener, starbridge_server::app(srv_state))
                .await
                .unwrap();
        });

        let client_root = temp.join("client");
        let app = ClientApp::load(client_root.clone()).await.unwrap();
        assert_eq!(app.snapshot().await.server_url, "");

        let health = app
            .probe_server(ProbeForm {
                server_url: srv_url.clone(),
            })
            .await
            .unwrap();
        assert!(health.allow_registration);

        let snap = app
            .register(RegisterForm {
                server_url: srv_url.clone(),
                username: "alice".into(),
                password: "password123".into(),
                confirm_password: "password123".into(),
            })
            .await
            .unwrap();
        assert!(snap.logged_in);
        assert_eq!(snap.username.as_deref(), Some("alice"));
        assert!(client_root.join("session.enc").is_file());
        assert!(client_root.join("device-profiles.json").is_file());

        let self_peer = snap.self_device.peer_name.clone();
        let renamed = app
            .update_profile(UpdateProfileForm {
                peer_name: self_peer,
                display_name: "侠客喵主力机".into(),
                note: "主力开发环境".into(),
                direct_only: true,
                ssh_user: "zack".into(),
            })
            .await
            .unwrap();
        assert_eq!(renamed.self_device.display_name, "侠客喵主力机");
        assert_eq!(renamed.self_device.note, "主力开发环境");
        assert!(renamed.self_device.direct_only);

        let after_logout = app.logout().await.unwrap();
        assert!(!after_logout.logged_in);
        assert_eq!(after_logout.server_url, srv_url);
        assert!(!client_root.join("session.enc").exists());
        assert!(!client_root.join("device-profiles.json").exists());

        app.shutdown().await;
        let _ = tokio::fs::remove_dir_all(temp).await;
    }

    #[test]
    fn fake_ip_detection_matches_rfc2544_range_only() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        assert!(is_fake_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))));
        assert!(is_fake_ip(IpAddr::V4(Ipv4Addr::new(198, 19, 255, 254))));
        assert!(!is_fake_ip(IpAddr::V4(Ipv4Addr::new(198, 17, 255, 255))));
        assert!(!is_fake_ip(IpAddr::V4(Ipv4Addr::new(198, 20, 0, 1))));
        assert!(!is_fake_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(!is_fake_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn deleted_device_clears_stale_live_status_peer_cache() {
        let make_peer = |peer_name: &str, online: bool| tailscale::ParsedPeerNode {
            peer_name: peer_name.into(),
            dns_name: format!("{peer_name}.starbridge.internal."),
            host_name: peer_name.into(),
            os: "Windows".into(),
            online,
            cur_addr: String::new(),
            relay: String::new(),
            ipv4: None,
        };
        let mut inner = AppInner {
            config: ClientConfig::default(),
            identity: identity::LocalIdentity {
                peer_name: "zack-desktop".into(),
            },
            session: None,
            allow_registration: None,
            profiles: HashMap::from([(
                "zack-pc".into(),
                DeviceProfile {
                    peer_name: "zack-pc".into(),
                    display_name: "虚拟机 VM11".into(),
                    note: String::new(),
                    direct_only: false,
                    ssh_user: String::new(),
                    ssh_public_key: String::new(),
                    default_shell: String::new(),
                    arch: String::new(),
                    os_version: String::new(),
                    client_version: String::new(),
                    updated_at: 0,
                },
            )]),
            ping_probes: HashMap::from([(
                "zack-pc".into(),
                tailscale::PeerPingProbe {
                    mode: "relay".into(),
                    latency_ms: Some(12),
                    probed_at: 100,
                },
            )]),
            probing_peers: HashSet::from(["zack-pc".into()]),
            live_status: Some(tailscale::ParsedTailscaleStatus {
                backend_state: "Running".into(),
                self_node: None,
                peers: vec![make_peer("zack-pc", false), make_peer("mac", true)],
            }),
            network_state: "connected".into(),
            last_error: None,
            control_url: String::new(),
            tun_fake_ip_detected: false,
            bootstrapped_peers: HashSet::from(["zack-pc".into(), "mac".into()]),
            client_pubkey: String::new(),
            prepared_update: None,
            update_status: updater::UpdateStatusView::idle(),
            control_watchdog: ControlPlaneWatchdog::default(),
            nostate_since: None,
            restart_when_idle: false,
            idle_since_unix: None,
            macos_local_sign_installed: true,
        };

        apply_deleted_device_state(&mut inner, "zack-pc", HashMap::new());

        let peers: Vec<&str> = inner
            .live_status
            .as_ref()
            .unwrap()
            .peers
            .iter()
            .map(|p| p.peer_name.as_str())
            .collect();
        assert_eq!(peers, vec!["mac"]);
        assert!(!inner.ping_probes.contains_key("zack-pc"));
        assert!(!inner.probing_peers.contains("zack-pc"));
        assert!(!inner.bootstrapped_peers.contains("zack-pc"));
        assert!(inner.bootstrapped_peers.contains("mac"));
    }

    #[test]
    fn control_plane_watchdog_heals_after_threshold_and_respects_cooldown() {
        let mut wd = ControlPlaneWatchdog::default();
        // 正常在线不触发
        assert!(!wd.evaluate(1000, true, true));
        // 刚离线不立即触发
        assert!(!wd.evaluate(1010, true, false));
        assert!(!wd.evaluate(1069, true, false));
        // 连续离线满 60 秒触发自愈
        assert!(wd.evaluate(1070, true, false));
        wd.mark_healed(1070);

        // 冷却期（300 秒）内即使再次持续离线也不重复触发
        assert!(!wd.evaluate(1100, true, false));
        assert!(!wd.evaluate(1200, true, false));
        assert!(!wd.evaluate(1369, true, false));
        // 超过冷却期且再次持续离线满 60 秒后允许再次自愈
        assert!(wd.evaluate(1370, true, false));

        // 恢复在线后重置离线计时
        assert!(!wd.evaluate(1380, true, true));
        assert!(!wd.evaluate(1390, true, false));

        // 休眠唤醒挂钟跳变（>20s）应重置失联计时，绝不刚开盖就立即误杀；正常 4s 轮询下 Starting 卡满 90s 应自愈
        let mut sleep_wd = ControlPlaneWatchdog::default();
        assert!(!sleep_wd.evaluate_with_state(2000, "Running", false));
        assert!(!sleep_wd.evaluate_with_state(2600, "Running", false));
        let mut healed_starting = false;
        for t in (2604..=2700).step_by(4) {
            if sleep_wd.evaluate_with_state(t, "Starting", false) {
                healed_starting = true;
                assert!(t >= 2694);
                break;
            }
        }
        assert!(healed_starting, "Starting state lasting >= 90s under normal ticks must heal");
    }

    #[tokio::test]
    async fn switching_account_wipes_stale_tailscale_state_and_inflight_refresh_cannot_revive_after_logout() {
        let temp = std::env::temp_dir().join(format!("starbridge-acct-iso-{}", uuid::Uuid::new_v4()));
        let hs_router = Router::new().route(
            "/api/v1/user",
            get(|| async { Json(serde_json::json!({ "users": [{ "id": 1, "name": "u-alice-2bd806c9" }] })) })
                .post(|| async { Json(serde_json::json!({ "user": { "id": 1, "name": "u-alice-2bd806c9" } })) }),
        );
        let hs_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hs_url = format!("http://{}", hs_listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(hs_listener, hs_router).await.unwrap() });

        let srv_state = starbridge_server::AppState::load(starbridge_server::ServerConfig {
            data_dir: temp.join("server"),
            headscale_api_url: hs_url,
            headscale_control_url: "https://hs.example.com".into(),
            headscale_api_key: String::new(),
            allow_registration: true,
        })
        .await
        .unwrap();
        let srv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_url = format!("http://{}", srv_listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(srv_listener, starbridge_server::app(srv_state))
                .await
                .unwrap();
        });

        let client_root = temp.join("client");
        let stale_ts_state = client_root.join("tailscale").join("tailscaled.state");
        tokio::fs::create_dir_all(stale_ts_state.parent().unwrap())
            .await
            .unwrap();
        tokio::fs::write(&stale_ts_state, b"stale-nodekey-from-old-account")
            .await
            .unwrap();

        let app = ClientApp::load(client_root.clone()).await.unwrap();
        app.register(RegisterForm {
            server_url: srv_url.clone(),
            username: "alice".into(),
            password: "password123".into(),
            confirm_password: "password123".into(),
        })
        .await
        .unwrap();

        assert!(!stale_ts_state.exists());

        let captured_session = app.inner.read().await.session.clone().unwrap();
        app.logout().await.unwrap();
        let _ = app.refresh_profiles_from_server(&captured_session).await;
        assert!(
            app.inner.read().await.profiles.is_empty()
                && !client_root.join("device-profiles.json").exists()
        );

        app.shutdown().await;
        let _ = tokio::fs::remove_dir_all(temp).await;
    }

    #[tokio::test]
    async fn logout_preserves_machine_sshd_host_key() {
        let temp = std::env::temp_dir().join(format!("starbridge-hostkey-{}", uuid::Uuid::new_v4()));
        let client_root = temp.join("client");
        let app = ClientApp::load(client_root.clone()).await.unwrap();
        let host_before = sshd::load_or_create_host_key(&client_root)
            .await
            .unwrap()
            .public_key()
            .to_openssh()
            .unwrap();
        app.logout().await.unwrap();
        let host_after = sshd::load_or_create_host_key(&client_root)
            .await
            .unwrap()
            .public_key()
            .to_openssh()
            .unwrap();
        assert_eq!(host_before, host_after);
        app.shutdown().await;
        let _ = tokio::fs::remove_dir_all(temp).await;
    }

    #[test]
    fn idle_restart_debounces_and_resets_when_connection_resumes() {
        // 未预约时不触发
        assert_eq!(evaluate_idle_restart(false, false, None, 100, 5), (None, false));
        // 有活跃连接时清空空闲计时
        assert_eq!(evaluate_idle_restart(true, true, Some(98), 100, 5), (None, false));
        // 刚空闲：记录起始时间，未满 5 秒不触发
        let (since, ready) = evaluate_idle_restart(true, false, None, 100, 5);
        assert_eq!(since, Some(100));
        assert!(!ready);
        // 4 秒后仍不触发
        assert_eq!(evaluate_idle_restart(true, false, since, 104, 5), (Some(100), false));
        // 满 5 秒触发
        assert_eq!(evaluate_idle_restart(true, false, since, 105, 5), (Some(100), true));
        // 中途来了新连接后计时归零
        assert_eq!(evaluate_idle_restart(true, true, since, 103, 5), (None, false));
    }

    #[test]
    fn self_peer_sync_never_oscillates_between_adopt_and_set_hostname() {
        // 典型回归场景：Headscale DNSName 为 bogon，回退解析出的 self_peer_name 为 zacks-macbook-pro，
        // 本地 identity 为 mac。必须仅采纳 zacks-macbook-pro，绝不能同时把 tailscaled 改回 mac 引发 5 秒乒乓。
        assert_eq!(
            decide_self_peer_sync("mac", "zacks-macbook-pro", "zacks-macbook-pro"),
            SelfPeerSyncAction::AdoptAssigned("zacks-macbook-pro".into())
        );
        // 采纳后下一轮两者已一致，不再触发任何写操作
        assert_eq!(
            decide_self_peer_sync("zacks-macbook-pro", "zacks-macbook-pro", "zacks-macbook-pro"),
            SelfPeerSyncAction::None
        );
        // 仅当 peer_name 已一致（或占位）而 HostName 偏移时，才同步 set --hostname
        assert_eq!(
            decide_self_peer_sync("zacks-macbook-pro", "zacks-macbook-pro", "bogon"),
            SelfPeerSyncAction::SyncHostname("zacks-macbook-pro".into())
        );
        assert_eq!(
            decide_self_peer_sync("zacks-macbook-pro", "bogon", "bogon"),
            SelfPeerSyncAction::SyncHostname("zacks-macbook-pro".into())
        );
    }
}
