//! User-space isolated `tailscaled` daemon management, `runtime.json` sharing,
//! `tailscale status --json` parsing, and logout cleanup.
use crate::{identity, process::ProcessJob, secure_store};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use starbridge_protocol::{DeviceProfile, now_unix};
use std::{
    collections::HashMap,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::process::{Child, Command};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub const RUNTIME_JSON_FILE: &str = "runtime.json";
pub const DEVICE_PROFILES_JSON_FILE: &str = "device-profiles.json";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TailscaleRuntimeInfo {
    pub socks5_addr: String,
    pub socket_path: String,
    pub tailscale_bin: String,
    pub self_peer_name: String,
    pub pid: u32,
    pub updated_at: u64,
}

#[derive(Clone, Debug)]
pub struct TailscaleBinaries {
    pub tailscaled: PathBuf,
    pub tailscale: PathBuf,
}

#[derive(Clone, Debug)]
pub struct IsolatedPaths {
    pub state_dir: PathBuf,
    pub state_file: PathBuf,
    pub socket_path: String,
    pub unix_socket_dir: Option<PathBuf>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct RawTailscaleStatus {
    #[serde(default, rename = "BackendState")]
    pub backend_state: String,
    #[serde(default, rename = "Self")]
    pub self_node: Option<RawTailscaleNode>,
    #[serde(default, rename = "Peer")]
    pub peers: Option<HashMap<String, RawTailscaleNode>>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct RawTailscaleNode {
    #[serde(default, rename = "HostName")]
    pub host_name: String,
    #[serde(default, rename = "DNSName")]
    pub dns_name: String,
    #[serde(default, rename = "OS")]
    pub os: String,
    #[serde(default, rename = "Online")]
    pub online: Option<bool>,
    #[serde(default, rename = "Active")]
    pub active: bool,
    #[serde(default, rename = "CurAddr")]
    pub cur_addr: String,
    #[serde(default, rename = "Relay")]
    pub relay: String,
    #[serde(default, rename = "TailscaleIPs")]
    pub tailscale_ips: Option<Vec<String>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedPeerNode {
    pub peer_name: String,
    pub host_name: String,
    pub os: String,
    pub online: bool,
    pub cur_addr: String,
    pub relay: String,
    pub ipv4: Option<Ipv4Addr>,
}

impl ParsedPeerNode {
    pub fn is_direct(&self) -> bool {
        !self.cur_addr.trim().is_empty()
    }

    pub fn connection_mode(&self) -> &'static str {
        if !self.online {
            "offline"
        } else if self.is_direct() {
            "direct"
        } else {
            "relay"
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ParsedTailscaleStatus {
    pub backend_state: String,
    pub self_node: Option<ParsedPeerNode>,
    pub peers: Vec<ParsedPeerNode>,
}

pub fn data_dir_hash8(root: &Path) -> String {
    let canonical = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let text = canonical.to_string_lossy();
    let normalized = if cfg!(windows) {
        text.to_ascii_lowercase()
    } else {
        text.into_owned()
    };
    let mut hasher = Sha256::new();
    hasher.update(normalized.as_bytes());
    let hex = format!("{:x}", hasher.finalize());
    hex[..8].to_string()
}

#[cfg(unix)]
fn current_uid() -> u32 {
    unsafe extern "C" {
        fn getuid() -> u32;
    }
    unsafe { getuid() }
}

pub fn isolated_paths(root: &Path) -> IsolatedPaths {
    let hash8 = data_dir_hash8(root);
    let state_dir = root.join("tailscale");
    let state_file = state_dir.join("tailscaled.state");

    #[cfg(windows)]
    {
        IsolatedPaths {
            state_dir,
            state_file,
            socket_path: format!(r"\\.\pipe\starbridge-ts-{hash8}"),
            unix_socket_dir: None,
        }
    }
    #[cfg(not(windows))]
    {
        let uid = current_uid();
        let dir = PathBuf::from(format!("/tmp/starbridge-{uid}-{hash8}"));
        let sock = dir.join("tailscaled.sock");
        IsolatedPaths {
            state_dir,
            state_file,
            socket_path: sock.to_string_lossy().into_owned(),
            unix_socket_dir: Some(dir),
        }
    }
}

pub fn extract_dns_label(dns_name: &str, fallback_host_name: &str) -> Option<String> {
    let first = dns_name
        .trim()
        .trim_end_matches('.')
        .split('.')
        .next()
        .unwrap_or("")
        .trim();
    if let Some(clean) = identity::sanitize_peer_name(first) {
        return Some(clean);
    }
    identity::sanitize_peer_name(fallback_host_name)
}

pub fn pick_ipv4(ips: &[String]) -> Option<Ipv4Addr> {
    ips.iter()
        .filter_map(|raw| raw.trim().parse::<Ipv4Addr>().ok())
        .next()
}

pub fn parse_status_json(bytes: &[u8]) -> anyhow::Result<ParsedTailscaleStatus> {
    let raw: RawTailscaleStatus = serde_json::from_slice(bytes)
        .map_err(|err| anyhow::anyhow!("解析 tailscale status JSON 失败: {err}"))?;
    let running = raw.backend_state == "Running";

    let self_node = raw.self_node.and_then(|node| {
        let peer_name = extract_dns_label(&node.dns_name, &node.host_name)?;
        let ips = node.tailscale_ips.unwrap_or_default();
        Some(ParsedPeerNode {
            peer_name,
            host_name: node.host_name,
            os: normalize_os_label(&node.os),
            online: node.online.unwrap_or(running) && running,
            cur_addr: node.cur_addr.trim().to_string(),
            relay: node.relay.trim().to_string(),
            ipv4: pick_ipv4(&ips),
        })
    });

    let mut peers: Vec<ParsedPeerNode> = raw
        .peers
        .unwrap_or_default()
        .into_values()
        .filter_map(|node| {
            let peer_name = extract_dns_label(&node.dns_name, &node.host_name)?;
            if self_node
                .as_ref()
                .is_some_and(|local| local.peer_name == peer_name)
            {
                return None;
            }
            let ips = node.tailscale_ips.unwrap_or_default();
            Some(ParsedPeerNode {
                peer_name,
                host_name: node.host_name,
                os: normalize_os_label(&node.os),
                online: node.online.unwrap_or(false),
                cur_addr: node.cur_addr.trim().to_string(),
                relay: node.relay.trim().to_string(),
                ipv4: pick_ipv4(&ips),
            })
        })
        .collect();
    peers.sort_by(|a, b| b.online.cmp(&a.online).then_with(|| a.peer_name.cmp(&b.peer_name)));

    Ok(ParsedTailscaleStatus {
        backend_state: raw.backend_state,
        self_node,
        peers,
    })
}

pub fn normalize_os_label(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.contains("win") {
        "windows".into()
    } else if lower.contains("mac") || lower.contains("darwin") || lower.contains("ios") {
        "macOS".into()
    } else if lower.contains("linux") {
        "linux".into()
    } else if raw.trim().is_empty() {
        "unknown".into()
    } else {
        raw.trim().to_string()
    }
}

pub fn locate_tailscale_binaries(data_root: &Path) -> anyhow::Result<TailscaleBinaries> {
    let daemon_name = if cfg!(windows) {
        "tailscaled.exe"
    } else {
        "tailscaled"
    };
    let cli_name = if cfg!(windows) {
        "tailscale.exe"
    } else {
        "tailscale"
    };

    let mut candidates = Vec::new();
    if let Ok(override_dir) = std::env::var("STARBRIDGE_TAILSCALE_DIR") {
        if !override_dir.trim().is_empty() {
            candidates.push(PathBuf::from(override_dir.trim()));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            candidates.push(exe_dir.join("runtime"));
            if let Some(contents_dir) = exe_dir.parent() {
                candidates.push(contents_dir.join("Resources").join("runtime"));
                candidates.push(contents_dir.join("runtime"));
            }
        }
    }
    candidates.push(data_root.join("runtime"));
    if let Some(parent) = data_root.parent() {
        candidates.push(parent.join("runtime"));
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("state").join("runtime"));
        candidates.push(cwd.join("runtime"));
    }

    for dir in candidates {
        let daemon = dir.join(daemon_name);
        let cli = dir.join(cli_name);
        if daemon.is_file() && cli.is_file() {
            return Ok(TailscaleBinaries {
                tailscaled: daemon,
                tailscale: cli,
            });
        }
    }
    anyhow::bail!(
        "未找到受管的 {daemon_name} / {cli_name} 运行时组件，请检查 runtime 目录或先执行 tools/fetch_runtime.py"
    )
}

pub fn allocate_loopback_port() -> anyhow::Result<u16> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    Ok(port)
}

pub async fn write_runtime_info(root: &Path, info: &TailscaleRuntimeInfo) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec_pretty(info)?;
    secure_store::write_private(&root.join(RUNTIME_JSON_FILE), &bytes).await
}

pub async fn read_runtime_info(root: &Path) -> anyhow::Result<TailscaleRuntimeInfo> {
    let path = root.join(RUNTIME_JSON_FILE);
    let bytes = tokio::fs::read(&path).await.map_err(|_| {
        anyhow::anyhow!(
            "StarBridge 客户端尚未就绪或未登录（未找到 {}），请先启动客户端并登录账号",
            path.display()
        )
    })?;
    serde_json::from_slice(&bytes).map_err(|err| anyhow::anyhow!("解析 runtime.json 失败: {err}"))
}

pub async fn write_cached_profiles(
    root: &Path,
    profiles: &HashMap<String, DeviceProfile>,
) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec_pretty(profiles)?;
    secure_store::write_private(&root.join(DEVICE_PROFILES_JSON_FILE), &bytes).await
}

pub async fn read_cached_profiles(root: &Path) -> anyhow::Result<HashMap<String, DeviceProfile>> {
    let path = root.join(DEVICE_PROFILES_JSON_FILE);
    match tokio::fs::read(&path).await {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes).unwrap_or_default()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(HashMap::new()),
        Err(err) => Err(err.into()),
    }
}

fn configure_cli_command(tailscale_bin: &Path, socket_path: &str) -> Command {
    let mut cmd = Command::new(tailscale_bin);
    cmd.arg(format!("--socket={socket_path}"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

pub async fn query_tailscale_status(
    tailscale_bin: &Path,
    socket_path: &str,
) -> anyhow::Result<ParsedTailscaleStatus> {
    let mut cmd = configure_cli_command(tailscale_bin, socket_path);
    cmd.arg("status").arg("--json");
    let output = tokio::time::timeout(Duration::from_secs(5), cmd.output())
        .await
        .map_err(|_| anyhow::anyhow!("执行 tailscale status 超时"))??;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        anyhow::bail!("tailscale status 返回失败 ({}): {stderr}", output.status);
    }
    parse_status_json(&output.stdout)
}

pub async fn run_tailscale_up(
    tailscale_bin: &Path,
    socket_path: &str,
    control_url: &str,
    pre_auth_key: &str,
    peer_name: &str,
) -> anyhow::Result<()> {
    let mut cmd = configure_cli_command(tailscale_bin, socket_path);
    cmd.arg("up")
        .arg(format!("--login-server={}", control_url.trim()))
        .arg(format!("--auth-key={}", pre_auth_key.trim()))
        .arg(format!("--hostname={}", peer_name.trim()))
        .arg("--accept-routes=false");
    let output = tokio::time::timeout(Duration::from_secs(25), cmd.output())
        .await
        .map_err(|_| anyhow::anyhow!("执行 tailscale up 入网超时"))??;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        anyhow::bail!("tailscale up 组网失败: {detail}");
    }
    Ok(())
}

pub async fn run_tailscale_ping_until_direct(
    tailscale_bin: &Path,
    socket_path: &str,
    target_ip: Ipv4Addr,
) -> anyhow::Result<bool> {
    let mut cmd = configure_cli_command(tailscale_bin, socket_path);
    cmd.arg("ping")
        .arg("--until-direct")
        .arg("--c=5")
        .arg("--timeout=1s")
        .arg(target_ip.to_string());
    let output = tokio::time::timeout(Duration::from_secs(8), cmd.output()).await;
    match output {
        Ok(Ok(out)) => Ok(out.status.success()),
        _ => Ok(false),
    }
}

pub async fn run_tailscale_logout(tailscale_bin: &Path, socket_path: &str) -> anyhow::Result<()> {
    let mut cmd = configure_cli_command(tailscale_bin, socket_path);
    cmd.arg("logout");
    let _ = tokio::time::timeout(Duration::from_secs(5), cmd.output()).await;
    Ok(())
}

pub struct TailscaleSupervisor {
    root: PathBuf,
    paths: IsolatedPaths,
    job: Arc<ProcessJob>,
    child: Option<Child>,
    runtime_info: Option<TailscaleRuntimeInfo>,
    backoff_secs: u64,
    next_restart_after: u64,
}

impl TailscaleSupervisor {
    pub fn new(root: PathBuf, job: Arc<ProcessJob>) -> Self {
        let paths = isolated_paths(&root);
        Self {
            root,
            paths,
            job,
            child: None,
            runtime_info: None,
            backoff_secs: 1,
            next_restart_after: 0,
        }
    }

    pub fn paths(&self) -> &IsolatedPaths {
        &self.paths
    }

    pub fn runtime_info(&self) -> Option<&TailscaleRuntimeInfo> {
        self.runtime_info.as_ref()
    }

    /// Ensure `tailscaled` is alive; spawn (or respawn with exponential backoff) if exited,
    /// wait for local IPC socket readiness, and atomically publish `<DataDir>/runtime.json`.
    pub async fn ensure_running(&mut self, self_peer_name: &str) -> anyhow::Result<TailscaleRuntimeInfo> {
        if let Some(child) = self.child.as_mut() {
            match child.try_wait() {
                Ok(None) => {
                    if let Some(mut info) = self.runtime_info.clone() {
                        if info.self_peer_name != self_peer_name {
                            info.self_peer_name = self_peer_name.to_string();
                            info.updated_at = now_unix();
                            write_runtime_info(&self.root, &info).await?;
                            self.runtime_info = Some(info.clone());
                        }
                        self.backoff_secs = 1;
                        return Ok(info);
                    }
                }
                Ok(Some(status)) => {
                    tracing::warn!(?status, "tailscaled 意外退出，准备按退避策略拉起");
                    self.child = None;
                    self.runtime_info = None;
                }
                Err(err) => {
                    tracing::warn!(%err, "检查 tailscaled 子进程状态失败");
                    self.child = None;
                    self.runtime_info = None;
                }
            }
        }

        let now = now_unix();
        if now < self.next_restart_after {
            anyhow::bail!(
                "tailscaled 正在退避重连（将在 {} 秒后重试）",
                self.next_restart_after - now
            );
        }

        let bins = locate_tailscale_binaries(&self.root)?;
        secure_store::ensure_dir_private(&self.paths.state_dir).await?;
        if let Some(sock_dir) = &self.paths.unix_socket_dir {
            secure_store::ensure_dir_private(sock_dir).await?;
            let _ = tokio::fs::remove_file(&self.paths.socket_path).await;
        }

        let socks_port = allocate_loopback_port()?;
        let socks5_addr = format!("127.0.0.1:{socks_port}");

        let mut cmd = Command::new(&bins.tailscaled);
        cmd.arg("--tun=userspace-networking")
            .arg(format!("--socks5-server={socks5_addr}"))
            .arg(format!("--statedir={}", self.paths.state_dir.display()))
            .arg(format!("--state={}", self.paths.state_file.display()))
            .arg(format!("--socket={}", self.paths.socket_path))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);

        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(err) => {
                self.bump_backoff();
                anyhow::bail!("启动 tailscaled 失败: {err}");
            }
        };
        let _ = self.job.attach(&child);
        let pid = child.id().unwrap_or(0);

        let mut ready = false;
        for _ in 0..25 {
            if let Ok(Some(status)) = child.try_wait() {
                self.bump_backoff();
                anyhow::bail!("tailscaled 启动后立即退出: {status}");
            }
            if query_tailscale_status(&bins.tailscale, &self.paths.socket_path)
                .await
                .is_ok()
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        if !ready {
            let _ = child.kill().await;
            let _ = child.wait().await;
            self.bump_backoff();
            anyhow::bail!("等待 tailscaled IPC 就绪超时");
        }

        let info = TailscaleRuntimeInfo {
            socks5_addr,
            socket_path: self.paths.socket_path.clone(),
            tailscale_bin: bins.tailscale.to_string_lossy().into_owned(),
            self_peer_name: self_peer_name.to_string(),
            pid,
            updated_at: now_unix(),
        };
        write_runtime_info(&self.root, &info).await?;
        self.child = Some(child);
        self.runtime_info = Some(info.clone());
        self.backoff_secs = 1;
        self.next_restart_after = 0;
        Ok(info)
    }

    fn bump_backoff(&mut self) {
        self.next_restart_after = now_unix() + self.backoff_secs;
        self.backoff_secs = (self.backoff_secs * 2).min(16);
    }

    pub async fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        self.runtime_info = None;
        let _ = tokio::fs::remove_file(self.root.join(RUNTIME_JSON_FILE)).await;
        if let Some(sock_dir) = &self.paths.unix_socket_dir {
            let _ = tokio::fs::remove_dir_all(sock_dir).await;
        }
    }

    /// Logout from control plane, terminate `tailscaled`, and wipe local tailscale state + cached files.
    pub async fn logout_and_cleanup(&mut self) {
        if let Some(info) = &self.runtime_info {
            let _ = run_tailscale_logout(Path::new(&info.tailscale_bin), &info.socket_path).await;
        }
        self.stop().await;
        let _ = tokio::fs::remove_dir_all(&self.paths.state_dir).await;
        let _ = tokio::fs::remove_file(self.root.join(RUNTIME_JSON_FILE)).await;
        let _ = tokio::fs::remove_file(self.root.join(DEVICE_PROFILES_JSON_FILE)).await;
        let _ = secure_store::clear_session(&self.root).await;
        self.backoff_secs = 1;
        self.next_restart_after = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolated_socket_never_uses_system_tailscale_pipe_and_respects_unix_len() {
        let root = std::env::temp_dir().join("starbridge-ts-path-check");
        let paths = isolated_paths(&root);
        #[cfg(windows)]
        {
            assert!(paths.socket_path.starts_with(r"\\.\pipe\starbridge-ts-"));
            assert!(!paths.socket_path.contains("ProtectedPrefix"));
        }
        #[cfg(not(windows))]
        {
            assert!(paths.socket_path.starts_with("/tmp/starbridge-"));
            assert!(paths.socket_path.ends_with("/tailscaled.sock"));
            assert!(
                paths.socket_path.len() < 104,
                "Unix socket path too long: {}",
                paths.socket_path
            );
        }
    }

    #[test]
    fn parse_status_handles_null_peers_given_name_and_direct_vs_relay() {
        let empty_json = br#"{
            "BackendState": "NeedsLogin",
            "Self": {
                "HostName": "DESKTOP-89AB",
                "DNSName": "",
                "OS": "windows",
                "TailscaleIPs": null
            },
            "Peer": null
        }"#;
        let empty = parse_status_json(empty_json).unwrap();
        assert_eq!(empty.backend_state, "NeedsLogin");
        assert_eq!(empty.self_node.unwrap().peer_name, "desktop-89ab");
        assert!(empty.peers.is_empty());

        let active_json = br#"{
            "BackendState": "Running",
            "Self": {
                "HostName": "macbook-pro",
                "DNSName": "macbook-pro-1.example.ts.net.",
                "OS": "macOS",
                "Online": true,
                "TailscaleIPs": ["100.64.0.1", "fd7a:115c:a1e0::1"]
            },
            "Peer": {
                "nodekey:111": {
                    "HostName": "win-9c4e12",
                    "DNSName": "win-9c4e12.example.ts.net.",
                    "OS": "windows",
                    "Online": true,
                    "CurAddr": "192.168.1.25:41641",
                    "Relay": "hkg",
                    "TailscaleIPs": ["fd7a:115c:a1e0::2", "100.64.0.2"]
                },
                "nodekey:222": {
                    "HostName": "linux-box",
                    "DNSName": "linux-box.example.ts.net.",
                    "OS": "linux",
                    "Online": true,
                    "CurAddr": "",
                    "Relay": "tok",
                    "TailscaleIPs": ["100.64.0.3"]
                }
            }
        }"#;
        let active = parse_status_json(active_json).unwrap();
        assert_eq!(active.backend_state, "Running");
        let local = active.self_node.unwrap();
        assert_eq!(local.peer_name, "macbook-pro-1");
        assert_eq!(local.ipv4, Some(Ipv4Addr::new(100, 64, 0, 1)));

        assert_eq!(active.peers.len(), 2);
        let linux_peer = active.peers.iter().find(|p| p.peer_name == "linux-box").unwrap();
        assert_eq!(linux_peer.connection_mode(), "relay");
        assert!(!linux_peer.is_direct());

        let win_peer = active.peers.iter().find(|p| p.peer_name == "win-9c4e12").unwrap();
        assert_eq!(win_peer.connection_mode(), "direct");
        assert!(win_peer.is_direct());
        assert_eq!(win_peer.ipv4, Some(Ipv4Addr::new(100, 64, 0, 2)));
    }

    #[tokio::test]
    async fn runtime_info_and_cached_profiles_persist_atomically() {
        let root = std::env::temp_dir().join(format!("starbridge-rt-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&root).await.unwrap();
        let info = TailscaleRuntimeInfo {
            socks5_addr: "127.0.0.1:54321".into(),
            socket_path: r"\\.\pipe\starbridge-ts-12345678".into(),
            tailscale_bin: "tailscale.exe".into(),
            self_peer_name: "win-9c4e12".into(),
            pid: 4242,
            updated_at: 1_800_000_000,
        };
        write_runtime_info(&root, &info).await.unwrap();
        assert_eq!(read_runtime_info(&root).await.unwrap(), info);

        let mut profiles = HashMap::new();
        profiles.insert(
            "win-9c4e12".into(),
            DeviceProfile {
                peer_name: "win-9c4e12".into(),
                display_name: "侠客喵".into(),
                note: "公司开发机".into(),
                direct_only: true,
                ssh_user: "zack".into(),
                updated_at: 1_800_000_000,
            },
        );
        write_cached_profiles(&root, &profiles).await.unwrap();
        assert_eq!(read_cached_profiles(&root).await.unwrap(), profiles);
        tokio::fs::remove_dir_all(root).await.unwrap();
    }
}
