//! User-space isolated `tailscaled` daemon management, `runtime.json` sharing,
//! `tailscale status --json` parsing, and logout cleanup.
use crate::{identity, logging, process::ProcessJob, secure_store};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use starbridge_protocol::{DeviceProfile, now_unix};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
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
pub const PING_PROBES_JSON_FILE: &str = "ping-probes.json";
/// 待机测速结果的有效期（2 分钟），过期后自动收起标签回归干净绿点。
pub const PING_PROBE_TTL_SECS: u64 = 120;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PeerPingProbe {
    pub mode: String,
    pub latency_ms: Option<u32>,
    pub probed_at: u64,
}

impl PeerPingProbe {
    pub fn is_fresh(&self, now: u64) -> bool {
        now.saturating_sub(self.probed_at) <= PING_PROBE_TTL_SECS
    }
}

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
    pub dns_name: String,
    pub host_name: String,
    pub os: String,
    pub online: bool,
    pub cur_addr: String,
    pub relay: String,
    pub ipv4: Option<Ipv4Addr>,
}

/// 判断 IP 是否属于私网或本地网段（用于区分内网直连 lan_direct 与公网直连 wan_direct）。
pub fn is_private_or_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 10
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || a == 127
                || (a == 169 && b == 254)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_local_ip(IpAddr::V4(mapped));
            }
            let first = v6.segments()[0];
            v6.is_loopback()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
        }
    }
}

/// 从 `ip:port`、`[ipv6]:port` 或裸 IP 文本中提取 IP 地址。
pub fn extract_ip_from_addr(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return Some(sock.ip());
    }
    trimmed
        .trim_matches(|c| c == '[' || c == ']')
        .parse::<IpAddr>()
        .ok()
}

/// 根据 CurAddr / 直连端点文本区分内网直连（lan_direct）或公网直连（wan_direct）。
pub fn classify_cur_addr(raw: &str) -> Option<&'static str> {
    let ip = extract_ip_from_addr(raw)?;
    if is_private_or_local_ip(ip) {
        Some("lan_direct")
    } else {
        Some("wan_direct")
    }
}

pub fn is_direct_mode(mode: &str) -> bool {
    matches!(mode, "lan_direct" | "wan_direct" | "direct")
}

impl ParsedPeerNode {
    pub fn is_direct(&self) -> bool {
        !self.cur_addr.trim().is_empty()
    }

    pub fn connection_mode(&self) -> &'static str {
        self.resolve_connection_mode(None)
    }

    /// 结合当前实时状态与最近一次按需 Ping 探测结果，判定细分连接路径。
    pub fn resolve_connection_mode(&self, probe: Option<&PeerPingProbe>) -> &'static str {
        if !self.online {
            return "offline";
        }
        if !self.cur_addr.trim().is_empty() {
            return classify_cur_addr(&self.cur_addr).unwrap_or("wan_direct");
        }
        if let Some(p) = probe {
            return match p.mode.as_str() {
                "lan_direct" => "lan_direct",
                "wan_direct" => "wan_direct",
                "relay" => "relay",
                "unreachable" => "unreachable",
                _ => "standby",
            };
        }
        "standby"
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
    let dns_label = identity::sanitize_dns_label(first);
    let host_label = identity::sanitize_dns_label(fallback_host_name);

    // 优先采用非占位的 DNSName 标签；若 DNSName 是 bogon 等占位名而 HostName 合法，则回退到 HostName。
    if let Some(ref label) = dns_label {
        if !identity::is_placeholder_peer_name(label) {
            return Some(label.clone());
        }
    }
    if let Some(ref label) = host_label {
        if !identity::is_placeholder_peer_name(label) {
            return Some(label.clone());
        }
    }
    // 若二者均为占位名（如旧节点 bogon），仍保留节点并告警，避免在线设备从列表中凭空消失。
    if let Some(label) = dns_label.or(host_label) {
        tracing::warn!(
            dns_name = %dns_name.trim(),
            host_name = %fallback_host_name.trim(),
            resolved = %label,
            "检测到远端或本机节点使用占位名，保留该节点以避免在线状态丢失"
        );
        return Some(label);
    }
    None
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
            dns_name: node.dns_name.trim().to_string(),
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
                dns_name: node.dns_name.trim().to_string(),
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

pub const PREFERRED_SOCKS_PORT_START: u16 = 18555;
pub const PREFERRED_SOCKS_PORT_END: u16 = 18655;

pub fn allocate_loopback_port() -> anyhow::Result<u16> {
    for port in PREFERRED_SOCKS_PORT_START..=PREFERRED_SOCKS_PORT_END {
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return Ok(port);
        }
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    Ok(port)
}

/// 显式屏蔽本机系统/翻墙代理环境变量，避免自建 Headscale/DERP 或子命令绕行本地代理。
pub fn clear_proxy_env(cmd: &mut Command) {
    for key in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        cmd.env_remove(key);
    }
    cmd.env("NO_PROXY", "*").env("no_proxy", "*");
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
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|err| anyhow::anyhow!("解析本地设备配置缓存 device-profiles.json 失败: {err}")),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(HashMap::new()),
        Err(err) => Err(err.into()),
    }
}

pub async fn write_ping_probes(
    root: &Path,
    probes: &HashMap<String, PeerPingProbe>,
) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec_pretty(probes)?;
    secure_store::write_private(&root.join(PING_PROBES_JSON_FILE), &bytes).await
}

pub async fn read_ping_probes(root: &Path) -> HashMap<String, PeerPingProbe> {
    let path = root.join(PING_PROBES_JSON_FILE);
    match tokio::fs::read(&path).await {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        Err(_) => HashMap::new(),
    }
}

fn parse_duration_ms(token: &str) -> Option<u32> {
    let clean = token.trim().trim_end_matches(|c: char| matches!(c, ',' | '.' | ';'));
    if let Some(num) = clean.strip_suffix("ms") {
        let v: f64 = num.trim().parse().ok()?;
        if !v.is_finite() || v < 0.0 {
            return None;
        }
        return Some(v.round().max(1.0) as u32);
    }
    for suffix in ["µs", "μs", "us"] {
        if let Some(num) = clean.strip_suffix(suffix) {
            let v: f64 = num.trim().parse().ok()?;
            if !v.is_finite() || v < 0.0 {
                return None;
            }
            return Some((v / 1000.0).round().max(1.0) as u32);
        }
    }
    if let Some(num) = clean.strip_suffix("ns") {
        let v: f64 = num.trim().parse().ok()?;
        if !v.is_finite() || v < 0.0 {
            return None;
        }
        return Some(1);
    }
    if let Some(num) = clean.strip_suffix('s') {
        let v: f64 = num.trim().parse().ok()?;
        if !v.is_finite() || v < 0.0 {
            return None;
        }
        return Some((v * 1000.0).round().max(1.0) as u32);
    }
    None
}

/// 解析 `tailscale ping --c=1 --timeout=2s <ip>` 的输出，提取实际路径与毫秒延迟。
pub fn parse_tailscale_ping_output(text: &str) -> Option<(String, Option<u32>)> {
    let mut parsed: Option<(String, Option<u32>)> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.contains("pong from ") {
            continue;
        }
        let after_via = trimmed.split(" via ").nth(1)?;
        let via_token = after_via.split_whitespace().next().unwrap_or("").trim();
        let mode = if via_token.to_ascii_uppercase().starts_with("DERP") {
            "relay".to_string()
        } else if let Some(direct_mode) = classify_cur_addr(via_token) {
            direct_mode.to_string()
        } else {
            continue;
        };
        let latency_ms = after_via
            .rsplit(" in ")
            .next()
            .and_then(|tail| tail.split_whitespace().next())
            .and_then(parse_duration_ms);
        parsed = Some((mode, latency_ms));
    }
    parsed
}

/// 按需对单个对端执行一次单包 `tailscale ping --c=1 --timeout=2s`，绝不在后台托盘定时调用。
pub async fn run_tailscale_ping(
    tailscale_bin: &Path,
    socket_path: &str,
    target_ip: Ipv4Addr,
) -> Option<PeerPingProbe> {
    let mut cmd = configure_cli_command(tailscale_bin, socket_path);
    cmd.arg("ping")
        .arg("--c=1")
        .arg("--timeout=2s")
        .arg(target_ip.to_string());
    let output = tokio::time::timeout(Duration::from_secs(4), cmd.output())
        .await
        .ok()?
        .ok()?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let (mode, latency_ms) = parse_tailscale_ping_output(&combined)?;
    Some(PeerPingProbe {
        mode,
        latency_ms,
        probed_at: now_unix(),
    })
}

fn configure_cli_command(tailscale_bin: &Path, socket_path: &str) -> Command {
    let mut cmd = Command::new(tailscale_bin);
    clear_proxy_env(&mut cmd);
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

/// 同步更新运行中 tailscaled 的 hostname，不会丢弃已保存的 `tailscaled.state`。
pub async fn run_tailscale_set_hostname(
    tailscale_bin: &Path,
    socket_path: &str,
    hostname: &str,
) -> anyhow::Result<()> {
    let trimmed = hostname.trim();
    if trimmed.is_empty() {
        anyhow::bail!("hostname 不能为空");
    }
    let mut cmd = configure_cli_command(tailscale_bin, socket_path);
    cmd.arg("set").arg(format!("--hostname={trimmed}"));
    let output = tokio::time::timeout(Duration::from_secs(10), cmd.output())
        .await
        .map_err(|_| anyhow::anyhow!("执行 tailscale set --hostname 超时"))??;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        anyhow::bail!("tailscale set --hostname 失败: {detail}");
    }
    Ok(())
}

fn contains_exact_flag_value(args: &str, flag_prefix: &str, expected_value: &str) -> bool {
    let needle = format!("{flag_prefix}{expected_value}");
    let mut search_from = 0usize;
    while let Some(rel) = args[search_from..].find(&needle) {
        let start = search_from + rel;
        let end = start + needle.len();
        let left_ok = start == 0 || args.as_bytes()[start - 1].is_ascii_whitespace();
        let right_ok = end == args.len() || args.as_bytes()[end].is_ascii_whitespace();
        if left_ok && right_ok {
            return true;
        }
        search_from = start + needle.len();
    }
    false
}

/// 解析 `ps -ax -o pid=,args=` 输出，严格筛选属于当前 `state_dir` 与 `socket_path` 的旧受管 `tailscaled` 进程。
/// 必须同时命中可执行文件名 `tailscaled`、精确 `--statedir=` 与精确 `--socket=`（支持包含空格的 macOS 路径），
/// 绝不误杀系统自带 Tailscale 或其他实例。
pub fn match_managed_tailscaled_pids(
    ps_output: &str,
    state_dir: &str,
    socket_path: &str,
    self_pid: u32,
) -> Vec<u32> {
    let mut pids = Vec::new();
    for line in ps_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(ws_idx) = trimmed.find(char::is_whitespace) else {
            continue;
        };
        let Ok(pid) = trimmed[..ws_idx].parse::<u32>() else {
            continue;
        };
        if pid == 0 || pid == self_pid {
            continue;
        }
        let args = trimmed[ws_idx..].trim_start();
        let cmd_part = args.split(" --").next().unwrap_or(args).trim();
        let bin_name = cmd_part.rsplit('/').next().unwrap_or(cmd_part);
        if bin_name != "tailscaled" {
            continue;
        }
        let has_statedir = contains_exact_flag_value(args, "--statedir=", state_dir);
        let has_socket = contains_exact_flag_value(args, "--socket=", socket_path);
        if has_statedir && has_socket {
            pids.push(pid);
        }
    }
    pids
}

#[cfg(not(windows))]
async fn cleanup_stale_managed_tailscaled(paths: &IsolatedPaths) {
    let output = match Command::new("ps")
        .args(["-ax", "-o", "pid=,args="])
        .output()
        .await
    {
        Ok(out) if out.status.success() => out,
        Ok(out) => {
            tracing::warn!(status = ?out.status, "查询进程列表失败，跳过旧受管 tailscaled 清理");
            return;
        }
        Err(err) => {
            tracing::warn!(%err, "执行 ps 失败，跳过旧受管 tailscaled 清理");
            return;
        }
    };
    let ps_text = String::from_utf8_lossy(&output.stdout);
    let state_dir = paths.state_dir.to_string_lossy();
    let stale_pids = match_managed_tailscaled_pids(
        &ps_text,
        &state_dir,
        &paths.socket_path,
        std::process::id(),
    );
    if stale_pids.is_empty() {
        return;
    }
    tracing::warn!(
        pids = ?stale_pids,
        socket = %paths.socket_path,
        "发现遗留的受管 tailscaled 进程，准备安全清理"
    );
    for pid in &stale_pids {
        let _ = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .await;
    }
    for _ in 0..15 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let check = Command::new("ps")
            .args(["-ax", "-o", "pid=,args="])
            .output()
            .await;
        let Ok(out) = check else {
            break;
        };
        let remaining = match_managed_tailscaled_pids(
            &String::from_utf8_lossy(&out.stdout),
            &state_dir,
            &paths.socket_path,
            std::process::id(),
        );
        if remaining.is_empty() {
            tracing::info!(pids = ?stale_pids, "已清理遗留的受管 tailscaled 进程");
            return;
        }
    }
    for pid in &stale_pids {
        let _ = Command::new("kill")
            .args(["-KILL", &pid.to_string()])
            .status()
            .await;
    }
    tracing::warn!(pids = ?stale_pids, "遗留受管 tailscaled 未在期限内退出，已发送 SIGKILL");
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
    watch_ipn: Option<Child>,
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
            watch_ipn: None,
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

    /// Windows 下维护一个静默的 `tailscale debug watch-ipn` 保活订阅进程，
    /// 防止 `tailscale up` 退出后 `tailscaled.exe` 在无活跃 IPN 客户端时自动退回 `NoState`。
    #[cfg(windows)]
    fn ensure_watch_ipn(&mut self, tailscale_bin: &Path) {
        if let Some(child) = self.watch_ipn.as_mut() {
            match child.try_wait() {
                Ok(None) => return,
                Ok(Some(status)) => {
                    tracing::warn!(?status, "watch-ipn 保活子进程意外退出，正在重新拉起");
                    self.watch_ipn = None;
                }
                Err(err) => {
                    tracing::warn!(%err, "检查 watch-ipn 保活子进程状态失败，正在重新拉起");
                    self.watch_ipn = None;
                }
            }
        }
        let mut cmd = Command::new(tailscale_bin);
        clear_proxy_env(&mut cmd);
        cmd.arg(format!("--socket={}", self.paths.socket_path))
            .arg("debug")
            .arg("watch-ipn")
            .arg("--peer-changes=false")
            .arg("--peer-patches=false")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .creation_flags(CREATE_NO_WINDOW);
        match cmd.spawn() {
            Ok(child) => {
                let _ = self.job.attach(&child);
                tracing::info!(pid = child.id().unwrap_or(0), "已拉起 Windows watch-ipn 保活进程");
                self.watch_ipn = Some(child);
            }
            Err(err) => {
                tracing::warn!(%err, "拉起 Windows watch-ipn 保活进程失败");
            }
        }
    }

    #[cfg(not(windows))]
    fn ensure_watch_ipn(&mut self, _tailscale_bin: &Path) {}

    async fn stop_watch_ipn(&mut self) {
        if let Some(mut watch) = self.watch_ipn.take() {
            let _ = watch.kill().await;
            let _ = watch.wait().await;
        }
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
                        self.ensure_watch_ipn(Path::new(&info.tailscale_bin));
                        self.backoff_secs = 1;
                        return Ok(info);
                    }
                }
                Ok(Some(status)) => {
                    let tail = logging::read_log_tail(
                        &logging::logs_dir(&self.root).join(logging::TAILSCALED_LOG_FILE),
                        6,
                        400,
                    );
                    tracing::warn!(?status, %tail, "tailscaled 意外退出，准备按退避策略拉起");
                    self.stop_watch_ipn().await;
                    self.child = None;
                    self.runtime_info = None;
                }
                Err(err) => {
                    tracing::warn!(%err, "检查 tailscaled 子进程状态失败");
                    self.stop_watch_ipn().await;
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
            #[cfg(not(windows))]
            cleanup_stale_managed_tailscaled(&self.paths).await;
            let _ = tokio::fs::remove_file(&self.paths.socket_path).await;
        }

        let socks_port = allocate_loopback_port()?;
        let socks5_addr = format!("127.0.0.1:{socks_port}");
        let (log_path, log_stdout, log_stderr) = match logging::open_tailscaled_log_file(&self.root) {
            Ok((path, file)) => match file.try_clone() {
                Ok(err_file) => (Some(path), Stdio::from(file), Stdio::from(err_file)),
                Err(_) => (Some(path), Stdio::null(), Stdio::from(file)),
            },
            Err(err) => {
                tracing::warn!(%err, "打开 tailscaled.log 失败，回退静默输出");
                (None, Stdio::null(), Stdio::null())
            }
        };

        let mut cmd = Command::new(&bins.tailscaled);
        clear_proxy_env(&mut cmd);
        cmd.arg("--tun=userspace-networking")
            .arg("--port=0")
            .arg("--no-logs-no-support")
            .arg(format!("--socks5-server={socks5_addr}"))
            .arg(format!("--statedir={}", self.paths.state_dir.display()))
            .arg(format!("--state={}", self.paths.state_file.display()))
            .arg(format!("--socket={}", self.paths.socket_path))
            .stdin(Stdio::null())
            .stdout(log_stdout)
            .stderr(log_stderr)
            .kill_on_drop(true);
        #[cfg(windows)]
        {
            cmd.arg("--windows-mode=dev")
                .arg("--syspolicy-file=")
                .creation_flags(CREATE_NO_WINDOW);
        }

        tracing::info!(%socks5_addr, socket = %self.paths.socket_path, "正在拉起用户态 tailscaled");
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
                let tail = log_path
                    .as_deref()
                    .map(|p| logging::read_log_tail(p, 8, 600))
                    .unwrap_or_default();
                if tail.is_empty() {
                    anyhow::bail!("tailscaled 启动后立即退出: {status}");
                }
                anyhow::bail!("tailscaled 启动后立即退出 ({status}): {tail}");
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
            let tail = log_path
                .as_deref()
                .map(|p| logging::read_log_tail(p, 8, 600))
                .unwrap_or_default();
            if tail.is_empty() {
                anyhow::bail!("等待 tailscaled IPC 就绪超时");
            }
            anyhow::bail!("等待 tailscaled IPC 就绪超时: {tail}");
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
        self.ensure_watch_ipn(&bins.tailscale);
        self.backoff_secs = 1;
        self.next_restart_after = 0;
        Ok(info)
    }

    fn bump_backoff(&mut self) {
        self.next_restart_after = now_unix() + self.backoff_secs;
        self.backoff_secs = (self.backoff_secs * 2).min(16);
    }

    pub async fn stop(&mut self) {
        self.stop_watch_ipn().await;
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
        assert_eq!(linux_peer.connection_mode(), "standby");
        assert!(!linux_peer.is_direct());
        let relay_probe = PeerPingProbe {
            mode: "relay".into(),
            latency_ms: Some(48),
            probed_at: 1_800_000_000,
        };
        assert_eq!(linux_peer.resolve_connection_mode(Some(&relay_probe)), "relay");

        let win_peer = active.peers.iter().find(|p| p.peer_name == "win-9c4e12").unwrap();
        assert_eq!(win_peer.connection_mode(), "lan_direct");
        assert!(win_peer.is_direct());
        assert_eq!(win_peer.ipv4, Some(Ipv4Addr::new(100, 64, 0, 2)));
    }

    #[test]
    fn classify_cur_addr_distinguishes_private_and_public_ips() {
        // IPv4 private / local ranges -> lan_direct
        for addr in [
            "10.0.0.5:41641",
            "172.16.0.1:41641",
            "172.31.255.254:41641",
            "192.168.1.25:41641",
            "127.0.0.1:41641",
            "169.254.10.20:41641",
        ] {
            assert_eq!(classify_cur_addr(addr), Some("lan_direct"), "addr={addr}");
        }
        // IPv6 local ranges -> lan_direct
        for addr in [
            "[::1]:41641",
            "[fc00::1]:41641",
            "[fd12:3456::1]:41641",
            "[fe80::1]:41641",
        ] {
            assert_eq!(classify_cur_addr(addr), Some("lan_direct"), "addr={addr}");
        }
        // Public IPv4 / IPv6 -> wan_direct
        for addr in [
            "172.15.0.1:41641",
            "172.32.0.1:41641",
            "203.0.113.8:41641",
            "1.1.1.1:41641",
            "[2001:4860:4860::8888]:41641",
        ] {
            assert_eq!(classify_cur_addr(addr), Some("wan_direct"), "addr={addr}");
        }
        assert_eq!(classify_cur_addr(""), None);
        assert_eq!(classify_cur_addr("not-an-ip"), None);
    }

    #[test]
    fn parse_tailscale_ping_output_extracts_mode_and_rounded_ms() {
        assert_eq!(
            parse_tailscale_ping_output(
                "pong from win-box (100.64.0.2) via 192.168.1.5:41641 in 0.42ms"
            ),
            Some(("lan_direct".into(), Some(1)))
        );
        assert_eq!(
            parse_tailscale_ping_output(
                "pong from office-pc (100.64.0.3) via 203.0.113.8:41641 in 23.4ms"
            ),
            Some(("wan_direct".into(), Some(23)))
        );
        assert_eq!(
            parse_tailscale_ping_output(
                "pong from remote-mac (100.64.0.4) via DERP(sin) in 48.6ms"
            ),
            Some(("relay".into(), Some(49)))
        );
        assert_eq!(
            parse_tailscale_ping_output(
                "pong from lan-mac (100.64.0.5) via [fe80::1]:41641 in 420µs"
            ),
            Some(("lan_direct".into(), Some(1)))
        );
        assert_eq!(
            parse_tailscale_ping_output("timed out waiting for pong"),
            None
        );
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
                ssh_public_key: String::new(),
                default_shell: "powershell".into(),
                arch: "x86_64".into(),
                os_version: "Windows 11".into(),
                client_version: "0.3.3".into(),
                updated_at: 1_800_000_000,
            },
        );
        write_cached_profiles(&root, &profiles).await.unwrap();
        assert_eq!(read_cached_profiles(&root).await.unwrap(), profiles);
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[test]
    fn extract_dns_label_and_parse_status_preserve_bogon_peers() {
        // DNSName=bogon + HostName=mac -> 回退到合法 HostName
        assert_eq!(
            extract_dns_label("bogon.starbridge.internal.", "mac"),
            Some("mac".into())
        );
        // DNSName=bogon + HostName=bogon -> 保留节点不丢弃
        assert_eq!(
            extract_dns_label("bogon.starbridge.internal.", "bogon"),
            Some("bogon".into())
        );
        // 常规节点名 -> 优先 DNSName 首段标签
        assert_eq!(
            extract_dns_label("macbook-pro-1.starbridge.internal.", "mac"),
            Some("macbook-pro-1".into())
        );

        let json = br#"{
            "BackendState": "Running",
            "Self": {
                "HostName": "zack-desktop",
                "DNSName": "zack-desktop.starbridge.internal.",
                "OS": "windows",
                "Online": true,
                "TailscaleIPs": ["100.64.0.1"]
            },
            "Peer": {
                "nodekey:aaa": {
                    "HostName": "mac",
                    "DNSName": "bogon.starbridge.internal.",
                    "OS": "macOS",
                    "Online": true,
                    "TailscaleIPs": ["100.64.0.2"]
                },
                "nodekey:bbb": {
                    "HostName": "bogon",
                    "DNSName": "bogon.starbridge.internal.",
                    "OS": "macOS",
                    "Online": true,
                    "TailscaleIPs": ["100.64.0.3"]
                },
                "nodekey:ccc": {
                    "HostName": "dev-linux",
                    "DNSName": "dev-linux.starbridge.internal.",
                    "OS": "linux",
                    "Online": false,
                    "TailscaleIPs": ["100.64.0.4"]
                }
            }
        }"#;
        let parsed = parse_status_json(json).unwrap();
        let peer_names: Vec<&str> = parsed.peers.iter().map(|p| p.peer_name.as_str()).collect();
        assert_eq!(peer_names, vec!["bogon", "mac", "dev-linux"]);
        let bogon_peer = parsed.peers.iter().find(|p| p.peer_name == "bogon").unwrap();
        assert!(bogon_peer.online);
        assert_eq!(bogon_peer.dns_name, "bogon.starbridge.internal.");
    }

    #[test]
    fn match_managed_tailscaled_pids_only_matches_exact_owned_instance() {
        let state_dir = "/Users/didi/Library/Application Support/StarBridge/tailscale";
        let socket_path = "/tmp/starbridge-501-c88e7a93/tailscaled.sock";
        let ps = format!(
            "\
  101 /usr/sbin/tailscaled --state=/var/db/tailscale/tailscaled.state --socket=/var/run/tailscaled.socket\n\
  202 /Applications/StarBridge.app/Contents/Resources/runtime/tailscaled --tun=userspace-networking --statedir={state_dir} --socket={socket_path}\n\
  303 /Applications/StarBridge.app/Contents/Resources/runtime/tailscaled --tun=userspace-networking --statedir={state_dir}-other --socket={socket_path}\n\
  404 /Applications/StarBridge.app/Contents/Resources/runtime/tailscaled --tun=userspace-networking --statedir={state_dir} --socket={socket_path}.bak\n\
  505 /Applications/StarBridge.app/Contents/Resources/runtime/tailscaled --tun=userspace-networking --statedir={state_dir} --socket={socket_path}\n\
  606 /usr/bin/python3 helper.py --statedir={state_dir} --socket={socket_path}\n"
        );
        // 排除 self_pid=505、系统 tailscaled(101)、前缀相似路径(303/404)与非 tailscaled 进程(606)
        assert_eq!(
            match_managed_tailscaled_pids(&ps, state_dir, socket_path, 505),
            vec![202]
        );
    }

    #[test]
    fn allocate_loopback_port_prefers_high_range() {
        let port = allocate_loopback_port().unwrap();
        assert!(
            (PREFERRED_SOCKS_PORT_START..=PREFERRED_SOCKS_PORT_END).contains(&port),
            "expected port in {PREFERRED_SOCKS_PORT_START}..={PREFERRED_SOCKS_PORT_END}, got {port}"
        );
    }

    #[tokio::test]
    async fn real_tailscaled_supervisor_smoke_when_runtime_present() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let runtime_dir = manifest_dir
            .parent()
            .unwrap_or(&manifest_dir)
            .join("state")
            .join("runtime");
        let daemon_name = if cfg!(windows) { "tailscaled.exe" } else { "tailscaled" };
        let cli_name = if cfg!(windows) { "tailscale.exe" } else { "tailscale" };
        if !runtime_dir.join(daemon_name).is_file() || !runtime_dir.join(cli_name).is_file() {
            return;
        }

        let root = std::env::temp_dir().join(format!("starbridge-ts-smoke-{}", uuid::Uuid::new_v4()));
        let local_rt = root.join("runtime");
        tokio::fs::create_dir_all(&local_rt).await.unwrap();
        tokio::fs::copy(runtime_dir.join(daemon_name), local_rt.join(daemon_name))
            .await
            .unwrap();
        tokio::fs::copy(runtime_dir.join(cli_name), local_rt.join(cli_name))
            .await
            .unwrap();

        let job = Arc::new(ProcessJob::new().unwrap());
        let mut supervisor = TailscaleSupervisor::new(root.clone(), job);
        let info = supervisor.ensure_running("smoke-peer").await.unwrap();
        let port: u16 = info
            .socks5_addr
            .rsplit(':')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert!((PREFERRED_SOCKS_PORT_START..=PREFERRED_SOCKS_PORT_END).contains(&port));

        let status = query_tailscale_status(Path::new(&info.tailscale_bin), &info.socket_path)
            .await
            .unwrap();
        assert_eq!(status.backend_state, "NeedsLogin");

        #[cfg(windows)]
        {
            let watch = supervisor
                .watch_ipn
                .as_mut()
                .expect("Windows watch-ipn keepalive should be running");
            assert!(watch.try_wait().unwrap().is_none());
        }

        let log_file = logging::logs_dir(&root).join(logging::TAILSCALED_LOG_FILE);
        assert!(log_file.is_file());
        assert!(
            std::fs::metadata(&log_file).unwrap().len() > 0,
            "tailscaled.log should contain startup logs"
        );

        supervisor.stop().await;
        assert!(supervisor.child.is_none());
        assert!(supervisor.watch_ipn.is_none());
        let _ = tokio::fs::remove_dir_all(&root).await;
    }
}
