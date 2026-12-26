//! Core implementation for `starbridge-mcp`:
//! 1. `proxy <host> <port>`: local SOCKS5 bridge + bidirectional `direct_only` compliance circuit breaker.
//! 2. MCP JSON-RPC 2.0 `stdio` server (`list_remote_devices`, `remote_ssh_exec`, `remote_upload_file`, `remote_download_file`).
use crate::{
    identity,
    tailscale::{
        ParsedPeerNode, ParsedTailscaleStatus, PeerPingProbe, TailscaleRuntimeInfo,
        query_tailscale_status, read_cached_profiles, read_ping_probes, read_runtime_info,
        run_tailscale_ping_until_direct,
    },
};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use starbridge_protocol::DeviceProfile;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    pin::Pin,
    process::Stdio,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    process::Command,
};
use tokio_socks::tcp::Socks5Stream;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;
pub const MAX_OUTPUT_HEAD_BYTES: usize = 16 * 1024;
pub const MAX_OUTPUT_TAIL_BYTES: usize = 48 * 1024;
const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct McpSelfDevice {
    pub name: String,
    pub note: String,
    pub peer_id: String,
    pub os: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub os_version: String,
    pub default_shell: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub arch: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub client_version: String,
    pub online: bool,
    pub direct_only: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct McpPeerDevice {
    pub name: String,
    pub note: String,
    pub peer_id: String,
    pub os: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub os_version: String,
    pub default_shell: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub arch: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub client_version: String,
    pub online: bool,
    pub connection_mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u32>,
    pub direct_only: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct McpDeviceList {
    pub self_device: McpSelfDevice,
    pub peers: Vec<McpPeerDevice>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct SshExecArgs {
    pub device: String,
    pub command: String,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub ssh_user: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SshExecResult {
    pub device: String,
    pub peer_id: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub truncated: bool,
    pub stdout_bytes: usize,
    pub stderr_bytes: usize,
    pub stdout: String,
    pub stderr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct UploadFileArgs {
    pub device: String,
    pub local_path: String,
    pub remote_path: String,
    #[serde(default)]
    pub recursive: bool,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct DownloadFileArgs {
    pub device: String,
    pub remote_path: String,
    pub local_path: String,
    #[serde(default)]
    pub recursive: bool,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FileTransferResult {
    pub direction: String,
    pub device: String,
    pub peer_id: String,
    pub local_path: String,
    pub remote_path: String,
    pub recursive: bool,
    pub ok: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stderr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedTarget {
    pub peer_id: String,
    pub display_name: String,
    pub ssh_user: String,
    pub os: String,
}

#[derive(Clone, Debug, Default)]
struct CapturedStream {
    head: Vec<u8>,
    tail: Vec<u8>,
    total_bytes: usize,
}

/// 优先严格按 UTF-8 解码字节流；若包含非法 UTF-8 字节（例如 CP936/GBK 默认代码页下原生 Windows .exe 的输出），
/// 则自动回退按 GB18030（GBK/CP936 超集）解码，确保不破坏原生 UTF-8 输出的同时消除中文乱码。
pub fn decode_bytes_utf8_or_gbk(bytes: &[u8]) -> String {
    if let Ok(valid) = std::str::from_utf8(bytes) {
        return valid.to_string();
    }
    let (gbk_decoded, had_errors) = encoding_rs::GB18030.decode_without_bom_handling(bytes);
    if !had_errors {
        return gbk_decoded.into_owned();
    }
    let utf8_lossy = String::from_utf8_lossy(bytes);
    let gbk_replacements = gbk_decoded.chars().filter(|&c| c == '\u{FFFD}').count();
    let utf8_replacements = utf8_lossy.chars().filter(|&c| c == '\u{FFFD}').count();
    if gbk_replacements < utf8_replacements {
        gbk_decoded.into_owned()
    } else {
        utf8_lossy.into_owned()
    }
}

fn decode_utf8_prefix(slice: &[u8]) -> String {
    match std::str::from_utf8(slice) {
        Ok(valid) => valid.to_string(),
        Err(err) => {
            let valid_up_to = err.valid_up_to();
            if err.error_len().is_none() {
                // 仅末尾被截断了半个 UTF-8 多字节字符
                return String::from_utf8_lossy(&slice[..valid_up_to]).into_owned();
            }
            // 中间存在非法 UTF-8 字节，先尝试 GB18030/GBK 回退解码（末尾最多裁 1 字节防半个 GBK 字符）
            let gbk_try = decode_bytes_utf8_or_gbk(slice);
            if !gbk_try.contains('\u{FFFD}') {
                return gbk_try;
            }
            if slice.len() > 1 {
                let gbk_trimmed = decode_bytes_utf8_or_gbk(&slice[..slice.len() - 1]);
                if !gbk_trimmed.contains('\u{FFFD}') {
                    return gbk_trimmed;
                }
            }
            let mut end = slice.len();
            while end > slice.len().saturating_sub(4) && (slice[end - 1] & 0b1100_0000) == 0b1000_0000 {
                end -= 1;
            }
            if end > 0
                && slice[end - 1] >= 0x80
                && std::str::from_utf8(&slice[end - 1..]).is_err()
            {
                end -= 1;
            }
            decode_bytes_utf8_or_gbk(&slice[..end])
        }
    }
}

fn decode_utf8_suffix(slice: &[u8]) -> String {
    let mut start = 0;
    while start < slice.len() && (slice[start] & 0b1100_0000) == 0b1000_0000 {
        start += 1;
    }
    if let Ok(valid) = std::str::from_utf8(&slice[start..]) {
        return valid.to_string();
    }
    // 非 UTF-8 尾部截断时，尝试从偏移 0 或 1 字节按 GB18030/GBK 解码，选替换字符更少的结果
    let full = decode_bytes_utf8_or_gbk(slice);
    if slice.len() > 1 && full.contains('\u{FFFD}') {
        let shifted = decode_bytes_utf8_or_gbk(&slice[1..]);
        let full_bad = full.chars().filter(|&c| c == '\u{FFFD}').count();
        let shifted_bad = shifted.chars().filter(|&c| c == '\u{FFFD}').count();
        if shifted_bad < full_bad {
            return shifted;
        }
    }
    full
}

/// Truncate raw output bytes to at most `max_bytes` on a valid UTF-8 character boundary.
/// Returns `(decoded_string, was_truncated)`.
pub fn truncate_utf8_bytes(bytes: &[u8], max_bytes: usize) -> (String, bool) {
    if bytes.len() <= max_bytes {
        return (decode_bytes_utf8_or_gbk(bytes), false);
    }
    (decode_utf8_prefix(&bytes[..max_bytes]), true)
}

/// 格式化流式捕获结果：未超限时原样返回，超限时保留首部与尾部（优先保留尾部报错）并附带原始总字节数。
fn format_captured_stream(
    captured: &CapturedStream,
    head_limit: usize,
    tail_limit: usize,
) -> (String, bool) {
    let total_limit = head_limit.saturating_add(tail_limit);
    if captured.total_bytes <= total_limit {
        let mut combined = Vec::with_capacity(captured.head.len() + captured.tail.len());
        combined.extend_from_slice(&captured.head);
        combined.extend_from_slice(&captured.tail);
        return (decode_bytes_utf8_or_gbk(&combined), false);
    }
    let head_text = decode_utf8_prefix(&captured.head);
    let tail_text = decode_utf8_suffix(&captured.tail);
    let kept_bytes = captured.head.len() + captured.tail.len();
    let omitted = captured.total_bytes.saturating_sub(kept_bytes);
    let formatted = format!(
        "{head_text}\n... [StarBridge 已省略中间 {omitted} 字节，原始输出总计 {} 字节；已保留首部与尾部] ...\n{tail_text}",
        captured.total_bytes
    );
    (formatted, true)
}

/// 针对完整字节切片执行首尾截断（供单元测试及小缓冲场景复用）。
pub fn truncate_head_and_tail_bytes(
    bytes: &[u8],
    head_limit: usize,
    tail_limit: usize,
) -> (String, bool) {
    let total_limit = head_limit.saturating_add(tail_limit);
    if bytes.len() <= total_limit {
        return (decode_bytes_utf8_or_gbk(bytes), false);
    }
    let captured = CapturedStream {
        head: bytes[..head_limit.min(bytes.len())].to_vec(),
        tail: bytes[bytes.len().saturating_sub(tail_limit)..].to_vec(),
        total_bytes: bytes.len(),
    };
    format_captured_stream(&captured, head_limit, tail_limit)
}

/// 按远端系统类型将 `cwd` 安全包裹进命令中（避免 AI 手写跨平台 `cd` / `Set-Location` 转义出错）。
pub fn wrap_command_with_cwd(
    command: &str,
    cwd: Option<&str>,
    target_os: &str,
) -> anyhow::Result<String> {
    let Some(raw_cwd) = cwd.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(command.to_string());
    };
    if raw_cwd.chars().any(|c| matches!(c, '\0' | '\r' | '\n')) {
        anyhow::bail!("cwd 不能包含换行符或空字符");
    }
    if target_os.eq_ignore_ascii_case("windows") {
        let escaped = raw_cwd.replace('\'', "''");
        Ok(format!(
            "Set-Location -LiteralPath '{escaped}'; if ($?) {{ {command} }}"
        ))
    } else {
        let escaped = raw_cwd.replace('\'', "'\\''");
        Ok(format!("cd -- '{escaped}' && {{\n{command}\n}}"))
    }
}

fn infer_default_shell(prof: Option<&DeviceProfile>, os: &str) -> String {
    if let Some(shell) = prof
        .map(|p| p.default_shell.trim())
        .filter(|s| !s.is_empty())
    {
        return shell.to_string();
    }
    if os.eq_ignore_ascii_case("windows") {
        "powershell".to_string()
    } else if os.eq_ignore_ascii_case("macos") {
        "zsh".to_string()
    } else if os.eq_ignore_ascii_case("linux") {
        "sh".to_string()
    } else {
        "unknown".to_string()
    }
}

/// Resolve a target identifier (`display_name`, `peer_name`, `HostName`, or `100.64.x.y` IPv4)
/// against cached `DeviceProfile`s and live `ParsedTailscaleStatus`.
pub fn resolve_peer<'a>(
    query: &str,
    profiles: &HashMap<String, DeviceProfile>,
    peers: &'a [ParsedPeerNode],
) -> Option<&'a ParsedPeerNode> {
    let target = query.trim();
    if target.is_empty() {
        return None;
    }

    // 1. Exact peer_name match (case-insensitive RFC 1123 label).
    if let Some(node) = peers.iter().find(|p| p.peer_name.eq_ignore_ascii_case(target)) {
        return Some(node);
    }

    // 2. Business `display_name` match from `device-profiles.json` -> `peer_name` (case-insensitive).
    if let Some((mapped_peer, _)) = profiles
        .iter()
        .find(|(_, prof)| prof.display_name.trim().eq_ignore_ascii_case(target))
    {
        if let Some(node) = peers
            .iter()
            .find(|p| p.peer_name.eq_ignore_ascii_case(mapped_peer))
        {
            return Some(node);
        }
    }

    // 3. Raw HostName match.
    if let Some(node) = peers.iter().find(|p| p.host_name.eq_ignore_ascii_case(target)) {
        return Some(node);
    }

    // 4. Tailscale IPv4 match.
    if let Ok(ip) = target.parse::<Ipv4Addr>() {
        if let Some(node) = peers.iter().find(|p| p.ipv4 == Some(ip)) {
            return Some(node);
        }
    }

    None
}

fn format_online_peers_hint(
    profiles: &HashMap<String, DeviceProfile>,
    status: &ParsedTailscaleStatus,
) -> String {
    let mut online_list: Vec<String> = status
        .peers
        .iter()
        .filter(|p| p.online)
        .map(|p| {
            let display = profiles
                .get(&p.peer_name)
                .map(|prof| prof.display_name.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or(&p.peer_name);
            if display.eq_ignore_ascii_case(&p.peer_name) {
                display.to_string()
            } else {
                format!("{display} ({})", p.peer_name)
            }
        })
        .collect();
    online_list.sort();
    if online_list.is_empty() {
        "当前暂无其他在线设备。".to_string()
    } else {
        format!("当前在线设备: [{}]。", online_list.join(", "))
    }
}

/// Resolve target peer metadata for `remote_ssh_exec` / file transfer tools.
pub fn resolve_ssh_target(
    query: &str,
    profiles: &HashMap<String, DeviceProfile>,
    status: &ParsedTailscaleStatus,
) -> anyhow::Result<ResolvedTarget> {
    let target = query.trim();
    if target.is_empty() {
        anyhow::bail!("目标设备名称不能为空");
    }

    if let Some(peer) = resolve_peer(target, profiles, &status.peers) {
        let prof = profiles.get(&peer.peer_name);
        let display_name = prof
            .map(|p| p.display_name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| peer.peer_name.clone());
        if !peer.online {
            let hint = format_online_peers_hint(profiles, status);
            anyhow::bail!(
                "目标设备「{}」({}) 当前离线，无法建立连接。{hint}",
                display_name,
                peer.peer_name
            );
        }
        let ssh_user = prof
            .map(|p| p.ssh_user.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| starbridge_protocol::EMBEDDED_SSH_USER.to_string());
        return Ok(ResolvedTarget {
            peer_id: peer.peer_name.clone(),
            display_name,
            ssh_user,
            os: peer.os.clone(),
        });
    }

    let hint = format_online_peers_hint(profiles, status);
    if let Some((peer_id, prof)) = profiles.iter().find(|(k, p)| {
        k.eq_ignore_ascii_case(target) || p.display_name.trim().eq_ignore_ascii_case(target)
    }) {
        anyhow::bail!(
            "目标设备「{}」({}) 当前离线，无法建立连接。{hint}",
            prof.display_name,
            peer_id
        );
    }

    anyhow::bail!(
        "未找到名为「{target}」的远端设备。{hint}可调用 list_remote_devices 查看完整设备列表。"
    )
}

pub fn build_device_list(
    runtime: &TailscaleRuntimeInfo,
    profiles: &HashMap<String, DeviceProfile>,
    status: &ParsedTailscaleStatus,
) -> McpDeviceList {
    build_device_list_with_probes(runtime, profiles, status, &HashMap::new())
}

pub fn build_device_list_with_probes(
    runtime: &TailscaleRuntimeInfo,
    profiles: &HashMap<String, DeviceProfile>,
    status: &ParsedTailscaleStatus,
    probes: &HashMap<String, PeerPingProbe>,
) -> McpDeviceList {
    let self_peer_id = status
        .self_node
        .as_ref()
        .map(|n| n.peer_name.clone())
        .unwrap_or_else(|| runtime.self_peer_name.clone());
    let self_prof = profiles.get(&self_peer_id);
    let self_os = status
        .self_node
        .as_ref()
        .map(|n| n.os.clone())
        .unwrap_or_else(|| crate::tailscale::normalize_os_label(std::env::consts::OS));
    let self_device = McpSelfDevice {
        name: self_prof
            .map(|p| p.display_name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self_peer_id.clone()),
        note: self_prof.map(|p| p.note.clone()).unwrap_or_default(),
        peer_id: self_peer_id.clone(),
        os: self_os.clone(),
        os_version: self_prof
            .map(|p| p.os_version.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(identity::current_os_version),
        default_shell: self_prof
            .map(|p| p.default_shell.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(identity::current_default_shell),
        arch: self_prof
            .map(|p| p.arch.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(identity::current_arch),
        client_version: self_prof
            .map(|p| p.client_version.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string()),
        online: status
            .self_node
            .as_ref()
            .map(|n| n.online)
            .unwrap_or(status.backend_state == "Running"),
        direct_only: self_prof.is_some_and(|p| p.direct_only),
    };

    let mut seen = HashSet::new();
    let mut peers = Vec::new();

    for node in &status.peers {
        seen.insert(node.peer_name.clone());
        let prof = profiles.get(&node.peer_name);
        let probe = probes.get(&node.peer_name);
        peers.push(McpPeerDevice {
            name: prof
                .map(|p| p.display_name.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| node.peer_name.clone()),
            note: prof.map(|p| p.note.clone()).unwrap_or_default(),
            peer_id: node.peer_name.clone(),
            os: node.os.clone(),
            os_version: prof
                .map(|p| p.os_version.trim().to_string())
                .unwrap_or_default(),
            default_shell: infer_default_shell(prof, &node.os),
            arch: prof.map(|p| p.arch.trim().to_string()).unwrap_or_default(),
            client_version: prof
                .map(|p| p.client_version.trim().to_string())
                .unwrap_or_default(),
            online: node.online,
            connection_mode: node.resolve_connection_mode(probe).to_string(),
            latency_ms: if node.online {
                probe.and_then(|p| p.latency_ms)
            } else {
                None
            },
            direct_only: prof.is_some_and(|p| p.direct_only),
        });
    }

    for (peer_id, prof) in profiles {
        if peer_id == &self_peer_id || seen.contains(peer_id) {
            continue;
        }
        peers.push(McpPeerDevice {
            name: if prof.display_name.is_empty() {
                peer_id.clone()
            } else {
                prof.display_name.clone()
            },
            note: prof.note.clone(),
            peer_id: peer_id.clone(),
            os: "unknown".into(),
            os_version: prof.os_version.trim().to_string(),
            default_shell: infer_default_shell(Some(prof), "unknown"),
            arch: prof.arch.trim().to_string(),
            client_version: prof.client_version.trim().to_string(),
            online: false,
            connection_mode: "offline".into(),
            latency_ms: None,
            direct_only: prof.direct_only,
        });
    }

    peers.sort_by(|a, b| b.online.cmp(&a.online).then_with(|| a.name.cmp(&b.name)));
    McpDeviceList { self_device, peers }
}

pub fn effective_direct_only(
    self_peer_id: &str,
    target_peer_id: &str,
    profiles: &HashMap<String, DeviceProfile>,
) -> bool {
    let self_direct = profiles.get(self_peer_id).is_some_and(|p| p.direct_only);
    let target_direct = profiles.get(target_peer_id).is_some_and(|p| p.direct_only);
    self_direct || target_direct
}

/// 使用开源库 `tokio-socks` 通过本地 `tailscaled` SOCKS5 代理连接目标 IPv4:Port。
pub async fn connect_via_socks5_ipv4(
    proxy_addr: &str,
    target_ip: Ipv4Addr,
    target_port: u16,
) -> anyhow::Result<tokio::net::TcpStream> {
    let stream = Socks5Stream::connect(proxy_addr, (target_ip, target_port))
        .await
        .map_err(|err| anyhow::anyhow!("通过 tailscaled SOCKS5 ({proxy_addr}) 连接远端失败: {err}"))?;
    let tcp = stream.into_inner();
    let _ = tcp.set_nodelay(true);
    Ok(tcp)
}

struct StdioBridge {
    stdin: tokio::io::Stdin,
    stdout: tokio::io::Stdout,
}

impl AsyncRead for StdioBridge {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdin).poll_read(cx, buf)
    }
}

impl AsyncWrite for StdioBridge {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stdout).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdout).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdout).poll_shutdown(cx)
    }
}

pub const ACTIVE_SESSIONS_DIR: &str = "active-sessions";

/// 活跃 SSH/SFTP 会话文件锁守卫：只要 `proxy` 进程存活且连接未断开即独占持锁，
/// 进程正常退出或崩溃被强杀时操作系统内核会自动释放锁，彻底杜绝幽灵状态。
pub struct ActiveSessionGuard {
    file: std::fs::File,
    path: PathBuf,
}

impl Drop for ActiveSessionGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
        let _ = std::fs::remove_file(&self.path);
    }
}

pub fn acquire_active_session_lock(data_root: &Path, peer_name: &str) -> Option<ActiveSessionGuard> {
    let dir = data_root.join(ACTIVE_SESSIONS_DIR);
    std::fs::create_dir_all(&dir).ok()?;
    let safe_peer: String = peer_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    if safe_peer.is_empty() {
        return None;
    }
    let path = dir.join(format!(
        "{safe_peer}.{}.{}.lock",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .read(true)
        .open(&path)
        .ok()?;
    if file.try_lock_exclusive().is_err() {
        let _ = std::fs::remove_file(&path);
        return None;
    }
    Some(ActiveSessionGuard { file, path })
}

/// 扫描当前仍被 `proxy` 进程独占持锁的活跃 SSH/SFTP 对端节点集合，顺手清理已退出的残留锁文件。
pub fn list_active_session_peers(data_root: &Path) -> HashSet<String> {
    let mut active = HashSet::new();
    let dir = data_root.join(ACTIVE_SESSIONS_DIR);
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return active;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("lock") {
            continue;
        }
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(peer_name) = fname.split('.').next().filter(|s| !s.is_empty()) else {
            continue;
        };
        match std::fs::OpenOptions::new().read(true).write(true).open(&path) {
            Ok(file) => match file.try_lock_exclusive() {
                Ok(()) => {
                    // 能锁上说明持有进程已结束，释放并顺手清理残留空文件。
                    let _ = file.unlock();
                    drop(file);
                    let _ = std::fs::remove_file(&path);
                }
                Err(_) => {
                    active.insert(peer_name.to_string());
                }
            },
            Err(_) => {
                // Windows 下文件被其他进程独占锁定时打开/锁定也会返回错误，视作活跃会话。
                active.insert(peer_name.to_string());
            }
        }
    }
    active
}

/// Execute `starbridge-mcp proxy <host> <port>`.
pub async fn run_proxy(data_root: &Path, host: &str, port: u16) -> anyhow::Result<()> {
    let runtime = read_runtime_info(data_root).await?;
    let profiles = read_cached_profiles(data_root).await?;
    let tailscale_bin = PathBuf::from(&runtime.tailscale_bin);

    let status = query_tailscale_status(&tailscale_bin, &runtime.socket_path).await?;
    let self_peer_id = status
        .self_node
        .as_ref()
        .map(|n| n.peer_name.clone())
        .unwrap_or_else(|| runtime.self_peer_name.clone());

    let peer = resolve_peer(host, &profiles, &status.peers)
        .ok_or_else(|| anyhow::anyhow!("组网中未找到目标设备: {host}"))?
        .clone();
    tracing::info!(
        target_host = %host,
        peer = %peer.peer_name,
        port,
        online = peer.online,
        mode = peer.connection_mode(),
        "starbridge-mcp proxy 收到连接请求"
    );
    if !peer.online {
        anyhow::bail!("目标设备「{}」当前离线", peer.peer_name);
    }
    let target_ip = peer
        .ipv4
        .ok_or_else(|| anyhow::anyhow!("目标设备「{}」尚未分配组网 IPv4 地址", peer.peer_name))?;

    let must_direct = effective_direct_only(&self_peer_id, &peer.peer_name, &profiles);
    if must_direct && !peer.is_direct() {
        // Pre-connect hole-punching: 0 bytes of SSH payload may touch DERP relay!
        let ping_ok =
            run_tailscale_ping_until_direct(&tailscale_bin, &runtime.socket_path, target_ip)
                .await
                .unwrap_or(false);
        let refreshed = query_tailscale_status(&tailscale_bin, &runtime.socket_path).await?;
        let now_direct = resolve_peer(&peer.peer_name, &profiles, &refreshed.peers)
            .is_some_and(|p| p.online && p.is_direct());
        if !ping_ok || !now_direct {
            anyhow::bail!(
                "[StarBridge 合规拦截] 本次连接已启用双向「仅限直连」保护，当前无法与「{}」建立点对点直连，已阻断公网 DERP 中转连接（0 字节业务数据上公网）。",
                peer.peer_name
            );
        }
    }

    let mut tcp = connect_via_socks5_ipv4(&runtime.socks5_addr, target_ip, port).await?;
    let _active_session_guard = acquire_active_session_lock(data_root, &peer.peer_name);

    let mut stdio = StdioBridge {
        stdin: tokio::io::stdin(),
        stdout: tokio::io::stdout(),
    };

    let target_peer_name = peer.peer_name.clone();
    let socket_path = runtime.socket_path.clone();
    let data_root_owned = data_root.to_path_buf();
    let profiles_path = data_root_owned.join(crate::tailscale::DEVICE_PROFILES_JSON_FILE);
    let mut last_profiles_stamp: Option<(Option<std::time::SystemTime>, u64)> =
        tokio::fs::metadata(&profiles_path)
            .await
            .ok()
            .map(|m| (m.modified().ok(), m.len()));
    let mut active_direct_only = must_direct;
    let monitor = async {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.tick().await; // skip immediate tick
        let mut consecutive_query_failures = 0u32;
        loop {
            ticker.tick().await;
            let cur_stamp = tokio::fs::metadata(&profiles_path)
                .await
                .ok()
                .map(|m| (m.modified().ok(), m.len()));
            if cur_stamp != last_profiles_stamp {
                last_profiles_stamp = cur_stamp;
                match read_cached_profiles(&data_root_owned).await {
                    Ok(latest_profiles) => {
                        active_direct_only =
                            effective_direct_only(&self_peer_id, &target_peer_name, &latest_profiles);
                    }
                    Err(_) if active_direct_only => {
                        return;
                    }
                    Err(_) => {}
                }
            }
            if !active_direct_only {
                consecutive_query_failures = 0;
                continue;
            }
            match query_tailscale_status(&tailscale_bin, &socket_path).await {
                Ok(current) => {
                    consecutive_query_failures = 0;
                    let still_direct = current
                        .peers
                        .iter()
                        .find(|p| p.peer_name == target_peer_name)
                        .is_some_and(|p| p.online && p.is_direct());
                    if !still_direct {
                        return;
                    }
                }
                Err(_) => {
                    consecutive_query_failures += 1;
                    if consecutive_query_failures >= 2 {
                        return;
                    }
                }
            }
        }
    };

    tokio::select! {
        res = tokio::io::copy_bidirectional(&mut stdio, &mut tcp) => {
            let _ = res?;
            Ok(())
        }
        _ = monitor => {
            let _ = tcp.shutdown().await;
            anyhow::bail!(
                "[StarBridge 合规熔断] 传输期间已启用双向「仅限直连」保护且与「{}」无点对点直连，为防止数据经公网中转，已立即切断会话。",
                peer.peer_name
            )
        }
    }
}

pub fn locate_system_ssh() -> PathBuf {
    #[cfg(windows)]
    {
        let system_ssh = PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh.exe");
        if system_ssh.is_file() {
            return system_ssh;
        }
        PathBuf::from("ssh.exe")
    }
    #[cfg(not(windows))]
    {
        let usr_ssh = PathBuf::from("/usr/bin/ssh");
        if usr_ssh.is_file() {
            return usr_ssh;
        }
        PathBuf::from("ssh")
    }
}

pub fn locate_system_scp() -> PathBuf {
    #[cfg(windows)]
    {
        let system_scp = PathBuf::from(r"C:\Windows\System32\OpenSSH\scp.exe");
        if system_scp.is_file() {
            return system_scp;
        }
        PathBuf::from("scp.exe")
    }
    #[cfg(not(windows))]
    {
        let usr_scp = PathBuf::from("/usr/bin/scp");
        if usr_scp.is_file() {
            return usr_scp;
        }
        PathBuf::from("scp")
    }
}

pub fn locate_mcp_binary() -> anyhow::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let mcp_name = if cfg!(windows) {
        "starbridge-mcp.exe"
    } else {
        "starbridge-mcp"
    };
    if exe.file_name().and_then(|n| n.to_str()) == Some(mcp_name) {
        return Ok(exe);
    }
    if let Some(dir) = exe.parent() {
        for candidate in [
            dir.join(mcp_name),
            dir.join("bin").join(mcp_name),
        ] {
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    anyhow::bail!("未找到 {mcp_name}，请确认应用安装目录完整")
}

pub fn build_proxy_command_option(mcp_exe: &Path, custom_data_dir: Option<&Path>) -> String {
    // OpenSSH 解析 ProxyCommand 时会先展开 `%` 宏，路径中的字面量 `%` 必须转义为 `%%`。
    let exe_str = mcp_exe.to_string_lossy().replace('%', "%%");
    match custom_data_dir {
        Some(dir) => {
            let dir_str = dir.to_string_lossy().replace('%', "%%");
            format!("ProxyCommand=\"{exe_str}\" --data-dir \"{dir_str}\" proxy %h %p")
        }
        None => format!("ProxyCommand=\"{exe_str}\" proxy %h %p"),
    }
}

async fn read_head_and_tail<R: AsyncRead + Unpin + Send + 'static>(
    mut reader: R,
    head_limit: usize,
    tail_limit: usize,
) -> CapturedStream {
    let mut head = Vec::with_capacity(head_limit.min(8192));
    let mut tail_ring: VecDeque<u8> = VecDeque::with_capacity(tail_limit.min(8192));
    let mut total_bytes: usize = 0;
    let mut chunk = [0u8; 4096];

    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                total_bytes = total_bytes.saturating_add(n);
                let data = &chunk[..n];
                let head_remain = head_limit.saturating_sub(head.len());
                let to_head = data.len().min(head_remain);
                if to_head > 0 {
                    head.extend_from_slice(&data[..to_head]);
                }
                let rest = &data[to_head..];
                if !rest.is_empty() && tail_limit > 0 {
                    if rest.len() >= tail_limit {
                        tail_ring.clear();
                        tail_ring.extend(&rest[rest.len() - tail_limit..]);
                    } else {
                        let overflow = tail_ring
                            .len()
                            .saturating_add(rest.len())
                            .saturating_sub(tail_limit);
                        for _ in 0..overflow {
                            tail_ring.pop_front();
                        }
                        tail_ring.extend(rest.iter().copied());
                    }
                }
            }
        }
    }

    CapturedStream {
        head,
        tail: tail_ring.into_iter().collect(),
        total_bytes,
    }
}

pub async fn execute_ssh_command(
    data_root: &Path,
    explicit_data_dir: Option<&Path>,
    args: SshExecArgs,
) -> anyhow::Result<SshExecResult> {
    let _runtime = read_runtime_info(data_root).await?;
    let profiles = read_cached_profiles(data_root).await?;
    let status = query_tailscale_status(Path::new(&_runtime.tailscale_bin), &_runtime.socket_path).await?;

    let target = resolve_ssh_target(&args.device, &profiles, &status)?;
    if args.command.trim().is_empty() {
        anyhow::bail!("command 不能为空");
    }
    let effective_command =
        wrap_command_with_cwd(&args.command, args.cwd.as_deref(), &target.os)?;

    let ssh_user = args
        .ssh_user
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if target.ssh_user.is_empty() {
                starbridge_protocol::EMBEDDED_SSH_USER.to_string()
            } else {
                target.ssh_user.clone()
            }
        });
    let port = args.port.unwrap_or(starbridge_protocol::EMBEDDED_SSH_PORT);
    if port == 0 {
        anyhow::bail!("无效的 SSH 端口: 0");
    }
    let timeout_secs = args.timeout_secs.unwrap_or(30);
    if !(1..=300).contains(&timeout_secs) {
        anyhow::bail!("timeout_secs 必须在 1 到 300 秒之间");
    }

    let mcp_exe = locate_mcp_binary()?;
    let proxy_opt = build_proxy_command_option(&mcp_exe, explicit_data_dir);
    let ssh_bin = locate_system_ssh();
    if let Err(err) = crate::account::ensure_system_ssh_available(&ssh_bin) {
        tracing::error!(ssh_bin = %ssh_bin.display(), error = %err, "MCP remote_ssh_exec 失败：系统未安装原生 ssh 客户端");
        return Err(err);
    }

    let client_key = crate::sshd::client_private_key_path(data_root);
    let mut cmd = Command::new(&ssh_bin);
    crate::tailscale::clear_proxy_env(&mut cmd);
    if client_key.is_file() {
        cmd.arg("-i")
            .arg(&client_key)
            .arg("-o")
            .arg("IdentitiesOnly=yes");
    }
    cmd.arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("StrictHostKeyChecking=accept-new")
        .arg("-o")
        .arg("ConnectTimeout=10")
        .arg("-o")
        .arg("ServerAliveInterval=15")
        .arg("-o")
        .arg(proxy_opt)
        .arg("-p")
        .arg(port.to_string())
        .arg(format!("{ssh_user}@{}", target.peer_id))
        .arg("--")
        .arg(&effective_command)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd
        .spawn()
        .map_err(|err| anyhow::anyhow!("启动系统 ssh 客户端 ({}) 失败: {err}", ssh_bin.display()))?;
    let stdout_pipe = child.stdout.take().expect("piped stdout");
    let stderr_pipe = child.stderr.take().expect("piped stderr");

    let out_task = tokio::spawn(read_head_and_tail(
        stdout_pipe,
        MAX_OUTPUT_HEAD_BYTES,
        MAX_OUTPUT_TAIL_BYTES,
    ));
    let err_task = tokio::spawn(read_head_and_tail(
        stderr_pipe,
        MAX_OUTPUT_HEAD_BYTES,
        MAX_OUTPUT_TAIL_BYTES,
    ));

    let (exit_code, timed_out) =
        match tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait()).await {
            Ok(Ok(status)) => (status.code(), false),
            Ok(Err(err)) => anyhow::bail!("等待 ssh 子进程失败: {err}"),
            Err(_) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                (None, true)
            }
        };

    let raw_out = out_task.await.unwrap_or_default();
    let raw_err = err_task.await.unwrap_or_default();
    let stdout_bytes = raw_out.total_bytes;
    let stderr_bytes = raw_err.total_bytes;
    let (stdout, out_trunc) =
        format_captured_stream(&raw_out, MAX_OUTPUT_HEAD_BYTES, MAX_OUTPUT_TAIL_BYTES);
    let (stderr, err_trunc) =
        format_captured_stream(&raw_err, MAX_OUTPUT_HEAD_BYTES, MAX_OUTPUT_TAIL_BYTES);

    let hint = if exit_code == Some(255) && stderr.contains("Permission denied") {
        Some(format!(
            "远端设备「{}」拒绝了免密公钥认证。请确认双方均已登录同一 StarBridge 账号并升级至支持内置 SSHD 的版本，等待几秒公钥同步后再重试。",
            target.display_name
        ))
    } else {
        None
    };

    Ok(SshExecResult {
        device: target.display_name,
        peer_id: target.peer_id,
        exit_code,
        timed_out,
        truncated: out_trunc || err_trunc,
        stdout_bytes,
        stderr_bytes,
        stdout,
        stderr,
        hint,
    })
}

/// 判断路径是否为根目录或无需创建的占位目录（如 `/`、`C:`、`C:/`、`.`）。
fn is_root_or_trivial_dir(path: &str, is_windows: bool) -> bool {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == "/" || trimmed == "~" {
        return true;
    }
    if is_windows {
        let b = trimmed.as_bytes();
        if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            return true;
        }
        if b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'/' || b[2] == b'\\') {
            return true;
        }
    }
    false
}

/// 从远端上传目标路径提取需要预先确保存在的远端目录：
/// - 若 `remote_path` 以 `/` 或 `\` 结尾，表示显式指定远端目录，返回该目录本身；
/// - 否则返回其父目录（兼容 Windows 盘符、正/反斜杠及中文/Emoji 路径）。
pub fn extract_remote_parent_dir(remote_path: &str, target_os: &str) -> Option<String> {
    let is_windows = target_os.eq_ignore_ascii_case("windows");
    let trimmed = remote_path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = if is_windows {
        trimmed.replace('\\', "/")
    } else {
        trimmed.to_string()
    };

    let candidate = if normalized.ends_with('/') {
        normalized.trim_end_matches('/').to_string()
    } else if let Some(idx) = normalized.rfind('/') {
        normalized[..idx].trim_end_matches('/').to_string()
    } else {
        return None;
    };

    if is_root_or_trivial_dir(&candidate, is_windows) {
        None
    } else {
        Some(candidate)
    }
}

/// 生成跨平台的远端幂等建目录命令（支持空格、中文、Emoji 与 Windows 盘符路径）。
pub fn build_mkdir_command(dir: &str, target_os: &str) -> anyhow::Result<String> {
    let trimmed = dir.trim();
    if trimmed.is_empty() {
        anyhow::bail!("远端待创建目录不能为空");
    }
    if trimmed.chars().any(|c| matches!(c, '\0' | '\r' | '\n')) {
        anyhow::bail!("远端目录路径包含非法控制字符");
    }
    if target_os.eq_ignore_ascii_case("windows") {
        if let Some(rest) = trimmed.strip_prefix("~/").or_else(|| trimmed.strip_prefix("~\\")) {
            let rest_escaped = rest.replace('/', "\\").replace('\'', "''");
            return Ok(format!(
                "New-Item -ItemType Directory -Force -Path (Join-Path $HOME '{rest_escaped}') | Out-Null"
            ));
        }
        let escaped = trimmed.replace('\'', "''");
        Ok(format!(
            "New-Item -ItemType Directory -Force -Path '{escaped}' | Out-Null"
        ))
    } else if trimmed == "~" || trimmed == "~/" {
        Ok("mkdir -p -- \"$HOME\"".to_string())
    } else if let Some(rest) = trimmed.strip_prefix("~/") {
        let escaped = rest.replace('\'', "'\\''");
        Ok(format!("mkdir -p -- \"$HOME\"/'{escaped}'"))
    } else {
        let escaped = trimmed.replace('\'', "'\\''");
        Ok(format!("mkdir -p -- '{escaped}'"))
    }
}

#[allow(clippy::too_many_arguments)]
async fn ensure_remote_directory(
    client_key: Option<&Path>,
    proxy_opt: &str,
    port: u16,
    ssh_user: &str,
    peer_id: &str,
    target_os: &str,
    remote_dir: &str,
    timeout_secs: u64,
) -> anyhow::Result<()> {
    let ssh_bin = locate_system_ssh();
    if crate::account::ensure_system_ssh_available(&ssh_bin).is_err() {
        return Ok(());
    }
    let mkdir_cmd = build_mkdir_command(remote_dir, target_os)?;
    let mut cmd = Command::new(&ssh_bin);
    crate::tailscale::clear_proxy_env(&mut cmd);
    if let Some(key) = client_key {
        cmd.arg("-i")
            .arg(key)
            .arg("-o")
            .arg("IdentitiesOnly=yes");
    }
    cmd.arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("StrictHostKeyChecking=accept-new")
        .arg("-o")
        .arg("ConnectTimeout=10")
        .arg("-o")
        .arg("ServerAliveInterval=15")
        .arg("-o")
        .arg(proxy_opt)
        .arg("-p")
        .arg(port.to_string())
        .arg(format!("{ssh_user}@{peer_id}"))
        .arg("--")
        .arg(&mkdir_cmd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let child = cmd.spawn().map_err(|err| {
        anyhow::anyhow!("上传前自动创建远端父目录「{remote_dir}」时启动 ssh 失败: {err}")
    })?;
    let output = tokio::time::timeout(Duration::from_secs(timeout_secs.min(30)), child.wait_with_output())
        .await
        .map_err(|_| anyhow::anyhow!("上传前自动创建远端父目录「{remote_dir}」超时"))?
        .map_err(|err| anyhow::anyhow!("等待远端建目录命令完成失败: {err}"))?;

    if !output.status.success() {
        let err_text = decode_bytes_utf8_or_gbk(&output.stderr);
        anyhow::bail!(
            "上传前自动创建远端父目录「{remote_dir}」失败 (exit={:?}): {}",
            output.status.code(),
            err_text.trim()
        );
    }
    Ok(())
}

fn sanitize_local_scp_path(local_path: &str) -> String {
    if local_path.starts_with('-') {
        return format!("./{local_path}");
    }
    let bytes = local_path.as_bytes();
    let is_windows_drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'/' || bytes[2] == b'\\');
    if !is_windows_drive && !local_path.starts_with('/') && !local_path.starts_with("./") {
        let first_sep = local_path.find(['/', '\\']).unwrap_or(local_path.len());
        if local_path[..first_sep].contains(':') {
            return format!("./{local_path}");
        }
    }
    local_path.to_string()
}

/// 构建系统 `scp` 命令参数（复用现有 2222 SFTP 通道与 `starbridge-mcp proxy`，自动继承 `direct_only` 合规熔断）。
#[allow(clippy::too_many_arguments)]
pub fn build_scp_args(
    client_key: Option<&Path>,
    proxy_opt: &str,
    port: u16,
    ssh_user: &str,
    peer_id: &str,
    target_os: &str,
    local_path: &str,
    remote_path: &str,
    recursive: bool,
    upload: bool,
) -> Vec<String> {
    let mut args = Vec::with_capacity(22);
    if recursive {
        args.push("-r".into());
    }
    args.push("-P".into());
    args.push(port.to_string());
    if let Some(key) = client_key {
        args.push("-i".into());
        args.push(key.to_string_lossy().into_owned());
        args.push("-o".into());
        args.push("IdentitiesOnly=yes".into());
    }
    args.push("-o".into());
    args.push("BatchMode=yes".into());
    args.push("-o".into());
    args.push("StrictHostKeyChecking=accept-new".into());
    args.push("-o".into());
    args.push("ConnectTimeout=10".into());
    args.push("-o".into());
    args.push("ServerAliveInterval=15".into());
    args.push("-o".into());
    args.push(proxy_opt.to_string());
    args.push("--".into());

    let safe_local = sanitize_local_scp_path(local_path);
    let normalized_remote = if target_os.eq_ignore_ascii_case("windows") {
        remote_path.replace('\\', "/")
    } else {
        remote_path.to_string()
    };
    let remote_spec = format!("{ssh_user}@{peer_id}:{normalized_remote}");
    if upload {
        args.push(safe_local);
        args.push(remote_spec);
    } else {
        args.push(remote_spec);
        args.push(safe_local);
    }
    args
}

async fn execute_file_transfer(
    data_root: &Path,
    explicit_data_dir: Option<&Path>,
    device: &str,
    local_path: &str,
    remote_path: &str,
    recursive: bool,
    port: Option<u16>,
    timeout_secs: Option<u64>,
    upload: bool,
) -> anyhow::Result<FileTransferResult> {
    let _runtime = read_runtime_info(data_root).await?;
    let profiles = read_cached_profiles(data_root).await?;
    let status =
        query_tailscale_status(Path::new(&_runtime.tailscale_bin), &_runtime.socket_path).await?;
    let target = resolve_ssh_target(device, &profiles, &status)?;

    let local_trimmed = local_path.trim();
    let remote_trimmed = remote_path.trim();
    if local_trimmed.is_empty() || remote_trimmed.is_empty() {
        anyhow::bail!("local_path 与 remote_path 均不能为空");
    }
    if upload {
        let local_meta = tokio::fs::metadata(local_trimmed).await.map_err(|err| {
            anyhow::anyhow!("本机待上传路径「{local_trimmed}」不可访问: {err}")
        })?;
        if local_meta.is_dir() && !recursive {
            anyhow::bail!("本机路径「{local_trimmed}」是一个目录，请将 recursive 设为 true 后再上传");
        }
    } else if let Some(parent) = Path::new(local_trimmed).parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            tokio::fs::create_dir_all(parent).await.map_err(|err| {
                anyhow::anyhow!("创建本机目标父目录「{}」失败: {err}", parent.display())
            })?;
        }
    }

    let port = port.unwrap_or(starbridge_protocol::EMBEDDED_SSH_PORT);
    if port == 0 {
        anyhow::bail!("无效的 SSH 端口: 0");
    }
    let timeout_secs = timeout_secs.unwrap_or(120);
    if !(1..=600).contains(&timeout_secs) {
        anyhow::bail!("timeout_secs 必须在 1 到 600 秒之间");
    }

    let mcp_exe = locate_mcp_binary()?;
    let proxy_opt = build_proxy_command_option(&mcp_exe, explicit_data_dir);
    let scp_bin = locate_system_scp();
    if let Err(err) = crate::account::ensure_system_ssh_available(&scp_bin) {
        tracing::error!(scp_bin = %scp_bin.display(), error = %err, "MCP 文件传输失败：系统未安装原生 scp 客户端");
        return Err(anyhow::anyhow!(
            "系统未找到原生 scp 客户端（{}），请确认已安装 OpenSSH Client",
            scp_bin.display()
        ));
    }

    let client_key = crate::sshd::client_private_key_path(data_root);
    let key_opt = client_key.is_file().then_some(client_key.as_path());
    let raw_ssh_user = if target.ssh_user.is_empty() {
        starbridge_protocol::EMBEDDED_SSH_USER
    } else {
        target.ssh_user.as_str()
    };
    let ssh_user_validated = crate::account::validate_ssh_user_token(raw_ssh_user)?;
    let ssh_user = ssh_user_validated.as_str();

    if upload {
        let dir_probe_path = if recursive {
            remote_trimmed.trim_end_matches(['/', '\\'])
        } else {
            remote_trimmed
        };
        if let Some(remote_parent) = extract_remote_parent_dir(dir_probe_path, &target.os) {
            ensure_remote_directory(
                key_opt,
                &proxy_opt,
                port,
                ssh_user,
                &target.peer_id,
                &target.os,
                &remote_parent,
                timeout_secs,
            )
            .await?;
        }
    }

    let scp_args = build_scp_args(
        key_opt,
        &proxy_opt,
        port,
        ssh_user,
        &target.peer_id,
        &target.os,
        local_trimmed,
        remote_trimmed,
        recursive,
        upload,
    );

    let mut cmd = Command::new(&scp_bin);
    crate::tailscale::clear_proxy_env(&mut cmd);
    cmd.args(&scp_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd.spawn().map_err(|err| {
        anyhow::anyhow!("启动系统 scp 客户端 ({}) 失败: {err}", scp_bin.display())
    })?;
    let stdout_pipe = child.stdout.take().expect("piped stdout");
    let stderr_pipe = child.stderr.take().expect("piped stderr");

    let _out_task = tokio::spawn(read_head_and_tail(stdout_pipe, 4096, 4096));
    let err_task = tokio::spawn(read_head_and_tail(
        stderr_pipe,
        MAX_OUTPUT_HEAD_BYTES,
        MAX_OUTPUT_TAIL_BYTES,
    ));

    let (exit_code, timed_out) =
        match tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait()).await {
            Ok(Ok(status)) => (status.code(), false),
            Ok(Err(err)) => anyhow::bail!("等待 scp 子进程失败: {err}"),
            Err(_) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                (None, true)
            }
        };

    let raw_err = err_task.await.unwrap_or_default();
    let (stderr, _) =
        format_captured_stream(&raw_err, MAX_OUTPUT_HEAD_BYTES, MAX_OUTPUT_TAIL_BYTES);
    let ok = !timed_out && exit_code == Some(0);
    let hint = if exit_code == Some(255) && stderr.contains("Permission denied") {
        Some(format!(
            "远端设备「{}」拒绝了免密公钥认证。请确认双方均已登录同一 StarBridge 账号并升级至支持内置 SSHD 的版本。",
            target.display_name
        ))
    } else if !ok && !recursive && stderr.to_ascii_lowercase().contains("not a regular file") {
        Some("远端路径可能是目录，请将 recursive 设为 true 后重试。".into())
    } else {
        None
    };

    Ok(FileTransferResult {
        direction: if upload { "upload" } else { "download" }.into(),
        device: target.display_name,
        peer_id: target.peer_id,
        local_path: local_trimmed.to_string(),
        remote_path: remote_trimmed.to_string(),
        recursive,
        ok,
        exit_code,
        timed_out,
        stderr,
        hint,
    })
}

const MCP_SERVER_INSTRUCTIONS: &str = "StarBridge connects your own computers (Windows/macOS/Linux) over an encrypted peer-to-peer mesh with passwordless embedded SSH & SFTP.\n\
Best practices:\n\
1. Call `list_remote_devices` first to discover online devices, their `os`, `default_shell` (`powershell` / `zsh` / `bash` / `sh`), `arch`, `note`, and `connection_mode` (`standby` means online & ready to wake on demand).\n\
2. `remote_ssh_exec` is STATELESS per call: `cd` and `export` do NOT persist across calls. Always pass the `cwd` parameter instead of manually prefixing `cd`/`Set-Location`, and match syntax to the target's `default_shell` (e.g. Windows PowerShell 5.1 does not support `&&`, use `;`). Do NOT override `ssh_user` or `port` in embedded passwordless mode.\n\
3. For transferring files or directories between local and remote machines, ALWAYS use `remote_upload_file` / `remote_download_file` (runs directly over SFTP with 0 token cost for file contents) instead of encoding files into `remote_ssh_exec`.\n\
4. Long `stdout`/`stderr` (> 64 KB) is head+tail truncated (keeping 16 KB head + 48 KB tail) with original `stdout_bytes`/`stderr_bytes` reported.";

pub fn tools_list_result() -> Value {
    json!({
        "tools": [
            {
                "name": "list_remote_devices",
                "description": "列出当前 StarBridge 账号下所有在线/离线电脑（含业务名称、备注、OS 系统类型、默认 Shell、CPU 架构、连接模式与可选延迟）。说明：connection_mode 为 standby 表示设备在线待命、尚未建立点对点通道，直接调用执行或传输工具时会自动按需唤醒；仅测速或通信后才附带 latency_ms。",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            },
            {
                "name": "remote_ssh_exec",
                "description": "通过 StarBridge 加密通道在用户的另一台远端电脑上免密执行单次 Shell 命令（每次调用独立无状态，cd/export 不会延续到下一次调用；请优先使用 cwd 参数指定工作目录，并按 list_remote_devices 返回的 default_shell 编写语法）。内置免密模式下请省略 ssh_user 与 port，不要自行覆盖。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "device": {
                            "type": "string",
                            "description": "目标设备的业务名称（如 \"公司 Mac\"，大小写不敏感）或底层 peer_id（由 list_remote_devices 返回）"
                        },
                        "command": {
                            "type": "string",
                            "description": "要在远端电脑执行的 Shell 命令"
                        },
                        "cwd": {
                            "type": "string",
                            "description": "可选：远端执行命令前自动切换的工作目录（跨 Windows/macOS/Linux 自动处理引号与跨盘符）"
                        },
                        "ssh_user": {
                            "type": "string",
                            "description": "可选：仅连接外部自定义 SSH 服务时使用；内置免密模式下请务必省略，切勿改成远端系统用户名"
                        },
                        "port": {
                            "type": "integer",
                            "description": "可选：远端内置 SSHD 端口，默认 2222；内置免密模式下请省略",
                            "default": 2222,
                            "minimum": 1,
                            "maximum": 65535
                        },
                        "timeout_secs": {
                            "type": "integer",
                            "description": "可选：命令超时秒数，默认 30，范围 1..=300",
                            "default": 30,
                            "minimum": 1,
                            "maximum": 300
                        }
                    },
                    "required": ["device", "command"],
                    "additionalProperties": false
                }
            },
            {
                "name": "remote_upload_file",
                "description": "通过 StarBridge 内置 SFTP 加密通道将本机文件或目录直接上传到另一台远端电脑（二进制直传、0 token 消耗，自动遵守双向仅限直连策略，上传前自动创建缺失的远端父目录）。注意：recursive=true 时遵循 scp -r 落盘语义——若远端目标目录已存在，本地文件夹会作为子目录落在其下（如上传 my_app 到已存在的 C:/test/bin 会落在 C:/test/bin/my_app/）；若远端目标路径尚不存在，则直接以该路径命名创建。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "device": {
                            "type": "string",
                            "description": "目标设备的业务名称或 peer_id"
                        },
                        "local_path": {
                            "type": "string",
                            "description": "本机待上传的文件或目录路径"
                        },
                        "remote_path": {
                            "type": "string",
                            "description": "远端目标文件或目录路径（如 /tmp/report.md 或 C:/Users/name/Desktop/report.md；缺失的父目录会自动创建，以 / 结尾表示显式目标目录）"
                        },
                        "recursive": {
                            "type": "boolean",
                            "description": "可选：上传整个目录时设为 true，默认 false。遵循 scp -r 语义：目标目录已存在时会将本机目录作为子目录放入其中，不存在时则以目标路径直接创建",
                            "default": false
                        },
                        "port": {
                            "type": "integer",
                            "description": "可选：远端内置 SSHD 端口，默认 2222",
                            "default": 2222,
                            "minimum": 1,
                            "maximum": 65535
                        },
                        "timeout_secs": {
                            "type": "integer",
                            "description": "可选：传输超时秒数，默认 120，范围 1..=600",
                            "default": 120,
                            "minimum": 1,
                            "maximum": 600
                        }
                    },
                    "required": ["device", "local_path", "remote_path"],
                    "additionalProperties": false
                }
            },
            {
                "name": "remote_download_file",
                "description": "通过 StarBridge 内置 SFTP 加密通道将远端电脑上的文件或目录直接下载到本机（二进制直传、0 token 消耗，自动遵守双向仅限直连策略）。如不确定远端文件路径，请先用 remote_ssh_exec 查询目录。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "device": {
                            "type": "string",
                            "description": "目标设备的业务名称或 peer_id"
                        },
                        "remote_path": {
                            "type": "string",
                            "description": "远端待下载的文件或目录路径"
                        },
                        "local_path": {
                            "type": "string",
                            "description": "本机保存路径（父目录不存在时会自动创建）"
                        },
                        "recursive": {
                            "type": "boolean",
                            "description": "可选：下载整个目录时设为 true，默认 false",
                            "default": false
                        },
                        "port": {
                            "type": "integer",
                            "description": "可选：远端内置 SSHD 端口，默认 2222",
                            "default": 2222,
                            "minimum": 1,
                            "maximum": 65535
                        },
                        "timeout_secs": {
                            "type": "integer",
                            "description": "可选：传输超时秒数，默认 120，范围 1..=600",
                            "default": 120,
                            "minimum": 1,
                            "maximum": 600
                        }
                    },
                    "required": ["device", "remote_path", "local_path"],
                    "additionalProperties": false
                }
            }
        ]
    })
}

pub async fn handle_jsonrpc_message(
    data_root: &Path,
    explicit_data_dir: Option<&Path>,
    request: Value,
) -> Option<Value> {
    let obj = request.as_object()?;
    let id = obj.get("id").cloned();
    let method = obj.get("method").and_then(Value::as_str).unwrap_or("");

    // Notifications (no `id` field) must not produce a JSON-RPC response.
    let id = id?;

    match method {
        "initialize" => {
            let client_ver = obj
                .get("params")
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str)
                .unwrap_or(MCP_PROTOCOL_VERSION);
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": client_ver,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "starbridge-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": MCP_SERVER_INSTRUCTIONS
                }
            }))
        }
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": tools_list_result()
        })),
        "tools/call" => {
            let params = obj.get("params").cloned().unwrap_or(Value::Null);
            let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let arguments = params.get("arguments").cloned().unwrap_or_else(|| json!({}));

            let tool_outcome: anyhow::Result<String> = match tool_name {
                "list_remote_devices" => async {
                    let runtime = read_runtime_info(data_root).await?;
                    let profiles = read_cached_profiles(data_root).await?;
                    let probes = read_ping_probes(data_root).await;
                    let status = query_tailscale_status(
                        Path::new(&runtime.tailscale_bin),
                        &runtime.socket_path,
                    )
                    .await?;
                    let list = build_device_list_with_probes(&runtime, &profiles, &status, &probes);
                    Ok(serde_json::to_string_pretty(&list)?)
                }
                .await,
                "remote_ssh_exec" => async {
                    let parsed: SshExecArgs = serde_json::from_value(arguments)
                        .map_err(|err| anyhow::anyhow!("remote_ssh_exec 参数格式错误: {err}"))?;
                    let res = execute_ssh_command(data_root, explicit_data_dir, parsed).await?;
                    Ok(serde_json::to_string_pretty(&res)?)
                }
                .await,
                "remote_upload_file" => async {
                    let parsed: UploadFileArgs = serde_json::from_value(arguments)
                        .map_err(|err| anyhow::anyhow!("remote_upload_file 参数格式错误: {err}"))?;
                    let res = execute_file_transfer(
                        data_root,
                        explicit_data_dir,
                        &parsed.device,
                        &parsed.local_path,
                        &parsed.remote_path,
                        parsed.recursive,
                        parsed.port,
                        parsed.timeout_secs,
                        true,
                    )
                    .await?;
                    Ok(serde_json::to_string_pretty(&res)?)
                }
                .await,
                "remote_download_file" => async {
                    let parsed: DownloadFileArgs = serde_json::from_value(arguments)
                        .map_err(|err| anyhow::anyhow!("remote_download_file 参数格式错误: {err}"))?;
                    let res = execute_file_transfer(
                        data_root,
                        explicit_data_dir,
                        &parsed.device,
                        &parsed.local_path,
                        &parsed.remote_path,
                        parsed.recursive,
                        parsed.port,
                        parsed.timeout_secs,
                        false,
                    )
                    .await?;
                    Ok(serde_json::to_string_pretty(&res)?)
                }
                .await,
                unknown => {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32602,
                            "message": format!("未知的 MCP 工具: {unknown}")
                        }
                    }));
                }
            };

            match tool_outcome {
                Ok(text) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": text
                            }
                        ],
                        "isError": false
                    }
                })),
                Err(err) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": format!("{err:#}")
                            }
                        ],
                        "isError": true
                    }
                })),
            }
        }
        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": format!("不支持的方法: {method}")
            }
        })),
    }
}

/// Run MCP JSON-RPC 2.0 server over `stdio` (newline-delimited JSON-RPC messages).
pub async fn run_mcp_stdio(
    data_root: &Path,
    explicit_data_dir: Option<&Path>,
) -> anyhow::Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut reader = BufReader::new(stdin);
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Also transparently handle optional `Content-Length: N` LSP-style framing if sent by older hosts.
        let payload = if let Some(rest) = trimmed.strip_prefix("Content-Length:") {
            let Ok(len) = rest.trim().parse::<usize>() else {
                continue;
            };
            loop {
                line.clear();
                if reader.read_line(&mut line).await? == 0 || line.trim().is_empty() {
                    break;
                }
            }
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body).await?;
            String::from_utf8_lossy(&body).into_owned()
        } else {
            trimmed.to_string()
        };

        let parsed: Value = match serde_json::from_str(&payload) {
            Ok(v) => v,
            Err(err) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32700,
                        "message": format!("JSON 解析错误: {err}")
                    }
                });
                let mut out = serde_json::to_vec(&err_resp)?;
                out.push(b'\n');
                stdout.write_all(&out).await?;
                stdout.flush().await?;
                continue;
            }
        };

        if let Some(resp) = handle_jsonrpc_message(data_root, explicit_data_dir, parsed).await {
            let mut out = serde_json::to_vec(&resp)?;
            out.push(b'\n');
            stdout.write_all(&out).await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_truncation_never_splits_multibyte_characters() {
        let short = "hello 侠客喵";
        let (s, trunc) = truncate_utf8_bytes(short.as_bytes(), 64);
        assert_eq!(s, short);
        assert!(!trunc);

        // "侠客喵" = 9 UTF-8 bytes (3 bytes per CJK char). Cutting at 4, 5, 7, or 8 bytes must never produce U+FFFD!
        let cjk = "侠客喵";
        for cut in 1..cjk.len() {
            let (out, was_trunc) = truncate_utf8_bytes(cjk.as_bytes(), cut);
            assert!(was_trunc);
            assert!(!out.contains('\u{FFFD}'), "cut={cut} produced replacement char: {out}");
            assert!(cjk.starts_with(&out));
        }
        assert_eq!(truncate_utf8_bytes(cjk.as_bytes(), 5), ("侠".into(), true));
        assert_eq!(truncate_utf8_bytes(cjk.as_bytes(), 6), ("侠客".into(), true));
    }

    #[test]
    fn resolve_peer_and_bidirectional_direct_only_work_across_display_names() {
        let mut profiles = HashMap::new();
        profiles.insert(
            "zack-mbp".into(),
            DeviceProfile {
                peer_name: "zack-mbp".into(),
                display_name: "家里Mac".into(),
                note: String::new(),
                direct_only: false,
                ssh_user: "starbridge".into(),
                ssh_public_key: String::new(),
                default_shell: "zsh".into(),
                arch: "aarch64".into(),
                os_version: "macOS 27".into(),
                client_version: "0.3.3".into(),
                updated_at: 1,
            },
        );
        profiles.insert(
            "win-9c4e12".into(),
            DeviceProfile {
                peer_name: "win-9c4e12".into(),
                display_name: "侠客喵".into(),
                note: "公司内网开发机".into(),
                direct_only: true,
                ssh_user: "starbridge".into(),
                ssh_public_key: String::new(),
                default_shell: "powershell".into(),
                arch: "x86_64".into(),
                os_version: "Windows 11".into(),
                client_version: "0.3.3".into(),
                updated_at: 2,
            },
        );

        let peers = vec![ParsedPeerNode {
            peer_name: "win-9c4e12".into(),
            dns_name: "win-9c4e12.starbridge.internal.".into(),
            host_name: "DESKTOP-COMPANY".into(),
            os: "windows".into(),
            online: true,
            cur_addr: "192.168.1.50:41641".into(),
            relay: "hkg".into(),
            ipv4: Some(Ipv4Addr::new(100, 64, 0, 9)),
        }];

        assert_eq!(resolve_peer(" 侠客喵 ", &profiles, &peers).unwrap().peer_name, "win-9c4e12");
        assert_eq!(resolve_peer("WIN-9C4E12", &profiles, &peers).unwrap().peer_name, "win-9c4e12");
        assert_eq!(resolve_peer("100.64.0.9", &profiles, &peers).unwrap().peer_name, "win-9c4e12");
        assert!(resolve_peer("不存在的机器", &profiles, &peers).is_none());

        // Bidirectional `direct_only`: either side having `direct_only = true` enforces direct mode!
        assert!(effective_direct_only("zack-mbp", "win-9c4e12", &profiles));
        assert!(effective_direct_only("win-9c4e12", "zack-mbp", &profiles));
        assert!(!effective_direct_only("zack-mbp", "zack-mbp", &profiles));

        // Verify `list_remote_devices` never leaks 100.64.x.y internal Tailscale IPv4!
        let status = ParsedTailscaleStatus {
            backend_state: "Running".into(),
            self_node: Some(ParsedPeerNode {
                peer_name: "zack-mbp".into(),
                dns_name: "zack-mbp.starbridge.internal.".into(),
                host_name: "zack-mbp".into(),
                os: "macOS".into(),
                online: true,
                cur_addr: String::new(),
                relay: "hkg".into(),
                ipv4: Some(Ipv4Addr::new(100, 64, 0, 1)),
            }),
            peers,
        };
        let rt = TailscaleRuntimeInfo {
            socks5_addr: "127.0.0.1:50000".into(),
            socket_path: "sock".into(),
            tailscale_bin: "tailscale".into(),
            self_peer_name: "zack-mbp".into(),
            pid: 1,
            updated_at: 1,
        };
        let mut probes = HashMap::new();
        probes.insert(
            "win-9c4e12".into(),
            PeerPingProbe {
                mode: "lan_direct".into(),
                latency_ms: Some(1),
                probed_at: 1_800_000_000,
            },
        );
        let list = build_device_list_with_probes(&rt, &profiles, &status, &probes);
        let serialized = serde_json::to_string(&list).unwrap();
        assert!(!serialized.contains("100.64."));
        assert_eq!(list.self_device.name, "家里Mac");
        assert_eq!(list.self_device.default_shell, "zsh");
        assert_eq!(list.self_device.arch, "aarch64");
        assert_eq!(list.self_device.os_version, "macOS 27");
        assert_eq!(list.self_device.client_version, "0.3.3");
        assert_eq!(list.peers[0].name, "侠客喵");
        assert_eq!(list.peers[0].note, "公司内网开发机");
        assert_eq!(list.peers[0].default_shell, "powershell");
        assert_eq!(list.peers[0].arch, "x86_64");
        assert_eq!(list.peers[0].os_version, "Windows 11");
        assert_eq!(list.peers[0].client_version, "0.3.3");
        assert_eq!(list.peers[0].connection_mode, "lan_direct");
        assert_eq!(list.peers[0].latency_ms, Some(1));

        // 未知设备报错应附带当前在线设备列表，便于 AI 自愈
        let err = resolve_ssh_target("不存在的机器", &profiles, &status).unwrap_err();
        assert!(err.to_string().contains("侠客喵 (win-9c4e12)"));
    }

    #[test]
    fn head_and_tail_truncation_keeps_both_ends_and_handles_utf8() {
        let mut payload = String::from("HEAD_START_开头中文\n");
        for i in 0..200 {
            payload.push_str(&format!("middle-line-{i:03}-星桥日志\n"));
        }
        payload.push_str("TAIL_END_最终报错信息");
        let (out, trunc) = truncate_head_and_tail_bytes(payload.as_bytes(), 40, 50);
        assert!(trunc);
        assert!(out.contains("HEAD_START_"));
        assert!(out.contains("TAIL_END_最终报错信息"));
        assert!(out.contains("已省略中间"));
        assert!(!out.contains('\u{FFFD}'));
    }

    #[test]
    fn wrap_command_with_cwd_handles_windows_and_posix() {
        assert_eq!(
            wrap_command_with_cwd("git status", None, "windows").unwrap(),
            "git status"
        );
        let win_cmd =
            wrap_command_with_cwd("cargo test", Some(r"E:\Work\it's 中文"), "windows").unwrap();
        assert!(win_cmd.starts_with("Set-Location -LiteralPath 'E:\\Work\\it''s 中文';"));
        assert!(win_cmd.contains("cargo test"));

        let mac_cmd =
            wrap_command_with_cwd("ls -la", Some("/Users/didi/my 'repo'"), "macOS").unwrap();
        assert!(mac_cmd.starts_with("cd -- '/Users/didi/my '\\''repo'\\''' && {\n"));
        assert!(mac_cmd.contains("ls -la"));

        assert!(wrap_command_with_cwd("pwd", Some("/tmp\nrm -rf /"), "linux").is_err());
    }

    #[test]
    fn build_scp_args_supports_upload_download_and_windows_paths() {
        let up = build_scp_args(
            Some(Path::new("/keys/id_ed25519")),
            "ProxyCommand=\"mcp\" proxy %h %p",
            2222,
            "starbridge",
            "win-dev",
            "windows",
            "/tmp/local.zip",
            r"C:\Users\zack\Desktop\local.zip",
            false,
            true,
        );
        assert!(!up.contains(&"-r".to_string()));
        assert_eq!(up[up.len() - 2], "/tmp/local.zip");
        assert_eq!(
            up[up.len() - 1],
            "starbridge@win-dev:C:/Users/zack/Desktop/local.zip"
        );

        let dn = build_scp_args(
            None,
            "ProxyCommand=\"mcp\" proxy %h %p",
            2222,
            "starbridge",
            "mac-dev",
            "macOS",
            r"D:\out",
            "/tmp/dist",
            true,
            false,
        );
        assert_eq!(dn[0], "-r");
        assert_eq!(dn[dn.len() - 2], "starbridge@mac-dev:/tmp/dist");
        assert_eq!(dn[dn.len() - 1], r"D:\out");
    }

    #[test]
    fn active_session_lock_tracks_live_and_cleans_stale_files() {
        let root = std::env::temp_dir().join(format!("starbridge-sess-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();

        assert!(list_active_session_peers(&root).is_empty());

        let guard = acquire_active_session_lock(&root, "didi-mac").expect("lock acquired");
        let active = list_active_session_peers(&root);
        assert!(active.contains("didi-mac"));

        drop(guard);
        assert!(list_active_session_peers(&root).is_empty());

        // 模拟异常崩溃遗留的未上锁空文件，应被自动清理且不视作活跃。
        let stale = root.join(ACTIVE_SESSIONS_DIR).join("ghost-pc.99999.dead.lock");
        std::fs::create_dir_all(stale.parent().unwrap()).unwrap();
        std::fs::write(&stale, b"").unwrap();
        assert!(list_active_session_peers(&root).is_empty());
        assert!(!stale.exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn socks5_ipv4_connect_handshake_validates_protocol_and_errors() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let server_task = tokio::spawn(async move {
            // 1. Success handshake
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            s1.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            s1.write_all(&[0x05, 0x00]).await.unwrap();

            let mut req = [0u8; 10];
            s1.read_exact(&mut req).await.unwrap();
            assert_eq!(&req[..4], &[0x05, 0x01, 0x00, 0x01]);
            assert_eq!(&req[4..8], &[100, 64, 0, 42]);
            assert_eq!(u16::from_be_bytes([req[8], req[9]]), 2222);
            s1.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();

            // 2. Rejection handshake (REP = 0x02)
            let (mut s2, _) = listener.accept().await.unwrap();
            let mut g = [0u8; 3];
            s2.read_exact(&mut g).await.unwrap();
            s2.write_all(&[0x05, 0x00]).await.unwrap();
            let mut r = [0u8; 10];
            s2.read_exact(&mut r).await.unwrap();
            s2.write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        });

        let _stream = connect_via_socks5_ipv4(&addr, Ipv4Addr::new(100, 64, 0, 42), 2222)
            .await
            .unwrap();
        let err = connect_via_socks5_ipv4(&addr, Ipv4Addr::new(100, 64, 0, 42), 8080)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("SOCKS5"));
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn mcp_jsonrpc_protocol_handles_initialize_notifications_and_tools() {
        let root = std::env::temp_dir().join(format!("starbridge-mcp-test-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&root).await.unwrap();

        // 1. initialize
        let init_resp = handle_jsonrpc_message(
            &root,
            None,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2024-11-05" }
            }),
        )
        .await
        .unwrap();
        assert_eq!(init_resp["id"], 1);
        assert_eq!(init_resp["result"]["serverInfo"]["name"], "starbridge-mcp");

        // 2. notifications/initialized -> None (no stdout output)
        assert!(
            handle_jsonrpc_message(
                &root,
                None,
                json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/initialized"
                }),
            )
            .await
            .is_none()
        );

        // 3. tools/list
        let list_resp = handle_jsonrpc_message(
            &root,
            None,
            json!({
                "jsonrpc": "2.0",
                "id": "req-2",
                "method": "tools/list"
            }),
        )
        .await
        .unwrap();
        let tools = list_resp["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 4);
        assert_eq!(tools[0]["name"], "list_remote_devices");
        assert_eq!(tools[1]["name"], "remote_ssh_exec");
        assert_eq!(tools[2]["name"], "remote_upload_file");
        assert_eq!(tools[3]["name"], "remote_download_file");

        // 4. tools/call when runtime.json is absent returns isError: true cleanly without crashing JSON-RPC
        let call_resp = handle_jsonrpc_message(
            &root,
            None,
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "list_remote_devices",
                    "arguments": {}
                }
            }),
        )
        .await
        .unwrap();
        assert_eq!(call_resp["result"]["isError"], true);

        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[test]
    fn gbk_and_utf8_output_decoding_handles_cp936_without_breaking_utf8() {
        // 1. 纯 UTF-8 中文 + Emoji 原样保留
        let utf8_text = "编译成功 🚀：共 3 个文件";
        assert_eq!(decode_bytes_utf8_or_gbk(utf8_text.as_bytes()), utf8_text);

        // 2. CP936/GBK 原生 .exe 中文报错（如系统错误消息）正确解码
        let gbk_text = "错误：找不到指定的文件 C:\\测试\\demo.exe";
        let (gbk_bytes, _, had_err) = encoding_rs::GB18030.encode(gbk_text);
        assert!(!had_err);
        assert!(std::str::from_utf8(&gbk_bytes).is_err());
        assert_eq!(decode_bytes_utf8_or_gbk(&gbk_bytes), gbk_text);

        // 3. 超长 GBK 输出执行首尾截断时也不出现乱码
        let long_gbk_text = format!("{}中间填充内容{}", "前段错误详情".repeat(8), "尾部堆栈定位".repeat(8));
        let (long_gbk_bytes, _, _) = encoding_rs::GB18030.encode(&long_gbk_text);
        let (formatted, truncated) = truncate_head_and_tail_bytes(&long_gbk_bytes, 24, 24);
        assert!(truncated);
        assert!(formatted.contains("前段错误"));
        assert!(formatted.contains("堆栈定位"));
        assert!(!formatted.contains('\u{FFFD}'));
    }

    #[test]
    fn remote_parent_dir_and_mkdir_command_handle_windows_posix_and_unicode() {
        assert_eq!(
            extract_remote_parent_dir(r"C:\cn_unicode_test\bin\app.exe", "windows").as_deref(),
            Some("C:/cn_unicode_test/bin")
        );
        assert_eq!(
            extract_remote_parent_dir("C:/中文目录/🚀/bin/", "windows").as_deref(),
            Some("C:/中文目录/🚀/bin")
        );
        assert_eq!(extract_remote_parent_dir("C:/app.exe", "windows"), None);
        assert_eq!(
            extract_remote_parent_dir("/tmp/测试目录/report.md", "macos").as_deref(),
            Some("/tmp/测试目录")
        );
        assert_eq!(extract_remote_parent_dir("/report.md", "linux"), None);
        assert_eq!(extract_remote_parent_dir("relative.txt", "linux"), None);

        let win_cmd = build_mkdir_command("C:/cn's test/目录", "windows").unwrap();
        assert_eq!(
            win_cmd,
            "New-Item -ItemType Directory -Force -Path 'C:/cn''s test/目录' | Out-Null"
        );
        let posix_cmd = build_mkdir_command("/tmp/zack's dir/🚀", "macos").unwrap();
        assert_eq!(posix_cmd, "mkdir -p -- '/tmp/zack'\\''s dir/🚀'");
    }

    #[cfg(unix)]
    #[test]
    fn tilde_mkdir_expands_home_without_creating_literal_tilde_and_scp_protects_special_paths() {
        let temp = std::env::temp_dir().join(format!("starbridge-tilde-{}", uuid::Uuid::new_v4()));
        let fake_home = temp.join("home");
        let work_cwd = temp.join("cwd");
        std::fs::create_dir_all(&fake_home).unwrap();
        std::fs::create_dir_all(&work_cwd).unwrap();

        let cmd = build_mkdir_command("~/reports/2026's summary", "macos").unwrap();
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg(&cmd)
            .env("HOME", &fake_home)
            .current_dir(&work_cwd)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(
            !work_cwd.join("~").exists(),
            "must never create a literal `~` folder in working directory"
        );
        assert!(
            fake_home.join("reports/2026's summary").is_dir(),
            "tilde path must expand under $HOME"
        );

        let scp_args = build_scp_args(
            None,
            "ProxyCommand=sb proxy %h %p",
            2222,
            "starbridge",
            "mac-1",
            "macos",
            "-leading-dash.txt",
            "/tmp/out.txt",
            false,
            true,
        );
        assert!(scp_args.contains(&"--".to_string()));
        assert!(scp_args.contains(&"./-leading-dash.txt".to_string()));

        let _ = std::fs::remove_dir_all(temp);
    }

    #[tokio::test]
    async fn corrupted_profiles_cache_fails_closed_instead_of_silently_defaulting() {
        let root = std::env::temp_dir().join(format!("starbridge-corrupt-prof-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&root).await.unwrap();
        tokio::fs::write(root.join("device-profiles.json"), b"{corrupted-json")
            .await
            .unwrap();
        let res = crate::tailscale::read_cached_profiles(&root).await;
        assert!(
            res.is_err(),
            "corrupted device-profiles.json must return Err (fail-closed) rather than silently disabling direct_only"
        );
        let _ = tokio::fs::remove_dir_all(root).await;
    }
}
