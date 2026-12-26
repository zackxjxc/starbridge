//! Local peer identity (`peer_name` RFC 1123 DNS label) and host metadata helpers.
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct LocalIdentity {
    pub peer_name: String,
}

pub fn os_prefix() -> &'static str {
    if cfg!(windows) {
        "win"
    } else if cfg!(target_os = "macos") {
        "mac"
    } else {
        "linux"
    }
}

/// 判断清洗后的标签是否属于无意义的通用占位主机名（如 `bogon` / `localhost`）。
pub fn is_placeholder_peer_name(label: &str) -> bool {
    matches!(
        label,
        "bogon" | "localhost" | "localdomain" | "starbridge-host"
    )
}

/// 仅按 RFC 1123 规则清洗主机名标签（`[a-z0-9-]`），不过滤占位名。
/// 用于解析 Headscale / Tailscale 中已存在的节点名，避免误丢弃在线设备。
pub fn sanitize_dns_label(raw_hostname: &str) -> Option<String> {
    let trimmed = raw_hostname.trim();
    let base = trimmed.split('.').next().unwrap_or(trimmed);
    let mut out = String::with_capacity(base.len().min(48));
    let mut prev_dash = false;
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 48 {
            break;
        }
    }
    let cleaned = out.trim_matches('-').to_string();
    let has_alpha = cleaned.bytes().any(|b| b.is_ascii_lowercase());
    if cleaned.len() >= 3 && has_alpha {
        Some(cleaned)
    } else {
        None
    }
}

/// Sanitize a raw OS hostname into a lowercase RFC 1123 DNS label (`[a-z0-9-]`).
/// Returns `None` if the cleaned result has fewer than 3 characters, contains no ASCII letters,
/// or matches a generic temporary hostname (such as `bogon` / `localhost`).
pub fn sanitize_peer_name(raw_hostname: &str) -> Option<String> {
    let cleaned = sanitize_dns_label(raw_hostname)?;
    if is_placeholder_peer_name(&cleaned) {
        None
    } else {
        Some(cleaned)
    }
}

pub fn fallback_peer_name(prefix: &str) -> String {
    let mut bytes = [0u8; 3];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("{prefix}-{:02x}{:02x}{:02x}", bytes[0], bytes[1], bytes[2])
}

pub fn derive_initial_peer_name(raw_hostname: &str) -> String {
    sanitize_peer_name(raw_hostname).unwrap_or_else(|| fallback_peer_name(os_prefix()))
}

/// 从候选主机名列表中挑选第一个非空且非占位（如 `bogon` / `localhost`）的名称；
/// 若全部为占位名，则返回第一个非空值或兜底的 `"StarBridge-Host"`。
pub fn pick_preferred_hostname<S: AsRef<str>>(candidates: &[S]) -> String {
    let mut first_non_empty: Option<String> = None;
    for raw in candidates {
        let trimmed = raw.as_ref().trim();
        if trimmed.is_empty() {
            continue;
        }
        if first_non_empty.is_none() {
            first_non_empty = Some(trimmed.to_string());
        }
        let is_placeholder = sanitize_dns_label(trimmed)
            .as_deref()
            .is_some_and(is_placeholder_peer_name);
        if !is_placeholder {
            return trimmed.to_string();
        }
    }
    first_non_empty.unwrap_or_else(|| "StarBridge-Host".to_string())
}

#[cfg(target_os = "macos")]
fn read_macos_scutil(key: &str) -> Option<String> {
    let output = std::process::Command::new("scutil")
        .args(["--get", key])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() { None } else { Some(text) }
}

pub fn raw_hostname() -> String {
    let mut candidates: Vec<String> = Vec::new();
    for key in ["STARBRIDGE_HOSTNAME", "COMPUTERNAME", "HOSTNAME"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                // 若环境变量已给出非占位主机名（Windows 常规命中 COMPUTERNAME），直接返回避免多余子进程。
                let is_placeholder = sanitize_dns_label(trimmed)
                    .as_deref()
                    .is_some_and(is_placeholder_peer_name);
                if !is_placeholder {
                    return trimmed.to_string();
                }
                candidates.push(trimmed.to_string());
            }
        }
    }
    // macOS 未设置系统 HostName 时，`hostname` 易随 DHCP/DNS 漂移成 bogon/localhost，
    // 优先读取稳定的 LocalHostName / ComputerName。
    #[cfg(target_os = "macos")]
    {
        if let Some(local) = read_macos_scutil("LocalHostName") {
            candidates.push(local);
        }
        if let Some(computer) = read_macos_scutil("ComputerName") {
            candidates.push(computer);
        }
    }
    let mut cmd = std::process::Command::new("hostname");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW，避免桌面端启动时闪烁黑色控制台窗口
    }
    if let Ok(output) = cmd.output() {
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !text.is_empty() {
                candidates.push(text);
            }
        }
    }
    pick_preferred_hostname(&candidates)
}

pub fn current_ssh_user() -> String {
    for key in ["USER", "USERNAME"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "root".to_string()
}

/// 返回本机内置 SSHD 执行 `exec` 时使用的默认 Shell 名称（如 `powershell`、`zsh`、`bash`、`sh`）。
pub fn current_default_shell() -> String {
    #[cfg(windows)]
    {
        "powershell".to_string()
    }
    #[cfg(not(windows))]
    {
        if let Ok(shell) = std::env::var("SHELL") {
            let trimmed = shell.trim();
            if let Some(name) = Path::new(trimmed).file_name().and_then(|n| n.to_str()) {
                if !name.is_empty() {
                    return name.to_string();
                }
            }
        }
        if Path::new("/bin/zsh").is_file() {
            "zsh".to_string()
        } else {
            "sh".to_string()
        }
    }
}

/// 返回本机 CPU 架构标识（如 `x86_64`、`aarch64`）。
pub fn current_arch() -> String {
    std::env::consts::ARCH.to_string()
}

/// 借助开源库 `os_info` 格式化简洁易读的本机操作系统与主版本号（如 `Windows 11`、`macOS 27`、`Ubuntu 24.04`）。
pub fn format_os_info(info: &os_info::Info) -> String {
    use os_info::{Type, Version};
    match info.os_type() {
        Type::Windows => match info.version() {
            Version::Semantic(major, minor, build) => {
                if *major == 10 && *build >= 22000 {
                    "Windows 11".to_string()
                } else if *major == 10 {
                    "Windows 10".to_string()
                } else if *major == 6 && *minor == 1 {
                    "Windows 7".to_string()
                } else if *major == 6 && (*minor == 2 || *minor == 3) {
                    "Windows 8".to_string()
                } else if *major > 0 {
                    format!("Windows {major}")
                } else {
                    "Windows".to_string()
                }
            }
            Version::Custom(s) if !s.trim().is_empty() => format!("Windows {}", s.trim()),
            _ => "Windows".to_string(),
        },
        Type::Macos => match info.version() {
            Version::Semantic(major, _, _) if *major > 0 => format!("macOS {major}"),
            Version::Custom(s) if !s.trim().is_empty() => {
                let head = s.trim().split('.').next().unwrap_or("").trim();
                if head.is_empty() {
                    "macOS".to_string()
                } else {
                    format!("macOS {head}")
                }
            }
            _ => "macOS".to_string(),
        },
        other => {
            let name = other.to_string();
            let clean_name = if name.eq_ignore_ascii_case("unknown") || name.trim().is_empty() {
                "Linux".to_string()
            } else {
                name
            };
            match info.version() {
                Version::Semantic(major, minor, _) if *major > 0 => {
                    if *minor > 0 {
                        format!("{clean_name} {major}.{minor}")
                    } else {
                        format!("{clean_name} {major}")
                    }
                }
                Version::Custom(s) if !s.trim().is_empty() => format!("{clean_name} {}", s.trim()),
                _ => clean_name,
            }
        }
    }
}

/// 返回本机缓存的操作系统版本短名称（如 `Windows 11` / `macOS 27` / `Ubuntu 24.04`）。
pub fn current_os_version() -> String {
    static CACHED: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    CACHED.get_or_init(|| format_os_info(&os_info::get())).clone()
}

pub async fn load_or_init_identity(root: &Path) -> anyhow::Result<LocalIdentity> {
    let path = root.join("identity.json");
    let rebuild_reason: &'static str;
    match tokio::fs::read(&path).await {
        Ok(bytes) => match serde_json::from_slice::<LocalIdentity>(&bytes) {
            Ok(existing) => {
                if let Some(valid) = sanitize_peer_name(&existing.peer_name) {
                    if valid == existing.peer_name {
                        return Ok(existing);
                    }
                }
                tracing::warn!(
                    path = %path.display(),
                    old_peer_name = %existing.peer_name,
                    "检测到本地 identity.json 中的 peer_name 无效或属于占位名，将重新生成并覆盖"
                );
                rebuild_reason = "invalid_peer_name";
            }
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    byte_len = bytes.len(),
                    "解析本地 identity.json 失败，将重新生成并覆盖"
                );
                rebuild_reason = "corrupted_json";
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            rebuild_reason = "not_found";
        }
        Err(err) => {
            tracing::error!(
                path = %path.display(),
                error = %err,
                "读取本地 identity.json 失败"
            );
            return Err(err.into());
        }
    }
    let host = raw_hostname();
    let identity = LocalIdentity {
        peer_name: derive_initial_peer_name(&host),
    };
    save_identity(root, &identity).await?;
    tracing::info!(
        path = %path.display(),
        reason = rebuild_reason,
        raw_hostname = %host,
        new_peer_name = %identity.peer_name,
        "已初始化并持久化本地节点身份 identity.json"
    );
    Ok(identity)
}

pub async fn save_identity(root: &Path, identity: &LocalIdentity) -> anyhow::Result<()> {
    let valid = sanitize_peer_name(&identity.peer_name)
        .ok_or_else(|| anyhow::anyhow!("无效的底层节点名称: {}", identity.peer_name))?;
    let canonical = LocalIdentity { peer_name: valid };
    let path = root.join("identity.json");
    crate::secure_store::write_private(&path, &serde_json::to_vec_pretty(&canonical)?).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_peer_name_follows_rfc1123_and_falls_back_on_cjk() {
        assert_eq!(sanitize_peer_name("DESKTOP-89AB").as_deref(), Some("desktop-89ab"));
        assert_eq!(
            sanitize_peer_name("Zack's MacBook_Pro.local").as_deref(),
            Some("zack-s-macbook-pro")
        );
        assert_eq!(sanitize_peer_name("DESKTOP_测试机"), Some("desktop".into()));
        assert_eq!(sanitize_peer_name("侠客喵的电脑"), None);
        assert_eq!(sanitize_peer_name("123456"), None);
        assert_eq!(sanitize_peer_name("a"), None);
        assert_eq!(sanitize_peer_name("bogon"), None);
        assert_eq!(sanitize_peer_name("localhost.localdomain"), None);

        let generated = derive_initial_peer_name("侠客喵的电脑");
        assert!(generated.starts_with(&format!("{}-", os_prefix())));
        assert_eq!(sanitize_peer_name(&generated).as_deref(), Some(generated.as_str()));
    }

    #[test]
    fn pick_preferred_hostname_skips_placeholders_like_bogon_and_localhost() {
        assert_eq!(
            pick_preferred_hostname(&["bogon", "localhost.localdomain", "ZACKs-MacBook-Pro"]),
            "ZACKs-MacBook-Pro"
        );
        assert_eq!(
            pick_preferred_hostname(&["", "  ", "StarBridge-Host", "My-Mac"]),
            "My-Mac"
        );
        assert_eq!(pick_preferred_hostname(&["bogon", "localhost"]), "bogon");
        assert_eq!(pick_preferred_hostname::<&str>(&[]), "StarBridge-Host");
    }

    #[tokio::test]
    async fn load_or_init_persists_peer_name_across_restarts() {
        let root = std::env::temp_dir().join(format!("starbridge-id-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&root).await.unwrap();
        let first = load_or_init_identity(&root).await.unwrap();
        let second = load_or_init_identity(&root).await.unwrap();
        assert_eq!(first, second);

        let renamed = LocalIdentity {
            peer_name: "macbook-pro-1".into(),
        };
        save_identity(&root, &renamed).await.unwrap();
        assert_eq!(load_or_init_identity(&root).await.unwrap(), renamed);
        tokio::fs::remove_dir_all(root).await.unwrap();
    }
}
