//! 客户端自研双源自动更新器（自建服务端中转 + GitHub Releases 直连）。
//!
//! 核心约束：
//! - 绝不在后台静默杀掉或重启正在运行的常驻进程；
//! - 有写权限时：后台静默下载、SHA-256 校验、解压并原地预替换（Windows 通过重命名旧文件为 `.old.<ts>`
//!   实现 0 断网替换，macOS 通过原子替换 `.app` 包实现），随后进入 `ready_to_restart`，顶部显示升级按钮；
//! - 无写权限时（如 `C:\Program Files\`）：后台仅下载校验并解压到临时 staging 目录，进入 `needs_elevation`，
//!   用户点击顶部升级按钮后弹原生 UAC / macOS 授权框提权替换，再由原普通权限进程拉起新版并退出旧进程。

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use starbridge_protocol::{
    DEFAULT_GITHUB_UPDATE_MANIFEST_URL, UpdateAsset, UpdateManifest, is_newer_version, now_unix,
};
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

/// 供前端 UI 渲染的更新状态视图。
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct UpdateStatusView {
    /// `"idle"` | `"downloading"` | `"ready_to_restart"` | `"needs_elevation"` | `"error"`
    pub status: String,
    pub version: String,
    /// `"server"` | `"github"` | `""`
    pub source: String,
    pub needs_elevation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downloaded_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_bps: Option<u64>,
    #[serde(default)]
    pub scheduled_on_idle: bool,
    #[serde(default)]
    pub error: Option<String>,
}

/// 下载过程中的实时进度快照（供回调更新前端状态）。
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DownloadProgress {
    pub version: String,
    pub source: String,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub progress: Option<u8>,
    pub speed_bps: Option<u64>,
}

impl UpdateStatusView {
    pub fn idle() -> Self {
        Self {
            status: "idle".into(),
            version: String::new(),
            source: String::new(),
            needs_elevation: false,
            progress: None,
            downloaded_bytes: None,
            total_bytes: None,
            speed_bps: None,
            scheduled_on_idle: false,
            error: None,
        }
    }
}

/// 更新器内部维护的已就绪更新状态（包含本地路径，不直接暴露给前端）。
#[derive(Clone, Debug)]
pub struct PreparedUpdate {
    pub version: String,
    pub source: String,
    pub needs_elevation: bool,
    pub install_dir: PathBuf,
    pub staging_dir: Option<PathBuf>,
    pub cleanup_dir: Option<PathBuf>,
}

impl PreparedUpdate {
    pub fn to_view(&self) -> UpdateStatusView {
        UpdateStatusView {
            status: if self.needs_elevation {
                "needs_elevation".into()
            } else {
                "ready_to_restart".into()
            },
            version: self.version.clone(),
            source: self.source.clone(),
            needs_elevation: self.needs_elevation,
            progress: None,
            downloaded_bytes: None,
            total_bytes: None,
            speed_bps: None,
            scheduled_on_idle: false,
            error: None,
        }
    }
}

/// 返回当前客户端对应的发布清单平台键名。
pub fn current_platform_key() -> Option<&'static str> {
    if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        Some("windows-x86_64")
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Some("darwin-arm64")
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        Some("darwin-x86_64")
    } else {
        None
    }
}

/// 解析 GitHub 直连清单地址（支持通过环境变量 `STARBRIDGE_UPDATE_MANIFEST_URL` 覆盖，便于本地测试）。
pub fn github_manifest_url() -> String {
    std::env::var("STARBRIDGE_UPDATE_MANIFEST_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_GITHUB_UPDATE_MANIFEST_URL.to_string())
}

/// 根据当前可执行文件路径推算安装根目录：
/// - Windows：可执行文件所在目录；
/// - macOS：若位于 `*.app/Contents/MacOS/<bin>` 内，返回 `*.app` 目录，否则返回可执行文件所在目录。
pub fn detect_install_dir(current_exe: &Path) -> Option<PathBuf> {
    let exe_dir = current_exe.parent()?;
    #[cfg(target_os = "macos")]
    {
        if exe_dir.file_name().and_then(|s| s.to_str()) == Some("MacOS") {
            if let Some(contents) = exe_dir.parent() {
                if contents.file_name().and_then(|s| s.to_str()) == Some("Contents") {
                    if let Some(app_bundle) = contents.parent() {
                        if app_bundle
                            .extension()
                            .and_then(|s| s.to_str())
                            .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
                        {
                            return Some(app_bundle.to_path_buf());
                        }
                    }
                }
            }
        }
    }
    Some(exe_dir.to_path_buf())
}

/// 检测目标安装目录是否具备当前用户写权限（通过创建并立即删除临时探针文件验证）。
pub fn can_write_install_dir(install_dir: &Path) -> bool {
    let probe_dir = if install_dir
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
    {
        install_dir.parent().unwrap_or(install_dir)
    } else {
        install_dir
    };
    let probe = probe_dir.join(format!(".starbridge-update-probe-{}", std::process::id()));
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// 启动时顺手清理上一次原地替换残留的 `*.old.*` 备份文件或目录（删不掉则静默跳过，留待下次清理）。
pub fn cleanup_old_update_files(install_dir: &Path) {
    cleanup_old_update_files_except(install_dir, None);
}

fn cleanup_old_update_files_except(install_dir: &Path, keep_ts: Option<u64>) {
    let keep_suffix = keep_ts.map(|ts| format!(".old.{ts}"));
    let mut dirs_to_scan = vec![
        install_dir.to_path_buf(),
        install_dir.join("bin"),
        install_dir.join("runtime"),
        install_dir.join("licenses"),
        install_dir.join("licenses").join("tailscale"),
    ];
    if install_dir
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
    {
        if let Some(parent) = install_dir.parent() {
            dirs_to_scan.push(parent.to_path_buf());
        }
    }
    for dir in dirs_to_scan {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str.contains(".old.") {
                if let Some(ref keep) = keep_suffix {
                    if name_str.ends_with(keep) {
                        continue;
                    }
                }
                let path = entry.path();
                if path.is_dir() {
                    let _ = fs::remove_dir_all(&path);
                } else {
                    let _ = fs::remove_file(&path);
                }
            }
        }
    }
}

pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// 安全解压 `.zip` 压缩包到 `dest_dir`（防御 Zip Slip 路径穿越并在 Unix 上恢复执行权限位）。
pub fn extract_zip_archive(zip_path: &Path, dest_dir: &Path) -> anyhow::Result<()> {
    if dest_dir.exists() {
        fs::remove_dir_all(dest_dir)?;
    }
    fs::create_dir_all(dest_dir)?;
    let file = fs::File::open(zip_path)?;
    let mut archive = zip::ZipArchive::new(file)?;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let Some(rel_path) = entry.enclosed_name() else {
            anyhow::bail!("更新压缩包包含非法路径: {}", entry.name());
        };
        let out_path = dest_dir.join(rel_path);
        if entry.is_dir() {
            fs::create_dir_all(&out_path)?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            #[cfg(unix)]
            if entry
                .unix_mode()
                .is_some_and(|m| (m & 0o170000) == 0o120000)
            {
                let mut target_str = String::new();
                entry.read_to_string(&mut target_str)?;
                let target_path = Path::new(target_str.trim());
                let escapes = target_path.is_absolute()
                    || target_path
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir));
                if !target_str.trim().is_empty() && !escapes {
                    let _ = fs::remove_file(&out_path);
                    std::os::unix::fs::symlink(target_path, &out_path)?;
                    continue;
                }
            }

            let mut out_file = fs::File::create(&out_path)?;
            io::copy(&mut entry, &mut out_file)?;
            #[cfg(unix)]
            if let Some(mode) = entry.unix_mode() {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(mode));
            }
        }
    }
    Ok(())
}

/// 定位解压目录中的实际负载根目录：
/// - 若压缩包顶层仅含单个子目录（如 `StarBridge-client-0.3.5-windows-x86_64/` 或 `StarBridge.app/`），直接返回该子目录；
/// - 否则返回 `staging_dir` 本身。
pub fn find_extracted_payload_root(staging_dir: &Path) -> PathBuf {
    let Ok(entries) = fs::read_dir(staging_dir) else {
        return staging_dir.to_path_buf();
    };
    let children: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| !n.starts_with('.') && n != "__MACOSX")
        })
        .collect();
    if children.len() == 1 && children[0].is_dir() {
        children[0].clone()
    } else {
        staging_dir.to_path_buf()
    }
}

/// 将 `payload_root` 中的新版本文件原地替换到 `install_dir`：
/// - 若 `install_dir` 是 macOS `.app` 包：先将旧 `.app` 重命名为 `.app.old.<ts>`，再将新 `.app` 移入；
/// - 否则（Windows 绿色目录）：递归对比 SHA-256，内容一致直接跳过（避免无谓替换 `tailscaled.exe`）；
///   有变化的文件先将旧文件原地重命名为 `<name>.old.<ts>`，再把新文件写入原位置。
pub fn apply_staged_update(payload_root: &Path, install_dir: &Path) -> anyhow::Result<usize> {
    if !payload_root.is_dir() {
        anyhow::bail!("更新负载目录不存在: {}", payload_root.display());
    }
    let ts = now_unix();
    let is_macos_app = install_dir
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("app"));
    if is_macos_app {
        let backup = install_dir.with_file_name(format!(
            "{}.old.{ts}",
            install_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("StarBridge.app")
        ));
        if install_dir.exists() {
            fs::rename(install_dir, &backup)?;
        }
        if let Err(err) = move_or_copy_dir(payload_root, install_dir) {
            if backup.exists() && !install_dir.exists() {
                let _ = fs::rename(&backup, install_dir);
            }
            return Err(err);
        }
        return Ok(1);
    }

    fs::create_dir_all(install_dir)?;
    let mut replaced = 0usize;
    let mut applied: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    if let Err(err) = replace_dir_contents(payload_root, install_dir, ts, &mut replaced, &mut applied) {
        // 中途任何文件替换失败时逆序回滚所有已改动文件，防止安装目录半残损坏。
        for (dst_path, backup_opt) in applied.into_iter().rev() {
            let _ = fs::remove_file(&dst_path);
            if let Some(backup_path) = backup_opt {
                if backup_path.exists() {
                    let _ = fs::rename(&backup_path, &dst_path);
                }
            }
        }
        return Err(err);
    }
    // 替换成功后顺手清理此前历次升级遗留的旧 .old.* 文件（保留本次刚产生的 .old.<ts> 给正在退出的旧进程）。
    cleanup_old_update_files_except(install_dir, Some(ts));
    Ok(replaced)
}

fn replace_dir_contents(
    src_dir: &Path,
    dst_dir: &Path,
    ts: u64,
    replaced: &mut usize,
    applied: &mut Vec<(PathBuf, Option<PathBuf>)>,
) -> anyhow::Result<()> {
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst_dir.join(entry.file_name());
        if src_path.is_dir() {
            fs::create_dir_all(&dst_path)?;
            replace_dir_contents(&src_path, &dst_path, ts, replaced, applied)?;
            continue;
        }
        // 内容完全相同则跳过，例如 tailscaled.exe 未升级时零触碰
        let mut backup_opt = None;
        if dst_path.is_file() {
            if let (Ok(src_sha), Ok(dst_sha)) = (sha256_file(&src_path), sha256_file(&dst_path)) {
                if src_sha == dst_sha {
                    continue;
                }
            }
            let backup_name = format!(
                "{}.old.{ts}",
                dst_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("file")
            );
            let backup_path = dst_path.with_file_name(backup_name);
            fs::rename(&dst_path, &backup_path)?;
            backup_opt = Some(backup_path);
        }
        applied.push((dst_path.clone(), backup_opt));
        fs::copy(&src_path, &dst_path)?;
        #[cfg(unix)]
        if let Ok(meta) = fs::metadata(&src_path) {
            let _ = fs::set_permissions(&dst_path, meta.permissions());
        }
        *replaced += 1;
    }
    Ok(())
}

fn move_or_copy_dir(src: &Path, dst: &Path) -> anyhow::Result<()> {
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    copy_dir_recursive(src, dst)
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> anyhow::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if src_path.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else {
            fs::copy(&src_path, &dst_path)?;
            #[cfg(unix)]
            if let Ok(meta) = fs::metadata(&src_path) {
                let _ = fs::set_permissions(&dst_path, meta.permissions());
            }
        }
    }
    Ok(())
}

fn resolve_download_url(manifest_url: &str, asset_url: &str) -> String {
    if asset_url.starts_with("http://") || asset_url.starts_with("https://") {
        return asset_url.to_string();
    }
    if let Ok(base) = reqwest::Url::parse(manifest_url) {
        if let Ok(joined) = base.join(asset_url) {
            return joined.to_string();
        }
    }
    asset_url.to_string()
}

/// 解析 Windows 注册表 `ProxyServer` 字符串为可用的 HTTP 代理 URL。
/// 支持 `127.0.0.1:7897`、`http://127.0.0.1:7897` 以及 `http=127.0.0.1:7897;https=127.0.0.1:7897` 等格式。
pub fn parse_windows_proxy_server(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains('=') {
        let mut https_val = None;
        let mut http_val = None;
        for part in trimmed.split(';') {
            let Some((k, v)) = part.split_once('=') else {
                continue;
            };
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim();
            if v.is_empty() {
                continue;
            }
            if k == "https" {
                https_val = Some(v);
            } else if k == "http" {
                http_val = Some(v);
            }
        }
        let chosen = https_val.or(http_val)?;
        return normalize_http_proxy_url(chosen);
    }
    normalize_http_proxy_url(trimmed)
}

/// 解析 macOS `scutil --proxy` 输出为可用的 HTTP 代理 URL（优先 HTTPS 代理，其次 HTTP 代理）。
pub fn parse_macos_scutil_proxy(output: &str) -> Option<String> {
    let mut https_enable = false;
    let mut https_host = String::new();
    let mut https_port = String::new();
    let mut http_enable = false;
    let mut http_host = String::new();
    let mut http_port = String::new();
    for line in output.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "HTTPSEnable" => https_enable = val == "1",
            "HTTPSProxy" => https_host = val.to_string(),
            "HTTPSPort" => https_port = val.to_string(),
            "HTTPEnable" => http_enable = val == "1",
            "HTTPProxy" => http_host = val.to_string(),
            "HTTPPort" => http_port = val.to_string(),
            _ => {}
        }
    }
    if https_enable && !https_host.is_empty() && !https_port.is_empty() {
        return normalize_http_proxy_url(&format!("{https_host}:{https_port}"));
    }
    if http_enable && !http_host.is_empty() && !http_port.is_empty() {
        return normalize_http_proxy_url(&format!("{http_host}:{http_port}"));
    }
    None
}

fn normalize_http_proxy_url(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if s.starts_with("http://") || s.starts_with("https://") {
        return Some(s.to_string());
    }
    if s.contains("://") {
        // reqwest 未启用 socks 特性，跳过非 HTTP(S) 协议代理以免构建客户端失败。
        return None;
    }
    Some(format!("http://{s}"))
}

/// 探测当前系统/环境变量中配置的 HTTP(S) 代理地址（未开启代理时返回 `None`）。
pub fn detect_system_proxy_url() -> Option<String> {
    for key in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        if let Ok(val) = std::env::var(key) {
            if let Some(url) = normalize_http_proxy_url(&val) {
                return Some(url);
            }
        }
    }
    detect_os_proxy_url()
}

#[cfg(windows)]
fn detect_os_proxy_url() -> Option<String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    const HKEY_CURRENT_USER: isize = -0x7fff_ffff_isize; // 0x80000001
    const RRF_RT_REG_DWORD: u32 = 0x0000_0010;
    const RRF_RT_REG_SZ: u32 = 0x0000_0002;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegGetValueW(
            hkey: isize,
            lp_sub_key: *const u16,
            lp_value: *const u16,
            dw_flags: u32,
            pdw_type: *mut u32,
            pv_data: *mut core::ffi::c_void,
            pcb_data: *mut u32,
        ) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    let subkey = wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let val_enable = wide("ProxyEnable");
    let mut enabled: u32 = 0;
    let mut enable_len: u32 = std::mem::size_of::<u32>() as u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            val_enable.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut enabled as *mut u32).cast(),
            &mut enable_len,
        )
    };
    if rc != 0 || enabled == 0 {
        return None;
    }

    let val_server = wide("ProxyServer");
    let mut buf_bytes: u32 = 0;
    let rc_len = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            val_server.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut buf_bytes,
        )
    };
    if rc_len != 0 || buf_bytes == 0 || buf_bytes > 4096 {
        return None;
    }
    let mut buf = vec![0u16; (buf_bytes as usize + 1) / 2];
    let rc_read = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            val_server.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut buf_bytes,
        )
    };
    if rc_read != 0 {
        return None;
    }
    let nul_pos = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let server_str = String::from_utf16_lossy(&buf[..nul_pos]);
    parse_windows_proxy_server(&server_str)
}

#[cfg(target_os = "macos")]
fn detect_os_proxy_url() -> Option<String> {
    let out = std::process::Command::new("scutil")
        .arg("--proxy")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_macos_scutil_proxy(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(not(any(windows, target_os = "macos")))]
fn detect_os_proxy_url() -> Option<String> {
    None
}

/// 构建自动更新专用的双路由 HTTP 客户端：`(直连客户端, 可选系统代理客户端)`。
pub fn build_update_http_clients() -> (reqwest::Client, Option<reqwest::Client>) {
    let ua = format!("starbridge-client/{}", env!("CARGO_PKG_VERSION"));
    let direct = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(std::time::Duration::from_secs(15))
        .read_timeout(std::time::Duration::from_secs(60))
        .user_agent(&ua)
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    let proxy = detect_system_proxy_url().and_then(|proxy_url| {
        let proxy_cfg = reqwest::Proxy::all(&proxy_url).ok()?;
        let client = reqwest::Client::builder()
            .proxy(proxy_cfg)
            .connect_timeout(std::time::Duration::from_secs(15))
            .read_timeout(std::time::Duration::from_secs(60))
            .user_agent(&ua)
            .build()
            .ok()?;
        tracing::debug!(proxy = %proxy_url, "自动更新器已检测到系统代理，启用直连+代理双路由测速");
        Some(client)
    });

    (direct, proxy)
}

/// 组装双源检查列表：优先自建服务端中转（国内直连稳定），其次 GitHub Releases 直连。
pub fn build_manifest_sources(
    server_url: Option<&str>,
    github_url: &str,
) -> Vec<(String, String)> {
    let mut sources = Vec::new();
    if let Some(srv) = server_url.map(str::trim).filter(|s| !s.is_empty()) {
        sources.push((
            "server".to_string(),
            format!("{}/api/v1/updates/latest.json", srv.trim_end_matches('/')),
        ));
    }
    let gh = github_url.trim();
    if !gh.is_empty() {
        sources.push(("github".to_string(), gh.to_string()));
    }
    sources
}

#[derive(Clone)]
struct DownloadTrack {
    source_name: String,
    via_proxy: bool,
    download_url: String,
    manifest: UpdateManifest,
    asset: UpdateAsset,
}

impl DownloadTrack {
    fn route_label(&self) -> String {
        if self.via_proxy {
            format!("{}(proxy)", self.source_name)
        } else {
            format!("{}(direct)", self.source_name)
        }
    }
}

/// 短时测速参数：最多等待 4 秒，或任一赛道率先读满 512 KB 立即定胜负。
const RACE_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);
const RACE_PROBE_TARGET_BYTES: u64 = 512 * 1024;

/// 并发短时测速并按速度降序排列下载赛道（单赛道时直接返回，不产生额外开销）。
async fn rank_tracks_by_speed(
    direct_http: &reqwest::Client,
    proxy_http: Option<&reqwest::Client>,
    tracks: Vec<DownloadTrack>,
) -> Vec<DownloadTrack> {
    if tracks.len() <= 1 {
        return tracks;
    }
    let mut join_set: tokio::task::JoinSet<(usize, u64, u128, bool)> = tokio::task::JoinSet::new();
    for (idx, track) in tracks.iter().enumerate() {
        let client = if track.via_proxy {
            proxy_http.unwrap_or(direct_http).clone()
        } else {
            direct_http.clone()
        };
        let url = track.download_url.clone();
        join_set.spawn(async move {
            let started = std::time::Instant::now();
            let mut got: u64 = 0;
            let mut hit_target = false;
            let _ = tokio::time::timeout(RACE_PROBE_TIMEOUT, async {
                let Ok(mut resp) = client.get(&url).send().await else {
                    return;
                };
                if !resp.status().is_success() {
                    return;
                }
                while let Ok(Some(chunk)) = resp.chunk().await {
                    got = got.saturating_add(chunk.len() as u64);
                    if got >= RACE_PROBE_TARGET_BYTES {
                        hit_target = true;
                        break;
                    }
                }
            })
            .await;
            (idx, got, started.elapsed().as_millis(), hit_target)
        });
    }

    let mut scores: Vec<(usize, u64, u128)> = Vec::with_capacity(tracks.len());
    while let Some(res) = join_set.join_next().await {
        if let Ok((idx, got, elapsed_ms, hit_target)) = res {
            scores.push((idx, got, elapsed_ms));
            if hit_target {
                // 已有赛道率先拉满目标字节，立即结束其他慢赛道的试探。
                join_set.abort_all();
                break;
            }
        }
    }

    // 为被提前取消的赛道补 0 分，保留它们作为后续兜底顺序。
    for idx in 0..tracks.len() {
        if !scores.iter().any(|(i, _, _)| *i == idx) {
            scores.push((idx, 0, RACE_PROBE_TIMEOUT.as_millis()));
        }
    }

    // 优先按吞吐量（bytes / elapsed_ms）与实收字节排序，全为 0 时保持原顺序。
    scores.sort_by(|a, b| {
        let bps_a = (a.1 as u128).saturating_mul(1000) / a.2.max(1);
        let bps_b = (b.1 as u128).saturating_mul(1000) / b.2.max(1);
        bps_b
            .cmp(&bps_a)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.0.cmp(&b.0))
    });

    let summary: Vec<String> = scores
        .iter()
        .map(|(idx, got, ms)| {
            let kb = *got as f64 / 1024.0;
            let kbps = if *ms > 0 {
                (*got as f64 / 1024.0) / (*ms as f64 / 1000.0)
            } else {
                0.0
            };
            format!("{}={kb:.0}KB/{ms}ms({kbps:.0}KB/s)", tracks[*idx].route_label())
        })
        .collect();
    if let Some((best_idx, _, _)) = scores.first() {
        tracing::info!(
            winner = %tracks[*best_idx].route_label(),
            results = %summary.join(", "),
            "更新包多赛道测速完成，选定最快通道开始下载"
        );
    }

    let mut indexed: Vec<Option<DownloadTrack>> = tracks.into_iter().map(Some).collect();
    let mut ranked = Vec::with_capacity(indexed.len());
    for (idx, _, _) in scores {
        if let Some(t) = indexed[idx].take() {
            ranked.push(t);
        }
    }
    ranked
}

/// 双源检查并准备更新（兼容单客户端调用与既有单测）。
#[allow(clippy::too_many_arguments)]
pub async fn check_and_prepare_update_with_options<F>(
    http: &reqwest::Client,
    current_version: &str,
    platform_key: &str,
    sources: &[(String, String)],
    data_root: &Path,
    install_dir: &Path,
    can_write_install: bool,
    on_progress: F,
) -> anyhow::Result<Option<PreparedUpdate>>
where
    F: FnMut(DownloadProgress),
{
    check_and_prepare_update_with_routes(
        http,
        None,
        current_version,
        platform_key,
        sources,
        data_root,
        install_dir,
        can_write_install,
        on_progress,
    )
    .await
}

/// 最多 4 赛道（自建/GitHub × 直连/系统代理）检查更新、短时测速选优并单通道流式下载准备更新：
/// - 并发拉取各赛道清单（单赛道 6 秒超时），汇总可用下载赛道；
/// - 若存在 ≥ 2 条候选赛道，进行最多 4 秒（或先满 512 KB）的并发短时测速，自动选最快赛道作为主下载通道；
/// - 若主通道下载中断或校验失败，自动顺延到次优赛道重试；
/// - `on_progress` 在下载开始及分块接收时回调（供 UI 展示实时进度条、百分比与悬浮下载速度）；
/// - 若 `can_write_install` 为真，直接静默原地预替换并返回 `needs_elevation = false`；
/// - 否则保留解压后的 staging 目录并返回 `needs_elevation = true`。
#[allow(clippy::too_many_arguments)]
pub async fn check_and_prepare_update_with_routes<F>(
    direct_http: &reqwest::Client,
    proxy_http: Option<&reqwest::Client>,
    current_version: &str,
    platform_key: &str,
    sources: &[(String, String)],
    data_root: &Path,
    install_dir: &Path,
    can_write_install: bool,
    mut on_progress: F,
) -> anyhow::Result<Option<PreparedUpdate>>
where
    F: FnMut(DownloadProgress),
{
    let mut fetch_set: tokio::task::JoinSet<(
        usize,
        String,
        String,
        bool,
        Result<Option<(UpdateManifest, UpdateAsset)>, anyhow::Error>,
    )> = tokio::task::JoinSet::new();

    for (order, (source_name, manifest_url)) in sources.iter().enumerate() {
        let mut routes: Vec<(bool, reqwest::Client)> = vec![(false, direct_http.clone())];
        if let Some(proxy) = proxy_http {
            routes.push((true, proxy.clone()));
        }
        for (via_proxy, client) in routes {
            let source_name = source_name.clone();
            let manifest_url = manifest_url.clone();
            let current_ver = current_version.to_string();
            let plat_key = platform_key.to_string();
            fetch_set.spawn(async move {
                let res = match client
                    .get(&manifest_url)
                    .timeout(std::time::Duration::from_secs(6))
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        match resp.json::<UpdateManifest>().await {
                            Ok(manifest) => {
                                if !is_newer_version(&current_ver, &manifest.version) {
                                    tracing::debug!(
                                        source = %source_name,
                                        via_proxy,
                                        current = %current_ver,
                                        remote = %manifest.version,
                                        "当前已是最新版本，无需更新"
                                    );
                                    Ok(None)
                                } else {
                                    Ok(manifest
                                        .platforms
                                        .get(&plat_key)
                                        .cloned()
                                        .map(|asset| (manifest, asset)))
                                }
                            }
                            Err(err) => {
                                tracing::warn!(
                                    source = %source_name,
                                    via_proxy,
                                    url = %manifest_url,
                                    error = %err,
                                    "解析更新清单失败"
                                );
                                Err(err.into())
                            }
                        }
                    }
                    Ok(resp) => {
                        let status = resp.status();
                        tracing::debug!(
                            source = %source_name,
                            via_proxy,
                            url = %manifest_url,
                            %status,
                            "拉取更新清单返回非成功状态"
                        );
                        Err(anyhow::anyhow!("更新源 {source_name} 返回状态 {status}"))
                    }
                    Err(err) => {
                        tracing::debug!(
                            source = %source_name,
                            via_proxy,
                            url = %manifest_url,
                            error = %err,
                            "连接更新源失败"
                        );
                        Err(err.into())
                    }
                };
                (order, source_name, manifest_url, via_proxy, res)
            });
        }
    }

    let mut fetched: Vec<(usize, String, String, bool, UpdateManifest, UpdateAsset)> = Vec::new();
    let mut last_err: Option<anyhow::Error> = None;
    let mut any_up_to_date = false;
    while let Some(joined) = fetch_set.join_next().await {
        if let Ok((order, source_name, manifest_url, via_proxy, res)) = joined {
            match res {
                Ok(Some((manifest, asset))) => {
                    fetched.push((order, source_name, manifest_url, via_proxy, manifest, asset));
                }
                Ok(None) => {
                    any_up_to_date = true;
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }
    }

    if fetched.is_empty() {
        if any_up_to_date {
            return Ok(None);
        }
        if let Some(err) = last_err {
            return Err(err);
        }
        return Ok(None);
    }

    // 仅保留所有可用更新源中版本号最高的赛道参与测速，防止缓存滞后的快源把旧版本盖过慢源的新版本。
    if let Some(best_ver) = fetched
        .iter()
        .filter_map(|(_, _, _, _, m, _)| starbridge_protocol::parse_semver_triple(&m.version))
        .max()
    {
        fetched.retain(|(_, _, _, _, m, _)| {
            starbridge_protocol::parse_semver_triple(&m.version) == Some(best_ver)
        });
    }

    fetched.sort_by_key(|(order, _, _, via_proxy, _, _)| (*order, *via_proxy));

    // 将拿到的清单组装成下载赛道；同源若只从一条路由拿到清单且存在另一路由，也补齐另一路由参与测速。
    let mut tracks: Vec<DownloadTrack> = Vec::new();
    for (_, source_name, manifest_url, via_proxy, manifest, asset) in fetched {
        let download_url = resolve_download_url(&manifest_url, &asset.url);
        let push_if_missing = |tracks: &mut Vec<DownloadTrack>, vp: bool| {
            if !tracks
                .iter()
                .any(|t| t.source_name == source_name && t.via_proxy == vp)
            {
                tracks.push(DownloadTrack {
                    source_name: source_name.clone(),
                    via_proxy: vp,
                    download_url: download_url.clone(),
                    manifest: manifest.clone(),
                    asset: asset.clone(),
                });
            }
        };
        push_if_missing(&mut tracks, via_proxy);
        if proxy_http.is_some() {
            push_if_missing(&mut tracks, !via_proxy);
        }
    }

    let ranked_tracks = rank_tracks_by_speed(direct_http, proxy_http, tracks).await;

    let updates_dir = data_root.join("updates");
    tokio::fs::create_dir_all(&updates_dir).await?;

    let mut download_err: Option<anyhow::Error> = None;
    for track in ranked_tracks {
        let DownloadTrack {
            source_name,
            via_proxy,
            download_url,
            manifest,
            asset,
        } = track;
        let http = if via_proxy {
            proxy_http.unwrap_or(direct_http)
        } else {
            direct_http
        };
        let expected_total = (asset.size > 0).then_some(asset.size);
        on_progress(DownloadProgress {
            version: manifest.version.clone(),
            source: source_name.clone(),
            downloaded_bytes: 0,
            total_bytes: expected_total,
            progress: expected_total.map(|_| 0),
            speed_bps: None,
        });
        tracing::info!(
            source = %source_name,
            via_proxy,
            version = %manifest.version,
            url = %download_url,
            "发现新版本，开始后台静默下载更新包"
        );
        let mut resp = match http.get(&download_url).send().await {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                let err = anyhow::anyhow!(
                    "从 {source_name} 下载更新包失败: HTTP {}",
                    r.status()
                );
                tracing::warn!(source = %source_name, url = %download_url, error = %err, "下载更新包失败，将尝试备用源");
                download_err = Some(err);
                continue;
            }
            Err(err) => {
                let err = anyhow::anyhow!("从 {source_name} 下载更新包失败: {err}");
                tracing::warn!(source = %source_name, url = %download_url, error = %err, "下载更新包失败，将尝试备用源");
                download_err = Some(err);
                continue;
            }
        };
        let total_bytes = resp.content_length().or(expected_total);
        let mut bytes = Vec::with_capacity(
            total_bytes
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(0)
                .min(64 * 1024 * 1024),
        );
        let started_at = std::time::Instant::now();
        let mut last_report_at = started_at;
        let mut last_reported_pct: Option<u8> = Some(0);
        let mut stream_failed = false;
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    bytes.extend_from_slice(&chunk);
                    let now_inst = std::time::Instant::now();
                    let downloaded = bytes.len() as u64;
                    let pct = total_bytes.filter(|&t| t > 0).map(|t| {
                        ((downloaded.saturating_mul(100)) / t).min(99) as u8
                    });
                    if now_inst.duration_since(last_report_at) >= std::time::Duration::from_millis(300)
                        || pct != last_reported_pct
                    {
                        let elapsed = now_inst.duration_since(started_at).as_secs_f64();
                        let speed = if elapsed >= 0.1 {
                            Some((downloaded as f64 / elapsed) as u64)
                        } else {
                            None
                        };
                        on_progress(DownloadProgress {
                            version: manifest.version.clone(),
                            source: source_name.clone(),
                            downloaded_bytes: downloaded,
                            total_bytes,
                            progress: pct,
                            speed_bps: speed,
                        });
                        last_report_at = now_inst;
                        last_reported_pct = pct;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    let err = anyhow::anyhow!("读取更新包字节流失败: {err}");
                    tracing::warn!(source = %source_name, url = %download_url, error = %err, "读取更新包中断，将尝试备用源");
                    download_err = Some(err);
                    stream_failed = true;
                    break;
                }
            }
        }
        if stream_failed {
            continue;
        }
        if let Some(t) = total_bytes {
            let elapsed = started_at.elapsed().as_secs_f64();
            let speed = if elapsed >= 0.05 {
                Some((bytes.len() as f64 / elapsed) as u64)
            } else {
                None
            };
            on_progress(DownloadProgress {
                version: manifest.version.clone(),
                source: source_name.clone(),
                downloaded_bytes: bytes.len() as u64,
                total_bytes: Some(t),
                progress: Some(100),
                speed_bps: speed,
            });
        }
        let actual_sha = sha256_bytes(&bytes);
        let valid_expected_sha =
            asset.sha256.len() == 64 && asset.sha256.bytes().all(|b| b.is_ascii_hexdigit());
        if !valid_expected_sha || !actual_sha.eq_ignore_ascii_case(&asset.sha256) {
            tracing::warn!(
                source = %source_name,
                expected = %asset.sha256,
                actual = %actual_sha,
                "更新包 SHA-256 校验失败或清单缺少有效哈希，已拒绝使用"
            );
            download_err = Some(anyhow::anyhow!("更新包 SHA-256 校验失败"));
            continue;
        }

        let zip_path = updates_dir.join(format!("{}.zip", manifest.version));
        tokio::fs::write(&zip_path, &bytes).await?;
        let staging_dir = updates_dir.join(format!("staging-{}", manifest.version));
        let zip_for_extract = zip_path.clone();
        let staging_for_extract = staging_dir.clone();
        tokio::task::spawn_blocking(move || extract_zip_archive(&zip_for_extract, &staging_for_extract))
            .await??;
        let _ = tokio::fs::remove_file(&zip_path).await;

        let payload_root = find_extracted_payload_root(&staging_dir);
        #[cfg(target_os = "macos")]
        if payload_root
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("app"))
        {
            let payload_for_sign = payload_root.clone();
            let _ = tokio::task::spawn_blocking(move || {
                try_resign_macos_app_if_cert_present(&payload_for_sign);
            })
            .await;
        }
        if can_write_install {
            let payload_clone = payload_root.clone();
            let install_clone = install_dir.to_path_buf();
            let replaced = tokio::task::spawn_blocking(move || {
                apply_staged_update(&payload_clone, &install_clone)
            })
            .await??;
            let _ = tokio::fs::remove_dir_all(&staging_dir).await;
            tracing::info!(
                source = %source_name,
                version = %manifest.version,
                replaced,
                "已在后台完成新版本原地预替换，等待用户点击升级重启或下次启动生效"
            );
            return Ok(Some(PreparedUpdate {
                version: manifest.version,
                source: source_name,
                needs_elevation: false,
                install_dir: install_dir.to_path_buf(),
                staging_dir: None,
                cleanup_dir: None,
            }));
        }

        tracing::info!(
            source = %source_name,
            version = %manifest.version,
            staging = %payload_root.display(),
            "安装目录无写入权限，已就绪至临时目录，等待用户点击升级按钮并授权提权"
        );
        return Ok(Some(PreparedUpdate {
            version: manifest.version,
            source: source_name,
            needs_elevation: true,
            install_dir: install_dir.to_path_buf(),
            staging_dir: Some(payload_root),
            cleanup_dir: Some(staging_dir),
        }));
    }

    if let Some(err) = download_err {
        return Err(err);
    }
    Ok(None)
}

/// 当安装目录无写权限、用户主动点击升级按钮时，弹出原生提权确认并执行替换。
/// 成功后仍由原普通权限进程负责拉起新版，确保新版保持普通用户权限。
pub fn run_elevated_apply(
    current_exe: &Path,
    staging_dir: &Path,
    install_dir: &Path,
) -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        run_windows_uac_apply(current_exe, staging_dir, install_dir)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = current_exe;
        run_macos_admin_apply(staging_dir, install_dir)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = current_exe;
        apply_staged_update(staging_dir, install_dir).map(|_| ())
    }
}

/// 等待旧客户端进程彻底退出（避免重启升级时新版抢占数据目录互斥锁与 2222 端口）。
pub fn wait_for_process_exit(pid: u32, max_wait: std::time::Duration) {
    if pid == 0 || pid == std::process::id() {
        return;
    }
    #[cfg(windows)]
    {
        const SYNCHRONIZE: u32 = 0x0010_0000;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: i32, dwProcessId: u32) -> *mut std::ffi::c_void;
            fn WaitForSingleObject(hHandle: *mut std::ffi::c_void, dwMilliseconds: u32) -> u32;
            fn CloseHandle(hObject: *mut std::ffi::c_void) -> i32;
        }
        let handle = unsafe { OpenProcess(SYNCHRONIZE, 0, pid) };
        if !handle.is_null() {
            let ms = max_wait.as_millis().min(u32::MAX as u128) as u32;
            unsafe {
                WaitForSingleObject(handle, ms);
                CloseHandle(handle);
            }
        }
    }
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        let deadline = std::time::Instant::now() + max_wait;
        while std::time::Instant::now() < deadline {
            let alive = unsafe { kill(pid as i32, 0) } == 0;
            if !alive {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
}

/// 以当前普通用户权限拉起新版客户端，并传入当前 PID 让新版等待旧进程释放数据目录锁。
pub fn relaunch_updated_app(current_exe: &Path, install_dir: &Path) -> anyhow::Result<()> {
    let my_pid = std::process::id().to_string();
    #[cfg(target_os = "macos")]
    {
        let _ = current_exe;
        if install_dir
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
        {
            std::process::Command::new("open")
                .args([
                    "-n",
                    &install_dir.to_string_lossy(),
                    "--args",
                    "--wait-pid",
                    &my_pid,
                ])
                .spawn()?;
            return Ok(());
        }
    }
    let _ = install_dir;
    std::process::Command::new(current_exe)
        .args(["--wait-pid", &my_pid])
        .spawn()?;
    Ok(())
}

#[cfg(windows)]
fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '"')) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            out.push_str(&"\\".repeat(backslashes * 2 + 1));
            out.push('"');
            backslashes = 0;
        } else {
            out.push_str(&"\\".repeat(backslashes));
            backslashes = 0;
            out.push(ch);
        }
    }
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
    out
}

#[cfg(windows)]
fn run_windows_uac_apply(
    current_exe: &Path,
    staging_dir: &Path,
    install_dir: &Path,
) -> anyhow::Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    #[repr(C)]
    #[allow(non_snake_case)]
    struct ShellExecuteInfoW {
        cbSize: u32,
        fMask: u32,
        hwnd: *mut std::ffi::c_void,
        lpVerb: *const u16,
        lpFile: *const u16,
        lpParameters: *const u16,
        lpDirectory: *const u16,
        nShow: i32,
        hInstApp: *mut std::ffi::c_void,
        lpIDList: *mut std::ffi::c_void,
        lpClass: *const u16,
        hkeyClass: *mut std::ffi::c_void,
        dwHotKey: u32,
        hIconOrMonitor: *mut std::ffi::c_void,
        hProcess: *mut std::ffi::c_void,
    }

    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    const SW_HIDE: i32 = 0;
    const INFINITE: u32 = 0xFFFF_FFFF;
    const ERROR_CANCELLED: u32 = 1223;

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteExW(pExecInfo: *mut ShellExecuteInfoW) -> i32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn WaitForSingleObject(hHandle: *mut std::ffi::c_void, dwMilliseconds: u32) -> u32;
        fn GetExitCodeProcess(hProcess: *mut std::ffi::c_void, lpExitCode: *mut u32) -> i32;
        fn CloseHandle(hObject: *mut std::ffi::c_void) -> i32;
        fn GetLastError() -> u32;
    }

    fn to_wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    let params = format!(
        "--apply-update-from {} --apply-update-to {}",
        quote_windows_arg(&staging_dir.to_string_lossy()),
        quote_windows_arg(&install_dir.to_string_lossy()),
    );
    let verb_w = to_wide(OsStr::new("runas"));
    let file_w = to_wide(current_exe.as_os_str());
    let params_w = to_wide(OsStr::new(&params));

    let mut info = ShellExecuteInfoW {
        cbSize: std::mem::size_of::<ShellExecuteInfoW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        hwnd: std::ptr::null_mut(),
        lpVerb: verb_w.as_ptr(),
        lpFile: file_w.as_ptr(),
        lpParameters: params_w.as_ptr(),
        lpDirectory: std::ptr::null(),
        nShow: SW_HIDE,
        hInstApp: std::ptr::null_mut(),
        lpIDList: std::ptr::null_mut(),
        lpClass: std::ptr::null(),
        hkeyClass: std::ptr::null_mut(),
        dwHotKey: 0,
        hIconOrMonitor: std::ptr::null_mut(),
        hProcess: std::ptr::null_mut(),
    };

    let ok = unsafe { ShellExecuteExW(&mut info) };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        if code == ERROR_CANCELLED {
            anyhow::bail!("已取消管理员授权，未执行升级");
        }
        anyhow::bail!("拉起管理员升级进程失败 (Win32 error {code})");
    }

    let mut exit_code: u32 = 1;
    if !info.hProcess.is_null() {
        unsafe {
            WaitForSingleObject(info.hProcess, INFINITE);
            GetExitCodeProcess(info.hProcess, &mut exit_code);
            CloseHandle(info.hProcess);
        }
    }
    if exit_code != 0 {
        anyhow::bail!("管理员升级进程执行失败 (exit={exit_code})");
    }
    Ok(())
}

/// 生成 macOS 提权升级原子切换脚本：先用 `ditto` 拷入同目录临时包，再毫秒级双 `mv` 交换（失败自动回滚），
/// 并在提权上下文中顺手清理本次与历史 `.old.*` 残留。
pub fn build_macos_admin_apply_script(
    staging_dir: &Path,
    install_dir: &Path,
    backup: &Path,
    new_tmp: &Path,
) -> String {
    let escape_sh = |p: &Path| p.to_string_lossy().replace('\'', "'\\''");
    let stg = escape_sh(staging_dir);
    let inst = escape_sh(install_dir);
    let bak = escape_sh(backup);
    let tmp = escape_sh(new_tmp);
    format!(
        "rm -rf '{tmp}' && ditto '{stg}' '{tmp}' && mv '{inst}' '{bak}' && (mv '{tmp}' '{inst}' || {{ mv '{bak}' '{inst}'; rm -rf '{tmp}'; exit 1; }}) && rm -rf '{bak}' '{inst}'.old.*"
    )
}

#[cfg(target_os = "macos")]
fn run_macos_admin_apply(staging_dir: &Path, install_dir: &Path) -> anyhow::Result<()> {
    let ts = now_unix();
    let app_name = install_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("StarBridge.app");
    let backup = install_dir.with_file_name(format!("{app_name}.old.{ts}"));
    let new_tmp = install_dir.with_file_name(format!("{app_name}.new.{ts}"));
    let shell_cmd = build_macos_admin_apply_script(staging_dir, install_dir, &backup, &new_tmp);
    let apple_script = format!(
        "do shell script \"{}\" with administrator privileges",
        shell_cmd.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let output = std::process::Command::new("osascript")
        .args(["-e", &apple_script])
        .output()?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("macOS 管理员授权升级失败: {}", err.trim());
    }
    Ok(())
}

/// macOS 本地自签名证书通用名称（用于升级后保持固定代码签名身份，避免重复触发 TCC 文件夹授权弹窗）。
pub const MACOS_LOCAL_SIGN_CERT_NAME: &str = "StarBridge Local Sign";

/// 解析 `security find-identity -v -p codesigning` 输出，判断是否存在指定名称的有效代码签名证书。
pub fn parse_codesign_identity_present(output: &str, cert_name: &str) -> bool {
    let quoted = format!("\"{cert_name}\"");
    output
        .lines()
        .any(|line| line.contains(&quoted) && !line.contains("CSSMERR_"))
}

/// 生成兼容 macOS 自带 LibreSSL 与 OpenSSL 的代码签名自签名证书配置。
pub fn build_local_codesign_openssl_config(cert_name: &str) -> String {
    format!(
        "[req]\n\
distinguished_name = req_dn\n\
x509_extensions = v3_codesign\n\
prompt = no\n\
\n\
[req_dn]\n\
CN = {cert_name}\n\
\n\
[v3_codesign]\n\
basicConstraints = critical,CA:FALSE\n\
keyUsage = critical,digitalSignature\n\
extendedKeyUsage = critical,codeSigning\n"
    )
}

/// 检测本机是否已安装并信任 `StarBridge Local Sign` 代码签名证书（非 macOS 恒返回 `true` 表示无需提示）。
#[cfg(target_os = "macos")]
pub fn has_macos_local_signing_cert() -> bool {
    let Ok(out) = std::process::Command::new("/usr/bin/security")
        .args(["find-identity", "-v", "-p", "codesigning"])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    parse_codesign_identity_present(
        &String::from_utf8_lossy(&out.stdout),
        MACOS_LOCAL_SIGN_CERT_NAME,
    )
}

#[cfg(not(target_os = "macos"))]
pub fn has_macos_local_signing_cert() -> bool {
    true
}

/// 若本机存在 `StarBridge Local Sign` 证书，静默对目标 `.app` 包执行重签；无证书时静默跳过。
#[cfg(target_os = "macos")]
pub fn try_resign_macos_app_if_cert_present(app_bundle: &Path) -> bool {
    if !has_macos_local_signing_cert() {
        return false;
    }
    let status = std::process::Command::new("/usr/bin/codesign")
        .args(["--force", "--deep", "--sign", MACOS_LOCAL_SIGN_CERT_NAME])
        .arg(app_bundle)
        .status();
    match status {
        Ok(s) if s.success() => {
            tracing::info!(app = %app_bundle.display(), cert = MACOS_LOCAL_SIGN_CERT_NAME, "已使用本机签名证书静默重签更新包");
            true
        }
        Ok(s) => {
            tracing::warn!(app = %app_bundle.display(), ?s, "使用本机签名证书重签更新包失败");
            false
        }
        Err(err) => {
            tracing::warn!(app = %app_bundle.display(), %err, "执行 codesign 重签更新包失败");
            false
        }
    }
}

/// 创建并信任 `StarBridge Local Sign` 本地代码签名证书，并立即对当前运行的 `.app` 包执行一次重签。
/// 首次信任证书时会触发一次 macOS 系统密码 / Touch ID 确认，之后升级重签均完全静默。
#[cfg(target_os = "macos")]
pub fn setup_macos_local_signing_cert(current_exe: &Path) -> anyhow::Result<()> {
    if !has_macos_local_signing_cert() {
        let home = std::env::var("HOME")
            .map_err(|_| anyhow::anyhow!("无法获取当前用户主目录 HOME"))?;
        let keychain = PathBuf::from(&home).join("Library/Keychains/login.keychain-db");
        let tmp_dir = std::env::temp_dir().join(format!(
            "starbridge-local-sign-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&tmp_dir)?;
        let cleanup = || {
            let _ = fs::remove_dir_all(&tmp_dir);
        };

        let cnf_path = tmp_dir.join("codesign.cnf");
        let key_path = tmp_dir.join("key.pem");
        let cert_path = tmp_dir.join("cert.pem");
        let p12_path = tmp_dir.join("cert.p12");
        let p12_pass = uuid::Uuid::new_v4().to_string();

        if let Err(err) = fs::write(&cnf_path, build_local_codesign_openssl_config(MACOS_LOCAL_SIGN_CERT_NAME)) {
            cleanup();
            return Err(err.into());
        }

        let req_out = std::process::Command::new("/usr/bin/openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "3650",
                "-config",
            ])
            .arg(&cnf_path)
            .arg("-keyout")
            .arg(&key_path)
            .arg("-out")
            .arg(&cert_path)
            .output();
        let req_ok = matches!(&req_out, Ok(o) if o.status.success());
        if !req_ok {
            let detail = req_out
                .map(|o| String::from_utf8_lossy(&o.stderr).trim().to_string())
                .unwrap_or_else(|e| e.to_string());
            cleanup();
            anyhow::bail!("生成本机签名证书失败: {detail}");
        }

        // 先尝试不带 -legacy（macOS 自带 LibreSSL 默认支持）；若遇 OpenSSL 3 算法不兼容则回退 -legacy。
        let pass_arg = format!("pass:{p12_pass}");
        let export_p12 = |legacy: bool| {
            let mut cmd = std::process::Command::new("/usr/bin/openssl");
            cmd.arg("pkcs12").arg("-export");
            if legacy {
                cmd.arg("-legacy");
            }
            cmd.arg("-out")
                .arg(&p12_path)
                .arg("-inkey")
                .arg(&key_path)
                .arg("-in")
                .arg(&cert_path)
                .arg("-passout")
                .arg(&pass_arg)
                .output()
        };
        let p12_res = match export_p12(true) {
            Ok(o) if o.status.success() => Ok(o),
            _ => export_p12(false),
        };
        if !matches!(&p12_res, Ok(o) if o.status.success()) {
            let detail = p12_res
                .map(|o| String::from_utf8_lossy(&o.stderr).trim().to_string())
                .unwrap_or_else(|e| e.to_string());
            cleanup();
            anyhow::bail!("打包本机签名证书失败: {detail}");
        }

        let import_out = std::process::Command::new("/usr/bin/security")
            .arg("import")
            .arg(&p12_path)
            .arg("-k")
            .arg(&keychain)
            .arg("-P")
            .arg(&p12_pass)
            .args(["-T", "/usr/bin/codesign", "-T", "/usr/bin/security"])
            .output();
        if !matches!(&import_out, Ok(o) if o.status.success()) {
            let detail = import_out
                .map(|o| String::from_utf8_lossy(&o.stderr).trim().to_string())
                .unwrap_or_else(|e| e.to_string());
            cleanup();
            anyhow::bail!("导入证书到登录钥匙串失败: {detail}");
        }

        let trust_out = std::process::Command::new("/usr/bin/security")
            .args(["add-trusted-cert", "-r", "trustRoot", "-p", "codeSign", "-k"])
            .arg(&keychain)
            .arg(&cert_path)
            .output();
        cleanup();
        if !matches!(&trust_out, Ok(o) if o.status.success()) {
            let detail = trust_out
                .map(|o| String::from_utf8_lossy(&o.stderr).trim().to_string())
                .unwrap_or_else(|e| e.to_string());
            if detail.contains("canceled") || detail.contains("cancelled") || detail.contains("-128") {
                anyhow::bail!("已取消系统信任授权，未完成本机签名配置");
            }
            anyhow::bail!("设置证书代码签名信任失败: {detail}");
        }
    }

    // 证书就绪后，顺手对当前运行的 StarBridge.app 做一次重签（若当前目录可写直接签，不可写则通过提权指定用户钥匙串重签）。
    if let Some(app_bundle) = detect_install_dir(current_exe) {
        if app_bundle
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("app"))
        {
            if !try_resign_macos_app_if_cert_present(&app_bundle) {
                if let Ok(home) = std::env::var("HOME") {
                    let keychain = PathBuf::from(&home).join("Library/Keychains/login.keychain-db");
                    let esc = |p: &Path| p.to_string_lossy().replace('\'', "'\\''");
                    let shell_cmd = format!(
                        "/usr/bin/codesign --force --deep --keychain '{}' --sign '{}' '{}'",
                        esc(&keychain),
                        MACOS_LOCAL_SIGN_CERT_NAME,
                        esc(&app_bundle)
                    );
                    let apple_script = format!(
                        "do shell script \"{}\" with administrator privileges",
                        shell_cmd.replace('\\', "\\\\").replace('"', "\\\"")
                    );
                    let _ = std::process::Command::new("/usr/bin/osascript")
                        .args(["-e", &apple_script])
                        .status();
                }
            }
        }
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn setup_macos_local_signing_cert(_current_exe: &Path) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, routing::get};
    use std::collections::HashMap;
    use std::io::Write;

    fn build_test_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = io::Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut cursor);
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            for (name, data) in files {
                zip.start_file(*name, options).unwrap();
                zip.write_all(data).unwrap();
            }
            zip.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[tokio::test]
    async fn dual_source_fallback_and_in_place_pre_replace_work_with_local_mock_server() {
        let temp = std::env::temp_dir().join(format!("starbridge-upd-{}", uuid::Uuid::new_v4()));
        let install_dir = temp.join("install");
        let data_root = temp.join("data");
        fs::create_dir_all(install_dir.join("bin")).unwrap();
        fs::create_dir_all(&data_root).unwrap();

        // 模拟现有旧版安装目录：starbridge.exe 会变化，tailscaled.exe 内容不变
        fs::write(install_dir.join("starbridge-client.exe"), b"old-client-v0.3.4").unwrap();
        fs::write(install_dir.join("bin/tailscaled.exe"), b"same-tailscaled-binary").unwrap();

        let zip_bytes = build_test_zip(&[
            (
                "StarBridge-client-0.3.5-windows-x86_64/starbridge-client.exe",
                b"new-client-v0.3.5",
            ),
            (
                "StarBridge-client-0.3.5-windows-x86_64/bin/tailscaled.exe",
                b"same-tailscaled-binary",
            ),
        ]);
        let zip_sha = sha256_bytes(&zip_bytes);
        let zip_len = zip_bytes.len() as u64;
        let zip_bytes_shared = std::sync::Arc::new(zip_bytes);

        // 启动本地模拟更新服务器（模拟 GitHub 源）
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let manifest = UpdateManifest {
            version: "0.3.5".into(),
            published_at: "2026-12-26T00:00:00Z".into(),
            notes: "test release".into(),
            platforms: HashMap::from([(
                "windows-x86_64".into(),
                UpdateAsset {
                    filename: "StarBridge-client-0.3.5-windows-x86_64.zip".into(),
                    sha256: zip_sha,
                    size: zip_len,
                    url: format!("{base_url}/download/app.zip"),
                },
            )]),
        };
        let router = Router::new()
            .route(
                "/latest.json",
                get({
                    let manifest = manifest.clone();
                    move || {
                        let manifest = manifest.clone();
                        async move { axum::Json(manifest) }
                    }
                }),
            )
            .route(
                "/download/app.zip",
                get({
                    let bytes = zip_bytes_shared.clone();
                    move || {
                        let bytes = bytes.clone();
                        async move { (*bytes).clone() }
                    }
                }),
            );
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let http = reqwest::Client::new();
        // 源 1 故意不可达，验证自动回退到源 2
        let sources = vec![
            ("server".into(), "http://127.0.0.1:1/api/v1/updates/latest.json".into()),
            ("github".into(), format!("{base_url}/latest.json")),
        ];

        // 1) 有写权限场景：原地预替换，跳过未变化的 tailscaled.exe，旧 client 改名为 .old.*
        let mut saw_downloading = false;
        let mut saw_progress_100 = false;
        let prepared = check_and_prepare_update_with_options(
            &http,
            "0.3.4",
            "windows-x86_64",
            &sources,
            &data_root,
            &install_dir,
            true,
            |prog| {
                if prog.version == "0.3.5" && prog.source == "github" {
                    saw_downloading = true;
                    if prog.progress == Some(100) {
                        saw_progress_100 = true;
                    }
                }
            },
        )
        .await
        .unwrap()
        .expect("should prepare update");
        assert!(saw_downloading);
        assert!(saw_progress_100);

        assert_eq!(prepared.version, "0.3.5");
        assert_eq!(prepared.source, "github");
        assert!(!prepared.needs_elevation);
        assert_eq!(
            fs::read(install_dir.join("starbridge-client.exe")).unwrap(),
            b"new-client-v0.3.5"
        );
        // 确认旧文件被改名为 .old.* 且未变化的 tailscaled.exe 没有产生 .old.*
        let root_olds: Vec<_> = fs::read_dir(&install_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".old."))
            .collect();
        assert_eq!(root_olds.len(), 1);
        let bin_olds: Vec<_> = fs::read_dir(install_dir.join("bin"))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".old."))
            .collect();
        assert_eq!(bin_olds.len(), 0);

        // 启动时清理 .old.* 残留
        cleanup_old_update_files(&install_dir);
        let remaining_olds: Vec<_> = fs::read_dir(&install_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".old."))
            .collect();
        assert_eq!(remaining_olds.len(), 0);

        // 2) 无写权限场景：不碰 install_dir，停留在 needs_elevation 并保留 staging 目录
        let ro_install = temp.join("readonly-install");
        fs::create_dir_all(&ro_install).unwrap();
        fs::write(ro_install.join("starbridge-client.exe"), b"old-ro-v0.3.4").unwrap();
        let elevated = check_and_prepare_update_with_options(
            &http,
            "0.3.4",
            "windows-x86_64",
            &sources,
            &data_root,
            &ro_install,
            false,
            |_| {},
        )
        .await
        .unwrap()
        .expect("should stage for elevation");
        assert!(elevated.needs_elevation);
        assert_eq!(
            fs::read(ro_install.join("starbridge-client.exe")).unwrap(),
            b"old-ro-v0.3.4"
        );
        let staged = elevated.staging_dir.as_ref().unwrap();
        assert!(staged.join("starbridge-client.exe").is_file());

        // 模拟提权进程执行替换
        apply_staged_update(staged, &ro_install).unwrap();
        assert_eq!(
            fs::read(ro_install.join("starbridge-client.exe")).unwrap(),
            b"new-client-v0.3.5"
        );

        let _ = fs::remove_dir_all(temp);
    }

    #[tokio::test]
    async fn tampered_zip_is_rejected_by_sha256_check() {
        let temp = std::env::temp_dir().join(format!("starbridge-bad-upd-{}", uuid::Uuid::new_v4()));
        let install_dir = temp.join("install");
        let data_root = temp.join("data");
        fs::create_dir_all(&install_dir).unwrap();
        fs::create_dir_all(&data_root).unwrap();
        fs::write(install_dir.join("starbridge-client.exe"), b"old-v0.3.4").unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let manifest = UpdateManifest {
            version: "0.3.5".into(),
            published_at: String::new(),
            notes: String::new(),
            platforms: HashMap::from([(
                "windows-x86_64".into(),
                UpdateAsset {
                    filename: "bad.zip".into(),
                    sha256: "0".repeat(64),
                    size: 16,
                    url: format!("{base_url}/bad.zip"),
                },
            )]),
        };
        let router = Router::new()
            .route("/latest.json", get(move || async move { axum::Json(manifest.clone()) }))
            .route("/bad.zip", get(|| async { b"corrupted-payload".to_vec() }));
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let err = check_and_prepare_update_with_options(
            &reqwest::Client::new(),
            "0.3.4",
            "windows-x86_64",
            &[("github".into(), format!("{base_url}/latest.json"))],
            &data_root,
            &install_dir,
            true,
            |_| {},
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("SHA-256"));
        assert_eq!(
            fs::read(install_dir.join("starbridge-client.exe")).unwrap(),
            b"old-v0.3.4"
        );
        let _ = fs::remove_dir_all(temp);
    }

    #[test]
    fn wait_for_process_exit_returns_immediately_for_nonexistent_pid() {
        let start = std::time::Instant::now();
        wait_for_process_exit(0, std::time::Duration::from_secs(2));
        wait_for_process_exit(std::process::id(), std::time::Duration::from_secs(2));
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn parses_windows_and_macos_system_proxy_strings() {
        assert_eq!(
            parse_windows_proxy_server("127.0.0.1:7897").as_deref(),
            Some("http://127.0.0.1:7897")
        );
        assert_eq!(
            parse_windows_proxy_server("http=127.0.0.1:7890;https=127.0.0.1:7897").as_deref(),
            Some("http://127.0.0.1:7897")
        );
        assert_eq!(
            parse_windows_proxy_server("socks=127.0.0.1:1080").as_deref(),
            None
        );
        let scutil_out = r#"<dictionary> {
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7897
  HTTPSProxy : 127.0.0.1
}"#;
        assert_eq!(
            parse_macos_scutil_proxy(scutil_out).as_deref(),
            Some("http://127.0.0.1:7897")
        );
        assert_eq!(
            parse_macos_scutil_proxy("HTTPSEnable : 0\nHTTPEnable : 0\n"),
            None
        );
    }

    #[tokio::test]
    async fn speed_probe_prefers_faster_source_track() {
        let temp = std::env::temp_dir().join(format!("starbridge-race-upd-{}", uuid::Uuid::new_v4()));
        let install_dir = temp.join("install");
        let data_root = temp.join("data");
        fs::create_dir_all(&install_dir).unwrap();
        fs::create_dir_all(&data_root).unwrap();
        fs::write(install_dir.join("starbridge-client.exe"), b"old-v0.3.4").unwrap();

        let zip_bytes = build_test_zip(&[("starbridge-client.exe", b"new-v0.3.5-fast")]);
        let zip_sha = sha256_bytes(&zip_bytes);

        // 慢源：下载响应人为延迟 1.5s
        let slow_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_base = format!("http://{}", slow_listener.local_addr().unwrap());
        let slow_manifest = UpdateManifest {
            version: "0.3.5".into(),
            published_at: String::new(),
            notes: String::new(),
            platforms: HashMap::from([(
                "windows-x86_64".into(),
                UpdateAsset {
                    filename: "pkg.zip".into(),
                    sha256: zip_sha.clone(),
                    size: zip_bytes.len() as u64,
                    url: format!("{slow_base}/pkg.zip"),
                },
            )]),
        };
        let slow_zip = zip_bytes.clone();
        let slow_router = Router::new()
            .route(
                "/latest.json",
                get(move || async move { axum::Json(slow_manifest.clone()) }),
            )
            .route(
                "/pkg.zip",
                get(move || {
                    let data = slow_zip.clone();
                    async move {
                        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                        data
                    }
                }),
            );
        tokio::spawn(async move {
            axum::serve(slow_listener, slow_router).await.unwrap();
        });

        // 快源：立刻返回
        let fast_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fast_base = format!("http://{}", fast_listener.local_addr().unwrap());
        let fast_manifest = UpdateManifest {
            version: "0.3.5".into(),
            published_at: String::new(),
            notes: String::new(),
            platforms: HashMap::from([(
                "windows-x86_64".into(),
                UpdateAsset {
                    filename: "pkg.zip".into(),
                    sha256: zip_sha,
                    size: zip_bytes.len() as u64,
                    url: format!("{fast_base}/pkg.zip"),
                },
            )]),
        };
        let fast_zip = zip_bytes;
        let fast_router = Router::new()
            .route(
                "/latest.json",
                get(move || async move { axum::Json(fast_manifest.clone()) }),
            )
            .route(
                "/pkg.zip",
                get(move || {
                    let data = fast_zip.clone();
                    async move { data }
                }),
            );
        tokio::spawn(async move {
            axum::serve(fast_listener, fast_router).await.unwrap();
        });

        // 慢源排在前面，测速后应选出排在后面的快源 github
        let prepared = check_and_prepare_update_with_routes(
            &reqwest::Client::builder().no_proxy().build().unwrap(),
            None,
            "0.3.4",
            "windows-x86_64",
            &[
                ("server".into(), format!("{slow_base}/latest.json")),
                ("github".into(), format!("{fast_base}/latest.json")),
            ],
            &data_root,
            &install_dir,
            true,
            |_| {},
        )
        .await
        .unwrap()
        .expect("should prepare update");

        assert_eq!(prepared.source, "github");
        assert_eq!(
            fs::read(install_dir.join("starbridge-client.exe")).unwrap(),
            b"new-v0.3.5-fast"
        );
        let _ = fs::remove_dir_all(temp);
    }

    #[tokio::test]
    async fn empty_sha256_manifest_is_rejected() {
        let temp = std::env::temp_dir().join(format!("starbridge-emptysha-{}", uuid::Uuid::new_v4()));
        let install_dir = temp.join("install");
        let data_root = temp.join("data");
        fs::create_dir_all(&install_dir).unwrap();
        fs::create_dir_all(&data_root).unwrap();
        fs::write(install_dir.join("starbridge-client.exe"), b"old-v0.3.4").unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let zip_bytes = build_test_zip(&[("starbridge-client.exe", b"unsigned-evil")]);
        let manifest = UpdateManifest {
            version: "0.3.5".into(),
            published_at: String::new(),
            notes: String::new(),
            platforms: HashMap::from([(
                "windows-x86_64".into(),
                UpdateAsset {
                    filename: "emptysha.zip".into(),
                    sha256: String::new(),
                    size: zip_bytes.len() as u64,
                    url: format!("{base_url}/emptysha.zip"),
                },
            )]),
        };
        let router = Router::new()
            .route("/latest.json", get(move || async move { axum::Json(manifest.clone()) }))
            .route("/emptysha.zip", get(move || { let z = zip_bytes.clone(); async move { z } }));
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let res = check_and_prepare_update_with_options(
            &reqwest::Client::new(),
            "0.3.4",
            "windows-x86_64",
            &[("github".into(), format!("{base_url}/latest.json"))],
            &data_root,
            &install_dir,
            true,
            |_| {},
        )
        .await;
        assert!(res.is_err(), "manifest with empty sha256 must be rejected");
        assert_eq!(
            fs::read(install_dir.join("starbridge-client.exe")).unwrap(),
            b"old-v0.3.4"
        );
        let _ = fs::remove_dir_all(temp);
    }

    #[test]
    fn apply_staged_update_rolls_back_all_files_on_midway_failure_and_builds_safe_macos_script() {
        let temp = std::env::temp_dir().join(format!("starbridge-rollback-{}", uuid::Uuid::new_v4()));
        let install_dir = temp.join("install");
        let payload_dir = temp.join("payload");
        fs::create_dir_all(install_dir.join("bin")).unwrap();
        fs::create_dir_all(payload_dir.join("bin")).unwrap();
        fs::write(install_dir.join("a_client.exe"), b"old-client").unwrap();
        fs::create_dir_all(install_dir.join("bin/z_mcp.exe")).unwrap();
        fs::write(install_dir.join("bin/z_mcp.exe/lock"), b"blocker").unwrap();

        fs::write(payload_dir.join("a_client.exe"), b"new-client").unwrap();
        fs::write(payload_dir.join("bin/z_mcp.exe"), b"new-mcp").unwrap();

        let err = apply_staged_update(&payload_dir, &install_dir).unwrap_err();
        assert!(!err.to_string().is_empty());
        assert_eq!(
            fs::read(install_dir.join("a_client.exe")).unwrap(),
            b"old-client",
            "first replaced file must be rolled back when a subsequent file fails"
        );

        let script = build_macos_admin_apply_script(
            Path::new("/tmp/stg/StarBridge.app"),
            Path::new("/Applications/StarBridge.app"),
            Path::new("/Applications/StarBridge.app.old.123"),
            Path::new("/Applications/StarBridge.app.new.123"),
        );
        assert!(script.contains("ditto"));
        assert!(script.contains("mv '/Applications/StarBridge.app.old.123' '/Applications/StarBridge.app'"));
        assert!(script.contains("rm -rf '/Applications/StarBridge.app.old.123' '/Applications/StarBridge.app'.old.*"));
        let _ = fs::remove_dir_all(temp);
    }

    #[tokio::test]
    async fn multi_track_prefers_highest_version_and_ignores_other_source_error_when_up_to_date() {
        let temp = std::env::temp_dir().join(format!("starbridge-ver-race-{}", uuid::Uuid::new_v4()));
        let install_dir = temp.join("install");
        let data_root = temp.join("data");
        fs::create_dir_all(&install_dir).unwrap();
        fs::create_dir_all(&data_root).unwrap();
        fs::write(install_dir.join("starbridge-client.exe"), b"old-v0.3.5").unwrap();

        let old_zip = build_test_zip(&[("starbridge-client.exe", b"older-v0.3.6")]);
        let old_sha = sha256_bytes(&old_zip);
        let new_zip = build_test_zip(&[("starbridge-client.exe", b"newer-v0.3.7")]);
        let new_sha = sha256_bytes(&new_zip);

        let fast_old_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fast_old_base = format!("http://{}", fast_old_listener.local_addr().unwrap());
        let fast_old_manifest = UpdateManifest {
            version: "0.3.6".into(),
            published_at: String::new(),
            notes: String::new(),
            platforms: HashMap::from([(
                "windows-x86_64".into(),
                UpdateAsset {
                    filename: "v036.zip".into(),
                    sha256: old_sha,
                    size: old_zip.len() as u64,
                    url: format!("{fast_old_base}/v036.zip"),
                },
            )]),
        };
        let r1 = Router::new()
            .route("/latest.json", get(move || async move { axum::Json(fast_old_manifest.clone()) }))
            .route("/v036.zip", get(move || { let d = old_zip.clone(); async move { d } }));
        tokio::spawn(async move { axum::serve(fast_old_listener, r1).await.unwrap(); });

        let slow_new_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_new_base = format!("http://{}", slow_new_listener.local_addr().unwrap());
        let slow_new_manifest = UpdateManifest {
            version: "0.3.7".into(),
            published_at: String::new(),
            notes: String::new(),
            platforms: HashMap::from([(
                "windows-x86_64".into(),
                UpdateAsset {
                    filename: "v037.zip".into(),
                    sha256: new_sha,
                    size: new_zip.len() as u64,
                    url: format!("{slow_new_base}/v037.zip"),
                },
            )]),
        };
        let r2 = Router::new()
            .route("/latest.json", get(move || async move { axum::Json(slow_new_manifest.clone()) }))
            .route("/v037.zip", get(move || {
                let d = new_zip.clone();
                async move {
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    d
                }
            }));
        tokio::spawn(async move { axum::serve(slow_new_listener, r2).await.unwrap(); });

        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let prepared = check_and_prepare_update_with_routes(
            &http,
            None,
            "0.3.5",
            "windows-x86_64",
            &[
                ("server".into(), format!("{fast_old_base}/latest.json")),
                ("github".into(), format!("{slow_new_base}/latest.json")),
            ],
            &data_root,
            &install_dir,
            true,
            |_| {},
        )
        .await
        .unwrap()
        .expect("should prepare update");
        assert_eq!(prepared.version, "0.3.7");

        let res_up_to_date = check_and_prepare_update_with_routes(
            &http,
            None,
            "0.3.6",
            "windows-x86_64",
            &[
                ("server".into(), format!("{fast_old_base}/latest.json")),
                ("github".into(), format!("{fast_old_base}/nonexistent-404")),
            ],
            &data_root,
            &install_dir,
            true,
            |_| {},
        )
        .await;
        assert!(matches!(res_up_to_date, Ok(None)));
        let _ = fs::remove_dir_all(temp);
    }

    #[test]
    fn parses_macos_codesign_identity_and_builds_valid_openssl_config() {
        let valid_out = r#"  1) AABBCCDD11223344556677889900AABBCCDD1122 "StarBridge Local Sign"
     1 valid identities found
"#;
        assert!(parse_codesign_identity_present(valid_out, MACOS_LOCAL_SIGN_CERT_NAME));

        let untrusted_out = r#"  1) AABBCCDD11223344556677889900AABBCCDD1122 "StarBridge Local Sign" (CSSMERR_TP_NOT_TRUSTED)
     0 valid identities found
"#;
        assert!(!parse_codesign_identity_present(untrusted_out, MACOS_LOCAL_SIGN_CERT_NAME));
        assert!(!parse_codesign_identity_present("0 valid identities found\n", MACOS_LOCAL_SIGN_CERT_NAME));

        let cnf = build_local_codesign_openssl_config(MACOS_LOCAL_SIGN_CERT_NAME);
        assert!(cnf.contains("CN = StarBridge Local Sign"));
        assert!(cnf.contains("extendedKeyUsage = critical,codeSigning"));
    }
}
