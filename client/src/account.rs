//! Account forms, server URL normalization, and cross-platform SSH terminal launcher helpers.
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct ProbeForm {
    pub server_url: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct LoginForm {
    pub server_url: String,
    pub username: String,
    pub password: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct RegisterForm {
    pub server_url: String,
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub confirm_password: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct UpdateProfileForm {
    pub peer_name: String,
    pub display_name: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub direct_only: bool,
    #[serde(default)]
    pub ssh_user: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct DeleteDeviceForm {
    pub peer_name: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct OpenSshForm {
    pub peer_name: String,
    #[serde(default)]
    pub ssh_user: Option<String>,
}

pub fn normalize_server_url(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    anyhow::ensure!(
        !trimmed.is_empty(),
        "请输入服务器 URL（例如 https://your-server.example.com）"
    );
    anyhow::ensure!(
        trimmed.starts_with("https://") || trimmed.starts_with("http://"),
        "服务器 URL 必须以 https:// 或 http:// 开头"
    );
    anyhow::ensure!(
        !trimmed.chars().any(char::is_whitespace),
        "服务器 URL 不能包含空白字符"
    );
    Ok(trimmed.to_string())
}

pub fn validate_ssh_user_token(ssh_user: &str) -> anyhow::Result<String> {
    let trimmed = ssh_user.trim();
    anyhow::ensure!(!trimmed.is_empty(), "SSH 用户名不能为空");
    anyhow::ensure!(
        !trimmed.starts_with('-')
            && trimmed.chars().count() <= 64
            && !trimmed
                .chars()
                .any(|c| c.is_control() || matches!(c, '\'' | '"' | '`' | '$' | ';' | '&' | '|' | ' ')),
        "SSH 用户名包含不安全的特殊字符"
    );
    Ok(trimmed.to_string())
}

pub fn build_single_device_ssh_command(
    mcp_exe: &Path,
    custom_data_dir: Option<&Path>,
    identity_file: &Path,
    peer_name: &str,
) -> anyhow::Result<String> {
    let clean_peer = crate::identity::sanitize_dns_label(peer_name)
        .ok_or_else(|| anyhow::anyhow!("无效的目标节点标识: {peer_name}"))?;
    let proxy_opt = crate::mcp::build_proxy_command_option(mcp_exe, custom_data_dir);
    let key_str = identity_file.to_string_lossy();
    let port = starbridge_protocol::EMBEDDED_SSH_PORT;
    let user = starbridge_protocol::EMBEDDED_SSH_USER;
    #[cfg(windows)]
    {
        let escaped_proxy = proxy_opt.replace('"', "\\\"");
        Ok(format!(
            "ssh -p {port} -i \"{key_str}\" -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o \"{escaped_proxy}\" {user}@{clean_peer}"
        ))
    }
    #[cfg(not(windows))]
    {
        let sh_single = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
        Ok(format!(
            "ssh -p {port} -i {} -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o {} {user}@{clean_peer}",
            sh_single(&key_str),
            sh_single(&proxy_opt),
        ))
    }
}

/// 检查系统原生 `ssh` 可执行文件是否存在（仅在用户发起 SSH/MCP 调用时按需检查，绝不常驻自检）。
pub fn ensure_system_ssh_available(ssh_exe: &Path) -> anyhow::Result<PathBuf> {
    if ssh_exe.components().count() > 1 {
        if ssh_exe.is_file() {
            return Ok(ssh_exe.to_path_buf());
        }
    } else if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(ssh_exe);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    anyhow::bail!(
        "未在系统中找到原生 ssh 客户端程序（{}），请先安装 OpenSSH Client 后重试 / Native ssh client executable was not found ({}); please install OpenSSH Client and retry",
        ssh_exe.display(),
        ssh_exe.display()
    )
}

pub fn build_powershell_ssh_command(
    ssh_exe: &Path,
    mcp_exe: &Path,
    custom_data_dir: Option<&Path>,
    identity_file: &Path,
    peer_name: &str,
) -> String {
    let ps_escape = |s: &str| s.replace('\'', "''");
    let ssh_str = ps_escape(&ssh_exe.to_string_lossy());
    let key_str = ps_escape(&identity_file.to_string_lossy());
    let proxy_opt = crate::mcp::build_proxy_command_option(mcp_exe, custom_data_dir);
    let proxy_escaped = ps_escape(&proxy_opt);
    let port = starbridge_protocol::EMBEDDED_SSH_PORT;
    let destination = ps_escape(&format!(
        "{}@{peer_name}",
        starbridge_protocol::EMBEDDED_SSH_USER
    ));
    format!(
        "& '{ssh_str}' -p {port} -i '{key_str}' -o 'IdentitiesOnly=yes' -o 'StrictHostKeyChecking=accept-new' -o '{proxy_escaped}' '{destination}'"
    )
}

pub fn build_macos_applescript_command(
    ssh_exe: &Path,
    mcp_exe: &Path,
    custom_data_dir: Option<&Path>,
    identity_file: &Path,
    peer_name: &str,
) -> String {
    let sh_single = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
    let proxy_opt = crate::mcp::build_proxy_command_option(mcp_exe, custom_data_dir);
    let port = starbridge_protocol::EMBEDDED_SSH_PORT;
    let shell_line = format!(
        "{} -p {port} -i {} -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o {} {}",
        sh_single(&ssh_exe.to_string_lossy()),
        sh_single(&identity_file.to_string_lossy()),
        sh_single(&proxy_opt),
        sh_single(&format!(
            "{}@{peer_name}",
            starbridge_protocol::EMBEDDED_SSH_USER
        ))
    );
    shell_line
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

/// 生成固定常量的 PowerShell 启动脚本（路径与代理参数均通过子进程环境变量传入，零引号/空格转义风险、零 Base64 误报），
/// 同时兼容 PowerShell 5.1 与 PowerShell 7+ 对原生程序参数内嵌双引号的不同转义行为。
pub fn build_powershell_env_ssh_script() -> String {
    let port = starbridge_protocol::EMBEDDED_SSH_PORT;
    format!(
        "$p = $env:SB_SSH_PROXY; if ($PSVersionTable.PSVersion.Major -lt 7) {{ $p = $p -replace '\"', '\\\"' }}; & $env:SB_SSH_EXE -p {port} -i $env:SB_SSH_KEY -o 'IdentitiesOnly=yes' -o 'StrictHostKeyChecking=accept-new' -o $p $env:SB_SSH_DEST"
    )
}

/// Launch the native OS terminal running `ssh` routed through `starbridge-mcp proxy %h %p`.
pub fn launch_system_ssh_terminal(
    ssh_exe: &Path,
    mcp_exe: &Path,
    custom_data_dir: Option<&Path>,
    identity_file: &Path,
    display_name: &str,
    peer_name: &str,
) -> anyhow::Result<()> {
    let clean_peer = crate::identity::sanitize_dns_label(peer_name)
        .ok_or_else(|| anyhow::anyhow!("无效的目标节点标识: {peer_name}"))?;
    let safe_title: String = display_name
        .chars()
        .filter(|c| !c.is_control() && *c != '"')
        .take(48)
        .collect();
    let title = format!("SSH - {}", if safe_title.is_empty() { &clean_peer } else { &safe_title });

    #[cfg(windows)]
    {
        let proxy_opt = crate::mcp::build_proxy_command_option(mcp_exe, custom_data_dir);
        let destination = format!("{}@{clean_peer}", starbridge_protocol::EMBEDDED_SSH_USER);

        // 优先由 Windows Terminal 直接以原生参数数组拉起 ssh.exe，彻底绕过 PowerShell 5.1 二次引号解析。
        let wt_spawned = std::process::Command::new("wt.exe")
            .arg("--title")
            .arg(&title)
            .arg("--")
            .arg(ssh_exe)
            .arg("-p")
            .arg(starbridge_protocol::EMBEDDED_SSH_PORT.to_string())
            .arg("-i")
            .arg(identity_file)
            .arg("-o")
            .arg("IdentitiesOnly=yes")
            .arg("-o")
            .arg("StrictHostKeyChecking=accept-new")
            .arg("-o")
            .arg(&proxy_opt)
            .arg(&destination)
            .spawn();
        if wt_spawned.is_ok() {
            return Ok(());
        }

        // 回退 PowerShell 时通过子进程环境变量传递所有动态路径与代理参数，避免命令行引号拼接与 Base64 杀软误报。
        let ps_script = build_powershell_env_ssh_script();
        let ps_spawned = std::process::Command::new("powershell.exe")
            .args(["-NoLogo", "-NoExit", "-Command", &ps_script])
            .env("SB_SSH_EXE", ssh_exe)
            .env("SB_SSH_KEY", identity_file)
            .env("SB_SSH_PROXY", &proxy_opt)
            .env("SB_SSH_DEST", &destination)
            .spawn();
        if ps_spawned.is_ok() {
            return Ok(());
        }

        std::process::Command::new("cmd.exe")
            .arg("/k")
            .arg(ssh_exe)
            .arg("-p")
            .arg(starbridge_protocol::EMBEDDED_SSH_PORT.to_string())
            .arg("-i")
            .arg(identity_file)
            .arg("-o")
            .arg("IdentitiesOnly=yes")
            .arg("-o")
            .arg("StrictHostKeyChecking=accept-new")
            .arg("-o")
            .arg(&proxy_opt)
            .arg(&destination)
            .spawn()
            .map_err(|err| anyhow::anyhow!("无法唤起系统终端: {err}"))?;
        return Ok(());
    }

    #[cfg(target_os = "macos")]
    {
        let _ = title;
        let escaped_script = build_macos_applescript_command(
            ssh_exe,
            mcp_exe,
            custom_data_dir,
            identity_file,
            &clean_peer,
        );
        std::process::Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(format!("tell application \"Terminal\" to do script \"{escaped_script}\""))
            .arg("-e")
            .arg("tell application \"Terminal\" to activate")
            .spawn()
            .map_err(|err| anyhow::anyhow!("无法唤起 macOS Terminal.app: {err}"))?;
        return Ok(());
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = title;
        let proxy_opt = crate::mcp::build_proxy_command_option(mcp_exe, custom_data_dir);
        for term in ["x-terminal-emulator", "gnome-terminal", "konsole", "xterm"] {
            let res = std::process::Command::new(term)
                .arg("-e")
                .arg(ssh_exe)
                .arg("-p")
                .arg(starbridge_protocol::EMBEDDED_SSH_PORT.to_string())
                .arg("-i")
                .arg(identity_file)
                .arg("-o")
                .arg("IdentitiesOnly=yes")
                .arg("-o")
                .arg("StrictHostKeyChecking=accept-new")
                .arg("-o")
                .arg(&proxy_opt)
                .arg(format!("{}@{clean_peer}", starbridge_protocol::EMBEDDED_SSH_USER))
                .spawn();
            if res.is_ok() {
                return Ok(());
            }
        }
        anyhow::bail!("未找到可用的桌面终端程序")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_server_url_trims_trailing_slashes_and_validates_scheme() {
        assert_eq!(
            normalize_server_url("  https://your-server.example.com/  ").unwrap(),
            "https://your-server.example.com"
        );
        assert!(normalize_server_url("").is_err());
        assert!(normalize_server_url("your-server.example.com").is_err());
    }

    #[test]
    fn terminal_ssh_commands_quote_paths_with_spaces_safely() {
        let ssh = Path::new(r"C:\Windows\System32\OpenSSH\ssh.exe");
        let mcp = Path::new(r"C:\Program Files\StarBridge\bin\starbridge-mcp.exe");
        let key = Path::new(r"C:\Users\ZACK\AppData\Local\StarBridge\client_ed25519");
        let ps = build_powershell_ssh_command(ssh, mcp, None, key, "win-9c4e12");
        assert!(ps.contains("-p 2222"));
        assert!(ps.contains(r#"ProxyCommand="C:\Program Files\StarBridge\bin\starbridge-mcp.exe" proxy %h %p"#));
        assert!(ps.ends_with("'starbridge@win-9c4e12'"));

        let mac = build_macos_applescript_command(
            Path::new("/usr/bin/ssh"),
            Path::new("/Applications/StarBridge.app/Contents/MacOS/starbridge-mcp"),
            None,
            Path::new("/Users/zack/Library/Application Support/StarBridge/client_ed25519"),
            "mac-3a7f08",
        );
        assert!(mac.contains("-p 2222"));
        assert!(mac.contains("starbridge-mcp"));
        assert!(mac.contains("starbridge@mac-3a7f08"));

        assert!(validate_ssh_user_token("zack_01").is_ok());
        assert!(validate_ssh_user_token("bad;rm").is_err());
    }

    #[test]
    fn single_device_ssh_command_formats_and_validates_inputs() {
        let mcp = Path::new("/Applications/StarBridge.app/Contents/MacOS/starbridge-mcp");
        let key = Path::new("/Users/zack/Library/Application Support/StarBridge/client_ed25519");
        let cmd = build_single_device_ssh_command(mcp, None, key, "mac-3a7f08").unwrap();
        assert!(cmd.starts_with("ssh -p 2222 -i "));
        assert!(cmd.contains("IdentitiesOnly=yes"));
        assert!(cmd.ends_with(" starbridge@mac-3a7f08"));

        let with_dir = build_single_device_ssh_command(
            Path::new(r"C:\Program Files\StarBridge\starbridge-mcp.exe"),
            Some(Path::new(r"E:\tmp\node-a")),
            Path::new(r"E:\tmp\node-a\client_ed25519"),
            "win-01",
        )
        .unwrap();
        assert!(with_dir.contains("--data-dir"));
        assert!(with_dir.ends_with(" starbridge@win-01"));

        assert!(build_single_device_ssh_command(mcp, None, key, "///").is_err());
        // 已入网的在线 bogon 节点应允许生成连接命令，且路径中的 % 必须转义为 %%
        let bogon_cmd = build_single_device_ssh_command(
            Path::new("/opt/100%safe/starbridge-mcp"),
            None,
            key,
            "bogon",
        )
        .unwrap();
        assert!(bogon_cmd.contains("100%%safe"));
        assert!(bogon_cmd.ends_with(" starbridge@bogon"));

        // PowerShell 环境变量传参固定脚本校验（零动态路径拼接，兼容 PS 5.1）
        let env_script = build_powershell_env_ssh_script();
        assert!(env_script.contains("$env:SB_SSH_EXE"));
        assert!(env_script.contains("$env:SB_SSH_PROXY"));
        assert!(env_script.contains("PSVersion.Major -lt 7"));
    }

    #[test]
    fn ensure_system_ssh_available_reports_missing_binary() {
        let missing = Path::new("/nonexistent/starbridge/missing-ssh-binary");
        let err = ensure_system_ssh_available(missing).unwrap_err().to_string();
        assert!(err.contains("OpenSSH Client"));
    }
}
