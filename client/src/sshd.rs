//! 纯 Rust 内置 SSHD（`russh` + `portable-pty` + `russh-sftp`）：
//! 1. 监听 `127.0.0.1:2222`（免管理员/免 root），通过 Tailscale userspace-networking 接收同账号对端入站；
//! 2. 自动生成并持久化 Ed25519 主机密钥与客户端免密私钥，同账号公钥自动同步互认；
//! 3. 支持非交互命令执行（MCP `ssh_exec`）、跨平台交互式 PTY 终端（Windows ConPTY / macOS PTY）以及 SFTP/`scp` 文件传输。
use crate::secure_store;
use portable_pty::{CommandBuilder, MasterPty, PtySize, native_pty_system};
use rand::RngCore;
use russh::{
    Channel, ChannelId, Pty,
    keys::{
        PrivateKey, PublicKey,
        ssh_key::{LineEnding, private::Ed25519Keypair},
    },
    server::{
        self, Auth, ChannelOpenHandle, Handle, Msg, PublicKeyOffer, Server as _, Session,
        VerifiedPublicKey,
    },
};
use russh_sftp::{
    protocol::{
        Attrs, Data, File, FileAttributes, Handle as SftpHandleMsg, Name, OpenFlags, SftpHandle,
        SftpString, Status, StatusCode,
    },
    server::Handler as SftpHandler,
};
use std::{
    collections::{HashMap, HashSet},
    io::{Read, Seek, SeekFrom, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicUsize, Ordering as AtomicOrdering},
    },
    time::{Duration, UNIX_EPOCH},
};
use tokio::{
    io::AsyncReadExt,
    net::TcpListener,
    process::Command,
    sync::{RwLock, oneshot},
};

pub const HOST_KEY_FILE: &str = "sshd_host_ed25519";
pub const CLIENT_KEY_FILE: &str = "client_ed25519";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// 规范化 OpenSSH 公钥为 `<alg> <base64>`（忽略末尾注释），用于无歧义比对。
pub fn normalize_openssh_pubkey(raw: &str) -> Option<String> {
    let mut parts = raw.split_whitespace();
    let alg = parts.next()?;
    let b64 = parts.next()?;
    if alg != "ssh-ed25519" || b64.is_empty() {
        return None;
    }
    Some(format!("{alg} {b64}"))
}

pub fn client_private_key_path(root: &Path) -> PathBuf {
    root.join(CLIENT_KEY_FILE)
}

#[cfg(windows)]
fn lock_windows_key_acl(path: &Path) {
    // OpenSSH for Windows 要求 `-i` 私钥文件仅当前用户可访问，否则会报 UNPROTECTED PRIVATE KEY FILE。
    let Ok(user) = std::env::var("USERNAME") else {
        return;
    };
    let grant = format!("{user}:(R,W)");
    let mut cmd = std::process::Command::new("icacls.exe");
    cmd.arg(path)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg(grant)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    use std::os::windows::process::CommandExt;
    cmd.creation_flags(CREATE_NO_WINDOW);
    let _ = cmd.status();
}

async fn load_or_create_ed25519_key(path: &Path) -> anyhow::Result<PrivateKey> {
    if let Ok(pem) = tokio::fs::read_to_string(path).await {
        if let Ok(key) = PrivateKey::from_openssh(&pem) {
            return Ok(key);
        }
    }
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    let pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|err| anyhow::anyhow!("编码 Ed25519 私钥失败: {err}"))?;
    secure_store::write_private(path, pem.as_bytes()).await?;
    #[cfg(windows)]
    lock_windows_key_acl(path);
    Ok(key)
}

pub async fn load_or_create_host_key(root: &Path) -> anyhow::Result<PrivateKey> {
    load_or_create_ed25519_key(&root.join(HOST_KEY_FILE)).await
}

/// 加载或创建本机客户端免密私钥，并返回用于上报服务端的 OpenSSH Ed25519 公钥字符串。
pub async fn load_or_create_client_key(root: &Path) -> anyhow::Result<(PathBuf, String)> {
    let key_path = client_private_key_path(root);
    let key = load_or_create_ed25519_key(&key_path).await?;
    let pubkey = key
        .public_key()
        .to_openssh()
        .map_err(|err| anyhow::anyhow!("导出 Ed25519 公钥失败: {err}"))?;
    let normalized = normalize_openssh_pubkey(&pubkey)
        .ok_or_else(|| anyhow::anyhow!("导出的 Ed25519 公钥格式异常"))?;
    Ok((key_path, normalized))
}

pub async fn remove_client_key(root: &Path) {
    let _ = tokio::fs::remove_file(root.join(CLIENT_KEY_FILE)).await;
}

pub async fn remove_keys(root: &Path) {
    let _ = tokio::fs::remove_file(root.join(HOST_KEY_FILE)).await;
    let _ = tokio::fs::remove_file(root.join(CLIENT_KEY_FILE)).await;
}

pub struct EmbeddedSshd {
    listen_addr: SocketAddr,
    authorized_keys: Arc<RwLock<HashSet<String>>>,
    active_sessions: Arc<AtomicUsize>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl EmbeddedSshd {
    pub async fn start(
        root: &Path,
        bind_addr: SocketAddr,
        initial_keys: HashSet<String>,
    ) -> anyhow::Result<Self> {
        let host_key = load_or_create_host_key(root).await?;
        let listener = TcpListener::bind(bind_addr).await?;
        let listen_addr = listener.local_addr()?;

        let mut config = server::Config {
            inactivity_timeout: Some(Duration::from_secs(3600)),
            auth_rejection_time: Duration::from_millis(200),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            keepalive_interval: Some(Duration::from_secs(30)),
            nodelay: true,
            ..Default::default()
        };
        config.keys.push(host_key);
        let config = Arc::new(config);
        let authorized_keys = Arc::new(RwLock::new(initial_keys));
        let active_sessions = Arc::new(AtomicUsize::new(0));
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

        let keys_ref = authorized_keys.clone();
        let sessions_ref = active_sessions.clone();
        tokio::spawn(async move {
            let mut server = StarBridgeSshServer {
                authorized_keys: keys_ref,
                active_sessions: sessions_ref,
            };
            tokio::select! {
                _ = &mut shutdown_rx => {}
                res = server.run_on_socket(config, &listener) => {
                    if let Err(err) = res {
                        tracing::warn!(%err, "内置 SSHD 监听循环退出");
                    }
                }
            }
        });

        tracing::info!(addr = %listen_addr, "StarBridge 内置 SSHD 已启动");
        Ok(Self {
            listen_addr,
            authorized_keys,
            active_sessions,
            shutdown_tx: Some(shutdown_tx),
        })
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    /// 返回当前正在连接到本机内置 SSHD 的活跃入站会话数。
    pub fn active_sessions_count(&self) -> usize {
        self.active_sessions.load(AtomicOrdering::Acquire)
    }

    pub async fn update_authorized_keys(&self, keys: HashSet<String>) {
        *self.authorized_keys.write().await = keys;
    }

    pub fn stop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for EmbeddedSshd {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Clone)]
struct StarBridgeSshServer {
    authorized_keys: Arc<RwLock<HashSet<String>>>,
    active_sessions: Arc<AtomicUsize>,
}

impl server::Server for StarBridgeSshServer {
    type Handler = SshSessionHandler;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        self.active_sessions.fetch_add(1, AtomicOrdering::AcqRel);
        SshSessionHandler {
            authorized_keys: self.authorized_keys.clone(),
            active_sessions: self.active_sessions.clone(),
            channels: HashMap::new(),
            sftp_channels: HashSet::new(),
            pty_specs: HashMap::new(),
            ptys: HashMap::new(),
            exec_stdin: HashMap::new(),
            exec_cancels: HashMap::new(),
        }
    }
}

struct PtySession {
    master: Arc<StdMutex<Box<dyn MasterPty + Send>>>,
    writer: Arc<StdMutex<Box<dyn Write + Send>>>,
    child: Arc<StdMutex<Box<dyn portable_pty::Child + Send + Sync>>>,
}

struct SshSessionHandler {
    authorized_keys: Arc<RwLock<HashSet<String>>>,
    active_sessions: Arc<AtomicUsize>,
    channels: HashMap<ChannelId, Channel<Msg>>,
    sftp_channels: HashSet<ChannelId>,
    pty_specs: HashMap<ChannelId, (String, PtySize)>,
    ptys: HashMap<ChannelId, PtySession>,
    exec_stdin: HashMap<ChannelId, tokio::process::ChildStdin>,
    exec_cancels: HashMap<ChannelId, oneshot::Sender<()>>,
}

impl SshSessionHandler {
    fn cleanup_channel(&mut self, channel: ChannelId) {
        self.channels.remove(&channel);
        self.sftp_channels.remove(&channel);
        self.pty_specs.remove(&channel);
        self.exec_stdin.remove(&channel);
        if let Some(cancel_tx) = self.exec_cancels.remove(&channel) {
            let _ = cancel_tx.send(());
        }
        if let Some(pty) = self.ptys.remove(&channel) {
            if let Ok(mut child) = pty.child.lock() {
                let _ = child.kill();
            }
        }
    }
}

impl Drop for SshSessionHandler {
    fn drop(&mut self) {
        self.active_sessions.fetch_sub(1, AtomicOrdering::AcqRel);
        for (_, cancel_tx) in self.exec_cancels.drain() {
            let _ = cancel_tx.send(());
        }
        for (_, pty) in self.ptys.drain() {
            if let Ok(mut child) = pty.child.lock() {
                let _ = child.kill();
            }
        }
    }
}

#[cfg(unix)]
fn kill_exec_process_tree(pid: u32) {
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    if let Ok(pgid) = i32::try_from(pid) {
        if pgid > 0 {
            unsafe {
                let _ = kill(-pgid, 9);
            }
        }
    }
}

#[cfg(windows)]
fn kill_exec_process_tree(pid: u32) {
    // 仅在 SSH 异常断开时终止子进程树；正常退出不销毁后台有意拉起的守护进程，与 Unix 行为一致。
    let mut cmd = std::process::Command::new("taskkill.exe");
    cmd.args(["/T", "/F", "/PID", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    use std::os::windows::process::CommandExt;
    cmd.creation_flags(CREATE_NO_WINDOW);
    let _ = cmd.status();
}

fn default_home_dir() -> PathBuf {
    directories::BaseDirs::new()
        .map(|d| d.home_dir().to_path_buf())
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."))
}

fn default_interactive_shell() -> (String, Vec<String>) {
    #[cfg(windows)]
    {
        ("powershell.exe".into(), vec!["-NoLogo".into()])
    }
    #[cfg(not(windows))]
    {
        let shell = std::env::var("SHELL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                if Path::new("/bin/zsh").is_file() {
                    "/bin/zsh".into()
                } else {
                    "/bin/sh".into()
                }
            });
        (shell, vec!["-l".into()])
    }
}

fn build_exec_command(cmd_line: &str) -> Command {
    #[cfg(windows)]
    {
        // 中文 Windows 下 PowerShell 5.1 默认输出 GBK，强制切换为无 BOM UTF-8 以避免远端中文乱码。
        let wrapped = format!(
            "[Console]::InputEncoding = [Console]::OutputEncoding = $OutputEncoding = [System.Text.UTF8Encoding]::new($false); {cmd_line}"
        );
        let mut cmd = Command::new("powershell.exe");
        cmd.args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &wrapped,
        ]);
        cmd.env("PYTHONUTF8", "1");
        cmd.env("PYTHONIOENCODING", "utf-8");
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    }
    #[cfg(not(windows))]
    {
        let shell = std::env::var("SHELL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "/bin/sh".into());
        let mut cmd = Command::new(shell);
        cmd.arg("-lc").arg(cmd_line);
        cmd
    }
}

async fn key_is_authorized(keys: &Arc<RwLock<HashSet<String>>>, key: &PublicKey) -> bool {
    let Ok(openssh) = key.to_openssh() else {
        return false;
    };
    let Some(norm) = normalize_openssh_pubkey(&openssh) else {
        return false;
    };
    keys.read().await.contains(&norm)
}

impl server::Handler for SshSessionHandler {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        key: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        if key_is_authorized(&self.authorized_keys, key.public_key).await {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if key_is_authorized(&self.authorized_keys, key.public_key).await {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let id = channel.id();
        self.channels.insert(id, channel);
        let _ = reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let size = PtySize {
            rows: (row_height.clamp(1, u16::MAX as u32)) as u16,
            cols: (col_width.clamp(1, u16::MAX as u32)) as u16,
            pixel_width: (pix_width.min(u16::MAX as u32)) as u16,
            pixel_height: (pix_height.min(u16::MAX as u32)) as u16,
        };
        self.pty_specs.insert(channel, (term.to_string(), size));
        let _ = session.channel_success(channel);
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(pty) = self.ptys.get(&channel) {
            let size = PtySize {
                rows: (row_height.clamp(1, u16::MAX as u32)) as u16,
                cols: (col_width.clamp(1, u16::MAX as u32)) as u16,
                pixel_width: (pix_width.min(u16::MAX as u32)) as u16,
                pixel_height: (pix_height.min(u16::MAX as u32)) as u16,
            };
            if let Ok(master) = pty.master.lock() {
                let _ = master.resize(size);
            }
        }
        let _ = session.channel_success(channel);
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let (term, size) = self.pty_specs.remove(&channel).unwrap_or_else(|| {
            (
                "xterm-256color".into(),
                PtySize {
                    rows: 24,
                    cols: 80,
                    pixel_width: 0,
                    pixel_height: 0,
                },
            )
        });

        let pty_system = native_pty_system();
        let Ok(pair) = pty_system.openpty(size) else {
            let _ = session.channel_failure(channel);
            return Ok(());
        };

        let (shell_exe, shell_args) = default_interactive_shell();
        let mut cmd = CommandBuilder::new(shell_exe);
        cmd.args(shell_args);
        cmd.cwd(default_home_dir());
        if !term.is_empty() {
            cmd.env("TERM", term);
        }

        let Ok(mut child) = pair.slave.spawn_command(cmd) else {
            let _ = session.channel_failure(channel);
            return Ok(());
        };
        drop(pair.slave);

        let Ok(mut reader) = pair.master.try_clone_reader() else {
            let _ = child.kill();
            let _ = session.channel_failure(channel);
            return Ok(());
        };
        let Ok(writer) = pair.master.take_writer() else {
            let _ = child.kill();
            let _ = session.channel_failure(channel);
            return Ok(());
        };

        let child_shared: Arc<StdMutex<Box<dyn portable_pty::Child + Send + Sync>>> =
            Arc::new(StdMutex::new(child));

        self.ptys.insert(
            channel,
            PtySession {
                master: Arc::new(StdMutex::new(pair.master)),
                writer: Arc::new(StdMutex::new(writer)),
                child: child_shared.clone(),
            },
        );
        let _ = session.channel_success(channel);

        let handle: Handle = session.handle();
        let rt = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            let mut buf = [0u8; 4096];
            let mut send_failed = false;
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if rt
                    .block_on(handle.data(channel, buf[..n].to_vec()))
                    .is_err()
                {
                    send_failed = true;
                    break;
                }
            }
            drop(reader);
            let code = if let Ok(mut guard) = child_shared.lock() {
                if send_failed {
                    let _ = guard.kill();
                }
                guard.wait().ok().map(|s| s.exit_code()).unwrap_or(0)
            } else {
                0
            };
            let _ = rt.block_on(handle.exit_status_request(channel, code));
            let _ = rt.block_on(handle.eof(channel));
            let _ = rt.block_on(handle.close(channel));
        });

        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd_line = String::from_utf8_lossy(data).into_owned();
        let mut cmd = build_exec_command(&cmd_line);
        cmd.current_dir(default_home_dir())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }

        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(err) => {
                let _ = session.channel_failure(channel);
                tracing::warn!(%err, "内置 SSHD 执行命令失败");
                return Ok(());
            }
        };
        let child_pid = child.id();

        if let Some(stdin) = child.stdin.take() {
            self.exec_stdin.insert(channel, stdin);
        }
        let mut stdout = child.stdout.take();
        let mut stderr = child.stderr.take();
        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
        self.exec_cancels.insert(channel, cancel_tx);

        let _ = session.channel_success(channel);
        let handle = session.handle();

        tokio::spawn(async move {
            let h_out = handle.clone();
            let out_task = tokio::spawn(async move {
                if let Some(mut reader) = stdout.take() {
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = reader.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if h_out
                            .data(channel, buf[..n].to_vec())
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            });

            let h_err = handle.clone();
            let err_task = tokio::spawn(async move {
                if let Some(mut reader) = stderr.take() {
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = reader.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if h_err
                            .extended_data(channel, 1, buf[..n].to_vec())
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            });

            tokio::select! {
                _ = cancel_rx => {
                    if let Some(pid) = child_pid {
                        kill_exec_process_tree(pid);
                    }
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    out_task.abort();
                    err_task.abort();
                }
                status_res = child.wait() => {
                    let exit_code = status_res
                        .ok()
                        .and_then(|s| s.code())
                        .map(|c| c as u32)
                        .unwrap_or(1);
                    let mut out_handle = out_task;
                    let mut err_handle = err_task;
                    // 若后台孙进程继承了 stdout/stderr 写端，限制最多等待 200ms 排空缓冲即果断结束，防止命令永久挂死。
                    if tokio::time::timeout(Duration::from_millis(200), &mut out_handle)
                        .await
                        .is_err()
                    {
                        out_handle.abort();
                    }
                    if tokio::time::timeout(Duration::from_millis(200), &mut err_handle)
                        .await
                        .is_err()
                    {
                        err_handle.abort();
                    }
                    let _ = handle.exit_status_request(channel, exit_code).await;
                    let _ = handle.eof(channel).await;
                    let _ = handle.close(channel).await;
                }
            }
        });

        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name != "sftp" {
            let _ = session.channel_failure(channel);
            return Ok(());
        }
        let Some(chan) = self.channels.remove(&channel) else {
            let _ = session.channel_failure(channel);
            return Ok(());
        };
        let _ = session.channel_success(channel);
        self.sftp_channels.insert(channel);
        let sftp = LocalSftpHandler::new(default_home_dir());
        russh_sftp::server::run(chan.into_stream(), sftp).await;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(pty) = self.ptys.get(&channel) {
            if let Ok(mut writer) = pty.writer.lock() {
                let _ = writer.write_all(data);
                let _ = writer.flush();
            }
        } else if let Some(stdin) = self.exec_stdin.get_mut(&channel) {
            use tokio::io::AsyncWriteExt;
            let _ = stdin.write_all(data).await;
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.exec_stdin.remove(&channel);
        if self.sftp_channels.remove(&channel) {
            let _ = session.exit_status_request(channel, 0);
            let _ = session.eof(channel);
            let _ = session.close(channel);
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.cleanup_channel(channel);
        Ok(())
    }
}

struct OpenDirState {
    entries: Vec<File>,
    sent: bool,
}

struct LocalSftpHandler {
    home_dir: PathBuf,
    next_id: u64,
    files: HashMap<Vec<u8>, (PathBuf, std::fs::File)>,
    dirs: HashMap<Vec<u8>, OpenDirState>,
}

impl LocalSftpHandler {
    fn new(home_dir: PathBuf) -> Self {
        Self {
            home_dir,
            next_id: 1,
            files: HashMap::new(),
            dirs: HashMap::new(),
        }
    }

    fn alloc_handle(&mut self) -> Vec<u8> {
        let id = self.next_id;
        self.next_id += 1;
        format!("h{id}").into_bytes()
    }

    fn resolve_path(&self, raw: &str) -> PathBuf {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "." || trimmed == "~" {
            return self.home_dir.clone();
        }
        #[cfg(windows)]
        let trimmed = {
            // OpenSSH SFTP client on Windows prefixes drive paths with `/` (e.g. `/C:/Users/...`).
            let bytes = trimmed.as_bytes();
            if bytes.len() >= 3
                && bytes[0] == b'/'
                && bytes[1].is_ascii_alphabetic()
                && bytes[2] == b':'
            {
                &trimmed[1..]
            } else {
                trimmed
            }
        };
        if let Some(rest) = trimmed.strip_prefix("~/") {
            return self.home_dir.join(rest);
        }
        let path = PathBuf::from(trimmed);
        if path.is_absolute() {
            path
        } else {
            self.home_dir.join(path)
        }
    }

    fn metadata_to_attrs(meta: &std::fs::Metadata) -> FileAttributes {
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as u32);
        let atime = meta
            .accessed()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as u32);
        #[cfg(unix)]
        let permissions = {
            use std::os::unix::fs::PermissionsExt;
            Some(meta.permissions().mode())
        };
        #[cfg(not(unix))]
        let permissions = Some(if meta.is_dir() { 0o40755 } else { 0o100644 });

        FileAttributes {
            size: Some(meta.len()),
            uid: None,
            user: None,
            gid: None,
            group: None,
            permissions,
            atime,
            mtime,
        }
    }

    fn map_io_err(err: std::io::Error) -> StatusCode {
        match err.kind() {
            std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
            std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
            _ => StatusCode::Failure,
        }
    }

    fn ok_status(id: u32) -> Status {
        Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en-US".into(),
        }
    }
}

impl SftpHandler for LocalSftpHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let resolved = self.resolve_path(&path);
        let canonical = std::fs::canonicalize(&resolved).unwrap_or(resolved);
        let display = {
            let raw = canonical.to_string_lossy().into_owned();
            #[cfg(windows)]
            {
                let mut s = raw.strip_prefix(r"\\?\").unwrap_or(&raw).replace('\\', "/");
                if !s.starts_with('/') {
                    s.insert(0, '/');
                }
                s
            }
            #[cfg(not(windows))]
            {
                raw
            }
        };
        let attrs = std::fs::metadata(&canonical)
            .map(|m| Self::metadata_to_attrs(&m))
            .unwrap_or_default();
        Ok(Name {
            id,
            files: vec![File::new(display, attrs)],
        })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let meta = std::fs::metadata(self.resolve_path(&path)).map_err(Self::map_io_err)?;
        Ok(Attrs {
            id,
            attrs: Self::metadata_to_attrs(&meta),
        })
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let meta = std::fs::symlink_metadata(self.resolve_path(&path)).map_err(Self::map_io_err)?;
        Ok(Attrs {
            id,
            attrs: Self::metadata_to_attrs(&meta),
        })
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let (_, file) = self
            .files
            .get(handle.as_bytes())
            .ok_or(StatusCode::Failure)?;
        let meta = file.metadata().map_err(Self::map_io_err)?;
        Ok(Attrs {
            id,
            attrs: Self::metadata_to_attrs(&meta),
        })
    }

    async fn setstat(
        &mut self,
        id: u32,
        _path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        Ok(Self::ok_status(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        _handle: SftpHandle,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        Ok(Self::ok_status(id))
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<SftpHandleMsg, Self::Error> {
        let path = self.resolve_path(&filename);
        let mut opts = std::fs::OpenOptions::new();
        opts.read(pflags.contains(OpenFlags::READ))
            .write(pflags.contains(OpenFlags::WRITE) || pflags.contains(OpenFlags::APPEND))
            .append(pflags.contains(OpenFlags::APPEND))
            .create(pflags.contains(OpenFlags::CREATE))
            .truncate(pflags.contains(OpenFlags::TRUNCATE))
            .create_new(pflags.contains(OpenFlags::EXCLUDE));
        if !pflags.contains(OpenFlags::READ)
            && !pflags.contains(OpenFlags::WRITE)
            && !pflags.contains(OpenFlags::APPEND)
        {
            opts.read(true);
        }
        let file = opts.open(&path).map_err(Self::map_io_err)?;
        let handle = self.alloc_handle();
        self.files.insert(handle.clone(), (path, file));
        Ok(SftpHandleMsg {
            id,
            handle: handle.into(),
        })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let (_, file) = self
            .files
            .get_mut(handle.as_bytes())
            .ok_or(StatusCode::Failure)?;
        file.seek(SeekFrom::Start(offset)).map_err(Self::map_io_err)?;
        let mut buf = vec![0u8; (len as usize).min(262_144)];
        let n = file.read(&mut buf).map_err(Self::map_io_err)?;
        if n == 0 {
            return Err(StatusCode::Eof);
        }
        buf.truncate(n);
        Ok(Data { id, data: buf })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let (_, file) = self
            .files
            .get_mut(handle.as_bytes())
            .ok_or(StatusCode::Failure)?;
        file.seek(SeekFrom::Start(offset)).map_err(Self::map_io_err)?;
        file.write_all(&data).map_err(Self::map_io_err)?;
        Ok(Self::ok_status(id))
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<SftpHandleMsg, Self::Error> {
        let dir_path = self.resolve_path(&path);
        let read_dir = std::fs::read_dir(&dir_path).map_err(Self::map_io_err)?;
        let mut entries = Vec::new();
        for item in read_dir.flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            let attrs = item
                .metadata()
                .map(|m| Self::metadata_to_attrs(&m))
                .unwrap_or_default();
            entries.push(File::new(name, attrs));
        }
        let handle = self.alloc_handle();
        self.dirs.insert(
            handle.clone(),
            OpenDirState {
                entries,
                sent: false,
            },
        );
        Ok(SftpHandleMsg {
            id,
            handle: handle.into(),
        })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let state = self
            .dirs
            .get_mut(handle.as_bytes())
            .ok_or(StatusCode::Failure)?;
        if state.sent {
            return Err(StatusCode::Eof);
        }
        state.sent = true;
        Ok(Name {
            id,
            files: std::mem::take(&mut state.entries),
        })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        self.files.remove(handle.as_bytes());
        self.dirs.remove(handle.as_bytes());
        Ok(Self::ok_status(id))
    }

    async fn remove(&mut self, id: u32, filename: SftpString) -> Result<Status, Self::Error> {
        std::fs::remove_file(self.resolve_path(&filename)).map_err(Self::map_io_err)?;
        Ok(Self::ok_status(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        std::fs::create_dir(self.resolve_path(&path)).map_err(Self::map_io_err)?;
        Ok(Self::ok_status(id))
    }

    async fn rmdir(&mut self, id: u32, path: SftpString) -> Result<Status, Self::Error> {
        std::fs::remove_dir(self.resolve_path(&path)).map_err(Self::map_io_err)?;
        Ok(Self::ok_status(id))
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: SftpString,
        newpath: SftpString,
    ) -> Result<Status, Self::Error> {
        std::fs::rename(self.resolve_path(&oldpath), self.resolve_path(&newpath))
            .map_err(Self::map_io_err)?;
        Ok(Self::ok_status(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn embedded_sshd_exec_and_key_auth_work_with_system_ssh() {
        let ssh_bin = crate::mcp::locate_system_ssh();
        if crate::account::ensure_system_ssh_available(&ssh_bin).is_err() {
            return;
        }
        let root = std::env::temp_dir().join(format!("starbridge-sshd-test-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&root).await.unwrap();

        let (key_path, pubkey) = load_or_create_client_key(&root).await.unwrap();
        assert!(pubkey.starts_with("ssh-ed25519 "));
        // Second call returns the exact same persistent key
        let (_, pubkey2) = load_or_create_client_key(&root).await.unwrap();
        assert_eq!(pubkey, pubkey2);

        let mut allowed = HashSet::new();
        allowed.insert(pubkey);
        let mut sshd = EmbeddedSshd::start(&root, "127.0.0.1:0".parse().unwrap(), allowed)
            .await
            .unwrap();
        let port = sshd.listen_addr().port();

        let out = tokio::process::Command::new(&ssh_bin)
            .args([
                "-p",
                &port.to_string(),
                "-i",
                &key_path.to_string_lossy(),
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "ConnectTimeout=10",
                "starbridge@127.0.0.1",
                "echo STARBRIDGE_SSHD_OK_中文UTF8正常",
            ])
            .output()
            .await
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success() && stdout.contains("STARBRIDGE_SSHD_OK_中文UTF8正常"),
            "status={:?}, stdout={stdout:?}, stderr={stderr:?}",
            out.status
        );

        // Verify SFTP / scp file transfer over embedded russh-sftp
        let scp_bin = ssh_bin.with_file_name(if cfg!(windows) { "scp.exe" } else { "scp" });
        if scp_bin.is_file() {
            let src_file = root.join("upload_src.txt");
            let dst_remote = root.join("uploaded_dst.txt");
            let dst_back = root.join("downloaded_back.txt");
            tokio::fs::write(&src_file, b"StarBridge Embedded SFTP OK!\n")
                .await
                .unwrap();
            let remote_spec = format!(
                "starbridge@127.0.0.1:{}",
                dst_remote.to_string_lossy().replace('\\', "/")
            );
            let up = tokio::process::Command::new(&scp_bin)
                .args([
                    "-P",
                    &port.to_string(),
                    "-i",
                    &key_path.to_string_lossy(),
                    "-o",
                    "IdentitiesOnly=yes",
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "StrictHostKeyChecking=no",
                    "-o",
                    "UserKnownHostsFile=/dev/null",
                    &src_file.to_string_lossy(),
                    &remote_spec,
                ])
                .output()
                .await
                .unwrap();
            assert!(
                up.status.success(),
                "scp upload failed: stdout={} stderr={}",
                String::from_utf8_lossy(&up.stdout),
                String::from_utf8_lossy(&up.stderr)
            );
            let dn = tokio::process::Command::new(&scp_bin)
                .args([
                    "-P",
                    &port.to_string(),
                    "-i",
                    &key_path.to_string_lossy(),
                    "-o",
                    "IdentitiesOnly=yes",
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "StrictHostKeyChecking=no",
                    "-o",
                    "UserKnownHostsFile=/dev/null",
                    &remote_spec,
                    &dst_back.to_string_lossy(),
                ])
                .output()
                .await
                .unwrap();
            assert!(
                dn.status.success(),
                "scp download failed: {}",
                String::from_utf8_lossy(&dn.stderr)
            );
            assert_eq!(
                tokio::fs::read(&dst_back).await.unwrap(),
                b"StarBridge Embedded SFTP OK!\n"
            );
        }

        // Revoking authorized keys immediately rejects authentication
        sshd.update_authorized_keys(HashSet::new()).await;
        let denied = tokio::process::Command::new(&ssh_bin)
            .args([
                "-p",
                &port.to_string(),
                "-i",
                &key_path.to_string_lossy(),
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "ConnectTimeout=5",
                "starbridge@127.0.0.1",
                "echo SHOULD_FAIL",
            ])
            .output()
            .await
            .unwrap();
        assert!(!denied.status.success());

        sshd.stop();
        let _ = tokio::fs::remove_dir_all(&root).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sshd_disconnect_kills_remote_exec_and_background_subshell_does_not_hang() {
        let ssh_bin = crate::mcp::locate_system_ssh();
        if crate::account::ensure_system_ssh_available(&ssh_bin).is_err() {
            return;
        }
        let root = std::env::temp_dir().join(format!("starbridge-sshd-leak-{}", uuid::Uuid::new_v4()));
        let (key_path, pubkey) = load_or_create_client_key(&root).await.unwrap();
        let mut allowed = HashSet::new();
        allowed.insert(pubkey);
        let mut sshd = EmbeddedSshd::start(&root, "127.0.0.1:0".parse().unwrap(), allowed)
            .await
            .unwrap();
        let port = sshd.listen_addr().port();

        let bg_res = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::process::Command::new(&ssh_bin)
                .args([
                    "-p",
                    &port.to_string(),
                    "-i",
                    &key_path.to_string_lossy(),
                    "-o",
                    "IdentitiesOnly=yes",
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "StrictHostKeyChecking=no",
                    "-o",
                    "UserKnownHostsFile=/dev/null",
                    "starbridge@127.0.0.1",
                    "sleep 15 & echo BG_DONE",
                ])
                .output(),
        )
        .await
        .expect("spawning a background daemon over ssh exec should not hang until timeout")
        .unwrap();
        assert!(bg_res.status.success());
        assert!(String::from_utf8_lossy(&bg_res.stdout).contains("BG_DONE"));

        let pid_file = root.join("remote_child.pid");
        let remote_cmd = format!("echo $$ > '{}' && exec sleep 30", pid_file.display());
        let mut ssh_child = tokio::process::Command::new(&ssh_bin)
            .args([
                "-p",
                &port.to_string(),
                "-i",
                &key_path.to_string_lossy(),
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "starbridge@127.0.0.1",
                &remote_cmd,
            ])
            .spawn()
            .unwrap();

        let mut remote_pid: Option<i32> = None;
        for _ in 0..30 {
            if let Ok(raw) = tokio::fs::read_to_string(&pid_file).await {
                if let Ok(parsed) = raw.trim().parse::<i32>() {
                    remote_pid = Some(parsed);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let pid = remote_pid.expect("remote pid file should be created");
        let _ = ssh_child.kill().await;
        let _ = ssh_child.wait().await;

        let mut exited = false;
        for _ in 0..20 {
            let alive = std::process::Command::new("kill")
                .args(["-0", &pid.to_string()])
                .status()
                .is_ok_and(|s| s.success());
            if !alive {
                exited = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if !exited {
            let _ = std::process::Command::new("kill")
                .args(["-9", &pid.to_string()])
                .status();
        }
        assert!(exited, "remote exec child pid {pid} leaked after ssh disconnect");

        sshd.stop();
        let _ = tokio::fs::remove_dir_all(&root).await;
    }
}
