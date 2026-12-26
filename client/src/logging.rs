//! Bounded rolling diagnostic logs under `<DataDir>/logs/` (`starbridge.log`, `starbridge-mcp.log` & `tailscaled.log`).
use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
};
use tracing_subscriber::fmt::MakeWriter;

pub const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;
pub const STARBRIDGE_LOG_FILE: &str = "starbridge.log";
pub const STARBRIDGE_MCP_LOG_FILE: &str = "starbridge-mcp.log";
pub const STARBRIDGE_PREV_LOG_FILE: &str = "starbridge.prev.log";
pub const TAILSCALED_LOG_FILE: &str = "tailscaled.log";
pub const TAILSCALED_PREV_LOG_FILE: &str = "tailscaled.prev.log";

pub fn logs_dir(root: &Path) -> PathBuf {
    root.join("logs")
}

pub fn ensure_logs_dir(root: &Path) -> io::Result<PathBuf> {
    let dir = logs_dir(root);
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

pub fn rotate_if_needed(path: &Path, prev_path: &Path, max_bytes: u64) {
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.len() >= max_bytes {
            let _ = std::fs::remove_file(prev_path);
            let _ = std::fs::rename(path, prev_path);
        }
    }
}

pub fn open_tailscaled_log_file(root: &Path) -> anyhow::Result<(PathBuf, File)> {
    let dir = ensure_logs_dir(root)?;
    let log_path = dir.join(TAILSCALED_LOG_FILE);
    let prev_path = dir.join(TAILSCALED_PREV_LOG_FILE);
    rotate_if_needed(&log_path, &prev_path, MAX_LOG_BYTES);
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;
    Ok((log_path, file))
}

pub fn read_log_tail(path: &Path, max_lines: usize, max_chars: usize) -> String {
    let Ok(bytes) = std::fs::read(path) else {
        return String::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if lines.is_empty() {
        return String::new();
    }
    let start = lines.len().saturating_sub(max_lines);
    let mut joined = lines[start..].join(" | ");
    if joined.chars().count() > max_chars {
        joined = joined.chars().rev().take(max_chars).collect::<String>().chars().rev().collect();
    }
    joined
}

pub fn open_logs_folder(root: &Path) -> anyhow::Result<()> {
    let dir = ensure_logs_dir(root)?;
    #[cfg(windows)]
    {
        Command::new("explorer.exe").arg(&dir).spawn()?;
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open").arg(&dir).spawn()?;
        return Ok(());
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Command::new("xdg-open").arg(&dir).spawn()?;
        Ok(())
    }
}

/// 多进程安全的有界追加日志写入器：基于实时文件大小触发轮转，容忍并发 rename 竞争且绝不触发 assert Panic。
pub struct MultiProcessRotatingLog {
    path: PathBuf,
    rotated_path: PathBuf,
    max_bytes: u64,
}

impl MultiProcessRotatingLog {
    fn new(path: PathBuf, max_bytes: usize) -> Self {
        let rotated_path = PathBuf::from(format!("{}.1", path.display()));
        Self {
            path,
            rotated_path,
            max_bytes: max_bytes as u64,
        }
    }
}

impl Write for MultiProcessRotatingLog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let current_len = std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        if current_len > 0 && current_len.saturating_add(buf.len() as u64) > self.max_bytes {
            let _ = std::fs::remove_file(&self.rotated_path);
            let _ = std::fs::rename(&self.path, &self.rotated_path);
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        file.write_all(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn open_rotating_log(path: PathBuf, max_bytes: usize) -> MultiProcessRotatingLog {
    MultiProcessRotatingLog::new(path, max_bytes)
}

#[derive(Clone)]
pub struct BoundedLogMakeWriter {
    writer: Arc<Mutex<MultiProcessRotatingLog>>,
    mirror_stderr: bool,
}

impl BoundedLogMakeWriter {
    pub fn new(root: &Path, mirror_stderr: bool) -> io::Result<Self> {
        Self::new_named(root, STARBRIDGE_LOG_FILE, mirror_stderr)
    }

    pub fn new_named(root: &Path, file_name: &str, mirror_stderr: bool) -> io::Result<Self> {
        let dir = ensure_logs_dir(root)?;
        let writer = open_rotating_log(dir.join(file_name), MAX_LOG_BYTES as usize);
        Ok(Self {
            writer: Arc::new(Mutex::new(writer)),
            mirror_stderr,
        })
    }
}

pub struct BoundedLogWriter {
    writer: Arc<Mutex<MultiProcessRotatingLog>>,
    mirror_stderr: bool,
}

impl Write for BoundedLogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.mirror_stderr {
            let _ = io::stderr().write_all(buf);
        }
        if let Ok(mut guard) = self.writer.lock() {
            let _ = guard.write_all(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.mirror_stderr {
            let _ = io::stderr().flush();
        }
        if let Ok(mut guard) = self.writer.lock() {
            let _ = guard.flush();
        }
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for BoundedLogMakeWriter {
    type Writer = BoundedLogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        BoundedLogWriter {
            writer: self.writer.clone(),
            mirror_stderr: self.mirror_stderr,
        }
    }
}

pub fn init_client_logging(root: &Path) {
    let filter =
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    if let Ok(writer) = BoundedLogMakeWriter::new(root, true) {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(writer)
            .with_ansi(false)
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .try_init();
    }
}

pub fn init_mcp_logging(root: &Path) {
    let filter =
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    // MCP 进程绝不能污染 stdout/stderr，并与常驻主进程隔离写入 starbridge-mcp.log
    if let Ok(writer) = BoundedLogMakeWriter::new_named(root, STARBRIDGE_MCP_LOG_FILE, false) {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(writer)
            .with_ansi(false)
            .try_init();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_log_rotates_when_exceeding_limit() {
        let root = std::env::temp_dir().join(format!("starbridge-log-test-{}", uuid::Uuid::new_v4()));
        let dir = ensure_logs_dir(&root).unwrap();
        let log_path = dir.join("test.log");
        let rotated_path = dir.join("test.log.1");
        let mut rot = open_rotating_log(log_path.clone(), 48);

        rot.write_all(b"first-line-1234567890-abcdef\n").unwrap();
        rot.write_all(b"second-line-1234567890-abcdef\n").unwrap();
        rot.write_all(b"third-line-triggers-rotation\n").unwrap();
        rot.flush().unwrap();
        assert!(rotated_path.exists());
        assert!(log_path.exists());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn concurrent_writers_on_same_log_rotate_without_panic() {
        let root = std::env::temp_dir().join(format!("starbridge-log-mp-{}", uuid::Uuid::new_v4()));
        let dir = ensure_logs_dir(&root).unwrap();
        let log_path = dir.join("shared.log");
        let mut writer_a = open_rotating_log(log_path.clone(), 48);
        let mut writer_b = open_rotating_log(log_path.clone(), 48);

        for _ in 0..4 {
            writer_a.write_all(b"process-a-log-entry-0123456789\n").unwrap();
        }
        writer_a.flush().unwrap();

        for _ in 0..4 {
            writer_b.write_all(b"process-b-log-entry-0123456789\n").unwrap();
        }
        writer_b.flush().unwrap();
        let _ = std::fs::remove_dir_all(root);
    }
}
