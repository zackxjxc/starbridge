//! Bounded rolling diagnostic logs under `<DataDir>/logs/` (`starbridge.log` & `tailscaled.log`).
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

struct BoundedFileState {
    path: PathBuf,
    prev_path: PathBuf,
    max_bytes: u64,
    current_len: u64,
    file: Option<File>,
}

impl BoundedFileState {
    fn open(path: PathBuf, prev_path: PathBuf, max_bytes: u64) -> Self {
        rotate_if_needed(&path, &prev_path, max_bytes);
        let file = OpenOptions::new().create(true).append(true).open(&path).ok();
        let current_len = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        Self {
            path,
            prev_path,
            max_bytes,
            current_len,
            file,
        }
    }

    fn write_bytes(&mut self, buf: &[u8]) {
        if self.current_len.saturating_add(buf.len() as u64) >= self.max_bytes {
            self.file = None;
            let _ = std::fs::remove_file(&self.prev_path);
            let _ = std::fs::rename(&self.path, &self.prev_path);
            self.file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)
                .ok();
            self.current_len = 0;
        }
        if let Some(file) = self.file.as_mut() {
            if file.write_all(buf).is_ok() {
                self.current_len = self.current_len.saturating_add(buf.len() as u64);
            }
        }
    }
}

#[derive(Clone)]
pub struct BoundedLogMakeWriter {
    state: Arc<Mutex<BoundedFileState>>,
    mirror_stderr: bool,
}

impl BoundedLogMakeWriter {
    pub fn new(root: &Path, mirror_stderr: bool) -> io::Result<Self> {
        let dir = ensure_logs_dir(root)?;
        let state = BoundedFileState::open(
            dir.join(STARBRIDGE_LOG_FILE),
            dir.join(STARBRIDGE_PREV_LOG_FILE),
            MAX_LOG_BYTES,
        );
        Ok(Self {
            state: Arc::new(Mutex::new(state)),
            mirror_stderr,
        })
    }
}

pub struct BoundedLogWriter {
    state: Arc<Mutex<BoundedFileState>>,
    mirror_stderr: bool,
}

impl Write for BoundedLogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.mirror_stderr {
            let _ = io::stderr().write_all(buf);
        }
        if let Ok(mut guard) = self.state.lock() {
            guard.write_bytes(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.mirror_stderr {
            let _ = io::stderr().flush();
        }
        if let Ok(mut guard) = self.state.lock() {
            if let Some(file) = guard.file.as_mut() {
                let _ = file.flush();
            }
        }
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for BoundedLogMakeWriter {
    type Writer = BoundedLogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        BoundedLogWriter {
            state: self.state.clone(),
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
    // MCP 进程绝不能污染 stdout/stderr，日志仅写入 <DataDir>/logs/starbridge.log
    if let Ok(writer) = BoundedLogMakeWriter::new(root, false) {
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
        let prev_path = dir.join("test.prev.log");
        let mut state = BoundedFileState::open(log_path.clone(), prev_path.clone(), 64);

        state.write_bytes(b"first-line-1234567890-abcdef\n");
        state.write_bytes(b"second-line-1234567890-abcdef\n");
        assert!(!prev_path.exists());

        state.write_bytes(b"third-line-triggers-rotation\n");
        assert!(prev_path.exists());
        assert!(log_path.exists());
        assert!(read_log_tail(&log_path, 4, 200).contains("third-line-triggers-rotation"));
        let _ = std::fs::remove_dir_all(root);
    }
}
