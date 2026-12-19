//! Stable user data directory and a process-lifetime single-instance lock.
use fs2::FileExt;
use std::{
    fs::{File, OpenOptions},
    path::{Path, PathBuf},
};

pub struct DataDirectory {
    pub root: PathBuf,
    _instance: File,
}

pub fn default_root() -> anyhow::Result<PathBuf> {
    #[cfg(windows)]
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("无法确定系统 LocalAppData 目录，请检查当前系统用户环境"))?;
    #[cfg(target_os = "macos")]
    let base = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("无法确定当前用户目录"))?
        .join("Library/Application Support");
    #[cfg(not(any(windows, target_os = "macos")))]
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share")))
        .ok_or_else(|| anyhow::anyhow!("无法确定当前用户数据目录，请使用 --data-dir 指定数据目录"))?;
    anyhow::ensure!(base.is_absolute(), "系统用户数据目录必须是绝对路径");
    Ok(base.join("StarBridge"))
}

pub fn resolve_root(explicit: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    match explicit {
        Some(path) => Ok(std::path::absolute(path)?),
        None => default_root(),
    }
}

pub fn prepare(explicit: Option<PathBuf>) -> anyhow::Result<DataDirectory> {
    let root = resolve_root(explicit)?;
    prepare_at(root)
}

fn prepare_at(root: PathBuf) -> anyhow::Result<DataDirectory> {
    std::fs::create_dir_all(&root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
    }
    let instance = lock(&root)?;
    Ok(DataDirectory {
        root,
        _instance: instance,
    })
}

fn lock(root: &Path) -> anyhow::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join("instance.lock"))?;
    file.try_lock_exclusive()
        .map_err(|_| anyhow::anyhow!("此数据目录已有客户端运行，请先退出原实例"))?;
    Ok(file)
}

pub fn is_instance_busy(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.to_string().contains("此数据目录已有客户端运行"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> PathBuf {
        let root = std::env::temp_dir().join(format!("starbridge-directory-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn default_root_points_to_starbridge_directory() {
        let default = default_root().unwrap();
        assert!(default.is_absolute());
        assert!(default.ends_with("StarBridge"));
        assert_eq!(default_root().unwrap(), default);
    }

    #[test]
    fn data_directory_lock_excludes_concurrent_instances() {
        let root = temp();
        let first = prepare_at(root.clone()).unwrap();
        let err = prepare_at(root.clone()).err().expect("second lock must fail");
        assert!(is_instance_busy(&err));
        drop(first);
        drop(prepare_at(root.clone()).unwrap());
        std::fs::remove_dir_all(root).unwrap();
    }
}
