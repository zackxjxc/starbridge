//! Cross-platform 0600 local credential persistence encrypted with ChaCha20-Poly1305.
//! Never stores plaintext passwords or touches macOS Keychain FFI.
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

static PENDING_WRITE_SEQ: AtomicU64 = AtomicU64::new(1);

const MAGIC_HEADER: &[u8; 6] = b"SBENC1";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const KEY_FILE: &str = "secret.key";
const SESSION_SLOT: &str = "session";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SavedSession {
    pub server_url: String,
    pub username: String,
    pub access_token: String,
    #[serde(default)]
    pub expires_at: u64,
}

pub async fn ensure_dir_private(dir: &Path) -> anyhow::Result<()> {
    tokio::fs::create_dir_all(dir).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).await?;
    }
    Ok(())
}

pub async fn write_private(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        ensure_dir_private(parent).await?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("data");
    let seq = PENDING_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pending = path.with_file_name(format!(".{file_name}.{}.{seq}.pending", std::process::id()));
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&pending).await?;
    use tokio::io::AsyncWriteExt;
    if let Err(err) = async {
        file.write_all(bytes).await?;
        file.sync_all().await?;
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = tokio::fs::set_permissions(&pending, std::fs::Permissions::from_mode(0o600)).await;
        }
        tokio::fs::rename(&pending, path).await?;
        Ok::<(), anyhow::Error>(())
    }
    .await
    {
        let _ = tokio::fs::remove_file(&pending).await;
        return Err(err);
    }
    Ok(())
}

async fn load_or_create_key(root: &Path) -> anyhow::Result<[u8; KEY_LEN]> {
    ensure_dir_private(root).await?;
    let key_path = root.join(KEY_FILE);
    match tokio::fs::read(&key_path).await {
        Ok(bytes) => {
            let key: [u8; KEY_LEN] = bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("本地加密密钥文件已损坏，请重新登录"))?;
            Ok(key)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut key = [0u8; KEY_LEN];
            rand::rngs::OsRng.fill_bytes(&mut key);
            write_private(&key_path, &key).await?;
            Ok(key)
        }
        Err(_) => anyhow::bail!("无法读取本地密钥文件，请检查数据目录权限"),
    }
}

fn secret_path(root: &Path, name: &str) -> std::path::PathBuf {
    root.join(format!("{name}.enc"))
}

pub async fn write_secret(root: &Path, name: &str, plaintext: &[u8]) -> anyhow::Result<()> {
    let key = load_or_create_key(root).await?;
    let cipher = ChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| anyhow::anyhow!("初始化本地加密器失败"))?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: name.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("加密本地会话凭证失败"))?;

    let mut envelope = Vec::with_capacity(MAGIC_HEADER.len() + NONCE_LEN + ciphertext.len());
    envelope.extend_from_slice(MAGIC_HEADER);
    envelope.extend_from_slice(&nonce_bytes);
    envelope.extend_from_slice(&ciphertext);

    write_private(&secret_path(root, name), &envelope).await
}

pub async fn read_secret(root: &Path, name: &str) -> anyhow::Result<Option<Vec<u8>>> {
    let path = secret_path(root, name);
    let envelope = match tokio::fs::read(&path).await {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => anyhow::bail!("无法读取本地会话凭证，请检查数据目录权限"),
    };

    if envelope.len() < MAGIC_HEADER.len() + NONCE_LEN + 16
        || &envelope[..MAGIC_HEADER.len()] != MAGIC_HEADER
    {
        anyhow::bail!("本地会话凭证格式无效或已损坏");
    }

    let key_path = root.join(KEY_FILE);
    let key_bytes = match tokio::fs::read(&key_path).await {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            anyhow::bail!("缺少本地会话解密密钥，请重新登录")
        }
        Err(_) => anyhow::bail!("无法读取本地会话解密密钥，请检查数据目录权限"),
    };
    let key: [u8; KEY_LEN] = key_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("本地加密密钥长度无效"))?;
    let cipher = ChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| anyhow::anyhow!("初始化本地解密器失败"))?;

    let nonce_start = MAGIC_HEADER.len();
    let ct_start = nonce_start + NONCE_LEN;
    let nonce = Nonce::from_slice(&envelope[nonce_start..ct_start]);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &envelope[ct_start..],
                aad: name.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("本地会话凭证校验未通过，请重新登录"))?;
    Ok(Some(plaintext))
}

pub async fn remove_secret(root: &Path, name: &str) -> anyhow::Result<()> {
    match tokio::fs::remove_file(secret_path(root, name)).await {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => anyhow::bail!("无法清理本地会话凭证，请检查数据目录权限"),
    }
}

pub async fn save_session(root: &Path, session: &SavedSession) -> anyhow::Result<()> {
    let encoded = serde_json::to_vec(session)?;
    write_secret(root, SESSION_SLOT, &encoded).await
}

pub async fn load_session(root: &Path) -> anyhow::Result<Option<SavedSession>> {
    let Some(bytes) = read_secret(root, SESSION_SLOT).await? else {
        return Ok(None);
    };
    let session: SavedSession = serde_json::from_slice(&bytes)
        .map_err(|_| anyhow::anyhow!("本地会话数据解析失败，请重新登录"))?;
    if session.expires_at > 0 && session.expires_at <= starbridge_protocol::now_unix() {
        let _ = clear_session(root).await;
        return Ok(None);
    }
    Ok(Some(session))
}

pub async fn clear_session(root: &Path) -> anyhow::Result<()> {
    remove_secret(root, SESSION_SLOT).await?;
    for legacy in ["auth.secure", "auth.json"] {
        let _ = tokio::fs::remove_file(root.join(legacy)).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn session_encrypts_with_fresh_nonce_and_never_writes_plaintext() {
        let root = std::env::temp_dir().join(format!("starbridge-chacha-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&root).await.unwrap();

        let session = SavedSession {
            server_url: "https://server.example.com".into(),
            username: "侠客喵".into(),
            access_token: "secret-access-token-do-not-leak".into(),
            expires_at: starbridge_protocol::now_unix() + 3_600,
        };
        save_session(&root, &session).await.unwrap();
        let first_cipher = tokio::fs::read(root.join("session.enc")).await.unwrap();
        for needle in [
            session.access_token.as_bytes(),
            session.username.as_bytes(),
            session.server_url.as_bytes(),
        ] {
            assert!(
                !first_cipher.windows(needle.len()).any(|w| w == needle),
                "ciphertext leaked plaintext field"
            );
        }

        let loaded = load_session(&root).await.unwrap().expect("session present");
        assert_eq!(loaded, session);

        // Saving identical session again must rotate random 12-byte nonce.
        save_session(&root, &session).await.unwrap();
        let second_cipher = tokio::fs::read(root.join("session.enc")).await.unwrap();
        assert_ne!(first_cipher, second_cipher);
        assert_eq!(load_session(&root).await.unwrap(), Some(session));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let key_mode = tokio::fs::metadata(root.join("secret.key"))
                .await
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let enc_mode = tokio::fs::metadata(root.join("session.enc"))
                .await
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(key_mode, 0o600);
            assert_eq!(enc_mode, 0o600);
        }

        clear_session(&root).await.unwrap();
        assert!(load_session(&root).await.unwrap().is_none());
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn tampered_ciphertext_is_rejected() {
        let root = std::env::temp_dir().join(format!("starbridge-tamper-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&root).await.unwrap();
        write_secret(&root, "session", b"{\"test\":true}").await.unwrap();
        let mut raw = tokio::fs::read(root.join("session.enc")).await.unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        tokio::fs::write(root.join("session.enc"), raw).await.unwrap();
        assert!(read_secret(&root, "session").await.is_err());
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn concurrent_write_private_on_same_target_never_races_on_pending_file() {
        let root = std::env::temp_dir().join(format!("starbridge-conc-write-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&root).await.unwrap();
        let target = root.join("device-profiles.json");
        let mut handles = Vec::new();
        for idx in 0..16u32 {
            let p = target.clone();
            handles.push(tokio::spawn(async move {
                let payload = format!("{{\"seq\":{idx}}}").into_bytes();
                write_private(&p, &payload).await
            }));
        }
        for h in handles {
            h.await.unwrap().expect("concurrent write_private should never race on .pending");
        }
        assert!(target.is_file());
        tokio::fs::remove_dir_all(root).await.unwrap();
    }
}
