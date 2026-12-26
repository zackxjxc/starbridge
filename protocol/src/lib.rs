use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

pub const EMBEDDED_SSH_PORT: u16 = 2222;
pub const EMBEDDED_SSH_USER: &str = "starbridge";
pub const DEFAULT_GITHUB_UPDATE_MANIFEST_URL: &str =
    "https://github.com/zackxjxc/starbridge/releases/latest/download/latest.json";

/// 解析三段语义化版本号（允许可选前缀 `v`），用于严格比较新旧版本。
pub fn parse_semver_triple(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().strip_prefix('v').or_else(|| raw.trim().strip_prefix('V')).unwrap_or(raw.trim());
    let mut parts = trimmed.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// 仅当 `candidate` 严格大于 `current` 时返回 `true`，杜绝降级或同版本循环更新。
pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_semver_triple(current), parse_semver_triple(candidate)) {
        (Some(cur), Some(next)) => next > cur,
        _ => false,
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn new_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    pub allow_registration: bool,
}

impl HealthResponse {
    pub fn ok(version: impl Into<String>, allow_registration: bool) -> Self {
        Self {
            status: "ok".into(),
            version: version.into(),
            allow_registration,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ErrorResponse {
    pub error: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AuthRequest {
    pub username: String,
    pub password: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AuthResponse {
    pub access_token: String,
    pub username: String,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct AuthLogoutRequest {}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AuthLogoutResponse {
    pub ok: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DeviceProfile {
    pub peer_name: String,
    pub display_name: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub direct_only: bool,
    #[serde(default)]
    pub ssh_user: String,
    #[serde(default)]
    pub ssh_public_key: String,
    #[serde(default)]
    pub default_shell: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub os_version: String,
    #[serde(default)]
    pub client_version: String,
    pub updated_at: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TailscaleBootstrapRequest {
    pub peer_name: String,
    pub raw_hostname: String,
    #[serde(default)]
    pub ssh_user: String,
    #[serde(default)]
    pub ssh_public_key: String,
    #[serde(default)]
    pub default_shell: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub os_version: String,
    #[serde(default)]
    pub client_version: String,
    pub request_pre_auth_key: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TailscaleBootstrapResponse {
    pub control_url: String,
    pub pre_auth_key: Option<String>,
    pub expires_at: Option<u64>,
    pub profiles: HashMap<String, DeviceProfile>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DeviceProfileUpdateRequest {
    pub display_name: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub direct_only: bool,
    #[serde(default)]
    pub ssh_user: String,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct DeviceProfilesResponse {
    pub profiles: HashMap<String, DeviceProfile>,
}

/// 单个平台的发布包元数据（供客户端自动更新下载与 SHA-256 校验）。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct UpdateAsset {
    pub filename: String,
    pub sha256: String,
    pub size: u64,
    pub url: String,
}

/// 客户端自动更新清单（发布流水线生成 `latest.json`，由 GitHub Releases 与自建服务端双源提供）。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct UpdateManifest {
    pub version: String,
    #[serde(default)]
    pub published_at: String,
    #[serde(default)]
    pub notes: String,
    pub platforms: HashMap<String, UpdateAsset>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_and_auth_round_trip() {
        let health = HealthResponse::ok("0.1.0", false);
        let raw = serde_json::to_string(&health).unwrap();
        assert_eq!(raw, r#"{"status":"ok","version":"0.1.0","allow_registration":false}"#);
        assert_eq!(serde_json::from_str::<HealthResponse>(&raw).unwrap(), health);

        let auth = AuthResponse {
            access_token: new_token(),
            username: "侠客喵".into(),
            expires_at: 1_900_000_000,
        };
        assert_eq!(auth.access_token.len(), 64);
        let decoded: AuthResponse = serde_json::from_str(&serde_json::to_string(&auth).unwrap()).unwrap();
        assert_eq!(decoded, auth);
    }

    #[test]
    fn bootstrap_and_device_profiles_round_trip() {
        let mut profiles = HashMap::new();
        profiles.insert(
            "win-9c4e12".into(),
            DeviceProfile {
                peer_name: "win-9c4e12".into(),
                display_name: "公司内网机".into(),
                note: "开发与测试环境".into(),
                direct_only: true,
                ssh_user: "zack".into(),
                ssh_public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey starbridge".into(),
                default_shell: "powershell".into(),
                arch: "x86_64".into(),
                os_version: "Windows 11".into(),
                client_version: "0.3.3".into(),
                updated_at: 1_800_000_000,
            },
        );
        let bootstrap = TailscaleBootstrapResponse {
            control_url: "https://hs.example.com".into(),
            pre_auth_key: Some("tskey-auth-123".into()),
            expires_at: Some(1_800_000_600),
            profiles,
        };
        let encoded = serde_json::to_value(&bootstrap).unwrap();
        assert_eq!(encoded["profiles"]["win-9c4e12"]["display_name"], "公司内网机");
        assert_eq!(encoded["profiles"]["win-9c4e12"]["direct_only"], true);
        let decoded: TailscaleBootstrapResponse = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, bootstrap);
    }

    #[test]
    fn optional_profile_fields_default_cleanly() {
        let update: DeviceProfileUpdateRequest =
            serde_json::from_str(r#"{"display_name":"家里Mac"}"#).unwrap();
        assert_eq!(update.display_name, "家里Mac");
        assert_eq!(update.note, "");
        assert!(!update.direct_only);
        assert_eq!(update.ssh_user, "");

        let logout_req: AuthLogoutRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(logout_req, AuthLogoutRequest {});
    }

    #[test]
    fn semver_comparison_and_update_manifest_round_trip() {
        assert!(is_newer_version("0.3.4", "0.3.5"));
        assert!(is_newer_version("v0.3.4", "v0.4.0"));
        assert!(is_newer_version("0.3.9", "0.3.10"));
        assert!(!is_newer_version("0.3.4", "0.3.4"));
        assert!(!is_newer_version("0.3.5", "0.3.4"));
        assert!(!is_newer_version("0.3.4", "invalid"));

        let manifest = UpdateManifest {
            version: "0.3.5".into(),
            published_at: "2026-12-26T00:00:00Z".into(),
            notes: "自动更新支持".into(),
            platforms: HashMap::from([(
                "windows-x86_64".into(),
                UpdateAsset {
                    filename: "StarBridge-client-0.3.5-windows-x86_64.zip".into(),
                    sha256: "a".repeat(64),
                    size: 12345,
                    url: "https://example.com/app.zip".into(),
                },
            )]),
        };
        let encoded = serde_json::to_string(&manifest).unwrap();
        let decoded: UpdateManifest = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, manifest);
    }
}
