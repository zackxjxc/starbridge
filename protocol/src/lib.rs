use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

pub const EMBEDDED_SSH_PORT: u16 = 2222;
pub const EMBEDDED_SSH_USER: &str = "starbridge";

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
}
