//! Account authentication and device profile synchronization helpers.
use serde::{Deserialize, Serialize};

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

pub fn normalize_server_url(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    anyhow::ensure!(
        trimmed.starts_with("https://") || trimmed.starts_with("http://"),
        "服务器 URL 必须以 https:// 或 http:// 开头"
    );
    Ok(trimmed.to_string())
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
        assert!(normalize_server_url("your-server.example.com").is_err());
    }
}
