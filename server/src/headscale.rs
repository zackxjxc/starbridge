use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use starbridge_protocol::now_unix;
use std::collections::HashSet;

const PREAUTH_KEY_TTL_SECS: u64 = 600;

#[derive(Debug)]
pub enum HeadscaleError {
    NodeOnline(String),
    Upstream(String),
}

impl std::fmt::Display for HeadscaleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NodeOnline(msg) | Self::Upstream(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for HeadscaleError {}

/// Extract an ASCII RFC 1123 slug of at most `max_len` characters.
/// Falls back to `"user"` when `input` contains no ASCII alphanumeric characters (e.g. pure CJK usernames).
pub fn ascii_slug(input: &str, max_len: usize) -> String {
    let mut slug = String::with_capacity(max_len);
    let mut prev_dash = false;
    for ch in input.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !slug.is_empty() && !prev_dash {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= max_len {
            break;
        }
    }
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "user".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// Deterministically map a StarBridge username to a collision-free RFC 1123 Headscale user name:
/// `u-<ascii_slug(username, 16)>-<sha256(username)[..8]>`.
pub fn derive_hs_user_name(username: &str) -> String {
    let normalized = username.trim();
    let slug = ascii_slug(normalized, 16);
    let hash = sha256_hex(normalized);
    format!("u-{slug}-{}", &hash[..8])
}

/// Format a Unix timestamp (seconds, UTC) into RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn unix_to_rfc3339(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil_from_days algorithm (UTC Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn deserialize_u64_flex<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum NumOrStr {
        Num(u64),
        Str(String),
    }

    match NumOrStr::deserialize(deserializer)? {
        NumOrStr::Num(v) => Ok(v),
        NumOrStr::Str(s) => s
            .trim()
            .parse::<u64>()
            .map_err(|_| serde::de::Error::custom(format!("invalid uint64 id: {s}"))),
    }
}

fn deserialize_opt_u64_flex<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OptNumOrStr {
        None,
        Num(u64),
        Str(String),
    }

    match Option::<OptNumOrStr>::deserialize(deserializer)? {
        None | Some(OptNumOrStr::None) => Ok(None),
        Some(OptNumOrStr::Num(v)) => Ok(Some(v)),
        Some(OptNumOrStr::Str(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                trimmed
                    .parse::<u64>()
                    .map(Some)
                    .map_err(|_| serde::de::Error::custom(format!("invalid uint64 id: {s}")))
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct HeadscaleUser {
    #[serde(deserialize_with = "deserialize_u64_flex")]
    pub id: u64,
    pub name: String,
}

#[derive(Debug, Deserialize)]
struct ListUsersEnvelope {
    #[serde(default)]
    users: Vec<HeadscaleUser>,
    #[serde(default)]
    user: Option<HeadscaleUser>,
}

#[derive(Debug, Deserialize)]
struct CreateUserEnvelope {
    user: HeadscaleUser,
}

#[derive(Debug, Serialize)]
struct CreatePreAuthKeyPayload {
    user: u64,
    reusable: bool,
    ephemeral: bool,
    expiration: String,
}

#[derive(Debug, Deserialize)]
struct PreAuthKeyRecord {
    key: String,
}

#[derive(Debug, Deserialize)]
struct CreatePreAuthKeyEnvelope {
    #[serde(rename = "preAuthKey", alias = "pre_auth_key")]
    pre_auth_key: PreAuthKeyRecord,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct HeadscaleNodeUser {
    #[serde(default, deserialize_with = "deserialize_opt_u64_flex")]
    id: Option<u64>,
    #[serde(default)]
    name: String,
}

#[derive(Clone, Debug, Deserialize)]
struct HeadscaleNode {
    #[serde(deserialize_with = "deserialize_u64_flex")]
    id: u64,
    #[serde(default)]
    name: String,
    #[serde(default, rename = "givenName", alias = "given_name")]
    given_name: String,
    #[serde(default)]
    online: bool,
    #[serde(default)]
    user: HeadscaleNodeUser,
}

#[derive(Debug, Deserialize)]
struct ListNodesEnvelope {
    #[serde(default)]
    nodes: Vec<HeadscaleNode>,
}

#[derive(Clone)]
pub struct HeadscaleClient {
    http: reqwest::Client,
    api_url: String,
    api_key: String,
}

impl HeadscaleClient {
    pub fn new(api_url: impl Into<String>, api_key: impl Into<String>) -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            http,
            api_url: api_url.into().trim().trim_end_matches('/').to_string(),
            api_key: api_key.into().trim().to_string(),
        }
    }

    fn auth(&self, builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if self.api_key.is_empty() {
            builder
        } else {
            builder.bearer_auth(&self.api_key)
        }
    }

    pub async fn ensure_user(&self, hs_user_name: &str) -> Result<u64, HeadscaleError> {
        let query_url = format!("{}/api/v1/user?name={hs_user_name}", self.api_url);
        let resp = self
            .auth(self.http.get(&query_url))
            .send()
            .await
            .map_err(|err| HeadscaleError::Upstream(format!("连接 Headscale 失败: {err}")))?;

        if resp.status().is_success() {
            let envelope: ListUsersEnvelope = resp
                .json()
                .await
                .map_err(|err| HeadscaleError::Upstream(format!("解析 Headscale 用户列表失败: {err}")))?;
            if let Some(found) = envelope
                .users
                .into_iter()
                .chain(envelope.user)
                .find(|u| u.name == hs_user_name)
            {
                return Ok(found.id);
            }
        } else if resp.status() != reqwest::StatusCode::NOT_FOUND {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(HeadscaleError::Upstream(format!(
                "查询 Headscale 用户失败 ({status}): {body}"
            )));
        }

        let create_url = format!("{}/api/v1/user", self.api_url);
        let create_resp = self
            .auth(self.http.post(&create_url))
            .json(&serde_json::json!({ "name": hs_user_name }))
            .send()
            .await
            .map_err(|err| HeadscaleError::Upstream(format!("创建 Headscale 用户请求失败: {err}")))?;
        if !create_resp.status().is_success() {
            let status = create_resp.status();
            let body = create_resp.text().await.unwrap_or_default();
            return Err(HeadscaleError::Upstream(format!(
                "创建 Headscale 用户失败 ({status}): {body}"
            )));
        }
        let created: CreateUserEnvelope = create_resp
            .json()
            .await
            .map_err(|err| HeadscaleError::Upstream(format!("解析新建 Headscale 用户失败: {err}")))?;
        Ok(created.user.id)
    }

    pub async fn create_pre_auth_key(&self, hs_user_id: u64) -> Result<(String, u64), HeadscaleError> {
        let expires_at = now_unix() + PREAUTH_KEY_TTL_SECS;
        let payload = CreatePreAuthKeyPayload {
            user: hs_user_id,
            reusable: false,
            ephemeral: false,
            expiration: unix_to_rfc3339(expires_at),
        };
        let url = format!("{}/api/v1/preauthkey", self.api_url);
        let resp = self
            .auth(self.http.post(&url))
            .json(&payload)
            .send()
            .await
            .map_err(|err| HeadscaleError::Upstream(format!("申请 Pre-Auth Key 请求失败: {err}")))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(HeadscaleError::Upstream(format!(
                "申请 Pre-Auth Key 失败 ({status}): {body}"
            )));
        }
        let created: CreatePreAuthKeyEnvelope = resp
            .json()
            .await
            .map_err(|err| HeadscaleError::Upstream(format!("解析 Pre-Auth Key 响应失败: {err}")))?;
        Ok((created.pre_auth_key.key, expires_at))
    }

    /// Delete offline Headscale node(s) belonging strictly to `(hs_user_id, hs_user_name)` and matching `peer_name`.
    /// 列出指定用户当前在 Headscale 中的有效节点名集合（优先使用 `given_name`）。
    pub async fn list_user_node_effective_names(
        &self,
        hs_user_id: u64,
        hs_user_name: &str,
    ) -> Result<HashSet<String>, HeadscaleError> {
        let list_url = format!("{}/api/v1/node", self.api_url);
        let resp = self
            .auth(self.http.get(&list_url))
            .send()
            .await
            .map_err(|err| HeadscaleError::Upstream(format!("查询 Headscale 节点列表失败: {err}")))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(HeadscaleError::Upstream(format!(
                "查询 Headscale 节点失败 ({status}): {body}"
            )));
        }
        let envelope: ListNodesEnvelope = resp
            .json()
            .await
            .map_err(|err| HeadscaleError::Upstream(format!("解析 Headscale 节点列表失败: {err}")))?;

        let names = envelope
            .nodes
            .into_iter()
            .filter(|node| {
                node.user.id == Some(hs_user_id)
                    || (!hs_user_name.is_empty() && node.user.name == hs_user_name)
            })
            .map(|node| {
                if !node.given_name.is_empty() {
                    node.given_name
                } else {
                    node.name
                }
            })
            .collect();
        Ok(names)
    }

    /// Returns the number of Headscale nodes deleted, or `HeadscaleError::NodeOnline` if a matched node is currently online.
    pub async fn delete_offline_peer_nodes(
        &self,
        hs_user_id: u64,
        hs_user_name: &str,
        peer_name: &str,
    ) -> Result<usize, HeadscaleError> {
        let list_url = format!("{}/api/v1/node", self.api_url);
        let resp = self
            .auth(self.http.get(&list_url))
            .send()
            .await
            .map_err(|err| HeadscaleError::Upstream(format!("查询 Headscale 节点列表失败: {err}")))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(HeadscaleError::Upstream(format!(
                "查询 Headscale 节点失败 ({status}): {body}"
            )));
        }
        let envelope: ListNodesEnvelope = resp
            .json()
            .await
            .map_err(|err| HeadscaleError::Upstream(format!("解析 Headscale 节点列表失败: {err}")))?;

        let matched: Vec<HeadscaleNode> = envelope
            .nodes
            .into_iter()
            .filter(|node| {
                let owned = node.user.id == Some(hs_user_id)
                    || (!hs_user_name.is_empty() && node.user.name == hs_user_name);
                if !owned {
                    return false;
                }
                let effective_name = if !node.given_name.is_empty() {
                    node.given_name.as_str()
                } else {
                    node.name.as_str()
                };
                // 仅匹配当前有效节点名，避免已改名节点的旧原始 hostname（如 bogon）误伤在线节点或阻塞删除孤儿档案。
                effective_name == peer_name
            })
            .collect();

        if matched.iter().any(|n| n.online) {
            return Err(HeadscaleError::NodeOnline(
                "该设备当前在线，仅允许移除离线设备".into(),
            ));
        }

        let mut deleted = 0usize;
        for node in matched {
            let del_url = format!("{}/api/v1/node/{}", self.api_url, node.id);
            let del_resp = self
                .auth(self.http.delete(&del_url))
                .send()
                .await
                .map_err(|err| HeadscaleError::Upstream(format!("删除 Headscale 节点请求失败: {err}")))?;
            if !del_resp.status().is_success() && del_resp.status() != reqwest::StatusCode::NOT_FOUND {
                let status = del_resp.status();
                let body = del_resp.text().await.unwrap_or_default();
                return Err(HeadscaleError::Upstream(format!(
                    "删除 Headscale 节点失败 ({status}): {body}"
                )));
            }
            deleted += 1;
        }
        Ok(deleted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hs_user_name_is_deterministic_rfc1123_and_collision_resistant() {
        let en = derive_hs_user_name("Zack_Dev 01");
        assert!(en.starts_with("u-zack-dev-01-"));
        assert!(en.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'));

        let zh_a = derive_hs_user_name("侠客喵");
        let zh_b = derive_hs_user_name("家里电脑");
        assert!(zh_a.starts_with("u-user-"));
        assert!(zh_b.starts_with("u-user-"));
        assert_ne!(zh_a, zh_b);
        assert_eq!(derive_hs_user_name("  侠客喵 "), zh_a);
    }

    #[test]
    fn headscale_user_id_deserializes_from_both_number_and_string() {
        let from_str: HeadscaleUser =
            serde_json::from_str(r#"{"id":"9876543210","name":"u-alice-12345678"}"#).unwrap();
        let from_num: HeadscaleUser =
            serde_json::from_str(r#"{"id":9876543210,"name":"u-alice-12345678"}"#).unwrap();
        assert_eq!(from_str.id, 9_876_543_210);
        assert_eq!(from_num.id, 9_876_543_210);
    }

    #[test]
    fn unix_to_rfc3339_formats_utc_accurately() {
        assert_eq!(unix_to_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(unix_to_rfc3339(1_709_251_200), "2024-03-01T00:00:00Z"); // 2024 leap year check
        assert_eq!(unix_to_rfc3339(1_797_776_074), "2026-12-20T14:14:34Z");
    }
}
