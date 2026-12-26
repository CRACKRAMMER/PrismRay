// SPDX-License-Identifier: MPL-2.0

use std::collections::HashMap;
use std::time::Duration;

use futures_util::StreamExt;
use reqwest::Method;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;

use crate::deserialize_null_default;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DelayHistory {
    #[serde(default)]
    pub time: String,
    #[serde(default)]
    pub delay: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProxyInfo {
    #[serde(default)]
    pub name: String,
    #[serde(default, rename = "type")]
    pub proxy_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub now: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub all: Vec<String>,
    #[serde(default)]
    pub udp: bool,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub history: Vec<DelayHistory>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProxiesResponse {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub proxies: HashMap<String, ProxyInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConnectionMetadata {
    #[serde(default)]
    pub network: String,
    #[serde(default, rename = "type")]
    pub conn_type: String,
    #[serde(default, rename = "sourceIP")]
    pub source_ip: String,
    #[serde(default, rename = "destinationIP")]
    pub destination_ip: String,
    #[serde(default, rename = "sourcePort")]
    pub source_port: String,
    #[serde(default, rename = "destinationPort")]
    pub destination_port: String,
    #[serde(default)]
    pub host: String,
    #[serde(default, rename = "dnsMode", skip_serializing_if = "String::is_empty")]
    pub dns_mode: String,
    #[serde(
        default,
        rename = "processPath",
        skip_serializing_if = "String::is_empty"
    )]
    pub process_path: String,
    #[serde(
        default,
        rename = "specialProxy",
        skip_serializing_if = "String::is_empty"
    )]
    pub special_proxy: String,
    #[serde(
        default,
        rename = "remoteDestination",
        skip_serializing_if = "String::is_empty"
    )]
    pub remote_destination: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConnectionItem {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub metadata: ConnectionMetadata,
    #[serde(default)]
    pub upload: i64,
    #[serde(default)]
    pub download: i64,
    #[serde(default)]
    pub start: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub chains: Vec<String>,
    #[serde(default)]
    pub rule: String,
    #[serde(
        default,
        rename = "rulePayload",
        skip_serializing_if = "String::is_empty"
    )]
    pub rule_payload: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConnectionsSnapshot {
    #[serde(default, rename = "downloadTotal")]
    pub download_total: i64,
    #[serde(default, rename = "uploadTotal")]
    pub upload_total: i64,
    #[serde(default)]
    pub memory: i64,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub connections: Vec<ConnectionItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TrafficFrame {
    #[serde(default)]
    pub up: i64,
    #[serde(default)]
    pub down: i64,
}

#[derive(Clone)]
pub struct ClashClient {
    base_url: String,
    ws_base_url: String,
    secret: String,
    http: reqwest::Client,
}

impl ClashClient {
    pub fn new(addr_or_url: &str, secret: &str) -> Self {
        let mut base = addr_or_url.trim().to_string();
        if !base.starts_with("http://") && !base.starts_with("https://") {
            base = format!("http://{base}");
        }
        base = base.trim_end_matches('/').to_string();

        let ws_base = if let Some(rest) = base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = base.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            format!("ws://{base}")
        };

        let http = reqwest::Client::builder()
            .no_proxy()
            .pool_max_idle_per_host(16)
            .pool_idle_timeout(Duration::from_secs(30))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            base_url: base,
            ws_base_url: ws_base,
            secret: secret.to_string(),
            http,
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub async fn get_proxies(&self, timeout: Duration) -> Result<ProxiesResponse, String> {
        self.do_json(Method::GET, "/proxies", None::<&()>, timeout)
            .await
    }

    pub async fn select_proxy(
        &self,
        group_tag: &str,
        target_tag: &str,
        timeout: Duration,
    ) -> Result<(), String> {
        let path = format!("/proxies/{}", urlencoding_segment(group_tag));
        let body = serde_json::json!({ "name": target_tag });
        self.do_void(Method::PUT, &path, Some(&body), timeout).await
    }

    pub async fn probe_delay(
        &self,
        tag: &str,
        test_url: &str,
        timeout_ms: i32,
    ) -> Result<i32, String> {
        let url_str = if test_url.is_empty() {
            "https://www.gstatic.com/generate_204"
        } else {
            test_url
        };
        let ms = if timeout_ms <= 0 {
            5000
        } else {
            timeout_ms.clamp(1, 32767)
        };
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("timeout", &ms.to_string())
            .append_pair("url", url_str)
            .finish();
        let path = format!("/proxies/{}/delay?{query}", urlencoding_segment(tag));
        let req_timeout = Duration::from_millis((ms as u64).saturating_add(2000));

        #[derive(Deserialize, Default)]
        struct DelayResp {
            #[serde(default)]
            delay: i32,
            #[serde(default)]
            message: String,
        }
        let resp: DelayResp = self
            .do_json(Method::GET, &path, None::<&()>, req_timeout)
            .await?;
        if resp.delay <= 0 {
            let reason = if resp.message.is_empty() {
                "zero or invalid delay".to_string()
            } else {
                resp.message
            };
            return Err(format!("clashapi delay failed: {reason}"));
        }
        Ok(resp.delay)
    }

    pub async fn probe_group_delay(
        &self,
        group_tag: &str,
        test_url: &str,
        timeout_ms: i32,
    ) -> Result<HashMap<String, i32>, String> {
        let url_str = if test_url.is_empty() {
            "https://www.gstatic.com/generate_204"
        } else {
            test_url
        };
        let ms = if timeout_ms <= 0 {
            5000
        } else {
            timeout_ms.clamp(1, 32767)
        };
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("timeout", &ms.to_string())
            .append_pair("url", url_str)
            .finish();
        let path = format!("/group/{}/delay?{query}", urlencoding_segment(group_tag));
        let req_timeout = Duration::from_millis((ms as u64).saturating_add(2500));
        self.do_json(Method::GET, &path, None::<&()>, req_timeout)
            .await
    }

    pub async fn get_connections(&self, timeout: Duration) -> Result<ConnectionsSnapshot, String> {
        self.do_json(Method::GET, "/connections", None::<&()>, timeout)
            .await
    }

    pub async fn close_connection(&self, id: &str, timeout: Duration) -> Result<(), String> {
        let clean = id.trim();
        if clean.is_empty()
            || clean == "."
            || clean == ".."
            || clean.contains('/')
            || clean.contains('\\')
        {
            return Err("invalid connection id".into());
        }
        let path = format!("/connections/{}", urlencoding_segment(clean));
        self.do_void(Method::DELETE, &path, None::<&()>, timeout)
            .await
    }

    pub async fn close_all_connections(&self, timeout: Duration) -> Result<(), String> {
        self.do_void(Method::DELETE, "/connections", None::<&()>, timeout)
            .await
    }

    pub async fn get_mode(&self, timeout: Duration) -> Result<String, String> {
        #[derive(Deserialize, Default)]
        struct ConfigsResp {
            #[serde(default)]
            mode: String,
        }
        let resp: ConfigsResp = self
            .do_json(Method::GET, "/configs", None::<&()>, timeout)
            .await?;
        Ok(resp.mode)
    }

    pub async fn set_mode(&self, mode: &str, timeout: Duration) -> Result<(), String> {
        let body = serde_json::json!({ "mode": mode });
        self.do_void(Method::PATCH, "/configs", Some(&body), timeout)
            .await
    }

    fn build_ws_request(
        &self,
        path: &str,
    ) -> Result<tokio_tungstenite::tungstenite::http::Request<()>, String> {
        let mut ws_url = format!("{}{path}", self.ws_base_url);
        if !self.secret.is_empty() {
            let sep = if ws_url.contains('?') { '&' } else { '?' };
            let encoded =
                url::form_urlencoded::byte_serialize(self.secret.as_bytes()).collect::<String>();
            ws_url.push_str(&format!("{sep}token={encoded}"));
        }
        let mut req = ws_url
            .into_client_request()
            .map_err(|e| format!("clashapi ws request build: {e}"))?;
        if !self.secret.is_empty() {
            if let Ok(hv) = HeaderValue::from_str(&format!("Bearer {}", self.secret)) {
                req.headers_mut().insert("Authorization", hv);
            }
        }
        Ok(req)
    }

    pub fn stream_traffic(&self) -> mpsc::Receiver<TrafficFrame> {
        let (tx, rx) = mpsc::channel(16);
        let client = self.clone();
        tokio::spawn(async move {
            let Ok(req) = client.build_ws_request("/traffic") else {
                return;
            };
            let Ok(Ok((mut ws, _))) = tokio::time::timeout(
                Duration::from_secs(5),
                tokio_tungstenite::connect_async(req),
            )
            .await
            else {
                return;
            };
            loop {
                tokio::select! {
                    _ = tx.closed() => break,
                    next = ws.next() => {
                        match next {
                            Some(Ok(Message::Text(txt))) => {
                                if let Ok(frame) = serde_json::from_str::<TrafficFrame>(&txt) {
                                    if tx.send(frame).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Some(Ok(_)) => {}
                            _ => break,
                        }
                    }
                }
            }
        });
        rx
    }

    pub fn stream_connections(&self, interval_ms: i32) -> mpsc::Receiver<ConnectionsSnapshot> {
        let (tx, rx) = mpsc::channel(8);
        let interval = if interval_ms <= 0 { 1000 } else { interval_ms };
        let client = self.clone();
        tokio::spawn(async move {
            let path = format!("/connections?interval={interval}");
            let Ok(req) = client.build_ws_request(&path) else {
                return;
            };
            let Ok(Ok((mut ws, _))) = tokio::time::timeout(
                Duration::from_secs(5),
                tokio_tungstenite::connect_async(req),
            )
            .await
            else {
                return;
            };
            loop {
                tokio::select! {
                    _ = tx.closed() => break,
                    next = ws.next() => {
                        match next {
                            Some(Ok(Message::Text(txt))) => {
                                if let Ok(snap) = serde_json::from_str::<ConnectionsSnapshot>(&txt) {
                                    if tx.send(snap).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Some(Ok(_)) => {}
                            _ => break,
                        }
                    }
                }
            }
        });
        rx
    }

    async fn send_raw<B: Serialize>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        let url = format!("{}{path}", self.base_url);
        let mut req = self.http.request(method.clone(), &url).timeout(timeout);
        if !self.secret.is_empty() {
            req = req.header("Authorization", format!("Bearer {}", self.secret));
        }
        if let Some(b) = body {
            req = req.json(b);
        }
        let mut resp = req
            .send()
            .await
            .map_err(|e| format!("clashapi {method} {path}: {e}"))?;
        let status = resp.status();
        const MAX_CLASH_BODY: usize = 8 << 20;
        let mut bytes = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("clashapi {method} {path} read: {e}"))?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX_CLASH_BODY {
                return Err(format!("clashapi {method} {path}: response exceeds 8 MiB"));
            }
            bytes.extend_from_slice(&chunk);
        }
        if status.as_u16() >= 400 {
            #[derive(Deserialize, Default)]
            struct ErrPayload {
                #[serde(default)]
                message: String,
            }
            if let Ok(ep) = serde_json::from_slice::<ErrPayload>(&bytes) {
                if !ep.message.is_empty() {
                    return Err(format!(
                        "clashapi {method} {path} ({}): {}",
                        status.as_u16(),
                        ep.message
                    ));
                }
            }
            return Err(format!(
                "clashapi {method} {path} returned HTTP {}: {}",
                status.as_u16(),
                String::from_utf8_lossy(&bytes).trim()
            ));
        }
        Ok(bytes.to_vec())
    }

    async fn do_json<B: Serialize, T: DeserializeOwned + Default>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        timeout: Duration,
    ) -> Result<T, String> {
        let bytes = self.send_raw(method.clone(), path, body, timeout).await?;
        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(T::default());
        }
        serde_json::from_slice(&bytes).map_err(|e| format!("clashapi {method} {path} decode: {e}"))
    }

    async fn do_void<B: Serialize>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        timeout: Duration,
    ) -> Result<(), String> {
        let _ = self.send_raw(method, path, body, timeout).await?;
        Ok(())
    }
}

fn urlencoding_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for b in seg.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
