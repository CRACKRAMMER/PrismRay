// SPDX-License-Identifier: MPL-2.0

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::TryStreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use zeroize::Zeroizing;

use crate::deserialize_null_default;
use crate::fileutil::ensure_private_dir;
use crate::ruleset::TailscaleConfig;
use crate::singbox::system_mesh::detect_system_tailscale;
use crate::storage::canonical_group_strategy;

use super::{ApiError, ApiServer};

pub const TAILSCALE_SETTING_KEY: &str = "tailscale.config";
pub const TAILSCALE_AUTH_KEY_SEC: &str = "tailscale.auth_key";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TailscalePeerStatus {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stable_id: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dns_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub os: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ipv4: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ipv6: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub tailscale_ips: Vec<String>,
    #[serde(default)]
    pub online: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub active: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub exit_node: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub exit_node_option: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub expired: bool,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub last_seen: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TailscaleRuntimeStatus {
    pub state: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub backend_state: String,
    pub online: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub expired: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ipv4: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ipv6: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub tailscale_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hostname: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dns_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub network_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub magic_dns_suffix: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auth_url: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub peers_online: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub peers_total: i32,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub peers: Vec<TailscalePeerStatus>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub active_exit_node_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub active_exit_node_name: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_share_files: bool,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub waiting_file_count: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub unread_file_count: i32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub control_available: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_error: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct TailscaleLiveSnapshot {
    #[serde(default)]
    pid: u32,
    #[serde(default)]
    instance_token: String,
    #[serde(default)]
    backend_state: String,
    #[serde(default)]
    online: bool,
    #[serde(default)]
    expired: bool,
    #[serde(default)]
    auth_url: String,
    #[serde(default)]
    self_hostname: String,
    #[serde(default)]
    self_dns_name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    tailscale_ips: Vec<String>,
    #[serde(default)]
    network_name: String,
    #[serde(default)]
    magic_dns_suffix: String,
    #[serde(default)]
    peers_online: i32,
    #[serde(default)]
    peers_total: i32,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    peers: Vec<TailscalePeerStatus>,
    #[serde(default)]
    active_exit_node_id: String,
    #[serde(default)]
    active_exit_node_name: String,
    #[serde(default)]
    can_share_files: bool,
    #[serde(default)]
    waiting_file_count: i32,
    #[serde(default)]
    unread_file_count: i32,
    #[serde(default)]
    control_available: bool,
    #[serde(default)]
    updated_at: String,
}

fn is_false(v: &bool) -> bool {
    !*v
}
fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}
fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

fn first_tailscale_error(candidates: &[&str]) -> String {
    for c in candidates {
        let trimmed = c.trim();
        if trimmed.is_empty() {
            continue;
        }
        let low = trimmed.to_ascii_lowercase();
        if low.contains("tailscale") || low.contains("tsnet") {
            return trimmed.to_string();
        }
    }
    String::new()
}

fn read_tailscale_live_snapshot(
    path: &std::path::Path,
    expected_pid: u32,
    expected_token: &str,
) -> Option<TailscaleLiveSnapshot> {
    use subtle::ConstantTimeEq;
    let raw = std::fs::read(path).ok()?;
    if raw.is_empty() {
        return None;
    }
    let snap: TailscaleLiveSnapshot = serde_json::from_slice(&raw).ok()?;
    let exp_tok = expected_token.trim();
    let snap_tok = snap.instance_token.trim();
    if !exp_tok.is_empty()
        && (snap_tok.len() != exp_tok.len()
            || !bool::from(snap_tok.as_bytes().ct_eq(exp_tok.as_bytes())))
    {
        return None;
    }
    if expected_pid > 0 && snap.pid > 0 && snap.pid != expected_pid {
        return None;
    }
    Some(snap)
}

static CORE_CONTROL_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

fn shared_core_control_client() -> Result<&'static reqwest::Client, ApiError> {
    if let Some(c) = CORE_CONTROL_CLIENT.get() {
        return Ok(c);
    }
    let built = reqwest::Client::builder()
        .no_proxy()
        .build()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(CORE_CONTROL_CLIENT.get_or_init(|| built))
}

impl ApiServer {
    pub fn tailscale_status_path(&self) -> PathBuf {
        let mut base = self.runtime_dir();
        if base.as_os_str().is_empty() {
            base = self.data_dir();
        }
        if base.as_os_str().is_empty() {
            base = std::env::temp_dir();
        }
        base.join("tailscale-status.json")
    }

    pub fn tailscale_state_dir(&self) -> PathBuf {
        let mut base = self.data_dir();
        if base.as_os_str().is_empty() {
            base = std::env::temp_dir();
        }
        base.join("tailscale-state")
    }

    pub fn tailscale_state_exists(&self) -> bool {
        std::fs::read_dir(self.tailscale_state_dir())
            .map(|mut rd| rd.next().is_some())
            .unwrap_or(false)
    }

    pub fn tailscale_config(&self, include_secret: bool) -> Result<TailscaleConfig, String> {
        let mut cfg = self
            .store
            .get_setting::<TailscaleConfig>(TAILSCALE_SETTING_KEY)
            .map_err(|e| e.to_string())?
            .unwrap_or_else(TailscaleConfig::default_config);
        cfg.normalize();
        cfg.auth_key.clear();
        cfg.clear_auth_key = false;
        if let Ok(Some(raw)) = self.store.get_secret(TAILSCALE_AUTH_KEY_SEC) {
            if !raw.is_empty() {
                cfg.has_auth_key = true;
                if include_secret {
                    cfg.auth_key = String::from_utf8_lossy(&raw).into_owned();
                }
            } else {
                cfg.has_auth_key = false;
            }
        } else {
            cfg.has_auth_key = false;
        }
        Ok(cfg)
    }

    pub fn tailscale_runtime_status(
        &self,
        cfg: &TailscaleConfig,
        state_init: bool,
    ) -> TailscaleRuntimeStatus {
        let mut out = TailscaleRuntimeStatus {
            state: "disabled".into(),
            hostname: cfg.hostname.trim().to_string(),
            source: "none".into(),
            ..Default::default()
        };
        if !cfg.enabled {
            return out;
        }
        let orch = self.ensure_orchestrator();
        let orch_st = orch.status();
        let (log_auth_url, log_err, log_updated_at) = orch.tailscale_log_telemetry();

        if !orch_st.running {
            out.state = "stopped".into();
            let err_msg = first_tailscale_error(&[&log_err, &orch_st.last_error]);
            if !err_msg.is_empty() {
                out.state = "error".into();
                out.last_error = err_msg;
                out.source = "log".into();
                if let Some(ts) = log_updated_at {
                    out.updated_at = ts.to_rfc3339();
                }
            }
            return out;
        }

        let status_path = self.tailscale_status_path();
        if let Some(snap) = read_tailscale_live_snapshot(
            &status_path,
            orch_st.singbox_pid,
            &orch.tailscale_status_token(),
        ) {
            out.source = "live".into();
            out.backend_state = snap.backend_state.trim().to_string();
            out.online = snap.online;
            out.expired = snap.expired;
            out.network_name = snap.network_name.trim().to_string();
            out.magic_dns_suffix = snap.magic_dns_suffix.trim().to_string();
            out.peers_online = snap.peers_online;
            out.peers_total = snap.peers_total;
            out.active_exit_node_id = snap.active_exit_node_id.trim().to_string();
            out.active_exit_node_name = snap.active_exit_node_name.trim().to_string();
            out.can_share_files = snap.can_share_files;
            out.waiting_file_count = snap.waiting_file_count;
            out.unread_file_count = snap.unread_file_count;
            out.control_available = snap.control_available;
            for mut p in snap.peers {
                p.hostname = p.hostname.trim().to_string();
                p.dns_name = p.dns_name.trim().trim_end_matches('.').to_string();
                p.os = p.os.trim().to_string();
                if p.ipv4.is_empty() || p.ipv6.is_empty() {
                    for raw_ip in &p.tailscale_ips {
                        let clean = raw_ip.trim();
                        if clean.is_empty() {
                            continue;
                        }
                        if clean.contains(':') {
                            if p.ipv6.is_empty() {
                                p.ipv6 = clean.to_string();
                            }
                        } else if p.ipv4.is_empty() {
                            p.ipv4 = clean.to_string();
                        }
                    }
                }
                if p.hostname.is_empty() && !p.dns_name.is_empty() {
                    if let Some((first, _)) = p.dns_name.split_once('.') {
                        p.hostname = first.to_string();
                    } else {
                        p.hostname = p.dns_name.clone();
                    }
                }
                out.peers.push(p);
            }
            out.updated_at = snap.updated_at.trim().to_string();
            if !snap.self_hostname.is_empty() {
                out.hostname = snap.self_hostname;
            }
            out.dns_name = snap.self_dns_name.trim().trim_end_matches('.').to_string();
            out.auth_url = snap.auth_url.trim().to_string();
            if out.auth_url.is_empty() && !log_auth_url.is_empty() {
                out.auth_url = log_auth_url;
            }
            for ip in snap.tailscale_ips {
                let clean = ip.trim().to_string();
                if clean.is_empty() {
                    continue;
                }
                if clean.contains(':') {
                    if out.ipv6.is_empty() {
                        out.ipv6 = clean.clone();
                    }
                } else if out.ipv4.is_empty() {
                    out.ipv4 = clean.clone();
                }
                out.tailscale_ips.push(clean);
            }

            match out.backend_state.as_str() {
                "Running" => {
                    if !out.tailscale_ips.is_empty() || out.online {
                        out.state = "connected".into();
                        out.auth_url.clear();
                    } else {
                        out.state = "connecting".into();
                    }
                }
                "NeedsLogin" | "NeedsMachineAuth" => {
                    out.state = "needs_auth".into();
                }
                "Stopped" => {
                    out.state = "stopped".into();
                }
                _ => {
                    if !out.auth_url.is_empty() {
                        out.state = "needs_auth".into();
                    } else {
                        out.state = "connecting".into();
                    }
                }
            }
            if out.state != "connected" && !log_err.is_empty() {
                out.last_error = log_err;
                if out.state != "needs_auth" {
                    out.state = "error".into();
                }
            }
            return out;
        }

        out.source = "log".into();
        if let Some(ts) = log_updated_at {
            out.updated_at = ts.to_rfc3339();
        }
        if !log_auth_url.is_empty() {
            out.state = "needs_auth".into();
            out.backend_state = "NeedsLogin".into();
            out.auth_url = log_auth_url;
            return out;
        }
        if !log_err.is_empty() {
            out.state = "error".into();
            out.last_error = log_err;
            return out;
        }
        if state_init {
            out.state = "connected".into();
            out.backend_state = "Running".into();
            out.online = true;
            return out;
        }
        out.state = "connecting".into();
        out.backend_state = "Starting".into();
        out
    }

    async fn core_control_request(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<reqwest::Body>,
        content_type: Option<&str>,
        timeout: Duration,
    ) -> Result<reqwest::Response, ApiError> {
        let (addr, token) = self.ensure_orchestrator().core_control_endpoint();
        if addr.is_empty() || token.is_empty() {
            return Err(ApiError::new(
                StatusCode::NOT_IMPLEMENTED,
                "当前运行的 sing-box 核心不支持本地 Tailscale 实时控制接口（请使用 PrismRay 内置包装核）",
            ));
        }
        let client = shared_core_control_client()?;
        let mut req = client
            .request(method, format!("http://{addr}{path}"))
            .timeout(timeout)
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        if let Some(ct) = content_type {
            if !ct.is_empty() {
                req = req.header(header::CONTENT_TYPE, ct);
            }
        }
        if let Some(b) = body {
            req = req.body(b);
        }
        req.send().await.map_err(|_| {
            ApiError::new(
                StatusCode::NOT_IMPLEMENTED,
                "无法连接本地 Tailscale 控制接口（外部上游 sing-box 不支持此操作）",
            )
        })
    }
}

pub async fn handle_get_tailscale(
    State(s): State<Arc<ApiServer>>,
) -> Result<Json<Value>, ApiError> {
    let ts_cap = s.runtime_capabilities().tailscale;
    let cfg = s.tailscale_config(false).map_err(ApiError::internal)?;
    let state_init = s.tailscale_state_exists();
    let status = s.tailscale_runtime_status(&cfg, state_init);
    let system_ts = tokio::task::spawn_blocking(detect_system_tailscale)
        .await
        .unwrap_or_default();
    Ok(Json(json!({
        "config": cfg,
        "state_initialized": state_init,
        "status": status,
        "system_tailscale": system_ts,
        "supported": ts_cap.supported,
        "unsupported_reason": ts_cap.reason,
    })))
}

pub async fn handle_put_tailscale(
    State(s): State<Arc<ApiServer>>,
    Json(mut req): Json<TailscaleConfig>,
) -> Result<Json<Value>, ApiError> {
    let ts_cap = s.runtime_capabilities().tailscale;
    if req.enabled && !ts_cap.supported {
        let reason = if ts_cap.reason.is_empty() {
            "当前 sing-box 核心不支持 Tailscale 模块".to_string()
        } else {
            ts_cap.reason
        };
        return Err(ApiError::bad_request(reason));
    }
    req.validate().map_err(ApiError::bad_request)?;

    if !req.detour_id.is_empty() {
        let mut valid = s.store.get_node(&req.detour_id).is_some();
        if !valid {
            if let Ok(groups) = s.store.list_groups() {
                for g in groups {
                    if g.id == req.detour_id {
                        if canonical_group_strategy(&g.strategy) == "loadbalance" {
                            return Err(ApiError::bad_request(
                                "Tailscale 前置中转不支持负载均衡分组，请选择单节点或故障切换/测速/手动分组",
                            ));
                        }
                        valid = true;
                        break;
                    }
                }
            }
        }
        if !valid {
            return Err(ApiError::bad_request(
                "指定的 Tailscale 前置中转节点或策略组不存在",
            ));
        }
    }

    let _op = s.op_mu.lock().await;
    let mut prev_cfg = s
        .tailscale_config(true)
        .unwrap_or_else(|_| TailscaleConfig::default_config());
    let prev_auth_key = Zeroizing::new(std::mem::take(&mut prev_cfg.auth_key));
    let new_auth_key = Zeroizing::new(std::mem::take(&mut req.auth_key));
    if req.clear_auth_key {
        let _ = s.store.delete_setting(TAILSCALE_AUTH_KEY_SEC);
    } else if !new_auth_key.is_empty() {
        s.store
            .put_secret(TAILSCALE_AUTH_KEY_SEC, new_auth_key.as_bytes())
            .map_err(|e| ApiError::internal(e.to_string()))?;
    }
    let mut to_save = req.clone();
    to_save.auth_key.clear();
    to_save.has_auth_key = false;
    to_save.clear_auth_key = false;
    s.store
        .put_setting(TAILSCALE_SETTING_KEY, &to_save)
        .map_err(|e| ApiError::internal(e.to_string()))?;

    if req.enabled {
        let _ = ensure_private_dir(&s.tailscale_state_dir());
    }

    let running = s.ensure_orchestrator().status().running;
    let mut apply_err: Option<ApiError> = None;
    if running {
        let rs = s.runtime_state();
        if let Err(err) = s
            .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
            .await
        {
            let mut rollback = prev_cfg.clone();
            rollback.auth_key.clear();
            rollback.has_auth_key = false;
            rollback.clear_auth_key = false;
            let _ = s.store.put_setting(TAILSCALE_SETTING_KEY, &rollback);
            if !prev_auth_key.is_empty() {
                let _ = s
                    .store
                    .put_secret(TAILSCALE_AUTH_KEY_SEC, prev_auth_key.as_bytes());
            } else {
                let _ = s.store.delete_setting(TAILSCALE_AUTH_KEY_SEC);
            }
            apply_err = Some(err);
        } else if prev_cfg.enabled != req.enabled {
            s.resync_transparent_firewall_on_routing_change().await;
        }
    }
    drop(_op);

    if let Some(err) = apply_err {
        return Err(err);
    }
    let saved = s
        .tailscale_config(false)
        .unwrap_or_else(|_| TailscaleConfig::default_config());
    let state_init = s.tailscale_state_exists();
    let status = s.tailscale_runtime_status(&saved, state_init);
    Ok(Json(json!({
        "config": saved,
        "state_initialized": state_init,
        "status": status,
    })))
}

pub async fn handle_tailscale_reset_state(
    State(s): State<Arc<ApiServer>>,
) -> Result<Json<Value>, ApiError> {
    let dir = s.tailscale_state_dir();
    let _op = s.op_mu.lock().await;
    let orch = s.ensure_orchestrator();
    let running = orch.status().running;
    if running {
        s.stop_core_and_cleanup_routes(true)
            .await
            .map_err(ApiError::internal)?;
    }
    if std::fs::remove_dir_all(&dir).is_err() && cfg!(any(target_os = "linux", target_os = "macos"))
    {
        if let Some(sudo_pass) = s.effective_sudo_password() {
            if dir.is_absolute()
                && dir.file_name().and_then(|n| n.to_str()) == Some("tailscale-state")
            {
                let mut buf = Zeroizing::new(Vec::with_capacity(sudo_pass.len() + 1));
                buf.extend_from_slice(&sudo_pass);
                buf.push(b'\n');
                if let Some(sudo_bin) = crate::tun::find_admin_tool("sudo") {
                    if let Ok(mut child) = Command::new(&sudo_bin)
                        .args(["-S", "-k", "-p", "", "rm", "-rf", "--"])
                        .arg(&dir)
                        .stdin(std::process::Stdio::piped())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .kill_on_drop(true)
                        .spawn()
                    {
                        if let Some(mut stdin) = child.stdin.take() {
                            let _ = stdin.write_all(&buf).await;
                            let _ = stdin.shutdown().await;
                        }
                        let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
                    }
                }
            }
        }
    }
    if dir.exists() {
        return Err(ApiError::internal(
            "failed to remove tailscale state directory: directory still exists",
        ));
    }
    if running {
        if let Ok(ts_cfg) = s.tailscale_config(false) {
            if ts_cfg.enabled {
                let _ = ensure_private_dir(&dir);
            }
        }
        let rs = s.runtime_state();
        let st = s
            .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
            .await?;
        s.enable_wanted_system_proxy(&st);
    }
    drop(_op);
    let cfg = s
        .tailscale_config(false)
        .unwrap_or_else(|_| TailscaleConfig::default_config());
    let state_init = s.tailscale_state_exists();
    let status = s.tailscale_runtime_status(&cfg, state_init);
    Ok(Json(json!({
        "reset": true,
        "state_initialized": state_init,
        "status": status,
    })))
}

#[derive(Deserialize)]
pub struct TailscaleExitNodeReq {
    #[serde(default)]
    stable_id: String,
    #[serde(default)]
    exit_node: String,
}

pub async fn handle_tailscale_exit_node(
    State(s): State<Arc<ApiServer>>,
    Json(req): Json<TailscaleExitNodeReq>,
) -> Result<Json<Value>, ApiError> {
    let stable_id = req.stable_id.trim().to_string();
    let exit_node_val = req.exit_node.trim().to_string();
    let payload = serde_json::to_vec(&json!({"stable_id": stable_id})).unwrap_or_default();

    let _op = s.op_mu.lock().await;
    let prev_cfg = s
        .tailscale_config(false)
        .unwrap_or_else(|_| TailscaleConfig::default_config());
    let prev_exit = prev_cfg.exit_node.trim().to_string();
    let mut cfg = prev_cfg.clone();
    if !exit_node_val.is_empty() {
        cfg.exit_node = exit_node_val;
    } else if stable_id.is_empty() {
        cfg.exit_node.clear();
    }
    // Validate BEFORE sending a live control request so invalid values cannot mutate runtime state.
    cfg.validate().map_err(ApiError::bad_request)?;

    let mut hot_switched = false;
    if let Ok(resp) = s
        .core_control_request(
            reqwest::Method::POST,
            "/tailscale/exit-node",
            Some(reqwest::Body::from(payload)),
            Some("application/json"),
            Duration::from_secs(12),
        )
        .await
    {
        let status = resp.status();
        let raw = resp.text().await.unwrap_or_default();
        if status.is_success() {
            hot_switched = true;
        } else if status != reqwest::StatusCode::NOT_IMPLEMENTED
            && status != reqwest::StatusCode::SERVICE_UNAVAILABLE
        {
            return Err(ApiError::new(
                StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY),
                raw.trim().to_string(),
            ));
        }
    }

    let next_exit = cfg.exit_node.trim().to_string();
    let mut to_save = cfg.clone();
    to_save.auth_key.clear();
    to_save.has_auth_key = false;
    to_save.clear_auth_key = false;
    s.store
        .put_setting(TAILSCALE_SETTING_KEY, &to_save)
        .map_err(|e| ApiError::internal(e.to_string()))?;

    let route_all_topology_changed =
        cfg.exit_node_route_all && (prev_exit.is_empty() != next_exit.is_empty());
    if (!hot_switched || route_all_topology_changed)
        && s.ensure_orchestrator().status().running
        && cfg.enabled
    {
        let rs = s.runtime_state();
        if let Err(err) = s
            .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
            .await
        {
            let mut rollback = prev_cfg;
            rollback.auth_key.clear();
            rollback.has_auth_key = false;
            rollback.clear_auth_key = false;
            let _ = s.store.put_setting(TAILSCALE_SETTING_KEY, &rollback);
            return Err(err);
        }
        if route_all_topology_changed {
            hot_switched = false;
        }
    }
    drop(_op);

    let saved = s
        .tailscale_config(false)
        .unwrap_or_else(|_| TailscaleConfig::default_config());
    let state_init = s.tailscale_state_exists();
    let status = s.tailscale_runtime_status(&saved, state_init);
    Ok(Json(json!({
        "ok": true,
        "hot_switched": hot_switched,
        "config": saved,
        "status": status,
    })))
}

pub async fn handle_tailscale_ping(
    State(s): State<Arc<ApiServer>>,
    body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    let resp = s
        .core_control_request(
            reqwest::Method::POST,
            "/tailscale/ping",
            Some(reqwest::Body::from(body)),
            Some("application/json"),
            Duration::from_secs(12),
        )
        .await?;
    let code = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::OK);
    let raw = resp.bytes().await.unwrap_or_default();
    let mut out = Response::new(Body::from(raw));
    *out.status_mut() = code;
    out.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Ok(out)
}

pub async fn handle_tailscale_logout(
    State(s): State<Arc<ApiServer>>,
) -> Result<Json<Value>, ApiError> {
    let resp = s
        .core_control_request(
            reqwest::Method::POST,
            "/tailscale/logout",
            None,
            None,
            Duration::from_secs(20),
        )
        .await?;
    let status = resp.status();
    let raw = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(ApiError::new(
            StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY),
            raw.trim().to_string(),
        ));
    }
    let cfg = s
        .tailscale_config(false)
        .unwrap_or_else(|_| TailscaleConfig::default_config());
    let state_init = s.tailscale_state_exists();
    Ok(Json(json!({
        "logged_out": true,
        "status": s.tailscale_runtime_status(&cfg, state_init),
    })))
}

pub async fn handle_taildrop_inbox(
    State(s): State<Arc<ApiServer>>,
) -> Result<Json<Value>, ApiError> {
    let resp = match s
        .core_control_request(
            reqwest::Method::GET,
            "/tailscale/taildrop/inbox",
            None,
            None,
            Duration::from_secs(8),
        )
        .await
    {
        Ok(r) if r.status().is_success() => r,
        _ => {
            return Ok(Json(json!({
                "available": false,
                "can_share_files": false,
                "files": [],
                "receiving": 0,
            })));
        }
    };
    let mut payload: serde_json::Map<String, Value> = resp
        .json()
        .await
        .map_err(|e| ApiError::bad_gateway(e.to_string()))?;
    payload.insert("available".into(), json!(true));
    Ok(Json(Value::Object(payload)))
}

pub async fn handle_taildrop_send(
    State(s): State<Arc<ApiServer>>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ApiError> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_string());
    let stream = body.into_data_stream().map_err(std::io::Error::other);
    let resp = s
        .core_control_request(
            reqwest::Method::POST,
            "/tailscale/taildrop/send",
            Some(reqwest::Body::wrap_stream(stream)),
            ct.as_deref(),
            Duration::from_secs(600),
        )
        .await?;
    let code = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::OK);
    let raw = resp.bytes().await.unwrap_or_default();
    let mut out = Response::new(Body::from(raw));
    *out.status_mut() = code;
    out.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Ok(out)
}

pub async fn handle_taildrop_file(
    State(s): State<Arc<ApiServer>>,
    method: Method,
    Path(name): Path<String>,
) -> Result<Response, ApiError> {
    let name = name.trim().to_string();
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.chars().any(|c| c.is_control())
    {
        return Err(ApiError::bad_request("invalid file name"));
    }
    // RFC 3986 path-segment percent encoding (encode spaces as %20, not '+').
    let mut encoded = String::with_capacity(name.len());
    for b in name.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            encoded.push(*b as char);
        } else {
            encoded.push_str(&format!("%{b:02X}"));
        }
    }
    let ctrl_path = format!("/tailscale/taildrop/file/{encoded}");
    let req_method = if method == Method::DELETE {
        reqwest::Method::DELETE
    } else {
        reqwest::Method::GET
    };
    let resp = s
        .core_control_request(req_method, &ctrl_path, None, None, Duration::from_secs(300))
        .await?;
    let status = resp.status();
    if method == Method::DELETE {
        if status.is_success() {
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
        let raw = resp.text().await.unwrap_or_default();
        return Err(ApiError::new(
            StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY),
            raw.trim().to_string(),
        ));
    }
    if !status.is_success() {
        let raw = resp.text().await.unwrap_or_default();
        return Err(ApiError::new(
            StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY),
            raw.trim().to_string(),
        ));
    }
    let cl = resp
        .headers()
        .get(reqwest::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let stream = resp.bytes_stream().map_err(std::io::Error::other);
    let mut out = Response::new(Body::from_stream(stream));
    *out.status_mut() = StatusCode::OK;
    out.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    out.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    let ascii_safe: String = name
        .chars()
        .filter(|c| c.is_ascii() && !matches!(c, '"' | '\\' | ';' | '\r' | '\n'))
        .collect();
    let fallback_name = if ascii_safe.is_empty() {
        "download".to_string()
    } else {
        ascii_safe
    };
    let disp = format!("attachment; filename=\"{fallback_name}\"; filename*=UTF-8''{encoded}");
    if let Ok(v) = HeaderValue::from_str(&disp) {
        out.headers_mut().insert(header::CONTENT_DISPOSITION, v);
    }
    if let Some(v) = cl.and_then(|v| HeaderValue::from_str(&v).ok()) {
        out.headers_mut().insert(header::CONTENT_LENGTH, v);
    }
    Ok(out)
}
