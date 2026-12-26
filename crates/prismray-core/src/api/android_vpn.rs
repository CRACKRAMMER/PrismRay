// SPDX-License-Identifier: MPL-2.0

use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;

use axum::extract::{Query, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::androiddns;
use crate::androidvpn::{AndroidVpnConfig, AndroidVpnManager, TunBridge, TunEngine};
use crate::fileutil::write_private;

use super::tailscale::TAILSCALE_SETTING_KEY;
use super::telemetry::TrafficRates;
use super::{ApiError, ApiServer};

struct SingBoxAndroidTunEngine {
    server: Weak<ApiServer>,
    rt: tokio::runtime::Handle,
}

// Ownership transfers from the bridge only after a successful ACK. If the
// handoff fails or is cancelled, clear the borrowed FD without closing it.
struct PendingTun<'a> {
    server: &'a ApiServer,
    fd: i32,
    attached: bool,
}

impl Drop for PendingTun<'_> {
    fn drop(&mut self) {
        if !self.attached {
            let mut g = self.server.android_vpn_mu.lock().unwrap();
            if g.tun_fd == self.fd {
                g.tun_active = false;
                g.tun_fd = -1;
                g.tun_mtu = 0;
            }
        }
    }
}

impl TunEngine for SingBoxAndroidTunEngine {
    fn start(&self, tun_fd: i32, _mixed_port: i32, mtu: i32) -> Result<(), String> {
        let Some(server) = self.server.upgrade() else {
            return Err("server dropped".into());
        };
        let rt = self.rt.clone();
        rt.block_on(async move { server.attach_android_native_tun(tun_fd, mtu).await })
    }

    fn stop(&self) {
        if let Some(server) = self.server.upgrade() {
            server.release_android_native_tun();
        }
    }
}

#[cfg(unix)]
fn close_fd(fd: i32) {
    if fd >= 3 {
        unsafe {
            libc::close(fd);
        }
    }
}

#[cfg(not(unix))]
fn close_fd(_fd: i32) {}

impl ApiServer {
    pub fn ensure_android_vpn(&self) -> Arc<AndroidVpnManager> {
        let mut g = self.android_vpn_mu.lock().unwrap();
        if let Some(ref m) = g.manager {
            return Arc::clone(m);
        }
        let m = Arc::new(AndroidVpnManager::new());
        g.manager = Some(Arc::clone(&m));
        m
    }

    pub fn ensure_android_tun(self: &Arc<Self>) -> Arc<TunBridge> {
        let mut g = self.android_vpn_mu.lock().unwrap();
        if let Some(ref b) = g.tun_bridge {
            return Arc::clone(b);
        }
        let engine = Arc::new(SingBoxAndroidTunEngine {
            server: Arc::downgrade(self),
            rt: tokio::runtime::Handle::current(),
        });
        let b = Arc::new(TunBridge::new(engine));
        g.tun_bridge = Some(Arc::clone(&b));
        b
    }

    pub fn active_android_native_tun(&self) -> (bool, i32, i32, u64) {
        let g = self.android_vpn_mu.lock().unwrap();
        if !g.tun_active || g.tun_fd < 3 {
            return (false, -1, 0, g.tun_generation);
        }
        (true, g.tun_fd, g.tun_mtu, g.tun_generation)
    }

    pub fn release_android_native_tun(&self) {
        let fd = {
            let mut g = self.android_vpn_mu.lock().unwrap();
            let fd = if g.tun_active && g.tun_fd >= 3 {
                g.tun_fd
            } else {
                -1
            };
            g.tun_active = false;
            g.tun_fd = -1;
            g.tun_mtu = 0;
            g.tun_generation = g.tun_generation.wrapping_add(1);
            fd
        };
        if fd >= 3 {
            close_fd(fd);
        }
    }

    pub(super) fn stop_android_tun_bridge(&self) {
        // Callers hold op_mu. Reject queued handoffs before closing the
        // listener. bridge.stop() may re-enter release_android_native_tun().
        let (manager, bridge) = {
            let mut g = self.android_vpn_mu.lock().unwrap();
            (g.manager.clone(), g.tun_bridge.take())
        };
        if let Some(manager) = manager {
            manager.stop();
        }
        if let Some(bridge) = bridge {
            bridge.stop();
        }
        if self.active_android_native_tun().0 {
            self.release_android_native_tun();
        }
    }

    pub async fn attach_android_native_tun(&self, tun_fd: i32, mtu: i32) -> Result<(), String> {
        // ProxyVpnService waits 16 seconds for the acknowledgement. Include
        // lock contention in the 15-second handoff budget.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        let _op = tokio::time::timeout_at(deadline, self.op_mu.lock())
            .await
            .map_err(|_| "timeout waiting to attach android native tun".to_string())?;
        if !self.ensure_android_vpn().status().active {
            return Err("android vpn stopped before native tun attach".into());
        }
        let prev_fd = {
            let mut g = self.android_vpn_mu.lock().unwrap();
            let prev = if g.tun_active && g.tun_fd >= 3 && g.tun_fd != tun_fd {
                g.tun_fd
            } else {
                -1
            };
            g.tun_active = true;
            g.tun_fd = tun_fd;
            g.tun_mtu = mtu;
            g.tun_generation = g.tun_generation.wrapping_add(1);
            prev
        };
        if prev_fd >= 3 {
            close_fd(prev_fd);
        }
        let mut handoff = PendingTun {
            server: self,
            fd: tun_fd,
            attached: false,
        };
        let rs = self.runtime_state();
        let res = tokio::time::timeout_at(
            deadline,
            self.reconcile_runtime(&rs.active_node_id, &rs.active_group_id, false),
        )
        .await
        .map_err(|_| "reconcile timeout attaching android native tun".to_string())
        .and_then(|result| result.map(|_| ()).map_err(|err| err.message));
        handoff.attached = res.is_ok();
        res
    }

    pub fn android_socket_dir(&self) -> PathBuf {
        let mut candidates = Vec::new();
        let rd = self.runtime_dir();
        if !rd.as_os_str().is_empty() && rd != Path::new(".") {
            candidates.push(rd);
        }
        let dd = self.data_dir();
        if !dd.as_os_str().is_empty() && dd != Path::new(".") {
            candidates.push(dd);
        }
        candidates.push(std::env::temp_dir());
        for dir in candidates {
            if let Ok(abs) = std::path::absolute(&dir) {
                return abs;
            }
        }
        std::env::temp_dir()
    }

    pub fn android_netif_path(&self) -> String {
        self.android_socket_dir()
            .join("android-netif.json")
            .to_string_lossy()
            .into_owned()
    }
}

fn extract_sorted_string_field(rec: &serde_json::Map<String, Value>, key: &str) -> Vec<String> {
    let Some(Value::Array(arr)) = rec.get(key) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        if let Some(s) = item.as_str() {
            let clean = s.trim();
            if !clean.is_empty() && !out.iter().any(|x| x == clean) {
                out.push(clean.to_string());
            }
        }
    }
    out.sort();
    out
}

#[derive(Serialize)]
struct CanonicalAndroidIface {
    name: String,
    #[serde(rename = "type")]
    iface_type: String,
    is_default: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    addresses: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    gateways: Vec<String>,
}

fn canonical_android_interfaces_fingerprint(interfaces: &[Value]) -> String {
    let mut items = Vec::new();
    for item in interfaces {
        let Some(rec) = item.as_object() else {
            continue;
        };
        let name = rec
            .get("name")
            .and_then(|v| v.as_str())
            .map(|s| s.trim())
            .unwrap_or("");
        if name.is_empty() || name.starts_with("tun") {
            continue;
        }
        let iface_type = rec
            .get("type")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let is_default = rec
            .get("is_default")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        items.push(CanonicalAndroidIface {
            name: name.to_string(),
            iface_type,
            is_default,
            addresses: extract_sorted_string_field(rec, "addresses"),
            gateways: extract_sorted_string_field(rec, "gateways"),
        });
    }
    if items.is_empty() {
        return String::new();
    }
    items.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.iface_type.cmp(&b.iface_type))
            .then_with(|| b.is_default.cmp(&a.is_default))
    });
    serde_json::to_string(&items).unwrap_or_default()
}

#[derive(Deserialize)]
pub struct AndroidVpnDnsReq {
    #[serde(default)]
    servers: Vec<String>,
    #[serde(default)]
    interfaces: Option<Value>,
}

pub async fn handle_android_vpn_dns(
    State(s): State<Arc<ApiServer>>,
    Json(req): Json<AndroidVpnDnsReq>,
) -> Json<Value> {
    let updated = androiddns::set_system_servers(&req.servers);
    let mut network_changed = false;
    if let Some(Value::Array(parsed)) = req.interfaces {
        if !parsed.is_empty() {
            if let Ok(raw_snap) = serde_json::to_vec(&json!({"interfaces": parsed})) {
                let _ = write_private(std::path::Path::new(&s.android_netif_path()), &raw_snap);
            }
            let fp = canonical_android_interfaces_fingerprint(&parsed);
            if !fp.is_empty() {
                let st = s.ensure_orchestrator().status();
                let orch_running_android = st.running && st.android_mode;
                {
                    let mut g = s.android_vpn_mu.lock().unwrap();
                    if g.netif_fingerprint.is_empty() {
                        g.netif_fingerprint = fp;
                        if orch_running_android {
                            network_changed = true;
                        }
                    } else if g.netif_fingerprint != fp {
                        g.netif_fingerprint = fp;
                        network_changed = true;
                    }
                }
                if network_changed {
                    s.ensure_orchestrator().notify_android_network_changed();
                    let snap = s.outage_snapshot();
                    if snap.tripped || snap.outage_active {
                        s.reset_outage_backoff_for_network_change();
                        let s_bg = Arc::clone(&s);
                        tokio::spawn(async move {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(20),
                                s_bg.try_evaluate_outage_once(),
                            )
                            .await;
                        });
                    }
                }
            }
        }
    }
    Json(json!({
        "system_servers": updated,
        "active_servers": androiddns::active_servers(),
        "network_changed": network_changed,
    }))
}

pub async fn handle_android_vpn_status(State(s): State<Arc<ApiServer>>) -> Json<Value> {
    let mut vpn_status = s.ensure_android_vpn().status();
    let tun_bridge = s.ensure_android_tun();
    let st = s.ensure_orchestrator().status();
    let mut bypass_lan = true;
    let mut allow_lan_broadcast = false;
    let mut ipv6_enabled = false;
    let mut tailscale_enabled = false;
    let mut tailscale_subnets: Vec<String> = Vec::new();
    if let Ok(ts_cfg) = s.tailscale_config(false) {
        if ts_cfg.enabled {
            tailscale_enabled = true;
            tailscale_subnets = ts_cfg.effective_subnets();
        }
    }
    if let Ok(profile) = s.routing_profile() {
        bypass_lan = profile.bypass_lan;
        allow_lan_broadcast = profile.bypass_lan && profile.allow_lan_broadcast;
        ipv6_enabled = profile.ipv6_enabled();
        if (vpn_status.per_app_mode.is_empty() || vpn_status.per_app_mode == "all")
            && !profile.per_app_mode.is_empty()
        {
            vpn_status.per_app_mode = profile.per_app_mode;
        }
        if vpn_status.per_app_packages.is_empty() && !profile.per_app_packages.is_empty() {
            vpn_status.per_app_packages = profile.per_app_packages;
        }
    }
    let mut mixed_port = st.mixed_port;
    if mixed_port <= 0 {
        mixed_port = vpn_status.mixed_port;
    }
    if mixed_port <= 0 {
        if let Some(cfg) = s.config_snapshot() {
            mixed_port = cfg.sing_box.mixed_port as i32;
        }
    }
    let tun_engine = if !st.app_packages.is_empty() || !tun_bridge.socket_path().is_empty() {
        "singbox"
    } else {
        "hev"
    };
    let rs = s.runtime_state();
    Json(json!({
        "active": vpn_status.active,
        "running": st.running,
        "protect_path": vpn_status.protect_path,
        "owner_path": vpn_status.owner_path,
        "tun_socket_path": tun_bridge.socket_path(),
        "tun_engine": tun_engine,
        "tun_active": tun_bridge.active(),
        "tun_fd": vpn_status.tun_fd,
        "mixed_port": mixed_port,
        "per_app_mode": vpn_status.per_app_mode,
        "per_app_packages": vpn_status.per_app_packages,
        "bypass_lan": bypass_lan,
        "allow_lan_broadcast": allow_lan_broadcast,
        "ipv6_enabled": ipv6_enabled,
        "tailscale_enabled": tailscale_enabled,
        "tailscale_subnets": tailscale_subnets,
        "active_node_id": rs.active_node_id,
        "active_group_id": rs.active_group_id,
        "updated_at": vpn_status.updated_at,
    }))
}

#[derive(Deserialize, Default)]
pub struct AndroidTelemetryQuery {
    #[serde(default)]
    include_traffic: String,
}

pub async fn handle_android_vpn_telemetry(
    State(s): State<Arc<ApiServer>>,
    Query(q): Query<AndroidTelemetryQuery>,
) -> Json<Value> {
    let include_traffic = q.include_traffic == "1" || q.include_traffic == "true";
    let orch = s.ensure_orchestrator();
    let st = orch.status();
    let rs = s.runtime_state();
    let mut active_node_id = rs.active_node_id;
    let mut active_group_id = rs.active_group_id;
    if active_node_id.is_empty() && active_group_id.is_empty() {
        active_node_id = st.active_node_id.clone();
        active_group_id = st.active_group_id.clone();
    }

    let ui_locked = s.auth().map(|a| a.ui_locked()).unwrap_or(false);
    let mut active_label = String::new();
    if ui_locked {
        if st.running {
            active_label = "PrismRay VPN".into();
        }
    } else if !active_group_id.is_empty() {
        let mut group_name = String::new();
        let mut selected_node_id = String::new();
        if let Ok(groups) = s.store.list_groups() {
            for g in groups {
                if g.id == active_group_id {
                    group_name = g.name.trim().to_string();
                    selected_node_id = g.selected_node_id.trim().to_string();
                    break;
                }
            }
        }
        let mut resolved_name = String::new();
        if st.running {
            let leaf_tag = orch
                .resolve_live_group_selection(&format!("group-{active_group_id}"))
                .await;
            if let Some(rest) = leaf_tag.strip_prefix("node-") {
                let leaf_id = rest.split("--via-").next().unwrap_or(rest);
                if let Some(n) = s.store.get_node(leaf_id) {
                    resolved_name = n.display_name().trim().to_string();
                }
            }
        }
        if resolved_name.is_empty() && !selected_node_id.is_empty() {
            if let Some(n) = s.store.get_node(&selected_node_id) {
                resolved_name = n.display_name().trim().to_string();
            }
        }
        if !group_name.is_empty() && !resolved_name.is_empty() && resolved_name != group_name {
            active_label = format!("{group_name} → {resolved_name}");
        } else if !group_name.is_empty() {
            active_label = group_name;
        } else if !resolved_name.is_empty() {
            active_label = resolved_name;
        }
    } else if !active_node_id.is_empty() {
        if let Some(n) = s.store.get_node(&active_node_id) {
            active_label = n.display_name().trim().to_string();
        }
    }

    let mut upload_total = 0i64;
    let mut download_total = 0i64;
    let mut split_rates = TrafficRates::default();
    let mut has_split_rates = false;
    if include_traffic && st.running {
        if let Some((rates, up_tot, down_tot)) = s
            .ensure_connections_hub()
            .telemetry_rates(st.singbox_pid)
            .await
        {
            split_rates = rates;
            upload_total = up_tot;
            download_total = down_tot;
            has_split_rates = true;
        } else {
            let tb = s.ensure_android_tun();
            if tb.active() {
                let (u, d) = tb.traffic_totals();
                upload_total = u;
                download_total = d;
            }
        }
    } else if !st.running {
        let mut g = s.android_traffic_mu.lock().unwrap();
        g.tracker.reset();
        g.pid = 0;
    }

    let is_reconciling = s.reconciling.load(std::sync::atomic::Ordering::SeqCst) > 0;
    Json(json!({
        "running": st.running || is_reconciling,
        "reconciling": is_reconciling,
        "singbox_pid": st.singbox_pid,
        "active_label": active_label,
        "upload_total": upload_total,
        "download_total": download_total,
        "has_split_rates": has_split_rates,
        "up_rate": split_rates.up,
        "down_rate": split_rates.down,
        "proxy_up_rate": split_rates.proxy_up,
        "proxy_down_rate": split_rates.proxy_down,
        "direct_up_rate": split_rates.direct_up,
        "direct_down_rate": split_rates.direct_down,
    }))
}

fn sanitize_android_socket_path(
    sock_dir: &Path,
    raw: &str,
    default_name: &str,
) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(sock_dir.join(default_name).to_string_lossy().into_owned());
    }
    if trimmed.contains('\0') {
        return Err("socket path contains null byte".into());
    }
    let abs_dir =
        std::path::absolute(sock_dir).map_err(|e| format!("invalid android socket dir: {e}"))?;
    let p = Path::new(trimmed);
    let cand = if p.is_absolute() {
        p.to_path_buf()
    } else {
        abs_dir.join(p)
    };
    let abs_cand =
        std::path::absolute(&cand).map_err(|e| format!("invalid android socket path: {e}"))?;
    let mut clean_base = PathBuf::new();
    for c in abs_dir.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                clean_base.pop();
            }
            other => clean_base.push(other.as_os_str()),
        }
    }
    let mut clean_cand = PathBuf::new();
    for c in abs_cand.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                clean_cand.pop();
            }
            other => clean_cand.push(other.as_os_str()),
        }
    }
    let Ok(rel) = clean_cand.strip_prefix(&clean_base) else {
        return Err(format!(
            "android socket path must stay inside {}",
            clean_base.display()
        ));
    };
    if rel.as_os_str().is_empty() {
        return Err("android socket path must name a file".into());
    }
    let mut walk = clean_base.clone();
    for comp in rel.components() {
        walk.push(comp.as_os_str());
        if let Ok(meta) = std::fs::symlink_metadata(&walk) {
            if meta.file_type().is_symlink() {
                return Err("android socket path must not traverse symlinks".into());
            }
        }
    }
    Ok(clean_cand.to_string_lossy().into_owned())
}

pub async fn handle_android_vpn_start(
    State(s): State<Arc<ApiServer>>,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    let mut cfg: AndroidVpnConfig = if body.is_empty() {
        AndroidVpnConfig::default()
    } else {
        serde_json::from_slice(&body).map_err(|e| ApiError::bad_request(e.to_string()))?
    };
    let sock_dir = s.android_socket_dir();
    cfg.protect_path = sanitize_android_socket_path(&sock_dir, &cfg.protect_path, "protect.sock")
        .map_err(ApiError::bad_request)?;
    cfg.owner_path = sanitize_android_socket_path(&sock_dir, &cfg.owner_path, "owner.sock")
        .map_err(ApiError::bad_request)?;

    let _op = s.op_mu.lock().await;
    // Release any previous native TUN FD before reconciling so sing-box doesn't inherit a closed/stale FD.
    s.ensure_android_tun().stop();
    s.release_android_native_tun();
    if !cfg.per_app_mode.is_empty() || !cfg.per_app_packages.is_empty() {
        if let Ok(mut profile) = s.routing_profile() {
            if !cfg.per_app_mode.is_empty() {
                profile.per_app_mode = cfg.per_app_mode.clone();
            }
            if !cfg.per_app_packages.is_empty() {
                profile.per_app_packages = cfg.per_app_packages.clone();
            }
            let _ = s.save_routing_profile(profile);
        }
    }
    s.set_android_socket_paths(&cfg.protect_path, &cfg.owner_path);
    let mut node_id = cfg.active_node_id.trim().to_string();
    let mut group_id = cfg.active_group_id.trim().to_string();
    if node_id.is_empty() && group_id.is_empty() {
        let rs = s.runtime_state();
        node_id = rs.active_node_id;
        group_id = rs.active_group_id;
    }

    let runtime_status = s.reconcile_runtime(&node_id, &group_id, false).await?;
    cfg.mixed_port = runtime_status.mixed_port;
    let hev_available = cfg.hev_available.unwrap_or(true);
    let vpn_status = s
        .ensure_android_vpn()
        .start(cfg)
        .map_err(ApiError::bad_request)?;

    const ANDROID_TUN_MTU: i32 = 8500;
    let mut tun_engine = "hev";
    let mut tun_sock_path = String::new();
    if !hev_available || !runtime_status.app_packages.is_empty() {
        tun_engine = "singbox";
        let path_str = sock_dir.join("tun.sock").to_string_lossy().into_owned();
        if let Err(e) =
            s.ensure_android_tun()
                .listen(&path_str, runtime_status.mixed_port, ANDROID_TUN_MTU)
        {
            s.ensure_android_vpn().stop();
            s.set_android_socket_paths("", "");
            return Err(ApiError::internal(e));
        }
        tun_sock_path = path_str;
    } else {
        s.ensure_android_tun().stop();
    }

    let mut bypass_lan = true;
    let mut allow_lan_broadcast = false;
    let mut ipv6_enabled = false;
    let mut tailscale_enabled = false;
    let mut tailscale_subnets: Vec<String> = Vec::new();
    if let Ok(ts_cfg) = s.tailscale_config(false) {
        if ts_cfg.enabled {
            tailscale_enabled = true;
            tailscale_subnets = ts_cfg.effective_subnets();
        }
    }
    if let Ok(cur_profile) = s.routing_profile() {
        bypass_lan = cur_profile.bypass_lan;
        allow_lan_broadcast = cur_profile.bypass_lan && cur_profile.allow_lan_broadcast;
        ipv6_enabled = cur_profile.ipv6_enabled();
    }

    Ok(Json(json!({
        "active": vpn_status.active,
        "protect_path": vpn_status.protect_path,
        "owner_path": vpn_status.owner_path,
        "tun_socket_path": tun_sock_path,
        "tun_engine": tun_engine,
        "mtu": ANDROID_TUN_MTU,
        "tun_fd": vpn_status.tun_fd,
        "mixed_port": vpn_status.mixed_port,
        "per_app_mode": vpn_status.per_app_mode,
        "per_app_packages": vpn_status.per_app_packages,
        "bypass_lan": bypass_lan,
        "allow_lan_broadcast": allow_lan_broadcast,
        "ipv6_enabled": ipv6_enabled,
        "tailscale_enabled": tailscale_enabled,
        "tailscale_subnets": tailscale_subnets,
        "updated_at": vpn_status.updated_at,
    })))
}

pub async fn handle_android_vpn_stop(
    State(s): State<Arc<ApiServer>>,
) -> Result<Json<Value>, ApiError> {
    let _op = s.op_mu.lock().await;
    s.persist_want_running(false);
    s.set_android_socket_paths("", "");
    {
        let mut g = s.android_vpn_mu.lock().unwrap();
        g.netif_fingerprint.clear();
    }
    s.stop_android_tun_bridge();
    s.stop_core_and_cleanup_routes(true)
        .await
        .map_err(ApiError::internal)?;
    let vpn_status = s.ensure_android_vpn().status();
    Ok(Json(serde_json::to_value(vpn_status).unwrap_or_default()))
}

#[derive(Deserialize)]
pub struct AndroidVpnErrorReq {
    #[serde(default)]
    message: String,
}

pub async fn handle_android_vpn_error(
    State(s): State<Arc<ApiServer>>,
    Json(req): Json<AndroidVpnErrorReq>,
) -> Json<Value> {
    let msg = req.message.trim();
    if !msg.is_empty() {
        s.ensure_orchestrator()
            .append_log("android-vpn", "error", msg);
    }
    Json(json!({"recorded": !msg.is_empty()}))
}

impl ApiServer {
    fn build_android_tailscale_tile_payload(&self) -> Result<Value, String> {
        let cfg = self.tailscale_config(false)?;
        let state_init = self.tailscale_state_exists();
        let rt_status = self.tailscale_runtime_status(&cfg, state_init);
        let vpn_active = self.ensure_android_vpn().status().active
            && self.ensure_orchestrator().status().running;
        let allow_lan_broadcast = self
            .routing_profile()
            .map(|p| p.bypass_lan && p.allow_lan_broadcast)
            .unwrap_or(false);
        let ui_locked = self.auth().map(|a| a.ui_locked()).unwrap_or(false);
        let mut payload = serde_json::Map::new();
        payload.insert("enabled".into(), json!(cfg.enabled));
        payload.insert("state".into(), json!(rt_status.state));
        payload.insert("configured".into(), json!(cfg.has_auth_key || state_init));
        payload.insert("vpn_active".into(), json!(vpn_active));
        payload.insert("allow_lan_broadcast".into(), json!(allow_lan_broadcast));
        if !ui_locked {
            payload.insert("hostname".into(), json!(rt_status.hostname.trim()));
            payload.insert("ipv4".into(), json!(rt_status.ipv4.trim()));
        }
        Ok(Value::Object(payload))
    }
}

pub async fn handle_android_tailscale_status(
    State(s): State<Arc<ApiServer>>,
) -> Result<Json<Value>, ApiError> {
    let payload = s
        .build_android_tailscale_tile_payload()
        .map_err(ApiError::internal)?;
    Ok(Json(payload))
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct AndroidTailscaleToggleReq {
    enabled: bool,
}

pub async fn handle_android_tailscale_toggle(
    State(s): State<Arc<ApiServer>>,
    Json(req): Json<AndroidTailscaleToggleReq>,
) -> Result<Json<Value>, ApiError> {
    let _op = s.op_mu.lock().await;
    let mut cfg = s.tailscale_config(false).map_err(ApiError::internal)?;
    let prev = cfg.clone();
    cfg.enabled = req.enabled;
    cfg.auth_key.clear();
    cfg.clear_auth_key = false;
    s.store
        .put_setting(TAILSCALE_SETTING_KEY, &cfg)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    if s.ensure_orchestrator().status().running {
        let rs = s.runtime_state();
        if let Err(err) = s
            .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
            .await
        {
            let _ = s.store.put_setting(TAILSCALE_SETTING_KEY, &prev);
            return Err(err);
        }
    }
    drop(_op);
    let payload = s
        .build_android_tailscale_tile_payload()
        .map_err(ApiError::internal)?;
    Ok(Json(payload))
}
