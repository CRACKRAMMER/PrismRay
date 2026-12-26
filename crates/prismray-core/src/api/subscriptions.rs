// SPDX-License-Identifier: MPL-2.0

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::Json;
use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::{watch, Semaphore};
use url::Url;

use crate::config::models::Node;
use crate::config::parser::{
    parse_subscription_resilient, parse_userinfo_header, SubscriptionTrafficMeta,
};
use crate::singbox::compiler::InterfaceDirectSubnet;
use crate::singbox::system_mesh::{
    detect_system_tailscale, detect_system_zerotier, detect_tun_exclude_interfaces,
    SystemTailscaleInfo, SystemZeroTierInfo,
};
use crate::storage::{StorageError, SubscriptionRecord};

use super::ssrf::{read_response_limited, ssrf_safe_get};
use super::tailscale::TAILSCALE_SETTING_KEY;
use super::tools::{inspect_network_interfaces, resolve_effective_multi_nic_routing};
use super::{new_random_id, ApiError, ApiServer};

#[derive(Debug, Clone, Default)]
pub struct SubRetryState {
    pub failures: u32,
    pub next_retry_at: Option<Instant>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SubscriptionDiff {
    pub added: usize,
    pub removed: usize,
    pub renamed: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub filtered_out: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_names: Vec<String>,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize)]
pub struct SubscriptionRefreshResponse {
    #[serde(flatten)]
    pub subscription: SubscriptionRecord,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<SubscriptionDiff>,
}

pub fn node_content_fingerprint(n: &Node) -> String {
    let parts = [
        n.protocol.as_str().trim().to_ascii_lowercase(),
        n.address.trim().to_ascii_lowercase(),
        n.port.to_string(),
        n.uuid.trim().to_string(),
        n.password.trim().to_string(),
        n.method.trim().to_ascii_lowercase(),
        n.security.trim().to_ascii_lowercase(),
        n.sni.trim().to_ascii_lowercase(),
        n.host.trim().to_ascii_lowercase(),
        n.path.trim().to_string(),
        n.network.trim().to_ascii_lowercase(),
        n.public_key.trim().to_string(),
        n.short_id.trim().to_string(),
        n.private_key.trim().to_string(),
        n.service_name.trim().to_string(),
    ];
    let joined = parts.join("\x00");
    let sum = Sha256::digest(joined.as_bytes());
    hex::encode(&sum[..6])
}

pub fn assign_deterministic_subscription_node_ids(sub_id: &str, nodes: &mut [Node]) {
    let mut seen_count: HashMap<String, usize> = HashMap::with_capacity(nodes.len());
    for n in nodes {
        n.sub_id = sub_id.to_string();
        if !n.id.trim().is_empty() {
            continue;
        }
        let fp = node_content_fingerprint(n);
        let cnt = seen_count.entry(fp.clone()).or_insert(0);
        *cnt += 1;
        if *cnt == 1 {
            n.id = format!("{sub_id}-{fp}");
        } else {
            n.id = format!("{sub_id}-{fp}-{cnt}");
        }
    }
}

pub(crate) fn validate_subscription_regex(pattern: &str) -> Result<(), String> {
    let p = pattern.trim();
    if p.is_empty() {
        return Ok(());
    }
    if p.len() > 256 {
        return Err("regex pattern too long (max 256 chars)".into());
    }
    Regex::new(p)
        .map(|_| ())
        .map_err(|e| format!("invalid regex {p:?}: {e}"))
}

fn filter_subscription_nodes(
    nodes: Vec<Node>,
    include_pattern: &str,
    exclude_pattern: &str,
) -> Result<(Vec<Node>, usize), String> {
    let inc_re = if !include_pattern.trim().is_empty() {
        Some(
            Regex::new(include_pattern.trim())
                .map_err(|e| format!("invalid include_regex: {e}"))?,
        )
    } else {
        None
    };
    let exc_re = if !exclude_pattern.trim().is_empty() {
        Some(
            Regex::new(exclude_pattern.trim())
                .map_err(|e| format!("invalid exclude_regex: {e}"))?,
        )
    } else {
        None
    };
    if inc_re.is_none() && exc_re.is_none() {
        return Ok((nodes, 0));
    }
    let mut kept = Vec::with_capacity(nodes.len());
    let mut filtered = 0usize;
    for n in nodes {
        if let Some(ref re) = inc_re {
            if !re.is_match(&n.name) {
                filtered += 1;
                continue;
            }
        }
        if let Some(ref re) = exc_re {
            if re.is_match(&n.name) {
                filtered += 1;
                continue;
            }
        }
        kept.push(n);
    }
    Ok((kept, filtered))
}

fn compute_subscription_diff(
    prev_nodes: &[Node],
    next_nodes: &[Node],
    filtered_out: usize,
) -> SubscriptionDiff {
    let mut diff = SubscriptionDiff {
        filtered_out,
        ..Default::default()
    };
    let prev_by_id: HashMap<&str, &Node> = prev_nodes
        .iter()
        .filter(|n| !n.id.is_empty())
        .map(|n| (n.id.as_str(), n))
        .collect();
    let next_by_id: HashMap<&str, &Node> = next_nodes
        .iter()
        .filter(|n| !n.id.is_empty())
        .map(|n| (n.id.as_str(), n))
        .collect();

    const MAX_NAMES: usize = 20;
    for (id, next) in &next_by_id {
        match prev_by_id.get(id) {
            None => {
                diff.added += 1;
                if diff.added_names.len() < MAX_NAMES && !next.name.trim().is_empty() {
                    diff.added_names.push(next.name.clone());
                }
            }
            Some(prev) => {
                if prev.name != next.name {
                    diff.renamed += 1;
                }
            }
        }
    }
    for (id, prev) in &prev_by_id {
        if !next_by_id.contains_key(id) {
            diff.removed += 1;
            if diff.removed_names.len() < MAX_NAMES && !prev.name.trim().is_empty() {
                diff.removed_names.push(prev.name.clone());
            }
        }
    }
    diff
}

pub fn build_host_net_topology_fingerprint(
    effective_default: &str,
    secondary: &[InterfaceDirectSubnet],
    sys_ts: Option<&SystemTailscaleInfo>,
    sys_zt: Option<&SystemZeroTierInfo>,
    exclude_ifaces: Option<&[String]>,
) -> String {
    serde_json::to_string(&json!({
        "d": effective_default,
        "s": secondary,
        "ts": sys_ts,
        "zt": sys_zt,
        "ex": exclude_ifaces,
    }))
    .unwrap_or_default()
}

impl ApiServer {
    fn record_subscription_refresh_result(&self, sub_id: &str, ok: bool) {
        let mut g = self.sub_backoff_mu.lock().unwrap();
        if ok {
            g.remove(sub_id);
            return;
        }
        let st = g.entry(sub_id.to_string()).or_default();
        st.failures += 1;
        let delay = match st.failures {
            1 => Duration::from_secs(5 * 60),
            2 => Duration::from_secs(15 * 60),
            3 => Duration::from_secs(60 * 60),
            _ => Duration::from_secs(6 * 60 * 60),
        };
        st.next_retry_at = Some(Instant::now() + delay);
    }

    fn should_skip_subscription_auto_update(&self, sub_id: &str) -> bool {
        let g = self.sub_backoff_mu.lock().unwrap();
        if let Some(st) = g.get(sub_id) {
            if let Some(next_at) = st.next_retry_at {
                if Instant::now() < next_at {
                    return true;
                }
            }
        }
        false
    }

    pub async fn refresh_subscription_with_diff(
        &self,
        v: &mut SubscriptionRecord,
        reconcile_now: bool,
    ) -> Result<SubscriptionDiff, String> {
        if v.url.trim().is_empty() {
            return Err("subscription url is required".into());
        }
        if v.id.trim().is_empty() {
            v.id = new_random_id("sub-");
        }
        let allow_lan = self.allow_lan_subscription_fetch();
        let (client, via_proxy) = self.subscription_http_client(Duration::from_secs(20))?;
        let resp = ssrf_safe_get(&client, &v.url, via_proxy, allow_lan).await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("HTTP {}", status.as_u16()));
        }
        let header_info = resp
            .headers()
            .get("subscription-userinfo")
            .and_then(|h| h.to_str().ok())
            .unwrap_or("")
            .to_string();
        let mut meta = parse_userinfo_header(&header_info);
        let bytes = read_response_limited(resp, 4 << 20).await?;
        let body = String::from_utf8_lossy(&bytes);
        let res = parse_subscription_resilient(&body)?;
        if res.nodes.is_empty() {
            if let Some(first_skip) = res.skipped.first() {
                return Err(format!(
                    "subscription produced 0 valid nodes ({})",
                    first_skip.reason
                ));
            }
            return Err("subscription produced 0 valid nodes".into());
        }
        let total_parsed = res.nodes.len();
        let (mut filtered_nodes, filtered_out) =
            filter_subscription_nodes(res.nodes, &v.include_regex, &v.exclude_regex)?;
        if filtered_nodes.is_empty() {
            return Err(format!(
                "all {total_parsed} nodes were filtered out by include/exclude regex"
            ));
        }

        if res.meta.total_bytes > 0
            || res.meta.upload_bytes > 0
            || res.meta.download_bytes > 0
            || res.meta.expire_unix > 0
        {
            if meta.total_bytes == 0 {
                meta.total_bytes = res.meta.total_bytes;
            }
            if meta.upload_bytes == 0 {
                meta.upload_bytes = res.meta.upload_bytes;
            }
            if meta.download_bytes == 0 {
                meta.download_bytes = res.meta.download_bytes;
            }
            if meta.expire_unix == 0 {
                meta.expire_unix = res.meta.expire_unix;
            }
        }

        assign_deterministic_subscription_node_ids(&v.id, &mut filtered_nodes);

        let diff = {
            let _sync_guard = self.sub_sync_mu.lock().await;
            let prev_nodes = self.store.list_nodes_by_subscription(&v.id);
            let prev_groups = self.store.list_groups().ok();
            let prev_listeners = self.store.list_listeners();
            let prev_ts = self.tailscale_config(false).ok();

            let prev_by_id: HashMap<String, Node> = prev_nodes
                .iter()
                .map(|n| (n.id.clone(), n.clone()))
                .collect();
            let mut prev_by_fp: HashMap<String, Vec<Node>> = HashMap::new();
            for pn in &prev_nodes {
                let fp = node_content_fingerprint(pn);
                prev_by_fp.entry(fp).or_default().push(pn.clone());
            }

            let mut migrated_id_map: HashMap<String, String> = HashMap::new();
            for n in &mut filtered_nodes {
                if prev_by_id.contains_key(&n.id) {
                    continue;
                }
                let fp = node_content_fingerprint(n);
                if let Some(cands) = prev_by_fp.get_mut(&fp) {
                    if !cands.is_empty() {
                        let prev = cands.remove(0);
                        if prev.id != n.id {
                            migrated_id_map.insert(prev.id.clone(), n.id.clone());
                        }
                        if n.user_alias.is_empty() {
                            n.user_alias = prev.user_alias;
                        }
                        if !n.favorite {
                            n.favorite = prev.favorite;
                        }
                        if n.detour_id.is_empty() {
                            n.detour_id = prev.detour_id;
                        }
                        if n.engine_pref.is_empty() {
                            n.engine_pref = prev.engine_pref;
                        }
                        if n.group.is_empty() {
                            n.group = prev.group;
                        }
                        if n.tags.is_empty() && !prev.tags.is_empty() {
                            n.tags = prev.tags;
                        }
                        if n.latency == 0 {
                            n.latency = prev.latency;
                        }
                        if n.ping_ms == 0 {
                            n.ping_ms = prev.ping_ms;
                        }
                        if n.down_speed_mbps == 0.0 {
                            n.down_speed_mbps = prev.down_speed_mbps;
                        }
                        if n.up_speed_mbps == 0.0 {
                            n.up_speed_mbps = prev.up_speed_mbps;
                        }
                    }
                }
            }
            if !migrated_id_map.is_empty() {
                for n in &mut filtered_nodes {
                    if let Some(next_detour) = migrated_id_map.get(&n.detour_id) {
                        n.detour_id = next_detour.clone();
                    }
                }
            }

            let diff = compute_subscription_diff(&prev_nodes, &filtered_nodes, filtered_out);
            self.store
                .sync_subscription_nodes(&v.id, &filtered_nodes)
                .map_err(|e| e.to_string())?;

            if !migrated_id_map.is_empty() {
                if let Some(groups) = prev_groups {
                    for mut g in groups {
                        let mut changed = false;
                        if let Some(next_sel) = migrated_id_map.get(&g.selected_node_id) {
                            g.selected_node_id = next_sel.clone();
                            changed = true;
                        }
                        if let Some(next_det) = migrated_id_map.get(&g.detour_id) {
                            g.detour_id = next_det.clone();
                            changed = true;
                        }
                        for nid in &mut g.node_ids {
                            if let Some(next_id) = migrated_id_map.get(nid) {
                                *nid = next_id.clone();
                                changed = true;
                            }
                        }
                        if changed {
                            let _ = self.store.save_group(g);
                        }
                    }
                }
                for mut l in prev_listeners {
                    let mut changed = false;
                    for nid in &mut l.node_ids {
                        if let Some(next_id) = migrated_id_map.get(nid) {
                            *nid = next_id.clone();
                            changed = true;
                        }
                    }
                    if changed {
                        let _ = self.store.update_listener(&l);
                    }
                }
                for mut other in self.store.list_nodes() {
                    if let Some(next_det) = migrated_id_map.get(&other.detour_id) {
                        other.detour_id = next_det.clone();
                        let _ = self.store.update_node(&other);
                    }
                }
                if let Some(mut ts_cfg) = prev_ts {
                    if let Some(next_det) = migrated_id_map.get(&ts_cfg.detour_id) {
                        ts_cfg.detour_id = next_det.clone();
                        ts_cfg.auth_key.clear();
                        ts_cfg.has_auth_key = false;
                        ts_cfg.clear_auth_key = false;
                        let _ = self.store.put_setting(TAILSCALE_SETTING_KEY, &ts_cfg);
                    }
                }
                let rs = self.runtime_state();
                if let Some(next_active) = migrated_id_map.get(&rs.active_node_id) {
                    self.persist_runtime_selection(
                        next_active,
                        &rs.active_group_id,
                        rs.tun_enabled,
                    );
                }
            }
            diff
        };
        self.record_subscription_refresh_result(&v.id, true);

        v.upload_bytes = meta.upload_bytes;
        v.download_bytes = meta.download_bytes;
        v.total_bytes = meta.total_bytes;
        v.expire_unix = meta.expire_unix;
        v.imported_count = filtered_nodes.len() as i32;
        v.skipped_count = (res.skipped.len() + filtered_out) as i32;
        v.warnings = res.warnings;
        if filtered_out > 0 {
            v.warnings
                .push(format!("Regex filter excluded {filtered_out} node(s)"));
        }
        v.last_updated_at = Utc::now().to_rfc3339();
        self.store.save_subscription(v).map_err(|e| e.to_string())?;

        if reconcile_now && self.ensure_orchestrator().status().running {
            let _op = self.op_mu.lock().await;
            let rs = self.runtime_state();
            let _ = self
                .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
                .await;
        }
        Ok(diff)
    }

    fn take_multi_nic_check_snapshot(&self) -> Option<(String, String)> {
        let is_openwrt = self.is_openwrt_router_mode();
        let mut sm = self.state_mu.write().unwrap();
        let mut check_interval = if is_openwrt {
            Duration::from_secs(120)
        } else {
            Duration::from_secs(30)
        };
        if sm.started_at.elapsed() < Duration::from_secs(90) {
            check_interval = Duration::from_secs(12);
        }
        if let Some(last) = sm.last_multi_nic_check {
            if last.elapsed() < check_interval {
                return None;
            }
        }
        sm.last_multi_nic_check = Some(Instant::now());
        Some((
            sm.active_pinned_nic.clone(),
            sm.active_net_topology_fp.clone(),
        ))
    }

    pub async fn maintain_multi_nic_failover(&self) {
        if self.is_android_power_mode() || !cfg!(any(target_os = "linux", target_os = "macos")) {
            return;
        }
        let st = self.ensure_orchestrator().status();
        if !st.running {
            return;
        }
        let Some((pinned, prev_fp)) = self.take_multi_nic_check_snapshot() else {
            return;
        };

        let (ifaces, primary_default, phys_count) =
            tokio::task::spawn_blocking(inspect_network_interfaces)
                .await
                .unwrap_or_default();
        let configured = self
            .config_snapshot()
            .map(|c| c.sing_box.default_interface.trim().to_string())
            .unwrap_or_default();
        let resolved =
            resolve_effective_multi_nic_routing(&configured, &ifaces, &primary_default, phys_count);

        let routing = self.routing_profile().unwrap_or_default();
        let built_in_ts = self
            .tailscale_config(false)
            .map(|c| c.enabled)
            .unwrap_or(false);
        let want_ts = !built_in_ts && routing.bypass_system_tailscale_enabled();
        let want_excl = st.tun_enabled && cfg!(target_os = "linux");
        let (sys_ts, sys_zt, exclude_ifaces) = tokio::task::spawn_blocking(move || {
            let ts = want_ts.then(detect_system_tailscale);
            let zt = Some(detect_system_zerotier());
            let excl = want_excl.then(detect_tun_exclude_interfaces);
            (ts, zt, excl)
        })
        .await
        .unwrap_or((None, None, None));
        let next_fp = build_host_net_topology_fingerprint(
            &resolved.effective_default,
            &resolved.secondary_subnets,
            sys_ts.as_ref(),
            sys_zt.as_ref(),
            exclude_ifaces.as_deref(),
        );
        let nic_changed = resolved.effective_default != pinned;
        let topo_changed = !prev_fp.is_empty() && next_fp != prev_fp;
        if !nic_changed && !topo_changed {
            return;
        }
        let Ok(_op) = self.op_mu.try_lock() else {
            return;
        };
        let mut reconciled = false;
        if self.ensure_orchestrator().status().running {
            let rs = self.runtime_state();
            if nic_changed {
                self.ensure_orchestrator().append_log(
                    "system",
                    "warn",
                    &format!(
                        "检测到主出站网卡拓扑变化 ({:?} -> {:?})，正在自动热重载切换出口网卡",
                        pinned, resolved.effective_default
                    ),
                );
            } else {
                self.ensure_orchestrator().append_log(
                    "system",
                    "info",
                    "检测到宿主机网卡 / Tailscale / ZeroTier 拓扑更新，正在自动同步路由配置",
                );
            }
            let _ = self
                .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
                .await;
            reconciled = true;
        }
        // Release op_mu before calling try_evaluate_outage_once(), which may acquire op_mu
        // during outage recovery and would otherwise self-deadlock until the 20s timeout.
        drop(_op);
        if reconciled && nic_changed {
            let snap = self.outage_snapshot();
            if snap.tripped || snap.outage_active {
                self.reset_outage_backoff_for_network_change();
                let _ =
                    tokio::time::timeout(Duration::from_secs(20), self.try_evaluate_outage_once())
                        .await;
            }
        }
    }

    pub async fn run_maintenance(self: Arc<Self>, mut stop_rx: watch::Receiver<bool>) {
        let tick_interval = if self.is_android_power_mode() {
            Duration::from_secs(60)
        } else if self.is_openwrt_router_mode() {
            Duration::from_secs(30)
        } else {
            Duration::from_secs(15)
        };
        let mut ticker = tokio::time::interval(tick_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await; // skip immediate first tick

        let mut last_sub_scan: Option<Instant> = None;
        loop {
            tokio::select! {
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        return;
                    }
                }
                _ = ticker.tick() => {
                    let cycle_this = Arc::clone(&self);
                    let run_sub_scan = last_sub_scan.is_none_or(|ts| ts.elapsed() >= Duration::from_secs(60));
                    if run_sub_scan {
                        last_sub_scan = Some(Instant::now());
                    }
                    let cycle = async move {
                        // Fail-Open belt-and-suspenders guard
                        if cycle_this.reconciling.load(std::sync::atomic::Ordering::SeqCst) == 0
                            && !cycle_this.ensure_orchestrator().status().running
                        {
                            if let Ok(_op) = cycle_this.op_mu.try_lock() {
                                if cycle_this.reconciling.load(std::sync::atomic::Ordering::SeqCst) == 0
                                    && !cycle_this.ensure_orchestrator().status().running
                                {
                                    cycle_this.stop_router_tproxy_if_active().await;
                                }
                            }
                        }
                        if cycle_this.is_vault_locked() {
                            return;
                        }
                        if run_sub_scan {
                            if let Ok(mut subs) = cycle_this.store.list_subscriptions() {
                                let now_utc = Utc::now();
                                for sub in &mut subs {
                                    if sub.auto_update_hours <= 0
                                        || cycle_this.should_skip_subscription_auto_update(&sub.id)
                                    {
                                        continue;
                                    }
                                    let due = if sub.last_updated_at.is_empty() {
                                        true
                                    } else {
                                        match chrono::DateTime::parse_from_rfc3339(&sub.last_updated_at) {
                                            Ok(ts) => {
                                                now_utc
                                                    .signed_duration_since(ts.with_timezone(&Utc))
                                                    .num_seconds()
                                                    >= (sub.auto_update_hours as i64) * 3600
                                            }
                                            Err(_) => true,
                                        }
                                    };
                                    if due {
                                        let ok = cycle_this.refresh_subscription_with_diff(sub, true).await.is_ok();
                                        cycle_this.record_subscription_refresh_result(&sub.id, ok);
                                    }
                                }
                            }
                        }
                        cycle_this.maintain_rule_sets().await;
                        cycle_this.maintain_multi_nic_failover().await;
                        cycle_this.maintain_proxy_node_bypass_ips().await;
                        cycle_this
                            .ensure_connections_hub()
                            .sample_background_for_ledger()
                            .await;
                        cycle_this.ensure_traffic_ledger().maybe_flush();
                        cycle_this.maintain_kill_switch().await;
                        cycle_this.maintain_health().await;
                        cycle_this.maintain_core_updates().await;
                    };
                    tokio::select! {
                        _ = stop_rx.changed() => {
                            if *stop_rx.borrow() {
                                return;
                            }
                        }
                        _ = cycle => {}
                    }
                }
            }
        }
    }
}

pub async fn handle_get_subscriptions(
    State(s): State<Arc<ApiServer>>,
) -> Result<Json<Vec<SubscriptionRecord>>, ApiError> {
    let list = s
        .store
        .list_subscriptions()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(list))
}

#[derive(Deserialize)]
pub struct CreateSubscriptionReq {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    include_regex: String,
    #[serde(default)]
    exclude_regex: String,
    #[serde(default)]
    auto_update_hours: i32,
    #[serde(default)]
    interval_minutes: i32,
}

pub async fn handle_post_subscriptions(
    State(s): State<Arc<ApiServer>>,
    Json(req): Json<CreateSubscriptionReq>,
) -> Result<Json<Vec<SubscriptionRecord>>, ApiError> {
    let parsed = Url::parse(req.url.trim())
        .map_err(|_| ApiError::bad_request("需要名称与有效的 HTTP(S) 订阅地址"))?;
    if req.name.trim().is_empty() || (parsed.scheme() != "http" && parsed.scheme() != "https") {
        return Err(ApiError::bad_request("需要名称与有效的 HTTP(S) 订阅地址"));
    }
    validate_subscription_regex(&req.include_regex).map_err(ApiError::bad_request)?;
    validate_subscription_regex(&req.exclude_regex).map_err(ApiError::bad_request)?;

    let mut hours = req.auto_update_hours;
    if hours <= 0 && req.interval_minutes > 0 {
        if req.interval_minutes < 5 {
            return Err(ApiError::bad_request("自动更新间隔不能小于 5 分钟"));
        }
        hours = (req.interval_minutes / 60).max(1);
    }
    if hours < 0 {
        return Err(ApiError::bad_request(
            "auto_update_hours cannot be negative",
        ));
    }

    let mut id = req.id.trim().to_string();
    if id.is_empty() {
        id = new_random_id("sub-");
    } else if matches!(id.as_str(), "node" | "sub") || id.starts_with("node-") {
        return Err(ApiError::bad_request(
            "invalid subscription id: reserved prefix",
        ));
    }
    let sub = SubscriptionRecord {
        id,
        name: req.name.trim().to_string(),
        url: parsed.to_string(),
        include_regex: req.include_regex.trim().to_string(),
        exclude_regex: req.exclude_regex.trim().to_string(),
        auto_update_hours: hours,
        warnings: Vec::new(),
        ..Default::default()
    };
    s.store
        .save_subscription(&sub)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let list = s
        .store
        .list_subscriptions()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(list))
}

#[derive(Deserialize)]
pub struct UpdateSubscriptionReq {
    #[serde(default)]
    name: String,
    #[serde(default)]
    url: String,
    include_regex: Option<String>,
    exclude_regex: Option<String>,
    auto_update_hours: Option<i32>,
}

pub async fn handle_put_subscription(
    State(s): State<Arc<ApiServer>>,
    Path(id): Path<String>,
    Json(req): Json<UpdateSubscriptionReq>,
) -> Result<Json<SubscriptionRecord>, ApiError> {
    let id = id.trim();
    if id.is_empty() {
        return Err(ApiError::bad_request("subscription id required"));
    }
    let Some(mut existing) = s
        .store
        .get_subscription(id)
        .map_err(|e| ApiError::internal(e.to_string()))?
    else {
        return Err(ApiError::not_found("subscription not found"));
    };
    if !req.name.trim().is_empty() {
        existing.name = req.name.trim().to_string();
    }
    if !req.url.trim().is_empty() {
        let parsed = Url::parse(req.url.trim())
            .map_err(|_| ApiError::bad_request("需要有效的 HTTP(S) 订阅地址"))?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err(ApiError::bad_request("需要有效的 HTTP(S) 订阅地址"));
        }
        existing.url = parsed.to_string();
    }
    if let Some(inc) = req.include_regex {
        validate_subscription_regex(&inc).map_err(ApiError::bad_request)?;
        existing.include_regex = inc.trim().to_string();
    }
    if let Some(exc) = req.exclude_regex {
        validate_subscription_regex(&exc).map_err(ApiError::bad_request)?;
        existing.exclude_regex = exc.trim().to_string();
    }
    if let Some(h) = req.auto_update_hours {
        if h < 0 {
            return Err(ApiError::bad_request(
                "auto_update_hours cannot be negative",
            ));
        }
        existing.auto_update_hours = h;
    }
    s.store
        .save_subscription(&existing)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(existing))
}

pub async fn handle_delete_subscription(
    State(s): State<Arc<ApiServer>>,
    Path(id): Path<String>,
) -> Result<Json<Vec<SubscriptionRecord>>, ApiError> {
    let id = id.trim();
    if id.is_empty() {
        return Err(ApiError::bad_request("subscription id required"));
    }
    let _op = s.op_mu.lock().await;
    let deleted_node_ids: Vec<String> = s
        .store
        .list_nodes_by_subscription(id)
        .into_iter()
        .map(|n| n.id)
        .collect();
    match s.store.delete_subscription_with_nodes(id) {
        Ok(()) => {}
        Err(StorageError::NotFound) => return Err(ApiError::not_found("subscription not found")),
        Err(StorageError::Locked) => {
            return Err(ApiError::new(
                axum::http::StatusCode::LOCKED,
                "storage is locked",
            ))
        }
        Err(e) => return Err(ApiError::internal(e.to_string())),
    }
    if !deleted_node_ids.is_empty() {
        s.clear_detour_references_batch(&deleted_node_ids);
        let rs = s.runtime_state();
        if !rs.active_node_id.is_empty() && deleted_node_ids.iter().any(|d| d == &rs.active_node_id)
        {
            s.persist_runtime_selection("", &rs.active_group_id, rs.tun_enabled);
        }
        if s.ensure_orchestrator().status().running {
            let rs = s.runtime_state();
            if s.store.count_nodes().unwrap_or(0) == 0 {
                let _ = s.stop_core_and_cleanup_routes(true).await;
                s.persist_want_running(false);
            } else {
                let _ = s
                    .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
                    .await;
            }
        }
    }
    let list = s
        .store
        .list_subscriptions()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(list))
}

pub async fn handle_refresh_subscription(
    State(s): State<Arc<ApiServer>>,
    Path(id): Path<String>,
) -> Result<Json<SubscriptionRefreshResponse>, ApiError> {
    let id = id.trim();
    let Some(mut sub) = s
        .store
        .get_subscription(id)
        .map_err(|e| ApiError::internal(e.to_string()))?
    else {
        return Err(ApiError::not_found("subscription not found"));
    };
    let diff = s
        .refresh_subscription_with_diff(&mut sub, true)
        .await
        .map_err(ApiError::bad_gateway)?;
    Ok(Json(SubscriptionRefreshResponse {
        subscription: sub,
        diff: Some(diff),
    }))
}

pub async fn handle_refresh_all_subscriptions(
    State(s): State<Arc<ApiServer>>,
) -> Result<Json<Value>, ApiError> {
    let subs = s
        .store
        .list_subscriptions()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let total = subs.len();
    let sem = Arc::new(Semaphore::new(4));
    let mut tasks = Vec::with_capacity(total);
    for (idx, mut sub) in subs.into_iter().enumerate() {
        let s_c = Arc::clone(&s);
        let sem_c = Arc::clone(&sem);
        tasks.push(tokio::spawn(async move {
            let _permit = sem_c.acquire_owned().await.ok();
            let res = s_c.refresh_subscription_with_diff(&mut sub, false).await;
            (idx, sub.id, sub.name, res)
        }));
    }
    let mut results = vec![Value::Null; total];
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut tot_add = 0usize;
    let mut tot_rem = 0usize;
    let mut tot_ren = 0usize;
    for t in tasks {
        if let Ok((idx, id, name, res)) = t.await {
            match res {
                Ok(diff) => {
                    succeeded += 1;
                    tot_add += diff.added;
                    tot_rem += diff.removed;
                    tot_ren += diff.renamed;
                    results[idx] = json!({"id": id, "name": name, "diff": diff});
                }
                Err(e) => {
                    failed += 1;
                    results[idx] = json!({"id": id, "name": name, "error": e});
                }
            }
        }
    }

    let mut reloaded = false;
    if succeeded > 0 && s.ensure_orchestrator().status().running {
        let _op = s.op_mu.lock().await;
        let rs = s.runtime_state();
        if s.reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
            .await
            .is_ok()
        {
            reloaded = true;
        }
    }
    let updated_subs = s.store.list_subscriptions().unwrap_or_default();
    Ok(Json(json!({
        "total": total,
        "succeeded": succeeded,
        "failed": failed,
        "reloaded": reloaded,
        "diff": SubscriptionDiff {
            added: tot_add,
            removed: tot_rem,
            renamed: tot_ren,
            ..Default::default()
        },
        "results": results,
        "subscriptions": updated_subs,
    })))
}

#[derive(Deserialize)]
pub struct ImportSubscriptionReq {
    #[serde(default)]
    url: String,
    #[serde(default)]
    content: String,
}

pub async fn handle_import_subscription(
    State(s): State<Arc<ApiServer>>,
    Json(req): Json<ImportSubscriptionReq>,
) -> Result<Json<Value>, ApiError> {
    let mut raw_content = req.content;
    let mut meta = SubscriptionTrafficMeta::default();
    if raw_content.trim().is_empty() && !req.url.trim().is_empty() {
        let parsed = Url::parse(req.url.trim())
            .map_err(|_| ApiError::bad_request("subscription url must be http or https"))?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err(ApiError::bad_request(
                "subscription url must be http or https",
            ));
        }
        let allow_lan = self_allow_lan(&s);
        let (client, via_proxy) = s
            .subscription_http_client(Duration::from_secs(20))
            .map_err(ApiError::internal)?;
        let resp = ssrf_safe_get(&client, parsed.as_str(), via_proxy, allow_lan)
            .await
            .map_err(|e| {
                if super::ssrf::is_ssrf_error_msg(&e) {
                    ApiError::bad_request(e)
                } else {
                    ApiError::bad_gateway(e)
                }
            })?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ApiError::bad_gateway(format!(
                "subscription returned HTTP {}",
                status.as_u16()
            )));
        }
        if let Some(info) = resp
            .headers()
            .get("subscription-userinfo")
            .and_then(|v| v.to_str().ok())
        {
            meta = parse_userinfo_header(info);
        }
        let bytes = read_response_limited(resp, 4 << 20)
            .await
            .map_err(ApiError::bad_gateway)?;
        raw_content = String::from_utf8_lossy(&bytes).into_owned();
    }

    let mut res = parse_subscription_resilient(&raw_content).map_err(ApiError::bad_request)?;
    if res.nodes.is_empty() {
        let msg = res
            .skipped
            .first()
            .map(|sk| sk.reason.clone())
            .unwrap_or_else(|| "no supported nodes found".into());
        return Err(ApiError::bad_request(msg));
    }
    for n in &mut res.nodes {
        if n.id.trim().is_empty() {
            n.id = new_random_id("node-");
        }
    }
    s.store
        .add_multiple(&res.nodes)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    if meta.total_bytes > 0
        || meta.upload_bytes > 0
        || meta.download_bytes > 0
        || meta.expire_unix > 0
    {
        res.meta = meta;
    }
    Ok(Json(json!({
        "imported": res.nodes.len(),
        "nodes": res.nodes,
        "skipped": res.skipped,
        "warnings": res.warnings,
        "meta": res.meta,
    })))
}

fn self_allow_lan(s: &ApiServer) -> bool {
    s.allow_lan_subscription_fetch()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{MODE_DESKTOP, MODE_WEB};
    use crate::storage::Store;
    use tempfile::TempDir;

    #[test]
    fn take_multi_nic_check_snapshot_does_not_deadlock() {
        for mode in [MODE_WEB, MODE_DESKTOP] {
            let dir = TempDir::new().unwrap();
            let store = Arc::new(Store::open(&dir.path().join("test.db")).unwrap());
            let srv = ApiServer::new(store, crate::appconfig::AppConfig::default());
            srv.set_mode(mode);
            let first = srv.take_multi_nic_check_snapshot();
            assert!(first.is_some(), "first check in {mode} mode must run");
            // Second immediate check is throttled without deadlocking.
            assert!(srv.take_multi_nic_check_snapshot().is_none());
        }
    }
}
