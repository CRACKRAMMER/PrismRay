// SPDX-License-Identifier: MPL-2.0

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::MODE_ANDROID;
use crate::config::models::{ListenConfig, Node};
use crate::deserialize_null_default;
use crate::orchestrator::{ProbeOptions, ProbeResult};
use crate::ruleset::{TAG_GEOIP_CN, TAG_GEOSITE_ADS, TAG_GEOSITE_CN};
use crate::singbox::outbounds::{
    validate_all_detours, validate_detour_target, LINUX_AUTO_REDIRECT_OUTPUT_MARK,
};
use crate::storage::{NodeProbeMetricUpdate, StorageError};

use super::recovery::{
    compute_probe_timeout_ms, detour_chain_hops_for_node, normalize_probe_mode,
    validate_https_probe_url, validate_optional_https_url,
};
use super::tailscale::TAILSCALE_SETTING_KEY;
use super::tools::is_valid_bind_host;
use super::{new_random_id, ApiError, ApiServer};

fn matches_node_search(values: &[&str], query: &str) -> bool {
    values
        .iter()
        .any(|v| v.to_ascii_lowercase().contains(query))
}

// A slow batch must not overwrite a newer, overlapping URL test. Keep
// registrations only for outstanding nodes, including on task cancellation.
struct ProbeBatch<'a> {
    latest: &'a Mutex<HashMap<String, u64>>,
    targets: &'a [Node],
    sequence: u64,
}

impl<'a> ProbeBatch<'a> {
    fn begin(server: &'a ApiServer, targets: &'a [Node]) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let mut latest = server.probe_batches.lock().unwrap();
        let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
        for node in targets {
            latest.insert(node.id.clone(), sequence);
        }
        Self {
            latest: &server.probe_batches,
            targets,
            sequence,
        }
    }
}

impl Drop for ProbeBatch<'_> {
    fn drop(&mut self) {
        let mut latest = self.latest.lock().unwrap();
        for node in self.targets {
            if latest.get(&node.id) == Some(&self.sequence) {
                latest.remove(&node.id);
            }
        }
    }
}

pub struct ProbeEnvOptions {
    pub local_dns: String,
    pub android_mode: bool,
    pub protect_path: String,
    pub android_netif_path: String,
    pub default_mark: u32,
    pub default_interface: String,
    pub disable_ipv6: bool,
}

impl ApiServer {
    pub fn probe_env_options(&self) -> ProbeEnvOptions {
        let profile = self.routing_profile().ok();
        let local_dns = profile
            .as_ref()
            .map(|p| p.local_dns.trim().to_string())
            .unwrap_or_default();
        let disable_ipv6 = profile
            .as_ref()
            .and_then(|p| p.disable_ipv6)
            .unwrap_or(false);
        let android_mode = self.mode() == MODE_ANDROID;
        let protect_path = self.effective_protect_path();
        let android_netif_path = if android_mode {
            self.android_netif_path()
        } else {
            String::new()
        };
        let cfg_snap = self.config_snapshot();
        let mut default_mark = cfg_snap
            .as_ref()
            .map(|c| c.sing_box.default_mark)
            .unwrap_or(0);
        // Under Linux desktop TUN (auto_redirect), unmarked sandbox sockets loop right back
        // into the active TUN unless stamped with LINUX_AUTO_REDIRECT_OUTPUT_MARK (0x21782).
        if default_mark == 0 && cfg!(target_os = "linux") && !android_mode {
            let st = self.ensure_orchestrator().status();
            if st.running && st.tun_enabled {
                default_mark = LINUX_AUTO_REDIRECT_OUTPUT_MARK;
            }
        }
        let mut default_interface = self.state_mu.read().unwrap().active_pinned_nic.clone();
        if default_interface.is_empty() {
            if let Some(ref c) = cfg_snap {
                default_interface = c.sing_box.default_interface.trim().to_string();
            }
        }
        ProbeEnvOptions {
            local_dns,
            android_mode,
            protect_path,
            android_netif_path,
            default_mark,
            default_interface,
            disable_ipv6,
        }
    }

    pub async fn probe_nodes_and_persist(
        &self,
        targets: &[Node],
        mode: &str,
        test_url: &str,
        speed_down_url: &str,
        speed_up_url: &str,
        timeout: Duration,
    ) -> (Vec<ProbeResult>, HashMap<String, ProbeResult>) {
        self.probe_nodes_and_persist_with_group_detour(
            targets,
            mode,
            test_url,
            speed_down_url,
            speed_up_url,
            timeout,
            "",
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn probe_nodes_and_persist_with_group_detour(
        &self,
        targets: &[Node],
        mode: &str,
        test_url: &str,
        speed_down_url: &str,
        speed_up_url: &str,
        timeout: Duration,
        group_detour_id: &str,
    ) -> (Vec<ProbeResult>, HashMap<String, ProbeResult>) {
        let norm_mode = normalize_probe_mode(mode);
        let batch = (norm_mode == "urltest" && group_detour_id.is_empty())
            .then(|| ProbeBatch::begin(self, targets));
        let all_nodes = self.store.list_nodes();
        let all_groups = self.store.list_groups().unwrap_or_default();
        let env = self.probe_env_options();
        let mut raw_results = self
            .ensure_orchestrator()
            .probe_nodes_for_batch(
                batch.as_ref().map(|b| b.sequence),
                targets,
                ProbeOptions {
                    mode: norm_mode.to_string(),
                    test_url: test_url.to_string(),
                    speed_down_url: speed_down_url.to_string(),
                    speed_up_url: speed_up_url.to_string(),
                    local_dns: env.local_dns,
                    android_mode: env.android_mode,
                    protect_path: env.protect_path,
                    android_netif_path: env.android_netif_path,
                    default_mark: env.default_mark,
                    default_interface: env.default_interface,
                    disable_ipv6: env.disable_ipv6,
                    timeout,
                    all_nodes,
                    all_groups,
                    group_detour_id: group_detour_id.trim().to_string(),
                },
            )
            .await;

        let mut ordered = Vec::with_capacity(targets.len());
        let mut batch_updates = Vec::with_capacity(targets.len());
        for n in targets {
            let res = raw_results
                .get(&n.id)
                .cloned()
                .unwrap_or_else(|| ProbeResult {
                    node_id: n.id.clone(),
                    latency_ms: -1,
                    mode: norm_mode.to_string(),
                    error: "no probe result".into(),
                    ..Default::default()
                });
            let mut lat_opt: Option<i32> = None;
            let mut ping_opt: Option<i32> = None;
            let mut down_opt: Option<f64> = None;
            let mut up_opt: Option<f64> = None;
            match norm_mode {
                "ping" => {
                    let mut v = res.ping_ms as i32;
                    if !res.error.is_empty() && v == 0 {
                        v = -1;
                    }
                    ping_opt = Some(v);
                }
                "speed_down" => {
                    let mut lv = res.latency_ms as i32;
                    if !res.error.is_empty() || lv < 0 {
                        lv = -1;
                    }
                    lat_opt = Some(lv);
                    down_opt = Some(res.down_speed_mbps);
                }
                "speed" => {
                    down_opt = Some(res.down_speed_mbps);
                    up_opt = Some(res.up_speed_mbps);
                    if !res.error.is_empty()
                        && res.down_speed_mbps == 0.0
                        && res.up_speed_mbps == 0.0
                    {
                        lat_opt = Some(-1);
                    }
                }
                "full" => {
                    let mut lv = res.latency_ms as i32;
                    if !res.error.is_empty() && lv == 0 {
                        lv = -1;
                    }
                    let mut pv = res.ping_ms as i32;
                    if pv == 0 && !res.error.is_empty() {
                        pv = -1;
                    }
                    lat_opt = Some(lv);
                    ping_opt = Some(pv);
                    down_opt = Some(res.down_speed_mbps);
                    up_opt = Some(res.up_speed_mbps);
                }
                _ => {
                    let mut lv = res.latency_ms as i32;
                    if !res.error.is_empty() || lv < 0 {
                        lv = -1;
                    }
                    lat_opt = Some(lv);
                }
            }
            batch_updates.push(NodeProbeMetricUpdate {
                id: n.id.clone(),
                latency_ms: lat_opt,
                ping_ms: ping_opt,
                down_mbps: down_opt,
                up_mbps: up_opt,
            });
            ordered.push(res);
        }
        if let Some(ref batch) = batch {
            // Serialize the version check with the DB write, never with network I/O.
            let latest = batch.latest.lock().unwrap();
            batch_updates.retain(|update| {
                let current = latest.get(&update.id) == Some(&batch.sequence);
                if !current {
                    if let Some(result) = raw_results.get_mut(&update.id) {
                        result.superseded = true;
                    }
                }
                current
            });
            let _ = self.store.update_nodes_probe_metrics_batch(&batch_updates);
        } else {
            let _ = self.store.update_nodes_probe_metrics_batch(&batch_updates);
        }
        (ordered, raw_results)
    }

    pub async fn probe_single_node(&self, n: &Node, target: &str) -> Result<i64, String> {
        let hs = self.health_settings().unwrap_or_default();
        let raw_target = if target.trim().is_empty() {
            hs.url.as_str()
        } else {
            target
        };
        let clean_url = validate_https_probe_url(raw_target)?;
        let all_nodes = self.store.list_nodes();
        let all_groups = self.store.list_groups().unwrap_or_default();
        let hops = detour_chain_hops_for_node(&n.id, "", &all_nodes, &all_groups);
        if hops > 0 {
            let clash = self.ensure_orchestrator().clash_client();
            self.probe_upstream_detour_groups(&n.id, "", &clean_url, &hs, clash.as_ref())
                .await;
        }
        let timeout_ms = compute_probe_timeout_ms(hs.connect_timeout_seconds, hops).max(10_000);
        let (_, results) = self
            .probe_nodes_and_persist(
                std::slice::from_ref(n),
                "urltest",
                &clean_url,
                "",
                "",
                Duration::from_millis(timeout_ms as u64),
            )
            .await;
        let Some(res) = results.get(&n.id) else {
            return Err(format!("probe produced no result for node {:?}", n.id));
        };
        if !res.error.is_empty() {
            return Err(res.error.clone());
        }
        Ok(res.latency_ms)
    }

    pub fn clear_detour_references(&self, deleted_id: &str) {
        let deleted_id = deleted_id.trim();
        if deleted_id.is_empty() {
            return;
        }
        self.clear_detour_references_batch(&[deleted_id.to_string()]);
    }

    pub fn clear_detour_references_batch(&self, deleted_ids: &[String]) {
        let targets: HashSet<&str> = deleted_ids
            .iter()
            .map(|id| id.trim())
            .filter(|id| !id.is_empty())
            .collect();
        if targets.is_empty() {
            return;
        }
        for mut n in self.store.list_nodes() {
            if targets.contains(n.detour_id.trim()) {
                n.detour_id.clear();
                let _ = self.store.update_node(&n);
            }
        }
        if let Ok(groups) = self.store.list_groups() {
            for mut g in groups {
                if targets.contains(g.detour_id.trim()) {
                    g.detour_id.clear();
                    let _ = self.store.save_group(g);
                }
            }
        }
        if let Ok(mut ts_cfg) = self.tailscale_config(false) {
            if targets.contains(ts_cfg.detour_id.trim()) {
                ts_cfg.detour_id.clear();
                ts_cfg.auth_key.clear();
                ts_cfg.has_auth_key = false;
                ts_cfg.clear_auth_key = false;
                let _ = self.store.put_setting(TAILSCALE_SETTING_KEY, &ts_cfg);
            }
        }
    }

    pub fn validate_node_detour(&self, candidate: &Node) -> Result<(), String> {
        let mut nodes = self.store.list_nodes();
        let mut replaced = false;
        for existing in &mut nodes {
            if !candidate.id.is_empty() && existing.id == candidate.id {
                *existing = candidate.clone();
                replaced = true;
                break;
            }
        }
        if !replaced {
            nodes.push(candidate.clone());
        }
        let groups = self.store.list_groups().map_err(|e| e.to_string())?;
        if !candidate.detour_id.trim().is_empty() {
            validate_detour_target(&candidate.id, &candidate.detour_id, &nodes, &groups)?;
        }
        validate_all_detours(&nodes, &groups)
    }

    pub fn validate_listener(&self, lis: &mut ListenConfig, replacing: &str) -> Result<(), String> {
        lis.protocol = lis.protocol.trim().to_ascii_lowercase();
        if !matches!(lis.protocol.as_str(), "mixed" | "socks" | "http") {
            return Err("protocol must be mixed, socks, or http".into());
        }
        if !(1..=65535).contains(&lis.port) {
            return Err("port must be 1..65535".into());
        }
        if let Some(cfg) = self.config_snapshot() {
            if lis.port == cfg.server.port as i32 {
                return Err(format!("端口 {} 与 Web 控制面端口冲突", lis.port));
            }
            if lis.port == cfg.sing_box.mixed_port as i32 {
                return Err(format!("端口 {} 与主 Mixed 代理端口冲突", lis.port));
            }
            if lis.port == cfg.sing_box.clash_api_port as i32 {
                return Err(format!("端口 {} 与 Clash API 端口冲突", lis.port));
            }
            if lis.port == cfg.xray.stats_port as i32 {
                return Err(format!("端口 {} 与 Xray 统计端口冲突", lis.port));
            }
            if cfg.xray.socks_port > 0
                && cfg.xray.socks_port != cfg.sing_box.mixed_port
                && lis.port == cfg.xray.socks_port as i32
            {
                return Err(format!("端口 {} 与 Xray 本地代理端口冲突", lis.port));
            }
            if cfg.sing_box.tproxy_port > 0 && lis.port == cfg.sing_box.tproxy_port as i32 {
                return Err(format!("端口 {} 与路由器 TPROXY 端口冲突", lis.port));
            }
            if cfg.sing_box.dns_port > 0 && lis.port == cfg.sing_box.dns_port as i32 {
                return Err(format!("端口 {} 与路由器 DNS 端口冲突", lis.port));
            }
        }
        lis.address = lis
            .address
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        if lis.address.is_empty() {
            lis.address = if lis.allow_lan {
                "0.0.0.0".into()
            } else {
                "127.0.0.1".into()
            };
        } else if !is_valid_bind_host(&lis.address) {
            return Err(format!(
                "无效的监听地址 {:?}（请使用 127.0.0.1、0.0.0.0 或本机 IP）",
                lis.address
            ));
        }
        for existing in self.store.list_listeners() {
            if existing.id != replacing
                && existing.enabled
                && lis.enabled
                && existing.port == lis.port
            {
                return Err("port already in use by another listener".into());
            }
        }
        lis.target_outbound = lis.target_outbound.trim().to_ascii_lowercase();
        if !matches!(lis.target_outbound.as_str(), "" | "proxy" | "direct") {
            return Err("target_outbound must be empty, proxy, or direct".into());
        }
        let tg = lis.target_group_id.trim();
        if !tg.is_empty() {
            let groups = self.store.list_groups().map_err(|e| e.to_string())?;
            if !groups.iter().any(|g| g.id == tg) {
                return Err(format!("target group {tg:?} does not exist"));
            }
        }
        for nid in &lis.node_ids {
            if self.store.get_node(nid).is_none() {
                return Err(format!("node {nid:?} does not exist"));
            }
        }
        if let Some(ref mut pol) = lis.routing_policy {
            pol.normalize_and_validate()?;
        }
        Ok(())
    }

    pub fn sync_missing_rule_sets_for_listener(self: &Arc<Self>, lis: &ListenConfig) {
        if !lis.enabled {
            return;
        }
        let Some(ref pol) = lis.routing_policy else {
            return;
        };
        if !pol.is_active() || pol.mode != "rule" {
            return;
        }
        if pol.block_ads {
            self.sync_missing_ruleset_by_tag_async(TAG_GEOSITE_ADS);
        }
        match pol.effective_rule_strategy() {
            "whitelist" => {
                self.sync_missing_ruleset_by_tag_async(TAG_GEOSITE_CN);
                self.sync_missing_ruleset_by_tag_async(TAG_GEOIP_CN);
            }
            "blacklist" => {
                self.sync_missing_ruleset_by_tag_async(pol.effective_blacklist_ruleset_tag());
            }
            _ => {}
        }
    }
}

#[derive(Deserialize, Default)]
pub struct ListNodesQuery {
    #[serde(default)]
    group: String,
    #[serde(default)]
    search: String,
    #[serde(default)]
    q: String,
    #[serde(default)]
    protocol: String,
    #[serde(default)]
    favorite: String,
}

pub async fn handle_list_nodes(
    State(s): State<Arc<ApiServer>>,
    Query(query): Query<ListNodesQuery>,
) -> Result<Json<Vec<Node>>, ApiError> {
    let group_id = query.group.trim();
    let mut search = query.search.trim().to_ascii_lowercase();
    if search.is_empty() {
        search = query.q.trim().to_ascii_lowercase();
    }
    let proto_filter = query.protocol.trim().to_ascii_lowercase();
    let fav_filter = match query.favorite.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => None,
    };
    let mut allowed_ids: Option<HashSet<String>> = None;
    if !group_id.is_empty() {
        let groups = s
            .store
            .list_groups()
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let found = groups.into_iter().find(|g| g.id == group_id);
        match found {
            Some(g) => allowed_ids = Some(g.node_ids.into_iter().collect()),
            None => return Ok(Json(Vec::new())),
        }
    }
    let nodes = s.store.list_nodes();
    let mut filtered = Vec::with_capacity(nodes.len());
    for n in nodes {
        if let Some(ref allowed) = allowed_ids {
            if !allowed.contains(&n.id) {
                continue;
            }
        }
        if !proto_filter.is_empty() && !n.protocol.as_str().eq_ignore_ascii_case(&proto_filter) {
            continue;
        }
        if let Some(want_fav) = fav_filter {
            if n.favorite != want_fav {
                continue;
            }
        }
        if !search.is_empty() {
            let disp = n.display_name();
            if !matches_node_search(
                &[
                    &disp,
                    &n.name,
                    &n.user_alias,
                    &n.address,
                    n.protocol.as_str(),
                    &n.sub_id,
                ],
                &search,
            ) {
                continue;
            }
        }
        filtered.push(n);
    }
    Ok(Json(filtered))
}

pub async fn handle_node_uri(
    State(s): State<Arc<ApiServer>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let Some(n) = s.store.get_node(&id) else {
        return Err(ApiError::not_found("not found"));
    };
    Ok(Json(json!({"uri": n.to_uri()})))
}

pub async fn handle_add_node(
    State(s): State<Arc<ApiServer>>,
    Json(mut node): Json<Node>,
) -> Result<Json<Node>, ApiError> {
    node.validate().map_err(ApiError::bad_request)?;
    if node.id.trim().is_empty() {
        node.id = new_random_id("node-");
    }
    node.detour_id = node.detour_id.trim().to_string();
    s.validate_node_detour(&node)
        .map_err(ApiError::bad_request)?;
    s.store
        .add_node(&node)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(node))
}

pub async fn handle_update_node(
    State(s): State<Arc<ApiServer>>,
    Path(id): Path<String>,
    Json(mut node): Json<Node>,
) -> Result<Json<Node>, ApiError> {
    node.id = id.clone();
    node.detour_id = node.detour_id.trim().to_string();
    if let Some(existing) = s.store.get_node(&id) {
        if !existing.sub_id.trim().is_empty() {
            node.sub_id = existing.sub_id;
        }
    }
    node.validate().map_err(ApiError::bad_request)?;
    s.validate_node_detour(&node)
        .map_err(ApiError::bad_request)?;
    match s.store.update_node(&node) {
        Ok(()) => {}
        Err(StorageError::NotFound) => return Err(ApiError::not_found("node not found")),
        Err(e) => return Err(ApiError::internal(e.to_string())),
    }
    if s.ensure_orchestrator().status().running {
        let _op = s.op_mu.lock().await;
        let rs = s.runtime_state();
        let _ = s
            .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
            .await;
    }
    Ok(Json(node))
}

#[derive(Deserialize)]
pub struct BatchNodesReq {
    #[serde(default)]
    action: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    ids: Vec<String>,
    group: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    tags: Vec<String>,
    #[serde(default)]
    set_tags: bool,
    #[serde(default)]
    add_tag: String,
    #[serde(default)]
    remove_tag: String,
    favorite: Option<bool>,
}

// Recheck after acquiring op_mu. Another client may have edited a node or
// referenced it between the confirmation dialog and the batch request.
async fn remove_duplicates(s: &ApiServer, ids: &[String]) -> Result<usize, ApiError> {
    let changed = || {
        ApiError::new(
            StatusCode::CONFLICT,
            "node references or duplicates changed",
        )
    };
    let targets: HashSet<_> = ids.iter().map(|id| id.trim()).collect();
    if targets.contains("") {
        return Err(changed());
    }
    let mut protected = HashSet::new();
    let mut protect = |value: &str| {
        if !value.trim().is_empty() {
            protected.insert(value.trim().to_lowercase());
        }
    };
    let orch = s.ensure_orchestrator();
    let status = orch.status();
    if status.running {
        for id in orch.resolve_all_group_selections().await.values() {
            protect(id);
        }
        protect(&status.active_node_id);
        protect(&status.active_tag);
    }
    let revision = s.store.change_counter();
    let active = s.runtime_state().active_node_id;
    protect(&active);
    protect(
        &s.tailscale_config(false)
            .map_err(ApiError::internal)?
            .detour_id,
    );
    for g in s
        .store
        .list_groups()
        .map_err(|e| ApiError::internal(e.to_string()))?
    {
        protect(&g.detour_id);
        protect(&g.selected_node_id);
        for id in g.node_ids {
            protect(&id);
        }
    }
    for listener in s.store.try_list_listeners().map_err(|_| changed())? {
        protect(&listener.target_outbound);
        for id in listener.node_ids {
            protect(&id);
        }
        if let Some(policy) = listener.routing_policy {
            protect(&policy.custom_final_outbound);
            for rule in policy.custom_rules {
                protect(&rule.outbound);
            }
        }
    }
    for profile in s.profile_summaries().map_err(ApiError::internal)?.0 {
        protect(&profile.meta.preferred_node_id);
        for outbound in profile.referenced_outbounds.ok_or_else(changed)? {
            protect(&outbound);
        }
    }
    let nodes = s.store.try_list_nodes().map_err(|_| changed())?;
    for node in &nodes {
        protect(&node.detour_id);
    }

    // Keep the field exclusions in sync with frontend/src/lib/nodeDedup.ts.
    // New connection options participate in equality by default.
    let mut retained = HashMap::new();
    let mut removing = Vec::new();
    for mut node in nodes {
        let removing_node = targets.contains(node.id.as_str());
        if removing_node
            && [
                &node.id,
                &format!("node-{}", node.id),
                &node.name,
                &node.display_name(),
            ]
            .iter()
            .any(|key| protected.contains(&key.trim().to_lowercase()))
        {
            return Err(changed());
        }
        // Never remove a newly favoured copy in favour of an ordinary one.
        let preferred = node.favorite
            || node.id == active
            || (status.running && node.id == status.active_node_id);
        node.address = node.address.trim().to_lowercase();
        let mut key = serde_json::to_value(node).map_err(|_| changed())?;
        key.as_object_mut().ok_or_else(changed)?.retain(|k, _| {
            !matches!(
                k.as_str(),
                "id" | "sub_id"
                    | "group"
                    | "tags"
                    | "name"
                    | "user_alias"
                    | "favorite"
                    | "latency"
                    | "ping_ms"
                    | "down_speed_mbps"
                    | "up_speed_mbps"
            )
        });
        if removing_node {
            removing.push((key, preferred));
        } else {
            *retained.entry(key).or_insert(false) |= preferred;
        }
    }
    if removing.len() != targets.len()
        || removing
            .iter()
            .any(|(key, preferred)| retained.get(key).is_none_or(|kept| *preferred && !kept))
    {
        return Err(changed());
    }
    if !s
        .store
        .delete_verified_duplicates(&targets, revision)
        .map_err(|e| ApiError::internal(e.to_string()))?
    {
        return Err(changed());
    }
    Ok(targets.len())
}

pub async fn handle_batch_nodes(
    State(s): State<Arc<ApiServer>>,
    Json(req): Json<BatchNodesReq>,
) -> Result<Json<Value>, ApiError> {
    if req.ids.is_empty() {
        return Ok(Json(json!({"updated": 0, "deleted": 0})));
    }
    let mut action = req.action.trim().to_ascii_lowercase();
    if action.is_empty() {
        action = "update".into();
    }
    if !matches!(action.as_str(), "update" | "delete" | "deduplicate") {
        return Err(ApiError::bad_request("invalid batch action"));
    }

    let _op = s.op_mu.lock().await;
    let mut updated = 0usize;
    let mut deleted = 0usize;
    let mut deleted_active = false;
    let mut individual_ids = req.ids.as_slice();
    if action == "deduplicate" {
        deleted = remove_duplicates(&s, &req.ids).await?;
        individual_ids = &[];
    }
    let mut seen = HashSet::with_capacity(individual_ids.len());
    let mut deleted_ids = Vec::new();
    for raw_id in individual_ids {
        let id = raw_id.trim();
        if id.is_empty() || !seen.insert(id.to_string()) {
            continue;
        }
        if action == "delete" {
            if s.store.delete_node(id).is_ok() {
                deleted_ids.push(id.to_string());
                if s.runtime_state().active_node_id == id {
                    deleted_active = true;
                    s.set_active_node_id("");
                }
                deleted += 1;
            }
            continue;
        }
        let Some(mut cp) = s.store.get_node(id) else {
            continue;
        };
        if let Some(ref grp) = req.group {
            cp.group = grp.trim().to_string();
        }
        if let Some(fav) = req.favorite {
            cp.favorite = fav;
        }
        if req.set_tags {
            let mut tag_seen = HashSet::new();
            let mut cleaned = Vec::new();
            for t in &req.tags {
                let v = t.trim();
                if !v.is_empty() && tag_seen.insert(v.to_string()) {
                    cleaned.push(v.to_string());
                }
            }
            cp.tags = cleaned;
        }
        let add = req.add_tag.trim();
        if !add.is_empty() && !cp.tags.iter().any(|t| t == add) {
            cp.tags.push(add.to_string());
        }
        let rem = req.remove_tag.trim();
        if !rem.is_empty() {
            cp.tags.retain(|t| t != rem);
            if cp.group.trim() == rem {
                cp.group = add.to_string();
            }
        }
        if s.store.update_node(&cp).is_ok() {
            updated += 1;
        }
    }

    if !deleted_ids.is_empty() {
        s.clear_detour_references_batch(&deleted_ids);
    }
    if deleted_active {
        let rs = s.runtime_state();
        s.persist_runtime_selection("", &rs.active_group_id, rs.tun_enabled);
    }
    if (updated > 0 || deleted > 0) && s.ensure_orchestrator().status().running {
        if deleted > 0 && s.store.count_nodes().map(|c| c == 0).unwrap_or(false) {
            let _ = s.stop_core_and_cleanup_routes(true).await;
            s.persist_want_running(false);
        } else {
            let rs = s.runtime_state();
            let _ = s
                .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
                .await;
        }
    }
    Ok(Json(json!({"updated": updated, "deleted": deleted})))
}

pub async fn handle_delete_node(
    State(s): State<Arc<ApiServer>>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let _op = s.op_mu.lock().await;
    match s.store.delete_node(&id) {
        Ok(()) => {}
        Err(StorageError::NotFound) => return Err(ApiError::not_found("node not found")),
        Err(e) => return Err(ApiError::internal(e.to_string())),
    }
    s.clear_detour_references(&id);
    let mut rs = s.runtime_state();
    if rs.active_node_id == id {
        s.persist_runtime_selection("", &rs.active_group_id, rs.tun_enabled);
        rs.active_node_id.clear();
    }
    if s.ensure_orchestrator().status().running {
        if s.store.count_nodes().map(|c| c == 0).unwrap_or(false) {
            let _ = s.stop_core_and_cleanup_routes(true).await;
            s.persist_want_running(false);
        } else {
            let _ = s
                .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
                .await;
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn handle_ping_node(
    State(s): State<Arc<ApiServer>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let Some(n) = s.store.get_node(&id) else {
        return Err(ApiError::not_found("node not found"));
    };
    let ms = s
        .probe_single_node(&n, "")
        .await
        .map_err(ApiError::bad_gateway)?;
    Ok(Json(json!({"id": id, "latency_ms": ms})))
}

#[derive(Deserialize, Default)]
pub struct NodeHealthReq {
    #[serde(default)]
    url: String,
    #[serde(default)]
    mode: String,
    #[serde(default)]
    speed_down_url: String,
    #[serde(default)]
    speed_up_url: String,
}

pub async fn handle_node_health(
    State(s): State<Arc<ApiServer>>,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    let id = id.trim().to_string();
    let Some(n) = s.store.get_node(&id) else {
        return Err(ApiError::not_found("node not found"));
    };
    let req: NodeHealthReq = if body.is_empty() {
        NodeHealthReq::default()
    } else {
        serde_json::from_slice(&body).map_err(|e| ApiError::bad_request(e.to_string()))?
    };
    let hs = s.health_settings().unwrap_or_default();
    let test_url = if req.url.trim().is_empty() {
        hs.url.clone()
    } else {
        req.url.trim().to_string()
    };
    let clean_url = validate_https_probe_url(&test_url).map_err(ApiError::bad_request)?;
    let mut down_url =
        validate_optional_https_url(&req.speed_down_url).map_err(ApiError::bad_request)?;
    if down_url.is_empty() {
        down_url = hs.speed_down_url.clone();
    }
    let mut up_url =
        validate_optional_https_url(&req.speed_up_url).map_err(ApiError::bad_request)?;
    if up_url.is_empty() {
        up_url = hs.speed_up_url.clone();
    }
    let mode = normalize_probe_mode(&req.mode);
    if mode != "ping" {
        let mut probe_hs = hs.clone();
        probe_hs.url = clean_url.clone();
        probe_hs.speed_down_url = down_url.clone();
        probe_hs.speed_up_url = up_url.clone();
        let mut visited = HashSet::new();
        s.probe_upstream_detour_groups_full(&n.id, "", &probe_hs, false, true, &mut visited)
            .await;
    }
    let all_nodes = s.store.list_nodes();
    let all_groups = s.store.list_groups().unwrap_or_default();
    let hops = detour_chain_hops_for_node(&n.id, "", &all_nodes, &all_groups);
    let timeout_ms = compute_probe_timeout_ms(hs.connect_timeout_seconds, hops).max(10_000);
    let (ordered, raw_results) = s
        .probe_nodes_and_persist(
            std::slice::from_ref(&n),
            mode,
            &clean_url,
            &down_url,
            &up_url,
            Duration::from_millis(timeout_ms as u64),
        )
        .await;
    let Some(res) = ordered.into_iter().next() else {
        return Err(ApiError::bad_gateway("probe produced no result"));
    };
    s.maybe_recover_outage_from_manual_probe(&raw_results).await;
    if !res.error.is_empty() && mode == "urltest" {
        return Err(ApiError::bad_gateway(res.error));
    }
    Ok(Json(json!({
        "id": id,
        "node_id": id,
        "latency_ms": res.latency_ms,
        "ping_ms": res.ping_ms,
        "down_speed_mbps": res.down_speed_mbps,
        "up_speed_mbps": res.up_speed_mbps,
        "mode": mode,
        "error": res.error,
    })))
}

#[derive(Deserialize, Default)]
pub struct ProbeNodesReq {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    node_ids: Vec<String>,
    #[serde(default)]
    mode: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    speed_down_url: String,
    #[serde(default)]
    speed_up_url: String,
    #[serde(default)]
    timeout_ms: i32,
}

pub async fn handle_probe_nodes(
    State(s): State<Arc<ApiServer>>,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    let req: ProbeNodesReq = if body.is_empty() {
        ProbeNodesReq::default()
    } else {
        serde_json::from_slice(&body).map_err(|e| ApiError::bad_request(e.to_string()))?
    };
    let hs = s.health_settings().unwrap_or_default();
    let test_url = if req.url.trim().is_empty() {
        hs.url.clone()
    } else {
        req.url.trim().to_string()
    };
    let clean_url = validate_https_probe_url(&test_url).map_err(ApiError::bad_request)?;
    let mut down_url =
        validate_optional_https_url(&req.speed_down_url).map_err(ApiError::bad_request)?;
    if down_url.is_empty() {
        down_url = hs.speed_down_url.clone();
    }
    let mut up_url =
        validate_optional_https_url(&req.speed_up_url).map_err(ApiError::bad_request)?;
    if up_url.is_empty() {
        up_url = hs.speed_up_url.clone();
    }
    let mut timeout = Duration::from_secs(10);
    if (500..=30_000).contains(&req.timeout_ms) {
        timeout = Duration::from_millis(req.timeout_ms as u64);
    }

    let all_nodes = s.store.list_nodes();
    let all_groups = s.store.list_groups().unwrap_or_default();
    let targets: Vec<Node> = if req.node_ids.is_empty() {
        all_nodes.clone()
    } else {
        let want: HashSet<&str> = req.node_ids.iter().map(|s| s.as_str()).collect();
        all_nodes
            .iter()
            .filter(|n| want.contains(n.id.as_str()))
            .cloned()
            .collect()
    };
    if req.timeout_ms < 500 {
        let max_hops = targets
            .iter()
            .map(|n| detour_chain_hops_for_node(&n.id, "", &all_nodes, &all_groups))
            .max()
            .unwrap_or(0);
        let dyn_ms = compute_probe_timeout_ms(hs.connect_timeout_seconds, max_hops);
        let dyn_dur = Duration::from_millis(dyn_ms as u64);
        if dyn_dur > timeout {
            timeout = dyn_dur;
        }
    }

    let norm_mode = normalize_probe_mode(&req.mode);
    if norm_mode != "ping" {
        let clash = s.ensure_orchestrator().clash_client();
        if clash.is_some() {
            let mut visited = HashSet::new();
            for t in &targets {
                if !t.detour_id.trim().is_empty() {
                    s.probe_upstream_detour_groups_dedup(
                        &t.id,
                        "",
                        &clean_url,
                        &hs,
                        clash.as_ref(),
                        &mut visited,
                    )
                    .await;
                }
            }
        }
    }

    let (ordered, raw_results) = s
        .probe_nodes_and_persist(&targets, norm_mode, &clean_url, &down_url, &up_url, timeout)
        .await;
    s.maybe_recover_outage_from_manual_probe(&raw_results).await;
    Ok(Json(json!({
        "mode": norm_mode,
        "results": ordered,
        "by_id": raw_results,
        "tested": ordered.len(),
    })))
}

const CUSTOM_TABS_KEY: &str = "proxies.custom_tabs";

pub async fn handle_get_node_tabs(State(s): State<Arc<ApiServer>>) -> Json<Value> {
    let tabs: Vec<String> = s
        .store
        .get_setting(CUSTOM_TABS_KEY)
        .ok()
        .flatten()
        .unwrap_or_default();
    Json(json!({"tabs": tabs}))
}

#[derive(Deserialize)]
pub struct NodeTabsPutReq {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    tabs: Vec<String>,
}

pub async fn handle_put_node_tabs(
    State(s): State<Arc<ApiServer>>,
    Json(req): Json<NodeTabsPutReq>,
) -> Result<Json<Value>, ApiError> {
    let mut seen = HashSet::new();
    let mut cleaned = Vec::new();
    for raw in req.tabs {
        let name = raw.trim();
        if !name.is_empty() && seen.insert(name.to_string()) {
            cleaned.push(name.to_string());
        }
    }
    s.store
        .put_setting(CUSTOM_TABS_KEY, &cleaned)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(json!({"tabs": cleaned})))
}

pub async fn handle_list_listeners(State(s): State<Arc<ApiServer>>) -> Json<Vec<ListenConfig>> {
    Json(s.store.list_listeners())
}

pub async fn handle_add_listener(
    State(s): State<Arc<ApiServer>>,
    Json(mut lis): Json<ListenConfig>,
) -> Result<Json<ListenConfig>, ApiError> {
    s.validate_listener(&mut lis, "")
        .map_err(ApiError::bad_request)?;
    if lis.id.trim().is_empty() {
        lis.id = new_random_id("lis-");
    }
    s.store
        .add_listener(&lis)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    s.sync_missing_rule_sets_for_listener(&lis);
    Ok(Json(lis))
}

pub async fn handle_update_listener(
    State(s): State<Arc<ApiServer>>,
    Path(id): Path<String>,
    Json(mut lis): Json<ListenConfig>,
) -> Result<Json<ListenConfig>, ApiError> {
    lis.id = id.clone();
    s.validate_listener(&mut lis, &id)
        .map_err(ApiError::bad_request)?;
    match s.store.update_listener(&lis) {
        Ok(()) => {}
        Err(StorageError::NotFound) => return Err(ApiError::not_found("listener not found")),
        Err(e) => return Err(ApiError::internal(e.to_string())),
    }
    if s.ensure_orchestrator().status().running {
        let _op = s.op_mu.lock().await;
        let rs = s.runtime_state();
        let _ = s
            .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
            .await;
    }
    s.sync_missing_rule_sets_for_listener(&lis);
    Ok(Json(lis))
}

pub async fn handle_delete_listener(
    State(s): State<Arc<ApiServer>>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let _op = s.op_mu.lock().await;
    match s.store.delete_listener(&id) {
        Ok(()) => {}
        Err(StorageError::NotFound) => return Err(ApiError::not_found("listener not found")),
        Err(e) => return Err(ApiError::internal(e.to_string())),
    }
    if s.ensure_orchestrator().status().running {
        let rs = s.runtime_state();
        let _ = s
            .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
            .await;
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn handle_apply_listeners(
    State(s): State<Arc<ApiServer>>,
) -> Result<Json<Value>, ApiError> {
    let _op = s.op_mu.lock().await;
    if s.store.list_listeners().is_empty() {
        return Err(ApiError::bad_request("no listeners configured"));
    }
    let rs = s.runtime_state();
    s.reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
        .await?;
    s.set_listener_health_state("");
    drop(_op);
    Ok(Json(s.build_status_payload().await))
}

#[cfg(test)]
mod dedup_tests {
    use super::*;
    use crate::config::Protocol;

    #[tokio::test]
    async fn dedup_revalidates_references_and_retained_copy_before_deleting() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(crate::storage::Store::open(&dir.path().join("test.db")).unwrap());
        let s = ApiServer::new(store, crate::appconfig::AppConfig::default());
        let base = Node {
            id: "a".into(),
            name: "Primary".into(),
            protocol: Protocol::Socks,
            address: "example.invalid".into(),
            port: 1080,
            ..Default::default()
        };
        let copy = Node {
            id: "b".into(),
            name: "Spare".into(),
            ..base.clone()
        };
        let mut other = Node {
            id: "c".into(),
            port: 1081,
            ..base.clone()
        };
        s.store
            .add_multiple(&[base, copy.clone(), other.clone()])
            .unwrap();
        let delete = |ids: &[&str]| {
            handle_batch_nodes(
                State(s.clone()),
                Json(serde_json::from_value(json!({"action":"deduplicate", "ids":ids})).unwrap()),
            )
        };
        // A competing edit adds a relay after the user saw the preview.
        let revision = s.store.change_counter();
        other.detour_id = "b".into();
        s.store.update_node(&other).unwrap();
        assert!(!s
            .store
            .delete_verified_duplicates(&HashSet::from(["b"]), revision)
            .unwrap());
        assert!(s.store.get_node("b").is_some());
        assert_eq!(
            delete(&["b"]).await.unwrap_err().status,
            StatusCode::CONFLICT
        );
        assert_eq!(s.store.get_node("c").unwrap().detour_id, "b");
        other.detour_id.clear();
        s.store.update_node(&other).unwrap();
        assert_eq!(
            delete(&["a", "b"]).await.unwrap_err().status,
            StatusCode::CONFLICT
        );
        assert_eq!(
            delete(&["b", "c"]).await.unwrap_err().status,
            StatusCode::CONFLICT
        );
        assert_eq!(s.store.list_nodes().len(), 3);
        let mut favorite = copy.clone();
        favorite.favorite = true;
        s.store.update_node(&favorite).unwrap();
        assert_eq!(
            delete(&["b"]).await.unwrap_err().status,
            StatusCode::CONFLICT
        );
        s.store.update_node(&copy).unwrap();
        let result = delete(&["b"]).await.unwrap();
        assert_eq!(result.0["deleted"], 1);
        assert!(s.store.get_node("a").is_some() && s.store.get_node("b").is_none());
    }
}
