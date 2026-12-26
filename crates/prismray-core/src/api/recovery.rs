// SPDX-License-Identifier: MPL-2.0

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use url::Url;

use crate::auth::MODE_ANDROID;
use crate::config::models::Node;
use crate::orchestrator::{ProbeOptions, ProbeResult};
use crate::singbox::clashapi::ClashClient;
use crate::singbox::compiler::group_uses_any_native_load_balance;
use crate::singbox::outbounds::{
    group_auto_tag, group_lb_tag, group_scoped_node_tag, group_tag, is_internal_lb_tag, node_tag,
    parse_internal_group_tag, parse_lb_shard_selector_tag, BLOCK_OUTBOUND_TAG,
};
use crate::storage::{canonical_group_strategy, Group, NodeProbeMetricUpdate};

use super::groups::{
    effective_group_auto_failover, effective_group_failover_trigger,
    effective_group_high_latency_ms,
};
use super::ssrf::validate_fetch_target_url_sync;
use super::{ApiError, ApiServer};

pub const DEFAULT_PROBE_URL: &str = "https://www.gstatic.com/generate_204";
pub const DEFAULT_SPEED_DOWN_URL: &str = "https://speed.cloudflare.com/__down?bytes=10000000";
pub const DEFAULT_SPEED_UP_URL: &str = "https://speed.cloudflare.com/__up";
pub const DEFAULT_HIGH_LATENCY_MS: i32 = 800;
pub const DEFAULT_CONNECT_TIMEOUT_SEC: i32 = 5;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthSettings {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub speed_down_url: String,
    #[serde(default)]
    pub speed_up_url: String,
    #[serde(default)]
    pub interval_seconds: i32,
    #[serde(default)]
    pub connect_timeout_seconds: i32,
    #[serde(default)]
    pub tolerance_ms: i32,
    #[serde(default)]
    pub high_latency_ms: i32,
    #[serde(default)]
    pub priority_rule: String,
    #[serde(default)]
    pub failover: bool,
    #[serde(default)]
    pub recover: bool,
}

impl Default for HealthSettings {
    fn default() -> Self {
        Self {
            url: DEFAULT_PROBE_URL.into(),
            speed_down_url: DEFAULT_SPEED_DOWN_URL.into(),
            speed_up_url: DEFAULT_SPEED_UP_URL.into(),
            interval_seconds: 120,
            connect_timeout_seconds: DEFAULT_CONNECT_TIMEOUT_SEC,
            tolerance_ms: 50,
            high_latency_ms: DEFAULT_HIGH_LATENCY_MS,
            priority_rule: "latency_first".into(),
            failover: true,
            recover: true,
        }
    }
}

pub fn normalize_priority_rule(raw: &str) -> &'static str {
    if raw.trim() == "speed_first" {
        "speed_first"
    } else {
        "latency_first"
    }
}

pub fn normalize_probe_mode(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ping" | "tcp" => "ping",
        "speed_down" | "download" => "speed_down",
        "speed" | "bandwidth" => "speed",
        "full" | "all" => "full",
        _ => "urltest",
    }
}

pub fn validate_https_probe_url(target: &str) -> Result<String, String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_PROBE_URL.into());
    }
    let u = Url::parse(trimmed).map_err(|_| "health test url must use https://".to_string())?;
    if !u.scheme().eq_ignore_ascii_case("https") || u.host_str().unwrap_or("").is_empty() {
        return Err("health test url must use https://".into());
    }
    validate_fetch_target_url_sync(trimmed, false).map_err(|e| e.to_string())?;
    Ok(u.to_string())
}

pub fn validate_optional_https_url(target: &str) -> Result<String, String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let u = Url::parse(trimmed).map_err(|_| "speed test url must use https://".to_string())?;
    if !u.scheme().eq_ignore_ascii_case("https") || u.host_str().unwrap_or("").is_empty() {
        return Err("speed test url must use https://".into());
    }
    validate_fetch_target_url_sync(trimmed, false).map_err(|e| e.to_string())?;
    Ok(u.to_string())
}

pub fn base_node_id_from_tag(tag: &str) -> String {
    let s = tag.trim().strip_prefix("node-").unwrap_or(tag.trim());
    match s.find("--via-") {
        Some(idx) if idx > 0 => s[..idx].to_string(),
        _ => s.to_string(),
    }
}

pub fn compute_probe_timeout_ms(mut connect_timeout_sec: i32, detour_hops: i32) -> i32 {
    if !(2..=15).contains(&connect_timeout_sec) {
        connect_timeout_sec = DEFAULT_CONNECT_TIMEOUT_SEC;
    }
    let mut ms = (connect_timeout_sec * 1000 + 2000).max(6500);
    if detour_hops > 0 {
        ms += detour_hops * 3500;
    }
    ms.min(18_000)
}

fn detour_chain_hops_for_target(
    target_id: &str,
    node_map: &HashMap<&str, &Node>,
    group_map: &HashMap<&str, &Group>,
    visited: &mut HashSet<String>,
    depth: i32,
) -> i32 {
    let tid = target_id.trim();
    if tid.is_empty() || depth > 6 || visited.contains(tid) {
        return 0;
    }
    visited.insert(tid.to_string());
    let res = if let Some(g) = group_map.get(tid) {
        let gd = g.detour_id.trim();
        let group_hops = if !gd.is_empty() {
            1 + detour_chain_hops_for_target(gd, node_map, group_map, visited, depth + 1)
        } else {
            0
        };
        let mut max_sub = group_hops;
        for mid in &g.node_ids {
            if let Some(n) = node_map.get(mid.as_str()) {
                let nd = n.detour_id.trim();
                if !nd.is_empty() {
                    let member_hops = 1 + detour_chain_hops_for_target(
                        nd,
                        node_map,
                        group_map,
                        visited,
                        depth + 1,
                    );
                    let total = if !gd.is_empty() && nd != gd {
                        group_hops + member_hops
                    } else {
                        member_hops
                    };
                    if total > max_sub {
                        max_sub = total;
                    }
                }
            }
        }
        max_sub
    } else if let Some(n) = node_map.get(tid) {
        let nd = n.detour_id.trim();
        if !nd.is_empty() {
            1 + detour_chain_hops_for_target(nd, node_map, group_map, visited, depth + 1)
        } else {
            0
        }
    } else {
        0
    };
    visited.remove(tid);
    res
}

pub fn detour_chain_hops_for_node(
    node_id: &str,
    group_id: &str,
    nodes: &[Node],
    groups: &[Group],
) -> i32 {
    let node_map: HashMap<&str, &Node> = nodes
        .iter()
        .filter(|n| !n.id.is_empty())
        .map(|n| (n.id.as_str(), n))
        .collect();
    let group_map: HashMap<&str, &Group> = groups
        .iter()
        .filter(|g| !g.id.is_empty())
        .map(|g| (g.id.as_str(), g))
        .collect();
    let mut visited = HashSet::new();
    let mut hops = detour_chain_hops_for_target(node_id, &node_map, &group_map, &mut visited, 0);
    let gid = group_id.trim();
    if !gid.is_empty() {
        if let Some(g) = group_map.get(gid) {
            let gd = g.detour_id.trim();
            if !gd.is_empty() {
                let mut v2 = HashSet::new();
                hops += 1 + detour_chain_hops_for_target(gd, &node_map, &group_map, &mut v2, 0);
            }
        }
    }
    hops.min(6)
}

pub fn detour_chain_hops_for_group(g: &Group, nodes: &[Node], groups: &[Group]) -> i32 {
    let node_map: HashMap<&str, &Node> = nodes
        .iter()
        .filter(|n| !n.id.is_empty())
        .map(|n| (n.id.as_str(), n))
        .collect();
    let mut group_map: HashMap<&str, &Group> = groups
        .iter()
        .filter(|grp| !grp.id.is_empty())
        .map(|grp| (grp.id.as_str(), grp))
        .collect();
    if !g.id.is_empty() {
        group_map.insert(g.id.as_str(), g);
    }
    let mut visited = HashSet::new();
    detour_chain_hops_for_target(&g.id, &node_map, &group_map, &mut visited, 0).min(6)
}

pub fn collect_upstream_detour_groups(
    active_node_id: &str,
    active_group_id: &str,
    nodes: &[Node],
    groups: &[Group],
) -> Vec<Group> {
    let node_map: HashMap<&str, &Node> = nodes
        .iter()
        .filter(|n| !n.id.is_empty())
        .map(|n| (n.id.as_str(), n))
        .collect();
    let group_map: HashMap<&str, &Group> = groups
        .iter()
        .filter(|g| !g.id.is_empty())
        .map(|g| (g.id.as_str(), g))
        .collect();

    let mut ordered = Vec::new();
    let mut added = HashSet::new();
    let mut visiting = HashSet::new();

    #[allow(clippy::too_many_arguments)]
    fn walk(
        id: &str,
        include_group: bool,
        depth: i32,
        node_map: &HashMap<&str, &Node>,
        group_map: &HashMap<&str, &Group>,
        ordered: &mut Vec<Group>,
        added: &mut HashSet<String>,
        visiting: &mut HashSet<String>,
    ) {
        let tid = id.trim();
        if tid.is_empty() || depth > 6 || visiting.contains(tid) {
            return;
        }
        visiting.insert(tid.to_string());
        if let Some(g) = group_map.get(tid) {
            if !g.detour_id.trim().is_empty() {
                walk(
                    &g.detour_id,
                    true,
                    depth + 1,
                    node_map,
                    group_map,
                    ordered,
                    added,
                    visiting,
                );
            }
            for mid in &g.node_ids {
                if let Some(m) = node_map.get(mid.as_str()) {
                    if !m.detour_id.trim().is_empty() {
                        walk(
                            &m.detour_id,
                            true,
                            depth + 1,
                            node_map,
                            group_map,
                            ordered,
                            added,
                            visiting,
                        );
                    }
                }
            }
            if include_group && added.insert(g.id.clone()) {
                ordered.push((*g).clone());
            }
        } else if let Some(n) = node_map.get(tid) {
            if !n.detour_id.trim().is_empty() {
                walk(
                    &n.detour_id,
                    true,
                    depth + 1,
                    node_map,
                    group_map,
                    ordered,
                    added,
                    visiting,
                );
            }
        }
        visiting.remove(tid);
    }

    if !active_group_id.trim().is_empty() {
        walk(
            active_group_id,
            false,
            0,
            &node_map,
            &group_map,
            &mut ordered,
            &mut added,
            &mut visiting,
        );
    } else if !active_node_id.trim().is_empty() {
        walk(
            active_node_id,
            false,
            0,
            &node_map,
            &group_map,
            &mut ordered,
            &mut added,
            &mut visiting,
        );
    }
    ordered
}

fn outage_backoff_duration(attempt: i32, android_mode: bool) -> Duration {
    match attempt {
        i if i <= 1 => Duration::from_secs(30),
        2 => Duration::from_secs(60),
        _ => {
            if android_mode {
                Duration::from_secs(180)
            } else {
                Duration::from_secs(120)
            }
        }
    }
}

#[derive(Debug, Default)]
pub struct KillSwitchState {
    pub intended_active_tag: String,
    pub kill_switch_tripped: bool,
    pub kill_switch_failures: i32,
    pub kill_switch_reason: String,
    pub outage_active: bool,
    pub outage_all_timed_out: bool,
    pub recovery_attempt: i32,
    pub next_recovery_probe_at: Option<Instant>,
    pub next_recovery_probe_utc: Option<DateTime<Utc>>,
    pub last_kill_switch_check: Option<Instant>,
}

#[derive(Debug, Clone)]
pub struct OutageSnapshot {
    pub tripped: bool,
    pub outage_active: bool,
    pub all_timed_out: bool,
    pub reason: String,
    pub intended_tag: String,
    pub attempt: i32,
    pub next_probe_utc: Option<DateTime<Utc>>,
}

impl ApiServer {
    pub fn health_settings(&self) -> Result<HealthSettings, String> {
        let mut v = HealthSettings::default();
        if let Some(stored) = self
            .store
            .get_setting::<HealthSettings>("health.settings")
            .map_err(|e| e.to_string())?
        {
            v = stored;
            if v.interval_seconds < 15 {
                v.interval_seconds = 120;
            }
        }
        if !(2..=15).contains(&v.connect_timeout_seconds) {
            v.connect_timeout_seconds = DEFAULT_CONNECT_TIMEOUT_SEC;
        }
        if v.url.trim().is_empty() {
            v.url = DEFAULT_PROBE_URL.into();
        }
        if v.speed_down_url.trim().is_empty() {
            v.speed_down_url = DEFAULT_SPEED_DOWN_URL.into();
        }
        if v.speed_up_url.trim().is_empty() {
            v.speed_up_url = DEFAULT_SPEED_UP_URL.into();
        }
        if v.tolerance_ms <= 0 {
            v.tolerance_ms = 50;
        }
        if !(100..=10_000).contains(&v.high_latency_ms) {
            v.high_latency_ms = DEFAULT_HIGH_LATENCY_MS;
        }
        v.priority_rule = normalize_priority_rule(&v.priority_rule).to_string();
        Ok(v)
    }

    pub fn set_kill_switch_baseline(&self, active_tag: &str) {
        let mut ks = self.ks_mu.write().unwrap();
        if !active_tag.is_empty() && active_tag != BLOCK_OUTBOUND_TAG && active_tag != "direct" {
            ks.intended_active_tag = active_tag.to_string();
        }
        ks.kill_switch_tripped = false;
        ks.outage_active = false;
        ks.outage_all_timed_out = false;
        ks.kill_switch_failures = 0;
        ks.recovery_attempt = 0;
        ks.next_recovery_probe_at = None;
        ks.next_recovery_probe_utc = None;
        ks.kill_switch_reason.clear();
    }

    pub fn set_kill_switch_tripped(&self, intended_tag: &str, reason: &str) {
        let mut ks = self.ks_mu.write().unwrap();
        if !intended_tag.is_empty()
            && intended_tag != BLOCK_OUTBOUND_TAG
            && intended_tag != "direct"
        {
            ks.intended_active_tag = intended_tag.to_string();
        }
        ks.kill_switch_tripped = true;
        ks.outage_active = true;
        ks.kill_switch_reason = reason.to_string();
    }

    fn record_outage_backoff_with_delay(
        &self,
        intended_tag: &str,
        reason: &str,
        tripped: bool,
        all_timed_out: bool,
        override_delay: Option<Duration>,
    ) -> (i32, Duration) {
        let android_power = self.is_android_power_mode();
        let mut ks = self.ks_mu.write().unwrap();
        if !intended_tag.is_empty()
            && intended_tag != BLOCK_OUTBOUND_TAG
            && intended_tag != "direct"
        {
            ks.intended_active_tag = intended_tag.to_string();
        }
        ks.outage_active = true;
        ks.outage_all_timed_out = all_timed_out;
        ks.kill_switch_tripped = tripped;
        ks.kill_switch_reason = reason.to_string();
        ks.recovery_attempt += 1;
        let attempt = ks.recovery_attempt;
        let delay =
            override_delay.unwrap_or_else(|| outage_backoff_duration(attempt, android_power));
        ks.next_recovery_probe_at = Some(Instant::now() + delay);
        ks.next_recovery_probe_utc =
            Some(Utc::now() + chrono::Duration::seconds(delay.as_secs() as i64));
        (attempt, delay)
    }

    fn record_outage_backoff(
        &self,
        intended_tag: &str,
        reason: &str,
        tripped: bool,
        all_timed_out: bool,
    ) -> (i32, Duration) {
        self.record_outage_backoff_with_delay(intended_tag, reason, tripped, all_timed_out, None)
    }

    pub(crate) fn schedule_short_outage_retry(&self, delay: Duration) {
        let mut ks = self.ks_mu.write().unwrap();
        ks.next_recovery_probe_at = Some(Instant::now() + delay);
        ks.next_recovery_probe_utc =
            Some(Utc::now() + chrono::Duration::seconds(delay.as_secs() as i64));
    }

    pub fn reset_outage_backoff_for_network_change(&self) {
        let mut ks = self.ks_mu.write().unwrap();
        ks.next_recovery_probe_at = None;
        ks.next_recovery_probe_utc = None;
        ks.last_kill_switch_check = None;
    }

    pub fn clear_kill_switch(&self) {
        let mut ks = self.ks_mu.write().unwrap();
        *ks = KillSwitchState::default();
    }

    pub fn kill_switch_snapshot(&self) -> (bool, String, String) {
        let ks = self.ks_mu.read().unwrap();
        (
            ks.kill_switch_tripped,
            ks.kill_switch_reason.clone(),
            ks.intended_active_tag.clone(),
        )
    }

    pub fn outage_snapshot(&self) -> OutageSnapshot {
        let ks = self.ks_mu.read().unwrap();
        OutageSnapshot {
            tripped: ks.kill_switch_tripped,
            outage_active: ks.outage_active,
            all_timed_out: ks.outage_all_timed_out,
            reason: ks.kill_switch_reason.clone(),
            intended_tag: ks.intended_active_tag.clone(),
            attempt: ks.recovery_attempt,
            next_probe_utc: ks.next_recovery_probe_utc,
        }
    }

    fn reset_kill_switch_failures(&self) -> bool {
        let mut ks = self.ks_mu.write().unwrap();
        let was_outage = ks.kill_switch_tripped || ks.outage_active;
        ks.kill_switch_failures = 0;
        ks.recovery_attempt = 0;
        ks.next_recovery_probe_at = None;
        ks.next_recovery_probe_utc = None;
        ks.outage_active = false;
        ks.outage_all_timed_out = false;
        if ks.kill_switch_tripped || was_outage {
            ks.kill_switch_tripped = false;
            ks.kill_switch_reason.clear();
        }
        was_outage
    }

    fn increment_kill_switch_failures(&self) -> i32 {
        let mut ks = self.ks_mu.write().unwrap();
        ks.kill_switch_failures += 1;
        ks.kill_switch_failures
    }

    fn persist_group_delay_results(&self, delays: &HashMap<String, i32>) -> (String, i32) {
        let mut best_tag = String::new();
        let mut best_delay = 0i32;
        let mut batch_updates: Vec<NodeProbeMetricUpdate> = Vec::with_capacity(delays.len());
        for (tag, &d) in delays {
            if d <= 0 {
                continue;
            }
            if best_delay == 0 || d < best_delay {
                best_delay = d;
                best_tag = tag.clone();
            }
            if tag.starts_with("node-") && !tag.contains("--via-") {
                let nid = base_node_id_from_tag(tag);
                if !nid.is_empty() {
                    batch_updates.push(NodeProbeMetricUpdate {
                        id: nid,
                        latency_ms: Some(d),
                        ping_ms: None,
                        down_mbps: None,
                        up_mbps: None,
                    });
                }
            }
        }
        if !batch_updates.is_empty() {
            let _ = self.store.update_nodes_probe_metrics_batch(&batch_updates);
        }
        (best_tag, best_delay)
    }

    pub async fn find_healthy_selector_peer_with_timeout(
        &self,
        g: &Group,
        test_url: &str,
        mut timeout_ms: i32,
        clash: &ClashClient,
    ) -> (String, String, i32) {
        if g.node_ids.is_empty() {
            return (String::new(), String::new(), 0);
        }
        if timeout_ms <= 0 {
            timeout_ms = compute_probe_timeout_ms(DEFAULT_CONNECT_TIMEOUT_SEC, 0);
        }
        let orch = self.ensure_orchestrator();
        let mut cands: Vec<(String, String, i32)> = Vec::with_capacity(g.node_ids.len());
        for nid in &g.node_ids {
            let mut tag = node_tag(nid);
            if !g.detour_id.trim().is_empty() {
                let scoped = group_scoped_node_tag(nid, &g.id);
                if orch.has_loaded_tag(&scoped) {
                    tag = scoped;
                }
            }
            if orch.has_loaded_tag(&tag) {
                let prev_lat = self.store.get_node(nid).map(|n| n.latency).unwrap_or(0);
                cands.push((nid.clone(), tag, prev_lat));
            }
        }
        if cands.is_empty() {
            return (String::new(), String::new(), 0);
        }
        // Probe recently-healthy nodes first so wave 1 discovers a working peer quickly.
        cands.sort_by_key(|(_, _, lat)| {
            if *lat > 0 {
                (0u8, *lat)
            } else if *lat == 0 {
                (1u8, 0)
            } else {
                (2u8, i32::MAX)
            }
        });
        let sem = Arc::new(Semaphore::new(6));
        let mut join_set = tokio::task::JoinSet::new();
        for (nid, tag, _) in cands {
            let sem_c = Arc::clone(&sem);
            let clash_c = clash.clone();
            let url_c = test_url.to_string();
            join_set.spawn(async move {
                let _permit = sem_c.acquire_owned().await.ok();
                let is_relayed_tag = tag.contains("--via-");
                match clash_c.probe_delay(&tag, &url_c, timeout_ms).await {
                    Ok(d) if d > 0 => (nid, tag, Some(d), is_relayed_tag),
                    _ => (nid, tag, None, is_relayed_tag),
                }
            });
        }
        let mut best_nid = String::new();
        let mut best_tag = String::new();
        let mut best_delay = 0i32;
        let mut batch_updates: Vec<NodeProbeMetricUpdate> = Vec::new();
        while let Some(res_join) = join_set.join_next().await {
            if let Ok((nid, tag, delay_opt, is_relayed)) = res_join {
                if !is_relayed {
                    batch_updates.push(NodeProbeMetricUpdate {
                        id: nid.clone(),
                        latency_ms: Some(delay_opt.unwrap_or(-1)),
                        ping_ms: None,
                        down_mbps: None,
                        up_mbps: None,
                    });
                }
                if let Some(d) = delay_opt {
                    if best_delay == 0 || d < best_delay {
                        best_delay = d;
                        best_nid = nid;
                        best_tag = tag;
                    }
                }
            }
        }
        if !batch_updates.is_empty() {
            let _ = self.store.update_nodes_probe_metrics_batch(&batch_updates);
        }
        (best_nid, best_tag, best_delay)
    }

    /// Evicts stale sing-box URLTest history for a known failing member first, then performs a
    /// single atomic `/group/{tag}/delay` probe (one `PerformUpdateCheck()` instead of an N-wide
    /// interrupt storm). Falls back to per-member probing only if the group endpoint returns empty.
    pub async fn evict_and_refresh_auto_group(
        &self,
        g: &Group,
        g_tag: &str,
        failed_tag: Option<&str>,
        test_url: &str,
        mut timeout_ms: i32,
        clash: Option<&ClashClient>,
    ) -> (String, i32) {
        let Some(client) = clash else {
            return (String::new(), 0);
        };
        if timeout_ms <= 0 {
            timeout_ms = compute_probe_timeout_ms(DEFAULT_CONNECT_TIMEOUT_SEC, 0);
        }
        let orch = self.ensure_orchestrator();
        let failed_owned = failed_tag.map(|s| s.trim().to_string()).unwrap_or_default();
        let evict_timeout_ms = timeout_ms.max(2000);
        let hs = self.health_settings().unwrap_or_default();
        let trigger = effective_group_failover_trigger(g);
        let high_lat_ms = effective_group_high_latency_ms(g, &hs);
        let mut failed_confirmed_dead = false;

        // Step 1: If a specific member failed, probe it first with the real connect timeout.
        // If the member responds within the configured threshold, return immediately without
        // triggering a full group `PerformUpdateCheck()` storm on healthy nodes.
        if !failed_owned.is_empty() && orch.has_loaded_tag(&failed_owned) {
            let is_relayed = failed_owned.contains("--via-");
            let nid = base_node_id_from_tag(&failed_owned);
            match client
                .probe_delay(&failed_owned, test_url, evict_timeout_ms)
                .await
            {
                Ok(d) if d > 0 => {
                    if !is_relayed && !nid.is_empty() {
                        let _ = self.store.update_latency(&nid, d);
                    }
                    if trigger == "unavailable_only" || (d as i64) < high_lat_ms {
                        return (failed_owned, d);
                    }
                }
                _ => {
                    failed_confirmed_dead = true;
                    if !is_relayed && !nid.is_empty() {
                        let _ = self.store.update_latency(&nid, -1);
                    }
                }
            }
        }

        // Step 2: Single atomic group delay refresh (at most 1 PerformUpdateCheck()).
        // Native `load-balance` outbounds (`prismray-lb-<id>`) intentionally do not implement
        // adapter.OutboundGroup, so skip the guaranteed-404 `/group/{tag}/delay` round-trip.
        if !g_tag.is_empty() && !is_internal_lb_tag(g_tag) && orch.has_loaded_tag(g_tag) {
            if let Ok(Ok(delays)) = tokio::time::timeout(
                Duration::from_millis((timeout_ms + 2500) as u64),
                client.probe_group_delay(g_tag, test_url, timeout_ms),
            )
            .await
            {
                if !delays.is_empty() {
                    let (bt, bd) = self.persist_group_delay_results(&delays);
                    if bd > 0 {
                        let mut chosen = (bt, bd);
                        if let Ok(p_resp) = client.get_proxies(Duration::from_secs(2)).await {
                            if let Some(info) = p_resp.proxies.get(g_tag) {
                                let live_now = info.now.trim();
                                if let Some(&live_delay) = delays.get(live_now) {
                                    if live_delay > 0 {
                                        chosen = (live_now.to_string(), live_delay);
                                    }
                                }
                            }
                        }
                        if failed_confirmed_dead
                            && !failed_owned.is_empty()
                            && chosen.0 != failed_owned
                        {
                            orch.close_connections_for_tag(&failed_owned).await;
                        }
                        return chosen;
                    }
                }
            }
        }

        // Step 3: Fallback per-member probe only when the atomic group delay endpoint returned empty.
        let mut cands: Vec<(String, String, i32)> = Vec::with_capacity(g.node_ids.len());
        for nid in &g.node_ids {
            let mut tag = node_tag(nid);
            if !g.detour_id.trim().is_empty() {
                let scoped = group_scoped_node_tag(nid, &g.id);
                if orch.has_loaded_tag(&scoped) {
                    tag = scoped;
                }
            }
            if orch.has_loaded_tag(&tag) && tag != failed_owned {
                let prev_lat = self.store.get_node(nid).map(|n| n.latency).unwrap_or(0);
                cands.push((nid.clone(), tag, prev_lat));
            }
        }
        if cands.is_empty() {
            return (String::new(), 0);
        }

        cands.sort_by_key(|(_, _, lat)| {
            if *lat > 0 {
                (0u8, *lat)
            } else if *lat == 0 {
                (1u8, 0)
            } else {
                (2u8, i32::MAX)
            }
        });

        let waves = cands.len().div_ceil(6).max(1) as u64;
        let wave_budget_ms = waves
            .saturating_mul(timeout_ms.max(1000) as u64)
            .saturating_add(3000)
            .min(35_000);

        let sem = Arc::new(Semaphore::new(6));
        let mut join_set = tokio::task::JoinSet::new();
        for (nid, tag, _) in cands {
            let sem_c = Arc::clone(&sem);
            let clash_c = client.clone();
            let url_c = test_url.to_string();
            join_set.spawn(async move {
                let _permit = sem_c.acquire_owned().await.ok();
                let is_relayed_tag = tag.contains("--via-");
                match clash_c.probe_delay(&tag, &url_c, timeout_ms).await {
                    Ok(d) if d > 0 => (nid, tag, Some(d), is_relayed_tag),
                    _ => (nid, tag, None, is_relayed_tag),
                }
            });
        }

        let mut healthy_delays: HashMap<String, i32> = HashMap::new();
        let mut batch_updates: Vec<NodeProbeMetricUpdate> = Vec::new();
        let collect_fut = async {
            while let Some(res_join) = join_set.join_next().await {
                if let Ok((nid, tag, delay_opt, is_relayed)) = res_join {
                    if !is_relayed {
                        batch_updates.push(NodeProbeMetricUpdate {
                            id: nid,
                            latency_ms: Some(delay_opt.unwrap_or(-1)),
                            ping_ms: None,
                            down_mbps: None,
                            up_mbps: None,
                        });
                    }
                    if let Some(d) = delay_opt {
                        healthy_delays.insert(tag, d);
                    }
                }
            }
        };
        let _ = tokio::time::timeout(Duration::from_millis(wave_budget_ms), collect_fut).await;
        join_set.abort_all();
        if !batch_updates.is_empty() {
            let _ = self.store.update_nodes_probe_metrics_batch(&batch_updates);
        }

        let mut best_tag = String::new();
        let mut best_delay = 0i32;
        for (tag, &d) in &healthy_delays {
            if best_delay == 0 || d < best_delay {
                best_delay = d;
                best_tag = tag.clone();
            }
        }
        if best_delay > 0
            && failed_confirmed_dead
            && !failed_owned.is_empty()
            && best_tag != failed_owned
        {
            orch.close_connections_for_tag(&failed_owned).await;
        }
        (best_tag, best_delay)
    }

    pub async fn probe_group_with_fallback(
        &self,
        g: &Group,
        g_tag: &str,
        test_url: &str,
        timeout_ms: i32,
        clash: Option<&ClashClient>,
    ) -> (String, i32) {
        self.evict_and_refresh_auto_group(g, g_tag, None, test_url, timeout_ms, clash)
            .await
    }

    pub async fn revert_pinned_group_to_auto(&self, group_id: &str, reason: &str) -> bool {
        self.revert_pinned_group_to_auto_if_selected(group_id, None, reason)
            .await
    }

    pub async fn revert_pinned_group_to_auto_if_selected(
        &self,
        group_id: &str,
        expected_selected_node_id: Option<&str>,
        reason: &str,
    ) -> bool {
        if group_id.trim().is_empty() {
            return false;
        }
        let _op = self.op_mu.lock().await;
        let Ok(groups) = self.store.list_groups() else {
            return false;
        };
        for g in groups {
            if g.id != group_id {
                continue;
            }
            if let Some(expected) = expected_selected_node_id {
                if !expected.is_empty() && g.selected_node_id != expected {
                    return false;
                }
            }
            let strat = canonical_group_strategy(&g.strategy);
            if (strat != "urltest" && strat != "failover")
                || (!g.manual_pin && g.selected_node_id.trim().is_empty())
            {
                return false;
            }
            if self.store.set_group_selection(&g.id, "", false).is_err() {
                return false;
            }
            let orch = self.ensure_orchestrator();
            if orch
                .hot_switch(&group_tag(&g.id), &group_auto_tag(&g.id))
                .await
                .is_ok()
            {
                orch.append_log(
                    "system",
                    "warn",
                    &format!("策略组「{}」{}，已自动切回自动优选模式", g.name, reason),
                );
                return true;
            }
            return false;
        }
        false
    }

    pub async fn probe_upstream_detour_groups(
        &self,
        active_node_id: &str,
        active_group_id: &str,
        test_url: &str,
        hs: &HealthSettings,
        clash: Option<&ClashClient>,
    ) {
        let mut visited = HashSet::new();
        self.probe_upstream_detour_groups_dedup(
            active_node_id,
            active_group_id,
            test_url,
            hs,
            clash,
            &mut visited,
        )
        .await;
    }

    pub async fn probe_upstream_detour_groups_dedup(
        &self,
        active_node_id: &str,
        active_group_id: &str,
        test_url: &str,
        hs: &HealthSettings,
        clash: Option<&ClashClient>,
        visited: &mut HashSet<String>,
    ) {
        let Some(client) = clash else {
            return;
        };
        let all_nodes = self.store.list_nodes();
        let Ok(all_groups) = self.store.list_groups() else {
            return;
        };
        let upstream = collect_upstream_detour_groups(
            active_node_id,
            active_group_id,
            &all_nodes,
            &all_groups,
        );
        if upstream.is_empty() {
            return;
        }
        let orch = self.ensure_orchestrator();
        for ug in upstream {
            if !visited.insert(ug.id.clone()) {
                continue;
            }
            let hops = detour_chain_hops_for_group(&ug, &all_nodes, &all_groups);
            let timeout_ms = compute_probe_timeout_ms(hs.connect_timeout_seconds, hops);
            match canonical_group_strategy(&ug.strategy).as_str() {
                "urltest" | "failover" => {
                    if ug.manual_pin && !ug.selected_node_id.trim().is_empty() {
                        let pin_tag = group_tag(&ug.id);
                        if matches!(
                            client.probe_delay(&pin_tag, test_url, timeout_ms).await,
                            Ok(d) if d > 0
                        ) {
                            continue;
                        }
                        let _ = self
                            .revert_pinned_group_to_auto(&ug.id, "前置中转手动锁定节点不可达")
                            .await;
                    }
                    let _ = self
                        .probe_group_with_fallback(
                            &ug,
                            &group_auto_tag(&ug.id),
                            test_url,
                            timeout_ms,
                            Some(client),
                        )
                        .await;
                }
                "selector"
                    if effective_group_auto_failover(&ug, hs.failover) && ug.node_ids.len() > 1 =>
                {
                    if matches!(
                        client.probe_delay(&group_tag(&ug.id), test_url, timeout_ms).await,
                        Ok(d) if d > 0
                    ) {
                        continue;
                    }
                    let (best_nid, best_tag, best_delay) = self
                        .find_healthy_selector_peer_with_timeout(&ug, test_url, timeout_ms, client)
                        .await;
                    if best_delay > 0 {
                        if let Err(err) = orch.hot_switch(&group_tag(&ug.id), &best_tag).await {
                            orch.append_log(
                                "system",
                                "warn",
                                &format!(
                                    "前置中转组「{}」主节点不可达，但切换至 {} 失败：{err}",
                                    ug.name, best_tag
                                ),
                            );
                        } else {
                            let _ = self.store.set_group_selection(&ug.id, &best_nid, false);
                            orch.append_log(
                                "system",
                                "warn",
                                &format!(
                                    "前置中转组「{}」主节点不可达，已自动切换至 {} ({}ms)",
                                    ug.name, best_tag, best_delay
                                ),
                            );
                        }
                    }
                }
                "loadbalance" => {
                    let lb_tag = group_lb_tag(&ug.id);
                    if orch.has_loaded_tag(&lb_tag) {
                        let _ = orch
                            .refresh_native_lb(
                                Some(&lb_tag),
                                Duration::from_millis((timeout_ms + 3000) as u64),
                            )
                            .await;
                    }
                }
                _ => {}
            }
        }
    }

    pub async fn refresh_affected_native_lb_groups(
        &self,
        results: &HashMap<String, ProbeResult>,
        timeout_ms: i32,
    ) {
        if results.is_empty() {
            return;
        }
        let has_real_probe = results.values().any(|r| r.mode != "ping");
        if !has_real_probe {
            return;
        }
        let orch = self.ensure_orchestrator();
        if !orch.status().running {
            return;
        }
        let Ok(groups) = self.store.list_groups() else {
            return;
        };
        let dur = Duration::from_millis((timeout_ms.max(2000) + 3500) as u64);
        for g in groups {
            if canonical_group_strategy(&g.strategy) != "loadbalance" {
                continue;
            }
            if !g.node_ids.iter().any(|nid| results.contains_key(nid)) {
                continue;
            }
            let lb_tag = group_lb_tag(&g.id);
            if orch.has_loaded_tag(&lb_tag) {
                let _ = orch.refresh_native_lb(Some(&lb_tag), dur).await;
            }
        }
    }

    pub async fn maybe_recover_outage_from_manual_probe(
        self: &Arc<Self>,
        results: &HashMap<String, ProbeResult>,
    ) {
        if results.is_empty() {
            return;
        }
        let snap = self.outage_snapshot();
        if !snap.tripped && !snap.outage_active {
            return;
        }
        let orch = self.ensure_orchestrator();
        let st = orch.status();
        if !st.running {
            return;
        }
        let rs = self.runtime_state();
        let mut target_tag = snap.intended_tag;
        if target_tag.is_empty() && st.active_tag != BLOCK_OUTBOUND_TAG && st.active_tag != "direct"
        {
            target_tag = st.active_tag.clone();
        }
        if target_tag.is_empty() || target_tag == BLOCK_OUTBOUND_TAG || target_tag == "direct" {
            return;
        }

        let is_real_probe_ok =
            |res: &ProbeResult| res.mode != "ping" && res.error.is_empty() && res.latency_ms > 0;

        let mut healthy_active = false;
        let mut healthy_node_id = String::new();
        let mut healthy_delay = 0i64;
        let mut active_group_opt: Option<Group> = None;
        if !rs.active_group_id.is_empty() {
            if let Ok(groups) = self.store.list_groups() {
                if let Some(g) = groups.into_iter().find(|g| g.id == rs.active_group_id) {
                    for nid in &g.node_ids {
                        if let Some(res) = results.get(nid) {
                            if is_real_probe_ok(res)
                                && (!healthy_active || res.latency_ms < healthy_delay)
                            {
                                healthy_active = true;
                                healthy_node_id = nid.clone();
                                healthy_delay = res.latency_ms;
                            }
                        }
                    }
                    active_group_opt = Some(g);
                }
            }
        } else if !rs.active_node_id.is_empty() {
            if let Some(res) = results.get(&rs.active_node_id) {
                if is_real_probe_ok(res) {
                    healthy_active = true;
                    healthy_node_id = rs.active_node_id.clone();
                    healthy_delay = res.latency_ms;
                }
            }
        }

        if healthy_active {
            // For active selector groups, ensure the selector itself actually points to the healthy node.
            if let Some(ref ag) = active_group_opt {
                if canonical_group_strategy(&ag.strategy) == "selector"
                    && ag.selected_node_id != healthy_node_id
                {
                    let hs = self.health_settings().unwrap_or_default();
                    if !effective_group_auto_failover(ag, hs.failover) {
                        return;
                    }
                    let mut next_tag = node_tag(&healthy_node_id);
                    if !ag.detour_id.trim().is_empty() {
                        let scoped = group_scoped_node_tag(&healthy_node_id, &ag.id);
                        if orch.has_loaded_tag(&scoped) {
                            next_tag = scoped;
                        }
                    }
                    if orch
                        .hot_switch(&group_tag(&ag.id), &next_tag)
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let _ = self
                        .store
                        .set_group_selection(&ag.id, &healthy_node_id, false);
                }
            }
            if let Some(ref ag) = active_group_opt {
                if canonical_group_strategy(&ag.strategy) == "loadbalance" {
                    let lb_tag = group_lb_tag(&ag.id);
                    if orch.has_loaded_tag(&lb_tag) {
                        let _ = orch
                            .refresh_native_lb(Some(&lb_tag), Duration::from_secs(6))
                            .await;
                    }
                }
            }
            let need_switch = snap.tripped
                || snap.outage_active
                || st.active_tag == BLOCK_OUTBOUND_TAG
                || (st.active_tag == "direct" && target_tag != "direct")
                || orch.has_selector_drift();
            if need_switch {
                let proxy_res = orch.hot_switch("proxy", &target_tag).await;
                let lb_res = orch.restore_all_lb_shards().await;
                if proxy_res.is_ok() && lb_res.is_ok() {
                    self.reset_kill_switch_failures();
                    self.set_kill_switch_baseline(&target_tag);
                    orch.append_log(
                        "system",
                        "info",
                        &format!(
                            "手动测速确认可用节点 {} ({}ms)，已自动清除异常态并恢复 {}",
                            node_tag(&healthy_node_id),
                            healthy_delay,
                            target_tag
                        ),
                    );
                } else {
                    self.schedule_short_outage_retry(Duration::from_secs(5));
                    orch.append_log(
                        "system",
                        "warn",
                        &format!(
                            "手动测速确认可用节点 {} ({}ms)，但选择器恢复未全部确认（proxy={:?}, lb={:?}），保持异常态并将在稍后自动重试",
                            node_tag(&healthy_node_id),
                            healthy_delay,
                            proxy_res.err(),
                            lb_res.err()
                        ),
                    );
                }
            } else {
                self.reset_kill_switch_failures();
            }
            return;
        }

        let all_nodes = self.store.list_nodes();
        let all_groups = self.store.list_groups().unwrap_or_default();
        for ug in collect_upstream_detour_groups(
            &rs.active_node_id,
            &rs.active_group_id,
            &all_nodes,
            &all_groups,
        ) {
            for nid in ug.node_ids {
                if let Some(res) = results.get(&nid) {
                    if is_real_probe_ok(res) {
                        self.reset_outage_backoff_for_network_change();
                        let s_bg = Arc::clone(self);
                        tokio::spawn(async move {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(20),
                                s_bg.try_evaluate_outage_once(),
                            )
                            .await;
                        });
                        return;
                    }
                }
            }
        }
    }

    pub async fn maintain_kill_switch(&self) {
        let orch = self.ensure_orchestrator();
        let st = orch.status();
        if st.running && orch.has_selector_drift() {
            let in_outage = {
                let ks = self.ks_mu.read().unwrap();
                ks.outage_active || ks.kill_switch_tripped
            };
            if !in_outage {
                let _ = orch.reconcile_selector_drift().await;
            }
        }
        let android_passive = self.is_android_power_mode();
        let is_openwrt = self.is_openwrt_router_mode();
        let now = Instant::now();
        {
            let mut ks = self.ks_mu.write().unwrap();
            let in_outage = ks.outage_active || ks.kill_switch_tripped;
            let failing = ks.kill_switch_failures > 0;
            if in_outage {
                if st.running {
                    if let Some(next_at) = ks.next_recovery_probe_at {
                        if now < next_at {
                            return;
                        }
                    }
                }
            } else if failing {
                let interval = if android_passive {
                    Duration::from_secs(20)
                } else {
                    Duration::from_secs(15)
                };
                if st.running {
                    if let Some(last) = ks.last_kill_switch_check {
                        if now.saturating_duration_since(last) < interval {
                            return;
                        }
                    }
                }
            } else {
                if android_passive && st.running {
                    return;
                }
                let healthy_interval = if is_openwrt {
                    Duration::from_secs(180)
                } else {
                    Duration::from_secs(60)
                };
                if st.running {
                    if let Some(last) = ks.last_kill_switch_check {
                        if now.saturating_duration_since(last) < healthy_interval {
                            return;
                        }
                    }
                }
            }
            ks.last_kill_switch_check = Some(now);
        }
        self.evaluate_outage_once().await;
    }

    pub async fn try_evaluate_outage_once(&self) {
        let Ok(_eval_guard) = self.outage_eval_mu.try_lock() else {
            return;
        };
        let skip = {
            let ks = self.ks_mu.read().unwrap();
            let in_outage = ks.outage_active || ks.kill_switch_tripped;
            in_outage
                && ks
                    .next_recovery_probe_at
                    .map(|t| Instant::now() < t)
                    .unwrap_or(false)
        };
        if skip {
            return;
        }
        self.evaluate_outage_once_locked().await;
    }

    pub async fn evaluate_outage_once(&self) {
        let _eval_guard = self.outage_eval_mu.lock().await;
        self.evaluate_outage_once_locked().await;
    }

    async fn evaluate_outage_once_locked(&self) {
        let Ok(profile) = self.routing_profile() else {
            return;
        };
        let rs = self.runtime_state();
        let orch = self.ensure_orchestrator();
        let st = orch.status();
        let outage_pol = profile.effective_outage_policy();

        if !rs.want_running || profile.mode == "direct" {
            let snap = self.outage_snapshot();
            if snap.tripped || snap.outage_active {
                if rs.want_running && st.running && !snap.intended_tag.is_empty() {
                    let proxy_res = orch.hot_switch("proxy", &snap.intended_tag).await;
                    let lb_res = orch.restore_all_lb_shards().await;
                    if proxy_res.is_ok() && lb_res.is_ok() {
                        self.clear_kill_switch();
                    } else {
                        self.schedule_short_outage_retry(Duration::from_secs(5));
                        orch.append_log(
                            "system",
                            "warn",
                            &format!(
                                "切换直连/停止异常态时选择器恢复失败（proxy={:?}, lb={:?}），稍后自动重试",
                                proxy_res.err(),
                                lb_res.err()
                            ),
                        );
                    }
                } else {
                    self.clear_kill_switch();
                }
            }
            return;
        }

        if !st.running {
            if self.mode() == MODE_ANDROID && self.effective_protect_path().is_empty() {
                self.set_want_running_state(false);
                return;
            }
            let rec_err = {
                let _op = self.op_mu.lock().await;
                if self.runtime_state().want_running && !orch.status().running {
                    self.reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
                        .await
                        .err()
                } else {
                    None
                }
            };
            if let Some(err) = rec_err {
                if outage_pol == "kill_switch" {
                    self.record_outage_backoff(
                        "",
                        "代理核心异常退出，Kill Switch 已激活防直连保护",
                        true,
                        false,
                    );
                    orch.append_log(
                        "system",
                        "error",
                        &format!(
                            "Kill Switch active after unexpected core exit: {}",
                            err.message
                        ),
                    );
                }
            }
            return;
        }

        let (_, _, intended) = self.kill_switch_snapshot();
        let mut probe_tag = intended;
        if probe_tag.is_empty() && st.active_tag != BLOCK_OUTBOUND_TAG && st.active_tag != "direct"
        {
            probe_tag = st.active_tag.clone();
        }
        if probe_tag.is_empty() || probe_tag == BLOCK_OUTBOUND_TAG || probe_tag == "direct" {
            if st.active_tag == BLOCK_OUTBOUND_TAG && outage_pol == "kill_switch" {
                self.record_outage_backoff(
                    "",
                    "无可用代理出站，Kill Switch 已阻断代理流量防止直连泄漏",
                    true,
                    true,
                );
            }
            return;
        }
        let Some(clash) = orch.clash_client() else {
            return;
        };

        let hs = self.health_settings().unwrap_or_default();
        let test_url = if hs.url.trim().is_empty() {
            DEFAULT_PROBE_URL.to_string()
        } else {
            hs.url.trim().to_string()
        };

        let all_nodes = self.store.list_nodes();
        let all_groups = self.store.list_groups().unwrap_or_default();
        let active_group = if !rs.active_group_id.is_empty() {
            all_groups
                .iter()
                .find(|g| g.id == rs.active_group_id)
                .cloned()
        } else {
            None
        };

        let restore_healthy = |detail_tag: String, delay: i32| {
            let probe_tag_c = probe_tag.clone();
            let active_tag_c = st.active_tag.clone();
            let orch_c = Arc::clone(&orch);
            let active_lb_tag = active_group
                .as_ref()
                .filter(|g| canonical_group_strategy(&g.strategy) == "loadbalance")
                .map(|g| group_lb_tag(&g.id));
            async move {
                let snap = self.outage_snapshot();
                let need_switch = snap.tripped
                    || snap.outage_active
                    || active_tag_c == BLOCK_OUTBOUND_TAG
                    || (active_tag_c == "direct" && probe_tag_c != "direct")
                    || orch_c.has_selector_drift();
                if need_switch {
                    if let Some(ref lb_tag) = active_lb_tag {
                        if orch_c.has_loaded_tag(lb_tag) {
                            let _ = orch_c
                                .refresh_native_lb(Some(lb_tag), Duration::from_secs(6))
                                .await;
                        }
                    }
                    let proxy_res = orch_c.hot_switch("proxy", &probe_tag_c).await;
                    let lb_res = orch_c.restore_all_lb_shards().await;
                    if proxy_res.is_ok() && lb_res.is_ok() {
                        self.reset_kill_switch_failures();
                        self.set_kill_switch_baseline(&probe_tag_c);
                        orch_c.append_log(
                            "system",
                            "info",
                            &format!(
                                "代理连接已自动恢复：主代理已切回 {probe_tag_c}（可用节点 {detail_tag}，{delay}ms）"
                            ),
                        );
                    } else {
                        self.schedule_short_outage_retry(Duration::from_secs(5));
                        orch_c.append_log(
                            "system",
                            "warn",
                            &format!(
                                "探测到可用节点 {detail_tag} ({delay}ms)，但选择器恢复未全部确认（proxy={:?}, lb={:?}），保持异常态并将在稍后自动重试",
                                proxy_res.err(),
                                lb_res.err()
                            ),
                        );
                    }
                } else {
                    self.reset_kill_switch_failures();
                }
            }
        };

        self.probe_upstream_detour_groups(
            &rs.active_node_id,
            &rs.active_group_id,
            &test_url,
            &hs,
            Some(&clash),
        )
        .await;

        let mut all_group_timed_out = false;
        if let Some(ref ag) = active_group {
            let group_hops = detour_chain_hops_for_group(ag, &all_nodes, &all_groups);
            let timeout_ms = compute_probe_timeout_ms(hs.connect_timeout_seconds, group_hops);
            match canonical_group_strategy(&ag.strategy).as_str() {
                "urltest" | "failover" => {
                    if ag.manual_pin || !ag.selected_node_id.trim().is_empty() {
                        if let Ok(delay) =
                            clash.probe_delay(&probe_tag, &test_url, timeout_ms).await
                        {
                            if delay > 0 {
                                restore_healthy(probe_tag.clone(), delay).await;
                                return;
                            }
                        }
                        let _ = self
                            .revert_pinned_group_to_auto(&ag.id, "探测到当前选定节点不可达")
                            .await;
                    }
                    let auto_tag = group_auto_tag(&ag.id);
                    let (best_tag, best_delay) = self
                        .probe_group_with_fallback(
                            ag,
                            &auto_tag,
                            &test_url,
                            timeout_ms,
                            Some(&clash),
                        )
                        .await;
                    if best_delay > 0 {
                        restore_healthy(best_tag, best_delay).await;
                        return;
                    }
                    all_group_timed_out = true;
                }
                "selector" => {
                    if let Ok(delay) = clash.probe_delay(&probe_tag, &test_url, timeout_ms).await {
                        if delay > 0 {
                            restore_healthy(probe_tag.clone(), delay).await;
                            return;
                        }
                    }
                    if effective_group_auto_failover(ag, hs.failover) && ag.node_ids.len() > 1 {
                        let (best_nid, best_tag, best_delay) = self
                            .find_healthy_selector_peer_with_timeout(
                                ag, &test_url, timeout_ms, &clash,
                            )
                            .await;
                        if best_delay > 0 {
                            if let Err(err) = orch.hot_switch(&group_tag(&ag.id), &best_tag).await {
                                self.schedule_short_outage_retry(Duration::from_secs(5));
                                orch.append_log(
                                    "system",
                                    "warn",
                                    &format!(
                                        "策略组「{}」探测到可用节点 {} ({}ms)，但选择器切换失败（{err}），保持异常态并将在稍后自动重试",
                                        ag.name, best_tag, best_delay
                                    ),
                                );
                                return;
                            }
                            let _ = self.store.set_group_selection(&ag.id, &best_nid, false);
                            orch.append_log(
                                "system",
                                "warn",
                                &format!(
                                    "策略组「{}」主节点不可达，已自动故障切换至 {} ({}ms)",
                                    ag.name, best_tag, best_delay
                                ),
                            );
                            restore_healthy(best_tag, best_delay).await;
                            return;
                        }
                        all_group_timed_out = true;
                    }
                }
                _ => {
                    let lb_tag = group_lb_tag(&ag.id);
                    let target_probe_tag = if orch.has_loaded_tag(&lb_tag) {
                        lb_tag
                    } else {
                        group_tag(&ag.id)
                    };
                    let (best_tag, best_delay) = self
                        .probe_group_with_fallback(
                            ag,
                            &target_probe_tag,
                            &test_url,
                            timeout_ms,
                            Some(&clash),
                        )
                        .await;
                    if best_delay > 0 {
                        restore_healthy(best_tag, best_delay).await;
                        return;
                    }
                    all_group_timed_out = true;
                }
            }
        } else {
            let node_hops =
                detour_chain_hops_for_node(&rs.active_node_id, "", &all_nodes, &all_groups);
            let timeout_ms = compute_probe_timeout_ms(hs.connect_timeout_seconds, node_hops);
            if let Ok(delay) = clash.probe_delay(&probe_tag, &test_url, timeout_ms).await {
                if delay > 0 {
                    restore_healthy(probe_tag.clone(), delay).await;
                    return;
                }
            }
        }

        let failures = self.increment_kill_switch_failures();
        if failures < 2 {
            return;
        }

        match outage_pol {
            "kill_switch" => {
                let (was_tripped, _, _) = self.kill_switch_snapshot();
                let need_enforce = !was_tripped
                    || st.active_tag != BLOCK_OUTBOUND_TAG
                    || orch.has_selector_drift();
                if need_enforce {
                    let proxy_res = orch.hot_switch("proxy", BLOCK_OUTBOUND_TAG).await;
                    let lb_res = if let Some(gid) = probe_tag.strip_prefix("group-") {
                        orch.set_lb_shards_blocked(gid, true).await
                    } else {
                        orch.block_all_lb_shards().await
                    };
                    let _ = clash.close_all_connections(Duration::from_secs(3)).await;
                    if proxy_res.is_ok() && lb_res.is_ok() {
                        let reason = format!(
                            "当前代理出站 ({probe_tag}) 全部节点连续探测不可达，Kill Switch 已阻断代理流量并持续后台自动复测"
                        );
                        let (attempt, delay) = self.record_outage_backoff(
                            &probe_tag,
                            &reason,
                            true,
                            all_group_timed_out,
                        );
                        orch.append_log(
                            "system",
                            "error",
                            &format!(
                                "{reason}（第 {attempt} 次复测将于 {}s 后执行）",
                                delay.as_secs()
                            ),
                        );
                    } else {
                        let reason = format!(
                            "当前代理出站 ({probe_tag}) 全部节点连续探测不可达，但 Kill Switch 选择器切换未全部确认（proxy={:?}, lb={:?}），正在重试阻断",
                            proxy_res.err(),
                            lb_res.err()
                        );
                        let (_, delay) = self.record_outage_backoff_with_delay(
                            &probe_tag,
                            &reason,
                            false,
                            all_group_timed_out,
                            Some(Duration::from_secs(5)),
                        );
                        orch.append_log(
                            "system",
                            "error",
                            &format!("{reason}（将在 {}s 后重试）", delay.as_secs()),
                        );
                    }
                } else {
                    let reason = format!(
                        "当前代理出站 ({probe_tag}) 全部节点连续探测不可达，Kill Switch 已阻断代理流量并持续后台自动复测"
                    );
                    let (attempt, delay) =
                        self.record_outage_backoff(&probe_tag, &reason, true, all_group_timed_out);
                    orch.append_log(
                        "system",
                        "warn",
                        &format!(
                            "全组自动复测第 {attempt} 次仍全部超时，将在 {}s 后继续探测恢复",
                            delay.as_secs()
                        ),
                    );
                }
            }
            "direct_fallback" => {
                let was_outage = self.outage_snapshot().outage_active;
                let need_enforce =
                    st.active_tag != "direct" || orch.has_selector_drift() || !was_outage;
                let mut enforced = true;
                if need_enforce {
                    let proxy_res = orch.hot_switch("proxy", "direct").await;
                    let lb_res = if let Some(gid) = probe_tag.strip_prefix("group-") {
                        orch.set_lb_shards_direct(gid).await
                    } else {
                        orch.direct_all_lb_shards().await
                    };
                    if proxy_res.is_err() || lb_res.is_err() {
                        enforced = false;
                        let reason = format!(
                            "当前代理出站 ({probe_tag}) 全部节点不可达，但回落直连选择器切换未全部确认（proxy={:?}, lb={:?}），正在重试",
                            proxy_res.err(),
                            lb_res.err()
                        );
                        let (_, delay) = self.record_outage_backoff_with_delay(
                            &probe_tag,
                            &reason,
                            false,
                            all_group_timed_out,
                            Some(Duration::from_secs(5)),
                        );
                        orch.append_log(
                            "system",
                            "warn",
                            &format!("{reason}（将在 {}s 后重试）", delay.as_secs()),
                        );
                    }
                }
                if enforced {
                    let reason = format!(
                        "当前代理出站 ({probe_tag}) 全部节点不可达，已按兜底策略临时回落直连，后台持续自动复测恢复中"
                    );
                    let (attempt, delay) =
                        self.record_outage_backoff(&probe_tag, &reason, false, all_group_timed_out);
                    if !was_outage {
                        orch.append_log(
                            "system",
                            "warn",
                            &format!("{reason}（下次复测：{}s 后）", delay.as_secs()),
                        );
                    } else {
                        orch.append_log(
                            "system",
                            "warn",
                            &format!(
                                "直连兜底中：第 {attempt} 次全组自动复测仍超时，{}s 后重试",
                                delay.as_secs()
                            ),
                        );
                    }
                }
            }
            _ => {
                let snap = self.outage_snapshot();
                let mut keep_tripped = false;
                let mut override_delay = None;
                if snap.tripped
                    || st.active_tag == BLOCK_OUTBOUND_TAG
                    || (st.active_tag == "direct" && probe_tag != "direct")
                    || orch.has_selector_drift()
                {
                    let proxy_res = orch.hot_switch("proxy", &probe_tag).await;
                    let lb_res = orch.restore_all_lb_shards().await;
                    if proxy_res.is_err() || lb_res.is_err() {
                        keep_tripped = snap.tripped || st.active_tag == BLOCK_OUTBOUND_TAG;
                        override_delay = Some(Duration::from_secs(5));
                        orch.append_log(
                            "system",
                            "warn",
                            &format!(
                                "切换至持续重试模式时选择器恢复未全部确认（proxy={:?}, lb={:?}），稍后自动重试",
                                proxy_res.err(),
                                lb_res.err()
                            ),
                        );
                    }
                }
                let reason = format!(
                    "当前代理出站 ({probe_tag}) 全部节点不可达，保持当前策略组重试并由后台持续自动复测"
                );
                let (attempt, delay) = self.record_outage_backoff_with_delay(
                    &probe_tag,
                    &reason,
                    keep_tripped,
                    all_group_timed_out,
                    override_delay,
                );
                if !snap.outage_active {
                    orch.append_log(
                        "system",
                        "warn",
                        &format!("{reason}（下次复测：{}s 后）", delay.as_secs()),
                    );
                } else {
                    orch.append_log(
                        "system",
                        "warn",
                        &format!(
                            "持续重试中：第 {attempt} 次全组自动复测仍超时，{}s 后重试",
                            delay.as_secs()
                        ),
                    );
                }
            }
        }
    }

    async fn probe_group_member_smart(
        &self,
        g: &Group,
        node: &Node,
        test_url: &str,
    ) -> Result<i64, String> {
        let orch = self.ensure_orchestrator();
        let mut tag = node_tag(&node.id);
        if !g.detour_id.trim().is_empty() {
            let scoped = group_scoped_node_tag(&node.id, &g.id);
            if orch.has_loaded_tag(&scoped) {
                tag = scoped;
            }
        }
        if orch.has_loaded_tag(&tag) {
            let hs = self.health_settings().unwrap_or_default();
            let all_nodes = self.store.list_nodes();
            let all_groups = self.store.list_groups().unwrap_or_default();
            let hops = detour_chain_hops_for_node(&node.id, &g.id, &all_nodes, &all_groups);
            let timeout_ms = compute_probe_timeout_ms(hs.connect_timeout_seconds, hops);
            let is_relayed_tag = tag.contains("--via-");
            match orch.probe_proxy_delay(&tag, test_url, timeout_ms).await {
                Ok(d) if d > 0 => {
                    if !is_relayed_tag {
                        let _ = self.store.update_latency(&node.id, d);
                    }
                    return Ok(d as i64);
                }
                Ok(_) => {}
                Err(e) => {
                    if !is_relayed_tag {
                        let _ = self.store.update_latency(&node.id, -1);
                    }
                    return Err(e);
                }
            }
        }
        self.probe_single_node(node, test_url).await
    }

    async fn refresh_listener_health(&self, v: &HealthSettings) -> Result<(), String> {
        let listeners = self.store.list_listeners();
        let mut needed = Vec::new();
        let mut seen = HashSet::new();
        for l in listeners {
            if !l.enabled {
                continue;
            }
            for id in l.node_ids {
                if seen.insert(id.clone()) {
                    if let Some(n) = self.store.get_node(&id) {
                        needed.push(n);
                    }
                }
            }
        }
        if needed.is_empty() {
            return Ok(());
        }
        let all_nodes = self.store.list_nodes();
        let all_groups = self.store.list_groups().unwrap_or_default();
        let env = self.probe_env_options();
        let results = self
            .ensure_orchestrator()
            .probe_nodes_with_options(
                &needed,
                ProbeOptions {
                    mode: "urltest".into(),
                    test_url: v.url.clone(),
                    local_dns: env.local_dns,
                    android_mode: env.android_mode,
                    protect_path: env.protect_path,
                    android_netif_path: env.android_netif_path,
                    default_mark: env.default_mark,
                    default_interface: env.default_interface,
                    disable_ipv6: env.disable_ipv6,
                    timeout: Duration::from_millis(compute_probe_timeout_ms(
                        v.connect_timeout_seconds,
                        1,
                    ) as u64),
                    all_nodes,
                    all_groups,
                    ..Default::default()
                },
            )
            .await;
        let mut batch_updates = Vec::new();
        for n in &needed {
            if let Some(res) = results.get(&n.id) {
                if res.error.is_empty() && res.latency_ms >= 0 {
                    batch_updates.push(NodeProbeMetricUpdate {
                        id: n.id.clone(),
                        latency_ms: Some(res.latency_ms as i32),
                        ping_ms: None,
                        down_mbps: None,
                        up_mbps: None,
                    });
                }
            }
        }
        if !batch_updates.is_empty() {
            let _ = self.store.update_nodes_probe_metrics_batch(&batch_updates);
        }
        Ok(())
    }

    pub async fn maintain_health(self: &Arc<Self>) {
        let Ok(mut v) = self.health_settings() else {
            return;
        };
        if v.interval_seconds < 15 {
            v.interval_seconds = 120;
        }
        {
            let mut last_h = self.last_health_mu.lock().unwrap();
            if let Some(ts) = *last_h {
                if ts.elapsed() < Duration::from_secs(v.interval_seconds as u64) {
                    return;
                }
            }
            *last_h = Some(Instant::now());
        }
        let rs = self.runtime_state();
        if !rs.want_running {
            return;
        }
        let running = self.ensure_orchestrator().status().running;
        if running {
            match self.refresh_listener_health(&v).await {
                Ok(()) => self.set_listener_health_state(""),
                Err(e) => self.set_listener_health_state(&e),
            }
        }
        if v.recover
            && !running
            && (!rs.active_node_id.is_empty() || !rs.active_group_id.is_empty())
        {
            if self.mode() == MODE_ANDROID && self.effective_protect_path().is_empty() {
                self.set_want_running_state(false);
                return;
            }
            let _op = self.op_mu.lock().await;
            let cur = self.runtime_state();
            if !cur.active_group_id.is_empty() {
                let _ = self
                    .reconcile_runtime("", &cur.active_group_id, cur.tun_enabled)
                    .await;
            } else if !cur.active_node_id.is_empty()
                && self.store.get_node(&cur.active_node_id).is_some()
            {
                let _ = self
                    .reconcile_runtime(&cur.active_node_id, "", cur.tun_enabled)
                    .await;
            }
        }

        // Collect the primary active group plus secondary groups referenced by active
        // custom routing rules or enabled listeners so background health checks keep all
        // active strategy groups fresh even under low traffic.
        let mut watch_group_ids: Vec<String> = Vec::new();
        let mut seen_gids: HashSet<String> = HashSet::new();
        if !rs.active_group_id.is_empty() && seen_gids.insert(rs.active_group_id.clone()) {
            watch_group_ids.push(rs.active_group_id.clone());
        }
        if let Ok(profile) = self.routing_profile() {
            if profile.custom_rules_enabled_or_default() {
                for r in &profile.custom_rules {
                    if !r.enabled {
                        continue;
                    }
                    let ob = r.outbound.trim();
                    if let Some(gid) = ob.strip_prefix("group-") {
                        if !gid.is_empty() && seen_gids.insert(gid.to_string()) {
                            watch_group_ids.push(gid.to_string());
                        }
                    } else if !ob.is_empty()
                        && !matches!(
                            ob.to_ascii_lowercase().as_str(),
                            "direct" | "proxy" | "block" | "block-out"
                        )
                        && seen_gids.insert(ob.to_string())
                    {
                        watch_group_ids.push(ob.to_string());
                    }
                }
            }
        }
        for l in self.store.list_listeners() {
            if l.enabled {
                let gid = l.target_group_id.trim();
                if !gid.is_empty() && seen_gids.insert(gid.to_string()) {
                    watch_group_ids.push(gid.to_string());
                }
            }
        }

        if !watch_group_ids.is_empty() {
            if let Ok(groups) = self.store.list_groups() {
                let all_nodes = self.store.list_nodes();
                let orch = self.ensure_orchestrator();
                let clash = orch.clash_client();
                for gid in watch_group_ids {
                    let Some(g) = groups.iter().find(|item| item.id == gid).cloned() else {
                        continue;
                    };
                    let is_primary = g.id == rs.active_group_id;
                    let strat = canonical_group_strategy(&g.strategy);
                    if strat == "urltest" || strat == "failover" {
                        let trigger = effective_group_failover_trigger(&g);
                        let high_lat_ms = effective_group_high_latency_ms(&g, &v);
                        let hops = detour_chain_hops_for_group(&g, &all_nodes, &groups);
                        let timeout_ms = compute_probe_timeout_ms(v.connect_timeout_seconds, hops);
                        if g.selected_node_id.trim().is_empty() {
                            if is_primary {
                                let snap = self.outage_snapshot();
                                if snap.tripped || snap.outage_active {
                                    self.evaluate_outage_once().await;
                                    continue;
                                }
                            }
                            // Actively check the live member selected by urltest/failover and
                            // immediately evict & refresh if it timed out or exceeded high latency.
                            if let Some(ref client) = clash {
                                let auto_tag = group_auto_tag(&g.id);
                                if orch.has_loaded_tag(&auto_tag) {
                                    let live_tag =
                                        orch.resolve_live_group_selection(&auto_tag).await;
                                    let need_refresh = if live_tag.is_empty() {
                                        true
                                    } else {
                                        match client
                                            .probe_delay(&live_tag, &v.url, timeout_ms)
                                            .await
                                        {
                                            Ok(d) if d > 0 => {
                                                let nid = base_node_id_from_tag(&live_tag);
                                                if !live_tag.contains("--via-") && !nid.is_empty() {
                                                    let _ = self.store.update_latency(&nid, d);
                                                }
                                                trigger != "unavailable_only"
                                                    && (d as i64) >= high_lat_ms
                                            }
                                            _ => {
                                                let nid = base_node_id_from_tag(&live_tag);
                                                if !live_tag.contains("--via-") && !nid.is_empty() {
                                                    let _ = self.store.update_latency(&nid, -1);
                                                }
                                                true
                                            }
                                        }
                                    };
                                    if need_refresh {
                                        let failed_opt = if live_tag.is_empty() {
                                            None
                                        } else {
                                            Some(live_tag.as_str())
                                        };
                                        let (_, best_delay) = self
                                            .evict_and_refresh_auto_group(
                                                &g,
                                                &auto_tag,
                                                failed_opt,
                                                &v.url,
                                                timeout_ms,
                                                Some(client),
                                            )
                                            .await;
                                        if best_delay <= 0 && is_primary {
                                            self.try_evaluate_outage_once().await;
                                        }
                                    }
                                }
                            }
                            continue;
                        }
                        let Some(pinned) = self.store.get_node(&g.selected_node_id) else {
                            if self
                                .revert_pinned_group_to_auto_if_selected(
                                    &g.id,
                                    Some(&g.selected_node_id),
                                    "当前选定节点已不存在",
                                )
                                .await
                            {
                                let _ = self
                                    .evict_and_refresh_auto_group(
                                        &g,
                                        &group_auto_tag(&g.id),
                                        None,
                                        &v.url,
                                        timeout_ms,
                                        clash.as_ref(),
                                    )
                                    .await;
                            }
                            continue;
                        };
                        if !g.detour_id.trim().is_empty() || !pinned.detour_id.trim().is_empty() {
                            self.probe_upstream_detour_groups(
                                &pinned.id,
                                &g.id,
                                &v.url,
                                &v,
                                clash.as_ref(),
                            )
                            .await;
                        }
                        match self.probe_group_member_smart(&g, &pinned, &v.url).await {
                            Ok(lat) if lat > 0 => {
                                if trigger == "unavailable_only" || lat < high_lat_ms {
                                    continue;
                                }
                                if self
                                    .revert_pinned_group_to_auto_if_selected(
                                        &g.id,
                                        Some(&pinned.id),
                                        &format!("延迟过高 ({lat}ms ≥ {high_lat_ms}ms)"),
                                    )
                                    .await
                                {
                                    let _ = self
                                        .evict_and_refresh_auto_group(
                                            &g,
                                            &group_auto_tag(&g.id),
                                            Some(&node_tag(&pinned.id)),
                                            &v.url,
                                            timeout_ms,
                                            clash.as_ref(),
                                        )
                                        .await;
                                }
                            }
                            _ => {
                                if self
                                    .revert_pinned_group_to_auto_if_selected(
                                        &g.id,
                                        Some(&pinned.id),
                                        "不可达",
                                    )
                                    .await
                                {
                                    let (_, best_delay) = self
                                        .evict_and_refresh_auto_group(
                                            &g,
                                            &group_auto_tag(&g.id),
                                            Some(&node_tag(&pinned.id)),
                                            &v.url,
                                            timeout_ms,
                                            clash.as_ref(),
                                        )
                                        .await;
                                    if best_delay <= 0 && is_primary {
                                        self.try_evaluate_outage_once().await;
                                    }
                                }
                            }
                        }
                        continue;
                    }
                    if strat == "loadbalance" {
                        let sb_meta = super::capabilities::detect_core_meta(&self.singbox_binary());
                        let uses_native_v2 = group_uses_any_native_load_balance(
                            &g,
                            sb_meta.has_load_balance,
                            sb_meta.has_load_balance_v2,
                        ) && sb_meta.has_load_balance_v2;
                        if !uses_native_v2 {
                            let _ = self
                                .probe_and_reorder_group(&g.id, "urltest", "", &v, false)
                                .await;
                        }
                    } else if effective_group_auto_failover(&g, v.failover) {
                        let _ = self
                            .probe_and_reorder_group(&g.id, "urltest", "", &v, false)
                            .await;
                    }
                }
            }
            if !rs.active_group_id.is_empty() {
                return;
            }
        }

        if !v.failover || rs.active_node_id.is_empty() {
            return;
        }
        let Some(active_node) = self.store.get_node(&rs.active_node_id) else {
            return;
        };
        if self.probe_single_node(&active_node, &v.url).await.is_ok() {
            return;
        }
        let all_nodes = self.store.list_nodes();
        let candidates: Vec<Node> = all_nodes
            .iter()
            .filter(|n| n.id != rs.active_node_id)
            .cloned()
            .collect();
        if candidates.is_empty() {
            return;
        }
        let all_groups = self.store.list_groups().unwrap_or_default();
        let env = self.probe_env_options();
        let results = self
            .ensure_orchestrator()
            .probe_nodes_with_options(
                &candidates,
                ProbeOptions {
                    mode: "urltest".into(),
                    test_url: v.url.clone(),
                    local_dns: env.local_dns,
                    android_mode: env.android_mode,
                    protect_path: env.protect_path,
                    android_netif_path: env.android_netif_path,
                    default_mark: env.default_mark,
                    default_interface: env.default_interface,
                    disable_ipv6: env.disable_ipv6,
                    timeout: Duration::from_millis(compute_probe_timeout_ms(
                        v.connect_timeout_seconds,
                        1,
                    ) as u64),
                    all_nodes,
                    all_groups,
                    ..Default::default()
                },
            )
            .await;
        let mut best: Option<Node> = None;
        let mut best_ms = i64::MAX;
        let mut batch_updates = Vec::new();
        for c in candidates {
            if let Some(res) = results.get(&c.id) {
                if res.error.is_empty() && res.latency_ms >= 0 {
                    batch_updates.push(NodeProbeMetricUpdate {
                        id: c.id.clone(),
                        latency_ms: Some(res.latency_ms as i32),
                        ping_ms: None,
                        down_mbps: None,
                        up_mbps: None,
                    });
                    if res.latency_ms < best_ms {
                        best_ms = res.latency_ms;
                        best = Some(c);
                    }
                }
            }
        }
        if !batch_updates.is_empty() {
            let _ = self.store.update_nodes_probe_metrics_batch(&batch_updates);
        }
        if let Some(best_node) = best {
            let _op = self.op_mu.lock().await;
            let _ = self
                .reconcile_runtime(&best_node.id, "", self.runtime_state().tun_enabled)
                .await;
        }
    }

    fn try_claim_group_fast_probe(&self, group_id: &str, cooldown: Duration) -> bool {
        let now = Instant::now();
        let mut fail = self.fail_mu.lock().unwrap();
        if fail.group_fast_probe_at.len() > 128 {
            fail.group_fast_probe_at
                .retain(|_, ts| now.saturating_duration_since(*ts) < Duration::from_secs(300));
        }
        if let Some(last) = fail.group_fast_probe_at.get(group_id) {
            if now.saturating_duration_since(*last) < cooldown {
                return false;
            }
        }
        fail.group_fast_probe_at.insert(group_id.to_string(), now);
        true
    }

    pub async fn handle_outbound_failure_event(
        self: Arc<Self>,
        outbound_tag: String,
        err_line: String,
    ) {
        let raw_tag = outbound_tag.trim().to_string();
        if raw_tag.is_empty() {
            return;
        }
        let hs = self.health_settings().unwrap_or_default();
        let test_url = if hs.url.trim().is_empty() {
            DEFAULT_PROBE_URL.to_string()
        } else {
            hs.url.trim().to_string()
        };
        let orch = self.ensure_orchestrator();

        // Resolve prismray-shard-<idx>-<gid> (or legacy lb-shard-<gid>-<idx>) to its underlying
        // node tag so shard timeouts trigger normal node/LB eviction and failover.
        let raw_tag = if let Some((gid, idx)) = parse_lb_shard_selector_tag(&raw_tag) {
            orch.live_lb_shard_targets(gid)
                .get(idx)
                .cloned()
                .unwrap_or(raw_tag)
        } else if let Some(rest) = raw_tag.strip_prefix("lb-shard-") {
            if let Some((gid, idx_str)) = rest.rsplit_once('-') {
                if let Ok(idx) = idx_str.parse::<usize>() {
                    orch.live_lb_shard_targets(gid)
                        .get(idx)
                        .cloned()
                        .unwrap_or(raw_tag)
                } else {
                    raw_tag
                }
            } else {
                raw_tag
            }
        } else {
            raw_tag
        };

        // Fast path 1: direct urltest/load-balance/group failure (`prismray-auto-<id>`,
        // `prismray-lb-<id>`, or `group-<id>`). Prefix namespaces are disjoint so user IDs
        // ending in `-lb` or `-auto` are never misparsed.
        let parsed_group_id = parse_internal_group_tag(&raw_tag)
            .map(|gid| gid.split("--via-").next().unwrap_or(gid))
            .or_else(|| {
                raw_tag
                    .strip_prefix("group-")
                    .map(|rest| rest.split("--via-").next().unwrap_or(rest))
            });
        if let Some(group_id) = parsed_group_id {
            let all_nodes = self.store.list_nodes();
            let all_groups = self.store.list_groups().unwrap_or_default();
            if group_id.is_empty()
                || !self.try_claim_group_fast_probe(group_id, Duration::from_secs(12))
            {
                return;
            }
            let target_grp = all_groups.iter().find(|g| g.id == group_id).cloned();
            let hops = target_grp
                .as_ref()
                .map(|g| detour_chain_hops_for_group(g, &all_nodes, &all_groups))
                .unwrap_or(0);
            let timeout_ms = compute_probe_timeout_ms(hs.connect_timeout_seconds, hops);
            let clash = orch.clash_client();
            if let Some(ref g) = target_grp {
                let strat = canonical_group_strategy(&g.strategy);
                if strat == "loadbalance" {
                    let lb_tag = group_lb_tag(&g.id);
                    let sb_meta = super::capabilities::detect_core_meta(&self.singbox_binary());
                    if group_uses_any_native_load_balance(
                        g,
                        sb_meta.has_load_balance,
                        sb_meta.has_load_balance_v2,
                    ) {
                        if orch.has_loaded_tag(&lb_tag) {
                            if let Ok(pools) = orch
                                .refresh_native_lb(
                                    Some(&lb_tag),
                                    Duration::from_millis((timeout_ms + 3000) as u64),
                                )
                                .await
                            {
                                if pools
                                    .get(&g.id)
                                    .map(|p| !p.active.is_empty())
                                    .unwrap_or(false)
                                {
                                    return;
                                }
                            }
                        }
                        let probe_target = if orch.has_loaded_tag(&lb_tag) {
                            lb_tag
                        } else {
                            group_tag(&g.id)
                        };
                        let (_, best_delay) = self
                            .probe_group_with_fallback(
                                g,
                                &probe_target,
                                &test_url,
                                timeout_ms,
                                clash.as_ref(),
                            )
                            .await;
                        if best_delay > 0 {
                            return;
                        }
                        // All members failed under native load-balance: trigger Kill Switch / direct_fallback.
                        let _ = tokio::time::timeout(
                            Duration::from_millis((timeout_ms + 6000) as u64),
                            self.try_evaluate_outage_once(),
                        )
                        .await;
                        return;
                    }
                    let _ = self
                        .probe_and_reorder_group(&g.id, "urltest", "", &hs, false)
                        .await;
                    return;
                }
                if strat == "selector" && effective_group_auto_failover(g, hs.failover) {
                    let _ = self
                        .probe_and_reorder_group(&g.id, "urltest", "", &hs, false)
                        .await;
                    return;
                }
                let _ = tokio::time::timeout(
                    Duration::from_millis((timeout_ms + 5000) as u64),
                    self.probe_upstream_detour_groups("", &g.id, &test_url, &hs, clash.as_ref()),
                )
                .await;
                let auto_tag = group_auto_tag(&g.id);
                let live_tag = orch.resolve_live_group_selection(&auto_tag).await;
                let failed_opt = if live_tag.is_empty() {
                    None
                } else {
                    Some(live_tag.as_str())
                };
                let (best_tag, best_delay) = self
                    .evict_and_refresh_auto_group(
                        g,
                        &auto_tag,
                        failed_opt,
                        &test_url,
                        timeout_ms,
                        clash.as_ref(),
                    )
                    .await;
                if best_delay > 0 {
                    orch.append_log(
                        "system",
                        "info",
                        &format!(
                            "检测到策略组「{}」超时，已立即刷新并切换至可用节点 {best_tag} ({best_delay}ms)",
                            g.name
                        ),
                    );
                    return;
                }
            } else if let Ok(delays) = orch
                .probe_group_delay(&raw_tag, &test_url, timeout_ms)
                .await
            {
                let (best_tag, best_delay) = self.persist_group_delay_results(&delays);
                if best_delay > 0 {
                    orch.append_log(
                        "system",
                        "info",
                        &format!(
                            "检测到策略组超时，已立即并发快测切换至可用节点 {best_tag} ({best_delay}ms)"
                        ),
                    );
                    return;
                }
            }
            let _ = tokio::time::timeout(
                Duration::from_millis((timeout_ms + 6000) as u64),
                self.try_evaluate_outage_once(),
            )
            .await;
            return;
        }

        let node_id = base_node_id_from_tag(&raw_tag);
        if node_id.is_empty() {
            return;
        }
        let is_deadline_timeout = crate::orchestrator::is_explicit_timeout_line(&err_line);

        let now = Instant::now();
        {
            let mut fail = self.fail_mu.lock().unwrap();
            if fail.node_fail_times.len() > 256 {
                fail.node_fail_times.retain(|_, times| {
                    times
                        .last()
                        .map(|t| now.saturating_duration_since(*t) < Duration::from_secs(300))
                        .unwrap_or(false)
                });
            }
            if fail.node_fast_probe_at.len() > 256 {
                fail.node_fast_probe_at
                    .retain(|_, ts| now.saturating_duration_since(*ts) < Duration::from_secs(300));
            }
            {
                let entry = fail.node_fail_times.entry(raw_tag.clone()).or_default();
                entry.retain(|ts| now.saturating_duration_since(*ts) < Duration::from_secs(15));
                entry.push(now);
                let threshold = if is_deadline_timeout { 1 } else { 2 };
                if entry.len() < threshold {
                    return;
                }
            }
            if let Some(last_probe) = fail.node_fast_probe_at.get(&raw_tag) {
                if now.saturating_duration_since(*last_probe) < Duration::from_secs(12) {
                    return;
                }
            }
            fail.node_fast_probe_at.insert(raw_tag.clone(), now);
            if let Some(entry) = fail.node_fail_times.get_mut(&raw_tag) {
                entry.clear();
            }
        }

        let Ok(groups) = self.store.list_groups() else {
            return;
        };
        let rs = self.runtime_state();
        let mut unpinned_auto_groups = Vec::new();
        let mut pinned_auto_groups = Vec::new();
        let mut failover_selector_groups = Vec::new();
        let mut loadbalance_groups = Vec::new();
        for g in &groups {
            let strat = canonical_group_strategy(&g.strategy);
            if (strat == "urltest" || strat == "failover")
                && (g.manual_pin || !g.selected_node_id.trim().is_empty())
                && g.selected_node_id == node_id
            {
                pinned_auto_groups.push(g.clone());
            } else if (strat == "urltest" || strat == "failover")
                && !g.manual_pin
                && g.node_ids.iter().any(|mid| mid == &node_id)
            {
                unpinned_auto_groups.push(g.clone());
            } else if strat == "selector" && effective_group_auto_failover(g, hs.failover) {
                let effective_sel = if !g.selected_node_id.trim().is_empty() {
                    g.selected_node_id.as_str()
                } else {
                    g.node_ids.first().map(String::as_str).unwrap_or("")
                };
                if effective_sel == node_id {
                    failover_selector_groups.push(g.clone());
                }
            } else if strat == "loadbalance" && g.node_ids.iter().any(|mid| mid == &node_id) {
                loadbalance_groups.push(g.clone());
            }
        }

        let is_active_single_node =
            rs.want_running && rs.active_group_id.is_empty() && rs.active_node_id == node_id;
        if unpinned_auto_groups.is_empty()
            && pinned_auto_groups.is_empty()
            && failover_selector_groups.is_empty()
            && loadbalance_groups.is_empty()
            && !is_active_single_node
        {
            return;
        }

        let all_nodes = self.store.list_nodes();
        let clash = orch.clash_client();
        let mut all_timed_out_triggered = false;
        for g in &unpinned_auto_groups {
            if !self.try_claim_group_fast_probe(&g.id, Duration::from_secs(12)) {
                continue;
            }
            let auto_tag = group_auto_tag(&g.id);
            if orch.has_loaded_tag(&auto_tag) {
                let hops = detour_chain_hops_for_group(g, &all_nodes, &groups);
                let timeout_ms = compute_probe_timeout_ms(hs.connect_timeout_seconds, hops);
                let _ = tokio::time::timeout(
                    Duration::from_millis((timeout_ms + 5000) as u64),
                    self.probe_upstream_detour_groups("", &g.id, &test_url, &hs, clash.as_ref()),
                )
                .await;
                let (best_tag, best_delay) = self
                    .evict_and_refresh_auto_group(
                        g,
                        &auto_tag,
                        Some(&raw_tag),
                        &test_url,
                        timeout_ms,
                        clash.as_ref(),
                    )
                    .await;
                if best_delay > 0 {
                    if best_tag == raw_tag {
                        orch.append_log(
                            "system",
                            "info",
                            &format!(
                                "节点 {raw_tag} 拨号超时，策略组「{}」复测确认其已恢复可用 ({best_delay}ms)",
                                g.name
                            ),
                        );
                    } else {
                        orch.append_log(
                            "system",
                            "info",
                            &format!(
                                "节点 {raw_tag} 拨号超时，策略组「{}」已立即驱逐失效记录并切换至 {best_tag} ({best_delay}ms)",
                                g.name
                            ),
                        );
                    }
                    continue;
                }
                let _ = self.store.update_latency(&node_id, -1);
                if g.id == rs.active_group_id {
                    all_timed_out_triggered = true;
                }
            }
        }

        if pinned_auto_groups.is_empty()
            && failover_selector_groups.is_empty()
            && loadbalance_groups.is_empty()
            && !is_active_single_node
        {
            if all_timed_out_triggered {
                let _ =
                    tokio::time::timeout(Duration::from_secs(22), self.try_evaluate_outage_once())
                        .await;
            }
            return;
        }

        let max_node_hops = pinned_auto_groups
            .iter()
            .chain(failover_selector_groups.iter())
            .chain(loadbalance_groups.iter())
            .map(|g| detour_chain_hops_for_node(&node_id, &g.id, &all_nodes, &groups))
            .max()
            .unwrap_or_else(|| {
                detour_chain_hops_for_node(&node_id, &rs.active_group_id, &all_nodes, &groups)
            });
        let node_timeout_ms = compute_probe_timeout_ms(hs.connect_timeout_seconds, max_node_hops);
        if max_node_hops > 0 && clash.is_some() {
            let mut visited_up = HashSet::new();
            for g in pinned_auto_groups
                .iter()
                .chain(failover_selector_groups.iter())
                .chain(loadbalance_groups.iter())
            {
                let _ = tokio::time::timeout(
                    Duration::from_millis((node_timeout_ms + 4000) as u64),
                    self.probe_upstream_detour_groups_dedup(
                        &node_id,
                        &g.id,
                        &test_url,
                        &hs,
                        clash.as_ref(),
                        &mut visited_up,
                    ),
                )
                .await;
            }
        }

        let mut unreachable = true;
        let mut measured_ms = 0i64;
        let is_relayed_raw_tag = raw_tag.contains("--via-");
        if orch.has_loaded_tag(&raw_tag) {
            if let Ok(d) = orch
                .probe_proxy_delay(&raw_tag, &test_url, node_timeout_ms)
                .await
            {
                if d > 0 {
                    unreachable = false;
                    measured_ms = d as i64;
                    if !is_relayed_raw_tag {
                        let _ = self.store.update_latency(&node_id, d);
                    }
                } else if !is_relayed_raw_tag {
                    let _ = self.store.update_latency(&node_id, -1);
                }
            } else if !is_relayed_raw_tag {
                let _ = self.store.update_latency(&node_id, -1);
            }
        } else if let Some(node) = self.store.get_node(&node_id) {
            let env = self.probe_env_options();
            let results = orch
                .probe_nodes_with_options(
                    std::slice::from_ref(&node),
                    ProbeOptions {
                        mode: "urltest".into(),
                        test_url: test_url.clone(),
                        local_dns: env.local_dns,
                        android_mode: env.android_mode,
                        protect_path: env.protect_path,
                        android_netif_path: env.android_netif_path,
                        default_mark: env.default_mark,
                        default_interface: env.default_interface,
                        disable_ipv6: env.disable_ipv6,
                        timeout: Duration::from_millis(node_timeout_ms as u64),
                        all_nodes: all_nodes.clone(),
                        all_groups: groups.clone(),
                        ..Default::default()
                    },
                )
                .await;
            if let Some(res) = results.get(&node_id) {
                if res.error.is_empty() && res.latency_ms > 0 {
                    unreachable = false;
                    measured_ms = res.latency_ms;
                    let _ = self.store.update_latency(&node_id, res.latency_ms as i32);
                } else {
                    let _ = self.store.update_latency(&node_id, -1);
                }
            }
        }

        let mut reverted = false;
        for g in &pinned_auto_groups {
            let trigger = effective_group_failover_trigger(g);
            let high_lat_ms = effective_group_high_latency_ms(g, &hs);
            if !unreachable && (trigger == "unavailable_only" || measured_ms < high_lat_ms) {
                continue;
            }
            let reason = if !unreachable {
                format!("连续报错且延迟过高 ({measured_ms}ms ≥ {high_lat_ms}ms)")
            } else {
                "连续报错且快速复测不可达".into()
            };
            let g_timeout_ms = compute_probe_timeout_ms(
                hs.connect_timeout_seconds,
                detour_chain_hops_for_group(g, &all_nodes, &groups),
            );
            if self
                .revert_pinned_group_to_auto_if_selected(&g.id, Some(&node_id), &reason)
                .await
            {
                let (_, best_delay) = self
                    .evict_and_refresh_auto_group(
                        g,
                        &group_auto_tag(&g.id),
                        Some(&raw_tag),
                        &test_url,
                        g_timeout_ms,
                        clash.as_ref(),
                    )
                    .await;
                if best_delay > 0 {
                    reverted = true;
                }
            }
        }
        for g in &failover_selector_groups {
            let trigger = effective_group_failover_trigger(g);
            let high_lat_ms = effective_group_high_latency_ms(g, &hs);
            if !unreachable && (trigger == "unavailable_only" || measured_ms < high_lat_ms) {
                continue;
            }
            if let Ok((_, _, true)) = self
                .probe_and_reorder_group(&g.id, "urltest", "", &hs, false)
                .await
            {
                reverted = true;
            }
        }
        if unreachable && !loadbalance_groups.is_empty() {
            let sb_meta = super::capabilities::detect_core_meta(&self.singbox_binary());
            for g in &loadbalance_groups {
                if group_uses_any_native_load_balance(
                    g,
                    sb_meta.has_load_balance,
                    sb_meta.has_load_balance_v2,
                ) {
                    continue;
                }
                if !self.try_claim_group_fast_probe(&g.id, Duration::from_secs(12)) {
                    continue;
                }
                if let Ok((_, lb_results, _)) = self
                    .probe_and_reorder_group(&g.id, "urltest", "", &hs, false)
                    .await
                {
                    if lb_results
                        .iter()
                        .any(|r| r.error.is_empty() && r.latency_ms > 0)
                    {
                        reverted = true;
                    }
                }
            }
        }
        if (unreachable && !reverted) || all_timed_out_triggered {
            let _ = tokio::time::timeout(Duration::from_secs(22), self.try_evaluate_outage_once())
                .await;
        }
    }
}

pub async fn handle_get_health_settings(
    State(s): State<Arc<ApiServer>>,
) -> Result<Json<HealthSettings>, ApiError> {
    let v = s.health_settings().map_err(ApiError::internal)?;
    Ok(Json(v))
}

pub async fn handle_put_health_settings(
    State(s): State<Arc<ApiServer>>,
    Json(mut v): Json<HealthSettings>,
) -> Result<Json<HealthSettings>, ApiError> {
    let clean_url = validate_https_probe_url(&v.url)
        .map_err(|_| ApiError::bad_request("需要 HTTPS 测试地址，检测间隔至少 15 秒"))?;
    if v.interval_seconds < 15 {
        return Err(ApiError::bad_request(
            "需要 HTTPS 测试地址，检测间隔至少 15 秒",
        ));
    }
    let down_url = validate_optional_https_url(&v.speed_down_url).map_err(ApiError::bad_request)?;
    let up_url = validate_optional_https_url(&v.speed_up_url).map_err(ApiError::bad_request)?;
    v.url = clean_url;
    v.speed_down_url = if !down_url.is_empty() {
        down_url
    } else {
        DEFAULT_SPEED_DOWN_URL.into()
    };
    v.speed_up_url = if !up_url.is_empty() {
        up_url
    } else {
        DEFAULT_SPEED_UP_URL.into()
    };
    if v.connect_timeout_seconds == 0 {
        v.connect_timeout_seconds = DEFAULT_CONNECT_TIMEOUT_SEC;
    } else {
        v.connect_timeout_seconds = v.connect_timeout_seconds.clamp(2, 15);
    }
    if v.tolerance_ms <= 0 {
        v.tolerance_ms = 50;
    } else {
        v.tolerance_ms = v.tolerance_ms.clamp(1, 10_000);
    }
    if v.high_latency_ms == 0 {
        v.high_latency_ms = DEFAULT_HIGH_LATENCY_MS;
    } else {
        v.high_latency_ms = v.high_latency_ms.clamp(100, 10_000);
    }
    v.priority_rule = normalize_priority_rule(&v.priority_rule).to_string();

    let prev = s.health_settings().unwrap_or_default();
    s.store
        .put_setting("health.settings", &v)
        .map_err(|e| ApiError::internal(e.to_string()))?;

    if s.ensure_orchestrator().status().running
        && (prev.url != v.url
            || prev.connect_timeout_seconds != v.connect_timeout_seconds
            || prev.high_latency_ms != v.high_latency_ms
            || prev.priority_rule != v.priority_rule)
    {
        let _op = s.op_mu.lock().await;
        if s.ensure_orchestrator().status().running {
            let rs = s.runtime_state();
            let _ = s
                .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
                .await;
        }
    }
    Ok(Json(v))
}

#[cfg(test)]
mod probe_url_tests {
    use super::*;

    #[test]
    fn probe_url_validation_blocks_ssrf_targets() {
        assert!(validate_https_probe_url("https://www.gstatic.com/generate_204").is_ok());
        assert!(validate_https_probe_url("http://www.gstatic.com/generate_204").is_err());
        assert!(validate_https_probe_url("https://127.0.0.1/generate_204").is_err());
        assert!(validate_https_probe_url("https://169.254.169.254/latest/meta-data/").is_err());
        assert!(validate_https_probe_url("https://10.0.0.1/probe").is_err());
        assert!(validate_https_probe_url("https://192.168.1.1/probe").is_err());
        assert!(validate_https_probe_url("https://localhost/probe").is_err());
        assert!(validate_optional_https_url("").unwrap().is_empty());
        assert!(validate_optional_https_url("https://127.0.0.1/down").is_err());
    }
}

#[cfg(test)]
mod r6_state_consistency_tests {
    use super::*;
    use crate::appconfig::AppConfig;
    use crate::config::models::Protocol;
    use crate::orchestrator::Orchestrator;
    use crate::ruleset::RoutingProfile;
    use crate::storage::Store;
    use axum::extract::{Path as AxumPath, State as AxumState};
    use axum::http::StatusCode;
    use axum::routing::{delete, get, put};
    use axum::{Json, Router};
    use serde_json::{json, Value};
    use std::sync::Mutex as StdMutex;

    #[derive(Default)]
    struct MockClashState {
        mode: String,
        proxies: HashMap<String, String>,
        delays: HashMap<String, Option<i32>>,
        fail_next_mode: bool,
        fail_next_select: HashSet<String>,
        closed_all_count: usize,
    }

    async fn start_mock_clash(
        state: Arc<StdMutex<MockClashState>>,
    ) -> (ClashClient, tokio::task::JoinHandle<()>) {
        let app = Router::new()
            .route(
                "/configs",
                get(
                    |AxumState(st): AxumState<Arc<StdMutex<MockClashState>>>| async move {
                        let mode = st.lock().unwrap().mode.clone();
                        Json(json!({ "mode": mode }))
                    },
                )
                .patch(
                    |AxumState(st): AxumState<Arc<StdMutex<MockClashState>>>,
                     Json(body): Json<Value>| async move {
                        let mut g = st.lock().unwrap();
                        if g.fail_next_mode {
                            g.fail_next_mode = false;
                            return StatusCode::INTERNAL_SERVER_ERROR;
                        }
                        if let Some(m) = body.get("mode").and_then(Value::as_str) {
                            g.mode = m.to_string();
                        }
                        StatusCode::NO_CONTENT
                    },
                ),
            )
            .route(
                "/proxies",
                get(
                    |AxumState(st): AxumState<Arc<StdMutex<MockClashState>>>| async move {
                        let g = st.lock().unwrap();
                        let mut map = serde_json::Map::new();
                        for (k, v) in &g.proxies {
                            map.insert(
                                k.clone(),
                                json!({ "name": k, "type": "Selector", "now": v }),
                            );
                        }
                        Json(json!({ "proxies": map }))
                    },
                ),
            )
            .route(
                "/proxies/{name}",
                put(
                    |AxumState(st): AxumState<Arc<StdMutex<MockClashState>>>,
                     AxumPath(name): AxumPath<String>,
                     Json(body): Json<Value>| async move {
                        let mut g = st.lock().unwrap();
                        if g.fail_next_select.remove(&name) {
                            return StatusCode::INTERNAL_SERVER_ERROR;
                        }
                        if let Some(target) = body.get("name").and_then(Value::as_str) {
                            g.proxies.insert(name, target.to_string());
                        }
                        StatusCode::NO_CONTENT
                    },
                ),
            )
            .route(
                "/proxies/{name}/delay",
                get(
                    |AxumState(st): AxumState<Arc<StdMutex<MockClashState>>>,
                     AxumPath(name): AxumPath<String>| async move {
                        let d = st.lock().unwrap().delays.get(&name).copied().flatten();
                        match d {
                            Some(ms) if ms > 0 => (StatusCode::OK, Json(json!({ "delay": ms }))),
                            _ => (
                                StatusCode::GATEWAY_TIMEOUT,
                                Json(json!({ "message": "timeout" })),
                            ),
                        }
                    },
                ),
            )
            .route(
                "/connections",
                delete(
                    |AxumState(st): AxumState<Arc<StdMutex<MockClashState>>>| async move {
                        st.lock().unwrap().closed_all_count += 1;
                        StatusCode::NO_CONTENT
                    },
                ),
            )
            .with_state(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (
            ClashClient::new(&format!("http://127.0.0.1:{port}"), "secret"),
            handle,
        )
    }

    fn setup_r6_server(
        dir: &tempfile::TempDir,
        outage_policy: &str,
    ) -> (Arc<ApiServer>, Arc<Orchestrator>) {
        let store = Arc::new(Store::open(&dir.path().join("r6.db")).unwrap());
        store.unlock(&[7u8; 32]).unwrap();
        let n1 = Node {
            id: "n1".into(),
            name: "N1".into(),
            protocol: Protocol::Trojan,
            address: "198.51.100.1".into(),
            port: 443,
            password: "pw".into(),
            ..Default::default()
        };
        store.add_node(&n1).unwrap();
        store
            .save_group(Group {
                id: "glb".into(),
                name: "LB".into(),
                strategy: "loadbalance".into(),
                load_balance_mode: "round_robin".into(),
                node_ids: vec!["n1".into()],
                ..Default::default()
            })
            .unwrap();
        let mut cfg = AppConfig::default();
        cfg.set_runtime_dir(dir.path().to_string_lossy().as_ref());
        let server = ApiServer::new(store, cfg);
        let prof = RoutingProfile {
            mode: "rule".into(),
            outage_policy: outage_policy.into(),
            kill_switch: Some(outage_policy == "kill_switch"),
            ..Default::default()
        };
        server.save_routing_profile(prof).unwrap();
        server.set_want_running_state(true);
        server.set_active_group_id("glb");
        server.set_kill_switch_baseline("group-glb");
        let orch = server.ensure_orchestrator();
        (server, orch)
    }

    #[tokio::test]
    async fn r6_startup_drift_does_not_publish_unconfirmed_state_and_auto_reconciles() {
        let dir = tempfile::TempDir::new().unwrap();
        let (server, orch) = setup_r6_server(&dir, "kill_switch");
        let mock_state = Arc::new(StdMutex::new(MockClashState {
            mode: "Direct".into(),
            proxies: HashMap::from([
                ("proxy".into(), "direct".into()),
                ("group-glb".into(), "block-out".into()),
            ]),
            delays: HashMap::from([("node-n1".into(), Some(25))]),
            fail_next_mode: true,
            fail_next_select: HashSet::from(["proxy".into(), "group-glb".into()]),
            closed_all_count: 0,
        }));
        let (clash, srv_handle) = start_mock_clash(Arc::clone(&mock_state)).await;

        let desired_groups = HashMap::from([("glb".into(), "prismray-lb-glb".into())]);
        let sync = Orchestrator::test_sync_startup_selectors(
            &clash,
            "Rule",
            "group-glb",
            &desired_groups,
            &HashMap::new(),
        )
        .await;
        assert!(!sync.mode_synced);
        assert!(!sync.active_tag_synced);
        assert!(sync.drift_pending);
        assert_eq!(sync.confirmed_active_tag, "direct");
        assert_eq!(
            sync.confirmed_group_selections
                .get("glb")
                .map(String::as_str),
            Some("block-out")
        );

        let included = HashSet::from([
            "proxy".into(),
            "direct".into(),
            "block-out".into(),
            "group-glb".into(),
            "prismray-lb-glb".into(),
            "node-n1".into(),
        ]);
        orch.install_mock_running_state(
            clash,
            "group-glb",
            included,
            HashMap::from([("glb".into(), "prismray-lb-glb".into())]),
            "Rule",
            "group-glb",
            desired_groups,
            sync,
        );
        assert!(orch.has_selector_drift());
        assert_eq!(orch.status().active_tag, "direct");

        // Next maintain_kill_switch reconciles drift automatically without false-publishing beforehand.
        server.maintain_kill_switch().await;
        assert!(!orch.has_selector_drift());
        assert_eq!(orch.status().active_tag, "group-glb");
        let ms = mock_state.lock().unwrap();
        assert_eq!(ms.mode, "Rule");
        assert_eq!(
            ms.proxies.get("proxy").map(String::as_str),
            Some("group-glb")
        );
        assert_eq!(
            ms.proxies.get("group-glb").map(String::as_str),
            Some("prismray-lb-glb")
        );
        drop(ms);
        srv_handle.abort();
    }

    #[tokio::test]
    async fn r6_kill_switch_trip_and_recovery_never_claim_success_when_selector_fails() {
        let dir = tempfile::TempDir::new().unwrap();
        let (server, orch) = setup_r6_server(&dir, "kill_switch");
        let mock_state = Arc::new(StdMutex::new(MockClashState {
            mode: "Rule".into(),
            proxies: HashMap::from([
                ("proxy".into(), "group-glb".into()),
                ("group-glb".into(), "prismray-lb-glb".into()),
            ]),
            delays: HashMap::from([("node-n1".into(), None)]),
            fail_next_mode: false,
            fail_next_select: HashSet::from(["group-glb".into()]),
            closed_all_count: 0,
        }));
        let (clash, srv_handle) = start_mock_clash(Arc::clone(&mock_state)).await;
        let included = HashSet::from([
            "proxy".into(),
            "direct".into(),
            "block-out".into(),
            "group-glb".into(),
            "prismray-lb-glb".into(),
            "node-n1".into(),
        ]);
        let sync = Orchestrator::test_sync_startup_selectors(
            &clash,
            "Rule",
            "group-glb",
            &HashMap::from([("glb".into(), "prismray-lb-glb".into())]),
            &HashMap::new(),
        )
        .await;
        orch.install_mock_running_state(
            clash,
            "group-glb",
            included,
            HashMap::from([("glb".into(), "prismray-lb-glb".into())]),
            "Rule",
            "group-glb",
            HashMap::from([("glb".into(), "prismray-lb-glb".into())]),
            sync,
        );

        // Two failed evaluations reach Kill Switch trip threshold; group-glb PUT fails on attempt 1.
        server.evaluate_outage_once().await;
        server.evaluate_outage_once().await;
        let snap1 = server.outage_snapshot();
        assert!(
            !snap1.tripped,
            "must NOT falsely publish kill_switch_tripped=true when group-glb PUT failed"
        );
        assert!(snap1.outage_active);
        assert!(orch.has_selector_drift());

        // Next evaluation retries group-glb PUT (now succeeds) -> kill_switch_tripped becomes true.
        server.evaluate_outage_once().await;
        let snap2 = server.outage_snapshot();
        assert!(snap2.tripped);
        assert_eq!(
            mock_state
                .lock()
                .unwrap()
                .proxies
                .get("group-glb")
                .map(String::as_str),
            Some("block-out")
        );

        // Now node recovers, but inject a failure on group-glb restoration -> outage MUST stay active!
        {
            let mut ms = mock_state.lock().unwrap();
            ms.delays.insert("node-n1".into(), Some(22));
            ms.fail_next_select.insert("group-glb".into());
        }
        let manual_results = HashMap::from([(
            "n1".into(),
            ProbeResult {
                node_id: "n1".into(),
                latency_ms: 22,
                ping_ms: 0,
                down_speed_mbps: 0.0,
                up_speed_mbps: 0.0,
                mode: "urltest".into(),
                error: String::new(),
            },
        )]);
        server
            .maybe_recover_outage_from_manual_probe(&manual_results)
            .await;
        assert!(
            server.outage_snapshot().tripped,
            "manual recovery must NOT clear tripped flag when group-glb selector restoration failed"
        );

        // Retry recovery after selector endpoint is healthy -> outage clears and selectors align.
        server.evaluate_outage_once().await;
        let snap_final = server.outage_snapshot();
        assert!(!snap_final.tripped);
        assert!(!snap_final.outage_active);
        assert!(!orch.has_selector_drift());
        let ms = mock_state.lock().unwrap();
        assert_eq!(
            ms.proxies.get("proxy").map(String::as_str),
            Some("group-glb")
        );
        assert_eq!(
            ms.proxies.get("group-glb").map(String::as_str),
            Some("prismray-lb-glb")
        );
        drop(ms);
        srv_handle.abort();
    }

    #[tokio::test]
    async fn r6_selector_failover_failure_does_not_mutate_db_or_clear_kill_switch() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Arc::new(Store::open(&dir.path().join("r6_sel.db")).unwrap());
        store.unlock(&[9u8; 32]).unwrap();
        for id in ["n1", "n2"] {
            store
                .add_node(&Node {
                    id: id.into(),
                    name: id.to_uppercase(),
                    protocol: Protocol::Trojan,
                    address: "198.51.100.2".into(),
                    port: 443,
                    password: "pw".into(),
                    ..Default::default()
                })
                .unwrap();
        }
        store
            .save_group(Group {
                id: "gsel".into(),
                name: "Selector".into(),
                strategy: "selector".into(),
                selected_node_id: "n1".into(),
                auto_failover: Some(true),
                node_ids: vec!["n1".into(), "n2".into()],
                ..Default::default()
            })
            .unwrap();
        let mut cfg = AppConfig::default();
        cfg.set_runtime_dir(dir.path().to_string_lossy().as_ref());
        let server = ApiServer::new(Arc::clone(&store), cfg);
        let prof = RoutingProfile {
            mode: "rule".into(),
            outage_policy: "kill_switch".into(),
            kill_switch: Some(true),
            ..Default::default()
        };
        server.save_routing_profile(prof).unwrap();
        server.set_want_running_state(true);
        server.set_active_group_id("gsel");
        server.set_kill_switch_tripped("group-gsel", "all down");

        let mock_state = Arc::new(StdMutex::new(MockClashState {
            mode: "Rule".into(),
            proxies: HashMap::from([
                ("proxy".into(), "block-out".into()),
                ("group-gsel".into(), "node-n1".into()),
            ]),
            delays: HashMap::from([
                ("group-gsel".into(), None),
                ("node-n1".into(), None),
                ("node-n2".into(), Some(18)),
            ]),
            fail_next_mode: false,
            fail_next_select: HashSet::from(["group-gsel".into()]),
            closed_all_count: 0,
        }));
        let (clash, srv_handle) = start_mock_clash(Arc::clone(&mock_state)).await;
        let orch = server.ensure_orchestrator();
        let included = HashSet::from([
            "proxy".into(),
            "direct".into(),
            "block-out".into(),
            "group-gsel".into(),
            "node-n1".into(),
            "node-n2".into(),
        ]);
        let sync = crate::orchestrator::StartupSelectorSync {
            mode_synced: true,
            active_tag_synced: true,
            confirmed_active_tag: "block-out".into(),
            confirmed_group_selections: HashMap::from([("gsel".into(), "node-n1".into())]),
            confirmed_lb_shard_selections: HashMap::new(),
            drift_pending: false,
            errors: Vec::new(),
        };
        orch.install_mock_running_state(
            clash,
            "block-out",
            included,
            HashMap::new(),
            "Rule",
            "block-out",
            HashMap::from([("gsel".into(), "node-n1".into())]),
            sync,
        );

        // First evaluation finds healthy n2, but group-gsel PUT fails -> DB MUST stay n1 & KS MUST stay tripped!
        server.evaluate_outage_once().await;
        assert!(
            server.outage_snapshot().tripped,
            "Kill Switch must remain tripped when selector failover PUT fails"
        );
        let sel_after_fail = store
            .list_groups()
            .unwrap()
            .into_iter()
            .find(|g| g.id == "gsel")
            .unwrap()
            .selected_node_id;
        assert_eq!(
            sel_after_fail, "n1",
            "DB selection must not advance to n2 before selector PUT succeeds"
        );

        // Second evaluation succeeds -> DB updates to n2, selector moves to node-n2, and Kill Switch clears!
        server.evaluate_outage_once().await;
        assert!(!server.outage_snapshot().tripped);
        assert!(!server.outage_snapshot().outage_active);
        let sel_after_ok = store
            .list_groups()
            .unwrap()
            .into_iter()
            .find(|g| g.id == "gsel")
            .unwrap()
            .selected_node_id;
        assert_eq!(sel_after_ok, "n2");
        let ms = mock_state.lock().unwrap();
        assert_eq!(
            ms.proxies.get("proxy").map(String::as_str),
            Some("group-gsel")
        );
        assert_eq!(
            ms.proxies.get("group-gsel").map(String::as_str),
            Some("node-n2")
        );
        drop(ms);
        srv_handle.abort();
    }
}
