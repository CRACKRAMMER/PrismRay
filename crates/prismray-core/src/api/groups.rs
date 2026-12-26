// SPDX-License-Identifier: MPL-2.0

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::Semaphore;

use crate::config::models::Node;
use crate::orchestrator::ProbeResult;
use crate::singbox::compiler::{effective_load_balance_shards, group_uses_any_native_load_balance};
use crate::singbox::outbounds::{
    group_auto_tag, group_lb_tag, group_scoped_node_tag, group_tag, node_tag, validate_all_detours,
    validate_group_interval,
};
use crate::storage::{
    canonical_failover_trigger, canonical_group_strategy, canonical_load_balance_mode, Group,
    NodeProbeMetricUpdate, StorageError, MAX_LOAD_BALANCE_NODES_LIMIT,
};

use super::recovery::{
    collect_upstream_detour_groups, compute_probe_timeout_ms, detour_chain_hops_for_group,
    detour_chain_hops_for_node, normalize_priority_rule, normalize_probe_mode,
    validate_https_probe_url, HealthSettings, DEFAULT_HIGH_LATENCY_MS, DEFAULT_PROBE_URL,
};
use super::{new_random_id, ApiError, ApiServer};

pub fn effective_group_auto_failover(g: &Group, global_default: bool) -> bool {
    if canonical_group_strategy(&g.strategy) != "selector" {
        return true;
    }
    g.auto_failover.unwrap_or(global_default)
}

pub fn effective_group_failover_trigger(g: &Group) -> &'static str {
    let t = canonical_failover_trigger(&g.failover_trigger);
    if !t.is_empty() {
        t
    } else {
        "high_latency_or_unavailable"
    }
}

pub fn effective_group_high_latency_ms(g: &Group, hs: &HealthSettings) -> i64 {
    if (100..=10_000).contains(&g.high_latency_ms) {
        return g.high_latency_ms as i64;
    }
    if (100..=10_000).contains(&hs.high_latency_ms) {
        return hs.high_latency_ms as i64;
    }
    DEFAULT_HIGH_LATENCY_MS as i64
}

fn effective_probe_latency(n: Option<&Node>, res: Option<&ProbeResult>) -> i64 {
    if let Some(r) = res {
        if !r.error.is_empty() {
            return -1;
        }
        if r.latency_ms > 0 {
            return r.latency_ms;
        }
        if r.ping_ms > 0 {
            return r.ping_ms;
        }
    }
    if let Some(node) = n {
        if node.latency > 0 {
            return node.latency as i64;
        }
        if node.ping_ms > 0 {
            return node.ping_ms as i64;
        }
        if node.latency < 0 {
            return -1;
        }
    }
    0
}

fn is_probe_reachable(mode: &str, n: Option<&Node>, res: Option<&ProbeResult>) -> bool {
    if let Some(r) = res {
        if !r.error.is_empty() {
            return false;
        }
        return match normalize_probe_mode(mode) {
            "ping" => r.ping_ms > 0,
            "speed_down" => r.latency_ms > 0 || r.down_speed_mbps > 0.0,
            "speed" => r.down_speed_mbps > 0.0 || r.up_speed_mbps > 0.0 || r.latency_ms > 0,
            "full" => r.latency_ms > 0 || r.down_speed_mbps > 0.0 || r.ping_ms > 0,
            _ => r.latency_ms > 0,
        };
    }
    n.map(|node| node.latency > 0 || node.ping_ms > 0 || node.down_speed_mbps > 0.0)
        .unwrap_or(false)
}

fn group_priority_cmp(
    a_node: Option<&Node>,
    b_node: Option<&Node>,
    a_res: Option<&ProbeResult>,
    b_res: Option<&ProbeResult>,
    mode: &str,
    rule: &str,
) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let a_ok = is_probe_reachable(mode, a_node, a_res);
    let b_ok = is_probe_reachable(mode, b_node, b_res);
    if a_ok != b_ok {
        return if a_ok {
            Ordering::Less
        } else {
            Ordering::Greater
        };
    }
    let a_lat = effective_probe_latency(a_node, a_res);
    let b_lat = effective_probe_latency(b_node, b_res);
    let norm_mode = normalize_probe_mode(mode);
    let mut a_down = a_node.map(|n| n.down_speed_mbps).unwrap_or(0.0);
    let mut b_down = b_node.map(|n| n.down_speed_mbps).unwrap_or(0.0);
    if let Some(r) = a_res {
        if r.down_speed_mbps > 0.0 || matches!(norm_mode, "speed_down" | "speed" | "full") {
            a_down = r.down_speed_mbps;
        }
    }
    if let Some(r) = b_res {
        if r.down_speed_mbps > 0.0 || matches!(norm_mode, "speed_down" | "speed" | "full") {
            b_down = r.down_speed_mbps;
        }
    }
    if normalize_priority_rule(rule) == "speed_first" && (a_down - b_down).abs() > f64::EPSILON {
        return b_down.total_cmp(&a_down);
    }
    let a_rank = if a_lat <= 0 { 1i64 << 30 } else { a_lat };
    let b_rank = if b_lat <= 0 { 1i64 << 30 } else { b_lat };
    if a_rank != b_rank {
        return a_rank.cmp(&b_rank);
    }
    b_down.total_cmp(&a_down)
}

pub fn resolve_effective_group_probe_mode(
    raw_mode: &str,
    effective_rule: &str,
    force_switch: bool,
) -> &'static str {
    let trimmed = raw_mode.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed == "auto" {
        if force_switch && normalize_priority_rule(effective_rule) == "speed_first" {
            return "speed_down";
        }
        return "urltest";
    }
    normalize_probe_mode(&trimmed)
}

fn validate_and_normalize_group_fields(group: &mut Group) -> Result<(), String> {
    group.detour_id = group.detour_id.trim().to_string();
    let strat = canonical_group_strategy(&group.strategy);
    if strat != "selector" {
        group.auto_failover = None;
    }
    let raw_trigger = group.failover_trigger.trim().to_string();
    group.failover_trigger = canonical_failover_trigger(&raw_trigger).to_string();
    if !raw_trigger.is_empty() && group.failover_trigger.is_empty() {
        return Err(
            "无效的故障切换条件，仅支持 high_latency_or_unavailable 或 unavailable_only".into(),
        );
    }
    if group.high_latency_ms != 0 && !(100..=10_000).contains(&group.high_latency_ms) {
        return Err("高延迟阈值需为 0（继承全局）或 100~10000 毫秒".into());
    }
    if strat == "loadbalance" {
        let raw_mode = group.load_balance_mode.trim().to_string();
        group.load_balance_mode = canonical_load_balance_mode(&raw_mode).to_string();
        if !raw_mode.is_empty() && group.load_balance_mode.is_empty() {
            return Err("无效的负载均衡模式，仅支持 random、round_robin 或 domain_hash".into());
        }
        if group.load_balance_shards < 0 || group.load_balance_shards > MAX_LOAD_BALANCE_NODES_LIMIT
        {
            return Err(format!(
                "负载均衡启用节点数需为 0（全部健康节点）或 1~{MAX_LOAD_BALANCE_NODES_LIMIT}"
            ));
        }
        group.selected_node_id.clear();
        group.manual_pin = false;
    } else {
        group.load_balance_shards = 0;
        group.load_balance_mode.clear();
        if group.selected_node_id.trim().is_empty() {
            group.manual_pin = false;
        }
    }
    validate_group_interval(&group.interval)?;
    Ok(())
}

impl ApiServer {
    pub fn probe_upstream_detour_groups_full<'a>(
        self: &'a Arc<Self>,
        active_node_id: &'a str,
        active_group_id: &'a str,
        hs: &'a HealthSettings,
        force_switch: bool,
        lightweight_only: bool,
        visited: &'a mut HashSet<String>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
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
            for ug in upstream {
                if visited.contains(&ug.id) {
                    continue;
                }
                let ug_rule = if !ug.priority_rule.trim().is_empty() {
                    normalize_priority_rule(&ug.priority_rule)
                } else {
                    normalize_priority_rule(&hs.priority_rule)
                };
                let (ug_mode, ug_force) = if lightweight_only {
                    ("urltest", false)
                } else {
                    (
                        resolve_effective_group_probe_mode("auto", ug_rule, force_switch),
                        force_switch,
                    )
                };
                let _ = self
                    .probe_and_reorder_group_with_visited(
                        &ug.id, ug_mode, ug_rule, hs, ug_force, visited,
                    )
                    .await;
            }
        })
    }

    pub async fn probe_and_reorder_group(
        self: &Arc<Self>,
        group_id: &str,
        mode: &str,
        priority_rule: &str,
        hs: &HealthSettings,
        force_switch: bool,
    ) -> Result<(Group, Vec<ProbeResult>, bool), ApiError> {
        let mut visited = HashSet::new();
        self.probe_and_reorder_group_with_visited(
            group_id,
            mode,
            priority_rule,
            hs,
            force_switch,
            &mut visited,
        )
        .await
    }

    #[allow(clippy::type_complexity)]
    pub fn probe_and_reorder_group_with_visited<'a>(
        self: &'a Arc<Self>,
        group_id: &'a str,
        mode: &'a str,
        priority_rule: &'a str,
        hs: &'a HealthSettings,
        force_switch: bool,
        visited: &'a mut HashSet<String>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<(Group, Vec<ProbeResult>, bool), ApiError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            if !visited.insert(group_id.to_string()) {
                return Ok((Group::default(), Vec::new(), false));
            }
            let mut groups = self
                .store
                .list_groups()
                .map_err(|e| ApiError::internal(e.to_string()))?;
            let Some(mut target) = groups.iter().find(|g| g.id == group_id).cloned() else {
                return Err(ApiError::not_found("group not found"));
            };

            let mut rule = normalize_priority_rule(&hs.priority_rule);
            if !target.priority_rule.trim().is_empty() {
                rule = normalize_priority_rule(&target.priority_rule);
            }
            if !priority_rule.trim().is_empty() {
                rule = normalize_priority_rule(priority_rule);
            }
            let norm_mode = resolve_effective_group_probe_mode(mode, rule, force_switch);
            let test_url = if hs.url.trim().is_empty() {
                DEFAULT_PROBE_URL.to_string()
            } else {
                hs.url.clone()
            };

            if norm_mode != "ping" {
                self.probe_upstream_detour_groups_full(
                    "",
                    &target.id,
                    hs,
                    force_switch,
                    false,
                    visited,
                )
                .await;
                if let Ok(refreshed) = self.store.list_groups() {
                    groups = refreshed;
                    if let Some(t) = groups.iter().find(|g| g.id == group_id).cloned() {
                        target = t;
                    }
                }
            }

            let all_nodes = self.store.list_nodes();
            let all_node_map: HashMap<&str, &Node> =
                all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
            let mut member_nodes = Vec::new();
            let mut node_by_id: HashMap<String, Node> = HashMap::new();
            for nid in &target.node_ids {
                if let Some(&n) = all_node_map.get(nid.as_str()) {
                    member_nodes.push(n.clone());
                    node_by_id.insert(nid.clone(), n.clone());
                }
            }
            if member_nodes.is_empty() {
                return Ok((target, Vec::new(), false));
            }

            let compute_lb_shards =
                |ids: &[String], grp: &Group, lat_lookup: &HashMap<String, i32>| -> Vec<String> {
                    let mut healthy: Vec<String> = ids
                        .iter()
                        .filter(|id| lat_lookup.get(id.as_str()).copied().unwrap_or(0) >= 0)
                        .cloned()
                        .collect();
                    if healthy.is_empty() {
                        healthy = ids.to_vec();
                    }
                    let limit = effective_load_balance_shards(grp) as usize;
                    if healthy.len() > limit {
                        healthy.truncate(limit);
                    }
                    if healthy.len() <= 1 {
                        Vec::new()
                    } else {
                        healthy
                    }
                };
            let initial_lat_map: HashMap<String, i32> = node_by_id
                .iter()
                .map(|(id, n)| (id.clone(), n.latency))
                .collect();
            let orch = self.ensure_orchestrator();
            let prev_lb_shards = if canonical_group_strategy(&target.strategy) == "loadbalance" {
                compute_lb_shards(&target.node_ids, &target, &initial_lat_map)
            } else {
                Vec::new()
            };
            // Snapshot the actually compiled live LB shard node IDs from Orchestrator so
            // pre-probe DB latency updates (e.g., from handle_outbound_failure_event) never
            // mask dead-shard eviction (LB-1).
            let live_lb_shards: Vec<String> =
                if canonical_group_strategy(&target.strategy) == "loadbalance" {
                    orch.live_lb_shard_targets(&target.id)
                        .iter()
                        .map(|t| super::recovery::base_node_id_from_tag(t))
                        .collect()
                } else {
                    Vec::new()
                };
            let initial_selected_node_id = target.selected_node_id.clone();
            let initial_manual_pin = target.manual_pin;

            let group_hops = detour_chain_hops_for_group(&target, &all_nodes, &groups);
            let probe_timeout_ms = compute_probe_timeout_ms(hs.connect_timeout_seconds, group_hops);
            let probe_timeout = Duration::from_millis((probe_timeout_ms.max(10_000)) as u64);

            let (ordered, raw_results) = if !target.detour_id.trim().is_empty()
                && norm_mode == "urltest"
                && orch.status().running
            {
                let mut raw_map: HashMap<String, ProbeResult> =
                    HashMap::with_capacity(member_nodes.len());
                let mut ord: Vec<ProbeResult> = vec![ProbeResult::default(); member_nodes.len()];
                let mut fallback_nodes: Vec<Node> = Vec::new();
                let mut fallback_idx: HashMap<String, usize> = HashMap::new();
                let sem = Arc::new(Semaphore::new(6));
                let mut tasks = Vec::new();

                for (idx, n) in member_nodes.iter().enumerate() {
                    let probe_tag = if n.requires_xray() {
                        node_tag(&n.id)
                    } else {
                        group_scoped_node_tag(&n.id, &target.id)
                    };
                    if !orch.has_loaded_tag(&probe_tag) {
                        fallback_nodes.push(n.clone());
                        fallback_idx.insert(n.id.clone(), idx);
                        continue;
                    }
                    let node_hops =
                        detour_chain_hops_for_node(&n.id, &target.id, &all_nodes, &groups);
                    let member_timeout_ms =
                        compute_probe_timeout_ms(hs.connect_timeout_seconds, node_hops);
                    let orch_c = Arc::clone(&orch);
                    let sem_c = Arc::clone(&sem);
                    let node_id = n.id.clone();
                    let url_c = test_url.clone();
                    tasks.push(tokio::spawn(async move {
                        let _permit = sem_c.acquire_owned().await.ok();
                        let res = match orch_c
                            .probe_proxy_delay(&probe_tag, &url_c, member_timeout_ms)
                            .await
                        {
                            Ok(d) if d > 0 => ProbeResult {
                                node_id: node_id.clone(),
                                latency_ms: d as i64,
                                mode: "urltest".into(),
                                ..Default::default()
                            },
                            Ok(_) => ProbeResult {
                                node_id: node_id.clone(),
                                latency_ms: -1,
                                mode: "urltest".into(),
                                error: "timeout".into(),
                                ..Default::default()
                            },
                            Err(e) => ProbeResult {
                                node_id: node_id.clone(),
                                latency_ms: -1,
                                mode: "urltest".into(),
                                error: e,
                                ..Default::default()
                            },
                        };
                        (idx, node_id, res)
                    }));
                }
                let mut batch_updates = Vec::with_capacity(tasks.len());
                for t in tasks {
                    if let Ok((idx, nid, res)) = t.await {
                        batch_updates.push(NodeProbeMetricUpdate {
                            id: nid.clone(),
                            latency_ms: Some(res.latency_ms as i32),
                            ping_ms: None,
                            down_mbps: None,
                            up_mbps: None,
                        });
                        ord[idx] = res.clone();
                        raw_map.insert(nid, res);
                    }
                }
                if !batch_updates.is_empty() {
                    let _ = self.store.update_nodes_probe_metrics_batch(&batch_updates);
                }
                if !fallback_nodes.is_empty() {
                    let (_, fb_raw) = self
                        .probe_nodes_and_persist_with_group_detour(
                            &fallback_nodes,
                            norm_mode,
                            &test_url,
                            &hs.speed_down_url,
                            &hs.speed_up_url,
                            probe_timeout,
                            &target.detour_id,
                        )
                        .await;
                    for fn_node in &fallback_nodes {
                        let res = fb_raw
                            .get(&fn_node.id)
                            .cloned()
                            .unwrap_or_else(|| ProbeResult {
                                node_id: fn_node.id.clone(),
                                latency_ms: -1,
                                mode: norm_mode.to_string(),
                                error: "no probe result".into(),
                                ..Default::default()
                            });
                        if let Some(&idx) = fallback_idx.get(&fn_node.id) {
                            ord[idx] = res.clone();
                        }
                        raw_map.insert(fn_node.id.clone(), res);
                    }
                }
                (ord, raw_map)
            } else {
                self.probe_nodes_and_persist_with_group_detour(
                    &member_nodes,
                    norm_mode,
                    &test_url,
                    &hs.speed_down_url,
                    &hs.speed_up_url,
                    probe_timeout,
                    &target.detour_id,
                )
                .await
            };

            let mut ranked_ids = target.node_ids.clone();
            ranked_ids.sort_by(|id_a, id_b| {
                group_priority_cmp(
                    node_by_id.get(id_a),
                    node_by_id.get(id_b),
                    raw_results.get(id_a),
                    raw_results.get(id_b),
                    norm_mode,
                    rule,
                )
            });
            target.node_ids = ranked_ids;

            let mut switched = false;
            let mut reverted_to_auto = false;
            let mut speed_selected = false;
            let best_id = target.node_ids[0].clone();
            let best_res = raw_results.get(&best_id);
            let best_reachable = is_probe_reachable(norm_mode, node_by_id.get(&best_id), best_res);
            let best_lat = effective_probe_latency(node_by_id.get(&best_id), best_res);
            let is_speed_mode = matches!(norm_mode, "speed_down" | "speed" | "full");

            let strat = canonical_group_strategy(&target.strategy);
            let trigger = effective_group_failover_trigger(&target);
            let high_lat_ms = effective_group_high_latency_ms(&target, hs);

            match strat.as_str() {
                "loadbalance" => {
                    target.selected_node_id.clear();
                    target.manual_pin = false;
                }
                "urltest" | "failover" => {
                    let prev_selected = target.selected_node_id.clone();
                    if target.manual_pin && !prev_selected.is_empty() {
                        let prev_res = raw_results.get(&prev_selected);
                        let prev_reachable =
                            is_probe_reachable(norm_mode, node_by_id.get(&prev_selected), prev_res);
                        let prev_lat =
                            effective_probe_latency(node_by_id.get(&prev_selected), prev_res);
                        let high_lat_exceeded = trigger != "unavailable_only"
                            && prev_lat >= high_lat_ms
                            && best_reachable
                            && best_id != prev_selected
                            && best_lat > 0
                            && best_lat < high_lat_ms;
                        if !prev_reachable || high_lat_exceeded {
                            let reason = if prev_reachable {
                                format!("延迟过高 ({prev_lat}ms ≥ {high_lat_ms}ms)")
                            } else {
                                "不可达".into()
                            };
                            target.manual_pin = false;
                            if is_speed_mode && best_reachable && !best_id.is_empty() {
                                target.selected_node_id = best_id.clone();
                                speed_selected = true;
                            } else {
                                target.selected_node_id.clear();
                                reverted_to_auto = true;
                            }
                            switched = true;
                            orch.append_log(
                                "system",
                                "warn",
                                &format!(
                                    "策略组「{}」手动锁定节点{}，已自动切回优选模式",
                                    target.name, reason
                                ),
                            );
                        }
                    } else if is_speed_mode && best_reachable && !best_id.is_empty() {
                        target.manual_pin = false;
                        target.selected_node_id = best_id.clone();
                        speed_selected = true;
                        switched = target.selected_node_id != prev_selected;
                    } else if !force_switch && rule == "speed_first" && !prev_selected.is_empty() {
                        let prev_res = raw_results.get(&prev_selected);
                        if is_probe_reachable(norm_mode, node_by_id.get(&prev_selected), prev_res) {
                            target.manual_pin = false;
                            speed_selected = true;
                        } else {
                            target.manual_pin = false;
                            target.selected_node_id.clear();
                            reverted_to_auto = true;
                            switched = true;
                        }
                    } else {
                        target.manual_pin = false;
                        target.selected_node_id.clear();
                        if !prev_selected.is_empty() {
                            reverted_to_auto = true;
                            switched = true;
                        }
                    }
                }
                _ => {
                    let allow_auto_failover = effective_group_auto_failover(&target, hs.failover);
                    let manual_pinned_no_switch =
                        target.auto_failover == Some(false) && !target.selected_node_id.is_empty();
                    let can_switch_selected = (force_switch && !manual_pinned_no_switch)
                        || (!force_switch && allow_auto_failover);
                    if best_reachable && can_switch_selected {
                        let prev_selected = target.selected_node_id.clone();
                        if (force_switch && !manual_pinned_no_switch) || prev_selected.is_empty() {
                            target.selected_node_id = best_id.clone();
                        } else if prev_selected != best_id {
                            let prev_res = raw_results.get(&prev_selected);
                            let prev_reachable = is_probe_reachable(
                                norm_mode,
                                node_by_id.get(&prev_selected),
                                prev_res,
                            );
                            let prev_lat =
                                effective_probe_latency(node_by_id.get(&prev_selected), prev_res);
                            let mut tol = target.tolerance_ms as i64;
                            if tol <= 0 {
                                tol = hs.tolerance_ms as i64;
                            }
                            if tol <= 0 {
                                tol = 50;
                            }
                            let high_lat_triggered = trigger != "unavailable_only"
                                && prev_lat >= high_lat_ms
                                && best_lat > 0
                                && best_lat < high_lat_ms
                                && prev_lat - best_lat >= tol;
                            if !prev_reachable || high_lat_triggered {
                                target.selected_node_id = best_id.clone();
                            }
                        }
                        switched = !target.selected_node_id.is_empty()
                            && target.selected_node_id != prev_selected;
                    }
                }
            }

            // CAS merge against latest persisted group so concurrent manual edits
            // (renaming, manual node selection, strategy tweaks) are never overwritten.
            let mut user_changed_selection = false;
            if let Ok(latest_groups) = self.store.list_groups() {
                if let Some(latest) = latest_groups.into_iter().find(|g| g.id == target.id) {
                    let mut merged = latest.clone();
                    // Preserve any newly added members while applying our probe ordering
                    let mut final_order = Vec::with_capacity(latest.node_ids.len());
                    let latest_set: HashSet<&str> =
                        latest.node_ids.iter().map(String::as_str).collect();
                    for id in &target.node_ids {
                        if latest_set.contains(id.as_str()) {
                            final_order.push(id.clone());
                        }
                    }
                    for id in &latest.node_ids {
                        if !final_order.contains(id) {
                            final_order.push(id.clone());
                        }
                    }
                    merged.node_ids = final_order;
                    if !force_switch
                        && (latest.selected_node_id != initial_selected_node_id
                            || latest.manual_pin != initial_manual_pin)
                    {
                        user_changed_selection = true;
                        switched = false;
                        reverted_to_auto = false;
                        speed_selected = false;
                    } else {
                        merged.selected_node_id = target.selected_node_id.clone();
                        merged.manual_pin = target.manual_pin;
                    }
                    target = merged;
                }
            }
            self.store
                .save_group(target.clone())
                .map_err(|e| ApiError::internal(e.to_string()))?;

            if orch.status().running {
                let mut need_native_lb_refresh = false;
                {
                    let _op = self.op_mu.lock().await;
                    if !user_changed_selection
                        && (strat == "selector"
                            || ((strat == "urltest" || strat == "failover") && speed_selected))
                        && !target.selected_node_id.is_empty()
                    {
                        let mut member_tag = node_tag(&target.selected_node_id);
                        if !target.detour_id.trim().is_empty() {
                            if let Some(n) = node_by_id.get(&target.selected_node_id) {
                                if !n.requires_xray() {
                                    member_tag =
                                        group_scoped_node_tag(&target.selected_node_id, &target.id);
                                }
                            }
                        }
                        let _ = orch.hot_switch(&group_tag(&target.id), &member_tag).await;
                    } else if !user_changed_selection
                        && (strat == "urltest" || strat == "failover")
                        && reverted_to_auto
                    {
                        let _ = orch
                            .hot_switch(&group_tag(&target.id), &group_auto_tag(&target.id))
                            .await;
                    } else if strat == "loadbalance" {
                        let sb_meta = super::capabilities::detect_core_meta(&self.singbox_binary());
                        let native_lb = group_uses_any_native_load_balance(
                            &target,
                            sb_meta.has_load_balance,
                            sb_meta.has_load_balance_v2,
                        );
                        if native_lb {
                            need_native_lb_refresh = true;
                        } else {
                            let mut updated_lat_map = initial_lat_map.clone();
                            for (id, res) in &raw_results {
                                let lat = if !res.error.is_empty() || res.latency_ms < 0 {
                                    -1
                                } else {
                                    res.latency_ms as i32
                                };
                                updated_lat_map.insert(id.clone(), lat);
                            }
                            let new_lb_shards =
                                compute_lb_shards(&target.node_ids, &target, &updated_lat_map);
                            if new_lb_shards != prev_lb_shards || new_lb_shards != live_lb_shards {
                                let rs = self.runtime_state();
                                let _ = self
                                    .reconcile_runtime(
                                        &rs.active_node_id,
                                        &rs.active_group_id,
                                        rs.tun_enabled,
                                    )
                                    .await;
                            }
                        }
                    }
                }

                if need_native_lb_refresh && norm_mode != "ping" {
                    let lb_tag = group_lb_tag(&target.id);
                    if orch.has_loaded_tag(&lb_tag) {
                        let _ = orch
                            .refresh_native_lb(
                                Some(&lb_tag),
                                Duration::from_millis((probe_timeout_ms + 3500) as u64),
                            )
                            .await;
                    }
                }

                if (strat == "urltest" || strat == "failover")
                    && !target.manual_pin
                    && !speed_selected
                    && norm_mode != "ping"
                {
                    let any_failed = raw_results
                        .values()
                        .any(|r| !r.error.is_empty() || r.latency_ms < 0);
                    if reverted_to_auto || any_failed || norm_mode != "urltest" {
                        if let Some(clash) = orch.clash_client() {
                            let _ = self
                                .probe_group_with_fallback(
                                    &target,
                                    &group_auto_tag(&target.id),
                                    &test_url,
                                    probe_timeout_ms,
                                    Some(&clash),
                                )
                                .await;
                        }
                    }
                }
            }

            self.maybe_recover_outage_from_manual_probe(&raw_results)
                .await;
            Ok((target, ordered, switched))
        })
    }
}

pub async fn handle_get_groups(
    State(s): State<Arc<ApiServer>>,
) -> Result<Json<Vec<Group>>, ApiError> {
    let groups = s
        .store
        .list_groups()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(groups))
}

pub async fn handle_post_groups(
    State(s): State<Arc<ApiServer>>,
    Json(mut group): Json<Group>,
) -> Result<Json<Group>, ApiError> {
    let _op = s.op_mu.lock().await;
    if group.id.trim().is_empty() {
        group.id = new_random_id("grp-");
    }
    validate_and_normalize_group_fields(&mut group).map_err(ApiError::bad_request)?;
    let mut existing = s
        .store
        .list_groups()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let prev_group = existing.iter().find(|g| g.id == group.id).cloned();
    if group.sort_order <= 0 {
        group.sort_order = (existing.len() + 1) as i32;
    }
    if let Some(slot) = existing.iter_mut().find(|g| g.id == group.id) {
        *slot = group.clone();
    } else {
        existing.push(group.clone());
    }
    validate_all_detours(&s.store.list_nodes(), &existing).map_err(ApiError::bad_request)?;
    s.store
        .save_group(group.clone())
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    if s.ensure_orchestrator().status().running {
        let rs = s.runtime_state();
        if let Err(err) = s
            .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
            .await
        {
            if let Some(prev) = prev_group {
                let _ = s.store.save_group(prev);
            } else {
                let _ = s.store.delete_group(&group.id);
            }
            return Err(err);
        }
    }
    Ok(Json(group))
}

#[derive(Deserialize)]
pub struct ReorderGroupsReq {
    #[serde(default)]
    group_ids: Vec<String>,
}

pub async fn handle_reorder_groups(
    State(s): State<Arc<ApiServer>>,
    Json(req): Json<ReorderGroupsReq>,
) -> Result<Json<Vec<Group>>, ApiError> {
    let _op = s.op_mu.lock().await;
    let prev_order: Vec<String> = s
        .store
        .list_groups()
        .unwrap_or_default()
        .into_iter()
        .map(|g| g.id)
        .collect();
    s.store
        .reorder_groups(&req.group_ids)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    if s.ensure_orchestrator().status().running {
        let rs = s.runtime_state();
        if let Err(err) = s
            .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
            .await
        {
            let _ = s.store.reorder_groups(&prev_order);
            return Err(err);
        }
    }
    let groups = s
        .store
        .list_groups()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(groups))
}

pub async fn handle_put_group(
    State(s): State<Arc<ApiServer>>,
    Path(id): Path<String>,
    Json(mut group): Json<Group>,
) -> Result<Json<Group>, ApiError> {
    let id = id.trim();
    if id.is_empty() {
        return Err(ApiError::bad_request("group id required"));
    }
    let _op = s.op_mu.lock().await;
    group.id = id.to_string();
    validate_and_normalize_group_fields(&mut group).map_err(ApiError::bad_request)?;
    let existing = s
        .store
        .list_groups()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let mut prev_group: Option<Group> = None;
    let mut candidate = Vec::with_capacity(existing.len() + 1);
    let mut replaced = false;
    for eg in existing {
        if eg.id == group.id {
            prev_group = Some(eg);
            candidate.push(group.clone());
            replaced = true;
        } else {
            candidate.push(eg);
        }
    }
    if !replaced {
        candidate.push(group.clone());
    }
    validate_all_detours(&s.store.list_nodes(), &candidate).map_err(ApiError::bad_request)?;
    s.store
        .save_group(group.clone())
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    if s.ensure_orchestrator().status().running {
        let rs = s.runtime_state();
        if let Err(err) = s
            .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
            .await
        {
            if let Some(prev) = prev_group {
                let _ = s.store.save_group(prev);
            } else {
                let _ = s.store.delete_group(&group.id);
            }
            return Err(err);
        }
    }
    Ok(Json(group))
}

pub async fn handle_delete_group(
    State(s): State<Arc<ApiServer>>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let id = id.trim();
    if id.is_empty() {
        return Err(ApiError::bad_request("group id required"));
    }
    let _op = s.op_mu.lock().await;
    match s.store.delete_group(id) {
        Ok(()) => {}
        Err(StorageError::NotFound) => return Err(ApiError::not_found("group not found")),
        Err(e) => return Err(ApiError::internal(e.to_string())),
    }
    s.clear_detour_references(id);
    if s.runtime_state().active_group_id == id {
        s.set_active_group_id("");
        let _ = s.store.put_setting("runtime.active_group_id", &"");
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
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct GroupSelectReq {
    #[serde(default)]
    node_id: String,
    #[serde(default)]
    auto: bool,
}

pub async fn handle_group_select(
    State(s): State<Arc<ApiServer>>,
    Path(group_id): Path<String>,
    Json(req): Json<GroupSelectReq>,
) -> Result<Json<Value>, ApiError> {
    let group_id = group_id.trim();
    if group_id.is_empty() {
        return Err(ApiError::bad_request("group id required"));
    }
    let node_id = req.node_id.trim().to_string();
    let groups = s
        .store
        .list_groups()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let Some(found_group) = groups.into_iter().find(|g| g.id == group_id) else {
        return Err(ApiError::not_found("group not found"));
    };
    let strat = canonical_group_strategy(&found_group.strategy);
    if strat == "loadbalance" {
        return Err(ApiError::bad_request(
            "负载均衡策略组自动分发流量，不支持手动选择单个节点",
        ));
    }

    let restore_auto = req.auto || node_id.is_empty();
    if restore_auto {
        if strat != "urltest" && strat != "failover" {
            return Err(ApiError::bad_request(
                "node_id is required for selector groups",
            ));
        }
        s.store
            .set_group_selection(group_id, "", false)
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let _op = s.op_mu.lock().await;
        let orch = s.ensure_orchestrator();
        if orch.status().running {
            if orch
                .hot_switch(&group_tag(group_id), &group_auto_tag(group_id))
                .await
                .is_err()
            {
                let rs = s.runtime_state();
                s.reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
                    .await?;
            }
            orch.append_log(
                "system",
                "info",
                &format!("策略组「{}」已恢复自动优选模式", found_group.name),
            );
        }
        return Ok(Json(json!({
            "group_id": group_id,
            "node_id": "",
            "manual_pin": false,
        })));
    }

    let Some(sel_node) = s.store.get_node(&node_id) else {
        return Err(ApiError::bad_request("node not found"));
    };
    let is_manual_pin = strat == "urltest" || strat == "failover";
    s.store
        .set_group_selection(group_id, &node_id, is_manual_pin)
        .map_err(|e| ApiError::internal(e.to_string()))?;

    let _op = s.op_mu.lock().await;
    let orch = s.ensure_orchestrator();
    if orch.status().running {
        let mut member_tag = node_tag(&node_id);
        if !found_group.detour_id.trim().is_empty() && !sel_node.requires_xray() {
            member_tag = group_scoped_node_tag(&node_id, group_id);
        }
        let rs = s.runtime_state();
        if orch
            .hot_switch(&group_tag(group_id), &member_tag)
            .await
            .is_err()
        {
            s.reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
                .await?;
        } else if rs.active_group_id == group_id
            && orch.hot_switch("proxy", &group_tag(group_id)).await.is_ok()
        {
            s.set_kill_switch_baseline(&group_tag(group_id));
        }
        if is_manual_pin {
            orch.append_log(
                "system",
                "info",
                &format!(
                    "策略组「{}」已手动临时锁定至节点「{}」（超时或高延迟时将自动切回优选）",
                    found_group.name,
                    sel_node.display_name()
                ),
            );
        }
    }
    Ok(Json(json!({
        "group_id": group_id,
        "node_id": node_id,
        "manual_pin": is_manual_pin,
    })))
}

#[derive(Deserialize, Default)]
pub struct GroupProbeReq {
    #[serde(default)]
    mode: String,
    #[serde(default)]
    priority_rule: String,
    #[serde(default)]
    url: String,
}

pub async fn handle_group_probe(
    State(s): State<Arc<ApiServer>>,
    Path(group_id): Path<String>,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    let group_id = group_id.trim();
    if group_id.is_empty() {
        return Err(ApiError::bad_request("group id required"));
    }
    let req: GroupProbeReq = if body.is_empty() {
        GroupProbeReq::default()
    } else {
        serde_json::from_slice(&body).map_err(|e| ApiError::bad_request(e.to_string()))?
    };
    let mut hs = s.health_settings().unwrap_or_default();
    if !req.url.trim().is_empty() {
        hs.url = validate_https_probe_url(&req.url).map_err(ApiError::bad_request)?;
    }
    let (group, results, switched) = s
        .probe_and_reorder_group(group_id, &req.mode, &req.priority_rule, &hs, true)
        .await?;
    let mut rule = normalize_priority_rule(&hs.priority_rule);
    if !group.priority_rule.trim().is_empty() {
        rule = normalize_priority_rule(&group.priority_rule);
    }
    if !req.priority_rule.trim().is_empty() {
        rule = normalize_priority_rule(&req.priority_rule);
    }
    let used_mode = resolve_effective_group_probe_mode(&req.mode, rule, true);
    Ok(Json(json!({
        "group": group,
        "results": results,
        "switched": switched,
        "priority_rule": rule,
        "mode": used_mode,
    })))
}
