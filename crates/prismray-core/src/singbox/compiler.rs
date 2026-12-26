// SPDX-License-Identifier: MPL-2.0

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::config::{ListenConfig, Node, Protocol};
use crate::deserialize_null_default;
use crate::ruleset::{RoutingProfile, RuleSetSpec, TailscaleConfig, TAILSCALE_ENDPOINT_TAG};
use crate::singbox::dns::build_dns;
use crate::singbox::inbounds::{build_inbounds, build_rule_sets};
use crate::singbox::outbounds::{
    build_direct_outbound, build_secondary_direct_outbounds, compile_outbound_with_tls_timeout,
    compile_wireguard_endpoint, group_auto_tag, group_lb_tag, group_tag, lb_shard_selector_tag,
    node_tag, normalize_group_timing, validate_detour_target, validate_group_detour_target,
    BLOCK_OUTBOUND_TAG,
};
use crate::singbox::route::{
    build_route, prune_unreferenced_rule_sets, LOAD_BALANCE_AFFINITY_DOMAINS,
};
use crate::singbox::system_mesh::{
    detect_system_tailscale, detect_system_zerotier, detect_tun_exclude_interfaces,
    SystemTailscaleInfo, SystemZeroTierInfo,
};
use crate::storage::{
    canonical_failover_trigger, canonical_group_strategy, canonical_load_balance_mode,
    effective_group_load_balance_mode, effective_group_load_balance_shards,
    normalize_group_load_balance_shards, Group,
};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InterfaceDirectSubnet {
    #[serde(default, alias = "Interface")]
    pub interface: String,
    #[serde(
        default,
        alias = "CIDRs",
        deserialize_with = "deserialize_null_default"
    )]
    pub cidrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CompileInput {
    #[serde(
        default,
        alias = "Nodes",
        deserialize_with = "deserialize_null_default"
    )]
    pub nodes: Vec<Node>,
    #[serde(
        default,
        alias = "Groups",
        deserialize_with = "deserialize_null_default"
    )]
    pub groups: Vec<Group>,
    #[serde(
        default,
        alias = "Listeners",
        deserialize_with = "deserialize_null_default"
    )]
    pub listeners: Vec<ListenConfig>,
    #[serde(default, alias = "Routing")]
    pub routing: RoutingProfile,
    #[serde(
        default,
        alias = "RuleSets",
        deserialize_with = "deserialize_null_default"
    )]
    pub rule_sets: Vec<RuleSetSpec>,
    #[serde(default, alias = "ActiveNodeID")]
    pub active_node_id: String,
    #[serde(default, alias = "ActiveGroupID")]
    pub active_group_id: String,
    #[serde(default, alias = "MixedListen")]
    pub mixed_listen: String,
    #[serde(default, alias = "MixedPort")]
    pub mixed_port: i32,
    #[serde(default, alias = "DefaultInterface")]
    pub default_interface: String,
    #[serde(
        default,
        alias = "SecondaryNICSubnets",
        deserialize_with = "deserialize_null_default"
    )]
    pub secondary_nic_subnets: Vec<InterfaceDirectSubnet>,
    #[serde(default, alias = "TProxyListen")]
    pub tproxy_listen: String,
    #[serde(default, alias = "TProxyPort")]
    pub tproxy_port: i32,
    #[serde(default, alias = "RouterTUNStack")]
    pub router_tun_stack: String,
    #[serde(default, alias = "DNSListen")]
    pub dns_listen: String,
    #[serde(default, alias = "DNSPort")]
    pub dns_port: i32,
    #[serde(default, alias = "ClashAPIPort")]
    pub clash_api_port: i32,
    #[serde(default, alias = "ClashAPISecret")]
    pub clash_api_secret: String,
    #[serde(default, alias = "EnableTUN")]
    pub enable_tun: bool,
    #[serde(default, alias = "TUNStack")]
    pub tun_stack: String,
    #[serde(default, alias = "MultiNIC")]
    pub multi_nic: bool,
    #[serde(default, alias = "AndroidMode")]
    pub android_mode: bool,
    #[serde(default, alias = "ProtectPath")]
    pub protect_path: String,
    #[serde(default, alias = "AndroidNativeTun")]
    pub android_native_tun: bool,
    #[serde(default, alias = "AndroidTunMTU")]
    pub android_tun_mtu: i32,
    #[serde(default, alias = "AndroidAppSocksPort")]
    pub android_app_socks_port: i32,
    #[serde(default, alias = "AndroidAppSocksSecret")]
    pub android_app_socks_secret: String,
    #[serde(
        default,
        alias = "AndroidAppPackages",
        deserialize_with = "deserialize_null_default"
    )]
    pub android_app_packages: Vec<String>,
    #[serde(default, alias = "DefaultMark")]
    pub default_mark: u32,
    #[serde(
        default,
        alias = "XrayBridgePorts",
        deserialize_with = "deserialize_null_default"
    )]
    pub xray_bridge_ports: HashMap<String, i32>,
    #[serde(default, alias = "XrayBridgeUsername")]
    pub xray_bridge_username: String,
    #[serde(default, alias = "XrayBridgePassword")]
    pub xray_bridge_password: String,
    #[serde(default, alias = "IncludeNaive")]
    pub include_naive: bool,
    #[serde(default, alias = "ForceRemoteRules")]
    pub force_remote_rules: bool,
    #[serde(default, alias = "CacheFilePath")]
    pub cache_file_path: String,
    #[serde(default, alias = "HighLatencyMS")]
    pub high_latency_ms: i32,
    #[serde(default, alias = "HealthPriorityRule")]
    pub health_priority_rule: String,
    #[serde(default, alias = "ProbeURL")]
    pub probe_url: String,
    #[serde(default, alias = "ConnectTimeoutSeconds")]
    pub connect_timeout_seconds: i32,
    #[serde(
        default,
        alias = "ResolvedNodeIPs",
        deserialize_with = "deserialize_null_default"
    )]
    pub resolved_node_ips: HashMap<String, Vec<String>>,
    #[serde(default, alias = "Tailscale")]
    pub tailscale: Option<TailscaleConfig>,
    #[serde(default, alias = "TailscaleStateDir")]
    pub tailscale_state_dir: String,
    #[serde(default, alias = "SystemTailscale")]
    pub system_tailscale: Option<SystemTailscaleInfo>,
    #[serde(default, alias = "SystemZeroTier")]
    pub system_zerotier: Option<SystemZeroTierInfo>,
    #[serde(default, alias = "TUNExcludeInterfaces")]
    pub tun_exclude_interfaces: Option<Vec<String>>,
    #[serde(default, alias = "SupportsNativeLoadBalance")]
    pub supports_native_load_balance: bool,
    #[serde(default, alias = "SupportsNativeLoadBalanceV2")]
    pub supports_native_load_balance_v2: bool,
}

/// Exact mappings for compiler-generated detours. User IDs may themselves
/// contain "--via-" or even match the first candidate for a generated tag.
#[derive(Debug, Clone, Default)]
pub struct ScopedTags {
    pub(crate) originals: HashMap<String, String>,
    members: HashMap<String, HashMap<String, String>>,
}

impl ScopedTags {
    pub(crate) fn member(&self, node_id: &str, group_id: &str) -> String {
        self.members
            .get(group_id)
            .and_then(|m| m.get(node_id))
            .cloned()
            .unwrap_or_else(|| node_tag(node_id))
    }

    pub(crate) fn original<'a>(&'a self, tag: &'a str) -> &'a str {
        self.originals.get(tag).map(String::as_str).unwrap_or(tag)
    }
}

#[derive(Debug, Clone)]
pub struct CompileOutput {
    pub scoped_tags: ScopedTags,
    pub raw: Vec<u8>,
    pub active_tag: String,
    pub included_tags: HashSet<String>,
    pub skipped_naive: Vec<String>,
    pub lb_shard_targets: HashMap<String, Vec<String>>,
    /// Maps group_id -> inner `group-<id>-lb` tag for native load-balance groups wrapped in
    /// an outer Kill-Switch `selector` (`group-<id>`).
    pub lb_native_selectors: HashMap<String, String>,
}

pub fn effective_load_balance_shards(g: &Group) -> i32 {
    effective_group_load_balance_shards(g.load_balance_shards)
}

pub fn group_uses_native_load_balance(g: &Group, supports_native_load_balance: bool) -> bool {
    supports_native_load_balance
        && canonical_group_strategy(&g.strategy) == "loadbalance"
        && matches!(
            canonical_load_balance_mode(&g.load_balance_mode),
            "random" | "round_robin"
        )
}

pub fn group_uses_native_load_balance_v2(g: &Group, supports_native_load_balance_v2: bool) -> bool {
    supports_native_load_balance_v2 && canonical_group_strategy(&g.strategy) == "loadbalance"
}

pub fn group_uses_any_native_load_balance(g: &Group, supports_v1: bool, supports_v2: bool) -> bool {
    group_uses_native_load_balance_v2(g, supports_v2)
        || group_uses_native_load_balance(g, supports_v1)
}

/// Orders load-balance member node IDs by DB latency so cold-start Top-N picks fastest known nodes
/// immediately at `t=0`: measured healthy (asc) < untested (`0`) < failed (`< 0`), preserving
/// relative config order within ties and deduplicating IDs.
fn sort_lb_member_ids_by_latency(
    node_ids: &[String],
    node_map: &HashMap<String, Node>,
) -> Vec<String> {
    let mut seen = HashSet::with_capacity(node_ids.len());
    let mut indexed: Vec<(usize, &String, u8, i32)> = Vec::with_capacity(node_ids.len());
    for (idx, id) in node_ids.iter().enumerate() {
        if !seen.insert(id.as_str()) {
            continue;
        }
        let lat = node_map.get(id).map(|n| n.latency).unwrap_or(0);
        let tier = if lat > 0 {
            0
        } else if lat == 0 {
            1
        } else {
            2
        };
        indexed.push((idx, id, tier, lat));
    }
    indexed.sort_by_key(|&(idx, _, tier, lat)| (tier, if tier == 0 { lat } else { 0 }, idx));
    indexed
        .into_iter()
        .map(|(_, id, _, _)| id.clone())
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn build_group_outbound(
    g: &Group,
    tag: &str,
    members: &[String],
    default_member_tag: &str,
    probe_url: &str,
    default_auto_interval: &str,
    global_high_latency_ms: i32,
    android_mode: bool,
    connect_timeout_str: &str,
    supports_native_load_balance: bool,
    supports_native_load_balance_v2: bool,
) -> Map<String, Value> {
    let strategy = canonical_group_strategy(&g.strategy);
    match strategy.as_str() {
        "urltest" => {
            let (interval, idle_timeout, tol) = normalize_group_timing(
                &g.interval,
                default_auto_interval,
                g.tolerance_ms,
                50,
                android_mode,
            );
            let mut ob = Map::new();
            ob.insert("type".into(), json!("urltest"));
            ob.insert("tag".into(), json!(tag));
            ob.insert("outbounds".into(), json!(members));
            ob.insert("url".into(), json!(probe_url));
            ob.insert("interval".into(), json!(interval));
            ob.insert("tolerance".into(), json!(tol));
            // Keep existing healthy TCP/UDP streams alive during periodic background latency
            // re-ranking; dead-node eviction explicitly closes stale connections on failed tags,
            // while outer selector switches (manual / Kill Switch) still interrupt immediately.
            ob.insert("interrupt_exist_connections".into(), json!(false));
            if !idle_timeout.is_empty() {
                ob.insert("idle_timeout".into(), json!(idle_timeout));
            }
            ob
        }
        "failover" => {
            let trigger = canonical_failover_trigger(&g.failover_trigger);
            let mut high_lat = g.high_latency_ms;
            if high_lat <= 0 {
                high_lat = global_high_latency_ms;
            }
            if high_lat <= 0 {
                high_lat = 800;
            }
            let mut raw_tol = g.tolerance_ms;
            let mut default_tol = 150;
            if raw_tol >= high_lat {
                raw_tol = 0;
            }
            if trigger == "unavailable_only" {
                // Keep well below u16::MAX so uint16(delay + tolerance) in sing-box urltest
                // never wraps around and causes spurious failovers on small latency jitter.
                raw_tol = 30000;
                default_tol = 30000;
            }
            let (interval, idle_timeout, tol) = normalize_group_timing(
                &g.interval,
                default_auto_interval,
                raw_tol,
                default_tol,
                android_mode,
            );
            let mut ob = Map::new();
            ob.insert("type".into(), json!("urltest"));
            ob.insert("tag".into(), json!(tag));
            ob.insert("outbounds".into(), json!(members));
            ob.insert("url".into(), json!(probe_url));
            ob.insert("interval".into(), json!(interval));
            ob.insert("tolerance".into(), json!(tol));
            ob.insert("interrupt_exist_connections".into(), json!(false));
            if !idle_timeout.is_empty() {
                ob.insert("idle_timeout".into(), json!(idle_timeout));
            }
            ob
        }
        "loadbalance" => {
            if group_uses_any_native_load_balance(
                g,
                supports_native_load_balance,
                supports_native_load_balance_v2,
            ) {
                let (interval, idle_timeout, tol) =
                    normalize_group_timing(&g.interval, "3m", g.tolerance_ms, 50, android_mode);
                let lb_strategy = if supports_native_load_balance_v2 {
                    effective_group_load_balance_mode(&g.load_balance_mode)
                } else {
                    canonical_load_balance_mode(&g.load_balance_mode)
                };
                let mut ob = Map::new();
                ob.insert("type".into(), json!("load-balance"));
                ob.insert("tag".into(), json!(tag));
                ob.insert("outbounds".into(), json!(members));
                ob.insert("strategy".into(), json!(lb_strategy));
                ob.insert("url".into(), json!(probe_url));
                ob.insert("interval".into(), json!(interval));
                if !connect_timeout_str.is_empty() {
                    ob.insert("connect_timeout".into(), json!(connect_timeout_str));
                }
                ob.insert("failure_cooldown".into(), json!("30s"));
                ob.insert("max_retries".into(), json!(2));
                if supports_native_load_balance_v2 {
                    let max_nodes = normalize_group_load_balance_shards(g.load_balance_shards);
                    if max_nodes > 0 {
                        ob.insert("max_nodes".into(), json!(max_nodes));
                    }
                    ob.insert("tolerance".into(), json!(tol));
                    if !idle_timeout.is_empty() {
                        ob.insert("idle_timeout".into(), json!(idle_timeout));
                    }
                    ob.insert(
                        "affinity_domains".into(),
                        json!(LOAD_BALANCE_AFFINITY_DOMAINS),
                    );
                }
                return ob;
            }
            let (interval, idle_timeout, tol) =
                normalize_group_timing(&g.interval, "10m", g.tolerance_ms, 150, android_mode);
            let mut ob = Map::new();
            ob.insert("type".into(), json!("urltest"));
            ob.insert("tag".into(), json!(tag));
            ob.insert("outbounds".into(), json!(members));
            ob.insert("url".into(), json!(probe_url));
            ob.insert("interval".into(), json!(interval));
            ob.insert("tolerance".into(), json!(tol));
            ob.insert("interrupt_exist_connections".into(), json!(false));
            if !idle_timeout.is_empty() {
                ob.insert("idle_timeout".into(), json!(idle_timeout));
            }
            ob
        }
        _ => {
            let mut sel = Map::new();
            sel.insert("type".into(), json!("selector"));
            sel.insert("tag".into(), json!(tag));
            sel.insert("outbounds".into(), json!(members));
            sel.insert("interrupt_exist_connections".into(), json!(true));
            if !default_member_tag.is_empty() {
                sel.insert("default".into(), json!(default_member_tag));
            }
            sel
        }
    }
}

pub fn compile(mut input: CompileInput) -> Result<CompileOutput, String> {
    input.routing.normalize();
    if (input.tproxy_port > 0 || !input.router_tun_stack.trim().is_empty())
        && !input.enable_tun
        && !input.android_mode
    {
        input.routing.fake_ip = false;
    }
    if input.mixed_port <= 0 {
        input.mixed_port = 10808;
    }
    if input.clash_api_port <= 0 {
        input.clash_api_port = 9090;
    }
    if input.tun_stack.is_empty() {
        input.tun_stack = if cfg!(target_os = "linux") {
            "mixed".into()
        } else {
            "gvisor".into()
        };
    }

    let mut included_tags: HashSet<String> =
        HashSet::from(["direct".to_string(), BLOCK_OUTBOUND_TAG.to_string()]);
    let mut skipped_naive: Vec<String> = Vec::new();
    let mut lb_shard_targets: HashMap<String, Vec<String>> = HashMap::new();
    let mut lb_native_selectors: HashMap<String, String> = HashMap::new();
    let lb_allow_direct_fallback = input.routing.effective_outage_policy() == "direct_fallback";

    let node_map: HashMap<String, Node> = input
        .nodes
        .iter()
        .filter(|n| !n.id.is_empty())
        .map(|n| (n.id.clone(), n.clone()))
        .collect();

    let mut endpoints: Vec<Map<String, Value>> = Vec::new();
    let mut block_ob = Map::new();
    block_ob.insert("type".into(), json!("block"));
    block_ob.insert("tag".into(), json!(BLOCK_OUTBOUND_TAG));
    let mut outbounds: Vec<Map<String, Value>> =
        vec![build_direct_outbound(&input.protect_path), block_ob];

    let connect_timeout_sec = if (2..=30).contains(&input.connect_timeout_seconds) {
        input.connect_timeout_seconds
    } else {
        5
    };
    let connect_timeout_str = format!("{connect_timeout_sec}s");
    // Load-balance DialContext covers TCP connect + TLS/REALITY handshake; give 2x headroom
    // (4..=10s) so evening cross-border handshakes (e.g. 4.8s) are not prematurely aborted and
    // passively cooled down while genuinely blackholed nodes still fail over promptly.
    let lb_connect_timeout_str = format!("{}s", (connect_timeout_sec * 2).clamp(4, 10));
    // Give TLS/REALITY handshakes 2x connect_timeout headroom (5..=15s; +3s for multi-hop clones)
    // so congested cross-border links do not suffer spurious TLS timeouts.
    let tls_handshake_timeout_owned = if (2..=30).contains(&input.connect_timeout_seconds) {
        format!("{}s", (connect_timeout_sec * 2).clamp(5, 15))
    } else {
        String::new()
    };
    let tls_handshake_timeout_str = tls_handshake_timeout_owned.as_str();
    let chained_tls_handshake_timeout_owned = if (2..=30).contains(&input.connect_timeout_seconds) {
        format!("{}s", ((connect_timeout_sec * 2).clamp(5, 15) + 3).min(30))
    } else {
        String::new()
    };
    let probe_url = if input.probe_url.trim().is_empty() {
        "https://www.gstatic.com/generate_204".to_string()
    } else {
        input.probe_url.trim().to_string()
    };

    let mut selectable_tags: Vec<String> = Vec::new();
    let mut seen_node_ids: HashSet<String> = HashSet::new();
    for n in &input.nodes {
        if n.id.is_empty() || !seen_node_ids.insert(n.id.clone()) {
            continue;
        }
        if n.protocol == Protocol::Naive && !input.include_naive {
            skipped_naive.push(n.id.clone());
            continue;
        }
        let tag = node_tag(&n.id);
        if n.requires_xray() {
            let bridge_port = input.xray_bridge_ports.get(&n.id).copied().unwrap_or(0);
            if bridge_port <= 0 {
                return Err(format!(
                    "missing Xray coprocessor loopback port for node {:?}",
                    n.id
                ));
            }
            let mut ob = Map::new();
            ob.insert("type".into(), json!("socks"));
            ob.insert("tag".into(), json!(tag));
            ob.insert("server".into(), json!("127.0.0.1"));
            ob.insert("server_port".into(), json!(bridge_port));
            ob.insert("version".into(), json!("5"));
            if !input.xray_bridge_username.is_empty() && !input.xray_bridge_password.is_empty() {
                ob.insert("username".into(), json!(input.xray_bridge_username));
                ob.insert("password".into(), json!(input.xray_bridge_password));
            }
            ob.insert("connect_timeout".into(), json!(connect_timeout_str));
            ob.insert("inet4_bind_address".into(), json!("127.0.0.1"));
            outbounds.push(ob);
            included_tags.insert(tag.clone());
            selectable_tags.push(tag);
            continue;
        }
        if n.protocol == Protocol::WireGuard {
            let ep =
                compile_wireguard_endpoint(n, &tag, &input.protect_path, &connect_timeout_str)?;
            endpoints.push(ep);
            included_tags.insert(tag.clone());
            selectable_tags.push(tag);
            continue;
        }
        let ob = compile_outbound_with_tls_timeout(
            n,
            &tag,
            &input.protect_path,
            input.android_mode,
            &connect_timeout_str,
            tls_handshake_timeout_str,
        )?;
        outbounds.push(ob);
        included_tags.insert(tag.clone());
        selectable_tags.push(tag);
    }

    let group_map: HashMap<String, Group> = input
        .groups
        .iter()
        .filter(|g| !g.id.is_empty())
        .map(|g| (g.id.clone(), g.clone()))
        .collect();
    let default_auto_interval = if input.android_mode { "5m" } else { "3m" };

    let mut group_tag_map: HashSet<String> = HashSet::new();
    // Track indices into `outbounds` for mutation during group detour scoping.
    let mut group_ob_idx: HashMap<String, usize> = HashMap::new();
    let mut group_auto_idx: HashMap<String, usize> = HashMap::new();
    let mut group_lb_idx: HashMap<String, usize> = HashMap::new();
    let mut lb_shards: HashMap<String, Vec<String>> = HashMap::new();

    for g in &input.groups {
        let strat = canonical_group_strategy(&g.strategy);
        let ordered_ids: Vec<String> = if strat == "loadbalance" {
            sort_lb_member_ids_by_latency(&g.node_ids, &node_map)
        } else {
            let mut seen = HashSet::with_capacity(g.node_ids.len());
            g.node_ids
                .iter()
                .filter(|id| seen.insert(id.as_str()))
                .cloned()
                .collect()
        };
        let members: Vec<String> = ordered_ids
            .iter()
            .map(|id| node_tag(id))
            .filter(|t| included_tags.contains(t))
            .collect();
        if members.is_empty() {
            continue;
        }
        let gtag = group_tag(&g.id);
        let def_tag = if !g.selected_node_id.is_empty()
            && included_tags.contains(&node_tag(&g.selected_node_id))
        {
            node_tag(&g.selected_node_id)
        } else {
            String::new()
        };
        if strat == "urltest" || strat == "failover" {
            let auto_tag = group_auto_tag(&g.id);
            let auto_ob = build_group_outbound(
                g,
                &auto_tag,
                &members,
                "",
                &probe_url,
                default_auto_interval,
                input.high_latency_ms,
                input.android_mode,
                &connect_timeout_str,
                input.supports_native_load_balance,
                input.supports_native_load_balance_v2,
            );
            let a_idx = outbounds.len();
            outbounds.push(auto_ob);
            group_auto_idx.insert(g.id.clone(), a_idx);
            included_tags.insert(auto_tag.clone());

            let mut sel_members = Vec::with_capacity(members.len() + 1);
            sel_members.push(auto_tag.clone());
            sel_members.extend(members.iter().cloned());
            let mut sel_def = auto_tag;
            let eff_priority = if g.priority_rule.trim().is_empty() {
                input.health_priority_rule.trim()
            } else {
                g.priority_rule.trim()
            };
            if (g.manual_pin || eff_priority.eq_ignore_ascii_case("speed_first"))
                && !def_tag.is_empty()
                && members.iter().any(|m| m == &def_tag)
            {
                sel_def = def_tag;
            }
            let mut sel_ob = Map::new();
            sel_ob.insert("type".into(), json!("selector"));
            sel_ob.insert("tag".into(), json!(gtag));
            sel_ob.insert("outbounds".into(), json!(sel_members));
            sel_ob.insert("default".into(), json!(sel_def));
            sel_ob.insert("interrupt_exist_connections".into(), json!(true));
            let s_idx = outbounds.len();
            outbounds.push(sel_ob);
            group_ob_idx.insert(g.id.clone(), s_idx);
            included_tags.insert(gtag.clone());
            group_tag_map.insert(gtag);
            continue;
        }

        if strat == "loadbalance"
            && group_uses_any_native_load_balance(
                g,
                input.supports_native_load_balance,
                input.supports_native_load_balance_v2,
            )
        {
            let lb_inner_tag = group_lb_tag(&g.id);
            let lb_ob = build_group_outbound(
                g,
                &lb_inner_tag,
                &members,
                "",
                &probe_url,
                default_auto_interval,
                input.high_latency_ms,
                input.android_mode,
                &lb_connect_timeout_str,
                input.supports_native_load_balance,
                input.supports_native_load_balance_v2,
            );
            let lb_idx = outbounds.len();
            outbounds.push(lb_ob);
            group_lb_idx.insert(g.id.clone(), lb_idx);
            included_tags.insert(lb_inner_tag.clone());

            // Wrap native load-balance behind a thin selector so Kill Switch / direct_fallback
            // applies even to custom rules and listeners pointing directly to `group-<id>`.
            let mut sel_members = vec![lb_inner_tag.clone(), BLOCK_OUTBOUND_TAG.to_string()];
            if lb_allow_direct_fallback {
                sel_members.push("direct".to_string());
            }
            let mut sel_ob = Map::new();
            sel_ob.insert("type".into(), json!("selector"));
            sel_ob.insert("tag".into(), json!(gtag));
            sel_ob.insert("outbounds".into(), json!(sel_members));
            sel_ob.insert("default".into(), json!(lb_inner_tag));
            sel_ob.insert("interrupt_exist_connections".into(), json!(true));
            let s_idx = outbounds.len();
            outbounds.push(sel_ob);
            group_ob_idx.insert(g.id.clone(), s_idx);
            included_tags.insert(gtag.clone());
            group_tag_map.insert(gtag);
            lb_native_selectors.insert(g.id.clone(), lb_inner_tag);
            continue;
        }

        let gob = build_group_outbound(
            g,
            &gtag,
            &members,
            &def_tag,
            &probe_url,
            default_auto_interval,
            input.high_latency_ms,
            input.android_mode,
            &connect_timeout_str,
            input.supports_native_load_balance,
            input.supports_native_load_balance_v2,
        );
        let g_idx = outbounds.len();
        outbounds.push(gob);
        group_ob_idx.insert(g.id.clone(), g_idx);
        included_tags.insert(gtag.clone());
        group_tag_map.insert(gtag.clone());

        if strat == "loadbalance" {
            let mut healthy: Vec<String> = Vec::new();
            for id in &ordered_ids {
                let tag = node_tag(id);
                if !included_tags.contains(&tag) {
                    continue;
                }
                if node_map.get(id).is_some_and(|n| n.latency >= 0) {
                    healthy.push(tag);
                }
            }
            if healthy.is_empty() {
                healthy.extend(members.iter().cloned());
            }
            let shard_limit = effective_load_balance_shards(g) as usize;
            if healthy.len() > shard_limit {
                healthy.truncate(shard_limit);
            }
            if healthy.len() > 1 {
                lb_shards.insert(gtag, healthy);
            }
        }
    }

    // Wire standalone chained proxy detour references on sing-box native outbounds & WireGuard endpoints.
    let resolve_relay_tag = |detour_id: &str, included: &HashSet<String>| -> String {
        let gtag = group_tag(detour_id);
        if included.contains(&gtag) {
            return gtag;
        }
        let ntag = node_tag(detour_id);
        if included.contains(&ntag) {
            return ntag;
        }
        String::new()
    };

    for n in &input.nodes {
        if n.id.is_empty() || n.requires_xray() {
            continue;
        }
        let detour_id = n.detour_id.trim();
        if detour_id.is_empty() {
            continue;
        }
        if validate_detour_target(&n.id, detour_id, &input.nodes, &input.groups).is_err() {
            continue;
        }
        let relay_tag = resolve_relay_tag(detour_id, &included_tags);
        if relay_tag.is_empty() {
            continue;
        }
        let ntag = node_tag(&n.id);
        if let Some(ob) = outbounds
            .iter_mut()
            .find(|o| o.get("tag").and_then(Value::as_str) == Some(ntag.as_str()))
        {
            ob.insert("detour".into(), json!(relay_tag));
            ob.remove("protect_path");
        } else if let Some(ep) = endpoints
            .iter_mut()
            .find(|e| e.get("tag").and_then(Value::as_str) == Some(ntag.as_str()))
        {
            ep.insert("detour".into(), json!(relay_tag));
            ep.remove("protect_path");
        }
    }

    // Synthesize scoped chained clones for policy groups defining Group.DetourID.
    let mut scoped_tags = ScopedTags::default();
    struct ScopedCtx<'a> {
        scoped_tags: &'a mut ScopedTags,
        node_map: &'a HashMap<String, Node>,
        group_map: &'a HashMap<String, Group>,
        outbounds: &'a mut Vec<Map<String, Value>>,
        endpoints: &'a mut Vec<Map<String, Value>>,
        included_tags: &'a mut HashSet<String>,
        scoped_cache: HashMap<(String, String, String), String>,
        probe_url: &'a str,
        default_auto_interval: &'a str,
        high_latency_ms: i32,
        android_mode: bool,
        connect_timeout_str: &'a str,
        lb_connect_timeout_str: &'a str,
        tls_handshake_timeout_str: &'a str,
        supports_native_load_balance: bool,
        supports_native_load_balance_v2: bool,
    }

    impl<'a> ScopedCtx<'a> {
        fn unique_scoped_tag(&self, base_candidate: String, terminal_detour_tag: &str) -> String {
            if !self.included_tags.contains(&base_candidate) {
                return base_candidate;
            }
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(base_candidate.as_bytes());
            h.update(b"|");
            h.update(terminal_detour_tag.as_bytes());
            let sum = h.finalize();
            let suffix = hex::encode(&sum[..4]);
            let mut cand = format!("{base_candidate}-{suffix}");
            let mut n = 1usize;
            while self.included_tags.contains(&cand) {
                cand = format!("{base_candidate}-{suffix}-{n}");
                n += 1;
            }
            cand
        }

        fn ensure_scoped_target(
            &mut self,
            target_id: &str,
            scope: &str,
            terminal_detour_tag: &str,
            depth: usize,
        ) -> String {
            const MAX_DEPTH: usize = 8;
            let target_id = target_id.trim();
            if target_id.is_empty() || depth > MAX_DEPTH {
                return String::new();
            }
            let cache_key = (
                target_id.to_owned(),
                scope.to_owned(),
                terminal_detour_tag.to_owned(),
            );
            if let Some(existing) = self.scoped_cache.get(&cache_key) {
                return existing.clone();
            }

            if let Some(sub_g) = self.group_map.get(target_id).cloned() {
                let scoped_group_tag = self.unique_scoped_tag(
                    format!("{}{scope}", group_tag(&sub_g.id)),
                    terminal_detour_tag,
                );
                self.scoped_cache
                    .insert(cache_key.clone(), scoped_group_tag.clone());
                let mut eff_terminal = terminal_detour_tag.to_string();
                let sub_detour = sub_g.detour_id.trim();
                if !sub_detour.is_empty() {
                    let chained = self.ensure_scoped_target(
                        sub_detour,
                        scope,
                        terminal_detour_tag,
                        depth + 1,
                    );
                    if !chained.is_empty() {
                        eff_terminal = chained;
                    }
                }
                let mut scoped_members = Vec::new();
                let mut seen_scoped_members = HashSet::new();
                let mut scoped_default = String::new();
                for mid in &sub_g.node_ids {
                    let mtag = self.ensure_scoped_target(mid, scope, &eff_terminal, depth + 1);
                    if !mtag.is_empty() && seen_scoped_members.insert(mtag.clone()) {
                        if sub_g.selected_node_id == *mid {
                            scoped_default = mtag.clone();
                        }
                        scoped_members.push(mtag);
                    }
                }
                if scoped_members.is_empty() {
                    self.scoped_cache.remove(&cache_key);
                    return String::new();
                }
                let sub_strat = canonical_group_strategy(&sub_g.strategy);
                if sub_strat == "urltest" || sub_strat == "failover" {
                    let auto_tag = self.unique_scoped_tag(
                        format!("{}{scope}", group_auto_tag(&sub_g.id)),
                        terminal_detour_tag,
                    );
                    let auto_ob = build_group_outbound(
                        &sub_g,
                        &auto_tag,
                        &scoped_members,
                        "",
                        self.probe_url,
                        self.default_auto_interval,
                        self.high_latency_ms,
                        self.android_mode,
                        self.connect_timeout_str,
                        false,
                        false,
                    );
                    self.outbounds.push(auto_ob);
                    self.included_tags.insert(auto_tag.clone());
                    self.scoped_tags
                        .originals
                        .insert(auto_tag.clone(), group_auto_tag(&sub_g.id));
                    let mut sel_members = Vec::with_capacity(scoped_members.len() + 1);
                    sel_members.push(auto_tag.clone());
                    sel_members.extend(scoped_members.iter().cloned());
                    let sel_def = if sub_g.manual_pin
                        && !scoped_default.is_empty()
                        && scoped_members.iter().any(|m| m == &scoped_default)
                    {
                        scoped_default
                    } else {
                        auto_tag
                    };
                    let mut sel_ob = Map::new();
                    sel_ob.insert("type".into(), json!("selector"));
                    sel_ob.insert("tag".into(), json!(scoped_group_tag));
                    sel_ob.insert("outbounds".into(), json!(sel_members));
                    sel_ob.insert("default".into(), json!(sel_def));
                    sel_ob.insert("interrupt_exist_connections".into(), json!(true));
                    self.outbounds.push(sel_ob);
                } else {
                    let eff_timeout = if sub_strat == "loadbalance" {
                        self.lb_connect_timeout_str
                    } else {
                        self.connect_timeout_str
                    };
                    let sub_ob = build_group_outbound(
                        &sub_g,
                        &scoped_group_tag,
                        &scoped_members,
                        &scoped_default,
                        self.probe_url,
                        self.default_auto_interval,
                        self.high_latency_ms,
                        self.android_mode,
                        eff_timeout,
                        self.supports_native_load_balance,
                        self.supports_native_load_balance_v2,
                    );
                    self.outbounds.push(sub_ob);
                }
                self.included_tags.insert(scoped_group_tag.clone());
                self.scoped_tags
                    .originals
                    .insert(scoped_group_tag.clone(), group_tag(&sub_g.id));
                return scoped_group_tag;
            }

            let Some(n) = self.node_map.get(target_id).cloned() else {
                return String::new();
            };
            let base_tag = node_tag(&n.id);
            if !self.included_tags.contains(&base_tag) {
                return String::new();
            }
            if n.requires_xray() {
                return base_tag;
            }
            let scoped_tag =
                self.unique_scoped_tag(format!("{base_tag}{scope}"), terminal_detour_tag);
            self.scoped_cache
                .insert(cache_key.clone(), scoped_tag.clone());

            let mut detour_for_clone = terminal_detour_tag.to_string();
            let n_detour = n.detour_id.trim();
            if !n_detour.is_empty() {
                let chained =
                    self.ensure_scoped_target(n_detour, scope, terminal_detour_tag, depth + 1);
                if !chained.is_empty() {
                    detour_for_clone = chained;
                }
            }

            if n.protocol == Protocol::WireGuard {
                let Ok(mut ep) =
                    compile_wireguard_endpoint(&n, &scoped_tag, "", self.connect_timeout_str)
                else {
                    self.scoped_cache.remove(&cache_key);
                    return base_tag;
                };
                ep.insert("detour".into(), json!(detour_for_clone));
                ep.remove("protect_path");
                self.endpoints.push(ep);
                self.included_tags.insert(scoped_tag.clone());
                self.scoped_tags
                    .originals
                    .insert(scoped_tag.clone(), base_tag);
                return scoped_tag;
            }

            let Ok(mut ob) = compile_outbound_with_tls_timeout(
                &n,
                &scoped_tag,
                "",
                self.android_mode,
                self.connect_timeout_str,
                self.tls_handshake_timeout_str,
            ) else {
                self.scoped_cache.remove(&cache_key);
                return base_tag;
            };
            ob.insert("detour".into(), json!(detour_for_clone));
            ob.remove("protect_path");
            self.outbounds.push(ob);
            self.included_tags.insert(scoped_tag.clone());
            self.scoped_tags
                .originals
                .insert(scoped_tag.clone(), base_tag);
            scoped_tag
        }
    }

    {
        let mut sctx = ScopedCtx {
            scoped_tags: &mut scoped_tags,
            node_map: &node_map,
            group_map: &group_map,
            outbounds: &mut outbounds,
            endpoints: &mut endpoints,
            included_tags: &mut included_tags,
            scoped_cache: HashMap::new(),
            probe_url: &probe_url,
            default_auto_interval,
            high_latency_ms: input.high_latency_ms,
            android_mode: input.android_mode,
            connect_timeout_str: &connect_timeout_str,
            lb_connect_timeout_str: &lb_connect_timeout_str,
            tls_handshake_timeout_str: chained_tls_handshake_timeout_owned.as_str(),
            supports_native_load_balance: input.supports_native_load_balance,
            supports_native_load_balance_v2: input.supports_native_load_balance_v2,
        };

        for g in &input.groups {
            let g_detour = g.detour_id.trim();
            if g_detour.is_empty() {
                continue;
            }
            let Some(&g_idx) = group_ob_idx.get(&g.id) else {
                continue;
            };
            if validate_group_detour_target(&g.id, g_detour, &input.nodes, &input.groups).is_err() {
                continue;
            }
            let relay_tag = resolve_relay_tag(g_detour, sctx.included_tags);
            if relay_tag.is_empty() {
                continue;
            }
            let scope = format!("--via-{}", g.id);
            let ordered_ids = if canonical_group_strategy(&g.strategy) == "loadbalance" {
                sort_lb_member_ids_by_latency(&g.node_ids, &node_map)
            } else {
                let mut seen = HashSet::with_capacity(g.node_ids.len());
                g.node_ids
                    .iter()
                    .filter(|id| seen.insert(id.as_str()))
                    .cloned()
                    .collect()
            };
            let mut scoped_members = Vec::new();
            let mut scoped_by_member_id: HashMap<String, String> = HashMap::new();
            for mid in &ordered_ids {
                let mtag = sctx.ensure_scoped_target(mid, &scope, &relay_tag, 1);
                if !mtag.is_empty() {
                    scoped_members.push(mtag.clone());
                    scoped_by_member_id.insert(mid.clone(), mtag);
                }
            }
            if scoped_members.is_empty() {
                continue;
            }
            if let Some(&a_idx) = group_auto_idx.get(&g.id) {
                let auto_tag = group_auto_tag(&g.id);
                sctx.outbounds[a_idx].insert("outbounds".into(), json!(scoped_members));
                let mut sel_members = Vec::with_capacity(scoped_members.len() + 1);
                sel_members.push(auto_tag.clone());
                sel_members.extend(scoped_members.iter().cloned());
                sctx.outbounds[g_idx].insert("outbounds".into(), json!(sel_members));
                let eff_priority = if g.priority_rule.trim().is_empty() {
                    input.health_priority_rule.trim()
                } else {
                    g.priority_rule.trim()
                };
                if (g.manual_pin || eff_priority.eq_ignore_ascii_case("speed_first"))
                    && !g.selected_node_id.is_empty()
                {
                    if let Some(def_scoped) = scoped_by_member_id.get(&g.selected_node_id) {
                        sctx.outbounds[g_idx].insert("default".into(), json!(def_scoped));
                    } else {
                        sctx.outbounds[g_idx].insert("default".into(), json!(auto_tag));
                    }
                } else {
                    sctx.outbounds[g_idx].insert("default".into(), json!(auto_tag));
                }
            } else if let Some(&lb_idx) = group_lb_idx.get(&g.id) {
                sctx.outbounds[lb_idx].insert("outbounds".into(), json!(scoped_members));
            } else {
                sctx.outbounds[g_idx].insert("outbounds".into(), json!(scoped_members));
                let is_selector =
                    sctx.outbounds[g_idx].get("type").and_then(Value::as_str) == Some("selector");
                if is_selector && !g.selected_node_id.is_empty() {
                    if let Some(def_scoped) = scoped_by_member_id.get(&g.selected_node_id) {
                        sctx.outbounds[g_idx].insert("default".into(), json!(def_scoped));
                    }
                }
            }
            let gtag = group_tag(&g.id);
            if let std::collections::hash_map::Entry::Occupied(mut e) = lb_shards.entry(gtag) {
                let mut remapped = Vec::new();
                for id in &ordered_ids {
                    if let Some(st) = scoped_by_member_id.get(id) {
                        if node_map.get(id).is_some_and(|n| n.latency >= 0) {
                            remapped.push(st.clone());
                        }
                    }
                }
                if remapped.is_empty() {
                    remapped.extend(scoped_members.iter().cloned());
                }
                let shard_limit = effective_load_balance_shards(g) as usize;
                if remapped.len() > shard_limit {
                    remapped.truncate(shard_limit);
                }
                if remapped.len() > 1 {
                    e.insert(remapped);
                } else {
                    e.remove();
                }
            }
            sctx.scoped_tags
                .members
                .insert(g.id.clone(), scoped_by_member_id);
        }
    }

    // Wrap every active load-balance shard in its own selector (<tag> -> [memberTag, block-out(, direct)])
    for g in &input.groups {
        let gtag = group_tag(&g.id);
        let Some(orig_members) = lb_shards.get(&gtag).cloned() else {
            continue;
        };
        if orig_members.len() <= 1 {
            continue;
        }
        let mut wrapped = Vec::with_capacity(orig_members.len());
        for (i, member_tag) in orig_members.iter().enumerate() {
            let shard_sel_tag = lb_shard_selector_tag(&g.id, i);
            let mut sel = Map::new();
            sel.insert("type".into(), json!("selector"));
            sel.insert("tag".into(), json!(shard_sel_tag));
            let mut shard_outbounds = vec![member_tag.clone(), BLOCK_OUTBOUND_TAG.to_string()];
            if lb_allow_direct_fallback {
                shard_outbounds.push("direct".to_string());
            }
            sel.insert("outbounds".into(), json!(shard_outbounds));
            sel.insert("default".into(), json!(member_tag));
            sel.insert("interrupt_exist_connections".into(), json!(true));
            outbounds.push(sel);
            included_tags.insert(shard_sel_tag.clone());
            wrapped.push(shard_sel_tag);
        }
        lb_shards.insert(gtag, wrapped);
        lb_shard_targets.insert(g.id.clone(), orig_members);
    }

    // Mount built-in parallel Tailscale / Headscale mesh endpoint when enabled.
    if let Some(ts_in) = input.tailscale.as_ref().filter(|t| t.enabled) {
        let mut ts_cfg = ts_in.clone();
        ts_cfg.normalize();
        let mut ep = Map::new();
        ep.insert("type".into(), json!("tailscale"));
        ep.insert("tag".into(), json!(TAILSCALE_ENDPOINT_TAG));
        ep.insert("hostname".into(), json!(ts_cfg.hostname));
        ep.insert("accept_routes".into(), json!(ts_cfg.accept_routes));
        ep.insert("udp_timeout".into(), json!(ts_cfg.udp_timeout));
        let state_dir = input.tailscale_state_dir.trim();
        if !state_dir.is_empty() {
            ep.insert("state_directory".into(), json!(state_dir));
        }
        if !ts_cfg.auth_key.is_empty() {
            ep.insert("auth_key".into(), json!(ts_cfg.auth_key));
        }
        if !ts_cfg.control_url.is_empty() {
            ep.insert("control_url".into(), json!(ts_cfg.control_url));
        }
        if ts_cfg.ephemeral {
            ep.insert("ephemeral".into(), json!(true));
        }
        if !ts_cfg.exit_node.is_empty() {
            ep.insert("exit_node".into(), json!(ts_cfg.exit_node));
            if ts_cfg.exit_node_allow_lan {
                ep.insert("exit_node_allow_lan_access".into(), json!(true));
            }
        }
        if !ts_cfg.advertise_routes.is_empty() {
            ep.insert("advertise_routes".into(), json!(ts_cfg.advertise_routes));
        }
        if ts_cfg.advertise_exit_node {
            ep.insert("advertise_exit_node".into(), json!(true));
        }
        let mut detour_tag = String::new();
        if !ts_cfg.detour_id.is_empty() {
            let resolved = resolve_relay_tag(&ts_cfg.detour_id, &included_tags);
            if !resolved.is_empty() && resolved != "direct" {
                detour_tag = resolved;
            }
        }
        if !detour_tag.is_empty() {
            ep.insert("detour".into(), json!(detour_tag));
            if input.routing.mode != "direct" && detour_tag != "proxy" {
                ep.insert("domain_resolver".into(), json!("remote-dns"));
            } else {
                ep.insert("domain_resolver".into(), json!("local-dns"));
            }
        } else if !input.protect_path.is_empty() {
            ep.insert("protect_path".into(), json!(input.protect_path));
        }
        endpoints.push(ep);
        included_tags.insert(TAILSCALE_ENDPOINT_TAG.to_string());
    }

    // Determine top-level "proxy" selector members and default.
    let mut proxy_members: Vec<String> = Vec::new();
    for g in &input.groups {
        let gtag = group_tag(&g.id);
        if group_tag_map.contains(&gtag) {
            proxy_members.push(gtag);
        }
    }
    proxy_members.extend(selectable_tags);
    let has_proxy_targets = !proxy_members.is_empty();
    let outage_pol = input.routing.effective_outage_policy();
    if outage_pol == "kill_switch" {
        proxy_members.push(BLOCK_OUTBOUND_TAG.into());
    } else if !has_proxy_targets {
        proxy_members = vec!["direct".into()];
    } else if outage_pol == "direct_fallback" {
        proxy_members.push("direct".into());
    }

    let mut default_proxy = proxy_members[0].clone();
    if !input.active_group_id.is_empty()
        && included_tags.contains(&group_tag(&input.active_group_id))
    {
        default_proxy = group_tag(&input.active_group_id);
    } else if !input.active_node_id.is_empty()
        && included_tags.contains(&node_tag(&input.active_node_id))
    {
        default_proxy = node_tag(&input.active_node_id);
    } else if !has_proxy_targets && outage_pol == "kill_switch" {
        default_proxy = BLOCK_OUTBOUND_TAG.into();
    }
    let active_tag = default_proxy.clone();

    {
        let mut sel = Map::new();
        sel.insert("type".into(), json!("selector"));
        sel.insert("tag".into(), json!("proxy"));
        sel.insert("outbounds".into(), json!(proxy_members));
        sel.insert("default".into(), json!(default_proxy));
        sel.insert("interrupt_exist_connections".into(), json!(true));
        outbounds.push(sel);
        included_tags.insert("proxy".into());
    }

    // Build listener-specific selectors when ListenConfig binds TargetOutbound, TargetGroupID, or NodeIDs.
    let mut listener_targets: HashMap<String, String> = HashMap::new();
    for l in &input.listeners {
        if !l.enabled || !(1..=65535).contains(&l.port) {
            continue;
        }
        if l.target_outbound.trim().eq_ignore_ascii_case("direct") {
            listener_targets.insert(l.id.clone(), "direct".into());
            continue;
        }
        if !l.target_group_id.is_empty() && included_tags.contains(&group_tag(&l.target_group_id)) {
            listener_targets.insert(l.id.clone(), group_tag(&l.target_group_id));
            continue;
        }
        let valid: Vec<String> = l
            .node_ids
            .iter()
            .map(|id| node_tag(id))
            .filter(|t| included_tags.contains(t))
            .collect();
        if valid.len() == 1 {
            listener_targets.insert(l.id.clone(), valid[0].clone());
        } else if valid.len() > 1 {
            let ltag = format!("listener-{}", l.id);
            let mut lob = Map::new();
            lob.insert("type".into(), json!("urltest"));
            lob.insert("tag".into(), json!(ltag));
            lob.insert("outbounds".into(), json!(valid));
            lob.insert("url".into(), json!(probe_url));
            lob.insert("interval".into(), json!(default_auto_interval));
            lob.insert("tolerance".into(), json!(100));
            lob.insert("interrupt_exist_connections".into(), json!(true));
            outbounds.push(lob);
            listener_targets.insert(l.id.clone(), ltag.clone());
            included_tags.insert(ltag);
        } else {
            listener_targets.insert(l.id.clone(), "proxy".into());
        }
    }

    let mut name_to_tag: HashMap<String, String> = HashMap::new();
    for n in &input.nodes {
        if n.id.is_empty() {
            continue;
        }
        let tag = node_tag(&n.id);
        if !included_tags.contains(&tag) {
            continue;
        }
        let k1 = n.name.trim().to_ascii_lowercase();
        if !k1.is_empty() {
            name_to_tag.insert(k1, tag.clone());
        }
        let k2 = n.display_name().trim().to_ascii_lowercase();
        if !k2.is_empty() {
            name_to_tag.insert(k2, tag);
        }
    }
    for g in &input.groups {
        let gtag = group_tag(&g.id);
        if !included_tags.contains(&gtag) {
            continue;
        }
        let key = g.name.trim().to_ascii_lowercase();
        if !key.is_empty() {
            name_to_tag.insert(key, gtag);
        }
    }

    let compiled_rule_sets = build_rule_sets(&input.rule_sets, input.force_remote_rules);
    let rule_set_tags: HashSet<String> = compiled_rule_sets
        .iter()
        .filter_map(|rs| rs.get("tag").and_then(Value::as_str).map(String::from))
        .filter(|t| !t.is_empty())
        .collect();

    let mut sys_ts = SystemTailscaleInfo::default();
    let built_in_ts = input.tailscale.as_ref().is_some_and(|t| t.enabled);
    if !input.android_mode && !built_in_ts && input.routing.bypass_system_tailscale_enabled() {
        sys_ts = match &input.system_tailscale {
            Some(s) => s.clone(),
            None => detect_system_tailscale(),
        };
        if sys_ts.detected && !sys_ts.interface.is_empty() {
            let mut ob = Map::new();
            ob.insert("type".into(), json!("direct"));
            ob.insert("tag".into(), json!("system-tailscale-direct"));
            ob.insert("bind_interface".into(), json!(sys_ts.interface));
            outbounds.push(ob);
            included_tags.insert("system-tailscale-direct".into());
        }
    }

    let sys_zt = if !input.android_mode {
        match &input.system_zerotier {
            Some(z) => z.clone(),
            None => detect_system_zerotier(),
        }
    } else {
        SystemZeroTierInfo::default()
    };

    let tun_exclude_ifaces = if input.enable_tun && !input.android_mode && cfg!(target_os = "linux")
    {
        match &input.tun_exclude_interfaces {
            Some(v) => v.clone(),
            None => detect_tun_exclude_interfaces(),
        }
    } else {
        Vec::new()
    };

    let inbounds = build_inbounds(&input, &sys_ts, &sys_zt, &tun_exclude_ifaces);
    let secondary_direct_rules = build_secondary_direct_outbounds(
        &input,
        &sys_ts.interface,
        &mut outbounds,
        &mut included_tags,
    );

    let router_dns_active = !input.android_mode && (1..=65535).contains(&input.dns_port);
    let dns_obj = build_dns(
        &input.routing,
        &input.nodes,
        &rule_set_tags,
        &input.protect_path,
        input.tailscale.as_ref(),
        input.android_mode,
        router_dns_active,
        &sys_ts,
    );
    let mut route_obj = build_route(
        &input.routing,
        &input,
        &input.listeners,
        &listener_targets,
        compiled_rule_sets,
        &rule_set_tags,
        &included_tags,
        &name_to_tag,
        &lb_shards,
        &active_tag,
        &sys_ts,
        &sys_zt,
        secondary_direct_rules,
    );
    prune_unreferenced_rule_sets(&dns_obj, &mut route_obj);

    let clash_mode = match input.routing.mode.as_str() {
        "global" => "Global",
        "direct" => "Direct",
        _ => "Rule",
    };

    let mut exp_obj = Map::new();
    exp_obj.insert(
        "clash_api".into(),
        json!({
            "external_controller": format!("127.0.0.1:{}", input.clash_api_port),
            "secret": input.clash_api_secret,
            "default_mode": clash_mode,
            "access_control_allow_private_network": true,
        }),
    );
    let cp = input.cache_file_path.trim();
    if (input.routing.fake_ip && input.routing.mode != "direct") || !cp.is_empty() {
        let mut cache_cfg = Map::new();
        cache_cfg.insert("enabled".into(), json!(true));
        if input.routing.fake_ip && input.routing.mode != "direct" {
            cache_cfg.insert("store_fakeip".into(), json!(true));
        }
        if !cp.is_empty() {
            cache_cfg.insert("path".into(), json!(cp));
        }
        exp_obj.insert("cache_file".into(), Value::Object(cache_cfg));
    }

    let mut doc = Map::new();
    doc.insert(
        "log".into(),
        json!({
            "level": input.routing.log_level,
            "timestamp": true,
        }),
    );
    doc.insert("dns".into(), Value::Object(dns_obj));
    doc.insert(
        "inbounds".into(),
        Value::Array(inbounds.into_iter().map(Value::Object).collect()),
    );
    doc.insert(
        "outbounds".into(),
        Value::Array(outbounds.into_iter().map(Value::Object).collect()),
    );
    doc.insert("route".into(), Value::Object(route_obj));
    doc.insert("experimental".into(), Value::Object(exp_obj));
    if !endpoints.is_empty() {
        doc.insert(
            "endpoints".into(),
            Value::Array(endpoints.into_iter().map(Value::Object).collect()),
        );
    }

    let raw = serde_json::to_vec_pretty(&Value::Object(doc))
        .map_err(|e| format!("json serialize error: {e}"))?;
    Ok(CompileOutput {
        scoped_tags,
        raw,
        active_tag,
        included_tags,
        skipped_naive,
        lb_shard_targets,
        lb_native_selectors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_trojan(id: &str, ip: &str) -> Node {
        Node {
            id: id.into(),
            name: id.into(),
            protocol: Protocol::Trojan,
            address: ip.into(),
            port: 443,
            password: "secret".into(),
            security: "tls".into(),
            sni: format!("{id}.example"),
            ..Default::default()
        }
    }

    #[test]
    fn lb_shards_include_direct_only_under_direct_fallback() {
        let mut routing = RoutingProfile::default_profile();
        routing.outage_policy = "direct_fallback".into();
        let out = compile(CompileInput {
            nodes: vec![
                dummy_trojan("n1", "198.51.100.1"),
                dummy_trojan("n2", "198.51.100.2"),
            ],
            groups: vec![Group {
                id: "glb".into(),
                name: "LB".into(),
                strategy: "loadbalance".into(),
                node_ids: vec!["n1".into(), "n2".into()],
                ..Default::default()
            }],
            active_group_id: "glb".into(),
            routing,
            mixed_listen: "127.0.0.1".into(),
            mixed_port: 10808,
            clash_api_port: 9090,
            clash_api_secret: "sec".into(),
            force_remote_rules: true,
            ..Default::default()
        })
        .unwrap();
        let doc: Value = serde_json::from_slice(&out.raw).unwrap();
        let shard0 = doc["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "prismray-shard-0-glb")
            .expect("missing prismray-shard-0-glb");
        let obs: Vec<&str> = shard0["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(obs, vec!["node-n1", "block-out", "direct"]);
    }

    #[test]
    fn speed_first_group_defaults_to_selected_node() {
        let out = compile(CompileInput {
            nodes: vec![
                dummy_trojan("n1", "198.51.100.1"),
                dummy_trojan("n2", "198.51.100.2"),
            ],
            groups: vec![Group {
                id: "gu".into(),
                name: "Auto".into(),
                strategy: "urltest".into(),
                node_ids: vec!["n1".into(), "n2".into()],
                selected_node_id: "n2".into(),
                manual_pin: false,
                priority_rule: "speed_first".into(),
                ..Default::default()
            }],
            active_group_id: "gu".into(),
            routing: RoutingProfile::default_profile(),
            mixed_listen: "127.0.0.1".into(),
            mixed_port: 10808,
            clash_api_port: 9090,
            clash_api_secret: "sec".into(),
            force_remote_rules: true,
            ..Default::default()
        })
        .unwrap();
        let doc: Value = serde_json::from_slice(&out.raw).unwrap();
        let grp = doc["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "group-gu")
            .expect("missing group-gu");
        assert_eq!(grp["default"], "node-n2");
    }

    #[test]
    fn failover_unavailable_only_tolerance_avoids_u16_wraparound() {
        let out = compile(CompileInput {
            nodes: vec![
                dummy_trojan("n1", "198.51.100.1"),
                dummy_trojan("n2", "198.51.100.2"),
            ],
            groups: vec![Group {
                id: "gf".into(),
                name: "Failover".into(),
                strategy: "failover".into(),
                failover_trigger: "unavailable_only".into(),
                node_ids: vec!["n1".into(), "n2".into()],
                ..Default::default()
            }],
            active_group_id: "gf".into(),
            routing: RoutingProfile::default_profile(),
            mixed_listen: "127.0.0.1".into(),
            mixed_port: 10808,
            clash_api_port: 9090,
            clash_api_secret: "sec".into(),
            connect_timeout_seconds: 5,
            force_remote_rules: true,
            ..Default::default()
        })
        .unwrap();
        let doc: Value = serde_json::from_slice(&out.raw).unwrap();
        let auto = doc["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "prismray-auto-gf")
            .expect("missing prismray-auto-gf");
        let tol = auto["tolerance"].as_u64().unwrap();
        assert!(tol <= 30000, "tolerance {tol} risks u16 overflow");
        assert_eq!(auto["interrupt_exist_connections"], false);
        // Runtime connect_timeout_seconds=5 gives 2x (10s) TLS handshake headroom.
        let n1 = doc["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "node-n1")
            .unwrap();
        assert_eq!(n1["tls"]["handshake_timeout"], "10s");
    }

    #[test]
    fn native_load_balance_compiles_and_falls_back_when_unsupported() {
        let mk = |supports_v1: bool, supports_v2: bool, mode: &str, max_nodes: i32| {
            compile(CompileInput {
                nodes: vec![
                    dummy_trojan("n1", "198.51.100.1"),
                    dummy_trojan("n2", "198.51.100.2"),
                ],
                groups: vec![Group {
                    id: "glb".into(),
                    name: "LB".into(),
                    strategy: "loadbalance".into(),
                    load_balance_mode: mode.into(),
                    load_balance_shards: max_nodes,
                    node_ids: vec!["n1".into(), "n2".into()],
                    ..Default::default()
                }],
                active_group_id: "glb".into(),
                routing: RoutingProfile::default_profile(),
                mixed_listen: "127.0.0.1".into(),
                mixed_port: 10808,
                clash_api_port: 9090,
                clash_api_secret: "sec".into(),
                connect_timeout_seconds: 5,
                supports_native_load_balance: supports_v1,
                supports_native_load_balance_v2: supports_v2,
                force_remote_rules: true,
                ..Default::default()
            })
            .unwrap()
        };

        // v2: all 3 strategies (including domain_hash) compile to inner load-balance + outer Kill-Switch selector.
        let native_v2 = mk(true, true, "domain_hash", 2);
        assert!(native_v2.lb_shard_targets.is_empty());
        assert_eq!(
            native_v2.lb_native_selectors.get("glb").map(String::as_str),
            Some("prismray-lb-glb")
        );
        let doc: Value = serde_json::from_slice(&native_v2.raw).unwrap();
        let outer = doc["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "group-glb")
            .expect("missing outer selector group-glb");
        assert_eq!(outer["type"], "selector");
        assert_eq!(outer["default"], "prismray-lb-glb");
        let inner = doc["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "prismray-lb-glb")
            .expect("missing inner load-balance prismray-lb-glb");
        assert_eq!(inner["type"], "load-balance");
        assert_eq!(inner["strategy"], "domain_hash");
        assert_eq!(inner["max_nodes"], 2);
        assert_eq!(inner["connect_timeout"], "10s");
        assert!(inner.get("affinity_domains").is_some());

        // v1 only: random compiles without v2-only fields; domain_hash falls back to regex shards.
        let native_v1 = mk(true, false, "random", 2);
        let v1_doc: Value = serde_json::from_slice(&native_v1.raw).unwrap();
        let v1_inner = v1_doc["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "prismray-lb-glb")
            .expect("missing v1 inner load-balance");
        assert_eq!(v1_inner["type"], "load-balance");
        assert_eq!(v1_inner["strategy"], "random");
        assert!(v1_inner.get("max_nodes").is_none());
        assert!(v1_inner.get("affinity_domains").is_none());

        let v1_hash_fb = mk(true, false, "domain_hash", 0);
        assert_eq!(
            v1_hash_fb.lb_shard_targets.get("glb"),
            Some(&vec!["node-n1".to_string(), "node-n2".to_string()])
        );

        let fallback = mk(false, false, "random", 0);
        assert_eq!(
            fallback.lb_shard_targets.get("glb"),
            Some(&vec!["node-n1".to_string(), "node-n2".to_string()])
        );
        let fb_doc: Value = serde_json::from_slice(&fallback.raw).unwrap();
        let fb_grp = fb_doc["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "group-glb")
            .unwrap();
        assert_eq!(fb_grp["type"], "urltest");
        assert_eq!(fb_grp["interrupt_exist_connections"], false);
    }

    #[test]
    fn r1_internal_tags_never_collide_with_conflicting_user_group_ids() {
        let nodes = vec![
            dummy_trojan("n1", "198.51.100.1"),
            dummy_trojan("n2", "198.51.100.2"),
        ];
        let mut groups = vec![
            Group {
                id: "team".into(),
                name: "Team LB".into(),
                strategy: "loadbalance".into(),
                load_balance_mode: "round_robin".into(),
                node_ids: vec!["n1".into(), "n2".into()],
                ..Default::default()
            },
            Group {
                id: "team-lb".into(),
                name: "Team LB Selector".into(),
                strategy: "selector".into(),
                node_ids: vec!["n1".into(), "n2".into()],
                ..Default::default()
            },
            Group {
                id: "pool".into(),
                name: "Pool Auto".into(),
                strategy: "urltest".into(),
                node_ids: vec!["n1".into(), "n2".into()],
                ..Default::default()
            },
            Group {
                id: "pool-auto".into(),
                name: "Pool Auto Selector".into(),
                strategy: "selector".into(),
                node_ids: vec!["n1".into(), "n2".into()],
                ..Default::default()
            },
        ];
        for reversed in [false, true] {
            if reversed {
                groups.reverse();
            }
            for native_v2 in [true, false] {
                let out = compile(CompileInput {
                    nodes: nodes.clone(),
                    groups: groups.clone(),
                    active_group_id: "team".into(),
                    routing: RoutingProfile::default_profile(),
                    mixed_listen: "127.0.0.1".into(),
                    mixed_port: 10808,
                    clash_api_port: 9090,
                    clash_api_secret: "sec".into(),
                    supports_native_load_balance: native_v2,
                    supports_native_load_balance_v2: native_v2,
                    force_remote_rules: true,
                    ..Default::default()
                })
                .unwrap();
                let doc: Value = serde_json::from_slice(&out.raw).unwrap();
                let obs = doc["outbounds"].as_array().unwrap();
                let mut seen = HashSet::new();
                for ob in obs {
                    let tag = ob["tag"].as_str().unwrap();
                    assert!(
                        seen.insert(tag.to_string()),
                        "duplicate outbound tag {tag} (reversed={reversed}, native_v2={native_v2})"
                    );
                }
                assert!(seen.contains("group-team"));
                assert!(seen.contains("group-team-lb"));
                assert!(seen.contains("group-pool"));
                assert!(seen.contains("group-pool-auto"));
                assert!(seen.contains("prismray-auto-pool"));
                if native_v2 {
                    assert!(seen.contains("prismray-lb-team"));
                } else {
                    assert!(seen.contains("prismray-shard-0-team"));
                }
            }
        }
    }

    #[test]
    fn scoped_tags_preserve_ids_even_when_the_generated_tag_is_taken() {
        let out = compile(CompileInput {
            nodes: vec![
                dummy_trojan("n", "198.51.100.1"),
                dummy_trojan("n--via-team", "198.51.100.2"),
                dummy_trojan("relay", "198.51.100.3"),
            ],
            groups: vec![Group {
                id: "team".into(),
                name: "Team".into(),
                strategy: "selector".into(),
                selected_node_id: "n".into(),
                node_ids: vec!["n".into(), "n--via-team".into()],
                detour_id: "relay".into(),
                ..Default::default()
            }],
            active_group_id: "team".into(),
            routing: RoutingProfile::default_profile(),
            mixed_listen: "127.0.0.1".into(),
            mixed_port: 10808,
            clash_api_port: 9090,
            force_remote_rules: true,
            ..Default::default()
        })
        .unwrap();
        let first = out.scoped_tags.member("n", "team");
        let second = out.scoped_tags.member("n--via-team", "team");
        assert_ne!(first, "node-n--via-team");
        assert_ne!(first, second);
        assert_eq!(out.scoped_tags.original(&first), "node-n");
        assert_eq!(out.scoped_tags.original(&second), "node-n--via-team");
        assert_eq!(
            out.scoped_tags.original("node-n--via-team"),
            "node-n--via-team"
        );
        let config: Value = serde_json::from_slice(&out.raw).unwrap();
        let group = config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "group-team")
            .unwrap();
        assert_eq!(group["default"], first);
    }

    #[test]
    fn loadbalance_group_supported_as_upstream_detour() {
        let mut landing = dummy_trojan("landing", "198.51.100.99");
        landing.detour_id = "g-front-lb".into();
        let out = compile(CompileInput {
            nodes: vec![
                dummy_trojan("f1", "198.51.100.1"),
                dummy_trojan("f2", "198.51.100.2"),
                landing,
            ],
            groups: vec![Group {
                id: "g-front-lb".into(),
                name: "Front LB".into(),
                strategy: "loadbalance".into(),
                load_balance_mode: "round_robin".into(),
                node_ids: vec!["f1".into(), "f2".into()],
                ..Default::default()
            }],
            active_node_id: "landing".into(),
            routing: RoutingProfile::default_profile(),
            mixed_listen: "127.0.0.1".into(),
            mixed_port: 10808,
            clash_api_port: 9090,
            clash_api_secret: "sec".into(),
            supports_native_load_balance: true,
            supports_native_load_balance_v2: true,
            force_remote_rules: true,
            ..Default::default()
        })
        .unwrap();
        let doc: Value = serde_json::from_slice(&out.raw).unwrap();
        let landing_ob = doc["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "node-landing")
            .unwrap();
        assert_eq!(landing_ob["detour"], "group-g-front-lb");
    }
}
