// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use ipnet::IpNet;
use serde_json::{json, Map, Value};

use crate::config::{Node, Protocol};
use crate::singbox::compiler::CompileInput;
use crate::storage::Group;

pub const LINUX_AUTO_REDIRECT_OUTPUT_MARK: u32 = 0x21782;
pub const BLOCK_OUTBOUND_TAG: &str = "block-out";
pub const MAX_LOAD_BALANCE_SHARDS: i32 = crate::storage::DEFAULT_LOAD_BALANCE_SHARDS;
pub const MAX_LOAD_BALANCE_SHARDS_LIMIT: i32 = crate::storage::MAX_LOAD_BALANCE_SHARDS_LIMIT;
pub const ANDROID_APP_INBOUND_TAG: &str = "android-app-in";
pub const ANDROID_APP_OTHER_USER: &str = "__other__";

const MAX_DETOUR_CHAIN_DEPTH: usize = 8;

pub const INTERNAL_AUTO_PREFIX: &str = "prismray-auto-";
pub const INTERNAL_LB_PREFIX: &str = "prismray-lb-";
pub const INTERNAL_SHARD_PREFIX: &str = "prismray-shard-";

pub fn node_tag(id: &str) -> String {
    format!("node-{id}")
}

pub fn group_tag(id: &str) -> String {
    format!("group-{id}")
}

pub fn group_auto_tag(id: &str) -> String {
    format!("{INTERNAL_AUTO_PREFIX}{id}")
}

pub fn group_lb_tag(id: &str) -> String {
    format!("{INTERNAL_LB_PREFIX}{id}")
}

pub fn lb_shard_selector_tag(group_id: &str, idx: usize) -> String {
    format!("{INTERNAL_SHARD_PREFIX}{idx}-{group_id}")
}

pub fn is_internal_lb_tag(tag: &str) -> bool {
    tag.starts_with(INTERNAL_LB_PREFIX)
}

pub fn parse_internal_group_tag(tag: &str) -> Option<&str> {
    tag.strip_prefix(INTERNAL_AUTO_PREFIX)
        .or_else(|| tag.strip_prefix(INTERNAL_LB_PREFIX))
        .filter(|id| !id.is_empty())
}

pub fn parse_lb_shard_selector_tag(tag: &str) -> Option<(&str, usize)> {
    let rest = tag.strip_prefix(INTERNAL_SHARD_PREFIX)?;
    let (idx_str, gid) = rest.split_once('-')?;
    if gid.is_empty() {
        return None;
    }
    let idx = idx_str.parse::<usize>().ok()?;
    Some((gid, idx))
}

pub fn group_scoped_node_tag(node_id: &str, group_id: &str) -> String {
    format!("{}--via-{group_id}", node_tag(node_id))
}

/// Checks whether `libcronet` shared library exists alongside `sing-box` or in standard paths.
pub fn cronet_available(singbox_binary: &str) -> bool {
    if !singbox_binary.is_empty() {
        if let Some(dir) = Path::new(singbox_binary).parent() {
            for candidate in ["libcronet.so", "libcronet.dylib", "cronet.dll"] {
                let p = dir.join(candidate);
                if p.is_file() {
                    return true;
                }
            }
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.join("libcronet.so").is_file() {
                return true;
            }
        }
    }
    for p in ["/usr/lib/libcronet.so", "/usr/local/lib/libcronet.so"] {
        if Path::new(p).is_file() {
            return true;
        }
    }
    false
}

/// Parses a Go-style duration string (e.g., `"30s"`, `"5m"`, `"1h30m"`, `"500ms"`).
pub fn parse_go_duration(raw: &str) -> Result<Duration, String> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') {
        return Err(format!("invalid duration {raw:?}"));
    }
    let s = s.strip_prefix('+').unwrap_or(s);
    if s == "0" {
        return Ok(Duration::ZERO);
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut total_nanos: u128 = 0;
    let mut parsed_any = false;
    while i < bytes.len() {
        let num_start = i;
        let mut has_dot = false;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            if bytes[i] == b'.' {
                if has_dot {
                    return Err(format!("invalid duration {raw:?}"));
                }
                has_dot = true;
            }
            i += 1;
        }
        if i == num_start {
            return Err(format!("invalid duration {raw:?}"));
        }
        let num_str = &s[num_start..i];
        let val: f64 = num_str
            .parse()
            .map_err(|_| format!("invalid duration {raw:?}"))?;
        if !val.is_finite() || val < 0.0 {
            return Err(format!("invalid duration {raw:?}"));
        }
        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() && bytes[i] != b'.' {
            i += 1;
        }
        let unit = &s[unit_start..i];
        let mult_ns: f64 = match unit {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60.0 * 1_000_000_000.0,
            "h" => 3600.0 * 1_000_000_000.0,
            _ => return Err(format!("unknown duration unit {unit:?} in {raw:?}")),
        };
        let prod = val * mult_ns;
        if !prod.is_finite() || prod > (u64::MAX as f64) * 1_000_000_000.0 {
            return Err(format!("duration overflow in {raw:?}"));
        }
        total_nanos = total_nanos.saturating_add(prod.round() as u128);
        parsed_any = true;
    }
    if !parsed_any {
        return Err(format!("invalid duration {raw:?}"));
    }
    let secs = (total_nanos / 1_000_000_000).min(u64::MAX as u128) as u64;
    let nanos = (total_nanos % 1_000_000_000) as u32;
    Ok(Duration::new(secs, nanos))
}

/// Formats a Duration identically to Go's `time.Duration.String()` (e.g. `10m0s`, `1h0m0s`, `30s`).
pub fn format_go_duration(d: Duration) -> String {
    let total_ns = d.as_nanos();
    if total_ns == 0 {
        return "0s".into();
    }
    if total_ns < 1_000_000_000 {
        if total_ns.is_multiple_of(1_000_000) {
            return format!("{}ms", total_ns / 1_000_000);
        }
        if total_ns.is_multiple_of(1_000) {
            return format!("{}µs", total_ns / 1_000);
        }
        return format!("{total_ns}ns");
    }
    let total_secs = d.as_secs();
    let rem_ns = d.subsec_nanos();
    let hours = total_secs / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;
    let sec_part = if rem_ns == 0 {
        format!("{secs}s")
    } else {
        let frac = format!("{rem_ns:09}");
        format!("{secs}.{}s", frac.trim_end_matches('0'))
    };
    if hours > 0 {
        format!("{hours}h{mins}m{sec_part}")
    } else if mins > 0 {
        format!("{mins}m{sec_part}")
    } else {
        sec_part
    }
}

pub fn validate_group_interval(raw: &str) -> Result<(), String> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(());
    }
    match parse_go_duration(s) {
        Ok(d) if !d.is_zero() => Ok(()),
        _ => Err(format!(
            "测速间隔格式无效 {raw:?}（请使用如 1m、5m、30s 的 Go 时间格式）"
        )),
    }
}

pub fn normalize_group_timing(
    raw_interval: &str,
    default_interval: &str,
    raw_tol: i32,
    default_tol: i32,
    android_mode: bool,
) -> (String, String, i32) {
    let mut s = raw_interval.trim().to_string();
    if s.is_empty() {
        s = default_interval.to_string();
    }
    let d = match parse_go_duration(&s) {
        Ok(dur) if !dur.is_zero() => dur,
        _ => {
            if let Ok(mins) = s.parse::<u64>() {
                if mins > 0 {
                    let dur = Duration::from_secs(mins * 60);
                    s = format_go_duration(dur);
                    dur
                } else {
                    let dur = parse_go_duration(default_interval)
                        .ok()
                        .filter(|x| !x.is_zero())
                        .unwrap_or_else(|| Duration::from_secs(300));
                    s = format_go_duration(dur);
                    dur
                }
            } else {
                let dur = parse_go_duration(default_interval)
                    .ok()
                    .filter(|x| !x.is_zero())
                    .unwrap_or_else(|| Duration::from_secs(300));
                s = format_go_duration(dur);
                dur
            }
        }
    };

    const DEFAULT_DESKTOP_IDLE: Duration = Duration::from_secs(30 * 60);
    const DEFAULT_ANDROID_IDLE: Duration = Duration::from_secs(10 * 60);

    let mut idle_timeout = String::new();
    if android_mode {
        let mut idle = DEFAULT_ANDROID_IDLE;
        let doubled = d.saturating_mul(2);
        if doubled > idle {
            idle = doubled;
        }
        if idle < d {
            idle = d;
        }
        idle_timeout = format_go_duration(idle);
    } else if d > DEFAULT_DESKTOP_IDLE {
        let mut idle = d.saturating_mul(2);
        if idle < d {
            idle = d;
        }
        idle_timeout = format_go_duration(idle);
    }

    let mut tol = raw_tol;
    if tol <= 0 {
        tol = default_tol;
    }
    if tol > 30000 {
        tol = 30000;
    }
    (s, idle_timeout, tol)
}

fn validate_detour_graph(
    start_kind: &str,
    start_id: &str,
    detour_id: &str,
    nodes: &[Node],
    groups: &[Group],
) -> Result<(), String> {
    let detour_id = detour_id.trim();
    if detour_id.is_empty() {
        return Ok(());
    }
    let start_id = start_id.trim();
    if !start_id.is_empty() && detour_id == start_id {
        if start_kind == "group" {
            return Err("策略分组前置中转不能指向分组自身".into());
        }
        return Err("前置中转不能指向节点自身".into());
    }

    let node_map: HashMap<&str, &Node> = nodes
        .iter()
        .filter(|n| !n.id.is_empty())
        .map(|n| (n.id.as_str(), n))
        .collect();

    if start_kind == "node" {
        if let Some(self_node) = node_map.get(start_id) {
            if self_node.requires_xray() {
                return Err(
                    "Xray 专属协议暂不支持作为链式落地节点（可作为前置中转，或使用 sing-box 原生协议作为落地）"
                        .into(),
                );
            }
        }
    }

    let group_map: HashMap<&str, &Group> = groups
        .iter()
        .filter(|g| !g.id.is_empty())
        .map(|g| (g.id.as_str(), g))
        .collect();

    if !group_map.contains_key(detour_id) && !node_map.contains_key(detour_id) {
        return Err(format!("前置中转目标 {detour_id:?} 不存在"));
    }

    let mut vis_nodes: HashSet<String> = HashSet::new();
    let mut vis_groups: HashSet<String> = HashSet::new();
    if !start_id.is_empty() {
        if start_kind == "node" {
            vis_nodes.insert(start_id.to_string());
        } else if start_kind == "group" {
            vis_groups.insert(start_id.to_string());
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_target(
        target_id: &str,
        depth: usize,
        start_kind: &str,
        start_id: &str,
        node_map: &HashMap<&str, &Node>,
        group_map: &HashMap<&str, &Group>,
        vis_nodes: &mut HashSet<String>,
        vis_groups: &mut HashSet<String>,
    ) -> Result<(), String> {
        let target_id = target_id.trim();
        if target_id.is_empty() {
            return Ok(());
        }
        if depth > MAX_DETOUR_CHAIN_DEPTH {
            return Err(format!(
                "链式代理层级过深（最多 {MAX_DETOUR_CHAIN_DEPTH} 层）或存在环路"
            ));
        }
        if let Some(g) = group_map.get(target_id) {
            if vis_groups.contains(&g.id) {
                return Err(format!("链式代理存在策略分组循环依赖 ({})", g.name));
            }
            vis_groups.insert(g.id.clone());
            let mut res = Ok(());
            let g_detour = g.detour_id.trim();
            if !g_detour.is_empty() {
                res = walk_target(
                    g_detour,
                    depth + 1,
                    start_kind,
                    start_id,
                    node_map,
                    group_map,
                    vis_nodes,
                    vis_groups,
                );
            }
            if res.is_ok() {
                for mid in &g.node_ids {
                    if start_kind == "node" && !start_id.is_empty() && mid == start_id {
                        res = Err(format!(
                            "前置策略分组 {:?} 包含当前落地节点自身，会形成循环代理",
                            g.name
                        ));
                        break;
                    }
                    if let Err(e) = walk_target(
                        mid,
                        depth + 1,
                        start_kind,
                        start_id,
                        node_map,
                        group_map,
                        vis_nodes,
                        vis_groups,
                    ) {
                        res = Err(e);
                        break;
                    }
                }
            }
            vis_groups.remove(&g.id);
            return res;
        }
        if vis_nodes.contains(target_id) {
            return Err("前置中转链路存在循环依赖，禁止保存".into());
        }
        let Some(n) = node_map.get(target_id) else {
            return Ok(());
        };
        vis_nodes.insert(target_id.to_string());
        let next = n.detour_id.trim();
        let res = if !next.is_empty() {
            walk_target(
                next,
                depth + 1,
                start_kind,
                start_id,
                node_map,
                group_map,
                vis_nodes,
                vis_groups,
            )
        } else {
            Ok(())
        };
        vis_nodes.remove(target_id);
        res
    }

    if start_kind == "group" {
        if let Some(self_g) = group_map.get(start_id) {
            let member_set: HashSet<&str> = self_g.node_ids.iter().map(|s| s.as_str()).collect();
            if member_set.contains(detour_id) {
                return Err("策略分组前置中转不能指向组内自身成员节点，会形成循环代理".into());
            }
            for mid in &self_g.node_ids {
                if let Some(m) = node_map.get(mid.as_str()) {
                    vis_nodes.insert(mid.clone());
                    let err1 = walk_target(
                        detour_id,
                        1,
                        start_kind,
                        start_id,
                        &node_map,
                        &group_map,
                        &mut vis_nodes,
                        &mut vis_groups,
                    );
                    vis_nodes.remove(mid);
                    err1?;

                    let m_detour = m.detour_id.trim();
                    if !m_detour.is_empty() {
                        if m_detour == detour_id {
                            return Err(format!(
                                "组内成员 {:?} 的前置中转与策略组前置相同，会形成重复回环",
                                m.display_name()
                            ));
                        }
                        vis_nodes.insert(mid.clone());
                        let err2 = walk_target(
                            m_detour,
                            2,
                            start_kind,
                            start_id,
                            &node_map,
                            &group_map,
                            &mut vis_nodes,
                            &mut vis_groups,
                        );
                        vis_nodes.remove(mid);
                        err2?;
                    }
                }
            }
        }
    }

    walk_target(
        detour_id,
        1,
        start_kind,
        start_id,
        &node_map,
        &group_map,
        &mut vis_nodes,
        &mut vis_groups,
    )
}

pub fn validate_detour_target(
    node_id: &str,
    detour_id: &str,
    nodes: &[Node],
    groups: &[Group],
) -> Result<(), String> {
    validate_detour_graph("node", node_id, detour_id, nodes, groups)
}

pub fn validate_group_detour_target(
    group_id: &str,
    detour_id: &str,
    nodes: &[Node],
    groups: &[Group],
) -> Result<(), String> {
    validate_detour_graph("group", group_id, detour_id, nodes, groups)
}

pub fn validate_all_detours(nodes: &[Node], groups: &[Group]) -> Result<(), String> {
    for n in nodes {
        if !n.detour_id.trim().is_empty() {
            validate_detour_target(&n.id, &n.detour_id, nodes, groups)?;
        }
    }
    for g in groups {
        if !g.detour_id.trim().is_empty() {
            validate_group_detour_target(&g.id, &g.detour_id, nodes, groups)?;
        }
    }
    Ok(())
}

pub fn build_direct_outbound(protect_path: &str) -> Map<String, Value> {
    let mut d = Map::new();
    d.insert("type".into(), json!("direct"));
    d.insert("tag".into(), json!("direct"));
    if !protect_path.is_empty() {
        d.insert("protect_path".into(), json!(protect_path));
    }
    d
}

fn sanitize_secondary_interface_tag(iface: &str, used: &HashSet<String>) -> String {
    let mut base = String::from("direct-if-");
    for ch in iface.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            base.push(ch);
        } else {
            base.push('_');
        }
    }
    let mut tag = base.clone();
    let mut i = 2;
    while used.contains(&tag) {
        tag = format!("{base}-{i}");
        i += 1;
    }
    tag
}

pub fn build_secondary_direct_outbounds(
    input: &CompileInput,
    sys_tailscale_iface: &str,
    outbounds: &mut Vec<Map<String, Value>>,
    included_tags: &mut HashSet<String>,
) -> Vec<Map<String, Value>> {
    let primary = input.default_interface.trim();
    if input.android_mode || primary.is_empty() || input.secondary_nic_subnets.is_empty() {
        return Vec::new();
    }
    let mut extra_rules = Vec::new();
    for entry in &input.secondary_nic_subnets {
        let iface = entry.interface.trim();
        if iface.is_empty()
            || iface == primary
            || (!sys_tailscale_iface.is_empty() && iface == sys_tailscale_iface)
        {
            continue;
        }
        let mut cidrs = Vec::with_capacity(entry.cidrs.len());
        let mut seen = HashSet::new();
        for raw in &entry.cidrs {
            let c = raw.trim();
            if c.is_empty() || seen.contains(c) {
                continue;
            }
            if c.parse::<IpNet>().is_err() {
                continue;
            }
            seen.insert(c.to_string());
            cidrs.push(c.to_string());
        }
        if cidrs.is_empty() {
            continue;
        }
        let tag = sanitize_secondary_interface_tag(iface, included_tags);
        let mut ob = Map::new();
        ob.insert("type".into(), json!("direct"));
        ob.insert("tag".into(), json!(tag));
        ob.insert("bind_interface".into(), json!(iface));
        outbounds.push(ob);
        included_tags.insert(tag.clone());

        let mut rule = Map::new();
        rule.insert("ip_cidr".into(), json!(cidrs));
        rule.insert("outbound".into(), json!(tag));
        extra_rules.push(rule);
    }
    extra_rules
}

pub fn parse_node_hop_ports(hop_ports: &str) -> (Vec<i32>, Vec<String>) {
    if hop_ports.trim().is_empty() {
        return (Vec::new(), Vec::new());
    }
    let mut seen_port = BTreeSet::new();
    let mut seen_range = BTreeSet::new();
    for tok in hop_ports.split(',') {
        let tok = tok.trim();
        if tok.is_empty() {
            continue;
        }
        let clean = tok.replace('-', ":");
        if let Some((lo_str, hi_str)) = clean.split_once(':') {
            if let (Ok(lo), Ok(hi)) = (lo_str.trim().parse::<i32>(), hi_str.trim().parse::<i32>()) {
                if (1..=65535).contains(&lo) && (1..=65535).contains(&hi) && lo <= hi {
                    seen_range.insert(format!("{lo}:{hi}"));
                }
            }
            continue;
        }
        if let Ok(p) = clean.parse::<i32>() {
            if (1..=65535).contains(&p) {
                seen_port.insert(p);
            }
        }
    }
    (
        seen_port.into_iter().collect(),
        seen_range.into_iter().collect(),
    )
}

pub fn compile_wireguard_endpoint(
    n: &Node,
    tag: &str,
    protect_path: &str,
    connect_timeout: &str,
) -> Result<Map<String, Value>, String> {
    let pk = if n.peer_public_key.is_empty() {
        n.public_key.as_str()
    } else {
        n.peer_public_key.as_str()
    };
    let addrs = if n.local_addresses.is_empty() {
        vec!["10.0.0.2/32".to_string()]
    } else {
        n.local_addresses.clone()
    };
    let mtu = if n.mtu <= 0 { 1408 } else { n.mtu };
    let mut peer = Map::new();
    peer.insert("address".into(), json!(n.address));
    peer.insert("port".into(), json!(n.port));
    peer.insert("public_key".into(), json!(pk));
    peer.insert("allowed_ips".into(), json!(["0.0.0.0/0", "::/0"]));
    if !n.pre_shared_key.is_empty() {
        peer.insert("pre_shared_key".into(), json!(n.pre_shared_key));
    }
    if n.reserved.len() == 3 {
        peer.insert(
            "reserved".into(),
            json!([
                n.reserved[0] as i32,
                n.reserved[1] as i32,
                n.reserved[2] as i32
            ]),
        );
    }

    let mut ep = Map::new();
    ep.insert("type".into(), json!("wireguard"));
    ep.insert("tag".into(), json!(tag));
    ep.insert("address".into(), json!(addrs));
    ep.insert("private_key".into(), json!(n.private_key));
    ep.insert("mtu".into(), json!(mtu));
    ep.insert("peers".into(), Value::Array(vec![Value::Object(peer)]));
    if !connect_timeout.is_empty() {
        ep.insert("connect_timeout".into(), json!(connect_timeout));
    }
    if !protect_path.is_empty() {
        ep.insert("protect_path".into(), json!(protect_path));
    }
    Ok(ep)
}

pub fn build_tls_block(n: &Node, force_tls: bool) -> Option<Map<String, Value>> {
    build_tls_block_with_timeout(n, force_tls, "")
}

pub fn build_tls_block_with_timeout(
    n: &Node,
    force_tls: bool,
    handshake_timeout: &str,
) -> Option<Map<String, Value>> {
    let sec = n.security.trim().to_ascii_lowercase();
    if !force_tls && sec != "tls" && sec != "reality" {
        return None;
    }
    let mut tls = Map::new();
    tls.insert("enabled".into(), json!(true));
    if !n.sni.trim().is_empty() {
        tls.insert("server_name".into(), json!(n.sni.trim()));
    } else if !n.host.trim().is_empty() {
        tls.insert("server_name".into(), json!(n.host.trim()));
    } else if !n.address.trim().is_empty() {
        tls.insert("server_name".into(), json!(n.address.trim()));
    }
    if n.allow_insecure {
        tls.insert("insecure".into(), json!(true));
    }
    if !n.alpn.is_empty() {
        tls.insert("alpn".into(), json!(n.alpn));
    }
    if !handshake_timeout.is_empty()
        && n.protocol != Protocol::Hysteria2
        && n.protocol != Protocol::TUIC
        && n.protocol != Protocol::Naive
    {
        tls.insert("handshake_timeout".into(), json!(handshake_timeout));
    }
    let mut fp = n.fingerprint.trim().to_string();
    let disable_utls = fp.eq_ignore_ascii_case("none") || fp.eq_ignore_ascii_case("off");
    if fp.is_empty() {
        fp = "chrome".into();
    }
    if sec == "reality" {
        if disable_utls {
            fp = "chrome".into();
        }
        tls.insert("utls".into(), json!({"enabled": true, "fingerprint": fp}));
        tls.insert(
            "reality".into(),
            json!({
                "enabled": true,
                "public_key": n.public_key,
                "short_id": n.short_id,
            }),
        );
    } else if !disable_utls && n.protocol != Protocol::Hysteria2 && n.protocol != Protocol::TUIC {
        tls.insert("utls".into(), json!({"enabled": true, "fingerprint": fp}));
    }
    Some(tls)
}

pub fn build_transport_block(n: &Node) -> Option<Map<String, Value>> {
    match n.network.trim().to_ascii_lowercase().as_str() {
        "ws" => {
            let mut tr = Map::new();
            tr.insert("type".into(), json!("ws"));
            if !n.path.is_empty() {
                tr.insert("path".into(), json!(n.path));
            }
            if let Some(ref headers) = n.ws_headers {
                if !headers.is_empty() {
                    tr.insert("headers".into(), json!(headers));
                } else if !n.host.is_empty() {
                    tr.insert("headers".into(), json!({"Host": n.host}));
                }
            } else if !n.host.is_empty() {
                tr.insert("headers".into(), json!({"Host": n.host}));
            }
            if n.early_data > 0 {
                tr.insert("max_early_data".into(), json!(n.early_data));
            }
            if !n.early_data_header.is_empty() {
                tr.insert("early_data_header_name".into(), json!(n.early_data_header));
            }
            Some(tr)
        }
        "grpc" => {
            let mut tr = Map::new();
            tr.insert("type".into(), json!("grpc"));
            tr.insert("service_name".into(), json!(n.service_name));
            Some(tr)
        }
        "http" | "h2" => {
            let mut tr = Map::new();
            tr.insert("type".into(), json!("http"));
            if !n.path.is_empty() {
                tr.insert("path".into(), json!(n.path));
            }
            if !n.host.is_empty() {
                tr.insert("host".into(), json!([n.host]));
            }
            Some(tr)
        }
        "httpupgrade" => {
            let mut tr = Map::new();
            tr.insert("type".into(), json!("httpupgrade"));
            if !n.path.is_empty() {
                tr.insert("path".into(), json!(n.path));
            }
            if !n.host.is_empty() {
                tr.insert("host".into(), json!(n.host));
            }
            Some(tr)
        }
        _ => None,
    }
}

pub fn compile_outbound(
    n: &Node,
    tag: &str,
    protect_path: &str,
    android_mode: bool,
    connect_timeout: &str,
) -> Result<Map<String, Value>, String> {
    compile_outbound_with_tls_timeout(n, tag, protect_path, android_mode, connect_timeout, "")
}

pub fn compile_outbound_with_tls_timeout(
    n: &Node,
    tag: &str,
    protect_path: &str,
    android_mode: bool,
    connect_timeout: &str,
    tls_handshake_timeout: &str,
) -> Result<Map<String, Value>, String> {
    let mut ob = Map::new();
    ob.insert("type".into(), json!(n.protocol.as_str()));
    ob.insert("tag".into(), json!(tag));
    ob.insert("server".into(), json!(n.address));
    ob.insert("server_port".into(), json!(n.port));
    if !connect_timeout.is_empty() {
        ob.insert("connect_timeout".into(), json!(connect_timeout));
    }
    if !protect_path.is_empty() {
        ob.insert("protect_path".into(), json!(protect_path));
    }

    match n.protocol {
        Protocol::VLESS => {
            ob.insert("uuid".into(), json!(n.uuid));
            if !n.flow.is_empty() {
                ob.insert("flow".into(), json!(n.flow));
            }
            if let Some(tls) = build_tls_block_with_timeout(n, false, tls_handshake_timeout) {
                ob.insert("tls".into(), Value::Object(tls));
            }
            if let Some(tr) = build_transport_block(n) {
                ob.insert("transport".into(), Value::Object(tr));
            }
        }
        Protocol::VMess => {
            ob.insert("uuid".into(), json!(n.uuid));
            let sec = if n.cipher.is_empty() {
                "auto"
            } else {
                n.cipher.as_str()
            };
            ob.insert("security".into(), json!(sec));
            ob.insert("alter_id".into(), json!(n.alter_id));
            if let Some(tls) = build_tls_block_with_timeout(n, false, tls_handshake_timeout) {
                ob.insert("tls".into(), Value::Object(tls));
            }
            if let Some(tr) = build_transport_block(n) {
                ob.insert("transport".into(), Value::Object(tr));
            }
        }
        Protocol::Trojan => {
            ob.insert("password".into(), json!(n.password));
            if let Some(tls) = build_tls_block_with_timeout(n, true, tls_handshake_timeout) {
                ob.insert("tls".into(), Value::Object(tls));
            }
            if let Some(tr) = build_transport_block(n) {
                ob.insert("transport".into(), Value::Object(tr));
            }
        }
        Protocol::Shadowsocks => {
            let method = if n.method.is_empty() {
                n.security.as_str()
            } else {
                n.method.as_str()
            };
            ob.insert("method".into(), json!(method));
            ob.insert("password".into(), json!(n.password));
            if n.uot {
                ob.insert("udp_over_tcp".into(), json!(true));
            }
        }
        Protocol::Hysteria2 => {
            ob.insert("password".into(), json!(n.password));
            if n.up_mbps > 0 {
                ob.insert("up_mbps".into(), json!(n.up_mbps));
            }
            if n.down_mbps > 0 {
                ob.insert("down_mbps".into(), json!(n.down_mbps));
            }
            if !n.obfs_type.is_empty() && !n.obfs_password.is_empty() {
                ob.insert(
                    "obfs".into(),
                    json!({
                        "type": n.obfs_type,
                        "password": n.obfs_password,
                    }),
                );
            }
            if !n.hop_ports.is_empty() {
                let (hop_ports, hop_ranges) = parse_node_hop_ports(&n.hop_ports);
                let mut server_ports = Vec::with_capacity(hop_ports.len() + hop_ranges.len());
                for p in hop_ports {
                    server_ports.push(format!("{p}:{p}"));
                }
                server_ports.extend(hop_ranges);
                if !server_ports.is_empty() {
                    ob.insert("server_ports".into(), json!(server_ports));
                }
            }
            if !n.hop_interval.is_empty() {
                ob.insert("hop_interval".into(), json!(n.hop_interval));
            }
            if let Some(tls) = build_tls_block(n, true) {
                ob.insert("tls".into(), Value::Object(tls));
            }
        }
        Protocol::TUIC => {
            ob.insert("uuid".into(), json!(n.uuid));
            ob.insert("password".into(), json!(n.password));
            if !n.congestion_control.is_empty() {
                ob.insert("congestion_control".into(), json!(n.congestion_control));
            }
            if !n.udp_relay_mode.is_empty() {
                ob.insert("udp_relay_mode".into(), json!(n.udp_relay_mode));
            }
            if n.zero_rtt_handshake {
                ob.insert("zero_rtt_handshake".into(), json!(true));
            }
            if android_mode {
                let hb = n.heartbeat.trim();
                match parse_go_duration(hb) {
                    Ok(d) if d >= Duration::from_secs(30) => {
                        ob.insert("heartbeat".into(), json!(hb));
                    }
                    _ => {
                        ob.insert("heartbeat".into(), json!("30s"));
                    }
                }
            } else if !n.heartbeat.trim().is_empty() {
                ob.insert("heartbeat".into(), json!(n.heartbeat.trim()));
            }
            if let Some(tls) = build_tls_block(n, true) {
                ob.insert("tls".into(), Value::Object(tls));
            }
        }
        Protocol::AnyTLS => {
            ob.insert("password".into(), json!(n.password));
            if android_mode {
                let check_iv = n.idle_session_check_interval.trim();
                match parse_go_duration(check_iv) {
                    Ok(d) if d >= Duration::from_secs(60) => {
                        ob.insert("idle_session_check_interval".into(), json!(check_iv));
                    }
                    _ => {
                        ob.insert("idle_session_check_interval".into(), json!("60s"));
                    }
                }
                if !n.idle_session_timeout.is_empty() {
                    ob.insert("idle_session_timeout".into(), json!(n.idle_session_timeout));
                }
                if n.min_idle_session > 0 {
                    ob.insert("min_idle_session".into(), json!(n.min_idle_session.min(1)));
                }
            } else {
                if !n.idle_session_check_interval.is_empty() {
                    ob.insert(
                        "idle_session_check_interval".into(),
                        json!(n.idle_session_check_interval),
                    );
                }
                if !n.idle_session_timeout.is_empty() {
                    ob.insert("idle_session_timeout".into(), json!(n.idle_session_timeout));
                }
                if n.min_idle_session > 0 {
                    ob.insert("min_idle_session".into(), json!(n.min_idle_session));
                }
            }
            if let Some(tls) = build_tls_block_with_timeout(n, true, tls_handshake_timeout) {
                ob.insert("tls".into(), Value::Object(tls));
            }
        }
        Protocol::Naive => {
            if !n.username.is_empty() {
                ob.insert("username".into(), json!(n.username));
            }
            if !n.password.is_empty() {
                ob.insert("password".into(), json!(n.password));
            }
            if n.naive_quic {
                ob.insert("quic".into(), json!(true));
            }
            if let Some(ref extra) = n.extra_headers {
                if !extra.is_empty() {
                    ob.insert("extra_headers".into(), json!(extra));
                }
            }
            if let Some(tls) = build_tls_block(n, true) {
                ob.insert("tls".into(), Value::Object(tls));
            }
        }
        Protocol::Socks => {
            ob.insert("version".into(), json!("5"));
            if !n.username.is_empty() {
                ob.insert("username".into(), json!(n.username));
            }
            if !n.password.is_empty() {
                ob.insert("password".into(), json!(n.password));
            }
        }
        Protocol::HTTP => {
            if !n.username.is_empty() {
                ob.insert("username".into(), json!(n.username));
            }
            if !n.password.is_empty() {
                ob.insert("password".into(), json!(n.password));
            }
            if let Some(tls) = build_tls_block_with_timeout(n, false, tls_handshake_timeout) {
                ob.insert("tls".into(), Value::Object(tls));
            }
        }
        _ => {
            return Err(format!(
                "unsupported outbound protocol {:?}",
                n.protocol.as_str()
            ));
        }
    }

    Ok(ob)
}

pub fn is_safe_proxy_bypass_ip(addr: IpAddr) -> bool {
    let addr = match addr {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    match addr {
        IpAddr::V4(v4) => {
            if v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.octets()[0] == 0
            {
                return false;
            }
            let oct = v4.octets();
            !(oct == [169, 254, 169, 254] || oct == [100, 100, 100, 200])
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || ((v6.segments()[0] & 0xffc0) == 0xfe80)
            {
                return false;
            }
            v6.to_string() != "fd00:ec2::254"
        }
    }
}
