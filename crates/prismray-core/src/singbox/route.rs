// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use ipnet::IpNet;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::config::{ListenConfig, Node};
use crate::ruleset::{
    RoutingProfile, RoutingRule, GOOGLE_PLAY_ALLOWLIST_DOMAINS, TAG_GEOIP_CN, TAG_GEOSITE_ADS,
    TAG_GEOSITE_CN, TAILSCALE_ENDPOINT_TAG,
};
use crate::singbox::compiler::CompileInput;
use crate::singbox::outbounds::{
    group_tag, is_safe_proxy_bypass_ip, node_tag, parse_node_hop_ports, BLOCK_OUTBOUND_TAG,
};
use crate::singbox::system_mesh::{SystemTailscaleInfo, SystemZeroTierInfo};

const DOMAIN_HASH_ALPHABET: &str = "scmpatbdflghrnoeuivkwyjqzx0123456789";

pub(crate) const LOAD_BALANCE_AFFINITY_DOMAINS: &[&str] = &[
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "ggpht.com",
    "gvt1.com",
    "gvt2.com",
    "gvt3.com",
    "gvt1-cn.com",
    "gvt2-cn.com",
    "xn--ngstr-lra8j.com",
    "dl.google.com",
    "services.googleapis.cn",
    "youtube.com",
    "googlevideo.com",
    "ytimg.com",
    "ippure.com",
];

pub fn is_load_balance_affinity_domain(domain: &str) -> bool {
    let clean = domain.trim().to_ascii_lowercase();
    let clean = clean.trim_end_matches('.');
    if clean.is_empty() {
        return false;
    }
    LOAD_BALANCE_AFFINITY_DOMAINS.iter().any(|suffix| {
        clean == *suffix
            || (clean.len() > suffix.len()
                && clean.ends_with(suffix)
                && clean.as_bytes()[clean.len() - suffix.len() - 1] == b'.')
    })
}

pub fn build_domain_hash_bucket_regexes(mut shard_count: usize) -> Vec<String> {
    if shard_count <= 1 {
        return Vec::new();
    }
    if shard_count > DOMAIN_HASH_ALPHABET.len() {
        shard_count = DOMAIN_HASH_ALPHABET.len();
    }
    let mut buckets: Vec<String> = vec![String::new(); shard_count];
    for (idx, b) in DOMAIN_HASH_ALPHABET.bytes().enumerate() {
        buckets[idx % shard_count].push(b as char);
    }
    buckets
        .into_iter()
        .map(|b| {
            format!(
                r"(?:^|\.)[{b}][a-z0-9-]*\.(?:(?:co|com|org|net|gov|edu|ac)\.[a-z]{{2}}|[a-z]{{2,10}})$"
            )
        })
        .collect()
}

pub fn domain_hash_shard_index(domain: &str, shard_count: usize) -> isize {
    let clean = domain
        .trim()
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_string();
    if clean.is_empty() || shard_count <= 1 {
        return -1;
    }
    for (i, pattern) in build_domain_hash_bucket_regexes(shard_count)
        .iter()
        .enumerate()
    {
        if let Ok(re) = Regex::new(pattern) {
            if re.is_match(&clean) {
                return i as isize;
            }
        }
    }
    -1
}

fn make_ipv4_resolve_rule(base: Option<&Map<String, Value>>) -> Map<String, Value> {
    let mut r = base.cloned().unwrap_or_default();
    r.insert("action".into(), json!("resolve"));
    r.insert("server".into(), json!("remote-dns"));
    r.insert("strategy".into(), json!("ipv4_only"));
    r
}

fn wrap_rule_with_inbound(inbound_tag: &str, cond: &Map<String, Value>) -> Map<String, Value> {
    if cond.is_empty() {
        let mut m = Map::new();
        m.insert("inbound".into(), json!([inbound_tag]));
        return m;
    }
    let is_logical = cond.get("type").and_then(Value::as_str) == Some("logical");
    let is_invert = cond.get("invert").and_then(Value::as_bool) == Some(true);
    let has_inbound = cond.contains_key("inbound");
    if is_logical || is_invert || has_inbound {
        let mut ib = Map::new();
        ib.insert("inbound".into(), json!([inbound_tag]));
        let mut out = Map::new();
        out.insert("type".into(), json!("logical"));
        out.insert("mode".into(), json!("and"));
        out.insert(
            "rules".into(),
            Value::Array(vec![Value::Object(ib), Value::Object(cond.clone())]),
        );
        return out;
    }
    let mut wrapped = cond.clone();
    wrapped.insert("inbound".into(), json!([inbound_tag]));
    wrapped
}

fn compile_custom_rule_match(
    cr: &RoutingRule,
    input: &CompileInput,
    rule_set_tags: &HashSet<String>,
    include_inbound: bool,
) -> Option<Map<String, Value>> {
    let mut rule = Map::new();
    if !cr.domains.is_empty() {
        rule.insert("domain".into(), json!(cr.domains));
    }
    if !cr.domain_suffix.is_empty() {
        rule.insert("domain_suffix".into(), json!(cr.domain_suffix));
    }
    if !cr.domain_keyword.is_empty() {
        rule.insert("domain_keyword".into(), json!(cr.domain_keyword));
    }
    if !cr.domain_regex.is_empty() {
        rule.insert("domain_regex".into(), json!(cr.domain_regex));
    }
    if !cr.ip_cidr.is_empty() {
        rule.insert("ip_cidr".into(), json!(cr.ip_cidr));
    }
    if !cr.source_ip_cidr.is_empty() {
        rule.insert("source_ip_cidr".into(), json!(cr.source_ip_cidr));
    }
    if cr.ip_is_private {
        rule.insert("ip_is_private".into(), json!(true));
    }
    if !cr.network.is_empty() {
        rule.insert("network".into(), json!(cr.network));
    }
    if !cr.process_name.is_empty() {
        rule.insert("process_name".into(), json!(cr.process_name));
    }
    if !cr.process_path.is_empty() {
        rule.insert("process_path".into(), json!(cr.process_path));
    }
    if !cr.package_name.is_empty() {
        if input.android_mode && input.android_app_socks_port > 0 {
            rule.insert("auth_user".into(), json!(cr.package_name));
        } else {
            rule.insert("package_name".into(), json!(cr.package_name));
        }
    }
    if !cr.port.is_empty() {
        rule.insert("port".into(), json!(cr.port));
    }
    if !cr.port_range.is_empty() {
        rule.insert("port_range".into(), json!(cr.port_range));
    }
    if !cr.source_port.is_empty() {
        rule.insert("source_port".into(), json!(cr.source_port));
    }
    if !cr.protocol.is_empty() {
        rule.insert("protocol".into(), json!(cr.protocol));
    }
    if include_inbound && !cr.inbound.is_empty() {
        rule.insert("inbound".into(), json!(cr.inbound));
    }
    let valid_rs: Vec<&String> = cr
        .rule_set
        .iter()
        .filter(|tag| rule_set_tags.contains(tag.as_str()))
        .collect();
    if !valid_rs.is_empty() {
        rule.insert("rule_set".into(), json!(valid_rs));
    }
    if rule.is_empty() {
        return None;
    }
    if cr.invert {
        rule.insert("invert".into(), json!(true));
    }
    Some(rule)
}

fn resolve_custom_rule_outbound(
    raw_outbound: &str,
    default_proxy_tag: &str,
    included_tags: &HashSet<String>,
    name_to_tag: &HashMap<String, String>,
) -> String {
    let out_tag = raw_outbound.trim();
    if out_tag.is_empty() || out_tag.eq_ignore_ascii_case("proxy") {
        if !default_proxy_tag.is_empty() {
            return default_proxy_tag.to_string();
        }
        return "proxy".into();
    }
    if out_tag.eq_ignore_ascii_case("direct") {
        return "direct".into();
    }
    if included_tags.contains(out_tag) {
        return out_tag.to_string();
    }
    let ntag = node_tag(out_tag);
    if included_tags.contains(&ntag) {
        return ntag;
    }
    let gtag = group_tag(out_tag);
    if included_tags.contains(&gtag) {
        return gtag;
    }
    if let Some(mapped) = name_to_tag.get(&out_tag.to_ascii_lowercase()) {
        if included_tags.contains(mapped) {
            return mapped.clone();
        }
    }
    if !default_proxy_tag.is_empty() {
        return default_proxy_tag.to_string();
    }
    "proxy".into()
}

fn append_sharded_or_direct_route(
    rules: &mut Vec<Map<String, Value>>,
    base_cond: Option<Map<String, Value>>,
    shard_group_tag: &str,
    fallback_outbound: &str,
    lb_shards: &HashMap<String, Vec<String>>,
    pre_resolve_ipv4: bool,
) {
    let base_is_empty = base_cond.as_ref().is_none_or(|m| m.is_empty());
    if let Some(shards) = lb_shards.get(shard_group_tag) {
        if shards.len() > 1 {
            if pre_resolve_ipv4 {
                rules.push(make_ipv4_resolve_rule(base_cond.as_ref()));
            }
            if base_is_empty {
                let mut r = Map::new();
                r.insert("domain_suffix".into(), json!(LOAD_BALANCE_AFFINITY_DOMAINS));
                r.insert("outbound".into(), json!(shards[0]));
                rules.push(r);
            } else {
                let mut aff = Map::new();
                aff.insert("domain_suffix".into(), json!(LOAD_BALANCE_AFFINITY_DOMAINS));
                let mut r = Map::new();
                r.insert("type".into(), json!("logical"));
                r.insert("mode".into(), json!("and"));
                r.insert(
                    "rules".into(),
                    Value::Array(vec![
                        Value::Object(base_cond.clone().unwrap()),
                        Value::Object(aff),
                    ]),
                );
                r.insert("outbound".into(), json!(shards[0]));
                rules.push(r);
            }
            for (i, rx) in build_domain_hash_bucket_regexes(shards.len())
                .into_iter()
                .enumerate()
            {
                if base_is_empty {
                    let mut r = Map::new();
                    r.insert("domain_regex".into(), json!([rx]));
                    r.insert("outbound".into(), json!(shards[i]));
                    rules.push(r);
                } else {
                    let mut rx_m = Map::new();
                    rx_m.insert("domain_regex".into(), json!([rx]));
                    let mut r = Map::new();
                    r.insert("type".into(), json!("logical"));
                    r.insert("mode".into(), json!("and"));
                    r.insert(
                        "rules".into(),
                        Value::Array(vec![
                            Value::Object(base_cond.clone().unwrap()),
                            Value::Object(rx_m),
                        ]),
                    );
                    r.insert("outbound".into(), json!(shards[i]));
                    rules.push(r);
                }
            }
            if !base_is_empty && !fallback_outbound.is_empty() {
                let mut fb = base_cond.unwrap();
                fb.insert("outbound".into(), json!(fallback_outbound));
                rules.push(fb);
            }
            return;
        }
    }

    if pre_resolve_ipv4
        && fallback_outbound != "direct"
        && fallback_outbound != BLOCK_OUTBOUND_TAG
        && fallback_outbound != TAILSCALE_ENDPOINT_TAG
        && fallback_outbound != "system-tailscale-direct"
    {
        rules.push(make_ipv4_resolve_rule(base_cond.as_ref()));
    }
    if !base_is_empty && !fallback_outbound.is_empty() {
        let mut r = base_cond.unwrap();
        r.insert("outbound".into(), json!(fallback_outbound));
        rules.push(r);
    }
}

#[allow(clippy::too_many_arguments)]
fn append_listener_scoped_routes(
    rules: &mut Vec<Map<String, Value>>,
    l: &ListenConfig,
    target_opt: Option<&String>,
    routing: &RoutingProfile,
    input: &CompileInput,
    rule_set_tags: &HashSet<String>,
    included_tags: &HashSet<String>,
    name_to_tag: &HashMap<String, String>,
    lb_shards: &HashMap<String, Vec<String>>,
    active_tag: &str,
    pre_resolve_ipv4: bool,
) {
    let in_tag = format!("in-{}", l.id);
    let target = target_opt
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("proxy");
    let shard_target = if target == "proxy" {
        active_tag
    } else {
        target
    };

    let Some(pol) = l.routing_policy.as_ref().filter(|p| p.is_active()) else {
        if target != "proxy" {
            let mut m = Map::new();
            m.insert("inbound".into(), json!([in_tag]));
            append_sharded_or_direct_route(
                rules,
                Some(m),
                target,
                target,
                lb_shards,
                pre_resolve_ipv4,
            );
        }
        return;
    };

    let mut eff_mode = pol.mode.trim().to_ascii_lowercase();
    let mut eff_strategy = pol.effective_rule_strategy();
    let mut eff_bl_tag = pol.effective_blacklist_ruleset_tag();
    let mut eff_custom_final = pol.effective_custom_final_outbound();
    let mut eff_bypass_lan = pol.bypass_lan_enabled();
    let mut eff_block_ads = pol.block_ads;
    let eff_custom_rules_mode = pol.effective_custom_rules_mode();
    let mut eff_custom_rules: Vec<RoutingRule> = Vec::new();

    if eff_mode == "inherit" {
        if target == "proxy" {
            return;
        }
        eff_mode = routing.mode.trim().to_ascii_lowercase();
        if eff_mode.is_empty() {
            eff_mode = "rule".into();
        }
        eff_strategy = routing.effective_rule_strategy();
        eff_bl_tag = routing.effective_blacklist_ruleset_tag();
        eff_custom_final = routing.effective_custom_final_outbound();
        eff_bypass_lan = routing.bypass_lan;
        eff_block_ads = routing.block_ads;
        if routing.custom_rules_enabled_or_default() {
            eff_custom_rules.extend(routing.custom_rules.iter().cloned());
        }
    } else if eff_mode == "rule" {
        match eff_custom_rules_mode {
            "inherit" => {
                if routing.custom_rules_enabled_or_default() {
                    eff_custom_rules.extend(routing.custom_rules.iter().cloned());
                }
            }
            "append" => {
                eff_custom_rules.extend(pol.custom_rules.iter().cloned());
                if routing.custom_rules_enabled_or_default() {
                    eff_custom_rules.extend(routing.custom_rules.iter().cloned());
                }
            }
            "override" => {
                eff_custom_rules.extend(pol.custom_rules.iter().cloned());
            }
            _ => {}
        }
    }

    if eff_mode == "direct" {
        let mut r = Map::new();
        r.insert("inbound".into(), json!([in_tag]));
        r.insert("outbound".into(), json!("direct"));
        rules.push(r);
        return;
    }

    if eff_bypass_lan {
        if routing.fake_ip {
            let priv_cidrs = build_fakeip_safe_private_cidrs(routing);
            if !priv_cidrs.is_empty() {
                let mut r = Map::new();
                r.insert("inbound".into(), json!([in_tag]));
                r.insert("ip_cidr".into(), json!(priv_cidrs));
                r.insert("outbound".into(), json!("direct"));
                rules.push(r);
            }
        } else {
            let mut r = Map::new();
            r.insert("inbound".into(), json!([in_tag]));
            r.insert("ip_is_private".into(), json!(true));
            r.insert("outbound".into(), json!("direct"));
            rules.push(r);
        }
    }

    if eff_mode == "global" {
        let mut m = Map::new();
        m.insert("inbound".into(), json!([in_tag]));
        append_sharded_or_direct_route(
            rules,
            Some(m),
            shard_target,
            target,
            lb_shards,
            pre_resolve_ipv4,
        );
        return;
    }

    if eff_block_ads && rule_set_tags.contains(TAG_GEOSITE_ADS) {
        let mut s1 = Map::new();
        s1.insert("inbound".into(), json!([in_tag]));
        let mut s2 = Map::new();
        s2.insert("rule_set".into(), json!(TAG_GEOSITE_ADS));
        let mut s3 = Map::new();
        s3.insert("domain_suffix".into(), json!(GOOGLE_PLAY_ALLOWLIST_DOMAINS));
        s3.insert("invert".into(), json!(true));
        let mut r = Map::new();
        r.insert("type".into(), json!("logical"));
        r.insert("mode".into(), json!("and"));
        r.insert(
            "rules".into(),
            Value::Array(vec![
                Value::Object(s1),
                Value::Object(s2),
                Value::Object(s3),
            ]),
        );
        r.insert("action".into(), json!("reject"));
        rules.push(r);
    }

    for cr in &eff_custom_rules {
        if !cr.enabled {
            continue;
        }
        if !cr.inbound.is_empty() && !cr.inbound.iter().any(|ib| ib.trim() == in_tag) {
            continue;
        }
        let Some(matched) = compile_custom_rule_match(cr, input, rule_set_tags, false) else {
            continue;
        };
        let mut scoped = wrap_rule_with_inbound(&in_tag, &matched);
        let raw_out = cr.outbound.trim();
        if raw_out.eq_ignore_ascii_case("block") || raw_out.eq_ignore_ascii_case("reject") {
            scoped.insert("action".into(), json!("reject"));
            rules.push(scoped);
            continue;
        }
        let out_tag =
            resolve_custom_rule_outbound(&cr.outbound, target, included_tags, name_to_tag);
        let cr_shard_target = if out_tag == "proxy" {
            active_tag
        } else {
            out_tag.as_str()
        };
        append_sharded_or_direct_route(
            rules,
            Some(scoped),
            cr_shard_target,
            &out_tag,
            lb_shards,
            pre_resolve_ipv4,
        );
    }

    match eff_strategy {
        "whitelist" => {
            let mut cn_sets = Vec::new();
            if rule_set_tags.contains(TAG_GEOSITE_CN) {
                cn_sets.push(TAG_GEOSITE_CN);
            }
            if rule_set_tags.contains(TAG_GEOIP_CN) {
                cn_sets.push(TAG_GEOIP_CN);
            }
            if !cn_sets.is_empty() {
                let mut s1 = Map::new();
                s1.insert("inbound".into(), json!([in_tag]));
                let mut s2 = Map::new();
                s2.insert("rule_set".into(), json!(cn_sets));
                let mut s3 = Map::new();
                s3.insert("domain_suffix".into(), json!(GOOGLE_PLAY_ALLOWLIST_DOMAINS));
                s3.insert("invert".into(), json!(true));
                let mut r = Map::new();
                r.insert("type".into(), json!("logical"));
                r.insert("mode".into(), json!("and"));
                r.insert(
                    "rules".into(),
                    Value::Array(vec![
                        Value::Object(s1),
                        Value::Object(s2),
                        Value::Object(s3),
                    ]),
                );
                r.insert("outbound".into(), json!("direct"));
                rules.push(r);
            }
            let mut m = Map::new();
            m.insert("inbound".into(), json!([in_tag]));
            append_sharded_or_direct_route(
                rules,
                Some(m),
                shard_target,
                target,
                lb_shards,
                pre_resolve_ipv4,
            );
        }
        "blacklist" => {
            if rule_set_tags.contains(eff_bl_tag) {
                let mut m = Map::new();
                m.insert("inbound".into(), json!([in_tag]));
                m.insert("rule_set".into(), json!([eff_bl_tag]));
                append_sharded_or_direct_route(
                    rules,
                    Some(m),
                    shard_target,
                    target,
                    lb_shards,
                    pre_resolve_ipv4,
                );
            }
            let mut gp = Map::new();
            gp.insert("inbound".into(), json!([in_tag]));
            gp.insert("domain_suffix".into(), json!(GOOGLE_PLAY_ALLOWLIST_DOMAINS));
            append_sharded_or_direct_route(
                rules,
                Some(gp),
                shard_target,
                target,
                lb_shards,
                pre_resolve_ipv4,
            );
            let mut r = Map::new();
            r.insert("inbound".into(), json!([in_tag]));
            r.insert("outbound".into(), json!("direct"));
            rules.push(r);
        }
        _ => {
            if eff_custom_final == "direct" {
                let mut r = Map::new();
                r.insert("inbound".into(), json!([in_tag]));
                r.insert("outbound".into(), json!("direct"));
                rules.push(r);
            } else {
                let mut m = Map::new();
                m.insert("inbound".into(), json!([in_tag]));
                append_sharded_or_direct_route(
                    rules,
                    Some(m),
                    shard_target,
                    target,
                    lb_shards,
                    pre_resolve_ipv4,
                );
            }
        }
    }
}

type RuleMapList = Vec<Map<String, Value>>;

fn build_proxy_node_bypass_rules(
    nodes: &[Node],
    resolved_node_ips: &HashMap<String, Vec<String>>,
) -> (RuleMapList, RuleMapList) {
    let mut ip_by_port: BTreeMap<i32, BTreeSet<String>> = BTreeMap::new();
    let mut dom_by_port: BTreeMap<i32, BTreeSet<String>> = BTreeMap::new();
    let mut ip_by_range: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut dom_by_range: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for n in nodes {
        let host = n
            .address
            .trim()
            .to_ascii_lowercase()
            .trim_end_matches('.')
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        if host.is_empty() {
            continue;
        }
        let mut ports = Vec::new();
        if (1..=65535).contains(&n.port) {
            ports.push(n.port);
        }
        let (hop_ports, hop_ranges) = parse_node_hop_ports(&n.hop_ports);
        ports.extend(hop_ports);
        if ports.is_empty() && hop_ranges.is_empty() {
            continue;
        }

        let mut cidrs = Vec::new();
        let mut domain = String::new();
        if let Ok(addr) = host.parse::<IpAddr>() {
            let unmapped = match addr {
                IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(v6)),
                v4 => v4,
            };
            if is_safe_proxy_bypass_ip(unmapped) {
                cidrs.push(IpNet::from(unmapped).to_string());
            }
        } else {
            domain = host;
            if let Some(ips) = resolved_node_ips.get(&n.id) {
                for raw_ip in ips {
                    if let Ok(addr) = raw_ip.trim().parse::<IpAddr>() {
                        let unmapped = match addr {
                            IpAddr::V6(v6) => v6
                                .to_ipv4_mapped()
                                .map(IpAddr::V4)
                                .unwrap_or(IpAddr::V6(v6)),
                            v4 => v4,
                        };
                        if is_safe_proxy_bypass_ip(unmapped) {
                            cidrs.push(IpNet::from(unmapped).to_string());
                        }
                    }
                }
            }
        }

        for p in ports {
            for c in &cidrs {
                ip_by_port.entry(p).or_default().insert(c.clone());
            }
            if !domain.is_empty() {
                dom_by_port.entry(p).or_default().insert(domain.clone());
            }
        }
        for r in hop_ranges {
            for c in &cidrs {
                ip_by_range.entry(r.clone()).or_default().insert(c.clone());
            }
            if !domain.is_empty() {
                dom_by_range.entry(r).or_default().insert(domain.clone());
            }
        }
    }

    let mut ip_rules = Vec::new();
    let mut domain_rules = Vec::new();

    // Coalesce ip_by_port
    let mut ip_groups: BTreeMap<String, (Vec<String>, Vec<i32>)> = BTreeMap::new();
    for (p, set) in ip_by_port {
        let cidrs: Vec<String> = set.into_iter().collect();
        let key = cidrs.join(",");
        ip_groups
            .entry(key)
            .or_insert_with(|| (cidrs, Vec::new()))
            .1
            .push(p);
    }
    for (_, (cidrs, mut ports)) in ip_groups {
        ports.sort();
        let mut r = Map::new();
        r.insert("ip_cidr".into(), json!(cidrs));
        r.insert("port".into(), json!(ports));
        r.insert("outbound".into(), json!("direct"));
        ip_rules.push(r);
    }

    // Coalesce ip_by_range
    let mut ip_range_groups: BTreeMap<String, (Vec<String>, Vec<String>)> = BTreeMap::new();
    for (rng, set) in ip_by_range {
        let cidrs: Vec<String> = set.into_iter().collect();
        let key = cidrs.join(",");
        ip_range_groups
            .entry(key)
            .or_insert_with(|| (cidrs, Vec::new()))
            .1
            .push(rng);
    }
    for (_, (cidrs, mut ranges)) in ip_range_groups {
        ranges.sort();
        let mut r = Map::new();
        r.insert("ip_cidr".into(), json!(cidrs));
        r.insert("port_range".into(), json!(ranges));
        r.insert("outbound".into(), json!("direct"));
        ip_rules.push(r);
    }

    // Coalesce dom_by_port
    let mut dom_groups: BTreeMap<String, (Vec<String>, Vec<i32>)> = BTreeMap::new();
    for (p, set) in dom_by_port {
        let doms: Vec<String> = set.into_iter().collect();
        let key = doms.join(",");
        dom_groups
            .entry(key)
            .or_insert_with(|| (doms, Vec::new()))
            .1
            .push(p);
    }
    for (_, (doms, mut ports)) in dom_groups {
        ports.sort();
        let mut r = Map::new();
        r.insert("domain".into(), json!(doms));
        r.insert("port".into(), json!(ports));
        r.insert("outbound".into(), json!("direct"));
        domain_rules.push(r);
    }

    for (rng, set) in dom_by_range {
        let doms: Vec<String> = set.into_iter().collect();
        let mut r = Map::new();
        r.insert("domain".into(), json!(doms));
        r.insert("port_range".into(), json!([rng]));
        r.insert("outbound".into(), json!("direct"));
        domain_rules.push(r);
    }

    (ip_rules, domain_rules)
}

fn collect_rule_set_refs(rules: Option<&Value>, used: &mut HashSet<String>) {
    let Some(Value::Array(list)) = rules else {
        return;
    };
    for item in list {
        let Some(obj) = item.as_object() else {
            continue;
        };
        if let Some(rs) = obj.get("rule_set") {
            match rs {
                Value::String(s) if !s.is_empty() => {
                    used.insert(s.clone());
                }
                Value::Array(arr) => {
                    for v in arr {
                        if let Some(s) = v.as_str() {
                            if !s.is_empty() {
                                used.insert(s.to_string());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(sub) = obj.get("rules") {
            collect_rule_set_refs(Some(sub), used);
        }
    }
}

pub fn prune_unreferenced_rule_sets(
    dns_obj: &Map<String, Value>,
    route_obj: &mut Map<String, Value>,
) {
    let Some(Value::Array(raw_sets)) = route_obj.get("rule_set") else {
        return;
    };
    if raw_sets.is_empty() {
        return;
    }
    let mut used = HashSet::new();
    collect_rule_set_refs(dns_obj.get("rules"), &mut used);
    collect_rule_set_refs(route_obj.get("rules"), &mut used);
    if used.is_empty() {
        route_obj.remove("rule_set");
        return;
    }
    let filtered: Vec<Value> = raw_sets
        .iter()
        .filter(|rs| {
            rs.as_object()
                .and_then(|o| o.get("tag"))
                .and_then(Value::as_str)
                .is_some_and(|tag| used.contains(tag))
        })
        .cloned()
        .collect();
    if filtered.is_empty() {
        route_obj.remove("rule_set");
    } else {
        route_obj.insert("rule_set".into(), Value::Array(filtered));
    }
}

fn ipnet_overlaps(a: IpNet, b: IpNet) -> bool {
    match (a, b) {
        (IpNet::V4(x), IpNet::V4(y)) => {
            x.contains(&y.network())
                || x.contains(&y.broadcast())
                || y.contains(&x.network())
                || y.contains(&x.broadcast())
        }
        (IpNet::V6(x), IpNet::V6(y)) => {
            x.contains(&y.network())
                || x.contains(&y.broadcast())
                || y.contains(&x.network())
                || y.contains(&x.broadcast())
        }
        _ => false,
    }
}

fn build_fakeip_safe_private_cidrs(routing: &RoutingProfile) -> Vec<&'static str> {
    const CANDIDATES: &[&str] = &[
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "127.0.0.0/8",
        "::1/128",
        "fe80::/10",
        "fd00::/8",
    ];
    let fake_v4 = routing.fake_ip_v4_range.trim().parse::<IpNet>().ok();
    let fake_v6 = routing.fake_ip_v6_range.trim().parse::<IpNet>().ok();
    let mut out = Vec::with_capacity(CANDIDATES.len());
    for &raw in CANDIDATES {
        let pfx: IpNet = raw.parse().unwrap();
        if let Some(fv4) = fake_v4 {
            if matches!(pfx, IpNet::V4(_)) && ipnet_overlaps(fv4, pfx) {
                continue;
            }
        }
        if let Some(fv6) = fake_v6 {
            if matches!(pfx, IpNet::V6(_)) && ipnet_overlaps(fv6, pfx) {
                continue;
            }
        }
        out.push(raw);
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub fn build_route(
    routing: &RoutingProfile,
    input: &CompileInput,
    listeners: &[ListenConfig],
    listener_targets: &HashMap<String, String>,
    compiled_rule_sets: Vec<Map<String, Value>>,
    rule_set_tags: &HashSet<String>,
    included_tags: &HashSet<String>,
    name_to_tag: &HashMap<String, String>,
    lb_shards: &HashMap<String, Vec<String>>,
    active_tag: &str,
    sys_ts: &SystemTailscaleInfo,
    sys_zt: &SystemZeroTierInfo,
    secondary_direct_rules: Vec<Map<String, Value>>,
) -> Map<String, Value> {
    let pre_resolve_ipv4 =
        routing.pre_resolve_ipv4_enabled() && !routing.ipv6_enabled() && routing.mode != "direct";
    let mut rules: Vec<Map<String, Value>> = Vec::new();

    if !input.android_mode && (1..=65535).contains(&input.dns_port) {
        let mut r = Map::new();
        r.insert("inbound".into(), json!(["dns-in"]));
        r.insert("action".into(), json!("hijack-dns"));
        rules.push(r);
    }
    if routing.hijack_dns_enabled() {
        let mut r = Map::new();
        r.insert("port".into(), json!(53));
        r.insert("action".into(), json!("hijack-dns"));
        rules.push(r);
    }
    {
        let mut r = Map::new();
        r.insert(
            "ip_cidr".into(),
            json!([
                "169.254.169.254/32",
                "100.100.100.200/32",
                "fd00:ec2::254/128"
            ]),
        );
        r.insert("action".into(), json!("reject"));
        rules.push(r);
    }

    let mut proxy_guard_inbounds: Vec<String> = Vec::new();
    let is_loopback_listen = |addr: &str| {
        let h = addr
            .trim()
            .trim_matches(|c| c == '[' || c == ']')
            .to_ascii_lowercase();
        h.is_empty() || h == "127.0.0.1" || h == "localhost" || h == "::1"
    };
    let custom_takes_mixed = listeners
        .iter()
        .any(|l| l.enabled && l.port == input.mixed_port);
    if input.mixed_port > 0 && !custom_takes_mixed {
        proxy_guard_inbounds.push("mixed-in".into());
    }
    if !input.android_mode && !input.enable_tun && !input.router_tun_stack.trim().is_empty() {
        proxy_guard_inbounds.push("tun-in".into());
    } else if !input.android_mode && !input.enable_tun && (1..=65535).contains(&input.tproxy_port) {
        proxy_guard_inbounds.push("tproxy-in".into());
    }
    for l in listeners {
        if !l.enabled || !(1..=65535).contains(&l.port) {
            continue;
        }
        let addr = l.address.trim().trim_matches(|c| c == '[' || c == ']');
        if l.allow_lan || !is_loopback_listen(addr) || l.id.starts_with("spd-") {
            proxy_guard_inbounds.push(format!("in-{}", l.id));
        }
    }
    if !proxy_guard_inbounds.is_empty() {
        let mut r = Map::new();
        r.insert("inbound".into(), json!(proxy_guard_inbounds));
        r.insert(
            "ip_cidr".into(),
            json!([
                "127.0.0.0/8",
                "::1/128",
                "0.0.0.0/8",
                "::/128",
                "169.254.0.0/16",
                "fe80::/10",
                "::ffff:127.0.0.0/104",
                "::ffff:0.0.0.0/104",
                "::ffff:169.254.0.0/112"
            ]),
        );
        r.insert("action".into(), json!("reject"));
        rules.push(r);
    }

    let mut proxy_node_domain_bypass = Vec::new();
    if routing.bypass_proxy_nodes && routing.mode != "direct" {
        let (ip_bypass, dom_bypass) =
            build_proxy_node_bypass_rules(&input.nodes, &input.resolved_node_ips);
        rules.extend(ip_bypass);
        proxy_node_domain_bypass = dom_bypass;
    }

    // Only hoist IP-only local/mesh bypasses, clash_mode: Direct, and bypass_lan above `sniff`
    // when no enabled listener overrides routing via an independent policy or a pinned target
    // outbound (preserving per-listener isolation and pinned proxy intranet access).
    let has_listener_override = listeners.iter().any(|l| {
        l.enabled
            && (l.routing_policy.as_ref().is_some_and(|p| p.is_active())
                || listener_targets
                    .get(&l.id)
                    .is_some_and(|t| !t.is_empty() && t != "proxy"))
    });

    // Collect IP-only local/mesh bypasses so they skip 100ms `action: "sniff"` overhead when
    // no listener override is active, or stay scoped after listener routes otherwise.
    let mut mesh_ip_bypass_rules: Vec<Map<String, Value>> = Vec::new();
    let mut deferred_ts_domain_rule: Option<Map<String, Value>> = None;
    if let Some(ts) = input.tailscale.as_ref().filter(|t| t.enabled) {
        let mut r = Map::new();
        r.insert("ip_cidr".into(), json!(ts.effective_subnets()));
        r.insert("outbound".into(), json!(TAILSCALE_ENDPOINT_TAG));
        mesh_ip_bypass_rules.push(r);
        if ts.magic_dns {
            let mut r2 = Map::new();
            r2.insert("domain_suffix".into(), json!(ts.effective_domains()));
            r2.insert("outbound".into(), json!(TAILSCALE_ENDPOINT_TAG));
            deferred_ts_domain_rule = Some(r2);
        }
    } else if !input.android_mode && routing.bypass_system_tailscale_enabled() {
        let sys_ts_target = if included_tags.contains("system-tailscale-direct") {
            "system-tailscale-direct"
        } else {
            "direct"
        };
        let mut r = Map::new();
        r.insert("ip_cidr".into(), json!(sys_ts.effective_bypass_subnets()));
        r.insert("outbound".into(), json!(sys_ts_target));
        mesh_ip_bypass_rules.push(r);
        if sys_ts.detected && sys_ts.magic_dns_active {
            let mut r2 = Map::new();
            r2.insert(
                "domain_suffix".into(),
                json!(sys_ts.effective_search_domains()),
            );
            r2.insert("outbound".into(), json!(sys_ts_target));
            deferred_ts_domain_rule = Some(r2);
        }
    }

    mesh_ip_bypass_rules.extend(secondary_direct_rules);

    if !input.android_mode && sys_zt.detected && !sys_zt.subnets.is_empty() {
        let mut r = Map::new();
        r.insert("ip_cidr".into(), json!(sys_zt.subnets));
        r.insert("outbound".into(), json!("direct"));
        mesh_ip_bypass_rules.push(r);
    }

    let push_direct_and_lan = |rules: &mut Vec<Map<String, Value>>| {
        let mut r = Map::new();
        r.insert("clash_mode".into(), json!("Direct"));
        r.insert("outbound".into(), json!("direct"));
        rules.push(r);

        if routing.bypass_lan {
            if routing.fake_ip {
                let priv_cidrs = build_fakeip_safe_private_cidrs(routing);
                if !priv_cidrs.is_empty() {
                    let mut r = Map::new();
                    r.insert("ip_cidr".into(), json!(priv_cidrs));
                    r.insert("outbound".into(), json!("direct"));
                    rules.push(r);
                }
            } else {
                let mut r = Map::new();
                r.insert("ip_is_private".into(), json!(true));
                r.insert("outbound".into(), json!("direct"));
                rules.push(r);
            }
        }
    };

    if !has_listener_override {
        rules.append(&mut mesh_ip_bypass_rules);
        push_direct_and_lan(&mut rules);
    }

    {
        let mut r = Map::new();
        r.insert("action".into(), json!("sniff"));
        r.insert("timeout".into(), json!("100ms"));
        rules.push(r);
    }
    if routing.hijack_dns_enabled() {
        let mut r = Map::new();
        r.insert("protocol".into(), json!("dns"));
        r.insert("action".into(), json!("hijack-dns"));
        rules.push(r);
    }

    for l in listeners {
        if !l.enabled {
            continue;
        }
        append_listener_scoped_routes(
            &mut rules,
            l,
            listener_targets.get(&l.id),
            routing,
            input,
            rule_set_tags,
            included_tags,
            name_to_tag,
            lb_shards,
            active_tag,
            pre_resolve_ipv4,
        );
    }

    if has_listener_override {
        rules.extend(mesh_ip_bypass_rules);
    }

    if let Some(ts_dom) = deferred_ts_domain_rule {
        rules.push(ts_dom);
    }

    rules.extend(proxy_node_domain_bypass);

    if has_listener_override {
        push_direct_and_lan(&mut rules);
    }

    let router_transparent_active =
        !input.android_mode && (input.tproxy_port > 0 || !input.router_tun_stack.trim().is_empty());
    if !routing.ipv6_enabled()
        && routing.mode != "direct"
        && (input.android_mode || input.enable_tun || router_transparent_active)
    {
        let mut r = Map::new();
        r.insert("ip_cidr".into(), json!(["2000::/3"]));
        r.insert("action".into(), json!("reject"));
        rules.push(r);
    }

    if routing.mode != "direct" {
        if !input.android_mode {
            let built_in_ts = input.tailscale.as_ref().is_some_and(|t| t.enabled);
            if !built_in_ts && routing.bypass_system_tailscale_enabled() {
                if !router_transparent_active {
                    let mut r = Map::new();
                    r.insert(
                        "process_name".into(),
                        json!(["tailscaled", "tailscaled.exe", "IPNExtension"]),
                    );
                    r.insert("network".into(), json!(["udp"]));
                    r.insert("outbound".into(), json!("direct"));
                    rules.push(r);
                }
                let mut r1 = Map::new();
                r1.insert("network".into(), json!(["udp"]));
                r1.insert("port".into(), json!([41641]));
                r1.insert("outbound".into(), json!("direct"));
                rules.push(r1);
                let mut r2 = Map::new();
                r2.insert("network".into(), json!(["udp"]));
                r2.insert("source_port".into(), json!([41641]));
                r2.insert("outbound".into(), json!("direct"));
                rules.push(r2);
            }
            if !router_transparent_active {
                let mut r = Map::new();
                r.insert(
                    "process_name".into(),
                    json!(["zerotier-one", "zerotier-one_x64.exe"]),
                );
                r.insert("network".into(), json!(["udp"]));
                r.insert("outbound".into(), json!("direct"));
                rules.push(r);
            }
            let mut z1 = Map::new();
            z1.insert("network".into(), json!(["udp"]));
            z1.insert("port".into(), json!([9993]));
            z1.insert("outbound".into(), json!("direct"));
            rules.push(z1);
            let mut z2 = Map::new();
            z2.insert("network".into(), json!(["udp"]));
            z2.insert("source_port".into(), json!([9993]));
            z2.insert("outbound".into(), json!("direct"));
            rules.push(z2);
        }

        match routing.webrtc_mode.as_str() {
            "block" => {
                if routing.webrtc_exempt_p2p {
                    let mut s1 = Map::new();
                    s1.insert("protocol".into(), json!(["stun"]));
                    let mut s2 = Map::new();
                    s2.insert("network".into(), json!(["udp"]));
                    s2.insert("port".into(), json!([3478, 5349]));
                    s2.insert("invert".into(), json!(true));
                    let mut r0 = Map::new();
                    r0.insert("type".into(), json!("logical"));
                    r0.insert("mode".into(), json!("and"));
                    r0.insert(
                        "rules".into(),
                        Value::Array(vec![Value::Object(s1), Value::Object(s2)]),
                    );
                    r0.insert("action".into(), json!("reject"));
                    rules.push(r0);

                    let mut r1 = Map::new();
                    r1.insert("domain_keyword".into(), json!(["stun."]));
                    r1.insert("action".into(), json!("reject"));
                    rules.push(r1);

                    let mut r2 = Map::new();
                    r2.insert("domain_regex".into(), json!([r"(^|\.)turn\."]));
                    r2.insert("action".into(), json!("reject"));
                    rules.push(r2);

                    let mut r3 = Map::new();
                    r3.insert("network".into(), json!(["udp"]));
                    r3.insert("port".into(), json!([19302, 19305, 19306, 19307]));
                    r3.insert("action".into(), json!("reject"));
                    rules.push(r3);

                    let mut r4 = Map::new();
                    r4.insert("network".into(), json!(["tcp"]));
                    r4.insert("port".into(), json!([3478, 5349]));
                    r4.insert("action".into(), json!("reject"));
                    rules.push(r4);
                } else {
                    let mut r0 = Map::new();
                    r0.insert("protocol".into(), json!(["stun"]));
                    r0.insert("action".into(), json!("reject"));
                    rules.push(r0);

                    let mut r1 = Map::new();
                    r1.insert("domain_keyword".into(), json!(["stun."]));
                    r1.insert("action".into(), json!("reject"));
                    rules.push(r1);

                    let mut r2 = Map::new();
                    r2.insert("domain_regex".into(), json!([r"(^|\.)turn\."]));
                    r2.insert("action".into(), json!("reject"));
                    rules.push(r2);

                    let mut r3 = Map::new();
                    r3.insert("network".into(), json!(["udp"]));
                    r3.insert(
                        "port".into(),
                        json!([3478, 5349, 19302, 19305, 19306, 19307]),
                    );
                    r3.insert("action".into(), json!("reject"));
                    rules.push(r3);

                    let mut r4 = Map::new();
                    r4.insert("network".into(), json!(["tcp"]));
                    r4.insert("port".into(), json!([3478, 5349]));
                    r4.insert("action".into(), json!("reject"));
                    rules.push(r4);
                }
            }
            "proxy" => {
                let webrtc_outbound = lb_shards
                    .get(active_tag)
                    .filter(|s| s.len() > 1)
                    .map(|s| s[0].as_str())
                    .unwrap_or("proxy");
                if pre_resolve_ipv4 {
                    let mut m1 = Map::new();
                    m1.insert("domain_keyword".into(), json!(["stun."]));
                    rules.push(make_ipv4_resolve_rule(Some(&m1)));
                    let mut m2 = Map::new();
                    m2.insert("domain_regex".into(), json!([r"(^|\.)turn\."]));
                    rules.push(make_ipv4_resolve_rule(Some(&m2)));
                }
                let mut r0 = Map::new();
                r0.insert("protocol".into(), json!(["stun"]));
                r0.insert("outbound".into(), json!(webrtc_outbound));
                rules.push(r0);

                let mut r1 = Map::new();
                r1.insert("domain_keyword".into(), json!(["stun."]));
                r1.insert("outbound".into(), json!(webrtc_outbound));
                rules.push(r1);

                let mut r2 = Map::new();
                r2.insert("domain_regex".into(), json!([r"(^|\.)turn\."]));
                r2.insert("outbound".into(), json!(webrtc_outbound));
                rules.push(r2);

                let mut r3 = Map::new();
                r3.insert("network".into(), json!(["udp"]));
                r3.insert(
                    "port".into(),
                    json!([3478, 5349, 19302, 19305, 19306, 19307]),
                );
                r3.insert("outbound".into(), json!(webrtc_outbound));
                rules.push(r3);

                let mut r4 = Map::new();
                r4.insert("network".into(), json!(["tcp"]));
                r4.insert("port".into(), json!([3478, 5349]));
                r4.insert("outbound".into(), json!(webrtc_outbound));
                rules.push(r4);
            }
            _ => {}
        }
    }

    {
        let mut g = Map::new();
        g.insert("clash_mode".into(), json!("Global"));
        append_sharded_or_direct_route(
            &mut rules,
            Some(g),
            active_tag,
            "proxy",
            lb_shards,
            pre_resolve_ipv4,
        );
    }

    if routing.block_ads && routing.mode != "direct" && rule_set_tags.contains(TAG_GEOSITE_ADS) {
        let mut s1 = Map::new();
        s1.insert("rule_set".into(), json!(TAG_GEOSITE_ADS));
        let mut s2 = Map::new();
        s2.insert("domain_suffix".into(), json!(GOOGLE_PLAY_ALLOWLIST_DOMAINS));
        s2.insert("invert".into(), json!(true));
        let mut r = Map::new();
        r.insert("type".into(), json!("logical"));
        r.insert("mode".into(), json!("and"));
        r.insert(
            "rules".into(),
            Value::Array(vec![Value::Object(s1), Value::Object(s2)]),
        );
        r.insert("action".into(), json!("reject"));
        rules.push(r);
    }

    if routing.custom_rules_enabled_or_default() {
        for cr in &routing.custom_rules {
            if !cr.enabled {
                continue;
            }
            let Some(mut rule) = compile_custom_rule_match(cr, input, rule_set_tags, true) else {
                continue;
            };
            let raw_out = cr.outbound.trim();
            if raw_out.eq_ignore_ascii_case("block") || raw_out.eq_ignore_ascii_case("reject") {
                rule.insert("action".into(), json!("reject"));
                rules.push(rule);
            } else {
                let mut out_tag = if raw_out.eq_ignore_ascii_case("direct") {
                    "direct".to_string()
                } else if raw_out.eq_ignore_ascii_case("proxy") || raw_out.is_empty() {
                    "proxy".to_string()
                } else {
                    raw_out.to_string()
                };
                if !included_tags.contains(&out_tag) {
                    let ntag = node_tag(&out_tag);
                    let gtag = group_tag(&out_tag);
                    if included_tags.contains(&ntag) {
                        out_tag = ntag;
                    } else if included_tags.contains(&gtag) {
                        out_tag = gtag;
                    } else if let Some(mapped) = name_to_tag.get(&out_tag.to_ascii_lowercase()) {
                        if included_tags.contains(mapped) {
                            out_tag = mapped.clone();
                        } else {
                            out_tag = "proxy".into();
                        }
                    } else {
                        out_tag = "proxy".into();
                    }
                }
                let shard_target = if out_tag == "proxy" {
                    active_tag
                } else {
                    out_tag.as_str()
                };
                append_sharded_or_direct_route(
                    &mut rules,
                    Some(rule),
                    shard_target,
                    &out_tag,
                    lb_shards,
                    pre_resolve_ipv4,
                );
            }
        }
    }

    let mut final_outbound = "proxy".to_string();
    if let Some(ts) = input.tailscale.as_ref() {
        if ts.enabled
            && !ts.exit_node.trim().is_empty()
            && ts.exit_node_route_all
            && included_tags.contains(TAILSCALE_ENDPOINT_TAG)
        {
            final_outbound = TAILSCALE_ENDPOINT_TAG.into();
        }
    }
    if routing.mode == "direct" {
        final_outbound = "direct".into();
    } else if routing.mode == "rule" {
        match routing.effective_rule_strategy() {
            "whitelist" => {
                let mut cn_sets = Vec::new();
                if rule_set_tags.contains(TAG_GEOSITE_CN) {
                    cn_sets.push(TAG_GEOSITE_CN);
                }
                if rule_set_tags.contains(TAG_GEOIP_CN) {
                    cn_sets.push(TAG_GEOIP_CN);
                }
                if !cn_sets.is_empty() {
                    let mut s1 = Map::new();
                    s1.insert("rule_set".into(), json!(cn_sets));
                    let mut s2 = Map::new();
                    s2.insert("domain_suffix".into(), json!(GOOGLE_PLAY_ALLOWLIST_DOMAINS));
                    s2.insert("invert".into(), json!(true));
                    let mut r = Map::new();
                    r.insert("type".into(), json!("logical"));
                    r.insert("mode".into(), json!("and"));
                    r.insert(
                        "rules".into(),
                        Value::Array(vec![Value::Object(s1), Value::Object(s2)]),
                    );
                    r.insert("outbound".into(), json!("direct"));
                    rules.push(r);
                }
                if pre_resolve_ipv4 && final_outbound == "proxy" {
                    rules.push(make_ipv4_resolve_rule(None));
                }
                if final_outbound == "proxy"
                    && lb_shards.get(active_tag).is_some_and(|s| s.len() > 1)
                {
                    append_sharded_or_direct_route(
                        &mut rules, None, active_tag, "", lb_shards, false,
                    );
                }
            }
            "blacklist" => {
                let bl_tag = routing.effective_blacklist_ruleset_tag();
                if rule_set_tags.contains(bl_tag) {
                    let mut m = Map::new();
                    m.insert("rule_set".into(), json!([bl_tag]));
                    append_sharded_or_direct_route(
                        &mut rules,
                        Some(m),
                        active_tag,
                        &final_outbound,
                        lb_shards,
                        pre_resolve_ipv4,
                    );
                }
                let mut gp = Map::new();
                gp.insert("domain_suffix".into(), json!(GOOGLE_PLAY_ALLOWLIST_DOMAINS));
                append_sharded_or_direct_route(
                    &mut rules,
                    Some(gp),
                    active_tag,
                    &final_outbound,
                    lb_shards,
                    pre_resolve_ipv4,
                );
                final_outbound = "direct".into();
            }
            _ => {
                if routing.effective_custom_final_outbound() == "direct" {
                    final_outbound = "direct".into();
                } else {
                    if pre_resolve_ipv4 && final_outbound == "proxy" {
                        rules.push(make_ipv4_resolve_rule(None));
                    }
                    if final_outbound == "proxy"
                        && lb_shards.get(active_tag).is_some_and(|s| s.len() > 1)
                    {
                        append_sharded_or_direct_route(
                            &mut rules, None, active_tag, "", lb_shards, false,
                        );
                    }
                }
            }
        }
    } else {
        if pre_resolve_ipv4 && final_outbound == "proxy" {
            rules.push(make_ipv4_resolve_rule(None));
        }
        if final_outbound == "proxy" && lb_shards.get(active_tag).is_some_and(|s| s.len() > 1) {
            append_sharded_or_direct_route(&mut rules, None, active_tag, "", lb_shards, false);
        }
    }

    let default_domain_resolver = if !routing.ipv6_enabled() {
        json!({
            "server": "local-dns",
            "strategy": "ipv4_only"
        })
    } else {
        json!("local-dns")
    };

    let mut route_doc = Map::new();
    route_doc.insert(
        "rules".into(),
        Value::Array(rules.into_iter().map(Value::Object).collect()),
    );
    route_doc.insert("final".into(), json!(final_outbound));
    route_doc.insert("default_domain_resolver".into(), default_domain_resolver);
    if !input.android_mode {
        let iface = input.default_interface.trim();
        if !iface.is_empty() {
            route_doc.insert("default_interface".into(), json!(iface));
        } else {
            route_doc.insert("auto_detect_interface".into(), json!(true));
        }
    }
    let pure_desktop_linux_tun = input.enable_tun
        && !input.android_mode
        && cfg!(target_os = "linux")
        && input.tproxy_port == 0
        && input.router_tun_stack.trim().is_empty();
    if input.default_mark != 0 && !pure_desktop_linux_tun {
        route_doc.insert(
            "default_mark".into(),
            json!(format!("0x{:x}", input.default_mark)),
        );
    }
    if !compiled_rule_sets.is_empty() {
        route_doc.insert(
            "rule_set".into(),
            Value::Array(compiled_rule_sets.into_iter().map(Value::Object).collect()),
        );
    }
    route_doc
}
