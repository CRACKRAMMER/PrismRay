// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::IpAddr;

use serde_json::{json, Map, Value};
use url::Url;

use crate::androiddns;
use crate::config::Node;
use crate::ruleset::{
    RoutingProfile, RoutingRule, TailscaleConfig, GOOGLE_PLAY_ALLOWLIST_DOMAINS, TAG_GEOSITE_CN,
    TAILSCALE_DNS_TAG, TAILSCALE_ENDPOINT_TAG,
};
use crate::singbox::system_mesh::{is_host_local_interface_ip, SystemTailscaleInfo};

fn doh_bootstrap_ips(host: &str) -> Option<&'static [&'static str]> {
    match host {
        "dns.google" => Some(&["8.8.8.8", "8.8.4.4"]),
        "cloudflare-dns.com" | "one.one.one.one" => Some(&["1.1.1.1", "1.0.0.1"]),
        "dns.quad9.net" => Some(&["9.9.9.9", "149.112.112.112"]),
        "dns.alidns.com" => Some(&["223.5.5.5", "223.6.6.6"]),
        "doh.pub" => Some(&["1.12.12.12", "120.53.53.53"]),
        _ => None,
    }
}

fn is_literal_ip_host(host: &str) -> bool {
    host.trim()
        .trim_matches(|c| c == '[' || c == ']')
        .parse::<IpAddr>()
        .is_ok()
}

pub fn split_dns_host_port(raw: &str, default_port: i32) -> (String, i32) {
    let clean = raw.trim();
    if clean.is_empty() {
        return (String::new(), 0);
    }
    // Check bracketed IPv6 [addr]:port
    if let Some(rest) = clean.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            if let Some(p_str) = after.strip_prefix(':') {
                if let Ok(p) = p_str.parse::<i32>() {
                    if (1..=65535).contains(&p) && p != default_port {
                        return (host.trim().to_ascii_lowercase(), p);
                    }
                }
                return (host.trim().to_ascii_lowercase(), 0);
            }
            return (host.trim().to_ascii_lowercase(), 0);
        }
    }
    // Check single-colon host:port (not raw IPv6)
    if clean.matches(':').count() == 1 {
        if let Some((h, p_str)) = clean.split_once(':') {
            if let Ok(p) = p_str.parse::<i32>() {
                if (1..=65535).contains(&p) && p != default_port {
                    return (h.trim().to_ascii_lowercase(), p);
                }
            }
            return (h.trim().to_ascii_lowercase(), 0);
        }
    }
    (
        clean
            .trim_matches(|c| c == '[' || c == ']')
            .to_ascii_lowercase(),
        0,
    )
}

fn parse_dns_server(
    tag: &str,
    addr: &str,
    direct_server: bool,
    protect_path: &str,
) -> (Map<String, Value>, String) {
    let addr = addr.trim();
    if addr.starts_with("https://") {
        if let Ok(u) = Url::parse(addr) {
            if let Some(raw_host) = u.host_str() {
                let host = raw_host
                    .trim_matches(|c| c == '[' || c == ']')
                    .to_ascii_lowercase();
                if !host.is_empty() {
                    let port = u.port().map(i32::from).unwrap_or(443);
                    // Match Go url.Parse().EscapedPath(): "https://1.1.1.1" has empty path -> "/dns-query"
                    let after_scheme = addr.strip_prefix("https://").unwrap_or("");
                    let has_explicit_slash = after_scheme.contains('/');
                    let path = if !has_explicit_slash || u.path().is_empty() {
                        "/dns-query".to_string()
                    } else {
                        u.path().to_string()
                    };
                    let mut srv = Map::new();
                    srv.insert("tag".into(), json!(tag));
                    srv.insert("type".into(), json!("https"));
                    srv.insert("server".into(), json!(host));
                    srv.insert("server_port".into(), json!(port));
                    srv.insert("path".into(), json!(path));
                    let mut bootstrap_host = String::new();
                    if !direct_server {
                        srv.insert("detour".into(), json!("proxy"));
                        if !is_literal_ip_host(&host) {
                            if doh_bootstrap_ips(&host).is_some() {
                                srv.insert("domain_resolver".into(), json!("doh-bootstrap-dns"));
                                bootstrap_host = host;
                            } else {
                                srv.insert("domain_resolver".into(), json!("local-dns"));
                            }
                        }
                    } else {
                        if !is_literal_ip_host(&host) {
                            if doh_bootstrap_ips(&host).is_some() {
                                srv.insert("domain_resolver".into(), json!("doh-bootstrap-dns"));
                                bootstrap_host = host;
                            } else {
                                srv.insert(
                                    "domain_resolver".into(),
                                    json!("system-local-bootstrap"),
                                );
                            }
                        }
                        if !protect_path.is_empty() {
                            srv.insert("protect_path".into(), json!(protect_path));
                        }
                    }
                    return (srv, bootstrap_host);
                }
            }
        }
    }
    if let Some(rest) = addr.strip_prefix("tls://") {
        let raw_host = rest.split('/').next().unwrap_or("");
        let (host, port) = split_dns_host_port(raw_host, 853);
        let mut srv = Map::new();
        srv.insert("tag".into(), json!(tag));
        srv.insert("type".into(), json!("tls"));
        srv.insert("server".into(), json!(host));
        if port > 0 {
            srv.insert("server_port".into(), json!(port));
        }
        let mut bootstrap_host = String::new();
        if !direct_server {
            srv.insert("detour".into(), json!("proxy"));
            if !is_literal_ip_host(&host) {
                if doh_bootstrap_ips(&host).is_some() {
                    srv.insert("domain_resolver".into(), json!("doh-bootstrap-dns"));
                    bootstrap_host = host;
                } else {
                    srv.insert("domain_resolver".into(), json!("local-dns"));
                }
            }
        } else {
            if !is_literal_ip_host(&host) {
                if doh_bootstrap_ips(&host).is_some() {
                    srv.insert("domain_resolver".into(), json!("doh-bootstrap-dns"));
                    bootstrap_host = host;
                } else {
                    srv.insert("domain_resolver".into(), json!("system-local-bootstrap"));
                }
            }
            if !protect_path.is_empty() {
                srv.insert("protect_path".into(), json!(protect_path));
            }
        }
        return (srv, bootstrap_host);
    }
    if addr.eq_ignore_ascii_case("local") || addr.to_ascii_lowercase().starts_with("dhcp://") {
        let mut srv = Map::new();
        srv.insert("tag".into(), json!(tag));
        srv.insert("type".into(), json!("local"));
        if !protect_path.is_empty() {
            srv.insert("protect_path".into(), json!(protect_path));
        }
        return (srv, String::new());
    }
    let raw_host = addr.strip_prefix("udp://").unwrap_or(addr);
    let (mut host, port) = split_dns_host_port(raw_host, 53);
    if host.is_empty() {
        host = "223.5.5.5".into();
    }
    let mut srv = Map::new();
    srv.insert("tag".into(), json!(tag));
    srv.insert("type".into(), json!("udp"));
    srv.insert("server".into(), json!(host));
    if port > 0 {
        srv.insert("server_port".into(), json!(port));
    }
    if !direct_server {
        srv.insert("detour".into(), json!("proxy"));
    } else if !protect_path.is_empty() {
        srv.insert("protect_path".into(), json!(protect_path));
    }
    (srv, String::new())
}

fn collect_fakeip_bypass(
    routing: &RoutingProfile,
    nodes: &[Node],
    tailscale: Option<&TailscaleConfig>,
) -> (Vec<String>, Vec<String>) {
    let mut exact_set: BTreeSet<String> = BTreeSet::from(["localhost".to_string()]);
    let mut suffix_set: BTreeSet<String> = [
        ".lan",
        ".local",
        ".arpa",
        ".home.arpa",
        ".ts.net",
        "pool.ntp.org",
        "time.apple.com",
        "time.windows.com",
        "msftconnecttest.com",
        "msftncsi.com",
        "ping.archlinux.org",
        "nmcheck.gnome.org",
        "networkcheck.kde.org",
        "connectivity-check.ubuntu.com",
        "captive.apple.com",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();

    if let Some(ts) = tailscale {
        if ts.enabled && ts.magic_dns {
            for dom in ts.effective_domains() {
                suffix_set.remove(&dom);
                suffix_set.remove(dom.trim_start_matches('.'));
            }
        }
    }

    for n in nodes {
        let host = n
            .address
            .trim()
            .to_ascii_lowercase()
            .trim_end_matches('.')
            .to_string();
        if host.is_empty() {
            continue;
        }
        if host.parse::<IpAddr>().is_err() {
            exact_set.insert(host);
        }
    }

    for f in &routing.fake_ip_filter {
        let clean = f
            .trim()
            .to_ascii_lowercase()
            .trim_start_matches("*.")
            .trim_start_matches("+.")
            .to_string();
        if !clean.is_empty() {
            suffix_set.insert(clean);
        }
    }

    (
        exact_set.into_iter().collect(),
        suffix_set.into_iter().collect(),
    )
}

fn custom_rule_has_non_dns_predicates(cr: &RoutingRule) -> bool {
    !cr.ip_cidr.is_empty()
        || !cr.source_ip_cidr.is_empty()
        || cr.ip_is_private
        || !cr.network.is_empty()
        || !cr.process_name.is_empty()
        || !cr.process_path.is_empty()
        || !cr.package_name.is_empty()
        || !cr.port.is_empty()
        || !cr.port_range.is_empty()
        || !cr.source_port.is_empty()
        || !cr.protocol.is_empty()
        || !cr.inbound.is_empty()
}

fn build_custom_rule_dns_condition(
    cr: &RoutingRule,
    rule_set_tags: &HashSet<String>,
) -> Option<Map<String, Value>> {
    if !cr.enabled || cr.invert || custom_rule_has_non_dns_predicates(cr) {
        return None;
    }
    let mut cond = Map::new();
    if !cr.domains.is_empty() {
        let clean: Vec<String> = cr
            .domains
            .iter()
            .map(|d| {
                d.trim()
                    .to_ascii_lowercase()
                    .trim_end_matches('.')
                    .to_string()
            })
            .filter(|c| !c.is_empty())
            .collect();
        if !clean.is_empty() {
            cond.insert("domain".into(), json!(clean));
        }
    }
    if !cr.domain_suffix.is_empty() {
        let clean: Vec<String> = cr
            .domain_suffix
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty())
            .collect();
        if !clean.is_empty() {
            cond.insert("domain_suffix".into(), json!(clean));
        }
    }
    if !cr.domain_keyword.is_empty() {
        let clean: Vec<String> = cr
            .domain_keyword
            .iter()
            .map(|k| k.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty())
            .collect();
        if !clean.is_empty() {
            cond.insert("domain_keyword".into(), json!(clean));
        }
    }
    if !cr.domain_regex.is_empty() {
        let clean: Vec<String> = cr
            .domain_regex
            .iter()
            .map(|r| r.trim().to_string())
            .filter(|c| !c.is_empty())
            .collect();
        if !clean.is_empty() {
            cond.insert("domain_regex".into(), json!(clean));
        }
    }
    if !cr.rule_set.is_empty() {
        let has_geoip = cr
            .rule_set
            .iter()
            .any(|tag| tag.to_ascii_lowercase().starts_with("geoip-"));
        // If a rule combines domain matchers AND geoip-* (logical AND in route),
        // stripping geoip would over-broaden the DNS rule to fire even when IP does not match.
        if has_geoip {
            return None;
        }
        let valid_rs: Vec<String> = cr
            .rule_set
            .iter()
            .filter(|tag| rule_set_tags.contains(tag.as_str()))
            .cloned()
            .collect();
        if !valid_rs.is_empty() {
            cond.insert("rule_set".into(), json!(valid_rs));
        }
    }
    if cond.is_empty() {
        None
    } else {
        Some(cond)
    }
}

fn android_fallback_udp_server(tag: &str, protect_path: &str) -> Map<String, Value> {
    let mut host = "223.5.5.5".to_string();
    let mut port = 53;
    for raw in androiddns::active_servers() {
        let (h, p) = split_dns_host_port(&raw, 53);
        if !h.is_empty() {
            host = h;
            if p > 0 {
                port = p;
            }
            break;
        }
    }
    let mut srv = Map::new();
    srv.insert("tag".into(), json!(tag));
    srv.insert("type".into(), json!("udp"));
    srv.insert("server".into(), json!(host));
    srv.insert("server_port".into(), json!(port));
    if !protect_path.is_empty() {
        srv.insert("protect_path".into(), json!(protect_path));
    }
    srv
}

#[allow(clippy::too_many_arguments)]
pub fn build_dns(
    routing: &RoutingProfile,
    nodes: &[Node],
    rule_set_tags: &HashSet<String>,
    protect_path: &str,
    tailscale: Option<&TailscaleConfig>,
    android_mode: bool,
    router_dns_active: bool,
    sys_ts: &SystemTailscaleInfo,
) -> Map<String, Value> {
    let (mut local_srv, mut local_bootstrap) =
        parse_dns_server("local-dns", &routing.local_dns, true, protect_path);
    if android_mode
        && matches!(
            local_srv.get("type").and_then(Value::as_str),
            Some("local" | "dhcp")
        )
    {
        local_srv = android_fallback_udp_server("local-dns", protect_path);
        local_bootstrap.clear();
    }
    if router_dns_active {
        let mut is_loopback_dns = false;
        if let Some(srv_host) = local_srv.get("server").and_then(Value::as_str) {
            let trimmed_host = srv_host.trim().trim_matches(|c| c == '[' || c == ']');
            if let Ok(ip) = trimmed_host.parse::<IpAddr>() {
                if is_host_local_interface_ip(ip) {
                    is_loopback_dns = true;
                }
            } else if trimmed_host.eq_ignore_ascii_case("localhost") {
                is_loopback_dns = true;
            }
        }
        if matches!(
            local_srv.get("type").and_then(Value::as_str),
            Some("local" | "dhcp")
        ) || is_loopback_dns
        {
            let mut srv = Map::new();
            srv.insert("tag".into(), json!("local-dns"));
            srv.insert("type".into(), json!("udp"));
            srv.insert("server".into(), json!("223.5.5.5"));
            srv.insert("server_port".into(), json!(53));
            local_srv = srv;
            local_bootstrap.clear();
        }
    }

    let need_sys_local_boot =
        local_srv.get("domain_resolver").and_then(Value::as_str) == Some("system-local-bootstrap");
    let mut servers = vec![local_srv];
    let mut final_dns = "local-dns".to_string();

    let mut bootstrap_predefined: BTreeMap<String, Vec<&'static str>> = BTreeMap::new();
    if !local_bootstrap.is_empty() {
        if let Some(ips) = doh_bootstrap_ips(&local_bootstrap) {
            bootstrap_predefined.insert(local_bootstrap, ips.to_vec());
        }
    }
    if need_sys_local_boot {
        let sys_local_boot = if router_dns_active {
            let mut srv = Map::new();
            srv.insert("tag".into(), json!("system-local-bootstrap"));
            srv.insert("type".into(), json!("udp"));
            srv.insert("server".into(), json!("223.5.5.5"));
            srv.insert("server_port".into(), json!(53));
            srv
        } else if android_mode {
            android_fallback_udp_server("system-local-bootstrap", protect_path)
        } else {
            let mut srv = Map::new();
            srv.insert("tag".into(), json!("system-local-bootstrap"));
            srv.insert("type".into(), json!("local"));
            if !protect_path.is_empty() {
                srv.insert("protect_path".into(), json!(protect_path));
            }
            srv
        };
        servers.push(sys_local_boot);
    }

    let mut rules: Vec<Map<String, Value>> = Vec::new();
    if let Some(ts) = tailscale.filter(|t| t.enabled && t.magic_dns) {
        let mut srv = Map::new();
        srv.insert("tag".into(), json!(TAILSCALE_DNS_TAG));
        srv.insert("type".into(), json!("tailscale"));
        srv.insert("endpoint".into(), json!(TAILSCALE_ENDPOINT_TAG));
        srv.insert("accept_default_resolvers".into(), json!(false));
        servers.push(srv);

        let mut r = Map::new();
        r.insert("domain_suffix".into(), json!(ts.effective_domains()));
        r.insert("server".into(), json!(TAILSCALE_DNS_TAG));
        rules.push(r);
    } else if !android_mode
        && routing.bypass_system_tailscale_enabled()
        && sys_ts.detected
        && sys_ts.magic_dns_active
    {
        let mut sys_dns = Map::new();
        sys_dns.insert("tag".into(), json!("system-tailscale-dns"));
        sys_dns.insert("type".into(), json!("udp"));
        sys_dns.insert("server".into(), json!("100.100.100.100"));
        sys_dns.insert("server_port".into(), json!(53));
        if !sys_ts.interface.is_empty() {
            sys_dns.insert("detour".into(), json!("system-tailscale-direct"));
        }
        servers.push(sys_dns);

        let mut r = Map::new();
        r.insert(
            "domain_suffix".into(),
            json!(sys_ts.effective_search_domains()),
        );
        r.insert("server".into(), json!("system-tailscale-dns"));
        rules.push(r);
    }

    if router_dns_active {
        let mut lan_dns = Map::new();
        lan_dns.insert("tag".into(), json!("lan-dns"));
        lan_dns.insert("type".into(), json!("udp"));
        lan_dns.insert("server".into(), json!("127.0.0.1"));
        lan_dns.insert("server_port".into(), json!(53));
        servers.push(lan_dns);

        let mut r = Map::new();
        r.insert(
            "domain_suffix".into(),
            json!([".lan", ".local", ".arpa", ".home.arpa"]),
        );
        r.insert("server".into(), json!("lan-dns"));
        rules.push(r);
    }

    {
        let mut r = Map::new();
        r.insert("domain_suffix".into(), json!(["invalid"]));
        r.insert("action".into(), json!("predefined"));
        r.insert("rcode".into(), json!("NXDOMAIN"));
        rules.push(r);
    }

    let ipv6_enabled = routing.ipv6_enabled();
    if !ipv6_enabled {
        let mut r = Map::new();
        r.insert("query_type".into(), json!(["AAAA", "HTTPS"]));
        r.insert("action".into(), json!("predefined"));
        r.insert("rcode".into(), json!("NOERROR"));
        rules.push(r);
    }

    if routing.mode != "direct" {
        let (remote_srv, bootstrap_host) =
            parse_dns_server("remote-dns", &routing.remote_dns, false, "");
        if !bootstrap_host.is_empty() {
            if let Some(ips) = doh_bootstrap_ips(&bootstrap_host) {
                bootstrap_predefined.insert(bootstrap_host, ips.to_vec());
            }
        }
        servers.push(remote_srv);
        final_dns = "remote-dns".into();

        {
            let mut r = Map::new();
            r.insert("clash_mode".into(), json!("Direct"));
            r.insert("server".into(), json!("local-dns"));
            rules.push(r);
        }

        match routing.webrtc_mode.as_str() {
            "block" => {
                let mut r1 = Map::new();
                r1.insert("domain_keyword".into(), json!(["stun."]));
                r1.insert("action".into(), json!("predefined"));
                r1.insert("rcode".into(), json!("NOERROR"));
                rules.push(r1);

                let mut r2 = Map::new();
                r2.insert("domain_regex".into(), json!([r"(^|\.)turn\."]));
                r2.insert("action".into(), json!("predefined"));
                r2.insert("rcode".into(), json!("NOERROR"));
                rules.push(r2);
            }
            "proxy" => {
                let mut r1 = Map::new();
                r1.insert("domain_keyword".into(), json!(["stun."]));
                r1.insert("server".into(), json!("remote-dns"));
                rules.push(r1);

                let mut r2 = Map::new();
                r2.insert("domain_regex".into(), json!([r"(^|\.)turn\."]));
                r2.insert("server".into(), json!("remote-dns"));
                rules.push(r2);
            }
            _ => {}
        }

        let (always_exact, always_suffix) = collect_fakeip_bypass(routing, nodes, tailscale);
        if !always_exact.is_empty() {
            let mut r = Map::new();
            r.insert("domain".into(), json!(always_exact));
            r.insert("server".into(), json!("local-dns"));
            rules.push(r);
        }
        if !always_suffix.is_empty() {
            let mut r = Map::new();
            r.insert("domain_suffix".into(), json!(always_suffix));
            r.insert("server".into(), json!("local-dns"));
            rules.push(r);
        }

        let fake_query_types: Vec<&str> = if ipv6_enabled {
            vec!["A", "AAAA"]
        } else {
            vec!["A"]
        };
        if routing.fake_ip {
            let mut fake_srv = Map::new();
            fake_srv.insert("tag".into(), json!("fakeip-dns"));
            fake_srv.insert("type".into(), json!("fakeip"));
            fake_srv.insert("inet4_range".into(), json!(routing.fake_ip_v4_range));
            if ipv6_enabled {
                fake_srv.insert("inet6_range".into(), json!(routing.fake_ip_v6_range));
            }
            servers.push(fake_srv);

            let mut r1 = Map::new();
            r1.insert("clash_mode".into(), json!("Global"));
            r1.insert("query_type".into(), json!(fake_query_types));
            r1.insert("server".into(), json!("fakeip-dns"));
            r1.insert("rewrite_ttl".into(), json!(1));
            rules.push(r1);

            let mut r2 = Map::new();
            r2.insert("clash_mode".into(), json!("Global"));
            r2.insert("server".into(), json!("remote-dns"));
            rules.push(r2);
        } else {
            let mut r = Map::new();
            r.insert("clash_mode".into(), json!("Global"));
            r.insert("server".into(), json!("remote-dns"));
            rules.push(r);
        }

        let append_proxy_dns_rule =
            |cond: Map<String, Value>, rules: &mut Vec<Map<String, Value>>| {
                if routing.fake_ip {
                    let mut fr = cond.clone();
                    fr.insert("query_type".into(), json!(fake_query_types));
                    fr.insert("server".into(), json!("fakeip-dns"));
                    fr.insert("rewrite_ttl".into(), json!(1));
                    rules.push(fr);
                }
                let mut rr = cond;
                rr.insert("server".into(), json!("remote-dns"));
                rules.push(rr);
            };

        if routing.custom_rules_enabled_or_default() {
            for cr in &routing.custom_rules {
                let Some(cond) = build_custom_rule_dns_condition(cr, rule_set_tags) else {
                    continue;
                };
                let out = cr.outbound.trim().to_ascii_lowercase();
                if out == "direct" {
                    let mut dr = cond;
                    dr.insert("server".into(), json!("local-dns"));
                    rules.push(dr);
                } else if out != "block" && out != "reject" {
                    append_proxy_dns_rule(cond, &mut rules);
                }
            }
        }

        let rule_strat = routing.effective_rule_strategy();
        let is_direct_default_rule = routing.mode == "rule"
            && (rule_strat == "blacklist"
                || (rule_strat == "custom"
                    && routing.effective_custom_final_outbound() == "direct"));
        if is_direct_default_rule {
            final_dns = "local-dns".into();
            if rule_strat == "blacklist" {
                let bl_tag = routing.effective_blacklist_ruleset_tag();
                if rule_set_tags.contains(bl_tag) {
                    let mut cond = Map::new();
                    cond.insert("rule_set".into(), json!(bl_tag));
                    append_proxy_dns_rule(cond, &mut rules);
                }
                let mut gp = Map::new();
                gp.insert("domain_suffix".into(), json!(GOOGLE_PLAY_ALLOWLIST_DOMAINS));
                append_proxy_dns_rule(gp, &mut rules);
            }
        } else {
            if rule_strat == "whitelist" && rule_set_tags.contains(TAG_GEOSITE_CN) {
                let mut sub1 = Map::new();
                sub1.insert("rule_set".into(), json!(TAG_GEOSITE_CN));
                let mut sub2 = Map::new();
                sub2.insert("domain_suffix".into(), json!(GOOGLE_PLAY_ALLOWLIST_DOMAINS));
                sub2.insert("invert".into(), json!(true));

                let mut logical = Map::new();
                logical.insert("type".into(), json!("logical"));
                logical.insert("mode".into(), json!("and"));
                logical.insert(
                    "rules".into(),
                    Value::Array(vec![Value::Object(sub1), Value::Object(sub2)]),
                );
                logical.insert("server".into(), json!("local-dns"));
                rules.push(logical);
            }
            if routing.fake_ip {
                let mut r = Map::new();
                r.insert("query_type".into(), json!(fake_query_types));
                r.insert("server".into(), json!("fakeip-dns"));
                r.insert("rewrite_ttl".into(), json!(1));
                rules.push(r);
            }
        }
    }

    if !bootstrap_predefined.is_empty() {
        let mut srv = Map::new();
        srv.insert("tag".into(), json!("doh-bootstrap-dns"));
        srv.insert("type".into(), json!("hosts"));
        srv.insert("predefined".into(), json!(bootstrap_predefined));
        servers.push(srv);
    }

    let dns_strategy = if !ipv6_enabled {
        "ipv4_only"
    } else {
        routing.domain_strategy.as_str()
    };

    let low_mem_dns = android_mode || router_dns_active;
    let cache_capacity: u32 = if low_mem_dns { 2048 } else { 4096 };

    let mut dns_doc = Map::new();
    dns_doc.insert(
        "servers".into(),
        Value::Array(servers.into_iter().map(Value::Object).collect()),
    );
    dns_doc.insert("final".into(), json!(final_dns));
    dns_doc.insert("strategy".into(), json!(dns_strategy));
    dns_doc.insert("cache_capacity".into(), json!(cache_capacity));
    dns_doc.insert("optimistic".into(), json!(true));
    if !rules.is_empty() {
        dns_doc.insert(
            "rules".into(),
            Value::Array(rules.into_iter().map(Value::Object).collect()),
        );
    }
    dns_doc
}
