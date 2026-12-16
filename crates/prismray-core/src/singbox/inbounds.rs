// SPDX-License-Identifier: MPL-2.0

use std::collections::HashSet;
use std::path::Path;

use ipnet::IpNet;
use serde_json::{json, Map, Value};

use crate::ruleset::RuleSetSpec;
use crate::singbox::compiler::CompileInput;
use crate::singbox::outbounds::{ANDROID_APP_INBOUND_TAG, ANDROID_APP_OTHER_USER};
use crate::singbox::system_mesh::{SystemTailscaleInfo, SystemZeroTierInfo};

pub fn build_inbounds(
    input: &CompileInput,
    sys_ts: &SystemTailscaleInfo,
    sys_zt: &SystemZeroTierInfo,
    tun_exclude_ifaces: &[String],
) -> Vec<Map<String, Value>> {
    let mut inbounds = Vec::new();
    if input.enable_tun && !input.android_mode {
        let tun_addresses = vec!["172.19.0.1/30", "fdfe:dcba:9876::1/126"];
        let mut tun_exclude = vec!["127.0.0.0/8".to_string(), "::1/128".to_string()];
        let mut seen_exclude: HashSet<String> = tun_exclude.iter().cloned().collect();
        let mut append_exclude = |cidrs: &[String]| {
            for raw in cidrs {
                let Ok(pfx) = raw.trim().parse::<IpNet>() else {
                    continue;
                };
                if pfx.prefix_len() == 0 {
                    continue;
                }
                let canon = pfx.trunc().to_string();
                if seen_exclude.insert(canon.clone()) {
                    tun_exclude.push(canon);
                }
            }
        };
        if input.routing.bypass_lan && input.routing.allow_lan_broadcast {
            let bcast: Vec<String> = [
                "169.254.0.0/16",
                "224.0.0.0/4",
                "240.0.0.0/4",
                "fe80::/10",
                "ff00::/8",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            append_exclude(&bcast);
        }
        let built_in_tailscale = input.tailscale.as_ref().is_some_and(|t| t.enabled);
        if !built_in_tailscale && input.routing.bypass_system_tailscale_enabled() {
            append_exclude(&sys_ts.effective_bypass_subnets());
        }
        if sys_zt.detected && !sys_zt.subnets.is_empty() {
            append_exclude(&sys_zt.subnets);
        }

        let strict_route =
            !((cfg!(target_os = "linux") || cfg!(target_os = "macos")) && input.multi_nic);

        let mut tun = Map::new();
        tun.insert("type".into(), json!("tun"));
        tun.insert("tag".into(), json!("tun-in"));
        tun.insert("address".into(), json!(tun_addresses));
        tun.insert("mtu".into(), json!(1500));
        tun.insert("auto_route".into(), json!(true));
        tun.insert("strict_route".into(), json!(strict_route));
        tun.insert("stack".into(), json!(input.tun_stack));
        tun.insert("route_exclude_address".into(), json!(tun_exclude));
        if !input.routing.hijack_dns_enabled() {
            tun.insert("dns_mode".into(), json!("disabled"));
        }
        if !cfg!(target_os = "macos") {
            tun.insert("interface_name".into(), json!("prismray0"));
        }
        if cfg!(target_os = "linux") {
            tun.insert("auto_redirect".into(), json!(true));
            tun.insert("iproute2_table_index".into(), json!(2178));
            tun.insert("iproute2_rule_index".into(), json!(5256));
            tun.insert(
                "auto_redirect_iproute2_fallback_rule_index".into(),
                json!(32778),
            );
            tun.insert("auto_redirect_input_mark".into(), json!("0x21781"));
            tun.insert("auto_redirect_output_mark".into(), json!("0x21782"));
            tun.insert("auto_redirect_reset_mark".into(), json!("0x21783"));
            tun.insert("auto_redirect_nfqueue".into(), json!(2178));
            if !tun_exclude_ifaces.is_empty() {
                tun.insert("exclude_interface".into(), json!(tun_exclude_ifaces));
            }
        }
        inbounds.push(tun);
    }

    let mut used_ports: HashSet<i32> = HashSet::new();
    for l in &input.listeners {
        if !l.enabled || !(1..=65535).contains(&l.port) {
            continue;
        }
        used_ports.insert(l.port);
        let mut listen_addr = l
            .address
            .trim()
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        if l.allow_lan {
            if listen_addr.is_empty()
                || listen_addr == "127.0.0.1"
                || listen_addr == "localhost"
                || listen_addr == "::1"
            {
                listen_addr = "0.0.0.0".into();
            }
        } else if listen_addr.is_empty() {
            listen_addr = "127.0.0.1".into();
        }
        let proto = match l.protocol.as_str() {
            "socks" | "http" => l.protocol.as_str(),
            _ => "mixed",
        };
        let mut entry = Map::new();
        entry.insert("type".into(), json!(proto));
        entry.insert("tag".into(), json!(format!("in-{}", l.id)));
        entry.insert("listen".into(), json!(listen_addr));
        entry.insert("listen_port".into(), json!(l.port));
        if !l.username.is_empty() || !l.password.is_empty() {
            entry.insert(
                "users".into(),
                json!([{"username": l.username, "password": l.password}]),
            );
        }
        inbounds.push(entry);
    }

    if input.mixed_port > 0 && !used_ports.contains(&input.mixed_port) {
        let mut mixed_listen = input
            .mixed_listen
            .trim()
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        if mixed_listen.is_empty() {
            mixed_listen = "127.0.0.1".into();
        }
        let mut mixed_inbound = Map::new();
        mixed_inbound.insert("type".into(), json!("mixed"));
        mixed_inbound.insert("tag".into(), json!("mixed-in"));
        mixed_inbound.insert("listen".into(), json!(mixed_listen));
        mixed_inbound.insert("listen_port".into(), json!(input.mixed_port));
        if input.android_mode {
            mixed_inbound.insert("udp_timeout".into(), json!("30s"));
        }
        inbounds.push(mixed_inbound);
    }

    if !input.android_mode && !input.enable_tun && !input.router_tun_stack.trim().is_empty() {
        let r_stack = match input.router_tun_stack.trim().to_ascii_lowercase().as_str() {
            "gvisor" => "gvisor",
            "mixed" => "mixed",
            _ => "system",
        };
        let mut tun_addrs = vec!["172.19.0.1/30"];
        if input.routing.ipv6_enabled() {
            tun_addrs.push("fdfe:dcba:9876::1/126");
        }
        let mut rtun = Map::new();
        rtun.insert("type".into(), json!("tun"));
        rtun.insert("tag".into(), json!("tun-in"));
        rtun.insert("interface_name".into(), json!("prismray0"));
        rtun.insert("address".into(), json!(tun_addrs));
        rtun.insert("mtu".into(), json!(1500));
        rtun.insert("auto_route".into(), json!(false));
        rtun.insert("strict_route".into(), json!(false));
        rtun.insert("stack".into(), json!(r_stack));
        inbounds.push(rtun);
    } else if !input.android_mode && !input.enable_tun && (1..=65535).contains(&input.tproxy_port) {
        let mut tproxy_listen = input
            .tproxy_listen
            .trim()
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        if tproxy_listen.is_empty() {
            tproxy_listen = "127.0.0.1".into();
        }
        let mut tp = Map::new();
        tp.insert("type".into(), json!("tproxy"));
        tp.insert("tag".into(), json!("tproxy-in"));
        tp.insert("listen".into(), json!(tproxy_listen));
        tp.insert("listen_port".into(), json!(input.tproxy_port));
        tp.insert("udp_timeout".into(), json!("60s"));
        inbounds.push(tp);
    }

    if !input.android_mode && (1..=65535).contains(&input.dns_port) {
        let mut dns_listen = input
            .dns_listen
            .trim()
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        if dns_listen.is_empty() {
            dns_listen = "127.0.0.1".into();
        }
        let mut di = Map::new();
        di.insert("type".into(), json!("direct"));
        di.insert("tag".into(), json!("dns-in"));
        di.insert("listen".into(), json!(dns_listen));
        di.insert("listen_port".into(), json!(input.dns_port));
        inbounds.push(di);
    }

    if input.android_mode && input.android_native_tun {
        let mtu = if input.android_tun_mtu <= 0 {
            8500
        } else {
            input.android_tun_mtu
        };
        let mut tun_addrs = vec!["172.19.0.1/30"];
        if input.routing.ipv6_enabled() {
            tun_addrs.push("fdfe:dcba:9876::1/126");
        }
        let mut atun = Map::new();
        atun.insert("type".into(), json!("tun"));
        atun.insert("tag".into(), json!("tun-in"));
        atun.insert("interface_name".into(), json!("tun0"));
        atun.insert("address".into(), json!(tun_addrs));
        atun.insert("mtu".into(), json!(mtu));
        atun.insert("auto_route".into(), json!(false));
        atun.insert("strict_route".into(), json!(false));
        atun.insert("stack".into(), json!("gvisor"));
        if !input.routing.hijack_dns_enabled() {
            atun.insert("dns_mode".into(), json!("disabled"));
        }
        inbounds.push(atun);
    } else if input.android_mode
        && input.android_app_socks_port > 0
        && !input.android_app_socks_secret.trim().is_empty()
        && !input.android_app_packages.is_empty()
    {
        let mut seen = HashSet::from([ANDROID_APP_OTHER_USER.to_string()]);
        let mut users = vec![json!({
            "username": ANDROID_APP_OTHER_USER,
            "password": input.android_app_socks_secret,
        })];
        for raw_pkg in &input.android_app_packages {
            let pkg = raw_pkg.trim();
            if pkg.is_empty() || !seen.insert(pkg.to_string()) {
                continue;
            }
            users.push(json!({
                "username": pkg,
                "password": input.android_app_socks_secret,
            }));
        }
        let mut socks = Map::new();
        socks.insert("type".into(), json!("socks"));
        socks.insert("tag".into(), json!(ANDROID_APP_INBOUND_TAG));
        socks.insert("listen".into(), json!("127.0.0.1"));
        socks.insert("listen_port".into(), json!(input.android_app_socks_port));
        socks.insert("udp_timeout".into(), json!("30s"));
        socks.insert("users".into(), Value::Array(users));
        inbounds.push(socks);
    }

    inbounds
}

pub fn build_rule_sets(specs: &[RuleSetSpec], force_remote: bool) -> Vec<Map<String, Value>> {
    let mut out = Vec::new();
    for s in specs {
        if !s.enabled || s.tag.is_empty() {
            continue;
        }
        if !s.local_path.is_empty() {
            if let Ok(meta) = Path::new(&s.local_path).metadata() {
                if meta.is_file() && meta.len() > 0 {
                    let mut rs = Map::new();
                    rs.insert("tag".into(), json!(s.tag));
                    rs.insert("type".into(), json!("local"));
                    rs.insert("format".into(), json!("binary"));
                    rs.insert("path".into(), json!(s.local_path));
                    out.push(rs);
                    continue;
                }
            }
        }
        if force_remote && !s.url.is_empty() {
            let mut rs = Map::new();
            rs.insert("tag".into(), json!(s.tag));
            rs.insert("type".into(), json!("remote"));
            rs.insert("format".into(), json!("binary"));
            rs.insert("url".into(), json!(s.url));
            rs.insert("update_interval".into(), json!("24h"));
            out.push(rs);
        }
    }
    out
}
