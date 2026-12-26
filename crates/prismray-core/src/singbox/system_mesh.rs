// SPDX-License-Identifier: MPL-2.0

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

use crate::deserialize_null_default;

fn tailscale_cgnat_prefix() -> Ipv4Net {
    "100.64.0.0/10".parse().unwrap()
}

fn tailscale_ula_prefix() -> Ipv6Net {
    "fd7a:115c:a1e0::/48".parse().unwrap()
}

fn overlaps_tailscale_reserved(net: IpNet) -> bool {
    match net {
        IpNet::V4(v4) => {
            let cg = tailscale_cgnat_prefix();
            cg.contains(&v4.network())
                || cg.contains(&v4.broadcast())
                || v4.contains(&cg.network())
                || v4.contains(&cg.broadcast())
        }
        IpNet::V6(v6) => {
            let ula = tailscale_ula_prefix();
            ula.contains(&v6.network())
                || ula.contains(&v6.broadcast())
                || v6.contains(&ula.network())
                || v6.contains(&ula.broadcast())
        }
    }
}

fn is_non_routable_mesh_addr(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_link_local() || v4.is_multicast() || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || ((v6.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct SystemTailscaleInfo {
    #[serde(default)]
    pub detected: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub interface: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ipv4: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ipv6: String,
    #[serde(default)]
    pub magic_dns_active: bool,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub search_domains: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub advertised_subnets: Vec<String>,
}

impl SystemTailscaleInfo {
    pub fn effective_bypass_subnets(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        seen.insert("100.64.0.0/10".to_string());
        seen.insert("fd7a:115c:a1e0::/48".to_string());
        let mut out = vec![
            "100.64.0.0/10".to_string(),
            "fd7a:115c:a1e0::/48".to_string(),
        ];
        for raw in &self.advertised_subnets {
            let Ok(pfx) = raw.trim().parse::<IpNet>() else {
                continue;
            };
            let canon = pfx.trunc().to_string();
            if seen.insert(canon.clone()) {
                out.push(canon);
            }
        }
        out
    }

    pub fn effective_search_domains(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        seen.insert("ts.net".to_string());
        let mut out = vec!["ts.net".to_string()];
        for raw in &self.search_domains {
            let clean = raw.trim().trim_matches('.').to_ascii_lowercase();
            if clean.is_empty() || !seen.insert(clean.clone()) {
                continue;
            }
            out.push(clean);
        }
        out.sort();
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct SystemZeroTierInfo {
    #[serde(default)]
    pub detected: bool,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub interfaces: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub subnets: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct IfaceProbe {
    pub name: String,
    pub up: bool,
    pub loopback: bool,
    pub addrs: Vec<IpAddr>,
    pub prefixes: Vec<IpNet>,
}

type TsDetectorFn = fn() -> SystemTailscaleInfo;
type ZtDetectorFn = fn() -> SystemZeroTierInfo;
type TunExcludeDetectorFn = fn() -> Vec<String>;

static TS_DETECTOR: OnceLock<RwLock<TsDetectorFn>> = OnceLock::new();
static ZT_DETECTOR: OnceLock<RwLock<ZtDetectorFn>> = OnceLock::new();
static TUN_EXCLUDE_DETECTOR: OnceLock<RwLock<TunExcludeDetectorFn>> = OnceLock::new();

const MESH_CACHE_TTL: Duration = Duration::from_secs(8);
type TimedCache<T> = std::sync::Mutex<Option<(Instant, T)>>;
static TS_HOST_CACHE: OnceLock<TimedCache<SystemTailscaleInfo>> = OnceLock::new();
static ZT_HOST_CACHE: OnceLock<TimedCache<SystemZeroTierInfo>> = OnceLock::new();
static TUN_EXCL_HOST_CACHE: OnceLock<TimedCache<Vec<String>>> = OnceLock::new();

pub fn invalidate_system_mesh_caches() {
    if let Some(m) = TS_HOST_CACHE.get() {
        if let Ok(mut g) = m.lock() {
            *g = None;
        }
    }
    if let Some(m) = ZT_HOST_CACHE.get() {
        if let Ok(mut g) = m.lock() {
            *g = None;
        }
    }
    if let Some(m) = TUN_EXCL_HOST_CACHE.get() {
        if let Ok(mut g) = m.lock() {
            *g = None;
        }
    }
}

pub fn detect_system_tailscale() -> SystemTailscaleInfo {
    let lock = TS_DETECTOR.get_or_init(|| RwLock::new(detect_system_tailscale_host));
    let f = *lock.read().unwrap();
    f()
}

pub fn detect_system_zerotier() -> SystemZeroTierInfo {
    let lock = ZT_DETECTOR.get_or_init(|| RwLock::new(detect_system_zerotier_host));
    let f = *lock.read().unwrap();
    f()
}

pub fn detect_tun_exclude_interfaces() -> Vec<String> {
    let lock = TUN_EXCLUDE_DETECTOR.get_or_init(|| RwLock::new(detect_tun_exclude_interfaces_host));
    let f = *lock.read().unwrap();
    f()
}

pub fn set_system_detectors_for_test(
    ts: Option<TsDetectorFn>,
    zt: Option<ZtDetectorFn>,
    tun_excl: Option<TunExcludeDetectorFn>,
) {
    if let Some(f) = ts {
        *TS_DETECTOR
            .get_or_init(|| RwLock::new(detect_system_tailscale_host))
            .write()
            .unwrap() = f;
    }
    if let Some(f) = zt {
        *ZT_DETECTOR
            .get_or_init(|| RwLock::new(detect_system_zerotier_host))
            .write()
            .unwrap() = f;
    }
    if let Some(f) = tun_excl {
        *TUN_EXCLUDE_DETECTOR
            .get_or_init(|| RwLock::new(detect_tun_exclude_interfaces_host))
            .write()
            .unwrap() = f;
    }
}

#[cfg(unix)]
pub fn probe_host_interfaces() -> Vec<IfaceProbe> {
    use std::ffi::CStr;

    let mut by_name: HashMap<String, IfaceProbe> = HashMap::new();
    let mut order: Vec<String> = Vec::new();

    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return Vec::new();
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_name.is_null() {
                let name = CStr::from_ptr(ifa.ifa_name).to_string_lossy().into_owned();
                let flags = ifa.ifa_flags as i32;
                let loopback = (flags & libc::IFF_LOOPBACK) != 0;
                let up = (flags & libc::IFF_UP) != 0;
                if !loopback {
                    let entry = by_name.entry(name.clone()).or_insert_with(|| {
                        order.push(name.clone());
                        IfaceProbe {
                            name: name.clone(),
                            up,
                            loopback,
                            addrs: Vec::new(),
                            prefixes: Vec::new(),
                        }
                    });
                    if up {
                        entry.up = true;
                    }
                    if !ifa.ifa_addr.is_null() {
                        let family = (*ifa.ifa_addr).sa_family as i32;
                        if family == libc::AF_INET {
                            let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                            entry.addrs.push(IpAddr::V4(ip));
                            if !ifa.ifa_netmask.is_null() {
                                let nm = &*(ifa.ifa_netmask as *const libc::sockaddr_in);
                                let ones = u32::from_be(nm.sin_addr.s_addr).count_ones() as u8;
                                if ones > 0 && ones < 32 {
                                    if let Ok(net) = Ipv4Net::new(ip, ones) {
                                        entry.prefixes.push(IpNet::V4(net.trunc()));
                                    }
                                }
                            }
                        } else if family == libc::AF_INET6 {
                            let sin6 = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                            let unmapped = ip
                                .to_ipv4_mapped()
                                .map(IpAddr::V4)
                                .unwrap_or(IpAddr::V6(ip));
                            entry.addrs.push(unmapped);
                            if !ifa.ifa_netmask.is_null() {
                                let nm6 = &*(ifa.ifa_netmask as *const libc::sockaddr_in6);
                                let ones: u32 =
                                    nm6.sin6_addr.s6_addr.iter().map(|b| b.count_ones()).sum();
                                if let IpAddr::V6(v6) = unmapped {
                                    if ones > 0 && ones < 128 {
                                        if let Ok(net) = Ipv6Net::new(v6, ones as u8) {
                                            entry.prefixes.push(IpNet::V6(net.trunc()));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }

    order
        .into_iter()
        .filter_map(|name| by_name.remove(&name))
        .collect()
}

#[cfg(not(unix))]
pub fn probe_host_interfaces() -> Vec<IfaceProbe> {
    Vec::new()
}

pub fn is_host_local_interface_ip(target: IpAddr) -> bool {
    let target = match target {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    if target.is_loopback() || target.is_unspecified() {
        return true;
    }
    for iface in probe_host_interfaces() {
        if iface.addrs.contains(&target) {
            return true;
        }
    }
    false
}

fn run_quick_cmd_output(timeout: Duration, prog: &str, args: &[&str]) -> Option<String> {
    use std::io::Read;
    let mut child = Command::new(prog)
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    // Drain stdout on a helper thread concurrently so large outputs (>64 KiB pipe buffer)
    // cannot deadlock child exit while we poll try_wait().
    let stdout_reader = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut limited = (&mut pipe).take(4 << 20);
            let _ = limited.read_to_end(&mut buf);
            buf
        })
    });
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let bytes = stdout_reader
                    .and_then(|h| h.join().ok())
                    .unwrap_or_default();
                if !status.success() {
                    return None;
                }
                return Some(String::from_utf8_lossy(&bytes).into_owned());
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stdout_reader {
                        let _ = h.join();
                    }
                    return None;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stdout_reader {
                    let _ = h.join();
                }
                return None;
            }
        }
    }
}

fn current_goos() -> &'static str {
    if cfg!(target_os = "android") {
        "android"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "other"
    }
}

fn detect_system_tailscale_host() -> SystemTailscaleInfo {
    let cache = TS_HOST_CACHE.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(g) = cache.lock() {
        if let Some((ts, ref val)) = *g {
            if ts.elapsed() < MESH_CACHE_TTL {
                return val.clone();
            }
        }
    }
    let info = detect_system_tailscale_host_uncached();
    if let Ok(mut g) = cache.lock() {
        *g = Some((Instant::now(), info.clone()));
    }
    info
}

fn detect_system_tailscale_host_uncached() -> SystemTailscaleInfo {
    let goos = current_goos();
    if goos == "android" {
        return SystemTailscaleInfo::default();
    }
    let probes = probe_host_interfaces();
    if probes.is_empty() {
        return SystemTailscaleInfo::default();
    }
    let resolv_raw = if goos != "windows" {
        std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default()
    } else {
        String::new()
    };
    let mut info = analyze_system_tailscale(&probes, &resolv_raw, goos);
    if !info.detected {
        return info;
    }

    let mut seen_subnets: HashSet<String> = HashSet::new();
    let mut add_subnet = |raw: &str, target: &mut Vec<String>| {
        let Ok(pfx) = raw.trim().parse::<IpNet>() else {
            return;
        };
        if pfx.prefix_len() == 0 {
            return;
        }
        let pfx = pfx.trunc();
        if is_non_routable_mesh_addr(pfx.addr()) || overlaps_tailscale_reserved(pfx) {
            return;
        }
        let canon = pfx.to_string();
        if seen_subnets.insert(canon.clone()) {
            target.push(canon);
        }
    };

    let mut seen_domains: HashSet<String> = info.search_domains.iter().cloned().collect();
    let mut add_domain = |raw: &str, target: &mut Vec<String>| {
        let clean = raw.trim().trim_matches('.').to_ascii_lowercase();
        if clean.is_empty() || !seen_domains.insert(clean.clone()) {
            return;
        }
        target.push(clean);
    };

    if goos == "linux" {
        for family in ["-4", "-6"] {
            if let Some(out) = run_quick_cmd_output(
                Duration::from_millis(1200),
                "ip",
                &[family, "route", "show", "table", "52"],
            ) {
                for s in parse_tailscale_table52_subnets(&out, &info.interface) {
                    add_subnet(&s, &mut info.advertised_subnets);
                }
            }
        }
        if !info.magic_dns_active && !info.interface.is_empty() {
            if let Some(out) = run_quick_cmd_output(
                Duration::from_millis(1200),
                "resolvectl",
                &["status", &info.interface],
            ) {
                let (magic, doms) = parse_resolvectl_tailscale_status(&out);
                if magic {
                    info.magic_dns_active = true;
                }
                for d in doms {
                    add_domain(&d, &mut info.search_domains);
                }
            }
        }
    }

    if !info.magic_dns_active || goos != "linux" {
        if let Some(out) = run_quick_cmd_output(
            Duration::from_millis(1500),
            "tailscale",
            &["status", "--json"],
        ) {
            let (magic, doms, subnets) = parse_tailscale_status_json(&out);
            if magic {
                info.magic_dns_active = true;
            }
            for d in doms {
                add_domain(&d, &mut info.search_domains);
            }
            for s in subnets {
                add_subnet(&s, &mut info.advertised_subnets);
            }
        }
    }

    info.search_domains.sort();
    info.advertised_subnets.sort();
    info
}

pub fn parse_resolvectl_tailscale_status(raw: &str) -> (bool, Vec<String>) {
    let mut magic_active = false;
    let mut seen = HashSet::new();
    let mut domains = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        let low = trimmed.to_ascii_lowercase();
        if low.contains("100.100.100.100") || low.contains("fd7a:115c:a1e0::53") {
            magic_active = true;
        }
        if low.starts_with("dns domain:") || low.starts_with("current dns domain:") {
            if let Some((_, rhs)) = trimmed.split_once(':') {
                for tok in rhs.split_whitespace() {
                    let clean = tok
                        .trim()
                        .trim_start_matches('~')
                        .trim_matches('.')
                        .to_ascii_lowercase();
                    if clean.is_empty() || seen.contains(&clean) {
                        continue;
                    }
                    if clean == "ts.net" || clean.ends_with(".ts.net") {
                        magic_active = true;
                        seen.insert(clean.clone());
                        domains.push(clean);
                    }
                }
            }
        }
    }
    domains.sort();
    (magic_active, domains)
}

pub fn parse_tailscale_status_json(raw: &str) -> (bool, Vec<String>, Vec<String>) {
    #[derive(Deserialize)]
    struct Peer {
        #[serde(default, rename = "PrimaryRoutes")]
        primary_routes: Option<Vec<String>>,
    }
    #[derive(Deserialize)]
    struct CurrentTailnet {
        #[serde(default, rename = "MagicDNSEnabled")]
        magic_dns_enabled: bool,
        #[serde(
            default,
            rename = "MagicDNSSuffix",
            deserialize_with = "deserialize_null_default"
        )]
        magic_dns_suffix: String,
    }
    #[derive(Deserialize)]
    struct Doc {
        #[serde(
            default,
            rename = "MagicDNSSuffix",
            deserialize_with = "deserialize_null_default"
        )]
        magic_dns_suffix: String,
        #[serde(default, rename = "CurrentTailnet")]
        current_tailnet: Option<CurrentTailnet>,
        #[serde(
            default,
            rename = "Peer",
            deserialize_with = "deserialize_null_default"
        )]
        peer: HashMap<String, Peer>,
    }
    let Ok(doc) = serde_json::from_str::<Doc>(raw) else {
        return (false, Vec::new(), Vec::new());
    };
    let mut magic_active = false;
    let mut domains = Vec::new();
    let mut suffix = doc
        .magic_dns_suffix
        .trim()
        .trim_matches('.')
        .to_ascii_lowercase();
    if let Some(ct) = doc.current_tailnet {
        if ct.magic_dns_enabled {
            magic_active = true;
        }
        if suffix.is_empty() {
            suffix = ct
                .magic_dns_suffix
                .trim()
                .trim_matches('.')
                .to_ascii_lowercase();
        }
    }
    if !suffix.is_empty() {
        magic_active = true;
        domains.push(suffix);
    }
    let mut seen_sub = HashSet::new();
    let mut subnets = Vec::new();
    for peer in doc.peer.values() {
        if let Some(routes) = &peer.primary_routes {
            for r in routes {
                let Ok(pfx) = r.trim().parse::<IpNet>() else {
                    continue;
                };
                if pfx.prefix_len() == 0 {
                    continue;
                }
                let pfx = pfx.trunc();
                if is_non_routable_mesh_addr(pfx.addr()) || overlaps_tailscale_reserved(pfx) {
                    continue;
                }
                let canon = pfx.to_string();
                if seen_sub.insert(canon.clone()) {
                    subnets.push(canon);
                }
            }
        }
    }
    domains.sort();
    subnets.sort();
    (magic_active, domains, subnets)
}

fn is_zerotier_iface_name(name: &str, goos: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    if low.len() >= 3 && low.starts_with("zt") {
        return true;
    }
    if goos == "darwin"
        && low.len() >= 5
        && low.starts_with("feth")
        && low.as_bytes()[4].is_ascii_digit()
    {
        return true;
    }
    false
}

fn detect_system_zerotier_host() -> SystemZeroTierInfo {
    let cache = ZT_HOST_CACHE.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(g) = cache.lock() {
        if let Some((ts, ref val)) = *g {
            if ts.elapsed() < MESH_CACHE_TTL {
                return val.clone();
            }
        }
    }
    let info = detect_system_zerotier_host_uncached();
    if let Ok(mut g) = cache.lock() {
        *g = Some((Instant::now(), info.clone()));
    }
    info
}

fn detect_system_zerotier_host_uncached() -> SystemZeroTierInfo {
    let goos = current_goos();
    if goos == "android" {
        return SystemZeroTierInfo::default();
    }
    let probes = probe_host_interfaces();
    if probes.is_empty() {
        return SystemZeroTierInfo::default();
    }
    let mut info = analyze_system_zerotier_for_os(&probes, goos);
    if !info.detected {
        return info;
    }
    let mut seen: HashSet<String> = info.subnets.iter().cloned().collect();
    match goos {
        "linux" => {
            let ifaces = info.interfaces.clone();
            for iface in ifaces {
                for family in ["-4", "-6"] {
                    if let Some(out) = run_quick_cmd_output(
                        Duration::from_millis(1000),
                        "ip",
                        &[family, "route", "show", "dev", &iface],
                    ) {
                        for cidr in parse_interface_route_subnets(&out) {
                            if seen.insert(cidr.clone()) {
                                info.subnets.push(cidr);
                            }
                        }
                    }
                }
            }
        }
        "darwin" => {
            let netstat_bin = if std::path::Path::new("/usr/sbin/netstat").exists() {
                "/usr/sbin/netstat"
            } else {
                "netstat"
            };
            if let Some(out) = run_quick_cmd_output(
                Duration::from_millis(1500),
                netstat_bin,
                &["-rn", "-f", "inet"],
            ) {
                for cidr in parse_darwin_interface_route_subnets(&out, &info.interfaces) {
                    if seen.insert(cidr.clone()) {
                        info.subnets.push(cidr);
                    }
                }
            }
        }
        _ => {}
    }
    info.subnets.sort();
    info
}

pub fn analyze_system_zerotier_for_os(ifaces: &[IfaceProbe], goos: &str) -> SystemZeroTierInfo {
    let mut info = SystemZeroTierInfo::default();
    let mut seen_if = HashSet::new();
    let mut seen_sub = HashSet::new();
    for iface in ifaces {
        if !iface.up || !is_zerotier_iface_name(&iface.name, goos) {
            continue;
        }
        let mut valid_subnets = Vec::new();
        for pfx in &iface.prefixes {
            if pfx.prefix_len() == 0 || is_non_routable_mesh_addr(pfx.addr()) {
                continue;
            }
            valid_subnets.push(pfx.trunc().to_string());
        }
        if goos == "darwin"
            && iface.name.trim().to_ascii_lowercase().starts_with("feth")
            && valid_subnets.is_empty()
        {
            continue;
        }
        if seen_if.insert(iface.name.clone()) {
            info.interfaces.push(iface.name.clone());
        }
        for canon in valid_subnets {
            if seen_sub.insert(canon.clone()) {
                info.subnets.push(canon);
            }
        }
    }
    if !info.interfaces.is_empty() {
        info.detected = true;
        info.interfaces.sort();
        info.subnets.sort();
    }
    info
}

fn parse_bsd_ipv4_destination(dest: &str) -> Option<Ipv4Net> {
    let raw = dest.trim();
    if raw.is_empty() || raw == "default" {
        return None;
    }
    let (ip_part, explicit_bits) = if let Some((left, right)) = raw.split_once('/') {
        let b: u8 = right.parse().ok()?;
        if b == 0 || b > 32 {
            return None;
        }
        (left, Some(b))
    } else {
        (raw, None)
    };
    let mut octets: Vec<&str> = ip_part.split('.').collect();
    if octets.is_empty() || octets.len() > 4 {
        return None;
    }
    let default_bits = (octets.len() * 8) as u8;
    while octets.len() < 4 {
        octets.push("0");
    }
    let addr: Ipv4Addr = octets.join(".").parse().ok()?;
    if addr.is_loopback()
        || addr.is_link_local()
        || addr.is_multicast()
        || addr.is_unspecified()
        || addr.is_broadcast()
    {
        return None;
    }
    let bits = explicit_bits.unwrap_or(default_bits);
    Ipv4Net::new(addr, bits).ok().map(|n| n.trunc())
}

pub fn parse_darwin_interface_route_subnets(raw: &str, target_ifaces: &[String]) -> Vec<String> {
    if target_ifaces.is_empty() {
        return Vec::new();
    }
    let want: HashSet<&str> = target_ifaces.iter().map(|s| s.trim()).collect();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in raw.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let (dest, flags, netif) = (fields[0], fields[2], fields[3]);
        if !want.contains(netif) || !flags.contains('U') {
            continue;
        }
        if flags.contains('B') || flags.contains('L') {
            continue;
        }
        if let Some(pfx) = parse_bsd_ipv4_destination(dest) {
            let canon = pfx.to_string();
            if seen.insert(canon.clone()) {
                out.push(canon);
            }
        }
    }
    out.sort();
    out
}

pub fn parse_interface_route_subnets(raw: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in raw.lines() {
        let mut fields = line.split_whitespace();
        let Some(tok) = fields.next() else {
            continue;
        };
        if matches!(
            tok,
            "default" | "throw" | "local" | "broadcast" | "unreachable" | "blackhole"
        ) {
            continue;
        }
        let pfx: Option<IpNet> = if tok.contains('/') {
            tok.parse::<IpNet>().ok()
        } else if let Ok(addr) = tok.parse::<IpAddr>() {
            Some(IpNet::from(addr))
        } else {
            None
        };
        let Some(pfx) = pfx else { continue };
        if pfx.prefix_len() == 0 {
            continue;
        }
        let pfx = pfx.trunc();
        if is_non_routable_mesh_addr(pfx.addr()) {
            continue;
        }
        let canon = pfx.to_string();
        if seen.insert(canon.clone()) {
            out.push(canon);
        }
    }
    out.sort();
    out
}

fn is_tun_exclude_virtual_iface(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    if low.is_empty() || low == "lo" || low.starts_with("prismray") {
        return false;
    }
    [
        "tailscale",
        "zt",
        "docker",
        "br-",
        "podman",
        "cni",
        "virbr",
        "wg",
        "veth",
    ]
    .iter()
    .any(|pfx| low.starts_with(pfx))
}

fn detect_tun_exclude_interfaces_host() -> Vec<String> {
    let cache = TUN_EXCL_HOST_CACHE.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(g) = cache.lock() {
        if let Some((ts, ref val)) = *g {
            if ts.elapsed() < MESH_CACHE_TTL {
                return val.clone();
            }
        }
    }
    let out = detect_tun_exclude_interfaces_host_uncached();
    if let Ok(mut g) = cache.lock() {
        *g = Some((Instant::now(), out.clone()));
    }
    out
}

fn detect_tun_exclude_interfaces_host_uncached() -> Vec<String> {
    if current_goos() != "linux" {
        return Vec::new();
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for iface in probe_host_interfaces() {
        if !iface.up || iface.loopback {
            continue;
        }
        if is_tun_exclude_virtual_iface(&iface.name) && seen.insert(iface.name.clone()) {
            out.push(iface.name);
        }
    }
    out.sort();
    out
}

pub fn parse_tailscale_table52_subnets(raw: &str, ts_iface: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in raw.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        if matches!(fields[0], "default" | "throw" | "local" | "broadcast") {
            continue;
        }
        if !ts_iface.is_empty() {
            let matched_dev = fields.windows(2).any(|w| w[0] == "dev" && w[1] == ts_iface);
            if !matched_dev {
                continue;
            }
        }
        let tok = fields[0];
        let pfx: Option<IpNet> = if tok.contains('/') {
            tok.parse::<IpNet>().ok()
        } else if let Ok(addr) = tok.parse::<IpAddr>() {
            Some(IpNet::from(addr))
        } else {
            None
        };
        let Some(pfx) = pfx else { continue };
        if pfx.prefix_len() == 0 {
            continue;
        }
        let pfx = pfx.trunc();
        if is_non_routable_mesh_addr(pfx.addr()) || overlaps_tailscale_reserved(pfx) {
            continue;
        }
        let canon = pfx.to_string();
        if seen.insert(canon.clone()) {
            out.push(canon);
        }
    }
    out.sort();
    out
}

fn is_likely_system_tailscale_iface(name: &str, goos: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    if low.is_empty() || low.starts_with("prismray") {
        return false;
    }
    if low.contains("tailscale") {
        return true;
    }
    if goos == "darwin" && low.starts_with("utun") {
        return true;
    }
    false
}

pub fn analyze_system_tailscale(
    ifaces: &[IfaceProbe],
    resolv_conf: &str,
    goos: &str,
) -> SystemTailscaleInfo {
    let mut info = SystemTailscaleInfo::default();
    let cg = tailscale_cgnat_prefix();
    let ula = tailscale_ula_prefix();
    for iface in ifaces {
        if !iface.up || !is_likely_system_tailscale_iface(&iface.name, goos) {
            continue;
        }
        let mut v4 = String::new();
        let mut v6 = String::new();
        for &addr in &iface.addrs {
            match addr {
                IpAddr::V4(a) if cg.contains(&a) && v4.is_empty() => v4 = a.to_string(),
                IpAddr::V6(a) if ula.contains(&a) && v6.is_empty() => v6 = a.to_string(),
                _ => {}
            }
        }
        if !v4.is_empty() || !v6.is_empty() {
            info.detected = true;
            info.interface = iface.name.clone();
            info.ipv4 = v4;
            info.ipv6 = v6;
            break;
        }
    }
    if !info.detected {
        return info;
    }
    let mut seen_domains = HashSet::new();
    for line in resolv_conf.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let fields: Vec<&str> = trimmed.split_whitespace().collect();
        if fields.len() < 2 {
            continue;
        }
        match fields[0].to_ascii_lowercase().as_str() {
            "nameserver" => {
                if fields[1].trim() == "100.100.100.100" {
                    info.magic_dns_active = true;
                }
            }
            "search" | "domain" => {
                for dom in &fields[1..] {
                    let clean = dom.trim().trim_matches('.').to_ascii_lowercase();
                    if clean.is_empty() {
                        continue;
                    }
                    if clean == "ts.net" || clean.ends_with(".ts.net") {
                        info.magic_dns_active = true;
                        if seen_domains.insert(clean.clone()) {
                            info.search_domains.push(clean);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if goos == "darwin" || goos == "windows" {
        info.magic_dns_active = true;
    }
    info.search_domains.sort();
    info
}

#[cfg(test)]
mod tests {
    use super::parse_tailscale_status_json;

    #[test]
    fn parse_tailscale_status_json_handles_null_peer_and_suffix() {
        let raw = r#"{
            "MagicDNSSuffix": null,
            "CurrentTailnet": { "MagicDNSEnabled": true, "MagicDNSSuffix": "example.ts.net" },
            "Peer": null
        }"#;
        let (magic, domains, subnets) = parse_tailscale_status_json(raw);
        assert!(magic);
        assert_eq!(domains, vec!["example.ts.net".to_string()]);
        assert!(subnets.is_empty());
    }
}
