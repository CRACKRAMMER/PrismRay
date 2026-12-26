// SPDX-License-Identifier: MPL-2.0

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use ipnet::Ipv4Net;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use zeroize::Zeroizing;

use crate::auth::{MODE_ANDROID, MODE_WEB};
use crate::deserialize_null_default;
use crate::fileutil::write_private;
use crate::orchestrator::OrchestratorStatus;
use crate::singbox::system_mesh::{
    detect_system_tailscale, detect_system_zerotier, probe_host_interfaces,
};
use crate::tun;

use super::capabilities::{detect_core_meta, executable_file, is_openwrt_host, FeatureCapability};
use super::tools::{is_disallowed_outbound_interface, is_valid_interface_name};
use super::{ApiError, ApiServer};

pub const DESKTOP_TPROXY_SETTING_KEY: &str = "desktop.tproxy.config";
const DESKTOP_TPROXY_TABLE_NAME: &str = "prismray_tproxy";
const DESKTOP_IP_FORWARD_BACKUP_STATE: &str = "/run/prismray-ip-forward.prev";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterTProxyConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub lan_relay_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_ipv6: Option<bool>,
    #[serde(default)]
    pub lan_iface: String,
    #[serde(default)]
    pub lan_subnet: String,
    #[serde(default)]
    pub bypass_start_ip: String,
    #[serde(default)]
    pub bypass_end_ip: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub bypass_src_cidrs: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub extra_bypass_src: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub extra_bypass_dst: Vec<String>,
    #[serde(default)]
    pub tproxy_listen: String,
    #[serde(default)]
    pub tproxy_port: i32,
    #[serde(default)]
    pub dns_enabled: bool,
    #[serde(default)]
    pub dns_listen: String,
    #[serde(default)]
    pub dns_port: i32,
    #[serde(default)]
    pub fwmark: String,
    #[serde(default)]
    pub outbound_mark: u32,
    #[serde(default)]
    pub route_table: i32,
    #[serde(default)]
    pub route_pref: i32,
    #[serde(default)]
    pub disable_hwnat: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mem_profile: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server_gomemlimit: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub core_gomemlimit: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub go_gc: i32,
}

impl RouterTProxyConfig {
    pub fn effective_block_ipv6(&self, disable_ipv6: bool) -> bool {
        self.block_ipv6.unwrap_or(disable_ipv6)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RouterTProxyStatus {
    pub supported: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub backend_type: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub privilege_ready: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub unsupported_reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(default)]
    pub active: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub lan_relay_active: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ip_forward_enabled: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub block_ipv6_active: bool,
    #[serde(default)]
    pub iptables_rules: i32,
    #[serde(default)]
    pub ip_rule_present: bool,
    #[serde(default)]
    pub dnsmasq_active: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub dns_nat_active: bool,
    #[serde(default)]
    pub hwnat_enabled: bool,
    #[serde(default)]
    pub hwnat_present: bool,
    #[serde(default)]
    pub backup_present: bool,
    #[serde(default)]
    pub singbox_listening: bool,
    #[serde(default)]
    pub tun_ready: bool,
    #[serde(default)]
    pub has_gvisor: bool,
    #[serde(default)]
    pub has_tun_device: bool,
    #[serde(default)]
    pub dns_listening: bool,
    #[serde(default)]
    pub fakeip_disabled: bool,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub mem_total_mb: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub effective_mem_profile: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub effective_server_gomemlimit: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub effective_core_gomemlimit: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub effective_go_gc: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_error: String,
}

fn is_false(v: &bool) -> bool {
    !*v
}
fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

pub fn normalize_router_transparent_mode(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "tproxy" => "tproxy".into(),
        "tun-system" | "system" => "tun-system".into(),
        "tun-gvisor" | "gvisor" => "tun-gvisor".into(),
        "tun-mixed" | "mixed" => "tun-mixed".into(),
        other => other.to_string(),
    }
}

pub fn router_tun_stack_for_mode(mode: &str) -> &'static str {
    match normalize_router_transparent_mode(mode).as_str() {
        "tun-system" => "system",
        "tun-gvisor" => "gvisor",
        "tun-mixed" => "mixed",
        _ => "",
    }
}

fn normalize_desktop_tun_stack(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "system" => "system",
        "gvisor" => "gvisor",
        _ => "mixed",
    }
}

fn normalize_router_mem_profile(raw: &str) -> String {
    let low = raw.trim().to_ascii_lowercase();
    if low.is_empty() {
        "auto".into()
    } else {
        low
    }
}

fn is_valid_fwmark(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^0x[1-9a-fA-F][0-9a-fA-F]{0,7}$").unwrap());
    re.is_match(s.trim())
}

fn parse_go_mem_limit_bytes(raw: &str) -> Result<i64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(0);
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^([1-9][0-9]*)(KiB|MiB|GiB|KB|MB|GB|B)$").unwrap());
    let Some(caps) = re.captures(s) else {
        return Err(format!(
            "无效的内存限制格式：{raw:?}（示例：32MiB、64MiB、128MiB）"
        ));
    };
    let n: i64 = caps[1]
        .parse()
        .map_err(|_| format!("无效的内存限制数值：{raw:?}"))?;
    let mult: i64 = match &caps[2] {
        "B" => 1,
        "KiB" => 1024,
        "KB" => 1000,
        "MiB" => 1024 * 1024,
        "MB" => 1000 * 1000,
        "GiB" => 1024 * 1024 * 1024,
        "GB" => 1000 * 1000 * 1000,
        _ => return Err(format!("无效的内存限制格式：{raw:?}")),
    };
    let total = n
        .checked_mul(mult)
        .ok_or_else(|| format!("内存限制过大：{raw:?}"))?;
    const MIN_BYTES: i64 = 16 * 1024 * 1024;
    const MAX_BYTES: i64 = 2 * 1024 * 1024 * 1024;
    if !(MIN_BYTES..=MAX_BYTES).contains(&total) {
        return Err(format!("内存限制 {raw:?} 超出安全范围（16MiB–2GiB）"));
    }
    Ok(total)
}

fn read_host_mem_total_mb() -> i32 {
    let Ok(raw) = std::fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            if let Some(tok) = rest.split_whitespace().next() {
                if let Ok(kb) = tok.parse::<i32>() {
                    if kb > 0 {
                        return kb / 1024;
                    }
                }
            }
            break;
        }
    }
    0
}

pub struct ResolvedRouterMemTuning {
    pub profile: String,
    pub mem_total_mb: i32,
    pub server_gomemlimit: String,
    pub core_gomemlimit: String,
    pub go_gc: i32,
}

fn resolve_router_mem_tuning(cfg: &RouterTProxyConfig) -> ResolvedRouterMemTuning {
    let mut prof = normalize_router_mem_profile(&cfg.mem_profile);
    let mem_mb = read_host_mem_total_mb();
    let (mut srv, mut core, mut gc) = match prof.as_str() {
        "low" => ("16MiB".to_string(), "24MiB".to_string(), 30),
        "balanced" => ("32MiB".to_string(), "64MiB".to_string(), 60),
        "performance" => ("48MiB".to_string(), "96MiB".to_string(), 80),
        "custom" => ("32MiB".to_string(), "64MiB".to_string(), 60),
        _ => {
            prof = "auto".into();
            if mem_mb > 0 && mem_mb < 192 {
                ("16MiB".to_string(), "24MiB".to_string(), 30)
            } else if mem_mb > 0 && mem_mb < 384 {
                ("20MiB".to_string(), "36MiB".to_string(), 40)
            } else if mem_mb > 0 && mem_mb < 640 {
                ("24MiB".to_string(), "48MiB".to_string(), 50)
            } else if mem_mb > 0 && mem_mb < 1024 {
                ("32MiB".to_string(), "64MiB".to_string(), 60)
            } else if mem_mb >= 1024 {
                ("48MiB".to_string(), "96MiB".to_string(), 80)
            } else {
                ("24MiB".to_string(), "48MiB".to_string(), 50)
            }
        }
    };
    if prof == "custom" {
        if !cfg.server_gomemlimit.trim().is_empty() {
            srv = cfg.server_gomemlimit.trim().to_string();
        }
        if !cfg.core_gomemlimit.trim().is_empty() {
            core = cfg.core_gomemlimit.trim().to_string();
        }
        if (20..=200).contains(&cfg.go_gc) {
            gc = cfg.go_gc;
        }
    }
    ResolvedRouterMemTuning {
        profile: prof,
        mem_total_mb: mem_mb,
        server_gomemlimit: srv,
        core_gomemlimit: core,
        go_gc: gc,
    }
}

pub fn ipv4_range_to_cidrs(
    start_raw: &str,
    end_raw: &str,
    lan_subnet: &str,
) -> Result<Vec<String>, String> {
    let start_s = start_raw.trim();
    let end_s = end_raw.trim();
    if start_s.is_empty() && end_s.is_empty() {
        return Ok(Vec::new());
    }
    let start_ip: Ipv4Addr = start_s
        .parse()
        .map_err(|_| format!("无效的绕过起始 IPv4 地址：{start_s:?}"))?;
    let end_ip: Ipv4Addr = end_s
        .parse()
        .map_err(|_| format!("无效的绕过结束 IPv4 地址：{end_s:?}"))?;
    let mut s_val = u32::from(start_ip);
    let e_val = u32::from(end_ip);
    if s_val > e_val {
        return Err(format!(
            "绕过起始 IP ({start_ip}) 不能大于结束 IP ({end_ip})"
        ));
    }
    if !lan_subnet.trim().is_empty() {
        let pfx: Ipv4Net = lan_subnet
            .trim()
            .parse()
            .map_err(|_| format!("无效的 LAN 网段 CIDR：{lan_subnet:?}"))?;
        let trunc = pfx.trunc();
        if !trunc.contains(&start_ip) || !trunc.contains(&end_ip) {
            return Err(format!(
                "绕过 IP 范围 ({start_ip}–{end_ip}) 必须位于 LAN 网段 {trunc} 内"
            ));
        }
        let net_val = u32::from(trunc.addr());
        if s_val == net_val.wrapping_add(1) {
            s_val = net_val;
        }
    }
    let mut out = Vec::new();
    let mut cur = s_val as u64;
    let end = e_val as u64;
    while cur <= end {
        let mut max_block = if cur == 0 {
            1u64 << 32
        } else {
            1u64 << cur.trailing_zeros()
        };
        let remaining = end - cur + 1;
        while max_block > remaining {
            max_block >>= 1;
        }
        let prefix_len = 32 - max_block.trailing_zeros() as u8;
        let addr = Ipv4Addr::from(cur as u32);
        if let Ok(net) = Ipv4Net::new(addr, prefix_len) {
            out.push(net.to_string());
        }
        cur += max_block;
    }
    Ok(out)
}

fn normalize_ipv4_cidr_list(items: &[String], label: &str) -> Result<Vec<String>, String> {
    if items.len() > 64 {
        return Err(format!("{label} 最多支持 64 条规则"));
    }
    let mut out = Vec::with_capacity(items.len());
    let mut seen = std::collections::HashSet::new();
    for raw in items {
        let tok = raw.trim();
        if tok.is_empty() {
            continue;
        }
        let norm = if tok.contains('/') {
            let pfx: Ipv4Net = tok
                .parse()
                .map_err(|_| format!("{label} 包含无效 IPv4 CIDR：{tok:?}"))?;
            pfx.trunc().to_string()
        } else {
            let ip: Ipv4Addr = tok
                .parse()
                .map_err(|_| format!("{label} 包含无效 IPv4 地址：{tok:?}"))?;
            Ipv4Net::new(ip, 32).unwrap().to_string()
        };
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    Ok(out)
}

pub fn default_router_tproxy_config() -> RouterTProxyConfig {
    let cidrs =
        ipv4_range_to_cidrs("192.168.8.1", "192.168.8.99", "192.168.8.0/24").unwrap_or_default();
    RouterTProxyConfig {
        enabled: false,
        mode: "tproxy".into(),
        lan_relay_enabled: false,
        block_ipv6: None,
        lan_iface: "br-lan".into(),
        lan_subnet: "192.168.8.0/24".into(),
        bypass_start_ip: "192.168.8.1".into(),
        bypass_end_ip: "192.168.8.99".into(),
        bypass_src_cidrs: cidrs,
        extra_bypass_src: Vec::new(),
        extra_bypass_dst: Vec::new(),
        tproxy_listen: "127.0.0.1".into(),
        tproxy_port: 12345,
        dns_enabled: true,
        dns_listen: "0.0.0.0".into(),
        dns_port: 1053,
        fwmark: "0x1".into(),
        outbound_mark: 255,
        route_table: 100,
        route_pref: 100,
        disable_hwnat: true,
        mem_profile: "auto".into(),
        server_gomemlimit: String::new(),
        core_gomemlimit: String::new(),
        go_gc: 0,
    }
}

fn default_desktop_tproxy_config(tun_stack: &str) -> RouterTProxyConfig {
    let mode = match tun_stack.trim().to_ascii_lowercase().as_str() {
        "system" => "tun-system",
        "gvisor" => "tun-gvisor",
        _ => "tun-mixed",
    };
    RouterTProxyConfig {
        enabled: false,
        mode: mode.into(),
        lan_relay_enabled: false,
        block_ipv6: None,
        lan_iface: String::new(),
        lan_subnet: String::new(),
        bypass_start_ip: String::new(),
        bypass_end_ip: String::new(),
        bypass_src_cidrs: Vec::new(),
        extra_bypass_src: Vec::new(),
        extra_bypass_dst: Vec::new(),
        tproxy_listen: "127.0.0.1".into(),
        tproxy_port: 12345,
        dns_enabled: true,
        dns_listen: "0.0.0.0".into(),
        dns_port: 1053,
        fwmark: "0x2178".into(),
        outbound_mark: 255,
        route_table: 2179,
        route_pref: 5255,
        disable_hwnat: false,
        mem_profile: String::new(),
        server_gomemlimit: String::new(),
        core_gomemlimit: String::new(),
        go_gc: 0,
    }
}

pub fn parse_tproxy_conf_file(path: &Path) -> Result<RouterTProxyConfig, String> {
    let mut cfg = default_router_tproxy_config();
    let raw = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(cfg),
        Err(e) => return Err(e.to_string()),
    };
    let mut kv: HashMap<String, String> = HashMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().to_string();
            let val = v.trim().trim_matches(&['"', '\''][..]).to_string();
            kv.insert(key, val);
        }
    }
    if let Some(v) = kv.get("ENABLED") {
        cfg.enabled = v == "1" || v.eq_ignore_ascii_case("true");
    }
    if let Some(v) = kv.get("MODE") {
        if !v.is_empty() {
            cfg.mode = normalize_router_transparent_mode(v);
        }
    }
    if let Some(v) = kv.get("LAN_IFACE") {
        if !v.is_empty() {
            cfg.lan_iface = v.clone();
        }
    }
    if let Some(v) = kv.get("LAN_SUBNET") {
        if !v.is_empty() {
            cfg.lan_subnet = v.clone();
        }
    }
    if let Some(v) = kv.get("BYPASS_START_IP") {
        cfg.bypass_start_ip = v.clone();
    }
    if let Some(v) = kv.get("BYPASS_END_IP") {
        cfg.bypass_end_ip = v.clone();
    }
    if let Some(v) = kv.get("BYPASS_SRC_CIDRS") {
        cfg.bypass_src_cidrs = v.split_whitespace().map(|s| s.to_string()).collect();
    }
    if let Some(v) = kv.get("EXTRA_BYPASS_SRC") {
        cfg.extra_bypass_src = v.split_whitespace().map(|s| s.to_string()).collect();
    }
    if let Some(v) = kv.get("EXTRA_BYPASS_DST") {
        cfg.extra_bypass_dst = v.split_whitespace().map(|s| s.to_string()).collect();
    }
    if let Some(v) = kv.get("TPROXY_LISTEN") {
        if !v.is_empty() {
            cfg.tproxy_listen = v.clone();
        }
    }
    if let Some(v) = kv.get("TPROXY_PORT") {
        if let Ok(n) = v.parse::<i32>() {
            if n > 0 {
                cfg.tproxy_port = n;
            }
        }
    }
    if let Some(v) = kv.get("DNS_ENABLED") {
        cfg.dns_enabled = v == "1" || v.eq_ignore_ascii_case("true");
    }
    if let Some(v) = kv.get("DNS_LISTEN") {
        if !v.is_empty() {
            cfg.dns_listen = v.clone();
        }
    }
    if let Some(v) = kv.get("DNS_PORT") {
        if let Ok(n) = v.parse::<i32>() {
            if n > 0 {
                cfg.dns_port = n;
            }
        }
    }
    if let Some(v) = kv.get("FWMARK") {
        if !v.is_empty() {
            cfg.fwmark = v.clone();
        }
    }
    if let Some(v) = kv.get("OUTBOUND_MARK") {
        let parsed = if let Some(hex_part) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
            u32::from_str_radix(hex_part, 16).ok()
        } else {
            v.parse::<u32>().ok()
        };
        if let Some(n) = parsed {
            if n > 0 {
                cfg.outbound_mark = n;
            }
        }
    }
    if let Some(v) = kv.get("ROUTE_TABLE") {
        if let Ok(n) = v.parse::<i32>() {
            if n > 0 {
                cfg.route_table = n;
            }
        }
    }
    if let Some(v) = kv.get("ROUTE_PREF") {
        if let Ok(n) = v.parse::<i32>() {
            if n > 0 {
                cfg.route_pref = n;
            }
        }
    }
    if let Some(v) = kv.get("DISABLE_HWNAT") {
        cfg.disable_hwnat = v == "1" || v.eq_ignore_ascii_case("true");
    }
    if let Some(v) = kv.get("BLOCK_IPV6") {
        cfg.block_ipv6 = Some(v == "1" || v.eq_ignore_ascii_case("true"));
    }
    if let Some(v) = kv.get("MEM_PROFILE") {
        if !v.is_empty() {
            cfg.mem_profile = normalize_router_mem_profile(v);
        }
    }
    if let Some(v) = kv.get("SERVER_GOMEMLIMIT") {
        cfg.server_gomemlimit = v.trim().to_string();
    }
    if let Some(v) = kv.get("CORE_GOMEMLIMIT") {
        cfg.core_gomemlimit = v.trim().to_string();
    }
    if let Some(v) = kv.get("GO_GC") {
        if let Ok(n) = v.parse::<i32>() {
            if (20..=200).contains(&n) {
                cfg.go_gc = n;
            }
        }
    }
    if cfg.bypass_start_ip.is_empty() && cfg.bypass_end_ip.is_empty() {
        if kv.contains_key("BYPASS_START_IP") && !kv.contains_key("BYPASS_SRC_CIDRS") {
            cfg.bypass_src_cidrs.clear();
        }
    } else if let Ok(cidrs) =
        ipv4_range_to_cidrs(&cfg.bypass_start_ip, &cfg.bypass_end_ip, &cfg.lan_subnet)
    {
        cfg.bypass_src_cidrs = cidrs;
    }
    Ok(cfg)
}

pub fn format_tproxy_conf_file_with_options(
    cfg: &RouterTProxyConfig,
    disable_ipv6: bool,
    built_in_tailscale: bool,
) -> String {
    let btoi = |v: bool| if v { "1" } else { "0" };
    let go_gc_str = if (20..=200).contains(&cfg.go_gc) {
        cfg.go_gc.to_string()
    } else {
        String::new()
    };
    format!(
        "# Managed by PrismRay Router TPROXY (safe key=value format)\n\
ENABLED={}\n\
MODE=\"{}\"\n\
LAN_IFACE=\"{}\"\n\
LAN_SUBNET=\"{}\"\n\
BYPASS_START_IP=\"{}\"\n\
BYPASS_END_IP=\"{}\"\n\
BYPASS_SRC_CIDRS=\"{}\"\n\
EXTRA_BYPASS_SRC=\"{}\"\n\
EXTRA_BYPASS_DST=\"{}\"\n\
TPROXY_LISTEN=\"{}\"\n\
TPROXY_PORT={}\n\
DNS_ENABLED={}\n\
DNS_LISTEN=\"{}\"\n\
DNS_PORT={}\n\
FWMARK=\"{}\"\n\
OUTBOUND_MARK=\"0x{:x}\"\n\
ROUTE_TABLE={}\n\
ROUTE_PREF={}\n\
DISABLE_HWNAT={}\n\
BLOCK_IPV6={}\n\
BUILTIN_TAILSCALE={}\n\
MEM_PROFILE=\"{}\"\n\
SERVER_GOMEMLIMIT=\"{}\"\n\
CORE_GOMEMLIMIT=\"{}\"\n\
GO_GC=\"{}\"\n",
        btoi(cfg.enabled),
        normalize_router_transparent_mode(&cfg.mode),
        cfg.lan_iface,
        cfg.lan_subnet,
        cfg.bypass_start_ip,
        cfg.bypass_end_ip,
        cfg.bypass_src_cidrs.join(" "),
        cfg.extra_bypass_src.join(" "),
        cfg.extra_bypass_dst.join(" "),
        cfg.tproxy_listen,
        cfg.tproxy_port,
        btoi(cfg.dns_enabled),
        cfg.dns_listen,
        cfg.dns_port,
        cfg.fwmark,
        cfg.outbound_mark,
        cfg.route_table,
        cfg.route_pref,
        btoi(cfg.disable_hwnat),
        btoi(cfg.effective_block_ipv6(disable_ipv6)),
        btoi(built_in_tailscale),
        normalize_router_mem_profile(&cfg.mem_profile),
        cfg.server_gomemlimit.trim(),
        cfg.core_gomemlimit.trim(),
        go_gc_str,
    )
}

fn desktop_tproxy_tools_available() -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    which_exists("nft") && which_exists("ip")
}

fn which_exists(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(bin);
        if executable_file(&cand.to_string_lossy()) {
            return true;
        }
    }
    false
}

fn router_tun_device_exists() -> bool {
    Path::new("/dev/net/tun").exists()
}

fn coalesce_disjoint_ipv4_cidrs(raw: &[String]) -> Vec<String> {
    let mut prefixes: Vec<Ipv4Net> = raw
        .iter()
        .filter_map(|s| s.trim().parse::<Ipv4Net>().ok())
        .map(|p| p.trunc())
        .collect();
    prefixes.sort_by(|a, b| {
        a.prefix_len()
            .cmp(&b.prefix_len())
            .then_with(|| a.addr().cmp(&b.addr()))
    });
    let mut kept: Vec<Ipv4Net> = Vec::new();
    for cand in prefixes {
        let covered = kept
            .iter()
            .any(|prev| prev.contains(&cand.network()) && prev.contains(&cand.broadcast()));
        if !covered {
            kept.push(cand);
        }
    }
    kept.into_iter().map(|p| p.to_string()).collect()
}

pub fn build_desktop_tproxy_nft_ruleset_with_options(
    cfg: &RouterTProxyConfig,
    built_in_tailscale: bool,
    block_ipv6: bool,
) -> Result<String, String> {
    let fwmark = cfg.fwmark.trim();
    if !is_valid_fwmark(fwmark) {
        return Err(format!("invalid fwmark: {:?}", cfg.fwmark));
    }
    if cfg.outbound_mark == 0 || cfg.outbound_mark > 0x7fff_ffff {
        return Err(format!("invalid outbound_mark: {}", cfg.outbound_mark));
    }
    if cfg.mode == "tproxy" && !(1..=65535).contains(&cfg.tproxy_port) {
        return Err(format!("invalid tproxy_port: {}", cfg.tproxy_port));
    }
    if cfg.dns_enabled && cfg.lan_relay_enabled && !(1..=65535).contains(&cfg.dns_port) {
        return Err(format!("invalid dns_port: {}", cfg.dns_port));
    }
    let lan_iface = cfg.lan_iface.trim();
    if cfg.lan_relay_enabled
        && !lan_iface.is_empty()
        && (!is_valid_interface_name(lan_iface)
            || is_disallowed_outbound_interface(lan_iface)
            || lan_iface.to_ascii_lowercase().starts_with("prismray"))
    {
        return Err(format!("invalid lan_iface: {:?}", cfg.lan_iface));
    }
    let lan_subnet_canon = if cfg.lan_relay_enabled && !cfg.lan_subnet.trim().is_empty() {
        let parsed: Ipv4Net = cfg
            .lan_subnet
            .trim()
            .parse()
            .map_err(|_| format!("invalid lan_subnet: {:?}", cfg.lan_subnet))?;
        parsed.trunc().to_string()
    } else {
        String::new()
    };

    let out_mark_hex = format!("0x{:x}", cfg.outbound_mark);
    let mut private_cidrs: Vec<String> = vec!["0.0.0.0/8".into(), "10.0.0.0/8".into()];
    if !built_in_tailscale {
        private_cidrs.push("100.64.0.0/10".into());
    }
    private_cidrs.extend([
        "127.0.0.0/8".into(),
        "169.254.0.0/16".into(),
        "172.16.0.0/12".into(),
        "192.168.0.0/16".into(),
        "224.0.0.0/4".into(),
        "240.0.0.0/4".into(),
        "255.255.255.255/32".into(),
    ]);
    let mut pre_dns_bypass_v4 = Vec::new();
    if !built_in_tailscale {
        for sub in detect_system_tailscale().advertised_subnets {
            pre_dns_bypass_v4.push(sub.clone());
            private_cidrs.push(sub);
        }
    }
    let zt = detect_system_zerotier();
    if zt.detected {
        for sub in zt.subnets {
            pre_dns_bypass_v4.push(sub.clone());
            private_cidrs.push(sub);
        }
    }
    private_cidrs.extend(cfg.extra_bypass_dst.iter().cloned());
    pre_dns_bypass_v4 = coalesce_disjoint_ipv4_cidrs(&pre_dns_bypass_v4);
    private_cidrs = coalesce_disjoint_ipv4_cidrs(&private_cidrs);

    let mut b = String::new();
    b.push_str(&format!("table inet {DESKTOP_TPROXY_TABLE_NAME} {{\n"));
    b.push_str("  chain output {\n");
    b.push_str("    type route hook output priority mangle; policy accept;\n");
    b.push_str(&format!("    meta mark {out_mark_hex} return\n"));
    b.push_str("    meta mark & 0xff0000 == 0x80000 return\n");
    if block_ipv6 {
        b.push_str(
            "    meta nfproto ipv6 ip6 daddr 2000::/3 reject with icmpv6 admin-prohibited\n",
        );
    }
    b.push_str("    fib daddr type local return\n");
    b.push_str("    ip daddr 127.0.0.0/8 return\n");
    if !built_in_tailscale {
        b.push_str("    ip daddr 100.100.100.100 return\n");
    }
    if !pre_dns_bypass_v4.is_empty() {
        b.push_str(&format!(
            "    ip daddr {{ {} }} return\n",
            pre_dns_bypass_v4.join(", ")
        ));
    }
    if cfg.dns_enabled {
        b.push_str(&format!(
            "    meta nfproto ipv4 meta l4proto {{ tcp, udp }} th dport 53 meta mark set {fwmark} return\n"
        ));
    }
    b.push_str(&format!(
        "    ip daddr {{ {} }} return\n",
        private_cidrs.join(", ")
    ));
    b.push_str("    udp dport { 67, 68, 9993, 41641 } return\n");
    b.push_str("    udp sport { 67, 68, 9993, 41641 } return\n");
    b.push_str(&format!(
        "    meta nfproto ipv4 meta l4proto {{ tcp, udp }} meta mark set {fwmark}\n"
    ));
    b.push_str("  }\n");

    if cfg.mode == "tproxy" || cfg.lan_relay_enabled {
        b.push_str("  chain prerouting {\n");
        b.push_str("    type filter hook prerouting priority mangle; policy accept;\n");
        if cfg.mode == "tproxy" {
            b.push_str(&format!(
                "    iifname \"lo\" meta mark {fwmark} meta l4proto tcp tproxy ip to 127.0.0.1:{} accept\n",
                cfg.tproxy_port
            ));
            b.push_str(&format!(
                "    iifname \"lo\" meta mark {fwmark} meta l4proto udp tproxy ip to 127.0.0.1:{} accept\n",
                cfg.tproxy_port
            ));
        }
        if cfg.lan_relay_enabled && !lan_iface.is_empty() {
            b.push_str(&format!(
                "    iifname \"{lan_iface}\" jump lan_prerouting\n"
            ));
        }
        b.push_str("  }\n");
    }

    if cfg.lan_relay_enabled && !lan_iface.is_empty() {
        b.push_str("  chain lan_prerouting {\n");
        let mut all_src = cfg.bypass_src_cidrs.clone();
        all_src.extend(cfg.extra_bypass_src.iter().cloned());
        all_src = coalesce_disjoint_ipv4_cidrs(&all_src);
        if !all_src.is_empty() {
            b.push_str(&format!(
                "    ip saddr {{ {} }} return\n",
                all_src.join(", ")
            ));
        }
        b.push_str(&format!("    meta mark {out_mark_hex} return\n"));
        b.push_str("    fib daddr type local return\n");
        if cfg.dns_enabled {
            if cfg.mode == "tproxy" {
                b.push_str(&format!(
                    "    meta nfproto ipv4 meta l4proto tcp th dport 53 tproxy ip to 127.0.0.1:{} meta mark set {fwmark} accept\n",
                    cfg.tproxy_port
                ));
                b.push_str(&format!(
                    "    meta nfproto ipv4 meta l4proto udp th dport 53 tproxy ip to 127.0.0.1:{} meta mark set {fwmark} accept\n",
                    cfg.tproxy_port
                ));
            } else {
                b.push_str(&format!(
                    "    meta nfproto ipv4 meta l4proto {{ tcp, udp }} th dport 53 meta mark set {fwmark} return\n"
                ));
            }
        }
        b.push_str(&format!(
            "    ip daddr {{ {} }} return\n",
            private_cidrs.join(", ")
        ));
        b.push_str("    udp dport { 67, 68, 9993, 41641 } return\n");
        b.push_str("    udp sport { 67, 68, 9993, 41641 } return\n");
        if cfg.mode == "tproxy" {
            b.push_str(&format!(
                "    meta nfproto ipv4 meta l4proto tcp socket transparent 1 meta mark set {fwmark} accept\n"
            ));
            b.push_str(&format!(
                "    meta nfproto ipv4 meta l4proto tcp tproxy ip to 127.0.0.1:{} meta mark set {fwmark} accept\n",
                cfg.tproxy_port
            ));
            b.push_str(&format!(
                "    meta nfproto ipv4 meta l4proto udp tproxy ip to 127.0.0.1:{} meta mark set {fwmark} accept\n",
                cfg.tproxy_port
            ));
        } else {
            b.push_str(&format!(
                "    meta nfproto ipv4 meta l4proto {{ tcp, udp }} meta mark set {fwmark}\n"
            ));
        }
        b.push_str("  }\n");

        if cfg.dns_enabled && cfg.dns_port > 0 {
            b.push_str("  chain input {\n");
            b.push_str("    type filter hook input priority filter; policy accept;\n");
            b.push_str(&format!(
                "    iifname != {{ \"lo\", \"{lan_iface}\" }} meta l4proto {{ tcp, udp }} th dport {} drop\n",
                cfg.dns_port
            ));
            b.push_str("  }\n");
            b.push_str("  chain prerouting_dns_nat {\n");
            b.push_str("    type nat hook prerouting priority dstnat; policy accept;\n");
            if !all_src.is_empty() {
                b.push_str(&format!(
                    "    iifname \"{lan_iface}\" ip saddr {{ {} }} return\n",
                    all_src.join(", ")
                ));
            }
            b.push_str(&format!(
                "    iifname \"{lan_iface}\" fib daddr type local meta l4proto {{ tcp, udp }} th dport 53 redirect to :{}\n",
                cfg.dns_port
            ));
            b.push_str("  }\n");
        }

        b.push_str("  chain forward {\n");
        b.push_str("    type filter hook forward priority filter; policy accept;\n");
        if block_ipv6 {
            b.push_str(&format!(
                "    iifname \"{lan_iface}\" meta nfproto ipv6 ip6 daddr 2000::/3 reject with icmpv6 admin-prohibited\n"
            ));
        }
        b.push_str("    tcp flags syn tcp option maxseg size set rt mtu\n");
        b.push_str("    ct state established,related accept\n");
        b.push_str(&format!("    iifname \"{lan_iface}\" accept\n"));
        if cfg.mode != "tproxy" {
            b.push_str("    iifname \"prismray0\" accept\n");
            b.push_str("    oifname \"prismray0\" accept\n");
        }
        b.push_str("  }\n");

        if !lan_subnet_canon.is_empty() {
            b.push_str("  chain postrouting {\n");
            b.push_str("    type nat hook postrouting priority srcnat; policy accept;\n");
            b.push_str(&format!(
                "    oifname != {{ \"lo\", \"prismray0\" }} ip saddr {lan_subnet_canon} ip daddr != {lan_subnet_canon} masquerade\n"
            ));
            b.push_str("  }\n");
        }
    }
    b.push_str("}\n");
    Ok(b)
}

fn resolve_trusted_tproxy_tools() -> Result<(String, String, String), String> {
    let nft_bin =
        tun::find_admin_tool("nft").ok_or_else(|| "nft 未在受信任系统路径中找到".to_string())?;
    let ip_bin =
        tun::find_admin_tool("ip").ok_or_else(|| "ip 未在受信任系统路径中找到".to_string())?;
    let sysctl_bin = tun::find_admin_tool("sysctl").unwrap_or_else(|| "/sbin/sysctl".into());
    Ok((nft_bin, ip_bin, sysctl_bin))
}

fn build_desktop_tproxy_up_script(
    cfg: &RouterTProxyConfig,
    built_in_tailscale: bool,
    block_ipv6: bool,
) -> Result<String, String> {
    if !(10..=65000).contains(&cfg.route_table) || matches!(cfg.route_table, 253..=255) {
        return Err(format!("invalid route_table: {}", cfg.route_table));
    }
    if !(100..=32760).contains(&cfg.route_pref) {
        return Err(format!("invalid route_pref: {}", cfg.route_pref));
    }
    let nft_rules =
        build_desktop_tproxy_nft_ruleset_with_options(cfg, built_in_tailscale, block_ipv6)?;
    let (nft_bin, ip_bin, sysctl_bin) = resolve_trusted_tproxy_tools()?;
    let fwmark = cfg.fwmark.trim();
    let lan_iface = cfg.lan_iface.trim();

    let mut b = String::new();
    b.push_str("#!/bin/sh\nset -eu\n");
    b.push_str(&format!(
        "\"{nft_bin}\" delete table inet {DESKTOP_TPROXY_TABLE_NAME} 2>/dev/null || true\n"
    ));
    b.push_str(&format!(
        "while \"{ip_bin}\" rule del fwmark {fwmark} lookup {} 2>/dev/null; do :; done\n",
        cfg.route_table
    ));
    b.push_str(&format!(
        "\"{ip_bin}\" route flush table {} 2>/dev/null || true\n",
        cfg.route_table
    ));
    if cfg.mode == "tproxy" {
        b.push_str(&format!(
            "\"{ip_bin}\" route replace local 0.0.0.0/0 dev lo table {}\n",
            cfg.route_table
        ));
    } else {
        b.push_str(&format!(
            "\"{ip_bin}\" link set dev prismray0 up 2>/dev/null || true\n"
        ));
        b.push_str(&format!(
            "\"{sysctl_bin}\" -w net.ipv4.conf.prismray0.rp_filter=0 >/dev/null 2>&1 || true\n"
        ));
        b.push_str(&format!(
            "\"{ip_bin}\" route replace default dev prismray0 table {}\n",
            cfg.route_table
        ));
    }
    if cfg.lan_relay_enabled {
        b.push_str(&format!(
            "if [ ! -f \"{DESKTOP_IP_FORWARD_BACKUP_STATE}\" ] && [ -r /proc/sys/net/ipv4/ip_forward ]; then /bin/cat /proc/sys/net/ipv4/ip_forward > \"{DESKTOP_IP_FORWARD_BACKUP_STATE}\" 2>/dev/null || true; fi\n"
        ));
        b.push_str(&format!(
            "\"{sysctl_bin}\" -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true\n"
        ));
        b.push_str(&format!(
            "\"{sysctl_bin}\" -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true\n"
        ));
        b.push_str(&format!(
            "\"{sysctl_bin}\" -w net.ipv4.conf.all.send_redirects=0 >/dev/null 2>&1 || true\n"
        ));
        if !lan_iface.is_empty() {
            b.push_str(&format!(
                "\"{sysctl_bin}\" -w net.ipv4.conf.{lan_iface}.rp_filter=0 >/dev/null 2>&1 || true\n"
            ));
            b.push_str(&format!(
                "\"{sysctl_bin}\" -w net.ipv4.conf.{lan_iface}.send_redirects=0 >/dev/null 2>&1 || true\n"
            ));
        }
    }
    b.push_str(&format!(
        "\"{ip_bin}\" rule add fwmark {fwmark} lookup {} pref {}\n",
        cfg.route_table, cfg.route_pref
    ));
    b.push_str(&format!("\"{nft_bin}\" -f - <<'PRISMRAY_NFT_EOF'\n"));
    b.push_str(&nft_rules);
    b.push_str("PRISMRAY_NFT_EOF\n");
    Ok(b)
}

fn build_desktop_tproxy_down_script(fwmark_in: &str, table_in: i32) -> String {
    let fwmark = if is_valid_fwmark(fwmark_in) {
        fwmark_in.trim()
    } else {
        "0x2178"
    };
    let table = if (10..=65000).contains(&table_in) {
        table_in
    } else {
        2179
    };
    let nft_bin = tun::find_admin_tool("nft").unwrap_or_else(|| "/usr/sbin/nft".into());
    let ip_bin = tun::find_admin_tool("ip").unwrap_or_else(|| "/usr/sbin/ip".into());
    let sysctl_bin = tun::find_admin_tool("sysctl").unwrap_or_else(|| "/sbin/sysctl".into());
    format!(
        "#!/bin/sh\nset -eu\n\
\"{nft_bin}\" delete table inet {DESKTOP_TPROXY_TABLE_NAME} 2>/dev/null || true\n\
while \"{ip_bin}\" rule del fwmark {fwmark} lookup {table} 2>/dev/null; do :; done\n\
\"{ip_bin}\" route flush table {table} 2>/dev/null || true\n\
if [ -f \"{DESKTOP_IP_FORWARD_BACKUP_STATE}\" ]; then prev_fwd=\"$(/bin/cat \"{DESKTOP_IP_FORWARD_BACKUP_STATE}\" 2>/dev/null || echo 0)\"; /bin/rm -f \"{DESKTOP_IP_FORWARD_BACKUP_STATE}\"; [ \"$prev_fwd\" = \"0\" ] && \"{sysctl_bin}\" -w net.ipv4.ip_forward=0 >/dev/null 2>&1 || true; fi\n"
    )
}

struct TmpScriptGuard(PathBuf);
impl Drop for TmpScriptGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn run_desktop_tproxy_privileged(
    script_dir: &Path,
    script: &str,
    sudo_pass: Option<&Zeroizing<Vec<u8>>>,
) -> Result<String, String> {
    if script_dir.as_os_str().is_empty() {
        return Err(
            "refusing to execute privileged tproxy script without private runtime_dir".into(),
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let my_uid = unsafe { libc::geteuid() };
        let parent_meta = std::fs::symlink_metadata(script_dir)
            .map_err(|e| format!("invalid tproxy script_dir: {e}"))?;
        if parent_meta.file_type().is_symlink()
            || !parent_meta.is_dir()
            || parent_meta.uid() != my_uid
        {
            return Err(
                "tproxy script_dir must be a non-symlink directory owned by current user".into(),
            );
        }
    }
    let base_dir = script_dir.join("tproxy");
    crate::fileutil::ensure_private_dir(&base_dir).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let my_uid = unsafe { libc::geteuid() };
        let base_meta = std::fs::symlink_metadata(&base_dir)
            .map_err(|e| format!("invalid tproxy subdir: {e}"))?;
        if base_meta.file_type().is_symlink() || !base_meta.is_dir() || base_meta.uid() != my_uid {
            return Err(
                "tproxy subdir must be a non-symlink directory owned by current user".into(),
            );
        }
    }
    let tmp_path = base_dir.join(format!(
        "prismray-tproxy-{}.sh",
        crate::orchestrator::random_hex_secret(8)
    ));
    write_private(&tmp_path, script.as_bytes()).map_err(|e| e.to_string())?;
    let _cleanup = TmpScriptGuard(tmp_path.clone());

    let is_root = {
        #[cfg(unix)]
        {
            unsafe { libc::geteuid() == 0 }
        }
        #[cfg(not(unix))]
        {
            false
        }
    };

    let res = if is_root {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg(&tmp_path).kill_on_drop(true);
        tokio::time::timeout(Duration::from_secs(25), cmd.output()).await
    } else if let Some(pass) = sudo_pass.filter(|p| !p.is_empty()) {
        let sudo_bin = crate::tun::find_admin_tool("sudo")
            .ok_or_else(|| "sudo 未在受信任系统路径中找到".to_string())?;
        let mut buf = Zeroizing::new(Vec::with_capacity(pass.len() + 1));
        buf.extend_from_slice(pass);
        buf.push(b'\n');
        let mut child = Command::new(&sudo_bin)
            .args(["-S", "-k", "-p", "", "/bin/sh"])
            .arg(&tmp_path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| e.to_string())?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(&buf).await;
            let _ = stdin.shutdown().await;
        }
        tokio::time::timeout(Duration::from_secs(25), child.wait_with_output()).await
    } else if let Some(pkexec_bin) = crate::tun::find_admin_tool("pkexec") {
        let mut cmd = Command::new(&pkexec_bin);
        cmd.arg("/bin/sh").arg(&tmp_path).kill_on_drop(true);
        tokio::time::timeout(Duration::from_secs(25), cmd.output()).await
    } else {
        return Err(
            "需要管理员权限挂载 nftables 透明代理规则：请先在安全设置中缓存 sudo 密码或使用桌面 pkexec 授权"
                .into(),
        );
    };
    drop(_cleanup);
    match res {
        Ok(Ok(out)) => {
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            if out.status.success() {
                Ok(combined)
            } else {
                Err(if combined.trim().is_empty() {
                    format!("exit status {}", out.status)
                } else {
                    combined.trim().to_string()
                })
            }
        }
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("nftables command timed out".into()),
    }
}

fn linux_tcp_port_listening(port: i32) -> bool {
    if !(1..=65535).contains(&port) {
        return false;
    }
    let hex_suffix = format!(":{port:04X}");
    for proc_file in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(raw) = std::fs::read_to_string(proc_file) {
            for line in raw.lines().skip(1) {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if fields.len() >= 4 && fields[3] == "0A" && fields[1].ends_with(&hex_suffix) {
                    return true;
                }
            }
        }
    }
    false
}

fn linux_ip_rule_present(fwmark: &str, table: i32) -> bool {
    let Ok(out) = std::process::Command::new("ip")
        .args(["rule", "list"])
        .output()
    else {
        return false;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let pat = format!(
        r"(?i)fwmark\s+{}(?:[ /]|$).*lookup\s+{}(?:\s|$)",
        regex::escape(fwmark),
        table
    );
    Regex::new(&pat).map(|r| r.is_match(&text)).unwrap_or(false)
}

fn linux_ip_forward_enabled() -> bool {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
        .map(|s| s.trim() == "1")
        .unwrap_or(false)
}

fn linux_interface_exists(name: &str) -> bool {
    probe_host_interfaces().iter().any(|i| i.name == name)
}

fn detect_first_linux_lan_interface() -> (String, String) {
    for iface in probe_host_interfaces() {
        if !iface.up || iface.loopback {
            continue;
        }
        if is_disallowed_outbound_interface(&iface.name)
            || iface.name.to_ascii_lowercase().starts_with("prismray")
        {
            continue;
        }
        for net in &iface.prefixes {
            if let ipnet::IpNet::V4(v4net) = net {
                let ip = v4net.addr();
                if !ip.is_loopback()
                    && !ip.is_link_local()
                    && v4net.prefix_len() > 0
                    && v4net.prefix_len() < 32
                {
                    return (iface.name.clone(), v4net.trunc().to_string());
                }
            }
        }
    }
    (String::new(), String::new())
}

fn detect_subnet_for_interface(iface_name: &str) -> String {
    for iface in probe_host_interfaces() {
        if iface.name != iface_name.trim() {
            continue;
        }
        for net in &iface.prefixes {
            if let ipnet::IpNet::V4(v4net) = net {
                let ip = v4net.addr();
                if !ip.is_loopback()
                    && !ip.is_link_local()
                    && v4net.prefix_len() > 0
                    && v4net.prefix_len() < 32
                {
                    return v4net.trunc().to_string();
                }
            }
        }
    }
    String::new()
}

pub async fn exec_router_tproxy(script_path: &Path, action: &str) -> Result<String, String> {
    let out = tokio::time::timeout(
        Duration::from_secs(20),
        Command::new("/bin/sh")
            .arg(script_path)
            .arg(action)
            .output(),
    )
    .await
    .map_err(|_| "tproxy.sh timed out".to_string())?
    .map_err(|e| e.to_string())?;
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() {
        Ok(combined)
    } else {
        Err(if combined.trim().is_empty() {
            format!("exit status {}", out.status)
        } else {
            combined.trim().to_string()
        })
    }
}

impl ApiServer {
    pub fn router_tproxy_paths(&self) -> (PathBuf, PathBuf) {
        let mut candidates = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            let resolved = std::fs::canonicalize(&exe).unwrap_or(exe);
            if let Some(dir) = resolved.parent() {
                candidates.push(dir.to_path_buf());
            }
        }
        candidates.push(PathBuf::from("/opt/prismray"));
        for dir in candidates {
            let sc = dir.join("tproxy.sh");
            if executable_file(&sc.to_string_lossy()) {
                return (sc, dir.join("tproxy.conf"));
            }
        }
        (
            PathBuf::from("/opt/prismray/tproxy.sh"),
            PathBuf::from("/opt/prismray/tproxy.conf"),
        )
    }

    pub fn is_linux_desktop_tproxy_mode(&self) -> bool {
        if !cfg!(target_os = "linux") || self.mode() == MODE_ANDROID {
            return false;
        }
        if is_openwrt_host() {
            return false;
        }
        desktop_tproxy_tools_available()
    }

    pub fn router_tproxy_capability(&self) -> FeatureCapability {
        if self.is_linux_desktop_tproxy_mode() {
            return FeatureCapability {
                supported: true,
                reason: String::new(),
            };
        }
        if self.mode() != MODE_WEB {
            return FeatureCapability {
                supported: false,
                reason:
                    "透明代理 (TPROXY) 仅在 Linux 桌面（需 nft + ip）或 OpenWrt 路由器模式下可用"
                        .into(),
            };
        }
        let (script_path, _) = self.router_tproxy_paths();
        if !executable_file(&script_path.to_string_lossy()) {
            return FeatureCapability {
                supported: false,
                reason: "未检测到路由器 TPROXY 管理脚本 (/opt/prismray/tproxy.sh)".into(),
            };
        }
        if !is_openwrt_host() {
            return FeatureCapability {
                supported: false,
                reason: "当前主机不是 OpenWrt 路由器环境".into(),
            };
        }
        FeatureCapability {
            supported: true,
            reason: String::new(),
        }
    }

    pub fn is_openwrt_router_mode(&self) -> bool {
        if self.is_linux_desktop_tproxy_mode() {
            return false;
        }
        self.router_tproxy_capability().supported
    }

    pub fn apply_router_mem_tuning(&self, cfg: &RouterTProxyConfig) -> ResolvedRouterMemTuning {
        let tuned = resolve_router_mem_tuning(cfg);
        self.ensure_orchestrator()
            .set_core_memory_tuning(&tuned.core_gomemlimit, tuned.go_gc);
        tuned
    }

    pub fn hydrate_router_transparent_config(&self) {
        if !self.is_openwrt_router_mode() {
            return;
        }
        let (_, conf_path) = self.router_tproxy_paths();
        let Ok(cfg) = parse_tproxy_conf_file(&conf_path) else {
            return;
        };
        self.apply_router_mem_tuning(&cfg);
        if cfg.enabled && cfg.dns_enabled {
            let mut g = self.cfg_mu.write().unwrap();
            if g.config.sing_box.dns_listen.trim() == "127.0.0.1" {
                g.config.sing_box.dns_listen = "0.0.0.0".into();
            }
        }
    }

    pub fn load_desktop_tproxy_config(&self) -> RouterTProxyConfig {
        let rs = self.runtime_state();
        let mut cfg = self
            .store
            .get_setting::<RouterTProxyConfig>(DESKTOP_TPROXY_SETTING_KEY)
            .ok()
            .flatten()
            .unwrap_or_else(|| default_desktop_tproxy_config(&rs.tun_stack));
        cfg.mode = normalize_router_transparent_mode(&cfg.mode);
        if cfg.tproxy_listen.is_empty() {
            cfg.tproxy_listen = "127.0.0.1".into();
        }
        if !(1..=65535).contains(&cfg.tproxy_port) {
            cfg.tproxy_port = 12345;
        }
        if cfg.dns_listen.is_empty() {
            cfg.dns_listen = "0.0.0.0".into();
        }
        if !(1..=65535).contains(&cfg.dns_port) {
            cfg.dns_port = 1053;
        }
        if !is_valid_fwmark(&cfg.fwmark) {
            cfg.fwmark = "0x2178".into();
        }
        if cfg.outbound_mark == 0 || cfg.outbound_mark > 0x7fff_ffff {
            cfg.outbound_mark = 255;
        }
        if !(1..=65000).contains(&cfg.route_table) {
            cfg.route_table = 2179;
        }
        if !(100..=32760).contains(&cfg.route_pref) {
            cfg.route_pref = 5255;
        }
        if rs.tun_enabled
            && !self.desktop_tproxy_mounted.load(Ordering::SeqCst)
            && !cfg.lan_relay_enabled
        {
            cfg.enabled = true;
            cfg.mode = format!("tun-{}", normalize_desktop_tun_stack(&rs.tun_stack));
        } else if self.desktop_tproxy_mounted.load(Ordering::SeqCst) {
            cfg.enabled = true;
        }
        cfg
    }

    pub fn clear_transparent_singbox_fields(&self) {
        let mut g = self.cfg_mu.write().unwrap();
        g.config.sing_box.tproxy_listen.clear();
        g.config.sing_box.tproxy_port = 0;
        g.config.sing_box.router_tun_stack.clear();
        g.config.sing_box.dns_listen.clear();
        g.config.sing_box.dns_port = 0;
        g.config.sing_box.default_mark = 0;
    }

    pub fn hydrate_desktop_transparent_config(&self) {
        if !self.is_linux_desktop_tproxy_mode() {
            return;
        }
        let cfg = self.load_desktop_tproxy_config();
        if !cfg.enabled {
            return;
        }
        let want_policy_tproxy = cfg.mode == "tproxy";
        let want_policy_tun = cfg.mode != "tproxy" && cfg.lan_relay_enabled;
        {
            let mut g = self.cfg_mu.write().unwrap();
            if want_policy_tproxy {
                g.config.sing_box.tproxy_listen = cfg.tproxy_listen.clone();
                g.config.sing_box.tproxy_port = cfg.tproxy_port as u16;
                g.config.sing_box.router_tun_stack.clear();
                g.config.sing_box.default_mark = cfg.outbound_mark;
            } else if want_policy_tun {
                g.config.sing_box.tproxy_listen.clear();
                g.config.sing_box.tproxy_port = 0;
                g.config.sing_box.router_tun_stack =
                    normalize_desktop_tun_stack(router_tun_stack_for_mode(&cfg.mode)).into();
                g.config.sing_box.default_mark = cfg.outbound_mark;
            } else {
                g.config.sing_box.tproxy_listen.clear();
                g.config.sing_box.tproxy_port = 0;
                g.config.sing_box.router_tun_stack.clear();
                g.config.sing_box.default_mark = 0;
            }
            if cfg.lan_relay_enabled && cfg.dns_enabled && cfg.dns_port > 0 {
                g.config.sing_box.dns_listen = "0.0.0.0".into();
                g.config.sing_box.dns_port = cfg.dns_port as u16;
            } else {
                g.config.sing_box.dns_listen.clear();
                g.config.sing_box.dns_port = 0;
            }
        }
        if want_policy_tproxy || want_policy_tun {
            self.set_tun_enabled_state(false);
        } else {
            let stk = normalize_desktop_tun_stack(router_tun_stack_for_mode(&cfg.mode));
            self.set_tun_stack_state(stk);
        }
    }

    fn router_transparent_runtime_flags(&self) -> (bool, bool) {
        let disable_ipv6 = self
            .routing_profile()
            .map(|p| !p.ipv6_enabled())
            .unwrap_or(true);
        let built_in_ts = self
            .tailscale_config(false)
            .map(|c| c.enabled)
            .unwrap_or(false);
        (disable_ipv6, built_in_ts)
    }

    fn desktop_transparent_runtime_flags(&self, cfg: &RouterTProxyConfig) -> (bool, bool) {
        let (disable_ipv6, built_in_ts) = self.router_transparent_runtime_flags();
        (built_in_ts, cfg.effective_block_ipv6(disable_ipv6))
    }

    pub async fn stop_desktop_tproxy_if_active(&self) {
        if !self.is_linux_desktop_tproxy_mode() {
            return;
        }
        let cfg = self.load_desktop_tproxy_config();
        if !self.desktop_tproxy_mounted.load(Ordering::SeqCst)
            && !linux_ip_rule_present(&cfg.fwmark, cfg.route_table)
        {
            return;
        }
        let script = build_desktop_tproxy_down_script(&cfg.fwmark, cfg.route_table);
        let sudo = self.effective_sudo_password();
        let rt_dir = self.runtime_dir();
        let res = tokio::time::timeout(
            Duration::from_secs(8),
            run_desktop_tproxy_privileged(&rt_dir, &script, sudo.as_ref()),
        )
        .await;
        if matches!(res, Ok(Ok(_))) || !linux_ip_rule_present(&cfg.fwmark, cfg.route_table) {
            self.desktop_tproxy_mounted.store(false, Ordering::SeqCst);
        }
    }

    pub async fn sync_desktop_tproxy_after_start(&self) {
        if !self.is_linux_desktop_tproxy_mode() {
            return;
        }
        let cfg = self.load_desktop_tproxy_config();
        if !(cfg.enabled && (cfg.mode == "tproxy" || cfg.lan_relay_enabled)) {
            return;
        }
        if cfg.mode == "tproxy" {
            if !linux_tcp_port_listening(cfg.tproxy_port) {
                return;
            }
        } else if !linux_interface_exists("prismray0") {
            return;
        }
        let (built_in_ts, block_v6) = self.desktop_transparent_runtime_flags(&cfg);
        let script = match build_desktop_tproxy_up_script(&cfg, built_in_ts, block_v6) {
            Ok(s) => s,
            Err(e) => {
                self.ensure_orchestrator().append_log(
                    "tproxy",
                    "error",
                    &format!("桌面透明代理规则校验失败，已拒绝挂载：{e}"),
                );
                self.desktop_tproxy_mounted.store(false, Ordering::SeqCst);
                return;
            }
        };
        let sudo = self.effective_sudo_password();
        let rt_dir = self.runtime_dir();
        match run_desktop_tproxy_privileged(&rt_dir, &script, sudo.as_ref()).await {
            Ok(_) => {
                self.desktop_tproxy_mounted.store(true, Ordering::SeqCst);
                if cfg.lan_relay_enabled {
                    self.ensure_orchestrator().append_log(
                        "tproxy",
                        "info",
                        &format!(
                            "桌面透明代理 + 局域网旁路由中转已激活（模式={}，LAN={}/{}）",
                            cfg.mode, cfg.lan_iface, cfg.lan_subnet
                        ),
                    );
                } else {
                    self.ensure_orchestrator().append_log(
                        "tproxy",
                        "info",
                        &format!(
                            "桌面 TPROXY 透明代理已激活（nftables inet {DESKTOP_TPROXY_TABLE_NAME}，端口 {}）",
                            cfg.tproxy_port
                        ),
                    );
                }
            }
            Err(e) => {
                self.ensure_orchestrator().append_log(
                    "tproxy",
                    "warn",
                    &format!("桌面 nftables 透明代理挂载失败: {e}"),
                );
                self.desktop_tproxy_mounted.store(false, Ordering::SeqCst);
            }
        }
    }

    pub async fn sync_router_tproxy_after_start(&self) {
        if self.is_linux_desktop_tproxy_mode() {
            self.sync_desktop_tproxy_after_start().await;
            return;
        }
        if !self.router_tproxy_capability().supported {
            return;
        }
        let (script_path, conf_path) = self.router_tproxy_paths();
        let Ok(cfg) = parse_tproxy_conf_file(&conf_path) else {
            return;
        };
        if !cfg.enabled {
            return;
        }
        match exec_router_tproxy(&script_path, "start").await {
            Ok(_) => {
                self.router_tproxy_mounted.store(true, Ordering::SeqCst);
                let note = if !cfg.bypass_start_ip.is_empty() && !cfg.bypass_end_ip.is_empty() {
                    format!("绕过 {}–{}", cfg.bypass_start_ip, cfg.bypass_end_ip)
                } else {
                    "全段代理".into()
                };
                self.ensure_orchestrator().append_log(
                    "tproxy",
                    "info",
                    &format!("TPROXY 透明代理已激活（端口 {}，{note}）", cfg.tproxy_port),
                );
            }
            Err(e) => {
                self.ensure_orchestrator().append_log(
                    "tproxy",
                    "warn",
                    &format!("TPROXY 透明代理规则自动挂载失败: {e}"),
                );
            }
        }
    }

    pub async fn resync_transparent_firewall_on_routing_change(&self) {
        if self.shutting_down() {
            return;
        }
        if self.is_linux_desktop_tproxy_mode() {
            self.sync_desktop_tproxy_after_start().await;
            return;
        }
        if !self.router_tproxy_capability().supported {
            return;
        }
        let (script_path, conf_path) = self.router_tproxy_paths();
        let Ok(cfg) = parse_tproxy_conf_file(&conf_path) else {
            return;
        };
        if !cfg.enabled {
            return;
        }
        let (disable_ipv6, built_in_ts) = self.router_transparent_runtime_flags();
        let content = format_tproxy_conf_file_with_options(&cfg, disable_ipv6, built_in_ts);
        if write_private(&conf_path, content.as_bytes()).is_ok() {
            let _ = exec_router_tproxy(&script_path, "start").await;
        }
    }

    pub async fn stop_router_tproxy_if_active(&self) {
        if self.is_linux_desktop_tproxy_mode() {
            self.stop_desktop_tproxy_if_active().await;
            return;
        }
        if !self.router_tproxy_capability().supported {
            return;
        }
        let (script_path, _) = self.router_tproxy_paths();
        let state_file = script_path
            .parent()
            .unwrap_or_else(|| Path::new("/opt/prismray"))
            .join("data")
            .join("tproxy.state");
        if !self.router_tproxy_mounted.load(Ordering::SeqCst)
            && !state_file.exists()
            && !Path::new("/tmp/dnsmasq.d/99-prismray-dns.conf").exists()
        {
            return;
        }
        if exec_router_tproxy(&script_path, "stop").await.is_ok() {
            self.router_tproxy_mounted.store(false, Ordering::SeqCst);
        }
    }

    fn query_desktop_tproxy_status(&self) -> RouterTProxyStatus {
        let cfg = self.load_desktop_tproxy_config();
        let sb_path = self.singbox_binary();
        let mut has_gvisor = true;
        if executable_file(sb_path.trim()) {
            let meta = detect_core_meta(sb_path.trim());
            if meta.tags_known {
                has_gvisor = meta.has_gvisor;
            }
        }
        let is_root = {
            #[cfg(unix)]
            {
                unsafe { libc::geteuid() == 0 }
            }
            #[cfg(not(unix))]
            {
                false
            }
        };
        let priv_ready = is_root || tun::check_privilege(&sb_path).ready_without_password;
        let sb_listening = linux_tcp_port_listening(cfg.tproxy_port);
        let tun_ready = linux_interface_exists("prismray0");
        let ip_rule_ok = linux_ip_rule_present(&cfg.fwmark, cfg.route_table);
        let ip_fwd = linux_ip_forward_enabled();
        let (_, block_v6) = self.desktop_transparent_runtime_flags(&cfg);

        let active;
        let mut lan_relay_active = false;
        let mut dns_listening = false;
        let mut fakeip_disabled = false;
        let mut rules_cnt = 0i32;
        if cfg.mode == "tproxy" {
            active = sb_listening && ip_rule_ok;
            if active {
                rules_cnt = (10
                    + cfg.extra_bypass_dst.len()
                    + cfg.bypass_src_cidrs.len()
                    + cfg.extra_bypass_src.len()) as i32;
                lan_relay_active = cfg.lan_relay_enabled && ip_fwd;
                fakeip_disabled = true;
            }
            if cfg.lan_relay_enabled && cfg.dns_enabled && cfg.dns_port > 0 {
                dns_listening = linux_tcp_port_listening(cfg.dns_port);
            }
            self.desktop_tproxy_mounted
                .store(ip_rule_ok, Ordering::SeqCst);
        } else if cfg.lan_relay_enabled {
            active = tun_ready && ip_rule_ok;
            if active {
                rules_cnt = (12
                    + cfg.extra_bypass_dst.len()
                    + cfg.bypass_src_cidrs.len()
                    + cfg.extra_bypass_src.len()) as i32;
                lan_relay_active = ip_fwd;
                fakeip_disabled = true;
            }
            if cfg.dns_enabled && cfg.dns_port > 0 {
                dns_listening = linux_tcp_port_listening(cfg.dns_port);
            }
            self.desktop_tproxy_mounted
                .store(ip_rule_ok, Ordering::SeqCst);
        } else {
            active = self.runtime_state().tun_enabled && tun_ready;
        }
        RouterTProxyStatus {
            supported: true,
            backend_type: "linux-desktop".into(),
            privilege_ready: priv_ready,
            mode: cfg.mode.clone(),
            active,
            lan_relay_active,
            ip_forward_enabled: ip_fwd,
            block_ipv6_active: active
                && block_v6
                && (cfg.mode == "tproxy" || cfg.lan_relay_enabled),
            iptables_rules: rules_cnt,
            ip_rule_present: ip_rule_ok,
            singbox_listening: sb_listening,
            tun_ready,
            has_gvisor,
            has_tun_device: router_tun_device_exists(),
            dns_listening,
            fakeip_disabled,
            ..Default::default()
        }
    }

    pub async fn query_router_tproxy_status(&self) -> RouterTProxyStatus {
        if self.is_linux_desktop_tproxy_mode() {
            return self.query_desktop_tproxy_status();
        }
        let cap = self.router_tproxy_capability();
        if !cap.supported {
            return RouterTProxyStatus {
                supported: false,
                unsupported_reason: cap.reason,
                ..Default::default()
            };
        }
        let (script_path, conf_path) = self.router_tproxy_paths();
        let mut has_gvisor = true;
        let sb_path = self.singbox_binary();
        if executable_file(sb_path.trim()) {
            let meta = detect_core_meta(sb_path.trim());
            if meta.tags_known {
                has_gvisor = meta.has_gvisor;
            }
        }
        let has_tun_dev = router_tun_device_exists();
        let mut st = RouterTProxyStatus {
            supported: true,
            backend_type: "openwrt".into(),
            privilege_ready: true,
            fakeip_disabled: true,
            has_gvisor,
            has_tun_device: has_tun_dev,
            ..Default::default()
        };
        match exec_router_tproxy(&script_path, "status").await {
            Ok(out) => {
                let raw = out.trim();
                let slice = raw.rfind('{').map(|i| &raw[i..]).unwrap_or(raw);
                match serde_json::from_str::<RouterTProxyStatus>(slice) {
                    Ok(parsed) => st = parsed,
                    Err(e) => st.last_error = format!("failed to parse tproxy.sh status: {e}"),
                }
            }
            Err(e) => {
                st.last_error = e;
                return st;
            }
        }
        st.supported = true;
        st.backend_type = "openwrt".into();
        st.privilege_ready = true;
        st.fakeip_disabled = true;
        st.has_gvisor = has_gvisor;
        st.has_tun_device = has_tun_dev;
        if let Ok(cfg) = parse_tproxy_conf_file(&conf_path) {
            let tuned = resolve_router_mem_tuning(&cfg);
            st.mem_total_mb = tuned.mem_total_mb;
            st.effective_mem_profile = tuned.profile;
            st.effective_server_gomemlimit = tuned.server_gomemlimit;
            st.effective_core_gomemlimit = tuned.core_gomemlimit;
            st.effective_go_gc = tuned.go_gc;
        }
        st
    }

    fn validate_router_tproxy_config(&self, cfg: &mut RouterTProxyConfig) -> Result<(), String> {
        cfg.mode = normalize_router_transparent_mode(&cfg.mode);
        if !matches!(
            cfg.mode.as_str(),
            "tproxy" | "tun-system" | "tun-gvisor" | "tun-mixed"
        ) {
            return Err(format!(
                "不支持的透明代理模式：{:?}（可选 tproxy / tun-system / tun-gvisor / tun-mixed）",
                cfg.mode
            ));
        }
        if cfg.mode != "tproxy" && cfg.enabled {
            if !router_tun_device_exists() {
                return Err(
                    "未检测到 /dev/net/tun 设备（缺少 kmod-tun 内核模块），请先安装 kmod-tun 或切换为 TPROXY 模式"
                        .into(),
                );
            }
            if cfg.mode == "tun-gvisor" || cfg.mode == "tun-mixed" {
                let sb_path = self.singbox_binary();
                if executable_file(sb_path.trim()) {
                    let meta = detect_core_meta(sb_path.trim());
                    if meta.tags_known && !meta.has_gvisor {
                        return Err(format!(
                            "当前 sing-box 核心未编入 with_gvisor，无法启用 {}；请切换为 TPROXY 或 TUN (system) 模式",
                            cfg.mode
                        ));
                    }
                }
            }
        }
        cfg.lan_iface = cfg.lan_iface.trim().to_string();
        if cfg.lan_iface.is_empty() {
            cfg.lan_iface = "br-lan".into();
        }
        if !is_valid_interface_name(&cfg.lan_iface)
            || is_disallowed_outbound_interface(&cfg.lan_iface)
        {
            return Err(format!("无效的 LAN 接口名称：{:?}", cfg.lan_iface));
        }
        cfg.lan_subnet = cfg.lan_subnet.trim().to_string();
        if cfg.lan_subnet.is_empty() {
            cfg.lan_subnet = "192.168.8.0/24".into();
        }
        let pfx: Ipv4Net = cfg
            .lan_subnet
            .parse()
            .map_err(|_| format!("无效的 LAN 网段 IPv4 CIDR：{:?}", cfg.lan_subnet))?;
        cfg.lan_subnet = pfx.trunc().to_string();
        cfg.bypass_start_ip = cfg.bypass_start_ip.trim().to_string();
        cfg.bypass_end_ip = cfg.bypass_end_ip.trim().to_string();
        cfg.bypass_src_cidrs =
            ipv4_range_to_cidrs(&cfg.bypass_start_ip, &cfg.bypass_end_ip, &cfg.lan_subnet)?;
        cfg.extra_bypass_src = normalize_ipv4_cidr_list(&cfg.extra_bypass_src, "额外绕过源地址")?;
        cfg.extra_bypass_dst = normalize_ipv4_cidr_list(&cfg.extra_bypass_dst, "额外绕过目标网段")?;

        cfg.tproxy_listen = cfg
            .tproxy_listen
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        if cfg.tproxy_listen.is_empty() {
            cfg.tproxy_listen = "127.0.0.1".into();
        }
        if cfg.tproxy_listen.parse::<Ipv4Addr>().is_err() {
            return Err(format!(
                "无效的 TPROXY 监听 IPv4 地址：{:?}（建议使用 127.0.0.1）",
                cfg.tproxy_listen
            ));
        }
        if cfg.tproxy_port == 0 {
            cfg.tproxy_port = 12345;
        }
        if !(1..=65535).contains(&cfg.tproxy_port) {
            return Err("TPROXY 端口超出范围 (1-65535)".into());
        }
        cfg.dns_listen = cfg
            .dns_listen
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        if cfg.dns_listen.is_empty() {
            cfg.dns_listen = "0.0.0.0".into();
        }
        if cfg.dns_listen.parse::<Ipv4Addr>().is_err() {
            return Err(format!(
                "无效的 DNS 监听 IPv4 地址：{:?}（建议使用 0.0.0.0 或路由器 LAN IP）",
                cfg.dns_listen
            ));
        }
        cfg.mem_profile = normalize_router_mem_profile(&cfg.mem_profile);
        if !matches!(
            cfg.mem_profile.as_str(),
            "auto" | "low" | "balanced" | "performance" | "custom"
        ) {
            return Err(format!(
                "不支持的内存调优档位：{:?}（可选 auto / low / balanced / performance / custom）",
                cfg.mem_profile
            ));
        }
        cfg.server_gomemlimit = cfg.server_gomemlimit.trim().to_string();
        cfg.core_gomemlimit = cfg.core_gomemlimit.trim().to_string();
        if !cfg.server_gomemlimit.is_empty() {
            parse_go_mem_limit_bytes(&cfg.server_gomemlimit).map_err(|e| format!("控制面 {e}"))?;
        }
        if !cfg.core_gomemlimit.is_empty() {
            parse_go_mem_limit_bytes(&cfg.core_gomemlimit).map_err(|e| format!("核心 {e}"))?;
        }
        if cfg.go_gc != 0 && !(20..=200).contains(&cfg.go_gc) {
            return Err("GOGC 需为 0（自动）或 20–200 之间的整数".into());
        }
        if cfg.dns_port == 0 {
            cfg.dns_port = 1053;
        }
        if !(1..=65535).contains(&cfg.dns_port) {
            return Err("DNS 端口超出范围 (1-65535)".into());
        }
        if cfg.dns_port == 53 {
            return Err(
                "sing-box 独立 DNS 不能抢占 dnsmasq 的 53 端口，请使用如 1053 的独立端口".into(),
            );
        }
        if cfg.dns_enabled && cfg.dns_port == cfg.tproxy_port {
            return Err(format!(
                "TPROXY 端口 ({}) 不能与 DNS 端口相同",
                cfg.tproxy_port
            ));
        }
        cfg.fwmark = cfg.fwmark.trim().to_string();
        if cfg.fwmark.is_empty() {
            cfg.fwmark = "0x1".into();
        }
        if !is_valid_fwmark(&cfg.fwmark) {
            return Err(format!(
                "无效的 fwmark 十六进制值：{:?}（例如 0x1）",
                cfg.fwmark
            ));
        }
        let fw_val = u32::from_str_radix(cfg.fwmark.trim_start_matches("0x"), 16).unwrap_or(1);
        if cfg.outbound_mark == 0 {
            cfg.outbound_mark = 255;
        }
        if cfg.outbound_mark > 0x00ff_ffff {
            return Err("出站防回环标记 outbound_mark 超出安全范围".into());
        }
        if cfg.outbound_mark == fw_val {
            return Err(format!(
                "出站标记 (0x{:x}) 不能与 TPROXY 策略路由标记 ({}) 相同",
                cfg.outbound_mark, cfg.fwmark
            ));
        }
        if cfg.route_table == 0 {
            cfg.route_table = 100;
        }
        if !(1..=252).contains(&cfg.route_table) {
            return Err("策略路由表号必须在 1..252 之间（避开系统保留表）".into());
        }
        if cfg.route_pref == 0 {
            cfg.route_pref = 100;
        }
        if !(10..=32000).contains(&cfg.route_pref) {
            return Err("策略路由优先级必须在 10..32000 之间（避开 GL.iNet 表 16800）".into());
        }
        if let Some(mut test_cfg) = self.config_snapshot() {
            test_cfg.sing_box.tproxy_port = if cfg.mode == "tproxy" {
                cfg.tproxy_port as u16
            } else {
                0
            };
            test_cfg.sing_box.dns_port = if cfg.dns_enabled {
                cfg.dns_port as u16
            } else {
                0
            };
            self.validate_core_port_conflicts(&test_cfg)?;
        }
        if cfg.enabled {
            cfg.disable_hwnat = true;
        }
        Ok(())
    }

    fn validate_desktop_tproxy_config(&self, cfg: &mut RouterTProxyConfig) -> Result<(), String> {
        cfg.mode = normalize_router_transparent_mode(&cfg.mode);
        if !matches!(
            cfg.mode.as_str(),
            "tproxy" | "tun-system" | "tun-gvisor" | "tun-mixed"
        ) {
            return Err("透明代理模式仅支持 tproxy、tun-system、tun-gvisor 或 tun-mixed".into());
        }
        if cfg.mode != "tproxy" {
            if !router_tun_device_exists() {
                return Err("当前内核未就绪 /dev/net/tun 设备，无法启用 TUN 模式".into());
            }
            if cfg.mode == "tun-gvisor" || cfg.mode == "tun-mixed" {
                let sb_path = self.singbox_binary();
                if executable_file(sb_path.trim()) {
                    let meta = detect_core_meta(sb_path.trim());
                    if meta.tags_known && !meta.has_gvisor {
                        return Err(
                            "当前 sing-box 核心未编入 gVisor 协议栈，请切换为 TPROXY 或 TUN (system)"
                                .into(),
                        );
                    }
                }
            }
        }
        cfg.tproxy_listen = cfg.tproxy_listen.trim().to_string();
        if cfg.tproxy_listen.is_empty() {
            cfg.tproxy_listen = "127.0.0.1".into();
        }
        if cfg.tproxy_listen != "127.0.0.1" {
            return Err("桌面端本机 TPROXY 仅允许监听 127.0.0.1".into());
        }
        if cfg.tproxy_port == 0 {
            cfg.tproxy_port = 12345;
        }
        if !(1024..=65535).contains(&cfg.tproxy_port) {
            return Err("TPROXY 端口必须在 1024–65535 之间".into());
        }
        if let Some(live) = self.config_snapshot() {
            if cfg.tproxy_port == live.server.port as i32
                || cfg.tproxy_port == live.sing_box.mixed_port as i32
                || cfg.tproxy_port == live.sing_box.clash_api_port as i32
            {
                return Err(format!(
                    "TPROXY 端口 {} 与控制面/Mixed/Clash API 端口冲突",
                    cfg.tproxy_port
                ));
            }
        }
        for lis in self.store.list_listeners() {
            if lis.enabled && lis.port == cfg.tproxy_port {
                return Err(format!(
                    "TPROXY 端口 {} 与已启用监听端口 {:?} 冲突",
                    cfg.tproxy_port, lis.name
                ));
            }
        }
        cfg.extra_bypass_dst =
            normalize_ipv4_cidr_list(&cfg.extra_bypass_dst, "自定义绕过目标网段")?;

        if cfg.lan_relay_enabled {
            cfg.lan_iface = cfg.lan_iface.trim().to_string();
            cfg.lan_subnet = cfg.lan_subnet.trim().to_string();
            if cfg.lan_iface.is_empty() {
                let (auto_iface, auto_sub) = detect_first_linux_lan_interface();
                cfg.lan_iface = auto_iface;
                if cfg.lan_subnet.is_empty() {
                    cfg.lan_subnet = auto_sub;
                }
            }
            if cfg.lan_iface.is_empty() {
                return Err(
                    "启用局域网透明中转需要指定 LAN 网卡名称（例如 eth0 / enp3s0 / br0）".into(),
                );
            }
            if !is_valid_interface_name(&cfg.lan_iface)
                || is_disallowed_outbound_interface(&cfg.lan_iface)
                || cfg.lan_iface.to_ascii_lowercase().starts_with("prismray")
            {
                return Err(format!("无效的 LAN 网卡名称：{:?}", cfg.lan_iface));
            }
            if cfg.lan_subnet.is_empty() {
                cfg.lan_subnet = detect_subnet_for_interface(&cfg.lan_iface);
            }
            if cfg.lan_subnet.is_empty() {
                return Err(
                    "启用局域网透明中转需要指定有效的 LAN 网段 CIDR（例如 192.168.1.0/24）".into(),
                );
            }
            let pfx: Ipv4Net = cfg
                .lan_subnet
                .parse()
                .map_err(|_| format!("无效的 LAN 网段 IPv4 CIDR：{:?}", cfg.lan_subnet))?;
            cfg.lan_subnet = pfx.trunc().to_string();
            cfg.bypass_start_ip = cfg.bypass_start_ip.trim().to_string();
            cfg.bypass_end_ip = cfg.bypass_end_ip.trim().to_string();
            cfg.bypass_src_cidrs =
                ipv4_range_to_cidrs(&cfg.bypass_start_ip, &cfg.bypass_end_ip, &cfg.lan_subnet)?;
            cfg.extra_bypass_src =
                normalize_ipv4_cidr_list(&cfg.extra_bypass_src, "自定义绕过源地址")?;
            cfg.dns_listen = "0.0.0.0".into();
            if cfg.dns_enabled {
                if cfg.dns_port == 0 {
                    cfg.dns_port = 1053;
                }
                if !(1024..=65535).contains(&cfg.dns_port) {
                    return Err(
                        "LAN 透明中转 DNS 监听端口必须在 1024–65535 之间（默认 1053，避免与 systemd-resolved 53 冲突）"
                            .into(),
                    );
                }
                if cfg.dns_port == cfg.tproxy_port {
                    return Err(format!(
                        "LAN DNS 端口 ({}) 不能与 TPROXY 端口相同",
                        cfg.dns_port
                    ));
                }
                if let Some(live) = self.config_snapshot() {
                    if cfg.dns_port == live.server.port as i32
                        || cfg.dns_port == live.sing_box.mixed_port as i32
                        || cfg.dns_port == live.sing_box.clash_api_port as i32
                    {
                        return Err(format!(
                            "LAN DNS 端口 {} 与控制面/Mixed/Clash API 端口冲突",
                            cfg.dns_port
                        ));
                    }
                }
                for lis in self.store.list_listeners() {
                    if lis.enabled && lis.port == cfg.dns_port {
                        return Err(format!(
                            "LAN DNS 端口 {} 与已启用监听端口 {:?} 冲突",
                            cfg.dns_port, lis.name
                        ));
                    }
                }
            }
        } else {
            cfg.extra_bypass_src.clear();
            cfg.bypass_src_cidrs.clear();
        }

        cfg.fwmark = cfg.fwmark.trim().to_ascii_lowercase();
        if cfg.fwmark.is_empty() {
            cfg.fwmark = "0x2178".into();
        }
        if !is_valid_fwmark(&cfg.fwmark) {
            return Err(format!("无效的 fwmark 十六进制值：{:?}", cfg.fwmark));
        }
        let fw_val = u32::from_str_radix(cfg.fwmark.trim_start_matches("0x"), 16).unwrap_or(0x2178);
        if cfg.outbound_mark == 0 {
            cfg.outbound_mark = 255;
        }
        if cfg.outbound_mark > 0x7fff_ffff {
            return Err(format!("无效的出站防环路标记：{}", cfg.outbound_mark));
        }
        if cfg.outbound_mark == fw_val {
            return Err(format!(
                "出站防环路标记 (0x{:x}) 不能与策略路由标记 ({}) 相同",
                cfg.outbound_mark, cfg.fwmark
            ));
        }
        if cfg.route_table == 0 {
            cfg.route_table = 2179;
        }
        if !(10..=65000).contains(&cfg.route_table) || matches!(cfg.route_table, 253..=255) {
            return Err("策略路由表号必须在 10–65000 之间且不能与系统保留表冲突".into());
        }
        if cfg.route_pref == 0 {
            cfg.route_pref = 5255;
        }
        if !(100..=32760).contains(&cfg.route_pref) {
            return Err("策略路由优先级必须在 100–32760 之间".into());
        }
        Ok(())
    }

    // Called under op_mu, after restoring the previous transparent settings.
    // A failed preparation already left the old core intact, rolled it back,
    // or detached its routes. A failed mount still has a provisional core.
    async fn rollback_transparent_runtime(
        &self,
        previous: &OrchestratorStatus,
        candidate_applied: bool,
    ) {
        let orch = self.ensure_orchestrator();
        if !candidate_applied {
            if previous.running && orch.status().running {
                self.sync_router_tproxy_after_start().await;
            }
            return;
        }
        if previous.running && !self.shutting_down() {
            match self
                .prepare_runtime(
                    &previous.active_node_id,
                    &previous.active_group_id,
                    previous.tun_enabled,
                )
                .await
            {
                Ok(_) => {
                    // The original preferences (including a deferred TUN
                    // preference) were never overwritten by the candidate.
                    self.sync_router_tproxy_after_start().await;
                    return;
                }
                Err(_) => tracing::warn!("failed to restore previous transparent runtime"),
            }
        }
        if orch.status().running {
            let _ = self.stop_core_and_cleanup_routes(true).await;
        }
    }

    async fn apply_router_tproxy_config(
        &self,
        next: RouterTProxyConfig,
    ) -> Result<(RouterTProxyConfig, RouterTProxyStatus), ApiError> {
        let _op = self.op_mu.lock().await;
        self.apply_router_tproxy_config_locked(next).await
    }

    async fn apply_router_tproxy_config_locked(
        &self,
        mut next: RouterTProxyConfig,
    ) -> Result<(RouterTProxyConfig, RouterTProxyStatus), ApiError> {
        self.validate_router_tproxy_config(&mut next)
            .map_err(ApiError::bad_request)?;
        let (script_path, conf_path) = self.router_tproxy_paths();
        self.check_runtime_available()?;

        let prev_conf_raw = std::fs::read(&conf_path).ok();
        let prev_tproxy_conf = parse_tproxy_conf_file(&conf_path).ok();
        let settings_path = self.settings_path();
        let prev_settings_raw = settings_path.as_ref().and_then(|p| std::fs::read(p).ok());
        let prev_cfg = self.config_snapshot();
        let orch = self.ensure_orchestrator();
        let prev_tuning = orch.core_memory_tuning();

        let rollback_all = || {
            orch.set_core_memory_tuning(&prev_tuning.0, prev_tuning.1);
            match &prev_conf_raw {
                Some(raw) => {
                    let _ = write_private(&conf_path, raw);
                }
                None => {
                    let _ = std::fs::remove_file(&conf_path);
                }
            }
            if let Some(ref pc) = prev_cfg {
                {
                    let mut g = self.cfg_mu.write().unwrap();
                    g.config.sing_box.tproxy_listen = pc.sing_box.tproxy_listen.clone();
                    g.config.sing_box.tproxy_port = pc.sing_box.tproxy_port;
                    g.config.sing_box.router_tun_stack = pc.sing_box.router_tun_stack.clone();
                    g.config.sing_box.dns_listen = pc.sing_box.dns_listen.clone();
                    g.config.sing_box.dns_port = pc.sing_box.dns_port;
                    g.config.sing_box.default_mark = pc.sing_box.default_mark;
                }
                if let Some(ref sp) = settings_path {
                    if let Some(ref raw) = prev_settings_raw {
                        let _ = write_private(sp, raw);
                    } else {
                        let _ = pc.save(sp);
                    }
                }
            }
        };

        let (disable_ipv6, built_in_ts) = self.router_transparent_runtime_flags();
        let formatted = format_tproxy_conf_file_with_options(&next, disable_ipv6, built_in_ts);
        write_private(&conf_path, formatted.as_bytes())
            .map_err(|e| ApiError::internal(format!("写入 {} 失败: {e}", conf_path.display())))?;
        self.apply_router_mem_tuning(&next);

        let updated_cfg = {
            let mut g = self.cfg_mu.write().unwrap();
            if next.enabled {
                let tun_stack = router_tun_stack_for_mode(&next.mode);
                if !tun_stack.is_empty() {
                    g.config.sing_box.tproxy_listen.clear();
                    g.config.sing_box.tproxy_port = 0;
                    g.config.sing_box.router_tun_stack = tun_stack.into();
                } else {
                    g.config.sing_box.tproxy_listen = next.tproxy_listen.clone();
                    g.config.sing_box.tproxy_port = next.tproxy_port as u16;
                    g.config.sing_box.router_tun_stack.clear();
                }
                if next.dns_enabled {
                    let dns_bind = if next.dns_listen.is_empty() || next.dns_listen == "127.0.0.1" {
                        "0.0.0.0".to_string()
                    } else {
                        next.dns_listen.clone()
                    };
                    g.config.sing_box.dns_listen = dns_bind;
                    g.config.sing_box.dns_port = next.dns_port as u16;
                } else {
                    g.config.sing_box.dns_listen.clear();
                    g.config.sing_box.dns_port = 0;
                }
                g.config.sing_box.default_mark = next.outbound_mark;
            } else {
                g.config.sing_box.tproxy_listen.clear();
                g.config.sing_box.tproxy_port = 0;
                g.config.sing_box.router_tun_stack.clear();
                g.config.sing_box.dns_listen.clear();
                g.config.sing_box.dns_port = 0;
                g.config.sing_box.default_mark = 0;
            }
            g.config.clone()
        };
        if let Some(ref sp) = settings_path {
            if let Err(e) = updated_cfg.save(sp) {
                rollback_all();
                return Err(ApiError::internal(format!("保存 settings.json 失败: {e}")));
            }
        }

        let prev_mode = prev_cfg
            .as_ref()
            .filter(|c| !c.sing_box.router_tun_stack.trim().is_empty())
            .map(|c| {
                format!(
                    "tun-{}",
                    c.sing_box.router_tun_stack.trim().to_ascii_lowercase()
                )
            })
            .unwrap_or_else(|| "tproxy".into());
        let prev_fwmark_or_table_changed = prev_tproxy_conf.as_ref().is_some_and(|p| {
            !p.fwmark.eq_ignore_ascii_case(&next.fwmark) || p.route_table != next.route_table
        });
        if !next.enabled || prev_mode != next.mode || prev_fwmark_or_table_changed {
            let _ = exec_router_tproxy(&script_path, "stop").await;
            self.router_tproxy_mounted.store(false, Ordering::SeqCst);
        }

        let st = orch.status();
        let rs = self.runtime_state();
        let should_start =
            st.running || (next.enabled && self.store.count_nodes().unwrap_or(0) > 0);
        let pending = if should_start {
            match self
                .prepare_runtime(&rs.active_node_id, &rs.active_group_id, false)
                .await
            {
                Ok(runtime) => Some(runtime),
                Err(rec_err) => {
                    rollback_all();
                    self.rollback_transparent_runtime(&st, false).await;
                    return Err(ApiError::bad_gateway(format!(
                        "重载 sing-box 透明代理配置失败，已自动回滚：{}",
                        rec_err.message
                    )));
                }
            }
        } else {
            None
        };

        if next.enabled && pending.is_some() {
            if let Err(detail) = exec_router_tproxy(&script_path, "start").await {
                let _ = exec_router_tproxy(&script_path, "stop").await;
                self.router_tproxy_mounted.store(false, Ordering::SeqCst);
                rollback_all();
                self.rollback_transparent_runtime(&st, true).await;
                return Err(ApiError::bad_gateway(format!(
                    "挂载 TPROXY 规则失败，已回滚为直连（Fail-Open）：{detail}"
                )));
            }
            self.router_tproxy_mounted.store(true, Ordering::SeqCst);
        }

        if let Some(pending) = pending {
            self.commit_runtime(pending);
        }
        let _ = self.store.put_setting("app.settings", &updated_cfg);
        let status = self.query_router_tproxy_status().await;
        Ok((next, status))
    }

    async fn apply_desktop_transparent_config(
        &self,
        next: RouterTProxyConfig,
    ) -> Result<(RouterTProxyConfig, RouterTProxyStatus), ApiError> {
        let _op = self.op_mu.lock().await;
        self.apply_desktop_transparent_config_locked(next).await
    }

    async fn apply_desktop_transparent_config_locked(
        &self,
        mut next: RouterTProxyConfig,
    ) -> Result<(RouterTProxyConfig, RouterTProxyStatus), ApiError> {
        self.validate_desktop_tproxy_config(&mut next)
            .map_err(ApiError::bad_request)?;
        self.check_runtime_available()?;

        let prev_cfg = self.load_desktop_tproxy_config();
        let prev_setting = self
            .store
            .get_setting::<Value>(DESKTOP_TPROXY_SETTING_KEY)
            .map_err(|err| ApiError::internal(err.to_string()))?;
        let prev_app_cfg = self.config_snapshot();
        let prev_rs = self.runtime_state();

        let restore_settings = || {
            if let Some(raw) = &prev_setting {
                let _ = self.store.put_setting(DESKTOP_TPROXY_SETTING_KEY, raw);
            } else {
                let _ = self.store.delete_setting(DESKTOP_TPROXY_SETTING_KEY);
            }
            if let Some(ref pc) = prev_app_cfg {
                let mut g = self.cfg_mu.write().unwrap();
                g.config.sing_box.tproxy_listen = pc.sing_box.tproxy_listen.clone();
                g.config.sing_box.tproxy_port = pc.sing_box.tproxy_port;
                g.config.sing_box.router_tun_stack = pc.sing_box.router_tun_stack.clone();
                g.config.sing_box.dns_listen = pc.sing_box.dns_listen.clone();
                g.config.sing_box.dns_port = pc.sing_box.dns_port;
                g.config.sing_box.default_mark = pc.sing_box.default_mark;
            }
            self.set_tun_stack_state(&prev_rs.tun_stack);
        };

        let want_standard_tun = next.enabled && next.mode != "tproxy" && !next.lan_relay_enabled;
        let want_desktop_tproxy = next.enabled && next.mode == "tproxy";
        let want_policy_lan_tun = next.enabled && next.mode != "tproxy" && next.lan_relay_enabled;
        let needs_nftables = want_desktop_tproxy || want_policy_lan_tun;

        if needs_nftables {
            let mut sb_path = self.singbox_binary();
            if sb_path.trim().is_empty() {
                sb_path = self
                    .ensure_orchestrator()
                    .resolve_singbox_binary()
                    .unwrap_or_default();
            }
            let is_root = {
                #[cfg(unix)]
                {
                    unsafe { libc::geteuid() == 0 }
                }
                #[cfg(not(unix))]
                {
                    false
                }
            };
            if !is_root && !tun::check_privilege(&sb_path).ready_without_password {
                return Err(ApiError::new(
                    StatusCode::PRECONDITION_REQUIRED,
                    "启用 TPROXY 或局域网透明中转需要先为 sing-box 授予网络权限（cap_net_admin,cap_net_raw），请点击「一键授权」完成提权",
                ));
            }
        }

        self.store
            .put_setting(DESKTOP_TPROXY_SETTING_KEY, &next)
            .map_err(|e| ApiError::internal(format!("保存桌面透明代理配置失败: {e}")))?;

        if (!needs_nftables
            || prev_cfg.fwmark != next.fwmark
            || prev_cfg.route_table != next.route_table)
            && (self.desktop_tproxy_mounted.load(Ordering::SeqCst)
                || linux_ip_rule_present(&prev_cfg.fwmark, prev_cfg.route_table))
        {
            let down = build_desktop_tproxy_down_script(&prev_cfg.fwmark, prev_cfg.route_table);
            let sudo = self.effective_sudo_password();
            let rt_dir = self.runtime_dir();
            let _ = run_desktop_tproxy_privileged(&rt_dir, &down, sudo.as_ref()).await;
            self.desktop_tproxy_mounted.store(false, Ordering::SeqCst);
        }

        {
            let mut g = self.cfg_mu.write().unwrap();
            if want_desktop_tproxy {
                g.config.sing_box.tproxy_listen = next.tproxy_listen.clone();
                g.config.sing_box.tproxy_port = next.tproxy_port as u16;
                g.config.sing_box.router_tun_stack.clear();
                g.config.sing_box.default_mark = next.outbound_mark;
            } else if want_policy_lan_tun {
                g.config.sing_box.tproxy_listen.clear();
                g.config.sing_box.tproxy_port = 0;
                g.config.sing_box.router_tun_stack =
                    normalize_desktop_tun_stack(router_tun_stack_for_mode(&next.mode)).into();
                g.config.sing_box.default_mark = next.outbound_mark;
            } else {
                g.config.sing_box.tproxy_listen.clear();
                g.config.sing_box.tproxy_port = 0;
                g.config.sing_box.router_tun_stack.clear();
                g.config.sing_box.default_mark = 0;
            }
            if next.enabled && next.lan_relay_enabled && next.dns_enabled && next.dns_port > 0 {
                g.config.sing_box.dns_listen = "0.0.0.0".into();
                g.config.sing_box.dns_port = next.dns_port as u16;
            } else {
                g.config.sing_box.dns_listen.clear();
                g.config.sing_box.dns_port = 0;
            }
        }

        let next_stack = if next.enabled && next.mode != "tproxy" {
            let stk = normalize_desktop_tun_stack(router_tun_stack_for_mode(&next.mode));
            self.set_tun_stack_state(stk);
            Some(stk)
        } else {
            None
        };

        let orch = self.ensure_orchestrator();
        let st = orch.status();
        let should_reconcile =
            st.running || (next.enabled && self.store.count_nodes().unwrap_or(0) > 0);
        let pending = if should_reconcile {
            match self
                .prepare_runtime(
                    &prev_rs.active_node_id,
                    &prev_rs.active_group_id,
                    want_standard_tun,
                )
                .await
            {
                Ok(runtime) => Some(runtime),
                Err(rec_err) => {
                    restore_settings();
                    self.rollback_transparent_runtime(&st, false).await;
                    return Err(ApiError::bad_gateway(format!(
                        "切换桌面透明代理模式失败，已自动回滚：{}",
                        rec_err.message
                    )));
                }
            }
        } else {
            None
        };

        if needs_nftables && pending.is_some() {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
            let mut ready = false;
            while tokio::time::Instant::now() < deadline {
                if want_desktop_tproxy {
                    if linux_tcp_port_listening(next.tproxy_port) {
                        ready = true;
                        break;
                    }
                } else if linux_interface_exists("prismray0") {
                    ready = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            if !ready {
                restore_settings();
                self.rollback_transparent_runtime(&st, true).await;
                let target_desc = if want_policy_lan_tun {
                    "sing-box TUN 虚拟网卡 prismray0".to_string()
                } else {
                    format!("sing-box TPROXY 端口 {}", next.tproxy_port)
                };
                return Err(ApiError::bad_gateway(format!(
                    "{target_desc} 未就绪，已保持直连（Fail-Open）"
                )));
            }
            let (built_in_ts, block_v6) = self.desktop_transparent_runtime_flags(&next);
            let up_script = match build_desktop_tproxy_up_script(&next, built_in_ts, block_v6) {
                Ok(s) => s,
                Err(detail) => {
                    restore_settings();
                    self.rollback_transparent_runtime(&st, true).await;
                    return Err(ApiError::bad_request(format!(
                        "桌面透明代理规则校验失败，已自动回滚：{detail}"
                    )));
                }
            };
            let sudo = self.effective_sudo_password();
            let rt_dir = self.runtime_dir();
            if let Err(detail) =
                run_desktop_tproxy_privileged(&rt_dir, &up_script, sudo.as_ref()).await
            {
                let down = build_desktop_tproxy_down_script(&next.fwmark, next.route_table);
                let _ = run_desktop_tproxy_privileged(&rt_dir, &down, sudo.as_ref()).await;
                self.desktop_tproxy_mounted.store(false, Ordering::SeqCst);
                restore_settings();
                self.rollback_transparent_runtime(&st, true).await;
                return Err(ApiError::bad_gateway(format!(
                    "挂载桌面 nftables 透明代理规则失败，已自动回滚：{detail}"
                )));
            }
            self.desktop_tproxy_mounted.store(true, Ordering::SeqCst);
        }

        if let Some(pending) = pending {
            self.commit_runtime(pending);
        } else {
            self.persist_runtime_selection(
                &prev_rs.active_node_id,
                &prev_rs.active_group_id,
                want_standard_tun,
            );
        }
        if let Some(stk) = next_stack {
            let _ = self.store.put_setting("runtime.tun_stack", &stk);
        }
        let status = self.query_desktop_tproxy_status();
        Ok((next, status))
    }
}

pub async fn handle_get_router_tproxy(
    State(s): State<Arc<ApiServer>>,
) -> Result<Json<Value>, ApiError> {
    let cap = s.router_tproxy_capability();
    if !cap.supported {
        return Ok(Json(json!({
            "config": default_router_tproxy_config(),
            "status": RouterTProxyStatus {
                supported: false,
                unsupported_reason: cap.reason,
                ..Default::default()
            },
        })));
    }
    if s.is_linux_desktop_tproxy_mode() {
        return Ok(Json(json!({
            "config": s.load_desktop_tproxy_config(),
            "status": s.query_desktop_tproxy_status(),
        })));
    }
    let (_, conf_path) = s.router_tproxy_paths();
    let cfg = parse_tproxy_conf_file(&conf_path).map_err(ApiError::internal)?;
    let status = s.query_router_tproxy_status().await;
    Ok(Json(json!({
        "config": cfg,
        "status": status,
    })))
}

pub async fn handle_put_router_tproxy(
    State(s): State<Arc<ApiServer>>,
    Json(req): Json<RouterTProxyConfig>,
) -> Result<Json<Value>, ApiError> {
    let cap = s.router_tproxy_capability();
    if !cap.supported {
        return Err(ApiError::bad_request(cap.reason));
    }
    let (saved, status) = if s.is_linux_desktop_tproxy_mode() {
        s.apply_desktop_transparent_config(req).await?
    } else {
        s.apply_router_tproxy_config(req).await?
    };
    Ok(Json(json!({
        "config": saved,
        "status": status,
    })))
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct TProxyToggleReq {
    enabled: bool,
}

pub async fn handle_router_tproxy_toggle(
    State(s): State<Arc<ApiServer>>,
    Json(req): Json<TProxyToggleReq>,
) -> Result<Json<Value>, ApiError> {
    let cap = s.router_tproxy_capability();
    if !cap.supported {
        return Err(ApiError::bad_request(cap.reason));
    }
    let _op = s.op_mu.lock().await;
    if s.is_linux_desktop_tproxy_mode() {
        let mut cfg = s.load_desktop_tproxy_config();
        cfg.enabled = req.enabled;
        let (saved, status) = s.apply_desktop_transparent_config_locked(cfg).await?;
        return Ok(Json(json!({
            "config": saved,
            "status": status,
        })));
    }
    let (_, conf_path) = s.router_tproxy_paths();
    let mut cfg = parse_tproxy_conf_file(&conf_path).map_err(ApiError::internal)?;
    cfg.enabled = req.enabled;
    let (saved, status) = s.apply_router_tproxy_config_locked(cfg).await?;
    Ok(Json(json!({
        "config": saved,
        "status": status,
    })))
}

pub async fn handle_router_tproxy_reload(
    State(s): State<Arc<ApiServer>>,
) -> Result<Json<Value>, ApiError> {
    let cap = s.router_tproxy_capability();
    if !cap.supported {
        return Err(ApiError::bad_request(cap.reason));
    }
    if s.is_linux_desktop_tproxy_mode() {
        let cfg = s.load_desktop_tproxy_config();
        let (_, status) = s.apply_desktop_transparent_config(cfg).await?;
        return Ok(Json(json!({
            "reloaded": true,
            "status": status,
        })));
    }
    let (script_path, _) = s.router_tproxy_paths();
    {
        let _op = s.op_mu.lock().await;
        s.check_runtime_available()?;
        exec_router_tproxy(&script_path, "reload")
            .await
            .map_err(|d| ApiError::bad_gateway(format!("重载 TPROXY 规则失败：{d}")))?;
    }
    let status = s.query_router_tproxy_status().await;
    Ok(Json(json!({
        "reloaded": true,
        "status": status,
    })))
}

pub async fn handle_router_tproxy_hwnat(
    State(s): State<Arc<ApiServer>>,
    Json(req): Json<TProxyToggleReq>,
) -> Result<Json<Value>, ApiError> {
    let cap = s.router_tproxy_capability();
    if !cap.supported {
        return Err(ApiError::bad_request(cap.reason));
    }
    if s.is_linux_desktop_tproxy_mode() {
        return Err(ApiError::bad_request(
            "桌面端不支持路由器硬件加速 (mtkhnat) 控制",
        ));
    }
    let (script_path, conf_path) = s.router_tproxy_paths();
    let action = if req.enabled {
        "hwnat-restore"
    } else {
        "hwnat-off"
    };
    {
        let _op = s.op_mu.lock().await;
        if req.enabled {
            if let Ok(cfg) = parse_tproxy_conf_file(&conf_path) {
                if cfg.enabled {
                    return Err(ApiError::new(
                        StatusCode::CONFLICT,
                        "TPROXY 透明代理运行中禁止开启闭源 mtkhnat 硬件加速（会导致分流失效与断流），请先关闭 TPROXY",
                    ));
                }
            }
        }
        exec_router_tproxy(&script_path, action)
            .await
            .map_err(|d| ApiError::bad_gateway(format!("切换硬件加速失败：{d}")))?;
    }
    let status = s.query_router_tproxy_status().await;
    Ok(Json(json!({ "status": status })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_openwrt_tproxy_script_status_without_supported_field() {
        let raw = r#"{"mode":"tproxy","active":true,"block_ipv6_active":false,"iptables_rules":24,"ip_rule_present":true,"dnsmasq_active":true,"dns_nat_active":true,"hwnat_enabled":false,"hwnat_present":true,"backup_present":true,"singbox_listening":true,"tun_ready":false,"dns_listening":true}"#;
        let parsed: RouterTProxyStatus = serde_json::from_str(raw).expect("parse tproxy.sh status");
        assert!(!parsed.supported);
        assert_eq!(parsed.mode, "tproxy");
        assert!(parsed.active);
        assert_eq!(parsed.iptables_rules, 24);
        assert!(parsed.ip_rule_present);
        assert!(parsed.dnsmasq_active);
        assert!(parsed.dns_nat_active);
        assert!(parsed.hwnat_present);
        assert!(parsed.singbox_listening);
        assert!(parsed.dns_listening);
    }

    #[test]
    fn desktop_tproxy_ruleset_rejects_injected_iface_and_subnet() {
        let mut cfg = default_desktop_tproxy_config("mixed");
        cfg.mode = "tproxy".into();
        cfg.lan_relay_enabled = true;
        cfg.lan_iface = "eth0\"; reboot #".into();
        cfg.lan_subnet = "192.168.1.0/24".into();
        assert!(build_desktop_tproxy_nft_ruleset_with_options(&cfg, false, false).is_err());

        cfg.lan_iface = "eth0\nreboot".into();
        assert!(build_desktop_tproxy_nft_ruleset_with_options(&cfg, false, false).is_err());

        cfg.lan_iface = "eth0".into();
        cfg.lan_subnet = "192.168.1.0/24; drop table".into();
        assert!(build_desktop_tproxy_nft_ruleset_with_options(&cfg, false, false).is_err());

        cfg.lan_subnet = "192.168.1.0/24".into();
        let rules = build_desktop_tproxy_nft_ruleset_with_options(&cfg, false, false).unwrap();
        assert!(rules.contains("iifname \"eth0\" jump lan_prerouting"));
        assert!(rules.contains("ip saddr 192.168.1.0/24"));
    }
}

// Exercise the real apply/rollback pipeline without a system proxy, TUN,
// firewall privileges or an external network. Only the control API is mocked.
#[cfg(all(test, target_os = "linux"))]
mod fail_open_tests {
    use super::*;
    use crate::appconfig::AppConfig;
    use crate::config::{Node, Protocol};
    use crate::orchestrator::{Orchestrator, OrchestratorOptions};
    use crate::storage::Store;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::AtomicUsize;

    async fn fixture(dir: &Path) -> (Arc<ApiServer>, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = AppConfig::default();
        cfg.set_runtime_dir(dir.to_string_lossy());
        cfg.sing_box.clash_api_port = listener.local_addr().unwrap().port();
        let failures = Arc::new(AtomicUsize::new(0));
        let count = failures.clone();
        let app = axum::Router::new().route(
            "/proxies",
            axum::routing::get(move || {
                let count = count.clone();
                async move {
                    loop {
                        let n = count.load(Ordering::SeqCst);
                        match n {
                            0 => return (StatusCode::OK, "{}"),
                            usize::MAX => return std::future::pending().await,
                            _ => {}
                        }
                        if count
                            .compare_exchange(n, n - 1, Ordering::SeqCst, Ordering::SeqCst)
                            .is_ok()
                        {
                            return (StatusCode::SERVICE_UNAVAILABLE, "{}");
                        }
                    }
                }
            }),
        );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let bin = dir.join("test-core");
        std::fs::write(
            &bin,
            br#"#!/bin/sh
case "$1" in
  check) test ! -e reject-check ;;
  run) echo "$$" > child.pid; exec sleep 60 ;;
esac
"#,
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
        let store = Arc::new(Store::open(&dir.join("test.db")).unwrap());
        store
            .add_node(&Node {
                id: "test".into(),
                protocol: Protocol::Socks,
                address: "192.0.2.1".into(),
                port: 1080,
                ..Default::default()
            })
            .unwrap();
        let server = ApiServer::new(store, cfg);
        server.set_mode(MODE_ANDROID);
        let orch = Orchestrator::new(OrchestratorOptions {
            work_dir: dir.to_owned(),
            singbox_binary: bin.to_string_lossy().into_owned(),
            // One unsuccessful readiness request fails a launch.
            ready_timeout: Duration::from_nanos(1),
            ..Default::default()
        });
        assert_eq!(Path::new(&orch.resolve_singbox_binary().unwrap()), bin);
        *server.orch_mu.lock().unwrap() = Some(orch);
        (server, failures)
    }

    #[tokio::test]
    async fn fail_open_reload_only_detaches_after_failed_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let (s, failures) = fixture(dir.path()).await;
        let first = s.reconcile_runtime("test", "", false).await.unwrap();
        write_private(&dir.path().join("system-proxy.json"), b"[]").unwrap();
        s.cfg_mu.write().unwrap().config.sing_box.mixed_port += 1;
        let reject = dir.path().join("reject-check");
        std::fs::write(&reject, []).unwrap();
        assert!(s.reconcile_runtime("test", "", false).await.is_err());
        assert_eq!(
            s.ensure_orchestrator().status().singbox_pid,
            first.singbox_pid
        );
        assert!(s.proxy_manager().active());
        std::fs::remove_file(reject).unwrap();
        failures.store(1, Ordering::SeqCst);
        assert!(s.reconcile_runtime("test", "", false).await.is_err());
        assert!(s.ensure_orchestrator().status().running);
        assert!(s.proxy_manager().active());
        failures.store(2, Ordering::SeqCst);
        assert!(s.reconcile_runtime("test", "", false).await.is_err());
        assert_eq!(failures.load(Ordering::SeqCst), 0);
        assert!(!s.ensure_orchestrator().status().running);
        assert!(!s.proxy_manager().active());
        assert_eq!(s.reconciling.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn failed_mount_discards_provisional_selection_and_launch_preference() {
        let dir = tempfile::tempdir().unwrap();
        let (s, _) = fixture(dir.path()).await;
        for running in [false, true] {
            if running {
                s.reconcile_runtime("test", "", false).await.unwrap();
            }
            let previous = s.ensure_orchestrator().status();
            s.persist_runtime_selection("", "", true);
            s.persist_want_running(false);
            s.set_kill_switch_tripped("node-old", "test");
            s.cfg_mu.write().unwrap().config.sing_box.mixed_port += 1;
            let candidate = s.prepare_runtime("", "", false).await.unwrap();
            assert!(s.ensure_orchestrator().status().running);
            s.cfg_mu.write().unwrap().config.sing_box.mixed_port -= 1;
            s.rollback_transparent_runtime(&previous, true).await;
            drop(candidate);
            let after = s.ensure_orchestrator().status();
            assert_eq!(after.running, running);
            if running {
                assert_eq!(after.mixed_port, previous.mixed_port);
            } else {
                let status = s.build_status_payload().await;
                assert_eq!(status["active_node_id"], "");
                assert_eq!(status["active_group_id"], "");
            }
            let rs = s.runtime_state();
            assert!(!rs.want_running && rs.tun_enabled && rs.active_node_id.is_empty());
            assert_eq!(
                s.store.get_setting::<bool>("runtime.want_running").unwrap(),
                Some(false)
            );
            assert_eq!(
                s.store.get_setting::<bool>("runtime.tun_enabled").unwrap(),
                Some(true)
            );
            assert_eq!(
                s.store
                    .get_setting::<String>("runtime.active_node_id")
                    .unwrap()
                    .as_deref(),
                Some("")
            );
            assert!(s.kill_switch_snapshot().0);
            assert_eq!(s.reconciling.load(Ordering::SeqCst), 0);
        }
        s.shutdown().await;
    }

    #[tokio::test]
    async fn cancelled_tun_attach_reaps_unpublished_child_and_releases_counter() {
        use std::os::fd::AsRawFd;
        let dir = tempfile::tempdir().unwrap();
        let (s, failures) = fixture(dir.path()).await;
        failures.store(usize::MAX, Ordering::SeqCst);
        let fd = std::fs::File::open("/dev/null").unwrap();
        s.ensure_android_vpn()
            .start(crate::androidvpn::AndroidVpnConfig {
                protect_path: "test.sock".into(),
                ..Default::default()
            })
            .unwrap();
        let pid_file = dir.path().join("child.pid");
        let pid = {
            let attach = s.attach_android_native_tun(fd.as_raw_fd(), 1500);
            tokio::select! {
                result = attach => panic!("attach ended before cancellation: {result:?}"),
                pid = async {
                    loop {
                        if let Some(pid) = std::fs::read_to_string(&pid_file).ok().and_then(|p| p.trim().parse::<u32>().ok()) {
                            break pid;
                        }
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                } => pid,
            }
        };
        assert_eq!(s.reconciling.load(Ordering::SeqCst), 0);
        assert!(!s.active_android_native_tun().0);
        assert!(fd.metadata().is_ok());
        let child = PathBuf::from(format!("/proc/{pid}"));
        tokio::time::timeout(Duration::from_secs(5), async {
            while child.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
}
