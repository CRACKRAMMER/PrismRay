// SPDX-License-Identifier: MPL-2.0

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::Utc;
use ipnet::Ipv4Net;
use rand::RngCore;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use url::Url;

use crate::appconfig::AppConfig;
use crate::auth::{MODE_ANDROID, MODE_WEB};
use crate::fileutil::write_private;
use crate::installer::{download_singbox, download_xray};
use crate::ruleset::{runtime_goos, simulate, RoutingProfile, SimulationInput, SimulationResult};
use crate::singbox::compiler::InterfaceDirectSubnet;
use crate::singbox::outbounds::cronet_available;
use crate::singbox::system_mesh::probe_host_interfaces;
use crate::version::{APP_VERSION, USER_AGENT};

use super::capabilities::{detect_core_meta, detect_core_version_info, executable_file};
use super::ssrf::{
    is_blocked_ssrf_ip_with_policy, safe_http_client_with_policy,
    validate_fetch_target_url_with_options,
};
use super::tproxy::exec_router_tproxy;
use super::{ApiError, ApiServer};

const APP_REPOSITORY: &str = "CRACKRAMMER/PrismRay";
const GITHUB_API_BASE: &str = "https://api.github.com";

pub fn is_loopback_host(host: &str) -> bool {
    let h = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    matches!(h.as_str(), "127.0.0.1" | "localhost" | "::1")
}

pub fn is_valid_bind_host(host: &str) -> bool {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    if h.is_empty() {
        return false;
    }
    if is_loopback_host(h) || h == "0.0.0.0" || h == "::" {
        return true;
    }
    h.parse::<IpAddr>().is_ok()
}

pub fn is_disallowed_outbound_interface(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    low == "lo" || low.starts_with("prismray")
}

pub fn is_valid_interface_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 64 {
        return false;
    }
    name.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '@'))
}

fn is_virtual_interface_name(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    if low.is_empty() || low == "lo" {
        return true;
    }
    if (low.starts_with("lo") || low.starts_with("ap"))
        && low.len() >= 3
        && low.as_bytes()[2].is_ascii_digit()
    {
        return true;
    }
    [
        "prismray",
        "tailscale",
        "zt",
        "docker",
        "virbr",
        "veth",
        "br-",
        "bridge",
        "tun",
        "tap",
        "wg",
        "utun",
        "podman",
        "cni",
        "flannel",
        "kube",
        "dummy",
        "awdl",
        "llw",
        "anpi",
        "gif",
        "stf",
        "ipsec",
        "feth",
        "vmenet",
        "vmnet",
        "vboxnet",
        "pktap",
        "xhc",
    ]
    .iter()
    .any(|pfx| low.starts_with(pfx))
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkInterfaceInfo {
    pub name: String,
    pub up: bool,
    pub loopback: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv4: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv4_subnets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv6: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_default_route: bool,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub default_route_metric: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub gateway: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_virtual: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_primary_default: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}
fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

#[derive(Debug, Clone)]
struct HostDefaultRoute {
    gateway: String,
    metric: i32,
}

fn parse_linux_default_routes(raw: &str) -> HashMap<String, HostDefaultRoute> {
    let mut routes: HashMap<String, HostDefaultRoute> = HashMap::new();
    for line in raw.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            continue;
        }
        let iface = fields[0].trim();
        let dest_hex = fields[1];
        let gw_hex = fields[2];
        let Ok(flags) = u32::from_str_radix(fields[3], 16) else {
            continue;
        };
        let Ok(metric) = fields[6].parse::<i32>() else {
            continue;
        };
        let mask_hex = fields[7];
        if (flags & 0x1) == 0 || dest_hex != "00000000" || mask_hex != "00000000" {
            continue;
        }
        let gw = u32::from_str_radix(gw_hex, 16)
            .ok()
            .filter(|&v| v != 0)
            .map(|v| {
                format!(
                    "{}.{}.{}.{}",
                    (v & 0xff) as u8,
                    ((v >> 8) & 0xff) as u8,
                    ((v >> 16) & 0xff) as u8,
                    ((v >> 24) & 0xff) as u8
                )
            })
            .unwrap_or_default();
        let replace = routes
            .get(iface)
            .map(|prev| metric < prev.metric)
            .unwrap_or(true);
        if replace {
            routes.insert(
                iface.to_string(),
                HostDefaultRoute {
                    gateway: gw,
                    metric,
                },
            );
        }
    }
    routes
}

fn parse_darwin_default_routes(raw: &str) -> HashMap<String, HostDefaultRoute> {
    let mut routes: HashMap<String, HostDefaultRoute> = HashMap::new();
    let mut order = 0i32;
    for line in raw.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 || fields[0] != "default" {
            continue;
        }
        let gw_field = fields[1];
        let flags = fields[2];
        let iface = fields[3].trim();
        if iface.is_empty() || !flags.contains('U') {
            continue;
        }
        order += 1;
        let metric = if flags.contains('I') {
            1000 + order * 10
        } else {
            order * 10
        };
        let gw = gw_field
            .parse::<Ipv4Addr>()
            .map(|ip| ip.to_string())
            .unwrap_or_default();
        let replace = routes
            .get(iface)
            .map(|prev| metric < prev.metric)
            .unwrap_or(true);
        if replace {
            routes.insert(
                iface.to_string(),
                HostDefaultRoute {
                    gateway: gw,
                    metric,
                },
            );
        }
    }
    routes
}

type DarwinRouteCacheEntry = (Instant, HashMap<String, HostDefaultRoute>);
static DARWIN_ROUTE_CACHE: OnceLock<Mutex<Option<DarwinRouteCacheEntry>>> = OnceLock::new();

fn read_host_default_routes() -> HashMap<String, HostDefaultRoute> {
    if cfg!(target_os = "linux") {
        return std::fs::read_to_string("/proc/net/route")
            .map(|raw| parse_linux_default_routes(&raw))
            .unwrap_or_default();
    }
    if cfg!(target_os = "macos") {
        let cache = DARWIN_ROUTE_CACHE.get_or_init(|| Mutex::new(None));
        if let Ok(guard) = cache.lock() {
            if let Some((at, ref map)) = *guard {
                if at.elapsed() < Duration::from_secs(3) {
                    return map.clone();
                }
            }
        }
        let bin = if Path::new("/usr/sbin/netstat").exists() {
            "/usr/sbin/netstat"
        } else {
            "netstat"
        };
        if let Ok(out) = std::process::Command::new(bin)
            .args(["-rn", "-f", "inet"])
            .output()
        {
            if out.status.success() {
                let parsed = parse_darwin_default_routes(&String::from_utf8_lossy(&out.stdout));
                if let Ok(mut guard) = cache.lock() {
                    *guard = Some((Instant::now(), parsed.clone()));
                }
                return parsed;
            }
        }
    }
    HashMap::new()
}

pub fn inspect_network_interfaces() -> (Vec<NetworkInterfaceInfo>, String, usize) {
    let ifaces = probe_host_interfaces();
    let def_routes = read_host_default_routes();
    let mut out = Vec::with_capacity(ifaces.len());
    let mut phys_ipv4_count = 0usize;

    for iface in ifaces {
        let name = iface.name.trim().to_string();
        if name.is_empty() || name.starts_with("prismray") {
            continue;
        }
        let is_virt = iface.loopback || is_virtual_interface_name(&name);
        let mut info = NetworkInterfaceInfo {
            name: name.clone(),
            up: iface.up,
            loopback: iface.loopback,
            is_virtual: is_virt,
            ..Default::default()
        };
        if let Some(dr) = def_routes.get(&name) {
            info.has_default_route = true;
            info.default_route_metric = dr.metric;
            info.gateway = dr.gateway.clone();
        }
        let mut seen_v4 = HashSet::new();
        let mut seen_v6 = HashSet::new();
        for addr in &iface.addrs {
            match *addr {
                IpAddr::V4(v4) => {
                    if v4.is_link_local() || v4.is_multicast() || v4.is_unspecified() {
                        continue;
                    }
                    let s = v4.to_string();
                    if seen_v4.insert(s.clone()) {
                        info.ipv4.push(s);
                    }
                }
                IpAddr::V6(v6) => {
                    if (v6.segments()[0] & 0xffc0) != 0xfe80
                        && !v6.is_multicast()
                        && !v6.is_unspecified()
                    {
                        let s = v6.to_string();
                        if seen_v6.insert(s.clone()) {
                            info.ipv6.push(s);
                        }
                    }
                }
            }
        }
        let mut seen_sub = HashSet::new();
        for net in &iface.prefixes {
            if let ipnet::IpNet::V4(v4net) = net {
                let v4 = v4net.addr();
                if !v4.is_link_local()
                    && !v4.is_loopback()
                    && v4net.prefix_len() > 0
                    && v4net.prefix_len() < 32
                {
                    let cidr = v4net.trunc().to_string();
                    if seen_sub.insert(cidr.clone()) {
                        info.ipv4_subnets.push(cidr);
                    }
                }
            }
        }
        if info.up && !info.is_virtual && !info.ipv4.is_empty() {
            phys_ipv4_count += 1;
        }
        out.push(info);
    }

    let mut best_idx: Option<usize> = None;
    for (i, it) in out.iter().enumerate() {
        if !it.up || it.loopback || it.is_virtual || !it.has_default_route {
            continue;
        }
        let better = match best_idx {
            None => true,
            Some(bi) => {
                it.default_route_metric < out[bi].default_route_metric
                    || (it.default_route_metric == out[bi].default_route_metric
                        && it.name < out[bi].name)
            }
        };
        if better {
            best_idx = Some(i);
        }
    }
    let mut primary_default = String::new();
    if let Some(bi) = best_idx {
        out[bi].is_primary_default = true;
        primary_default = out[bi].name.clone();
    }

    let rank = |it: &NetworkInterfaceInfo| -> u8 {
        if it.is_primary_default {
            0
        } else if it.up && !it.is_virtual && it.has_default_route {
            1
        } else if it.up && !it.is_virtual && !it.ipv4.is_empty() {
            2
        } else if it.up && !it.loopback && !it.ipv4.is_empty() {
            3
        } else if it.up && !it.loopback {
            4
        } else if it.up && it.loopback {
            5
        } else {
            6
        }
    };
    out.sort_by(|a, b| {
        rank(a)
            .cmp(&rank(b))
            .then_with(|| {
                if a.has_default_route && b.has_default_route {
                    a.default_route_metric.cmp(&b.default_route_metric)
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .then_with(|| a.name.cmp(&b.name))
    });
    (out, primary_default, phys_ipv4_count)
}

#[derive(Debug, Clone, Default)]
pub struct MultiNicResolution {
    pub effective_default: String,
    pub multi_nic: bool,
    pub auto_pinned: bool,
    pub fell_back: bool,
    pub secondary_subnets: Vec<InterfaceDirectSubnet>,
}

fn should_skip_secondary_subnet_interface(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    if low.is_empty() || low == "lo" {
        return true;
    }
    [
        "prismray",
        "tailscale",
        "utun",
        "tun",
        "awdl",
        "llw",
        "anpi",
        "gif",
        "stf",
        "pktap",
        "xhc",
    ]
    .iter()
    .any(|pfx| low.starts_with(pfx))
}

pub fn resolve_effective_multi_nic_routing(
    configured_default: &str,
    ifaces: &[NetworkInterfaceInfo],
    primary_default: &str,
    phys_count: usize,
) -> MultiNicResolution {
    let configured = configured_default.trim();
    let primary = primary_default.trim();
    let mut res = MultiNicResolution {
        multi_nic: phys_count >= 2,
        ..Default::default()
    };
    let by_name: HashMap<&str, &NetworkInterfaceInfo> =
        ifaces.iter().map(|it| (it.name.as_str(), it)).collect();

    if !configured.is_empty() {
        if let Some(it) = by_name.get(configured) {
            if it.up && !it.loopback && (!it.ipv4.is_empty() || !it.ipv6.is_empty()) {
                res.effective_default = configured.to_string();
            } else {
                res.fell_back = true;
                res.effective_default = primary.to_string();
            }
        } else {
            res.fell_back = true;
            res.effective_default = primary.to_string();
        }
    } else if res.multi_nic && !primary.is_empty() {
        res.effective_default = primary.to_string();
        res.auto_pinned = true;
    }

    if res.effective_default.is_empty() {
        return res;
    }

    let cgnat: Ipv4Net = "100.64.0.0/10".parse().unwrap();
    let mut claimed = HashSet::new();
    if let Some(p_info) = by_name.get(res.effective_default.as_str()) {
        for c in &p_info.ipv4_subnets {
            claimed.insert(c.clone());
        }
    }
    for it in ifaces {
        if !it.up
            || it.loopback
            || it.name == res.effective_default
            || should_skip_secondary_subnet_interface(&it.name)
        {
            continue;
        }
        let mut cidrs = Vec::new();
        for raw in &it.ipv4_subnets {
            if claimed.contains(raw) {
                continue;
            }
            let Ok(pfx) = raw.parse::<Ipv4Net>() else {
                continue;
            };
            if cgnat.contains(&pfx.network()) || pfx.contains(&cgnat.network()) {
                continue;
            }
            claimed.insert(raw.clone());
            cidrs.push(raw.clone());
        }
        if !cidrs.is_empty() {
            res.secondary_subnets.push(InterfaceDirectSubnet {
                interface: it.name.clone(),
                cidrs,
            });
        }
    }
    res
}

fn redact_header_map_value(v: Value) -> Value {
    match v {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, val)| (k, redact_header_map_value(val)))
                .collect(),
        ),
        Value::Array(arr) => Value::Array(arr.into_iter().map(redact_header_map_value).collect()),
        Value::String(s) if !s.trim().is_empty() => Value::String("***REDACTED***".into()),
        other => other,
    }
}

pub fn redact_compiled_json_value(v: Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, val) in map {
                let low = k.to_ascii_lowercase();
                if matches!(low.as_str(), "ws_headers" | "extra_headers") {
                    out.insert(k, redact_header_map_value(val));
                    continue;
                }
                let is_secret = matches!(
                    low.as_str(),
                    "password"
                        | "username"
                        | "uuid"
                        | "private_key"
                        | "auth_key"
                        | "secret"
                        | "token"
                        | "key"
                        | "psk"
                        | "pre_shared_key"
                        | "obfs_password"
                        | "short_id"
                        | "credential"
                        | "authorization"
                        | "proxy-authorization"
                        | "cookie"
                        | "set-cookie"
                        | "x-api-key"
                        | "x-auth-token"
                        | "api-key"
                );
                if low == "encryption" {
                    if let Value::String(ref s) = val {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("none") {
                            out.insert(k, Value::String("***REDACTED***".into()));
                            continue;
                        }
                    }
                }
                if is_secret {
                    match &val {
                        Value::String(s) if !s.trim().is_empty() => {
                            out.insert(k, Value::String("***REDACTED***".into()));
                            continue;
                        }
                        Value::Array(arr) if !arr.is_empty() => {
                            let redacted: Vec<Value> = arr
                                .iter()
                                .map(|item| match item {
                                    Value::String(s) if !s.trim().is_empty() => {
                                        Value::String("***REDACTED***".into())
                                    }
                                    other => other.clone(),
                                })
                                .collect();
                            out.insert(k, Value::Array(redacted));
                            continue;
                        }
                        _ => {}
                    }
                }
                out.insert(k, redact_compiled_json_value(val));
            }
            Value::Object(out)
        }
        Value::Array(arr) => {
            Value::Array(arr.into_iter().map(redact_compiled_json_value).collect())
        }
        other => other,
    }
}

fn sanitize_settings_for_response(cfg: Option<AppConfig>) -> AppConfig {
    let mut out = cfg.unwrap_or_default();
    out.sing_box.clash_api_secret.clear();
    out
}

pub async fn handle_network_interfaces() -> Json<Value> {
    let (out, primary_default, phys_count) =
        tokio::task::spawn_blocking(inspect_network_interfaces)
            .await
            .unwrap_or_default();
    Json(json!({
        "interfaces": out,
        "primary_default_interface": primary_default,
        "physical_ipv4_count": phys_count,
        "multi_nic_detected": phys_count >= 2,
    }))
}

pub async fn handle_get_settings(State(s): State<Arc<ApiServer>>) -> Json<AppConfig> {
    let live_cfg = s.config_snapshot();
    if let Some(ref sp) = s.settings_path() {
        if sp.exists() {
            if let Ok(disk_cfg) = AppConfig::load(sp) {
                return Json(sanitize_settings_for_response(Some(disk_cfg)));
            }
        }
    }
    if let Ok(Some(stored)) = s.store.get_setting::<AppConfig>("app.settings") {
        if let Some(ref live) = live_cfg {
            return Json(sanitize_settings_for_response(Some(
                AppConfig::merge_stored(live, &stored),
            )));
        }
        return Json(sanitize_settings_for_response(Some(stored)));
    }
    Json(sanitize_settings_for_response(live_cfg))
}

pub async fn handle_put_settings(
    State(s): State<Arc<ApiServer>>,
    Json(mut cfg): Json<AppConfig>,
) -> Result<Json<Value>, ApiError> {
    let _op = s.op_mu.lock().await;
    let live_cfg = s.config_snapshot();
    if let Some(ref lc) = live_cfg {
        cfg.sing_box.binary_path = lc.sing_box.binary_path.clone();
        cfg.sing_box.config_path = lc.sing_box.config_path.clone();
        cfg.sing_box.rule_set_dir = lc.sing_box.rule_set_dir.clone();
        cfg.sing_box.clash_api_secret = lc.sing_box.clash_api_secret.clone();
        cfg.sing_box.tproxy_listen = lc.sing_box.tproxy_listen.clone();
        cfg.sing_box.tproxy_port = lc.sing_box.tproxy_port;
        cfg.sing_box.router_tun_stack = lc.sing_box.router_tun_stack.clone();
        cfg.sing_box.dns_listen = lc.sing_box.dns_listen.clone();
        cfg.sing_box.dns_port = lc.sing_box.dns_port;
        cfg.sing_box.default_mark = lc.sing_box.default_mark;
        cfg.xray.binary_path = lc.xray.binary_path.clone();
        cfg.xray.config_path = lc.xray.config_path.clone();
        cfg.storage.database_path = lc.storage.database_path.clone();
        cfg.storage.nodes_file = lc.storage.nodes_file.clone();
        cfg.server.allowed_origins = lc.server.allowed_origins.clone();
    }
    cfg.server.host = cfg
        .server
        .host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    cfg.sing_box.mixed_listen = cfg
        .sing_box
        .mixed_listen
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    cfg.sing_box.default_interface = cfg.sing_box.default_interface.trim().to_string();

    if s.mode() == MODE_WEB {
        if !is_valid_bind_host(&cfg.server.host) {
            return Err(ApiError::bad_request(
                "无效的监听地址（请使用 0.0.0.0、127.0.0.1 或本机 IP）",
            ));
        }
    } else if !is_loopback_host(&cfg.server.host) {
        return Err(ApiError::bad_request("API 必须绑定本机回环地址"));
    }
    if !cfg.sing_box.mixed_listen.is_empty() && !is_valid_bind_host(&cfg.sing_box.mixed_listen) {
        return Err(ApiError::bad_request(
            "无效的 Mixed 代理监听地址（请留空或使用 127.0.0.1、0.0.0.0 或本机 IP）",
        ));
    }
    if !cfg.sing_box.default_interface.is_empty() {
        if !is_valid_interface_name(&cfg.sing_box.default_interface) {
            return Err(ApiError::bad_request(
                "无效的出站网卡名称（仅允许字母、数字及 - _ . : @）",
            ));
        }
        if is_disallowed_outbound_interface(&cfg.sing_box.default_interface) {
            return Err(ApiError::bad_request(
                "出站默认网卡不能选择回环 (lo) 或 PrismRay TUN (prismray*) 接口",
            ));
        }
    }
    if cfg.sing_box.mixed_port == 0 && cfg.xray.socks_port > 0 {
        cfg.sing_box.mixed_port = cfg.xray.socks_port;
    }
    if !(1..=65535).contains(&cfg.sing_box.mixed_port)
        || !(1..=65535).contains(&cfg.sing_box.clash_api_port)
        || !(1..=65535).contains(&cfg.server.port)
        || !(1..=65535).contains(&cfg.xray.stats_port)
        || cfg.storage.database_path.trim().is_empty()
    {
        return Err(ApiError::bad_request("端口超出范围或路径为空"));
    }
    s.validate_core_port_conflicts(&cfg)
        .map_err(ApiError::bad_request)?;
    let Some(settings_path) = s.settings_path() else {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "settings path unavailable",
        ));
    };

    let prev_disk_raw = std::fs::read(&settings_path).ok();
    cfg.save(&settings_path)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    if let Err(e) = s.store.put_setting("app.settings", &cfg) {
        if let Some(ref raw) = prev_disk_raw {
            let _ = write_private(&settings_path, raw);
        }
        return Err(ApiError::internal(e.to_string()));
    }

    let mut restart_required = true;
    let mut applied_live = false;
    if let Some(ref lc) = live_cfg {
        let ports_or_server_changed = cfg.server.host != lc.server.host
            || cfg.server.port != lc.server.port
            || cfg.sing_box.mixed_port != lc.sing_box.mixed_port
            || cfg.sing_box.clash_api_port != lc.sing_box.clash_api_port
            || cfg.xray.socks_port != lc.xray.socks_port
            || cfg.xray.stats_port != lc.xray.stats_port;
        let bind_or_iface_changed = cfg.sing_box.mixed_listen != lc.sing_box.mixed_listen
            || cfg.sing_box.default_interface != lc.sing_box.default_interface;

        if !ports_or_server_changed && bind_or_iface_changed {
            restart_required = false;
            let (prev_ml, prev_di) = {
                let mut g = s.cfg_mu.write().unwrap();
                let p_ml = g.config.sing_box.mixed_listen.clone();
                let p_di = g.config.sing_box.default_interface.clone();
                g.config.sing_box.mixed_listen = cfg.sing_box.mixed_listen.clone();
                g.config.sing_box.default_interface = cfg.sing_box.default_interface.clone();
                (p_ml, p_di)
            };
            if s.ensure_orchestrator().status().running {
                let rs = s.runtime_state();
                if let Err(rec_err) = s
                    .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
                    .await
                {
                    {
                        let mut g = s.cfg_mu.write().unwrap();
                        g.config.sing_box.mixed_listen = prev_ml;
                        g.config.sing_box.default_interface = prev_di;
                    }
                    if let Some(ref raw) = prev_disk_raw {
                        let _ = write_private(&settings_path, raw);
                    } else {
                        let _ = lc.save(&settings_path);
                    }
                    let _ = s.store.put_setting("app.settings", lc);
                    let _ = s
                        .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
                        .await;
                    return Err(ApiError::bad_gateway(format!(
                        "应用新监听地址/出站网卡失败，已自动回滚原配置：{}",
                        rec_err.message
                    )));
                }
            }
            applied_live = true;
        } else if !ports_or_server_changed {
            restart_required = false;
        }

        if cfg.sing_box.mixed_port != lc.sing_box.mixed_port
            && s.router_tproxy_capability().supported
        {
            let (script_path, _) = s.router_tproxy_paths();
            if executable_file(&script_path.to_string_lossy()) {
                tokio::spawn(async move {
                    let _ = exec_router_tproxy(&script_path, "vpn-guard").await;
                });
            }
        }
    }

    Ok(Json(json!({
        "restart_required": restart_required,
        "applied_live": applied_live,
        "saved": sanitize_settings_for_response(Some(cfg)),
    })))
}

impl ApiServer {
    pub fn validate_core_port_conflicts(&self, cfg: &AppConfig) -> Result<(), String> {
        let mut seen: HashMap<i32, &'static str> = HashMap::new();
        let mut add = |port: i32, label: &'static str| -> Result<(), String> {
            if port <= 0 {
                return Ok(());
            }
            if let Some(prev) = seen.insert(port, label) {
                return Err(format!("端口冲突：{label} ({port}) 与 {prev} 冲突"));
            }
            Ok(())
        };
        add(cfg.server.port as i32, "Web 控制面端口")?;
        add(cfg.sing_box.mixed_port as i32, "Mixed 代理端口")?;
        add(cfg.sing_box.clash_api_port as i32, "Clash API 端口")?;
        add(cfg.xray.stats_port as i32, "Xray 统计端口")?;
        add(cfg.sing_box.tproxy_port as i32, "TPROXY 端口")?;
        add(cfg.sing_box.dns_port as i32, "DNS 端口")?;
        for l in self.store.list_listeners() {
            if l.enabled && l.port > 0 {
                if let Some(prev) = seen.get(&l.port) {
                    return Err(format!(
                        "端口冲突：自定义入站 {:?} ({}) 与 {prev} 冲突",
                        l.name, l.port
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn core_dir(&self, name: &str) -> PathBuf {
        let mut base = self.runtime_dir();
        if base.as_os_str().is_empty() {
            base = std::env::temp_dir();
        }
        base.join("cores").join(name)
    }

    pub fn core_update_settings(&self) -> CoreUpdateSettings {
        let mut v = match self.config_snapshot() {
            Some(c) => CoreUpdateSettings {
                xray: c.xray.auto_update,
                sing_box: c.sing_box.auto_update,
            },
            None => CoreUpdateSettings::default(),
        };
        if let Ok(Some(stored)) = self
            .store
            .get_setting::<CoreUpdateSettings>("core.auto_update")
        {
            v = stored;
        }
        v
    }

    async fn latest_core_version(&self, repo: &str) -> Result<String, String> {
        let url = format!("https://api.github.com/repos/{repo}/releases/latest");
        let lookup = |client: reqwest::Client| {
            let u = url.clone();
            async move {
                let resp = client
                    .get(&u)
                    .header("User-Agent", USER_AGENT)
                    .send()
                    .await
                    .map_err(|e| e.to_string())?;
                if !resp.status().is_success() {
                    return Err(format!("release lookup failed: {}", resp.status()));
                }
                let raw = super::ssrf::read_response_limited(resp, 512 << 10).await?;
                let val: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
                Ok(val
                    .get("tag_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string())
            }
        };
        let direct = self.safe_http_client(Duration::from_secs(10))?;
        match lookup(direct).await {
            Ok(ver) => Ok(ver),
            Err(err) => {
                let st = self.ensure_orchestrator().status();
                if st.running && st.mixed_port > 0 {
                    if let Ok(proxied) =
                        self.safe_proxy_http_client(Duration::from_secs(12), st.mixed_port)
                    {
                        if let Ok(pver) = lookup(proxied).await {
                            return Ok(pver);
                        }
                    }
                }
                Err(err)
            }
        }
    }

    pub async fn install_core(
        &self,
        name: &str,
        requested: &str,
        download: bool,
    ) -> Result<(String, String), String> {
        if self.is_android_bundled_core_mode() {
            let orch = self.ensure_orchestrator();
            if name == "sing-box" {
                let bin = orch
                    .resolve_singbox_binary()
                    .map_err(|e| format!("Android bundled libsingbox.so not found: {e}"))?;
                self.set_singbox_path(&bin);
                let _ = self.store.put_setting("core.singbox.active", &bin);
                return Ok(("bundled".into(), bin));
            }
            let bin = orch
                .resolve_xray_binary()
                .map_err(|e| format!("Android bundled libxray.so not found: {e}"))?;
            self.set_xray_path(&bin);
            let _ = self.store.put_setting("core.xray.active", &bin);
            return Ok(("bundled".into(), bin));
        }

        let mut version = requested.trim().to_string();
        if version.is_empty() {
            version = "latest".into();
        }
        if version != "latest" && !version.starts_with('v') {
            version = format!("v{version}");
        }
        if version != "latest"
            && (version.contains('/') || version.contains('\\') || version.contains(".."))
        {
            return Err("invalid core version".into());
        }
        let binary_name = if cfg!(target_os = "windows") {
            format!("{name}.exe")
        } else {
            name.to_string()
        };

        if !download && version != "latest" {
            let candidate = self.core_dir(name).join(&version).join(&binary_name);
            let cand_str = candidate.to_string_lossy().into_owned();
            if !executable_file(&cand_str) {
                return Err(format!("{name} {version} is not installed"));
            }
            if name == "xray" {
                self.set_xray_path(&cand_str);
                let _ = self.store.put_setting("core.xray.active", &cand_str);
            } else {
                self.set_singbox_path(&cand_str);
                let _ = self.store.put_setting("core.singbox.active", &cand_str);
            }
            return Ok((version, cand_str));
        }

        if name == "sing-box" {
            if version == "latest" {
                if let Ok(latest) = self.latest_core_version("SagerNet/sing-box").await {
                    if !latest.is_empty() {
                        version = latest;
                    }
                }
            }
            let target_dir = self.core_dir(name).join(&version);
            let direct = self.safe_http_client(Duration::from_secs(300))?;
            let mut res = download_singbox(Some(&direct), &target_dir, &version).await;
            if res.is_err() {
                let st = self.ensure_orchestrator().status();
                if st.running && st.mixed_port > 0 {
                    if let Ok(proxied) =
                        self.safe_proxy_http_client(Duration::from_secs(300), st.mixed_port)
                    {
                        if let Ok(ok) =
                            download_singbox(Some(&proxied), &target_dir, &version).await
                        {
                            res = Ok(ok);
                        }
                    }
                }
            }
            let (bin_path, resolved_ver) = res?;
            let bin_str = bin_path.to_string_lossy().into_owned();
            self.set_singbox_path(&bin_str);
            let _ = self.store.put_setting("core.singbox.active", &bin_str);
            return Ok((resolved_ver, bin_str));
        }

        if version == "latest" {
            version = self.latest_core_version("XTLS/Xray-core").await?;
        }
        let target_dir = self.core_dir(name).join(&version);
        let direct = self.safe_http_client(Duration::from_secs(300))?;
        let mut res = download_xray(Some(&direct), &target_dir, &version).await;
        if res.is_err() {
            let st = self.ensure_orchestrator().status();
            if st.running && st.mixed_port > 0 {
                if let Ok(proxied) =
                    self.safe_proxy_http_client(Duration::from_secs(300), st.mixed_port)
                {
                    if let Ok(ok) = download_xray(Some(&proxied), &target_dir, &version).await {
                        res = Ok(ok);
                    }
                }
            }
        }
        let bin_path = res?;
        let bin_str = bin_path.to_string_lossy().into_owned();
        self.set_xray_path(&bin_str);
        let _ = self.store.put_setting("core.xray.active", &bin_str);
        Ok((version, bin_str))
    }

    pub async fn maintain_core_updates(&self) {
        if self.is_android_bundled_core_mode() || self.is_vault_locked() {
            return;
        }
        let _core_guard = self.core_mu.lock().await;
        {
            let mut sm = self.state_mu.write().unwrap();
            if let Some(last) = sm.last_core_check {
                if last.elapsed() < Duration::from_secs(24 * 3600) {
                    return;
                }
            }
            sm.last_core_check = Some(Instant::now());
        }
        if self.ensure_orchestrator().status().running {
            return;
        }
        let settings = self.core_update_settings();
        if settings.sing_box {
            let (_, is_unified) = detect_core_version_info(&self.singbox_binary());
            if !is_unified {
                if let Ok(ver) = self.latest_core_version("SagerNet/sing-box").await {
                    if !ver.is_empty() {
                        if let Ok((resolved_ver, bin_str)) =
                            self.download_or_locate_core("sing-box", &ver, true).await
                        {
                            let _op = self.op_mu.lock().await;
                            if !self.ensure_orchestrator().status().running {
                                self.activate_core_binary("sing-box", &bin_str);
                                let _ = resolved_ver;
                            }
                        }
                    }
                }
            }
        }
        if settings.xray {
            if let Ok(ver) = self.latest_core_version("XTLS/Xray-core").await {
                if !ver.is_empty() {
                    if let Ok((_, bin_str)) = self.download_or_locate_core("xray", &ver, true).await
                    {
                        let _op = self.op_mu.lock().await;
                        if !self.ensure_orchestrator().status().running {
                            self.activate_core_binary("xray", &bin_str);
                        }
                    }
                }
            }
        }
    }

    pub async fn download_or_locate_core(
        &self,
        name: &str,
        requested: &str,
        download: bool,
    ) -> Result<(String, String), String> {
        if self.is_android_bundled_core_mode() {
            let orch = self.ensure_orchestrator();
            if name == "sing-box" {
                let bin = orch
                    .resolve_singbox_binary()
                    .map_err(|e| format!("Android bundled libsingbox.so not found: {e}"))?;
                return Ok(("bundled".into(), bin));
            }
            let bin = orch
                .resolve_xray_binary()
                .map_err(|e| format!("Android bundled libxray.so not found: {e}"))?;
            return Ok(("bundled".into(), bin));
        }

        let mut version = requested.trim().to_string();
        if version.is_empty() {
            version = "latest".into();
        }
        if version != "latest" && !version.starts_with('v') {
            version = format!("v{version}");
        }
        if version != "latest"
            && (version.contains('/') || version.contains('\\') || version.contains(".."))
        {
            return Err("invalid core version".into());
        }
        let binary_name = if cfg!(target_os = "windows") {
            format!("{name}.exe")
        } else {
            name.to_string()
        };

        if !download && version != "latest" {
            let candidate = self.core_dir(name).join(&version).join(&binary_name);
            let cand_str = candidate.to_string_lossy().into_owned();
            if !executable_file(&cand_str) {
                return Err(format!("{name} {version} is not installed"));
            }
            return Ok((version, cand_str));
        }

        if name == "sing-box" {
            if version == "latest" {
                if let Ok(latest) = self.latest_core_version("SagerNet/sing-box").await {
                    if !latest.is_empty() {
                        version = latest;
                    }
                }
            }
            let target_dir = self.core_dir(name).join(&version);
            let direct = self.safe_http_client(Duration::from_secs(300))?;
            let mut res = download_singbox(Some(&direct), &target_dir, &version).await;
            if res.is_err() {
                let st = self.ensure_orchestrator().status();
                if st.running && st.mixed_port > 0 {
                    if let Ok(proxied) =
                        self.safe_proxy_http_client(Duration::from_secs(300), st.mixed_port)
                    {
                        if let Ok(ok) =
                            download_singbox(Some(&proxied), &target_dir, &version).await
                        {
                            res = Ok(ok);
                        }
                    }
                }
            }
            let (bin_path, resolved_ver) = res?;
            return Ok((resolved_ver, bin_path.to_string_lossy().into_owned()));
        }

        if version == "latest" {
            version = self.latest_core_version("XTLS/Xray-core").await?;
        }
        let target_dir = self.core_dir(name).join(&version);
        let direct = self.safe_http_client(Duration::from_secs(300))?;
        let mut res = download_xray(Some(&direct), &target_dir, &version).await;
        if res.is_err() {
            let st = self.ensure_orchestrator().status();
            if st.running && st.mixed_port > 0 {
                if let Ok(proxied) =
                    self.safe_proxy_http_client(Duration::from_secs(300), st.mixed_port)
                {
                    if let Ok(ok) = download_xray(Some(&proxied), &target_dir, &version).await {
                        res = Ok(ok);
                    }
                }
            }
        }
        let bin_path = res?;
        Ok((version, bin_path.to_string_lossy().into_owned()))
    }

    pub fn activate_core_binary(&self, name: &str, bin_str: &str) {
        if name == "xray" {
            self.set_xray_path(bin_str);
            let _ = self.store.put_setting("core.xray.active", &bin_str);
        } else {
            self.set_singbox_path(bin_str);
            let _ = self.store.put_setting("core.singbox.active", &bin_str);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CoreUpdateSettings {
    #[serde(default)]
    pub xray: bool,
    #[serde(default)]
    pub sing_box: bool,
}

fn installed_versions(dir: &Path) -> Result<Vec<String>, String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.to_string()),
    };
    let mut versions = Vec::new();
    for entry in entries.flatten() {
        if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            if let Some(n) = entry.file_name().to_str() {
                versions.push(n.to_string());
            }
        }
    }
    versions.sort();
    versions.reverse();
    Ok(versions)
}

pub async fn handle_get_cores(State(s): State<Arc<ApiServer>>) -> Result<Json<Value>, ApiError> {
    let sb_path = s.singbox_binary();
    let xray_path = s.xray_binary();
    let sb_versions = installed_versions(&s.core_dir("sing-box")).map_err(ApiError::internal)?;
    let xray_versions = installed_versions(&s.core_dir("xray")).map_err(ApiError::internal)?;
    let sb_avail = executable_file(sb_path.trim());
    let xray_avail = executable_file(xray_path.trim());
    let cronet = if sb_avail {
        cronet_available(sb_path.trim())
    } else {
        false
    };
    let sb_meta = if sb_avail {
        detect_core_meta(sb_path.trim())
    } else {
        Default::default()
    };
    let xray_ver = if xray_avail {
        detect_core_version_info(xray_path.trim()).0
    } else {
        String::new()
    };
    Ok(Json(json!({
        "managed_by_apk": s.is_android_bundled_core_mode(),
        "single_core_mode": s.is_single_core_web_mode(),
        "sing_box": {
            "installed": sb_avail,
            "available": sb_avail,
            "binary": sb_path,
            "version": sb_meta.version,
            "unified": sb_meta.unified,
            "tags": sb_meta.tags,
            "has_gvisor": sb_meta.has_gvisor,
            "has_tailscale": sb_meta.has_tailscale,
            "versions": sb_versions,
            "cronet_available": cronet,
        },
        "xray": {
            "installed": xray_avail,
            "available": xray_avail,
            "binary": xray_path,
            "version": xray_ver,
            "versions": xray_versions,
        },
        "auto_update": s.core_update_settings(),
    })))
}

#[derive(Deserialize)]
pub struct PostCoresReq {
    #[serde(default)]
    core: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    download: bool,
    #[serde(default)]
    force_upstream: bool,
    auto_update: Option<CoreUpdateSettings>,
}

pub async fn handle_post_cores(
    State(s): State<Arc<ApiServer>>,
    Json(req): Json<PostCoresReq>,
) -> Result<Json<Value>, ApiError> {
    let _core_guard = s.core_mu.lock().await;
    if let Some(au) = req.auto_update {
        let _ = s.store.put_setting("core.auto_update", &au);
        if req.core.trim().is_empty() {
            return Ok(Json(json!({"auto_update": au})));
        }
    }
    if s.ensure_orchestrator().status().running {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "请先停止代理和 TUN 再更换核心",
        ));
    }
    let core = req.core.trim().to_ascii_lowercase();
    if core != "xray" && core != "sing-box" {
        return Err(ApiError::bad_request("core must be xray or sing-box"));
    }
    if core == "sing-box" && req.download && !req.force_upstream {
        let (_, is_unified) = detect_core_version_info(&s.singbox_binary());
        if is_unified {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "当前已启用 PrismRay 内置 Unified sing-box 包装核（支持 Tailscale 控制面）；下载上游 SagerNet/sing-box 将降级内置 Tailscale 控制功能",
            ));
        }
    }
    // Download without holding op_mu so proxy start/stop/probe calls are not stalled up to 300s.
    let (version, binary) = s
        .download_or_locate_core(&core, &req.version, req.download)
        .await
        .map_err(ApiError::bad_gateway)?;
    let _op = s.op_mu.lock().await;
    if s.ensure_orchestrator().status().running {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "下载完成但代理已启动，请先停止代理和 TUN 再切换核心",
        ));
    }
    s.activate_core_binary(&core, &binary);
    Ok(Json(json!({
        "core": core,
        "version": version,
        "active_binary": binary,
    })))
}

pub async fn handle_ensure_cores(State(s): State<Arc<ApiServer>>) -> Json<Value> {
    let _core_guard = s.core_mu.lock().await;
    let orch = s.ensure_orchestrator();
    if s.is_android_bundled_core_mode() {
        return Json(json!({
            "managed_by_apk": true,
            "sing_box_binary": orch.resolve_singbox_binary().unwrap_or_default(),
            "xray_binary": orch.resolve_xray_binary().unwrap_or_default(),
        }));
    }
    let mut result = serde_json::Map::new();
    match orch.resolve_singbox_binary() {
        Ok(p) if executable_file(&p) => {
            result.insert("sing_box_binary".into(), json!(p));
        }
        _ => match s.download_or_locate_core("sing-box", "latest", true).await {
            Ok((ver, bin)) => {
                let _op = s.op_mu.lock().await;
                s.activate_core_binary("sing-box", &bin);
                result.insert("sing_box_installed".into(), json!(ver));
                result.insert("sing_box_binary".into(), json!(bin));
            }
            Err(e) => {
                result.insert("sing_box_error".into(), json!(e));
            }
        },
    }
    match orch.resolve_xray_binary() {
        Ok(p) if executable_file(&p) => {
            result.insert("xray_binary".into(), json!(p));
        }
        _ => {
            if s.is_single_core_web_mode() {
                result.insert("xray_skipped".into(), json!(true));
                result.insert("single_core_mode".into(), json!(true));
                result.insert(
                    "xray_note".into(),
                    json!("单核模式跳过自动下载 Xray（可按需手动安装）"),
                );
            } else {
                match s.download_or_locate_core("xray", "latest", true).await {
                    Ok((ver, bin)) => {
                        let _op = s.op_mu.lock().await;
                        s.activate_core_binary("xray", &bin);
                        result.insert("xray_installed".into(), json!(ver));
                        result.insert("xray_binary".into(), json!(bin));
                    }
                    Err(e) => {
                        result.insert("xray_error".into(), json!(e));
                    }
                }
            }
        }
    }
    Json(Value::Object(result))
}

pub async fn handle_download_xray(
    State(s): State<Arc<ApiServer>>,
) -> Result<Json<Value>, ApiError> {
    let _core_guard = s.core_mu.lock().await;
    if s.ensure_orchestrator().status().running {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "请先停止代理和 TUN 再更换核心",
        ));
    }
    let (version, binary) = s
        .download_or_locate_core("xray", "latest", true)
        .await
        .map_err(ApiError::bad_gateway)?;
    let _op = s.op_mu.lock().await;
    if s.ensure_orchestrator().status().running {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "下载完成但代理已启动，请先停止代理和 TUN 再切换核心",
        ));
    }
    s.activate_core_binary("xray", &binary);
    Ok(Json(json!({
        "version": version,
        "path": binary,
    })))
}

pub async fn handle_diagnostics(State(s): State<Arc<ApiServer>>) -> Json<Value> {
    let orch = s.ensure_orchestrator();
    let st = orch.status();
    let sb_path = orch.resolve_singbox_binary().unwrap_or_default();
    let xray_path = orch.resolve_xray_binary().unwrap_or_default();
    let groups = s.store.list_groups().unwrap_or_default();
    let subs = s.store.list_subscriptions().unwrap_or_default();
    let core_status = if st.running { "running" } else { "stopped" };
    let mut mixed_port = st.mixed_port;
    let mut clash_port = st.clash_api_port;
    if let Some(cfg) = s.config_snapshot() {
        if mixed_port == 0 {
            mixed_port = cfg.sing_box.mixed_port as i32;
        }
        if clash_port == 0 {
            clash_port = cfg.sing_box.clash_api_port as i32;
        }
    }
    Json(json!({
        "version": APP_VERSION,
        "os": runtime_goos(),
        "arch": rust_arch_as_goarch(),
        "go": "rust",
        "runtime": "rust",
        "mode": s.mode(),
        "core_status": core_status,
        "singbox_running": st.singbox_running,
        "xray_running": st.xray_running,
        "tun_enabled": st.tun_enabled,
        "android_mode": st.android_mode,
        "singbox_binary": sb_path,
        "xray_binary": xray_path,
        "nodes": s.store.count_nodes().unwrap_or(0),
        "groups": groups.len(),
        "subscriptions": subs.len(),
        "listeners": s.store.list_listeners().len(),
        "mixed_port": mixed_port,
        "clash_api_port": clash_port,
        "last_error": st.last_error,
    }))
}

fn rust_arch_as_goarch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "arm" => "arm",
        "x86" => "386",
        other => other,
    }
}

// ---------------------------------------------------------------------------
// DNS wire codec + Diagnostics (/api/diagnostics/dns) + Bypass DNS lookup
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsProbeStep {
    pub name: String,
    pub server: String,
    pub via_proxy: bool,
    pub latency_ms: i64,
    pub ips: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsDiagnosticsResponse {
    pub domain: String,
    pub checked_at: String,
    pub running: bool,
    pub routing_mode: String,
    pub hijack_dns: bool,
    pub fake_ip: bool,
    pub simulation: SimulationResult,
    pub system_resolver: DnsProbeStep,
    pub local_dns: DnsProbeStep,
    pub remote_dns: DnsProbeStep,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tailscale_magic_note: String,
    pub leak_status: String,
    pub notes: Vec<String>,
}

fn build_dns_query(domain: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let qtype = if qtype == 0 { 1 } else { qtype };
    let mut id_buf = [0u8; 2];
    rand::rngs::OsRng.fill_bytes(&mut id_buf);
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&id_buf);
    buf.extend_from_slice(&0x0100u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());

    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid dns label {label:?}"));
        }
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    Ok(buf)
}

fn skip_dns_name(msg: &[u8], mut offset: usize) -> Result<usize, String> {
    for _ in 0..128 {
        if offset >= msg.len() {
            return Err("truncated dns name".into());
        }
        let b = msg[offset];
        if b == 0 {
            return Ok(offset + 1);
        }
        if (b & 0xC0) == 0xC0 {
            if offset + 1 >= msg.len() {
                return Err("truncated dns pointer".into());
            }
            return Ok(offset + 2);
        }
        offset += (b as usize) + 1;
    }
    Err("dns name compression loop".into())
}

fn parse_dns_a_response(msg: &[u8]) -> Result<Vec<String>, String> {
    if msg.len() < 12 {
        return Err("short dns response".into());
    }
    let rcode = msg[3] & 0x0F;
    if rcode != 0 {
        return Err(format!("dns rcode {rcode}"));
    }
    let qd_count = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an_count = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qd_count {
        off = skip_dns_name(msg, off)?;
        if off + 4 > msg.len() {
            return Err("truncated dns question".into());
        }
        off += 4;
    }
    let mut ips = Vec::new();
    let mut seen = HashSet::new();
    for _ in 0..an_count {
        let Ok(next_off) = skip_dns_name(msg, off) else {
            break;
        };
        off = next_off;
        if off + 10 > msg.len() {
            break;
        }
        let rtype = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let rd_len = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
        off += 10;
        if off + rd_len > msg.len() {
            break;
        }
        if rtype == 1 && rd_len == 4 {
            let ip = Ipv4Addr::new(msg[off], msg[off + 1], msg[off + 2], msg[off + 3]).to_string();
            if seen.insert(ip.clone()) {
                ips.push(ip);
            }
        } else if rtype == 28 && rd_len == 16 {
            let mut b16 = [0u8; 16];
            b16.copy_from_slice(&msg[off..off + 16]);
            let ip = Ipv6Addr::from(b16).to_string();
            if seen.insert(ip.clone()) {
                ips.push(ip);
            }
        }
        off += rd_len;
    }
    Ok(ips)
}

async fn query_udp_dns_server(
    server_addr: SocketAddr,
    domain: &str,
    qtype: u16,
) -> Result<Vec<String>, String> {
    let query = build_dns_query(domain, qtype)?;
    let bind_addr: SocketAddr = if server_addr.is_ipv6() {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0, 0, 0, 0], 0))
    };
    let sock = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| e.to_string())?;
    sock.send_to(&query, server_addr)
        .await
        .map_err(|e| e.to_string())?;
    let mut resp = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(4), sock.recv_from(&mut resp))
        .await
        .map_err(|_| "udp dns timeout".to_string())?
        .map_err(|e| e.to_string())?;
    parse_dns_a_response(&resp[..n])
}

async fn query_doh_with_type(
    client: &reqwest::Client,
    endpoint: &str,
    domain: &str,
    qtype: u16,
) -> Result<Vec<String>, String> {
    let wire_query = build_dns_query(domain, qtype)?;
    let resp = client
        .post(endpoint)
        .header("Content-Type", "application/dns-message")
        .header("Accept", "application/dns-message")
        .header("User-Agent", USER_AGENT)
        .body(wire_query)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("DoH HTTP {}", resp.status().as_u16()));
    }
    let raw = super::ssrf::read_response_limited(resp, 64 << 10).await?;
    parse_dns_a_response(&raw)
}

async fn dial_via_local_http_proxy(
    proxy_host: &str,
    proxy_port: i32,
    target: &str,
) -> Result<TcpStream, String> {
    let clean = target.trim();
    if clean.is_empty()
        || clean
            .chars()
            .any(|c| matches!(c, '\r' | '\n' | '\t' | ' ' | '\0'))
    {
        return Err("invalid proxy CONNECT target".into());
    }
    let mut p_host = proxy_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if p_host.is_empty() || p_host == "0.0.0.0" || p_host == "::" || p_host == "*" {
        p_host = "127.0.0.1";
    }
    let mut stream = tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect((p_host, proxy_port as u16)),
    )
    .await
    .map_err(|_| "proxy connect timeout".to_string())?
    .map_err(|e| e.to_string())?;

    let req = format!("CONNECT {clean} HTTP/1.1\r\nHost: {clean}\r\n\r\n");
    tokio::time::timeout(Duration::from_secs(5), stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| "proxy CONNECT write timeout".to_string())?
        .map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        let n = reader
            .read_line(&mut status_line)
            .await
            .map_err(|e| e.to_string())?;
        if n == 0 || status_line.len() > 4096 {
            return Err("invalid proxy CONNECT response".to_string());
        }
        let mut header_lines = 0usize;
        let mut total_bytes = status_line.len();
        loop {
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .await
                .map_err(|e| e.to_string())?;
            header_lines += 1;
            total_bytes += n;
            if header_lines > 64 || total_bytes > 16384 {
                return Err("proxy CONNECT response headers too large".to_string());
            }
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
        }
        Ok(())
    })
    .await
    .map_err(|_| "proxy CONNECT response timeout".to_string())??;
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if code != 200 {
        return Err(format!("proxy CONNECT {clean} returned HTTP {code}"));
    }
    Ok(reader.into_inner())
}

static DOT_TLS_CONFIG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();

fn shared_dot_tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    DOT_TLS_CONFIG
        .get_or_init(|| {
            let mut root_store = rustls::RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            rustls::ClientConfig::builder_with_provider(Arc::new(
                #[allow(deprecated)]
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())
            .map(|b| Arc::new(b.with_root_certificates(root_store).with_no_client_auth()))
        })
        .clone()
}

fn parse_dot_host_port(spec: &str) -> (String, u16) {
    let mut target = spec
        .trim()
        .strip_prefix("tls://")
        .unwrap_or(spec.trim())
        .to_string();
    if let Some(idx) = target.find('/') {
        target.truncate(idx);
    }
    if let Ok(sa) = target.parse::<SocketAddr>() {
        return (sa.ip().to_string(), sa.port());
    }
    // Bracketed IPv6 literal with or without port: `[2606:4700:4700::1111]` or `[::1]:853`
    if let Some(rest) = target.strip_prefix('[') {
        if let Some((h, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(853);
            return (h.to_string(), port);
        }
    }
    // Bare IPv6 literal without brackets or port: `2606:4700:4700::1111`
    if target.parse::<IpAddr>().is_ok() {
        return (target, 853);
    }
    if let Some((h, p)) = target.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.to_string(), port);
        }
    }
    (target, 853)
}

async fn query_dot_with_type(
    spec: &str,
    domain: &str,
    qtype: u16,
    proxy_host: &str,
    proxy_port: i32,
    allow_lan: bool,
) -> Result<Vec<String>, String> {
    let wire_query = build_dns_query(domain, qtype)?;
    let (host, port) = parse_dot_host_port(spec);
    let host_port = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    let raw_conn = if proxy_port > 0 {
        let synth_url = format!("https://{host_port}");
        validate_fetch_target_url_with_options(&synth_url, allow_lan, true)
            .await
            .map_err(|e| e.to_string())?;
        let doh_client = super::ssrf::safe_proxy_http_client_with_host_and_policy(
            Duration::from_secs(5),
            proxy_host,
            proxy_port,
            allow_lan,
        )?;
        super::ssrf::verify_proxied_hostname_public(&doh_client, &synth_url, allow_lan)
            .await
            .map_err(|e| e.to_string())?;
        dial_via_local_http_proxy(proxy_host, proxy_port, &host_port).await?
    } else {
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|e| e.to_string())?
            .collect();
        let mut safe_addr = None;
        for sa in addrs {
            if is_blocked_ssrf_ip_with_policy(sa.ip(), allow_lan) {
                return Err(format!("blocked SSRF target: address {}", sa.ip()));
            }
            if safe_addr.is_none() {
                safe_addr = Some(sa);
            }
        }
        let target_sa = safe_addr.ok_or_else(|| format!("no IP resolved for {host}"))?;
        tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(target_sa))
            .await
            .map_err(|_| "DoT dial timeout".to_string())?
            .map_err(|e| e.to_string())?
    };

    let connector = TlsConnector::from(shared_dot_tls_config()?);
    let server_name = ServerName::try_from(host.clone())
        .map_err(|_| format!("invalid TLS server name {host}"))?;
    let mut tls_stream = tokio::time::timeout(
        Duration::from_secs(6),
        connector.connect(server_name, raw_conn),
    )
    .await
    .map_err(|_| "DoT TLS handshake timeout".to_string())?
    .map_err(|e| e.to_string())?;

    let mut frame = Vec::with_capacity(2 + wire_query.len());
    frame.extend_from_slice(&(wire_query.len() as u16).to_be_bytes());
    frame.extend_from_slice(&wire_query);
    tokio::time::timeout(Duration::from_secs(5), tls_stream.write_all(&frame))
        .await
        .map_err(|_| "DoT write timeout".to_string())?
        .map_err(|e| e.to_string())?;
    let mut len_buf = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), tls_stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| "DoT read timeout".to_string())?
        .map_err(|e| e.to_string())?;
    let resp_len = u16::from_be_bytes(len_buf) as usize;
    if resp_len == 0 {
        return Err("invalid DoT response length 0".into());
    }
    let mut resp_buf = vec![0u8; resp_len];
    tokio::time::timeout(Duration::from_secs(5), tls_stream.read_exact(&mut resp_buf))
        .await
        .map_err(|_| "DoT response body timeout".to_string())?
        .map_err(|e| e.to_string())?;
    parse_dns_a_response(&resp_buf)
}

pub async fn lookup_proxy_bypass_host(local_dns: &str, host: &str, allow_lan: bool) -> Vec<IpAddr> {
    let raw = local_dns.trim();
    let low = raw.to_ascii_lowercase();
    if low.starts_with("https://") || low.starts_with("h3://") {
        let endpoint = if low.starts_with("h3://") {
            format!("https://{}", &raw[5..])
        } else {
            raw.to_string()
        };
        if super::ssrf::validate_fetch_target_url_sync(&endpoint, allow_lan).is_ok() {
            if let Ok(client) = safe_http_client_with_policy(Duration::from_secs(3), allow_lan) {
                let mut out = Vec::new();
                for qt in [1u16, 28u16] {
                    if let Ok(ips) = query_doh_with_type(&client, &endpoint, host, qt).await {
                        for s in ips {
                            if let Ok(a) = s.parse::<IpAddr>() {
                                out.push(a);
                            }
                        }
                    }
                }
                if !out.is_empty() {
                    return out;
                }
            }
        }
    } else if low.starts_with("tls://") {
        let mut out = Vec::new();
        for qt in [1u16, 28u16] {
            if let Ok(ips) = query_dot_with_type(raw, host, qt, "127.0.0.1", 0, allow_lan).await {
                for s in ips {
                    if let Ok(a) = s.parse::<IpAddr>() {
                        out.push(a);
                    }
                }
            }
        }
        if !out.is_empty() {
            return out;
        }
    } else {
        let stripped = raw.strip_prefix("udp://").unwrap_or(raw);
        if !stripped.is_empty()
            && !stripped.contains("://")
            && !stripped.eq_ignore_ascii_case("local")
        {
            let sa = stripped.parse::<SocketAddr>().ok().or_else(|| {
                stripped
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<IpAddr>()
                    .ok()
                    .map(|ip| SocketAddr::new(ip, 53))
            });
            if let Some(addr) = sa {
                if !is_blocked_ssrf_ip_with_policy(addr.ip(), allow_lan) {
                    let mut out = Vec::new();
                    for qt in [1u16, 28u16] {
                        if let Ok(ips) = query_udp_dns_server(addr, host, qt).await {
                            for s in ips {
                                if let Ok(a) = s.parse::<IpAddr>() {
                                    out.push(a);
                                }
                            }
                        }
                    }
                    if !out.is_empty() {
                        return out;
                    }
                }
            }
        }
    }
    tokio::net::lookup_host((host, 0))
        .await
        .map(|iter| iter.map(|sa| sa.ip()).collect())
        .unwrap_or_default()
}

async fn probe_system_dns(domain: &str) -> DnsProbeStep {
    let start = Instant::now();
    let mut step = DnsProbeStep {
        name: "system".into(),
        server: "OS Default Resolver".into(),
        via_proxy: false,
        latency_ms: 0,
        ips: Vec::new(),
        error: String::new(),
    };
    match tokio::time::timeout(Duration::from_secs(6), tokio::net::lookup_host((domain, 0))).await {
        Ok(Ok(addrs)) => {
            step.latency_ms = start.elapsed().as_millis() as i64;
            let mut seen = HashSet::new();
            for sa in addrs {
                let s = sa.ip().to_string();
                if seen.insert(s.clone()) {
                    step.ips.push(s);
                }
            }
        }
        Ok(Err(e)) => {
            step.latency_ms = start.elapsed().as_millis() as i64;
            step.error = e.to_string();
        }
        Err(_) => {
            step.latency_ms = start.elapsed().as_millis() as i64;
            step.error = "system DNS lookup timed out".into();
        }
    }
    step
}

impl ApiServer {
    async fn probe_configured_dns(
        &self,
        name: &str,
        server_spec: &str,
        domain: &str,
        proxy_port: i32,
    ) -> DnsProbeStep {
        let clean = server_spec.trim();
        let low = clean.to_ascii_lowercase();
        let is_doh = low.starts_with("https://") || low.starts_with("h3://");
        let is_dot = low.starts_with("tls://");
        let mut step = DnsProbeStep {
            name: name.into(),
            server: clean.into(),
            via_proxy: proxy_port > 0 && (is_doh || is_dot),
            latency_ms: 0,
            ips: Vec::new(),
            error: String::new(),
        };
        if clean.is_empty() {
            step.error = "DNS server not configured".into();
            return step;
        }
        let start = Instant::now();
        if low == "local" || low.starts_with("dhcp://") {
            let sys = probe_system_dns(domain).await;
            step.latency_ms = start.elapsed().as_millis() as i64;
            step.ips = sys.ips;
            step.error = sys.error;
            return step;
        }
        let allow_lan = self.allow_lan_subscription_fetch();
        if is_doh {
            let endpoint = if low.starts_with("h3://") {
                format!("https://{}", &clean[5..])
            } else {
                clean.to_string()
            };
            if let Err(e) =
                validate_fetch_target_url_with_options(&endpoint, allow_lan, proxy_port > 0).await
            {
                step.error = e.to_string();
                step.latency_ms = start.elapsed().as_millis() as i64;
                return step;
            }
            let client_res = if proxy_port > 0 {
                self.safe_proxy_http_client(Duration::from_secs(6), proxy_port)
            } else {
                self.safe_http_client(Duration::from_secs(6))
            };
            match client_res {
                Ok(client) => {
                    if proxy_port > 0 {
                        if let Err(e) = super::ssrf::verify_proxied_hostname_public(
                            &client, &endpoint, allow_lan,
                        )
                        .await
                        {
                            step.error = e.to_string();
                            step.latency_ms = start.elapsed().as_millis() as i64;
                            return step;
                        }
                    }
                    match query_doh_with_type(&client, &endpoint, domain, 1).await {
                        Ok(ips) => step.ips = ips,
                        Err(e) => step.error = e,
                    }
                }
                Err(e) => step.error = e,
            }
            step.latency_ms = start.elapsed().as_millis() as i64;
            return step;
        }
        if is_dot {
            let host = self.mixed_proxy_host();
            match query_dot_with_type(clean, domain, 1, &host, proxy_port, allow_lan).await {
                Ok(ips) => step.ips = ips,
                Err(e) => step.error = e,
            }
            step.latency_ms = start.elapsed().as_millis() as i64;
            return step;
        }

        let mut addr = clean.to_string();
        if addr.contains("://") {
            if let Ok(u) = Url::parse(&addr) {
                if let Some(h) = u.host_str() {
                    addr = match u.port() {
                        Some(p) => format!("{h}:{p}"),
                        None => format!("{h}:53"),
                    };
                }
            }
        }
        let sa = addr.parse::<SocketAddr>().ok().or_else(|| {
            addr.trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .ok()
                .map(|ip| SocketAddr::new(ip, 53))
        });
        match sa {
            Some(sock_addr) => {
                if is_blocked_ssrf_ip_with_policy(sock_addr.ip(), allow_lan) {
                    step.error = format!("blocked SSRF target: address {}", sock_addr.ip());
                } else {
                    match query_udp_dns_server(sock_addr, domain, 1).await {
                        Ok(ips) => step.ips = ips,
                        Err(e) => step.error = e,
                    }
                }
            }
            None => step.error = format!("invalid DNS address {clean:?}"),
        }
        step.latency_ms = start.elapsed().as_millis() as i64;
        step
    }
}

fn evaluate_dns_leak(
    profile: &RoutingProfile,
    running: bool,
    sim: &SimulationResult,
    sys_res: &DnsProbeStep,
    local_res: &DnsProbeStep,
    remote_res: &DnsProbeStep,
    magic_note: &str,
) -> (String, Vec<String>) {
    let mut notes = Vec::new();
    let mut status = "safe".to_string();
    if !magic_note.is_empty() {
        notes.push(magic_note.to_string());
    }
    if !running {
        notes.push(
            "Proxy core is currently stopped; DNS requests use the host network directly.".into(),
        );
        return ("info".into(), notes);
    }
    if !profile.hijack_dns_enabled() && profile.mode != "direct" {
        status = "warning".into();
        notes.push("DNS hijacking (hijack_dns) is disabled; apps bypassing the proxy may leak DNS queries to local ISP resolvers.".into());
    } else {
        notes.push("DNS hijacking is enabled for TUN/intercepted traffic.".into());
    }
    if profile.fake_ip {
        let matched_fake = profile
            .fake_ip_v4_range
            .parse::<Ipv4Net>()
            .ok()
            .map(|pfx| {
                sys_res.ips.iter().any(|raw| {
                    raw.parse::<Ipv4Addr>()
                        .map(|a| pfx.contains(&a))
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false);
        if matched_fake {
            notes.push(format!(
                "FakeIP is active and system resolver returned an address inside {}.",
                profile.fake_ip_v4_range
            ));
        } else {
            notes.push(
                "FakeIP is enabled in profile (proxy-path queries are resolved remotely by sing-box)."
                    .into(),
            );
        }
    }
    if sim.outbound != "direct" && sim.action == "route" {
        if !remote_res.error.is_empty() {
            status = "warning".into();
            notes.push(format!(
                "Remote DoH probe via proxy failed: {}",
                remote_res.error
            ));
        } else if !remote_res.ips.is_empty() && !local_res.ips.is_empty() {
            let remote_set: HashSet<&str> = remote_res.ips.iter().map(|s| s.as_str()).collect();
            let overlap = local_res
                .ips
                .iter()
                .any(|ip| remote_set.contains(ip.as_str()));
            if !overlap {
                notes.push("Local DNS and Remote DNS returned distinct IPs (expected for CDN geo-routing or when local ISP DNS differs); proxied connections will use Remote DNS.".into());
            } else {
                notes.push("Remote DNS resolved cleanly via active proxy.".into());
            }
        }
    }
    (status, notes)
}

#[derive(Deserialize, Default)]
pub struct DiagnosticsDnsReq {
    #[serde(default)]
    domain: String,
}

pub async fn handle_diagnostics_dns(
    State(s): State<Arc<ApiServer>>,
    body: axum::body::Bytes,
) -> Result<Json<DnsDiagnosticsResponse>, ApiError> {
    let req: DiagnosticsDnsReq = if body.is_empty() {
        DiagnosticsDnsReq::default()
    } else {
        serde_json::from_slice(&body).map_err(|e| ApiError::bad_request(e.to_string()))?
    };
    let mut domain = req
        .domain
        .trim()
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_string();
    if domain.is_empty() {
        domain = "www.google.com".into();
    }
    if domain.len() > 253
        || domain
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\r' | '\n' | '/' | '\\' | ':' | '@'))
    {
        return Err(ApiError::bad_request("invalid domain name"));
    }

    let profile = s.routing_profile().map_err(ApiError::internal)?;
    let sim = simulate(
        &profile,
        &SimulationInput {
            domain: domain.clone(),
            ..Default::default()
        },
    );
    let orch_st = s.ensure_orchestrator().status();
    let proxy_port = if orch_st.running && orch_st.mixed_port > 0 {
        orch_st.mixed_port
    } else {
        0
    };
    let (sys_res, local_res, remote_res) = tokio::join!(
        probe_system_dns(&domain),
        s.probe_configured_dns("local_dns", &profile.local_dns, &domain, 0),
        s.probe_configured_dns("remote_dns", &profile.remote_dns, &domain, proxy_port),
    );

    let mut magic_note = String::new();
    if let Ok(ts_cfg) = s.tailscale_config(false) {
        if ts_cfg.enabled {
            let ts_status = s.tailscale_runtime_status(&ts_cfg, false);
            let suffix = ts_status
                .magic_dns_suffix
                .trim()
                .to_ascii_lowercase()
                .trim_matches('.')
                .to_string();
            if !suffix.is_empty() && (domain == suffix || domain.ends_with(&format!(".{suffix}"))) {
                magic_note = format!(
                    "Matches Tailscale MagicDNS suffix ({suffix}) -> routed to tailscale-ep"
                );
            } else if domain.ends_with(".ts.net") {
                magic_note = "Matches Tailscale .ts.net domain -> routed to tailscale-ep".into();
            }
        }
    }
    let (leak_status, notes) = evaluate_dns_leak(
        &profile,
        orch_st.running,
        &sim,
        &sys_res,
        &local_res,
        &remote_res,
        &magic_note,
    );
    Ok(Json(DnsDiagnosticsResponse {
        domain,
        checked_at: Utc::now().to_rfc3339(),
        running: orch_st.running,
        routing_mode: profile.mode.clone(),
        hijack_dns: profile.hijack_dns_enabled(),
        fake_ip: profile.fake_ip,
        simulation: sim,
        system_resolver: sys_res,
        local_dns: local_res,
        remote_dns: remote_res,
        tailscale_magic_note: magic_note,
        leak_status,
        notes,
    }))
}

// ---------------------------------------------------------------------------
// App Update Check (/api/app/update-check)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppUpdateAsset {
    pub name: String,
    pub download_url: String,
    pub size: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppUpdateCheckResult {
    pub current_version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub latest_version: String,
    pub has_update: bool,
    pub status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub message: String,
    #[serde(skip_serializing_if = "is_false")]
    pub prerelease: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub release_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub release_notes: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub published_at: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub release_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommended_asset: Option<AppUpdateAsset>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub install_hint: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub assets: Vec<AppUpdateAsset>,
    pub platform: String,
    pub mode: String,
    pub checked_at: String,
}

#[derive(Deserialize)]
struct GhReleasePayload {
    #[serde(default)]
    tag_name: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    published_at: String,
    #[serde(default)]
    assets: Vec<GhReleaseAsset>,
}

#[derive(Deserialize)]
struct GhReleaseAsset {
    #[serde(default)]
    name: String,
    #[serde(default)]
    browser_download_url: String,
    #[serde(default)]
    size: i64,
}

fn parse_semver(raw: &str) -> (i32, i32, i32, String) {
    let mut clean = raw.trim().trim_start_matches('v').trim_start_matches('V');
    if let Some((before, _)) = clean.split_once('+') {
        clean = before;
    }
    let (core, pre) = match clean.split_once('-') {
        Some((c, p)) => (c, p.to_string()),
        None => (clean, String::new()),
    };
    let parts: Vec<&str> = core.split('.').collect();
    let get = |i: usize| -> i32 {
        parts
            .get(i)
            .and_then(|s| s.parse::<i32>().ok())
            .unwrap_or(0)
    };
    (get(0), get(1), get(2), pre)
}

pub fn compare_semver(a: &str, b: &str) -> i32 {
    let (amaj, amin, apat, apre) = parse_semver(a);
    let (bmaj, bmin, bpat, bpre) = parse_semver(b);
    for (x, y) in [(amaj, bmaj), (amin, bmin), (apat, bpat)] {
        if x < y {
            return -1;
        }
        if x > y {
            return 1;
        }
    }
    if apre == bpre {
        return 0;
    }
    if apre.is_empty() {
        return 1;
    }
    if bpre.is_empty() {
        return -1;
    }
    let ap: Vec<&str> = apre.split('.').collect();
    let bp: Vec<&str> = bpre.split('.').collect();
    for i in 0..ap.len().max(bp.len()) {
        match (ap.get(i), bp.get(i)) {
            (None, Some(_)) => return -1,
            (Some(_), None) => return 1,
            (Some(x), Some(y)) => {
                if let (Ok(xi), Ok(yi)) = (x.parse::<i32>(), y.parse::<i32>()) {
                    if xi != yi {
                        return if xi < yi { -1 } else { 1 };
                    }
                } else if x != y {
                    return if x < y { -1 } else { 1 };
                }
            }
            (None, None) => break,
        }
    }
    0
}

fn parse_sha256_sums(body: &[u8]) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for line in String::from_utf8_lossy(body).lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 {
            continue;
        }
        let digest = fields[0].trim().to_ascii_lowercase();
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let raw_name = fields[1].trim().trim_start_matches('*').replace('\\', "/");
        if let Some(name) = raw_name.rsplit('/').next() {
            if !name.is_empty() && name != "." {
                out.insert(name.to_string(), digest);
            }
        }
    }
    out
}

fn pick_recommended_asset(
    assets: &[AppUpdateAsset],
    goos: &str,
    goarch: &str,
    mode: &str,
    is_arch: bool,
) -> Option<AppUpdateAsset> {
    type AssetMatcher = Box<dyn Fn(&str) -> bool>;
    let find_first = |matchers: &[AssetMatcher]| -> Option<AppUpdateAsset> {
        for m in matchers {
            for a in assets {
                if m(&a.name.to_ascii_lowercase()) {
                    return Some(a.clone());
                }
            }
        }
        None
    };
    if mode == MODE_ANDROID || goos == "android" {
        return find_first(&[
            Box::new(|n| n.ends_with(".apk") && n.contains("arm64")),
            Box::new(|n| n.ends_with(".apk")),
        ]);
    }
    if mode == MODE_WEB {
        let arch_tok = if goarch == "arm64" { "arm64" } else { "x64" };
        return find_first(&[
            Box::new(move |n| {
                n.contains("headless") && n.contains(arch_tok) && n.ends_with(".tar.gz")
            }),
            Box::new(|n| n.contains("headless") && n.ends_with(".tar.gz")),
        ]);
    }
    match goos {
        "windows" => find_first(&[
            Box::new(|n| n.ends_with("-full.exe")),
            Box::new(|n| n.ends_with("-full.msi")),
            Box::new(|n| n.ends_with(".exe")),
            Box::new(|n| n.ends_with(".msi")),
        ]),
        "darwin" => find_first(&[
            Box::new(|n| n.ends_with("-full.dmg")),
            Box::new(|n| n.ends_with(".dmg")),
        ]),
        "linux" => {
            if is_arch {
                find_first(&[
                    Box::new(|n| {
                        n.starts_with("prismray-")
                            && !n.starts_with("prismray-server-")
                            && n.ends_with(".pkg.tar.zst")
                    }),
                    Box::new(|n| n.ends_with("-full.appimage")),
                ])
            } else {
                find_first(&[
                    Box::new(|n| n.ends_with("-full.appimage")),
                    Box::new(|n| n.ends_with(".appimage")),
                    Box::new(|n| n.ends_with("-full.deb")),
                    Box::new(|n| n.ends_with(".deb")),
                    Box::new(|n| n.ends_with("-full.rpm")),
                ])
            }
        }
        _ => None,
    }
}

impl ApiServer {
    async fn fetch_github_url(
        &self,
        endpoint: &str,
        accept: &str,
        limit: usize,
    ) -> Result<(u16, Vec<u8>), String> {
        let allow_lan = self.allow_lan_subscription_fetch();
        let do_req = |client: reqwest::Client, via_proxy: bool| {
            let ep = endpoint.to_string();
            let acc = accept.to_string();
            async move {
                let mut current = Url::parse(&ep).map_err(|e| e.to_string())?;
                crate::installer::validate_github_download_url(current.as_str())?;
                for hop in 0..=5usize {
                    if via_proxy {
                        super::ssrf::verify_proxied_hostname_public(
                            &client,
                            current.as_str(),
                            allow_lan,
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    }
                    let mut req = client
                        .get(current.as_str())
                        .header("User-Agent", USER_AGENT);
                    if !acc.is_empty() {
                        req = req.header("Accept", &acc);
                    }
                    let resp = req.send().await.map_err(|e| e.to_string())?;
                    if resp.status().is_redirection() {
                        if hop >= 5 {
                            return Err("too many redirects".into());
                        }
                        if let Some(loc) = resp
                            .headers()
                            .get(reqwest::header::LOCATION)
                            .and_then(|v| v.to_str().ok())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            let next = current.join(loc).map_err(|e| e.to_string())?;
                            crate::installer::validate_github_download_url(next.as_str())?;
                            current = next;
                            continue;
                        }
                    }
                    let code = resp.status().as_u16();
                    let bytes = super::ssrf::read_response_limited(resp, limit).await?;
                    return Ok((code, bytes));
                }
                Err("too many redirects".into())
            }
        };
        let direct = self.safe_http_client(Duration::from_secs(12))?;
        match do_req(direct, false).await {
            Ok(res) => Ok(res),
            Err(err) => {
                let st = self.ensure_orchestrator().status();
                if st.running && st.mixed_port > 0 {
                    if let Ok(proxied) =
                        self.safe_proxy_http_client(Duration::from_secs(12), st.mixed_port)
                    {
                        if let Ok(res) = do_req(proxied, true).await {
                            return Ok(res);
                        }
                    }
                }
                Err(err)
            }
        }
    }

    async fn fetch_latest_app_release(
        &self,
        include_pre: bool,
    ) -> Result<Option<GhReleasePayload>, String> {
        let base = GITHUB_API_BASE.trim_end_matches('/');
        if !include_pre {
            let (code, body) = self
                .fetch_github_url(
                    &format!("{base}/repos/{APP_REPOSITORY}/releases/latest"),
                    "application/vnd.github+json",
                    2 << 20,
                )
                .await?;
            if code == 200 {
                let rel: GhReleasePayload =
                    serde_json::from_slice(&body).map_err(|e| e.to_string())?;
                return Ok(Some(rel));
            }
            if code != 404 {
                return Err(format!("GitHub Releases API returned HTTP {code}"));
            }
        }
        let (code, body) = self
            .fetch_github_url(
                &format!("{base}/repos/{APP_REPOSITORY}/releases?per_page=8"),
                "application/vnd.github+json",
                2 << 20,
            )
            .await?;
        if code == 404 {
            return Ok(None);
        }
        if code != 200 {
            return Err(format!("GitHub Releases API returned HTTP {code}"));
        }
        let list: Vec<GhReleasePayload> =
            serde_json::from_slice(&body).map_err(|e| e.to_string())?;
        Ok(list.into_iter().find(|r| !r.draft))
    }
}

#[derive(Deserialize, Default)]
pub struct AppUpdateQuery {
    #[serde(default)]
    include_prerelease: String,
}

pub async fn handle_app_update_check(
    State(s): State<Arc<ApiServer>>,
    Query(q): Query<AppUpdateQuery>,
) -> Json<AppUpdateCheckResult> {
    let include_pre = q.include_prerelease == "1" || q.include_prerelease == "true";
    let mut result = AppUpdateCheckResult {
        current_version: APP_VERSION.into(),
        latest_version: String::new(),
        has_update: false,
        status: String::new(),
        message: String::new(),
        prerelease: false,
        release_name: String::new(),
        release_notes: String::new(),
        published_at: String::new(),
        release_url: String::new(),
        recommended_asset: None,
        install_hint: String::new(),
        assets: Vec::new(),
        platform: format!("{}/{}", runtime_goos(), rust_arch_as_goarch()),
        mode: s.mode(),
        checked_at: Utc::now().to_rfc3339(),
    };

    let rel = match s.fetch_latest_app_release(include_pre).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            result.status = "no_published_release".into();
            result.release_url = format!("https://github.com/{APP_REPOSITORY}/releases");
            result.message = "No published public release found yet (repository may be private or only draft releases exist).".into();
            return Json(result);
        }
        Err(e) => {
            result.status = "error".into();
            result.message = e;
            return Json(result);
        }
    };

    let latest = rel.tag_name.trim().trim_start_matches('v').to_string();
    result.latest_version = latest.clone();
    result.prerelease = rel.prerelease;
    result.release_name = if rel.name.is_empty() {
        rel.tag_name.clone()
    } else {
        rel.name
    };
    result.release_notes = rel.body.trim().to_string();
    result.published_at = rel.published_at;
    result.release_url = if rel.html_url.is_empty() {
        format!(
            "https://github.com/{APP_REPOSITORY}/releases/tag/{}",
            rel.tag_name
        )
    } else {
        rel.html_url
    };

    let mut sha_by_name = HashMap::new();
    for a in &rel.assets {
        let low = a.name.trim().to_ascii_lowercase();
        if (low == "sha256sums.txt" || low == "checksums.txt" || low.ends_with(".sha256"))
            && !a.browser_download_url.trim().is_empty()
        {
            if let Ok((200, body)) = s
                .fetch_github_url(&a.browser_download_url, "text/plain", 256 << 10)
                .await
            {
                sha_by_name.extend(parse_sha256_sums(&body));
            }
        }
    }

    let assets: Vec<AppUpdateAsset> = rel
        .assets
        .into_iter()
        .filter(|a| !a.name.trim().is_empty() && !a.browser_download_url.trim().is_empty())
        .map(|a| {
            let sha = sha_by_name.get(&a.name).cloned().unwrap_or_default();
            AppUpdateAsset {
                name: a.name,
                download_url: a.browser_download_url,
                size: a.size,
                sha256: sha,
            }
        })
        .collect();
    let is_arch = cfg!(target_os = "linux") && Path::new("/etc/arch-release").exists();
    result.recommended_asset = pick_recommended_asset(
        &assets,
        runtime_goos(),
        rust_arch_as_goarch(),
        &s.mode(),
        is_arch,
    );
    result.assets = assets;
    if compare_semver(APP_VERSION, &latest) < 0 {
        result.has_update = true;
        result.status = "update_available".into();
    } else {
        result.has_update = false;
        result.status = "up_to_date".into();
    }
    Json(result)
}
