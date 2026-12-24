// SPDX-License-Identifier: MPL-2.0

use std::collections::HashMap;

use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Serialize};
use url::Url;

use super::models::{Node, Protocol};
use super::structured::{parse_structured_resilient, parse_vmess_uri};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SubscriptionTrafficMeta {
    pub upload_bytes: i64,
    pub download_bytes: i64,
    pub total_bytes: i64,
    pub expire_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedEntry {
    pub index: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub raw: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SubscriptionImportResult {
    pub nodes: Vec<Node>,
    pub skipped: Vec<SkippedEntry>,
    pub warnings: Vec<String>,
    pub meta: SubscriptionTrafficMeta,
}

pub(crate) fn decode_base64_any(s: &str) -> Result<String, String> {
    let trimmed = s.trim();
    for engine in [
        &general_purpose::STANDARD,
        &general_purpose::STANDARD_NO_PAD,
        &general_purpose::URL_SAFE,
        &general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(bytes) = engine.decode(trimmed) {
            if let Ok(text) = String::from_utf8(bytes) {
                return Ok(text);
            }
        }
    }
    Err("invalid base64".into())
}

pub fn parse_userinfo_header(header: &str) -> SubscriptionTrafficMeta {
    let mut meta = SubscriptionTrafficMeta::default();
    for part in header.split(';') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        let Ok(val) = v.trim().parse::<i64>() else {
            continue;
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "upload" => meta.upload_bytes = val,
            "download" => meta.download_bytes = val,
            "total" => meta.total_bytes = val,
            "expire" => meta.expire_unix = val,
            _ => {}
        }
    }
    meta
}

pub fn parse_subscription(content: &str) -> Result<Vec<Node>, String> {
    let res = parse_subscription_resilient(content)?;
    if let Some(first) = res.skipped.first() {
        return Err(format!(
            "subscription entry {}: {}",
            first.index, first.reason
        ));
    }
    if res.nodes.is_empty() {
        return Err("no supported nodes found".into());
    }
    Ok(res.nodes)
}

pub fn parse_subscription_resilient(content: &str) -> Result<SubscriptionImportResult, String> {
    if content.len() > 4 * 1024 * 1024 {
        return Err("subscription exceeds 4 MiB".into());
    }
    let mut text = content.trim_start_matches('\u{feff}').trim().to_string();
    if text.is_empty() {
        return Err("no supported nodes found".into());
    }
    if !text.contains("://") && !text.contains("[Interface]") {
        if let Ok(decoded) = decode_base64_any(&text) {
            text = decoded;
        }
    }
    let text = text.trim().trim_start_matches('\u{feff}').trim();
    if text.is_empty() {
        return Err("no supported nodes found".into());
    }
    if text.contains("[Interface]") && text.contains("[Peer]") {
        return parse_wireguard_conf_resilient(text);
    }

    let mut structured = text.starts_with('{') || text.starts_with('[') || text.starts_with("---");
    if !structured {
        for line in text.lines() {
            let trimmed = line.trim();
            if [
                "proxies:",
                "outbounds:",
                "endpoints:",
                "servers:",
                "server:",
                "- proxies:",
                "- outbounds:",
            ]
            .iter()
            .any(|k| trimmed.starts_with(k))
            {
                structured = true;
                break;
            }
        }
    }
    if structured {
        return parse_structured_resilient(text);
    }

    let mut res = SubscriptionImportResult::default();
    for (i, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_uri(line) {
            Ok(node) => {
                if node.allow_insecure {
                    res.warnings.push(format!(
                        "Node {:?} skips TLS certificate verification (AllowInsecure)",
                        node.name
                    ));
                }
                res.nodes.push(node);
            }
            Err(reason) => {
                res.skipped.push(SkippedEntry {
                    index: i + 1,
                    name: String::new(),
                    raw: truncate_preview(line, 120),
                    reason,
                });
            }
        }
    }
    if res.nodes.is_empty() && res.skipped.is_empty() {
        return Err("no supported nodes found".into());
    }
    Ok(res)
}

fn truncate_preview(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let head: String = s.chars().take(max).collect();
    format!("{head}...")
}

pub(crate) fn split_csv(raw: &str) -> Vec<String> {
    if raw.trim().is_empty() {
        return vec![];
    }
    raw.split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn query_map(u: &Url) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for (k, v) in u.query_pairs() {
        map.entry(k.into_owned()).or_insert_with(|| v.into_owned());
    }
    map
}

fn query_str(q: &HashMap<String, String>, key: &str) -> String {
    q.get(key).cloned().unwrap_or_default()
}

fn query_bool(q: &HashMap<String, String>, keys: &[&str]) -> bool {
    for k in keys {
        if let Some(v) = q.get(*k) {
            let low = v.trim().to_ascii_lowercase();
            if matches!(low.as_str(), "1" | "true" | "yes") {
                return true;
            }
        }
    }
    false
}

fn decode_fragment(u: &Url) -> String {
    u.fragment().map(percent_decode_lossy).unwrap_or_default()
}

fn percent_decode_lossy(raw: &str) -> String {
    url::form_urlencoded::parse(format!("v={raw}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| raw.to_string())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_userinfo(raw: &str) -> String {
    let mut bytes = Vec::with_capacity(raw.len());
    let b = raw.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(b[i + 1]), hex_nibble(b[i + 2])) {
                bytes.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        bytes.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn hostname_clean(u: &Url) -> String {
    u.host_str()
        .map(|h| h.trim_start_matches('[').trim_end_matches(']').to_string())
        .unwrap_or_default()
}

pub fn parse_uri(uri: &str) -> Result<Node, String> {
    let lower = uri.to_ascii_lowercase();
    if lower.starts_with("vmess://") {
        parse_vmess_uri(uri)
    } else if lower.starts_with("vless://") {
        parse_url_node(uri, Protocol::VLESS)
    } else if lower.starts_with("trojan://") {
        parse_url_node(uri, Protocol::Trojan)
    } else if lower.starts_with("ss://") {
        parse_shadowsocks_uri(uri)
    } else if lower.starts_with("hysteria2://") || lower.starts_with("hy2://") {
        parse_hysteria2_uri(uri)
    } else if lower.starts_with("tuic://") {
        parse_tuic_uri(uri)
    } else if lower.starts_with("anytls://") {
        parse_anytls_uri(uri)
    } else if lower.starts_with("wireguard://") || lower.starts_with("wg://") {
        parse_wireguard_uri(uri)
    } else if lower.starts_with("naive+https://") || lower.starts_with("naive+quic://") {
        parse_naive_uri(uri)
    } else if lower.starts_with("socks5://") || lower.starts_with("socks://") {
        parse_socks_uri(uri)
    } else if lower.starts_with("https://") || lower.starts_with("http://") {
        parse_http_uri(uri)
    } else {
        Err("unsupported URI scheme".into())
    }
}

fn parse_url_node(uri: &str, protocol: Protocol) -> Result<Node, String> {
    let u = Url::parse(uri).map_err(|_| "invalid node URI".to_string())?;
    let user = percent_decode_userinfo(u.username());
    if user.is_empty() {
        return Err("missing node credentials".into());
    }
    let port = u.port().unwrap_or(443) as i32;
    let q = query_map(&u);
    let mut network = query_str(&q, "type").trim().to_ascii_lowercase();
    if network == "splithttp" {
        network = "xhttp".into();
    }
    if network.is_empty() {
        network = "tcp".into();
    }
    let mut security = query_str(&q, "security").trim().to_ascii_lowercase();
    if security.is_empty() {
        security = if protocol == Protocol::Trojan {
            "tls".into()
        } else {
            "none".into()
        };
    }
    let mut fp = query_str(&q, "fp");
    if fp.is_empty() {
        fp = "chrome".into();
    }
    let addr = hostname_clean(&u);
    let mut sni = query_str(&q, "sni");
    if protocol == Protocol::Trojan && sni.is_empty() {
        sni = addr.clone();
    }
    let mut name = decode_fragment(&u);
    if name.is_empty() {
        name = format!("{}-{}", protocol.as_str(), addr);
    }
    let xhttp_extra = {
        let raw = query_str(&q, "extra");
        if raw.trim().is_empty() {
            None
        } else {
            serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(raw.trim()).ok()
        }
    };
    let mut node = Node {
        protocol: protocol.clone(),
        address: addr,
        port,
        name,
        network,
        security,
        allow_insecure: query_bool(&q, &["allowInsecure", "insecure"]),
        flow: query_str(&q, "flow"),
        sni,
        fingerprint: fp,
        alpn: split_csv(&query_str(&q, "alpn")),
        public_key: query_str(&q, "pbk"),
        short_id: query_str(&q, "sid"),
        spider_x: query_str(&q, "spx"),
        mldsa65_verify: query_str(&q, "pqv"),
        vless_encryption: query_str(&q, "encryption"),
        path: query_str(&q, "path"),
        host: query_str(&q, "host"),
        service_name: query_str(&q, "serviceName"),
        xhttp_mode: query_str(&q, "mode"),
        xhttp_extra,
        ..Default::default()
    };
    if protocol == Protocol::VLESS {
        node.uuid = user;
    } else {
        node.password = user;
    }
    node.validate()?;
    Ok(node)
}

pub fn parse_shadowsocks_uri(uri: &str) -> Result<Node, String> {
    let mut part = if uri
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case("ss://"))
    {
        uri[5..].to_string()
    } else {
        uri.to_string()
    };
    let mut name = String::new();
    if let Some(idx) = part.find('#') {
        name = percent_decode_userinfo(&part[idx + 1..]);
        part.truncate(idx);
    }
    if !part.contains('@') {
        part = decode_base64_any(&part)?;
    }
    let u =
        Url::parse(&format!("ss://{part}")).map_err(|_| "invalid Shadowsocks URI".to_string())?;
    let q = query_map(&u);
    if !query_str(&q, "plugin").is_empty() {
        return Err("Shadowsocks plugins are not supported".into());
    }
    let raw_user = percent_decode_userinfo(u.username());
    let (method, password) = if let Some(pass) = u.password() {
        (raw_user, percent_decode_userinfo(pass))
    } else {
        let decoded = decode_base64_any(&raw_user)
            .map_err(|_| "invalid Shadowsocks credentials".to_string())?;
        let (m, p) = decoded
            .split_once(':')
            .ok_or_else(|| "invalid Shadowsocks credentials".to_string())?;
        (m.to_string(), p.to_string())
    };
    let addr = hostname_clean(&u);
    let port = u.port().unwrap_or(443) as i32;
    if name.is_empty() {
        name = format!("SS-{addr}");
    }
    let node = Node {
        protocol: Protocol::Shadowsocks,
        address: addr,
        port,
        name,
        method,
        password,
        uot: query_bool(&q, &["uot", "udp-over-tcp"]),
        network: "tcp".into(),
        security: "none".into(),
        ..Default::default()
    };
    node.validate()?;
    Ok(node)
}

pub fn parse_hysteria2_uri(uri: &str) -> Result<Node, String> {
    let normalized = if uri
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("hy2://"))
    {
        format!("hysteria2://{}", &uri[6..])
    } else {
        uri.to_string()
    };
    let u = Url::parse(&normalized).map_err(|_| "invalid Hysteria2 URI".to_string())?;
    let mut password = percent_decode_userinfo(u.username());
    if password.is_empty() {
        return Err("invalid Hysteria2 URI".into());
    }
    if let Some(p) = u.password().filter(|p| !p.is_empty()) {
        password = format!("{password}:{}", percent_decode_userinfo(p));
    }
    let addr = hostname_clean(&u);
    let port = u.port().unwrap_or(443) as i32;
    let q = query_map(&u);
    let mut sni = query_str(&q, "sni");
    if sni.is_empty() {
        sni = addr.clone();
    }
    let mut name = decode_fragment(&u);
    if name.is_empty() {
        name = format!("Hy2-{addr}");
    }
    let node = Node {
        protocol: Protocol::Hysteria2,
        name,
        address: addr,
        port,
        password,
        security: "tls".into(),
        sni,
        allow_insecure: query_bool(&q, &["insecure", "allowInsecure"]),
        alpn: split_csv(&query_str(&q, "alpn")),
        obfs_type: query_str(&q, "obfs"),
        obfs_password: query_str(&q, "obfs-password"),
        hop_ports: query_str(&q, "mport"),
        hop_interval: query_str(&q, "hop-interval"),
        up_mbps: query_str(&q, "upmbps").parse().unwrap_or(0),
        down_mbps: query_str(&q, "downmbps").parse().unwrap_or(0),
        ..Default::default()
    };
    node.validate()?;
    Ok(node)
}

pub fn parse_tuic_uri(uri: &str) -> Result<Node, String> {
    let u = Url::parse(uri).map_err(|_| "invalid TUIC URI".to_string())?;
    let uuid = percent_decode_userinfo(u.username());
    if uuid.is_empty() {
        return Err("invalid TUIC URI".into());
    }
    let password = u
        .password()
        .map(percent_decode_userinfo)
        .unwrap_or_default();
    let addr = hostname_clean(&u);
    let port = u.port().unwrap_or(443) as i32;
    let q = query_map(&u);
    let cc = {
        let v = query_str(&q, "congestion_control")
            .trim()
            .to_ascii_lowercase();
        if v.is_empty() {
            "bbr".into()
        } else {
            v
        }
    };
    let relay = {
        let v = query_str(&q, "udp_relay_mode").trim().to_ascii_lowercase();
        if v.is_empty() {
            "native".into()
        } else {
            v
        }
    };
    let mut sni = query_str(&q, "sni");
    if sni.is_empty() {
        sni = addr.clone();
    }
    let mut name = decode_fragment(&u);
    if name.is_empty() {
        name = format!("TUIC-{addr}");
    }
    let node = Node {
        protocol: Protocol::TUIC,
        name,
        address: addr,
        port,
        uuid,
        password,
        security: "tls".into(),
        sni,
        allow_insecure: query_bool(&q, &["allow_insecure", "insecure", "allowInsecure"]),
        alpn: split_csv(&query_str(&q, "alpn")),
        congestion_control: cc,
        udp_relay_mode: relay,
        zero_rtt_handshake: query_bool(&q, &["zero_rtt", "reduce_rtt"]),
        ..Default::default()
    };
    node.validate()?;
    Ok(node)
}

pub fn parse_anytls_uri(uri: &str) -> Result<Node, String> {
    let u = Url::parse(uri).map_err(|_| "invalid AnyTLS URI".to_string())?;
    let password = percent_decode_userinfo(u.username());
    if password.is_empty() {
        return Err("invalid AnyTLS URI".into());
    }
    let addr = hostname_clean(&u);
    let port = u.port().unwrap_or(443) as i32;
    let q = query_map(&u);
    let mut sni = query_str(&q, "sni");
    if sni.is_empty() {
        sni = addr.clone();
    }
    let mut fp = query_str(&q, "fp");
    if fp.is_empty() {
        fp = "chrome".into();
    }
    let mut name = decode_fragment(&u);
    if name.is_empty() {
        name = format!("AnyTLS-{addr}");
    }
    let node = Node {
        protocol: Protocol::AnyTLS,
        name,
        address: addr,
        port,
        password,
        security: "tls".into(),
        sni,
        fingerprint: fp,
        allow_insecure: query_bool(&q, &["insecure", "allowInsecure"]),
        alpn: split_csv(&query_str(&q, "alpn")),
        ..Default::default()
    };
    node.validate()?;
    Ok(node)
}

pub fn parse_wireguard_uri(uri: &str) -> Result<Node, String> {
    let u = Url::parse(uri).map_err(|_| "invalid WireGuard URI".to_string())?;
    let private_key = percent_decode_userinfo(u.username());
    if private_key.is_empty() {
        return Err("invalid WireGuard URI".into());
    }
    let addr = hostname_clean(&u);
    let port = u.port().unwrap_or(51820) as i32;
    let q = query_map(&u);
    let mtu = query_str(&q, "mtu").parse::<i32>().unwrap_or(0);
    let mtu = if mtu > 0 { mtu } else { 1408 };
    let mut addrs = split_csv(&query_str(&q, "address"));
    if addrs.is_empty() {
        addrs = vec!["10.0.0.2/32".into()];
    }
    let reserved = split_csv(&query_str(&q, "reserved"))
        .into_iter()
        .filter_map(|s| s.parse::<u8>().ok())
        .collect();
    let mut peer_pk = query_str(&q, "publickey");
    if peer_pk.is_empty() {
        peer_pk = query_str(&q, "public_key");
    }
    let mut name = decode_fragment(&u);
    if name.is_empty() {
        name = format!("WG-{addr}");
    }
    let node = Node {
        protocol: Protocol::WireGuard,
        name,
        address: addr,
        port,
        security: "none".into(),
        private_key,
        peer_public_key: peer_pk,
        pre_shared_key: query_str(&q, "presharedkey"),
        local_addresses: addrs,
        reserved,
        mtu,
        ..Default::default()
    };
    node.validate()?;
    Ok(node)
}

pub fn parse_naive_uri(uri: &str) -> Result<Node, String> {
    let (quic, rest) = if uri
        .get(..13)
        .is_some_and(|p| p.eq_ignore_ascii_case("naive+quic://"))
    {
        (true, &uri[13..])
    } else if uri
        .get(..14)
        .is_some_and(|p| p.eq_ignore_ascii_case("naive+https://"))
    {
        (false, &uri[14..])
    } else {
        return Err("invalid NaiveProxy URI".to_string());
    };
    let trimmed = format!("https://{rest}");
    let u = Url::parse(&trimmed).map_err(|_| "invalid NaiveProxy URI".to_string())?;
    let addr = hostname_clean(&u);
    let port = u.port().unwrap_or(443) as i32;
    let q = query_map(&u);
    let mut sni = query_str(&q, "sni");
    if sni.is_empty() {
        sni = addr.clone();
    }
    let mut name = decode_fragment(&u);
    if name.is_empty() {
        name = format!("Naive-{addr}");
    }
    let node = Node {
        protocol: Protocol::Naive,
        name,
        address: addr,
        port,
        username: percent_decode_userinfo(u.username()),
        password: u
            .password()
            .map(percent_decode_userinfo)
            .unwrap_or_default(),
        naive_quic: quic,
        security: "tls".into(),
        sni,
        allow_insecure: query_bool(&q, &["insecure", "allowInsecure"]),
        ..Default::default()
    };
    node.validate()?;
    Ok(node)
}

pub fn parse_socks_uri(uri: &str) -> Result<Node, String> {
    let u = Url::parse(uri).map_err(|_| "invalid SOCKS URI".to_string())?;
    let addr = hostname_clean(&u);
    let port = u.port().unwrap_or(1080) as i32;
    let mut name = decode_fragment(&u);
    if name.is_empty() {
        name = format!("SOCKS-{addr}");
    }
    let node = Node {
        protocol: Protocol::Socks,
        name,
        address: addr,
        port,
        username: percent_decode_userinfo(u.username()),
        password: u
            .password()
            .map(percent_decode_userinfo)
            .unwrap_or_default(),
        security: "none".into(),
        network: "tcp".into(),
        ..Default::default()
    };
    node.validate()?;
    Ok(node)
}

pub fn parse_http_uri(uri: &str) -> Result<Node, String> {
    let u = Url::parse(uri).map_err(|_| "invalid HTTP proxy URI".to_string())?;
    let is_https = u.scheme().eq_ignore_ascii_case("https");
    let addr = hostname_clean(&u);
    let port = u.port().unwrap_or(if is_https { 443 } else { 80 }) as i32;
    let q = query_map(&u);
    let mut name = decode_fragment(&u);
    if name.is_empty() {
        name = format!("HTTP-{addr}");
    }
    let node = Node {
        protocol: Protocol::HTTP,
        name,
        address: addr,
        port,
        username: percent_decode_userinfo(u.username()),
        password: u
            .password()
            .map(percent_decode_userinfo)
            .unwrap_or_default(),
        security: if is_https {
            "tls".into()
        } else {
            "none".into()
        },
        sni: query_str(&q, "sni"),
        allow_insecure: query_bool(&q, &["insecure", "allowInsecure"]),
        network: "tcp".into(),
        ..Default::default()
    };
    node.validate()?;
    Ok(node)
}

fn parse_wireguard_conf_resilient(content: &str) -> Result<SubscriptionImportResult, String> {
    let mut n = Node {
        protocol: Protocol::WireGuard,
        security: "none".into(),
        local_addresses: vec!["10.0.0.2/32".into()],
        mtu: 1408,
        ..Default::default()
    };
    let mut section = String::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].to_ascii_lowercase();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match section.as_str() {
            "interface" => match key.as_str() {
                "privatekey" => n.private_key = val.to_string(),
                "address" => n.local_addresses = split_csv(val),
                "mtu" => {
                    if let Ok(m) = val.parse::<i32>() {
                        if m > 0 {
                            n.mtu = m;
                        }
                    }
                }
                _ => {}
            },
            "peer" => match key.as_str() {
                "publickey" => n.peer_public_key = val.to_string(),
                "presharedkey" => n.pre_shared_key = val.to_string(),
                "endpoint" => {
                    if let Ok((host, port)) = split_host_port(val) {
                        n.address = host;
                        n.port = port;
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
    if n.name.is_empty() {
        n.name = format!("WireGuard-{}", n.address);
    }
    n.validate()
        .map_err(|e| format!("invalid WireGuard config: {e}"))?;
    Ok(SubscriptionImportResult {
        nodes: vec![n],
        skipped: vec![],
        warnings: vec![],
        meta: SubscriptionTrafficMeta::default(),
    })
}

fn split_host_port(endpoint: &str) -> Result<(String, i32), String> {
    let ep = endpoint.trim();
    if ep.starts_with('[') {
        let end = ep
            .rfind("]:")
            .ok_or_else(|| "invalid IPv6 endpoint".to_string())?;
        let port = ep[end + 2..]
            .parse::<i32>()
            .map_err(|_| "invalid port".to_string())?;
        return Ok((ep[1..end].to_string(), port));
    }
    let idx = ep.rfind(':').ok_or_else(|| "missing port".to_string())?;
    let port = ep[idx + 1..]
        .parse::<i32>()
        .map_err(|_| "invalid port".to_string())?;
    Ok((ep[..idx].to_string(), port))
}
