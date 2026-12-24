// SPDX-License-Identifier: MPL-2.0

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use super::models::{Node, Protocol};
use super::parser::{decode_base64_any, split_csv, SkippedEntry, SubscriptionImportResult};

fn as_obj(v: Option<&Value>) -> Option<&Map<String, Value>> {
    v.and_then(|x| x.as_object())
}

fn as_arr(v: Option<&Value>) -> &[Value] {
    v.and_then(|x| x.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn val_str(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(other) => other.to_string(),
    }
}

fn field_str(m: &Map<String, Value>, key: &str) -> String {
    val_str(m.get(key))
}

fn field_num(m: &Map<String, Value>, key: &str) -> i32 {
    match m.get(key) {
        None | Some(Value::Null) => 0,
        Some(Value::Number(n)) => n.as_i64().unwrap_or(-1) as i32,
        Some(Value::String(s)) => s.trim().parse::<i32>().unwrap_or(-1),
        _ => -1,
    }
}

fn field_yes(m: &Map<String, Value>, key: &str) -> bool {
    match m.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64() == Some(1),
        Some(Value::String(s)) => matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1"),
        _ => false,
    }
}

fn field_str_list(m: &Map<String, Value>, key: &str) -> Vec<String> {
    match m.get(key) {
        Some(Value::Array(arr)) => arr
            .iter()
            .map(|v| val_str(Some(v)).trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Some(Value::String(s)) => split_csv(s),
        _ => vec![],
    }
}

fn field_string_map(m: &Map<String, Value>, key: &str) -> Option<BTreeMap<String, String>> {
    let sub = as_obj(m.get(key))?;
    if sub.is_empty() {
        return None;
    }
    let mut out = BTreeMap::new();
    for (k, v) in sub {
        out.insert(k.clone(), val_str(Some(v)));
    }
    Some(out)
}

fn finish_node(mut n: Node) -> Result<Node, String> {
    if n.protocol != Protocol::VLESS && !n.flow.is_empty() {
        return Err("flow is supported only for VLESS".into());
    }
    if n.protocol == Protocol::Shadowsocks && n.method.is_empty() {
        return Err("Shadowsocks method is required".into());
    }
    if n.network.is_empty() {
        n.network = "tcp".into();
    }
    if n.network == "splithttp" {
        n.network = "xhttp".into();
    }
    if n.security.is_empty() {
        n.security = match n.protocol {
            Protocol::Trojan
            | Protocol::Hysteria2
            | Protocol::TUIC
            | Protocol::AnyTLS
            | Protocol::Naive => "tls".into(),
            _ => "none".into(),
        };
    }
    if !matches!(n.security.as_str(), "none" | "tls" | "reality") {
        return Err(format!("unsupported TLS mode {:?}", n.security));
    }
    if n.fingerprint.is_empty()
        && matches!(
            n.protocol,
            Protocol::VLESS | Protocol::VMess | Protocol::Trojan | Protocol::AnyTLS
        )
    {
        n.fingerprint = "chrome".into();
    }
    if n.name.is_empty() {
        n.name = format!("{}-{}", n.protocol.as_str(), n.address);
    }
    n.validate()?;
    Ok(n)
}

const MAX_YAML_DECODED_BYTES: usize = 16 << 20;
const MAX_YAML_VALUE_NODES: usize = 200_000;
const MAX_YAML_DEPTH: usize = 32;

struct YamlBudget {
    remaining_bytes: usize,
    remaining_nodes: usize,
}

impl YamlBudget {
    fn new() -> Self {
        Self {
            remaining_bytes: MAX_YAML_DECODED_BYTES,
            remaining_nodes: MAX_YAML_VALUE_NODES,
        }
    }

    fn charge_node<E: serde::de::Error>(&mut self) -> Result<(), E> {
        if self.remaining_nodes == 0 {
            return Err(E::custom("YAML subscription exceeds node budget"));
        }
        self.remaining_nodes -= 1;
        Ok(())
    }

    fn charge_bytes<E: serde::de::Error>(&mut self, n: usize) -> Result<(), E> {
        if n > self.remaining_bytes {
            return Err(E::custom(
                "YAML subscription exceeds memory expansion limit",
            ));
        }
        self.remaining_bytes -= n;
        Ok(())
    }
}

struct BoundedYamlSeed<'a> {
    budget: &'a std::cell::RefCell<YamlBudget>,
    depth: usize,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedYamlSeed<'_> {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if self.depth > MAX_YAML_DEPTH {
            return Err(serde::de::Error::custom(
                "YAML subscription nesting too deep",
            ));
        }
        self.budget.borrow_mut().charge_node()?;
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for BoundedYamlSeed<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a bounded YAML value")
    }

    fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
        Ok(serde_json::Number::from_f64(v)
            .map(Value::Number)
            .unwrap_or(Value::Null))
    }

    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
        self.budget.borrow_mut().charge_bytes(v.len())?;
        Ok(Value::String(v.to_string()))
    }

    fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
        self.budget.borrow_mut().charge_bytes(v.len())?;
        Ok(Value::String(v))
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        serde::de::DeserializeSeed::deserialize(
            BoundedYamlSeed {
                budget: self.budget,
                depth: self.depth + 1,
            },
            deserializer,
        )
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out = Vec::new();
        while let Some(elem) = seq.next_element_seed(BoundedYamlSeed {
            budget: self.budget,
            depth: self.depth + 1,
        })? {
            out.push(elem);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut out = serde_json::Map::new();
        while let Some(k) = map.next_key_seed(BoundedYamlSeed {
            budget: self.budget,
            depth: self.depth + 1,
        })? {
            let key_str = match k {
                Value::String(s) => s,
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                other => other.to_string(),
            };
            let v = map.next_value_seed(BoundedYamlSeed {
                budget: self.budget,
                depth: self.depth + 1,
            })?;
            out.insert(key_str, v);
        }
        Ok(Value::Object(out))
    }
}

fn is_yaml_anchor_or_alias_token(tok: &str, sigil: char) -> bool {
    let Some(rest) = tok.strip_prefix(sigil) else {
        return false;
    };
    let Some(first) = rest.chars().next() else {
        return false;
    };
    !first.is_whitespace() && !matches!(first, ',' | '[' | ']' | '{' | '}' | ':' | '#' | '"' | '\'')
}

fn count_yaml_anchors_and_aliases(content: &str) -> (usize, usize, usize) {
    let mut doc_count = 0usize;
    let mut anchor_count = 0usize;
    let mut alias_count = 0usize;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed == "---" {
            doc_count += 1;
        }
        if trimmed.starts_with('#') {
            continue;
        }
        // Walk characters skipping single/double quoted literals and comments.
        let mut chars = trimmed.chars().peekable();
        let mut in_single = false;
        let mut in_double = false;
        let mut token = String::new();
        let mut flush_token = |tok: &mut String| {
            if !tok.is_empty() {
                if is_yaml_anchor_or_alias_token(tok, '&') {
                    anchor_count += 1;
                } else if is_yaml_anchor_or_alias_token(tok, '*') {
                    alias_count += 1;
                }
                tok.clear();
            }
        };
        while let Some(c) = chars.next() {
            if in_single {
                if c == '\'' {
                    if chars.peek() == Some(&'\'') {
                        let _ = chars.next();
                    } else {
                        in_single = false;
                    }
                }
                continue;
            }
            if in_double {
                if c == '\\' {
                    let _ = chars.next();
                } else if c == '"' {
                    in_double = false;
                }
                continue;
            }
            match c {
                '\'' => {
                    flush_token(&mut token);
                    in_single = true;
                }
                '"' => {
                    flush_token(&mut token);
                    in_double = true;
                }
                '#' if token.is_empty() => break,
                ch if ch.is_whitespace() || matches!(ch, ',' | '[' | ']' | '{' | '}') => {
                    flush_token(&mut token);
                }
                ch => token.push(ch),
            }
        }
        flush_token(&mut token);
    }
    (doc_count, anchor_count, alias_count)
}

pub(crate) fn parse_structured_resilient(
    content: &str,
) -> Result<SubscriptionImportResult, String> {
    // Reject multiple YAML documents explicitly (matching Go yaml.NewDecoder extra check).
    let root: Value = serde_json::from_str(content).or_else(|_| {
        let (doc_count, anchor_count, alias_count) = count_yaml_anchors_and_aliases(content);
        if doc_count > 1 {
            return Err("multiple YAML documents are not supported".to_string());
        }
        if anchor_count > 64 || alias_count > 256 {
            return Err("YAML subscription contains excessive anchors/aliases".to_string());
        }
        use serde::de::DeserializeSeed;
        let budget = std::cell::RefCell::new(YamlBudget::new());
        let de = serde_yaml_ng::Deserializer::from_str(content);
        BoundedYamlSeed {
            budget: &budget,
            depth: 0,
        }
        .deserialize(de)
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("budget") || msg.contains("expansion limit") || msg.contains("too deep")
            {
                msg
            } else {
                "invalid JSON/YAML subscription".to_string()
            }
        })
    })?;

    let mut res = SubscriptionImportResult::default();
    extract_resilient(&root, 0, &mut res)?;
    if res.nodes.len() > 10000 {
        return Err("too many subscription nodes".into());
    }
    if res.nodes.is_empty() && res.skipped.is_empty() {
        return Err("no supported nodes found".into());
    }
    Ok(res)
}

fn extract_resilient(
    root: &Value,
    depth: usize,
    res: &mut SubscriptionImportResult,
) -> Result<(), String> {
    if depth > 8 {
        return Err("subscription nesting too deep".into());
    }
    if let Some(arr) = root.as_array() {
        for item in arr {
            extract_resilient(item, depth + 1, res)?;
        }
        return Ok(());
    }
    let Some(m) = root.as_object() else {
        return Err(
            "unrecognized subscription object (expected proxies, outbounds, endpoints, or servers)"
                .into(),
        );
    };

    let (list, endpoints, format): (Vec<&Value>, Vec<&Value>, &str) = if m.contains_key("proxies") {
        (as_arr(m.get("proxies")).iter().collect(), vec![], "clash")
    } else if m.contains_key("outbounds") || m.contains_key("endpoints") {
        (
            as_arr(m.get("outbounds")).iter().collect(),
            as_arr(m.get("endpoints")).iter().collect(),
            "outbound",
        )
    } else if m.contains_key("servers") {
        (as_arr(m.get("servers")).iter().collect(), vec![], "sip008")
    } else if m.contains_key("server") && m.contains_key("server_port") {
        (vec![root], vec![], "sip008")
    } else {
        return Err(
            "unrecognized subscription object (expected proxies, outbounds, endpoints, or servers)"
                .into(),
        );
    };

    if list.len() + endpoints.len() + res.nodes.len() + res.skipped.len() > 10000 {
        return Err("too many subscription nodes".into());
    }

    let empty_map = Map::new();
    let mut process = |idx: usize, kind: &str, entry: &Map<String, Value>| {
        let parsed: Result<Option<Node>, String> = match kind {
            "clash" => clash_node(entry).map(Some),
            "sip008" => Ok(Some(Node {
                protocol: Protocol::Shadowsocks,
                address: field_str(entry, "server"),
                port: field_num(entry, "server_port"),
                name: field_str(entry, "remarks"),
                method: field_str(entry, "method"),
                password: field_str(entry, "password"),
                ..Default::default()
            })),
            "endpoint" => sing_endpoint(entry).map(Some),
            "outbound" => {
                if entry.contains_key("protocol") {
                    xray_node(entry)
                } else {
                    sing_node(entry)
                }
            }
            _ => Ok(None),
        };
        let final_res = match parsed {
            Ok(Some(n)) => finish_node(n).map(Some),
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        };
        match final_res {
            Ok(Some(n)) => {
                if n.allow_insecure {
                    res.warnings.push(format!(
                        "Node {:?} skips TLS certificate verification (AllowInsecure)",
                        n.name
                    ));
                }
                res.nodes.push(n);
            }
            Ok(None) => {}
            Err(reason) => {
                let mut name = field_str(entry, "name");
                if name.is_empty() {
                    name = field_str(entry, "tag");
                }
                res.skipped.push(SkippedEntry {
                    index: idx,
                    name,
                    raw: String::new(),
                    reason,
                });
            }
        }
    };

    for (i, v) in list.iter().enumerate() {
        process(i + 1, format, v.as_object().unwrap_or(&empty_map));
    }
    for (i, v) in endpoints.iter().enumerate() {
        process(
            list.len() + i + 1,
            "endpoint",
            v.as_object().unwrap_or(&empty_map),
        );
    }
    Ok(())
}

fn clash_node(m: &Map<String, Value>) -> Result<Node, String> {
    let raw_type = field_str(m, "type").trim().to_ascii_lowercase();
    let proto_str = match raw_type.as_str() {
        "ss" => "shadowsocks",
        "hy2" => "hysteria2",
        "socks5" => "socks",
        other => other,
    };
    let protocol = Protocol::from_str_lossy(proto_str);
    let cipher_val = field_str(m, "cipher");
    let mut n = Node {
        protocol: protocol.clone(),
        name: field_str(m, "name"),
        address: field_str(m, "server"),
        port: field_num(m, "port"),
        uuid: field_str(m, "uuid"),
        username: field_str(m, "username"),
        password: field_str(m, "password"),
        method: if protocol == Protocol::Shadowsocks {
            cipher_val.clone()
        } else {
            String::new()
        },
        cipher: if protocol == Protocol::Shadowsocks {
            String::new()
        } else {
            cipher_val
        },
        alter_id: field_num(m, "alterId"),
        flow: field_str(m, "flow"),
        uot: field_yes(m, "udp-over-tcp"),
        network: field_str(m, "network").trim().to_ascii_lowercase(),
        sni: {
            let s = field_str(m, "servername");
            if s.is_empty() {
                field_str(m, "sni")
            } else {
                s
            }
        },
        fingerprint: field_str(m, "client-fingerprint"),
        allow_insecure: field_yes(m, "skip-cert-verify"),
        alpn: field_str_list(m, "alpn"),
        ..Default::default()
    };
    if field_yes(m, "tls") || matches!(proto_str, "trojan" | "hysteria2" | "tuic" | "anytls") {
        n.security = "tls".into();
    }
    if let Some(reality) = as_obj(m.get("reality-opts")) {
        if !reality.is_empty() {
            n.security = "reality".into();
            n.public_key = field_str(reality, "public-key");
            n.short_id = field_str(reality, "short-id");
        }
    }
    if let Some(ws) = as_obj(m.get("ws-opts")) {
        if !ws.is_empty() {
            n.path = field_str(ws, "path");
            if let Some(headers) = field_string_map(ws, "headers") {
                if let Some(h) = headers.get("Host") {
                    n.host = h.clone();
                }
                n.ws_headers = Some(headers);
            }
            let med = field_num(ws, "max-early-data");
            if med > 0 {
                n.early_data = med;
            }
            n.early_data_header = field_str(ws, "early-data-header-name");
        }
    }
    if let Some(grpc) = as_obj(m.get("grpc-opts")) {
        if !grpc.is_empty() {
            n.service_name = field_str(grpc, "grpc-service-name");
        }
    }
    match n.protocol {
        Protocol::Hysteria2 => {
            n.obfs_type = field_str(m, "obfs");
            n.obfs_password = field_str(m, "obfs-password");
            n.hop_ports = field_str(m, "ports");
            let up = field_num(m, "up");
            if up > 0 {
                n.up_mbps = up;
            }
            let down = field_num(m, "down");
            if down > 0 {
                n.down_mbps = down;
            }
        }
        Protocol::TUIC => {
            n.congestion_control = field_str(m, "congestion-controller");
            n.udp_relay_mode = field_str(m, "udp-relay-mode");
            n.zero_rtt_handshake = field_yes(m, "reduce-rtt");
        }
        Protocol::WireGuard => {
            n.private_key = field_str(m, "private-key");
            n.peer_public_key = field_str(m, "public-key");
            n.pre_shared_key = field_str(m, "preshared-key");
            let ip = field_str(m, "ip");
            if !ip.is_empty() {
                n.local_addresses = vec![format!("{ip}/32")];
            }
            let mtu = field_num(m, "mtu");
            if mtu > 0 {
                n.mtu = mtu;
            }
        }
        _ => {}
    }
    Ok(n)
}

fn sing_endpoint(m: &Map<String, Value>) -> Result<Node, String> {
    let t = field_str(m, "type");
    if !t.eq_ignore_ascii_case("wireguard") {
        return Err(format!("unsupported sing-box endpoint {t:?}"));
    }
    let mtu = field_num(m, "mtu");
    let mut n = Node {
        protocol: Protocol::WireGuard,
        name: field_str(m, "tag"),
        private_key: field_str(m, "private_key"),
        local_addresses: field_str_list(m, "address"),
        mtu: if mtu > 0 { mtu } else { 1408 },
        security: "none".into(),
        ..Default::default()
    };
    if let Some(peer) = as_arr(m.get("peers")).first().and_then(|v| v.as_object()) {
        n.address = field_str(peer, "address");
        n.port = field_num(peer, "port");
        n.peer_public_key = field_str(peer, "public_key");
        n.pre_shared_key = field_str(peer, "pre_shared_key");
        for r in as_arr(peer.get("reserved")) {
            if let Some(rv) = r.as_i64() {
                if (0..=255).contains(&rv) {
                    n.reserved.push(rv as u8);
                }
            }
        }
    }
    Ok(n)
}

fn sing_node(m: &Map<String, Value>) -> Result<Option<Node>, String> {
    let proto = field_str(m, "type").trim().to_ascii_lowercase();
    match proto.as_str() {
        "direct" | "block" | "dns" | "selector" | "urltest" => return Ok(None),
        "wireguard" => return sing_endpoint(m).map(Some),
        _ => {}
    }
    let empty_map = Map::new();
    let obfs = as_obj(m.get("obfs")).unwrap_or(&empty_map);
    let mut n = Node {
        protocol: Protocol::from_str_lossy(&proto),
        name: field_str(m, "tag"),
        address: field_str(m, "server"),
        port: field_num(m, "server_port"),
        uuid: field_str(m, "uuid"),
        username: field_str(m, "username"),
        password: field_str(m, "password"),
        method: field_str(m, "method"),
        cipher: field_str(m, "security"),
        alter_id: field_num(m, "alter_id"),
        flow: field_str(m, "flow"),
        uot: field_yes(m, "udp_over_tcp"),
        obfs_password: field_str(obfs, "password"),
        obfs_type: field_str(obfs, "type"),
        hop_ports: field_str_list(m, "server_ports").join(","),
        hop_interval: field_str(m, "hop_interval"),
        up_mbps: field_num(m, "up_mbps"),
        down_mbps: field_num(m, "down_mbps"),
        congestion_control: field_str(m, "congestion_control"),
        udp_relay_mode: field_str(m, "udp_relay_mode"),
        zero_rtt_handshake: field_yes(m, "zero_rtt_handshake"),
        heartbeat: field_str(m, "heartbeat"),
        idle_session_check_interval: field_str(m, "idle_session_check_interval"),
        idle_session_timeout: field_str(m, "idle_session_timeout"),
        min_idle_session: field_num(m, "min_idle_session"),
        naive_quic: field_yes(m, "quic"),
        extra_headers: field_string_map(m, "extra_headers"),
        ..Default::default()
    };
    if let Some(tls) = as_obj(m.get("tls")) {
        if field_yes(tls, "enabled") {
            n.security = "tls".into();
            n.sni = field_str(tls, "server_name");
            if let Some(utls) = as_obj(tls.get("utls")) {
                n.fingerprint = field_str(utls, "fingerprint");
            }
            n.allow_insecure = field_yes(tls, "insecure");
            n.alpn = field_str_list(tls, "alpn");
            if let Some(reality) = as_obj(tls.get("reality")) {
                if field_yes(reality, "enabled") {
                    n.security = "reality".into();
                    n.public_key = field_str(reality, "public_key");
                    n.short_id = field_str(reality, "short_id");
                }
            }
        }
    }
    if let Some(transport) = as_obj(m.get("transport")) {
        if !transport.is_empty() {
            n.network = field_str(transport, "type").trim().to_ascii_lowercase();
            n.path = field_str(transport, "path");
            n.service_name = field_str(transport, "service_name");
            if let Some(headers) = field_string_map(transport, "headers") {
                if let Some(h) = headers.get("Host") {
                    n.host = h.clone();
                }
                n.ws_headers = Some(headers);
            }
            let med = field_num(transport, "max_early_data");
            if med > 0 {
                n.early_data = med;
            }
            n.early_data_header = field_str(transport, "early_data_header_name");
        }
    }
    Ok(Some(n))
}

fn xray_node(m: &Map<String, Value>) -> Result<Option<Node>, String> {
    let proto = field_str(m, "protocol").trim().to_ascii_lowercase();
    if matches!(proto.as_str(), "freedom" | "blackhole" | "dns" | "loopback") {
        return Ok(None);
    }
    let empty_map = Map::new();
    let mux = as_obj(m.get("mux")).unwrap_or(&empty_map);
    let mut n = Node {
        protocol: Protocol::from_str_lossy(&proto),
        name: field_str(m, "tag"),
        mux_enabled: field_yes(mux, "enabled"),
        ..Default::default()
    };
    let settings = as_obj(m.get("settings")).unwrap_or(&empty_map);
    if proto == "vmess" || proto == "vless" {
        let servers = as_arr(settings.get("vnext"));
        if servers.len() != 1 {
            return Err("expected one vnext server".into());
        }
        let server = servers[0].as_object().unwrap_or(&empty_map);
        let users = as_arr(server.get("users"));
        if users.len() != 1 {
            return Err("expected one outbound user".into());
        }
        let user = users[0].as_object().unwrap_or(&empty_map);
        n.address = field_str(server, "address");
        n.port = field_num(server, "port");
        n.uuid = field_str(user, "id");
        n.cipher = field_str(user, "security");
        n.vless_encryption = field_str(user, "encryption");
        n.alter_id = field_num(user, "alterId");
        n.flow = field_str(user, "flow");
    } else {
        let servers = as_arr(settings.get("servers"));
        if servers.len() != 1 {
            return Err(format!("expected one outbound server for {proto}"));
        }
        let server = servers[0].as_object().unwrap_or(&empty_map);
        n.address = field_str(server, "address");
        n.port = field_num(server, "port");
        n.password = field_str(server, "password");
        n.method = field_str(server, "method");
        if let Some(u) = as_arr(server.get("users"))
            .first()
            .and_then(|v| v.as_object())
        {
            n.username = field_str(u, "user");
            n.password = field_str(u, "pass");
        }
    }
    let stream = as_obj(m.get("streamSettings")).unwrap_or(&empty_map);
    n.network = field_str(stream, "network").trim().to_ascii_lowercase();
    if n.network == "raw" {
        n.network = "tcp".into();
    }
    n.security = field_str(stream, "security").trim().to_ascii_lowercase();
    if let Some(tls) = as_obj(stream.get("tlsSettings")) {
        if !tls.is_empty() {
            n.sni = field_str(tls, "serverName");
            n.fingerprint = field_str(tls, "fingerprint");
            n.allow_insecure = field_yes(tls, "allowInsecure");
            n.alpn = field_str_list(tls, "alpn");
        }
    }
    if let Some(reality) = as_obj(stream.get("realitySettings")) {
        if !reality.is_empty() {
            n.sni = field_str(reality, "serverName");
            n.fingerprint = field_str(reality, "fingerprint");
            n.public_key = field_str(reality, "publicKey");
            if n.public_key.is_empty() {
                n.public_key = field_str(reality, "password");
            }
            n.short_id = field_str(reality, "shortId");
            n.spider_x = field_str(reality, "spiderX");
            n.mldsa65_verify = field_str(reality, "mldsa65Verify");
        }
    }
    if let Some(ws) = as_obj(stream.get("wsSettings")) {
        if !ws.is_empty() {
            n.path = field_str(ws, "path");
            if let Some(headers) = field_string_map(ws, "headers") {
                if let Some(h) = headers.get("Host") {
                    n.host = h.clone();
                }
                n.ws_headers = Some(headers);
            }
            let host = field_str(ws, "host");
            if !host.is_empty() {
                n.host = host;
            }
        }
    }
    if let Some(xhttp) = as_obj(stream.get("xhttpSettings")) {
        if !xhttp.is_empty() {
            n.path = field_str(xhttp, "path");
            n.host = field_str(xhttp, "host");
            n.xhttp_mode = field_str(xhttp, "mode");
            if let Some(extra) = as_obj(xhttp.get("extra")) {
                if !extra.is_empty() {
                    n.xhttp_extra = Some(extra.clone());
                }
            }
        }
    }
    if let Some(hu) = as_obj(stream.get("httpupgradeSettings")) {
        if !hu.is_empty() {
            n.path = field_str(hu, "path");
            n.host = field_str(hu, "host");
        }
    }
    if let Some(grpc) = as_obj(stream.get("grpcSettings")) {
        if !grpc.is_empty() {
            n.service_name = field_str(grpc, "serviceName");
        }
    }
    Ok(Some(n))
}

pub fn parse_vmess_uri(uri: &str) -> Result<Node, String> {
    let payload = if uri
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("vmess://"))
    {
        &uri[8..]
    } else {
        uri
    };
    let raw = decode_base64_any(payload).map_err(|_| "invalid VMess base64".to_string())?;
    let val: Value = serde_json::from_str(&raw).map_err(|_| "invalid VMess JSON".to_string())?;
    let Some(m) = val.as_object() else {
        return Err("invalid VMess JSON".into());
    };
    let header_type = field_str(m, "type");
    if !header_type.is_empty() && header_type != "none" {
        return Err("VMess header obfuscation is not supported".into());
    }
    let mut n = Node {
        protocol: Protocol::VMess,
        name: field_str(m, "ps"),
        address: field_str(m, "add"),
        port: field_num(m, "port"),
        uuid: field_str(m, "id"),
        alter_id: field_num(m, "aid"),
        cipher: field_str(m, "scy"),
        network: field_str(m, "net"),
        security: field_str(m, "tls"),
        allow_insecure: field_yes(m, "allowInsecure") || field_yes(m, "insecure"),
        sni: field_str(m, "sni"),
        fingerprint: field_str(m, "fp"),
        alpn: field_str_list(m, "alpn"),
        host: field_str(m, "host"),
        path: field_str(m, "path"),
        ..Default::default()
    };
    if n.network == "grpc" {
        n.service_name = n.path.clone();
        n.path.clear();
    }
    finish_node(n)
}
