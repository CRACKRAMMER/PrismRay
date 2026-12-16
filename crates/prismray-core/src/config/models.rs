// SPDX-License-Identifier: MPL-2.0

use std::collections::BTreeMap;
use std::fmt;

use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::deserialize_null_default;
use crate::ruleset::{RoutingRule, TAG_GEOSITE_GFW, TAG_GEOSITE_NOT_CN};

fn deserialize_reserved_bytes<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<Value>::deserialize(deserializer)?;
    match val {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                if let Some(n) = item.as_u64() {
                    if n <= 255 {
                        out.push(n as u8);
                    }
                }
            }
            Ok(out)
        }
        Some(Value::String(s)) => {
            if s.is_empty() {
                return Ok(Vec::new());
            }
            general_purpose::STANDARD
                .decode(&s)
                .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(&s))
                .map_err(serde::de::Error::custom)
        }
        _ => Ok(Vec::new()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    #[default]
    #[serde(rename = "")]
    Unknown,
    VMess,
    VLESS,
    Trojan,
    Shadowsocks,
    Hysteria2,
    TUIC,
    AnyTLS,
    WireGuard,
    Naive,
    Socks,
    HTTP,
    #[serde(untagged)]
    Other(String),
}

impl Protocol {
    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "vmess" => Self::VMess,
            "vless" => Self::VLESS,
            "trojan" => Self::Trojan,
            "shadowsocks" | "ss" => Self::Shadowsocks,
            "hysteria2" | "hy2" => Self::Hysteria2,
            "tuic" => Self::TUIC,
            "anytls" => Self::AnyTLS,
            "wireguard" | "wg" => Self::WireGuard,
            "naive" => Self::Naive,
            "socks" | "socks5" => Self::Socks,
            "http" | "https" => Self::HTTP,
            "" => Self::Unknown,
            other => Self::Other(other.to_string()),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Unknown => "",
            Self::VMess => "vmess",
            Self::VLESS => "vless",
            Self::Trojan => "trojan",
            Self::Shadowsocks => "shadowsocks",
            Self::Hysteria2 => "hysteria2",
            Self::TUIC => "tuic",
            Self::AnyTLS => "anytls",
            Self::WireGuard => "wireguard",
            Self::Naive => "naive",
            Self::Socks => "socks",
            Self::HTTP => "http",
            Self::Other(s) => s.as_str(),
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}
fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}
fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Node {
    #[serde(default)]
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sub_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group: String,
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user_alias: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub favorite: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub engine_pref: String,
    #[serde(default)]
    pub protocol: Protocol,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub port: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uuid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cipher: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub alter_id: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub flow: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub uot: bool,
    #[serde(default)]
    pub security: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_insecure: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sni: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fingerprint: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub alpn: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub public_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub short_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub spider_x: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mldsa65_verify: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vless_encryption: String,

    // Stream / Transport settings
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub network: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub service_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_headers: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub early_data: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub early_data_header: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub xhttp_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xhttp_extra: Option<serde_json::Map<String, Value>>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub mux_enabled: bool,

    // Hysteria2 settings
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub up_mbps: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub down_mbps: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub obfs_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub obfs_password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hop_ports: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hop_interval: String,

    // TUIC v5 settings
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub congestion_control: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub udp_relay_mode: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub zero_rtt_handshake: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub heartbeat: String,

    // AnyTLS settings
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub idle_session_check_interval: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub idle_session_timeout: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub min_idle_session: i32,

    // WireGuard endpoint settings
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub private_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub peer_public_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pre_shared_key: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub local_addresses: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_reserved_bytes",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub reserved: Vec<u8>,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub mtu: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub workers: i32,

    // NaiveProxy settings
    #[serde(default, skip_serializing_if = "is_false")]
    pub naive_quic: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_headers: Option<BTreeMap<String, String>>,

    // Classification, Chained Relay & Probe Telemetry
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detour_id: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub latency: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub ping_ms: i32,
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub down_speed_mbps: f64,
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub up_speed_mbps: f64,
}

impl Node {
    pub fn display_name(&self) -> String {
        if !self.user_alias.trim().is_empty() {
            return self.user_alias.trim().to_string();
        }
        if !self.name.trim().is_empty() {
            return self.name.clone();
        }
        format!("{}-{}", self.protocol.as_str(), self.address)
    }

    pub fn supports_xray(&self) -> bool {
        matches!(
            self.protocol,
            Protocol::VMess
                | Protocol::VLESS
                | Protocol::Trojan
                | Protocol::Shadowsocks
                | Protocol::Socks
                | Protocol::HTTP
        )
    }

    pub fn requires_xray(&self) -> bool {
        if !self.supports_xray() {
            return false;
        }
        if self.engine_pref == "xray" {
            return true;
        }
        if self.engine_pref == "sing-box" {
            return false;
        }
        let net = self.network.trim().to_ascii_lowercase();
        if matches!(net.as_str(), "xhttp" | "splithttp" | "httpupgrade") {
            return true;
        }
        let enc = self.vless_encryption.trim();
        if !enc.is_empty() && enc != "none" {
            return true;
        }
        !self.mldsa65_verify.trim().is_empty()
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.address.trim().is_empty() || self.port < 1 || self.port > 65535 {
            return Err("address and port (1-65535) are required".into());
        }
        if !matches!(self.engine_pref.as_str(), "" | "auto" | "sing-box" | "xray") {
            return Err(format!(
                "unsupported engine preference {:?}",
                self.engine_pref
            ));
        }
        if self.engine_pref == "xray" && !self.supports_xray() {
            return Err(format!(
                "protocol {} is not supported by xray engine",
                self.protocol.as_str()
            ));
        }
        match self.protocol {
            Protocol::VMess => {
                if self.security == "reality" {
                    return Err("VMess Reality is not supported".into());
                }
                if self.uuid.is_empty() || self.alter_id != 0 {
                    return Err("VMess UUID required; only AEAD (alterId=0) is supported".into());
                }
                if !matches!(
                    self.cipher.as_str(),
                    "" | "auto" | "aes-128-gcm" | "chacha20-poly1305" | "none" | "zero"
                ) {
                    return Err("unsupported VMess cipher".into());
                }
            }
            Protocol::VLESS => {
                if self.uuid.is_empty() {
                    return Err("VLESS UUID is required".into());
                }
            }
            Protocol::Trojan => {
                if self.password.is_empty() {
                    return Err("Trojan password is required".into());
                }
            }
            Protocol::Shadowsocks => {
                if self.password.is_empty() || (self.method.is_empty() && self.security.is_empty())
                {
                    return Err("Shadowsocks method and password are required".into());
                }
            }
            Protocol::Hysteria2 => {
                if self.password.is_empty() {
                    return Err("Hysteria2 password is required".into());
                }
            }
            Protocol::TUIC => {
                if self.uuid.is_empty() {
                    return Err("TUIC UUID is required".into());
                }
            }
            Protocol::AnyTLS => {
                if self.password.is_empty() {
                    return Err("AnyTLS password is required".into());
                }
            }
            Protocol::WireGuard => {
                if self.private_key.trim().is_empty() {
                    return Err("WireGuard private key is required".into());
                }
                if self.peer_public_key.trim().is_empty() && self.public_key.trim().is_empty() {
                    return Err("WireGuard peer public key is required".into());
                }
            }
            Protocol::Naive | Protocol::Socks | Protocol::HTTP => {}
            _ => return Err(format!("unsupported protocol {:?}", self.protocol.as_str())),
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ListenerRoutingPolicy {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rule_strategy: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub blacklist_rule_set: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub custom_final_outbound: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bypass_lan: Option<bool>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub block_ads: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub custom_rules_mode: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub custom_rules: Vec<RoutingRule>,
}

impl ListenerRoutingPolicy {
    pub fn is_active(&self) -> bool {
        !self.mode.trim().is_empty()
    }

    pub fn bypass_lan_enabled(&self) -> bool {
        self.bypass_lan.unwrap_or(true)
    }

    pub fn effective_rule_strategy(&self) -> &'static str {
        match self.rule_strategy.trim().to_ascii_lowercase().as_str() {
            "blacklist" => "blacklist",
            "custom" => "custom",
            _ => "whitelist",
        }
    }

    pub fn effective_blacklist_ruleset_tag(&self) -> &'static str {
        if self.blacklist_rule_set.trim().eq_ignore_ascii_case("gfw") {
            TAG_GEOSITE_GFW
        } else {
            TAG_GEOSITE_NOT_CN
        }
    }

    pub fn effective_custom_final_outbound(&self) -> &'static str {
        if self
            .custom_final_outbound
            .trim()
            .eq_ignore_ascii_case("proxy")
        {
            "proxy"
        } else {
            "direct"
        }
    }

    pub fn effective_custom_rules_mode(&self) -> &'static str {
        match self.custom_rules_mode.trim().to_ascii_lowercase().as_str() {
            "append" => "append",
            "override" => "override",
            "off" => "off",
            _ => "inherit",
        }
    }

    pub fn normalize_and_validate(&mut self) -> Result<(), String> {
        self.mode = self.mode.trim().to_ascii_lowercase();
        if !matches!(
            self.mode.as_str(),
            "" | "inherit" | "rule" | "global" | "direct"
        ) {
            return Err(format!(
                "监听路由模式无效：{:?}（仅支持空、inherit、rule、global 或 direct）",
                self.mode
            ));
        }
        self.rule_strategy = self.rule_strategy.trim().to_ascii_lowercase();
        if !matches!(
            self.rule_strategy.as_str(),
            "" | "whitelist" | "blacklist" | "custom"
        ) {
            return Err(format!(
                "监听分流策略无效：{:?}（仅支持 whitelist、blacklist 或 custom）",
                self.rule_strategy
            ));
        }
        self.blacklist_rule_set = self.blacklist_rule_set.trim().to_ascii_lowercase();
        if !matches!(self.blacklist_rule_set.as_str(), "" | "not_cn" | "gfw") {
            return Err(format!(
                "监听黑名单规则集无效：{:?}（仅支持 not_cn 或 gfw）",
                self.blacklist_rule_set
            ));
        }
        self.custom_final_outbound = self.custom_final_outbound.trim().to_ascii_lowercase();
        if !matches!(self.custom_final_outbound.as_str(), "" | "direct" | "proxy") {
            return Err(format!(
                "监听自定义模式默认兜底无效：{:?}（仅支持 direct 或 proxy）",
                self.custom_final_outbound
            ));
        }
        self.custom_rules_mode = self.custom_rules_mode.trim().to_ascii_lowercase();
        if !matches!(
            self.custom_rules_mode.as_str(),
            "" | "inherit" | "append" | "override" | "off"
        ) {
            return Err(format!(
                "监听自定义规则模式无效：{:?}（仅支持 inherit、append、override 或 off）",
                self.custom_rules_mode
            ));
        }
        if self.custom_rules.len() > 256 {
            return Err("单条监听最多支持 256 条独立自定义规则".into());
        }
        for rule in &mut self.custom_rules {
            if !rule.network.is_empty() {
                rule.network = rule
                    .network
                    .iter()
                    .map(|n| n.trim().to_ascii_lowercase())
                    .filter(|n| n == "tcp" || n == "udp")
                    .collect();
            }
            if !rule.port_range.is_empty() {
                rule.port_range = rule
                    .port_range
                    .iter()
                    .map(|pr| pr.trim().replace('-', ":"))
                    .filter(|pr| !pr.is_empty())
                    .collect();
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ListenConfig {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub port: i32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_lan: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target_outbound: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target_group_id: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub node_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_policy: Option<ListenerRoutingPolicy>,
    #[serde(default)]
    pub enabled: bool,
}
