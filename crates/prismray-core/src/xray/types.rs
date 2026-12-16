// SPDX-License-Identifier: MPL-2.0

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::deserialize_null_default;

fn is_false(b: &bool) -> bool {
    !*b
}
fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}
fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct XrayConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<LogConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats: Option<StatsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api: Option<APIConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicyConfig>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub inbounds: Vec<InboundConfig>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub outbounds: Vec<OutboundConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing: Option<RoutingConfig>,
}

impl XrayConfig {
    pub fn to_json(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec_pretty(self)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LogConfig {
    #[serde(default, rename = "loglevel")]
    pub log_level: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub access: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StatsConfig {}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct APIConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub services: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PolicyConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<SystemPolicy>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SystemPolicy {
    #[serde(default, rename = "statsInboundUplink")]
    pub stats_inbound_uplink: bool,
    #[serde(default, rename = "statsInboundDownlink")]
    pub stats_inbound_downlink: bool,
    #[serde(default, rename = "statsOutboundUplink")]
    pub stats_outbound_uplink: bool,
    #[serde(default, rename = "statsOutboundDownlink")]
    pub stats_outbound_downlink: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InboundConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub port: i32,
    #[serde(default)]
    pub listen: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sniffing: Option<SniffingConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SniffingConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(
        default,
        rename = "destOverride",
        deserialize_with = "deserialize_null_default"
    )]
    pub dest_override: Vec<String>,
    #[serde(default, rename = "routeOnly", skip_serializing_if = "is_false")]
    pub route_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OutboundConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<Value>,
    #[serde(
        default,
        rename = "streamSettings",
        skip_serializing_if = "Option::is_none"
    )]
    pub stream_settings: Option<StreamSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mux: Option<MuxConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MuxConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub concurrency: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RoutingConfig {
    #[serde(default, rename = "domainStrategy")]
    pub domain_strategy: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub rules: Vec<RoutingRule>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub balancers: Vec<BalancerConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RoutingRule {
    #[serde(default, rename = "type")]
    pub rule_type: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub domain: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub ip: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub port: String,
    #[serde(
        default,
        rename = "inboundTag",
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub inbound_tag: Vec<String>,
    #[serde(
        default,
        rename = "outboundTag",
        skip_serializing_if = "String::is_empty"
    )]
    pub outbound_tag: String,
    #[serde(
        default,
        rename = "balancerTag",
        skip_serializing_if = "String::is_empty"
    )]
    pub balancer_tag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BalancerConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub selector: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<StrategyConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StrategyConfig {
    #[serde(default, rename = "type")]
    pub strategy_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StreamSettings {
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub security: String,
    #[serde(
        default,
        rename = "tlsSettings",
        skip_serializing_if = "Option::is_none"
    )]
    pub tls_settings: Option<TLSConfig>,
    #[serde(
        default,
        rename = "realitySettings",
        skip_serializing_if = "Option::is_none"
    )]
    pub reality_settings: Option<RealityConfig>,
    #[serde(
        default,
        rename = "wsSettings",
        skip_serializing_if = "Option::is_none"
    )]
    pub ws_settings: Option<WebSocketConfig>,
    #[serde(
        default,
        rename = "tcpSettings",
        skip_serializing_if = "Option::is_none"
    )]
    pub tcp_settings: Option<TCPConfig>,
    #[serde(
        default,
        rename = "grpcSettings",
        skip_serializing_if = "Option::is_none"
    )]
    pub grpc_settings: Option<GRPCConfig>,
    #[serde(
        default,
        rename = "xhttpSettings",
        skip_serializing_if = "Option::is_none"
    )]
    pub xhttp_settings: Option<Map<String, Value>>,
    #[serde(
        default,
        rename = "httpupgradeSettings",
        skip_serializing_if = "Option::is_none"
    )]
    pub httpupgrade_settings: Option<HTTPUpgradeConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sockopt: Option<SockoptConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SockoptConfig {
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub mark: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub interface: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HTTPUpgradeConfig {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TLSConfig {
    #[serde(
        default,
        rename = "serverName",
        skip_serializing_if = "String::is_empty"
    )]
    pub server_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fingerprint: String,
    #[serde(default, rename = "allowInsecure", skip_serializing_if = "is_false")]
    pub allow_insecure: bool,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub alpn: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RealityConfig {
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default, rename = "serverName")]
    pub server_name: String,
    #[serde(default, rename = "publicKey")]
    pub public_key: String,
    #[serde(default, rename = "shortId")]
    pub short_id: String,
    #[serde(default, rename = "spiderX")]
    pub spider_x: String,
    #[serde(
        default,
        rename = "mldsa65Verify",
        skip_serializing_if = "String::is_empty"
    )]
    pub mldsa65_verify: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WebSocketConfig {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TCPConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GRPCConfig {
    #[serde(
        default,
        rename = "serviceName",
        skip_serializing_if = "String::is_empty"
    )]
    pub service_name: String,
    #[serde(default, rename = "multiMode", skip_serializing_if = "is_false")]
    pub multi_mode: bool,
}
