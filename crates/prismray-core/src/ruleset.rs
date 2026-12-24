// SPDX-License-Identifier: MPL-2.0

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::deserialize_null_default;
use crate::fileutil;

pub const TAG_GEOSITE_CN: &str = "geosite-cn";
pub const TAG_GEOIP_CN: &str = "geoip-cn";
pub const TAG_GEOSITE_NOT_CN: &str = "geosite-geolocation-!cn";
pub const TAG_GEOSITE_GFW: &str = "geosite-gfw";
pub const TAG_GEOSITE_ADS: &str = "geosite-category-ads-all";

pub const TAILSCALE_ENDPOINT_TAG: &str = "tailscale-ep";
pub const TAILSCALE_DNS_TAG: &str = "tailscale-dns";

const DEFAULT_FAKEIP_V4_RANGE: &str = "198.18.0.0/15";
const DEFAULT_FAKEIP_V6_RANGE: &str = "fc00::/18";

const LEGACY_BROKEN_GEOSITE_GFW_URL: &str =
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-gfw.srs";
const CANONICAL_GEOSITE_GFW_URL: &str =
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/gfw.srs";

pub const GOOGLE_PLAY_ALLOWLIST_DOMAINS: &[&str] = &[
    "play.google.com",
    "play.googleapis.com",
    "play-fe.googleapis.com",
    "playatoms-pa.googleapis.com",
    "play-lh.googleusercontent.com",
    "android.clients.google.com",
    "android.googleapis.com",
    "payments.google.com",
    "pay.google.com",
    "firebaseinstallations.googleapis.com",
    "firebaselogging-pa.googleapis.com",
    "gvt1.com",
    "gvt2.com",
    "gvt3.com",
    "gvt1-cn.com",
    "gvt2-cn.com",
    "xn--ngstr-lra8j.com",
    "dl.google.com",
    "services.googleapis.cn",
];

pub fn is_google_play_allowlist_domain(domain: &str) -> bool {
    let d = domain.trim().to_ascii_lowercase();
    let d = d.trim_end_matches('.');
    if d.is_empty() {
        return false;
    }
    GOOGLE_PLAY_ALLOWLIST_DOMAINS
        .iter()
        .any(|s| d == *s || d.ends_with(&format!(".{s}")))
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RuleSetSpec {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub source_type: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub local_path: String,
    #[serde(default)]
    pub update_interval: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub synced: bool,
    #[serde(default)]
    pub size_bytes: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_synced_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct RoutingRule {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub domains: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub domain_suffix: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub domain_keyword: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub domain_regex: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub ip_cidr: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub source_ip_cidr: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ip_is_private: bool,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub rule_set: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub network: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub port: Vec<i32>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub port_range: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub source_port: Vec<i32>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub process_name: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub process_path: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub package_name: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub protocol: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub inbound: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub invert: bool,
    #[serde(default)]
    pub outbound: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingProfile {
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rule_strategy: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub blacklist_rule_set: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub custom_final_outbound: String,
    #[serde(default)]
    pub block_ads: bool,
    #[serde(default)]
    pub bypass_lan: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_lan_broadcast: bool,
    #[serde(default)]
    pub bypass_cn: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub bypass_proxy_nodes: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub bypass_proxy_nodes_auto_reload: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bypass_system_tailscale: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_ipv6: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_resolve_ipv4: Option<bool>,
    #[serde(default)]
    pub local_dns: String,
    #[serde(default)]
    pub remote_dns: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain_strategy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hijack_dns: Option<bool>,
    #[serde(default)]
    pub fake_ip: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fake_ip_v4_range: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fake_ip_v6_range: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub fake_ip_filter: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kill_switch: Option<bool>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub outage_policy: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub webrtc_mode: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub webrtc_exempt_p2p: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub log_level: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub per_app_mode: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub per_app_packages: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_rules_enabled: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub custom_rules: Vec<RoutingRule>,
}

fn default_mode() -> String {
    "rule".to_string()
}

impl Default for RoutingProfile {
    fn default() -> Self {
        Self::default_profile()
    }
}

impl RoutingProfile {
    pub fn default_profile() -> Self {
        Self {
            mode: "rule".into(),
            rule_strategy: "whitelist".into(),
            blacklist_rule_set: "not_cn".into(),
            custom_final_outbound: "direct".into(),
            block_ads: true,
            bypass_lan: true,
            allow_lan_broadcast: false,
            bypass_cn: true,
            bypass_proxy_nodes: false,
            bypass_proxy_nodes_auto_reload: false,
            bypass_system_tailscale: Some(true),
            disable_ipv6: Some(true),
            pre_resolve_ipv4: Some(false),
            local_dns: "223.5.5.5".into(),
            remote_dns: "https://1.1.1.1/dns-query".into(),
            domain_strategy: "prefer_ipv4".into(),
            hijack_dns: Some(true),
            fake_ip: false,
            fake_ip_v4_range: DEFAULT_FAKEIP_V4_RANGE.into(),
            fake_ip_v6_range: DEFAULT_FAKEIP_V6_RANGE.into(),
            fake_ip_filter: vec![],
            kill_switch: Some(true),
            outage_policy: "kill_switch".into(),
            webrtc_mode: "block".into(),
            webrtc_exempt_p2p: false,
            log_level: "info".into(),
            per_app_mode: "all".into(),
            per_app_packages: vec![],
            custom_rules_enabled: Some(true),
            custom_rules: vec![],
        }
    }

    pub fn effective_rule_strategy(&self) -> &'static str {
        match self.rule_strategy.trim().to_ascii_lowercase().as_str() {
            "whitelist" => "whitelist",
            "blacklist" => "blacklist",
            "custom" => "custom",
            _ => {
                if self.bypass_cn {
                    "whitelist"
                } else {
                    "custom"
                }
            }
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
        match self
            .custom_final_outbound
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "direct" => "direct",
            "proxy" => "proxy",
            "" => {
                if self.rule_strategy.trim().is_empty() && !self.bypass_cn {
                    "proxy"
                } else {
                    "direct"
                }
            }
            _ => "direct",
        }
    }

    pub fn pre_resolve_ipv4_enabled(&self) -> bool {
        self.pre_resolve_ipv4 == Some(true)
    }

    pub fn effective_outage_policy(&self) -> &'static str {
        match self.outage_policy.trim().to_ascii_lowercase().as_str() {
            "kill_switch" => "kill_switch",
            "keep_retrying" => "keep_retrying",
            "direct_fallback" => "direct_fallback",
            _ => {
                if self.kill_switch.unwrap_or(true) {
                    "kill_switch"
                } else {
                    "keep_retrying"
                }
            }
        }
    }

    pub fn hijack_dns_enabled(&self) -> bool {
        self.hijack_dns.unwrap_or(true)
    }

    pub fn kill_switch_enabled(&self) -> bool {
        self.effective_outage_policy() == "kill_switch"
    }

    pub fn custom_rules_enabled_or_default(&self) -> bool {
        self.custom_rules_enabled.unwrap_or(true)
    }

    pub fn bypass_system_tailscale_enabled(&self) -> bool {
        self.bypass_system_tailscale.unwrap_or(true)
    }

    pub fn ipv6_enabled(&self) -> bool {
        if let Some(disabled) = self.disable_ipv6 {
            return !disabled;
        }
        matches!(
            self.domain_strategy.as_str(),
            "prefer_ipv6" | "ipv6_only" | "as_is"
        )
    }

    pub fn normalize(&mut self) {
        if !matches!(self.mode.as_str(), "rule" | "global" | "direct") {
            self.mode = "rule".into();
        }
        let raw_strat = self.rule_strategy.trim().to_ascii_lowercase();
        match raw_strat.as_str() {
            "whitelist" | "blacklist" | "custom" => self.rule_strategy = raw_strat,
            "" => {
                if self.bypass_cn {
                    self.rule_strategy = "whitelist".into();
                } else {
                    self.rule_strategy = "custom".into();
                    if self.custom_final_outbound.trim().is_empty() {
                        self.custom_final_outbound = "proxy".into();
                    }
                }
            }
            _ => self.rule_strategy = "whitelist".into(),
        }
        self.bypass_cn = self.rule_strategy == "whitelist";

        self.blacklist_rule_set = if self.blacklist_rule_set.trim().eq_ignore_ascii_case("gfw") {
            "gfw".into()
        } else {
            "not_cn".into()
        };
        self.custom_final_outbound = match self
            .custom_final_outbound
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "direct" => "direct".into(),
            "proxy" => "proxy".into(),
            _ => "direct".into(),
        };
        if self.local_dns.trim().is_empty() {
            self.local_dns = "223.5.5.5".into();
        }
        if self.remote_dns.trim().is_empty() {
            self.remote_dns = "https://1.1.1.1/dns-query".into();
        }
        if !matches!(
            self.domain_strategy.as_str(),
            "" | "prefer_ipv4" | "prefer_ipv6" | "ipv4_only" | "ipv6_only" | "as_is"
        ) {
            self.domain_strategy = "prefer_ipv4".into();
        }
        if self.domain_strategy.is_empty() {
            self.domain_strategy = "prefer_ipv4".into();
        }
        match self.disable_ipv6 {
            None => {
                self.disable_ipv6 = Some(!matches!(
                    self.domain_strategy.as_str(),
                    "prefer_ipv6" | "ipv6_only" | "as_is"
                ));
            }
            Some(true) => {
                if matches!(
                    self.domain_strategy.as_str(),
                    "prefer_ipv6" | "ipv6_only" | "as_is"
                ) {
                    self.domain_strategy = "prefer_ipv4".into();
                }
            }
            Some(false) => {
                if self.domain_strategy == "ipv4_only" {
                    self.domain_strategy = "prefer_ipv4".into();
                }
            }
        }
        if self.pre_resolve_ipv4.is_none() {
            self.pre_resolve_ipv4 = Some(false);
        }
        if self.bypass_system_tailscale.is_none() {
            self.bypass_system_tailscale = Some(true);
        }
        if self.hijack_dns.is_none() {
            self.hijack_dns = Some(true);
        }
        let raw_outage = self.outage_policy.trim().to_ascii_lowercase();
        match raw_outage.as_str() {
            "kill_switch" => {
                self.outage_policy = "kill_switch".into();
                self.kill_switch = Some(true);
            }
            "keep_retrying" | "direct_fallback" => {
                self.outage_policy = raw_outage;
                self.kill_switch = Some(false);
            }
            _ => {
                if self.kill_switch.unwrap_or(true) {
                    self.outage_policy = "kill_switch".into();
                    self.kill_switch = Some(true);
                } else {
                    self.outage_policy = "keep_retrying".into();
                    self.kill_switch = Some(false);
                }
            }
        }
        if self.custom_rules_enabled.is_none() {
            self.custom_rules_enabled = Some(true);
        }
        let wr = self.webrtc_mode.trim().to_ascii_lowercase();
        self.webrtc_mode = match wr.as_str() {
            "block" | "proxy" | "direct" => wr,
            _ => "block".into(),
        };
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
        match self.fake_ip_v4_range.trim().parse::<IpNet>() {
            Ok(IpNet::V4(v4)) if !overlaps_unsafe_fakeip_v4(v4.trunc()) => {
                self.fake_ip_v4_range = v4.trunc().to_string();
            }
            _ => self.fake_ip_v4_range = DEFAULT_FAKEIP_V4_RANGE.into(),
        }
        match self.fake_ip_v6_range.trim().parse::<IpNet>() {
            Ok(IpNet::V6(v6)) => self.fake_ip_v6_range = v6.trunc().to_string(),
            _ => self.fake_ip_v6_range = DEFAULT_FAKEIP_V6_RANGE.into(),
        }
        let mut seen = HashSet::new();
        self.fake_ip_filter = self
            .fake_ip_filter
            .iter()
            .map(|e| e.trim().to_ascii_lowercase())
            .filter(|e| !e.is_empty() && seen.insert(e.clone()))
            .collect();

        if !matches!(
            self.log_level.as_str(),
            "trace" | "debug" | "info" | "warn" | "error"
        ) {
            self.log_level = "info".into();
        }
        if !matches!(
            self.per_app_mode.as_str(),
            "all" | "whitelist" | "blacklist"
        ) {
            self.per_app_mode = "all".into();
        }
        if !self.hijack_dns_enabled() {
            self.fake_ip = false;
        }
        if !self.bypass_lan {
            self.allow_lan_broadcast = false;
        }
    }
}

fn overlaps_unsafe_fakeip_v4(pfx: ipnet::Ipv4Net) -> bool {
    const RESERVED: &[&str] = &[
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
    ];
    RESERVED.iter().any(|r| {
        if let Ok(net) = r.parse::<ipnet::Ipv4Net>() {
            net.contains(&pfx.network())
                || net.contains(&pfx.broadcast())
                || pfx.contains(&net.network())
                || pfx.contains(&net.broadcast())
        } else {
            false
        }
    })
}

pub fn migrate_builtin_ruleset_url(id: &str, raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    if id == "builtin-geosite-gfw" && trimmed.eq_ignore_ascii_case(LEGACY_BROKEN_GEOSITE_GFW_URL) {
        CANONICAL_GEOSITE_GFW_URL.to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn builtin_rule_sets(dir: Option<&Path>) -> Vec<RuleSetSpec> {
    let mut specs = vec![
        RuleSetSpec {
            id: "builtin-geosite-cn".into(),
            tag: TAG_GEOSITE_CN.into(),
            format: "binary".into(),
            source_type: "remote".into(),
            url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs".into(),
            update_interval: "24h".into(),
            enabled: true,
            ..Default::default()
        },
        RuleSetSpec {
            id: "builtin-geoip-cn".into(),
            tag: TAG_GEOIP_CN.into(),
            format: "binary".into(),
            source_type: "remote".into(),
            url: "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs".into(),
            update_interval: "24h".into(),
            enabled: true,
            ..Default::default()
        },
        RuleSetSpec {
            id: "builtin-geosite-not-cn".into(),
            tag: TAG_GEOSITE_NOT_CN.into(),
            format: "binary".into(),
            source_type: "remote".into(),
            url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs".into(),
            update_interval: "24h".into(),
            enabled: true,
            ..Default::default()
        },
        RuleSetSpec {
            id: "builtin-geosite-gfw".into(),
            tag: TAG_GEOSITE_GFW.into(),
            format: "binary".into(),
            source_type: "remote".into(),
            url: CANONICAL_GEOSITE_GFW_URL.into(),
            update_interval: "24h".into(),
            enabled: true,
            ..Default::default()
        },
        RuleSetSpec {
            id: "builtin-geosite-ads".into(),
            tag: TAG_GEOSITE_ADS.into(),
            format: "binary".into(),
            source_type: "remote".into(),
            url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs".into(),
            update_interval: "24h".into(),
            enabled: true,
            ..Default::default()
        },
    ];
    if let Some(base) = dir.filter(|p| !p.as_os_str().is_empty()) {
        for s in &mut specs {
            let local = base.join(format!("{}.srs", s.tag));
            s.local_path = local.to_string_lossy().into_owned();
            if let Ok(meta) = std::fs::metadata(&local) {
                if meta.is_file() && meta.len() > 0 {
                    s.synced = true;
                    s.size_bytes = meta.len() as i64;
                    if let Ok(modified) = meta.modified() {
                        let dt: DateTime<Utc> = modified.into();
                        s.last_synced_at = dt.to_rfc3339();
                    }
                }
            }
        }
    }
    specs
}

pub fn mirror_urls(raw_url: &str) -> Vec<String> {
    let trimmed = raw_url.trim();
    let Some(rest) = trimmed.strip_prefix("https://raw.githubusercontent.com/") else {
        return vec![];
    };
    let parts: Vec<&str> = rest.splitn(4, '/').collect();
    if parts.len() != 4 || parts.iter().any(|p| p.is_empty()) {
        return vec![];
    }
    vec![format!(
        "https://cdn.jsdelivr.net/gh/{}/{}@{}/{}",
        parts[0], parts[1], parts[2], parts[3]
    )]
}

pub async fn sync_rule_set(
    client: &reqwest::Client,
    spec: RuleSetSpec,
) -> Result<RuleSetSpec, String> {
    sync_rule_set_with_policy(client, spec, false, true).await
}

pub async fn sync_rule_set_with_policy(
    client: &reqwest::Client,
    mut spec: RuleSetSpec,
    via_proxy: bool,
    allow_private_lan: bool,
) -> Result<RuleSetSpec, String> {
    let raw_url = spec.url.trim();
    if raw_url.is_empty() || spec.local_path.trim().is_empty() {
        return Err("rule set URL and local path are required".into());
    }
    let parsed =
        url::Url::parse(raw_url).map_err(|_| "rule set URL must be http or https".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().unwrap_or("").is_empty() {
        return Err("rule set URL must be http or https".into());
    }
    if spec.local_path.split(['/', '\\']).any(|seg| seg == "..") {
        return Err("rule set local path cannot contain '..'".into());
    }

    let resp = if via_proxy {
        crate::api::ssrf::ssrf_safe_get(client, parsed.as_str(), true, allow_private_lan).await?
    } else {
        client
            .get(parsed)
            .send()
            .await
            .map_err(|e| format!("rule set download failed: {e}"))?
    };
    if !resp.status().is_success() {
        return Err(format!("rule set download HTTP {}", resp.status().as_u16()));
    }
    const MAX_RULESET_BYTES: usize = 32 * 1024 * 1024;
    let bytes = crate::api::ssrf::read_response_limited(resp, MAX_RULESET_BYTES)
        .await
        .map_err(|e| format!("rule set read failed: {e}"))?;
    if bytes.is_empty() {
        return Err("invalid rule set size 0".into());
    }
    let path = PathBuf::from(&spec.local_path);
    fileutil::write_private(&path, &bytes).map_err(|e| format!("write rule set: {e}"))?;
    spec.synced = true;
    spec.size_bytes = bytes.len() as i64;
    spec.last_synced_at = Utc::now().to_rfc3339();
    Ok(spec)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailscaleConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub control_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auth_key: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_auth_key: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub clear_auth_key: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hostname: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ephemeral: bool,
    #[serde(default = "default_ts_true")]
    pub accept_routes: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exit_node: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub exit_node_allow_lan: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub exit_node_route_all: bool,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub advertise_routes: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub advertise_exit_node: bool,
    #[serde(default = "default_ts_true")]
    pub magic_dns: bool,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub extra_domains: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub extra_subnets: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detour_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub udp_timeout: String,
}

fn default_ts_true() -> bool {
    true
}

impl Default for TailscaleConfig {
    fn default() -> Self {
        Self::default_config()
    }
}

impl TailscaleConfig {
    pub fn default_config() -> Self {
        Self {
            enabled: false,
            control_url: String::new(),
            auth_key: String::new(),
            has_auth_key: false,
            clear_auth_key: false,
            hostname: format!("prismray-{}", runtime_goos()),
            ephemeral: false,
            accept_routes: true,
            exit_node: String::new(),
            exit_node_allow_lan: false,
            exit_node_route_all: false,
            advertise_routes: vec![],
            advertise_exit_node: false,
            magic_dns: true,
            extra_domains: vec![],
            extra_subnets: vec![],
            detour_id: String::new(),
            udp_timeout: "5m".into(),
        }
    }

    pub fn normalize(&mut self) {
        self.control_url = self.control_url.trim().to_string();
        self.auth_key = self.auth_key.trim().to_string();
        self.hostname = self.hostname.trim().to_string();
        if self.hostname.is_empty() {
            self.hostname = format!("prismray-{}", runtime_goos());
        }
        self.exit_node = self.exit_node.trim().to_string();
        self.detour_id = self.detour_id.trim().to_string();
        self.udp_timeout = self.udp_timeout.trim().to_string();
        if self.udp_timeout.is_empty() {
            self.udp_timeout = "5m".into();
        }
        self.advertise_routes = clean_unique_strings(&self.advertise_routes);
        self.extra_subnets = clean_unique_strings(&self.extra_subnets);
        self.extra_domains = clean_unique_domains(&self.extra_domains);
    }

    pub fn validate(&mut self) -> Result<(), String> {
        self.normalize();
        if !self.control_url.is_empty() {
            let u = url::Url::parse(&self.control_url)
                .map_err(|_| "Tailscale 控制服务器地址必须为有效的 http(s) URL".to_string())?;
            if !matches!(u.scheme(), "http" | "https") || u.host_str().unwrap_or("").is_empty() {
                return Err("Tailscale 控制服务器地址必须为有效的 http(s) URL".into());
            }
        }
        if !self
            .hostname
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err("Tailscale 主机名仅支持字母、数字、连字符和下划线".into());
        }
        if self.hostname.len() > 63 {
            return Err("Tailscale 主机名不能超过 63 个字符".into());
        }
        for cidr in &self.advertise_routes {
            if cidr.parse::<IpNet>().is_err() {
                return Err(format!("无效的宣告网段 CIDR {cidr:?}"));
            }
        }
        for cidr in &self.extra_subnets {
            if cidr.parse::<IpNet>().is_err() {
                return Err(format!("无效的内网子网 CIDR {cidr:?}"));
            }
        }
        if parse_go_duration_secs(&self.udp_timeout)
            .map(|d| d <= 0.0)
            .unwrap_or(true)
        {
            return Err(format!(
                "无效的 UDP 超时时长 {:?} (例如 5m)",
                self.udp_timeout
            ));
        }
        Ok(())
    }

    pub fn effective_domains(&self) -> Vec<String> {
        let mut out = vec![".ts.net".to_string()];
        let mut seen = HashSet::from([".ts.net".to_string(), "ts.net".to_string()]);
        for raw in &self.extra_domains {
            let d = raw.trim().to_ascii_lowercase();
            let d = d.trim_start_matches('.');
            if d.is_empty() || seen.contains(d) || seen.contains(&format!(".{d}")) {
                continue;
            }
            seen.insert(d.to_string());
            seen.insert(format!(".{d}"));
            out.push(format!(".{d}"));
        }
        out
    }

    pub fn effective_subnets(&self) -> Vec<String> {
        let mut out = vec![
            "100.64.0.0/10".to_string(),
            "fd7a:115c:a1e0::/48".to_string(),
        ];
        let mut seen = HashSet::from([
            "100.64.0.0/10".to_string(),
            "fd7a:115c:a1e0::/48".to_string(),
        ]);
        for raw in &self.extra_subnets {
            if let Ok(net) = raw.trim().parse::<IpNet>() {
                let canon = net.trunc().to_string();
                if seen.insert(canon.clone()) {
                    out.push(canon);
                }
            }
        }
        out
    }
}

pub fn runtime_goos() -> &'static str {
    if cfg!(target_os = "android") {
        "android"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(windows) {
        "windows"
    } else {
        "linux"
    }
}

pub fn parse_go_duration_secs(raw: &str) -> Option<f64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    let neg = if bytes[0] == b'-' {
        i = 1;
        true
    } else if bytes[0] == b'+' {
        i = 1;
        false
    } else {
        false
    };
    if i >= bytes.len() {
        return None;
    }
    let mut total = 0.0_f64;
    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        if i == num_start || i >= bytes.len() {
            return None;
        }
        let val: f64 = s[num_start..i].parse().ok()?;
        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() && bytes[i] != b'.' {
            i += 1;
        }
        let mult = match &s[unit_start..i] {
            "ns" => 1e-9,
            "us" | "µs" | "μs" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            _ => return None,
        };
        total += val * mult;
    }
    Some(if neg { -total } else { total })
}

fn clean_unique_strings(input: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in input {
        let v = item.trim();
        if !v.is_empty() && seen.insert(v.to_string()) {
            out.push(v.to_string());
        }
    }
    out
}

fn clean_unique_domains(input: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in input {
        let v = item.trim().to_ascii_lowercase();
        let v = v.trim_start_matches('.');
        if !v.is_empty() && seen.insert(v.to_string()) {
            out.push(v.to_string());
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SimulationInput {
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub source_ip: String,
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub process_path: String,
    #[serde(default)]
    pub package_name: String,
    #[serde(default)]
    pub port: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_port: Option<i32>,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub inbound: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SimulationResult {
    pub outbound: String,
    pub matched_rule: String,
    pub action: String,
}

#[derive(Debug, Clone, Default)]
pub struct ProxyNodeBypassTarget {
    pub domain: String,
    pub ips: Vec<String>,
    pub port: i32,
    pub port_ranges: Vec<String>,
}

pub fn simulate(profile: &RoutingProfile, input: &SimulationInput) -> SimulationResult {
    simulate_with_bypass_targets(profile, input, &[])
}

pub fn simulate_with_bypass_targets(
    profile: &RoutingProfile,
    input: &SimulationInput,
    bypass_targets: &[ProxyNodeBypassTarget],
) -> SimulationResult {
    let mut profile = profile.clone();
    profile.normalize();
    let domain = input.domain.trim().to_ascii_lowercase();
    let domain = domain.trim_end_matches('.');
    let parsed_ip: Option<IpAddr> = input.ip.trim().parse().ok();
    let source_ip: Option<IpAddr> = input.source_ip.trim().parse().ok();

    if profile.mode != "direct" {
        if let Some(ip) = parsed_ip {
            if ip == "169.254.169.254".parse::<IpAddr>().unwrap()
                || ip == "100.100.100.200".parse::<IpAddr>().unwrap()
                || ip == "fd00:ec2::254".parse::<IpAddr>().unwrap()
            {
                return SimulationResult {
                    outbound: "block".into(),
                    matched_rule: "builtin:cloud_metadata".into(),
                    action: "reject".into(),
                };
            }
        }
    }

    if profile.bypass_system_tailscale_enabled() {
        let ts_cgnat: IpNet = "100.64.0.0/10".parse().unwrap();
        let ts_ula: IpNet = "fd7a:115c:a1e0::/48".parse().unwrap();
        if let Some(ip) = parsed_ip {
            if ts_cgnat.contains(&ip) || ts_ula.contains(&ip) {
                return SimulationResult {
                    outbound: "direct".into(),
                    matched_rule: "builtin:system_tailscale".into(),
                    action: "route".into(),
                };
            }
        }
        if domain == "ts.net" || domain.ends_with(".ts.net") {
            return SimulationResult {
                outbound: "direct".into(),
                matched_rule: "builtin:system_tailscale".into(),
                action: "route".into(),
            };
        }
    }

    if profile.bypass_proxy_nodes
        && profile.mode != "direct"
        && matches_proxy_node_bypass(domain, parsed_ip, input.port, bypass_targets)
    {
        return SimulationResult {
            outbound: "direct".into(),
            matched_rule: "builtin:bypass_proxy_nodes".into(),
            action: "route".into(),
        };
    }

    if let Some(ip) = parsed_ip {
        if profile.bypass_lan && !is_fake_ip(&profile, ip) && is_private_or_local_ip(ip) {
            return SimulationResult {
                outbound: "direct".into(),
                matched_rule: "builtin:ip_is_private".into(),
                action: "route".into(),
            };
        }
        if !profile.ipv6_enabled() && profile.mode != "direct" && ip.is_ipv6() {
            let global_v6: IpNet = "2000::/3".parse().unwrap();
            if global_v6.contains(&ip) {
                return SimulationResult {
                    outbound: "block".into(),
                    matched_rule: "builtin:disable_ipv6".into(),
                    action: "reject".into(),
                };
            }
        }
    }

    let exempt_p2p = profile.webrtc_mode == "block" && profile.webrtc_exempt_p2p;
    if profile.mode != "direct" && is_webrtc_traffic(domain, input, exempt_p2p) {
        match profile.webrtc_mode.as_str() {
            "block" => {
                return SimulationResult {
                    outbound: "block".into(),
                    matched_rule: "webrtc:block".into(),
                    action: "reject".into(),
                };
            }
            "proxy" => {
                return SimulationResult {
                    outbound: "proxy".into(),
                    matched_rule: "webrtc:proxy".into(),
                    action: "route".into(),
                };
            }
            _ => {}
        }
    }

    match profile.mode.as_str() {
        "direct" => {
            return SimulationResult {
                outbound: "direct".into(),
                matched_rule: "mode:direct".into(),
                action: "route".into(),
            };
        }
        "global" => {
            return SimulationResult {
                outbound: "proxy".into(),
                matched_rule: "mode:global".into(),
                action: "route".into(),
            };
        }
        _ => {}
    }

    if profile.block_ads && is_known_ad_domain(domain) && !is_google_play_allowlist_domain(domain) {
        return SimulationResult {
            outbound: "block".into(),
            matched_rule: "builtin:geosite-category-ads-all".into(),
            action: "reject".into(),
        };
    }

    if profile.custom_rules_enabled_or_default() {
        for (i, rule) in profile.custom_rules.iter().enumerate() {
            if !rule.enabled {
                continue;
            }
            if matches_rule(rule, domain, parsed_ip, source_ip, input) {
                let name = if rule.name.is_empty() {
                    format!("custom_rule_{}", i + 1)
                } else {
                    rule.name.clone()
                };
                let mut out = if rule.outbound.is_empty() {
                    "proxy".to_string()
                } else {
                    rule.outbound.clone()
                };
                let mut action = "route".to_string();
                if out == "block" || out == "reject" {
                    out = "block".to_string();
                    action = "reject".to_string();
                }
                return SimulationResult {
                    outbound: out,
                    matched_rule: name,
                    action,
                };
            }
        }
    }

    match profile.effective_rule_strategy() {
        "whitelist" => {
            if !domain.is_empty()
                && !is_google_play_allowlist_domain(domain)
                && (domain.ends_with(".cn")
                    || domain == "baidu.com"
                    || domain.ends_with(".baidu.com")
                    || domain.ends_with(".qq.com")
                    || domain.ends_with(".taobao.com")
                    || domain.ends_with(".jd.com")
                    || domain.ends_with(".bilibili.com"))
            {
                return SimulationResult {
                    outbound: "direct".into(),
                    matched_rule: "builtin:geosite-cn".into(),
                    action: "route".into(),
                };
            }
            if let Some(ip) = parsed_ip {
                if is_cn_probe_hint_ip(ip) {
                    return SimulationResult {
                        outbound: "direct".into(),
                        matched_rule: "builtin:geoip-cn".into(),
                        action: "route".into(),
                    };
                }
            }
            SimulationResult {
                outbound: "proxy".into(),
                matched_rule: "route.final".into(),
                action: "route".into(),
            }
        }
        "blacklist" => {
            let tag = profile.effective_blacklist_ruleset_tag();
            if is_known_blacklist_domain(domain) {
                return SimulationResult {
                    outbound: "proxy".into(),
                    matched_rule: format!("builtin:{tag}"),
                    action: "route".into(),
                };
            }
            SimulationResult {
                outbound: "direct".into(),
                matched_rule: "route.final".into(),
                action: "route".into(),
            }
        }
        _ => SimulationResult {
            outbound: profile.effective_custom_final_outbound().into(),
            matched_rule: "route.final".into(),
            action: "route".into(),
        },
    }
}

fn is_fake_ip(profile: &RoutingProfile, ip: IpAddr) -> bool {
    if !profile.fake_ip {
        return false;
    }
    for raw in [&profile.fake_ip_v4_range, &profile.fake_ip_v6_range] {
        if let Ok(net) = raw.trim().parse::<IpNet>() {
            if net.contains(&ip) {
                return true;
            }
        }
    }
    false
}

pub fn is_private_or_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_private() || v4.is_loopback() || v4.is_link_local();
            }
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn port_matches_target(port: i32, target: &ProxyNodeBypassTarget) -> bool {
    if port <= 0 {
        return false;
    }
    if target.port > 0 && port == target.port {
        return true;
    }
    for raw in &target.port_ranges {
        let clean = raw.trim().replace('-', ":");
        if let Some((lo_s, hi_s)) = clean.split_once(':') {
            if let (Ok(lo), Ok(hi)) = (lo_s.trim().parse::<i32>(), hi_s.trim().parse::<i32>()) {
                if port >= lo && port <= hi {
                    return true;
                }
            }
        } else if let Ok(p) = clean.parse::<i32>() {
            if p > 0 && port == p {
                return true;
            }
        }
    }
    false
}

fn matches_proxy_node_bypass(
    domain: &str,
    ip: Option<IpAddr>,
    port: i32,
    targets: &[ProxyNodeBypassTarget],
) -> bool {
    if port <= 0 || targets.is_empty() {
        return false;
    }
    for t in targets {
        if !port_matches_target(port, t) {
            continue;
        }
        if !domain.is_empty()
            && !t.domain.is_empty()
            && t.domain
                .trim()
                .trim_end_matches('.')
                .eq_ignore_ascii_case(domain)
        {
            return true;
        }
        if let Some(cur_ip) = ip {
            for raw_ip in &t.ips {
                if let Ok(tip) = raw_ip.trim().parse::<IpAddr>() {
                    if unmap_ip(tip) == unmap_ip(cur_ip) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

fn is_stun_port(port: i32, exempt_p2p: bool) -> bool {
    match port {
        3478 | 5349 => !exempt_p2p,
        19302 | 19305 | 19306 | 19307 => true,
        _ => false,
    }
}

fn is_webrtc_traffic(domain: &str, input: &SimulationInput, exempt_p2p: bool) -> bool {
    if input.protocol.trim().eq_ignore_ascii_case("stun") {
        if exempt_p2p
            && input.network.trim().eq_ignore_ascii_case("udp")
            && matches!(input.port, 3478 | 5349)
        {
            return false;
        }
        return true;
    }
    if domain.contains("stun.") || domain.starts_with("turn.") || domain.contains(".turn.") {
        return true;
    }
    let net = input.network.trim();
    if net.eq_ignore_ascii_case("udp") && is_stun_port(input.port, exempt_p2p) {
        return true;
    }
    net.eq_ignore_ascii_case("tcp") && matches!(input.port, 3478 | 5349)
}

fn is_known_blacklist_domain(domain: &str) -> bool {
    if domain.is_empty() {
        return false;
    }
    if is_google_play_allowlist_domain(domain) {
        return true;
    }
    const SUFFIXES: &[&str] = &[
        "google.com",
        "youtube.com",
        "googlevideo.com",
        "gstatic.com",
        "googleapis.com",
        "github.com",
        "githubusercontent.com",
        "openai.com",
        "chatgpt.com",
        "anthropic.com",
        "claude.ai",
        "x.com",
        "twitter.com",
        "t.me",
        "telegram.org",
        "facebook.com",
        "instagram.com",
        "wikipedia.org",
        "reddit.com",
        "discord.com",
        "netflix.com",
    ];
    SUFFIXES
        .iter()
        .any(|s| domain == *s || domain.ends_with(&format!(".{s}")))
}

fn is_known_ad_domain(domain: &str) -> bool {
    if domain.is_empty() {
        return false;
    }
    const SUFFIXES: &[&str] = &[
        "doubleclick.net",
        "googlesyndication.com",
        "googleadservices.com",
        "adservice.google.com",
        "pangolin-sdk-toutiao.com",
        "ads.youtube.com",
    ];
    SUFFIXES
        .iter()
        .any(|s| domain == *s || domain.ends_with(&format!(".{s}")))
}

fn is_cn_probe_hint_ip(ip: IpAddr) -> bool {
    const CIDRS: &[&str] = &["223.5.5.0/24", "114.114.114.0/24", "119.29.29.0/24"];
    CIDRS
        .iter()
        .any(|c| c.parse::<IpNet>().map(|n| n.contains(&ip)).unwrap_or(false))
}

fn matches_port_range(port: i32, range: &str) -> bool {
    // Profile normalization already translates hyphenated ranges to colons.
    let Some((start, end)) = range.split_once(':') else {
        return false;
    };
    let bound = |value: &str, default: u16| match value.trim() {
        "" => Some(default),
        value => value.parse::<u16>().ok(),
    };
    match (bound(start, 0), bound(end, u16::MAX)) {
        (Some(lo), Some(hi)) => (i32::from(lo)..=i32::from(hi)).contains(&port),
        _ => false,
    }
}

fn matches_rule(
    rule: &RoutingRule,
    domain: &str,
    ip: Option<IpAddr>,
    source_ip: Option<IpAddr>,
    input: &SimulationInput,
) -> bool {
    let (matched, has_cond) = eval_rule_conditions(rule, domain, ip, source_ip, input);
    if !has_cond {
        return false;
    }
    if rule.invert {
        !matched
    } else {
        matched
    }
}

fn eval_rule_conditions(
    rule: &RoutingRule,
    domain: &str,
    ip: Option<IpAddr>,
    source_ip: Option<IpAddr>,
    input: &SimulationInput,
) -> (bool, bool) {
    let mut has_cond = false;
    if !rule.domains.is_empty() {
        has_cond = true;
        if domain.is_empty()
            || !rule
                .domains
                .iter()
                .any(|d| d.trim().eq_ignore_ascii_case(domain))
        {
            return (false, has_cond);
        }
    }
    if !rule.domain_suffix.is_empty() {
        has_cond = true;
        let ok = !domain.is_empty()
            && rule.domain_suffix.iter().any(|s| {
                let s = s.trim().trim_start_matches('.').to_ascii_lowercase();
                domain == s || domain.ends_with(&format!(".{s}"))
            });
        if !ok {
            return (false, has_cond);
        }
    }
    if !rule.domain_keyword.is_empty() {
        has_cond = true;
        let ok = !domain.is_empty()
            && rule
                .domain_keyword
                .iter()
                .any(|kw| domain.contains(&kw.trim().to_ascii_lowercase()));
        if !ok {
            return (false, has_cond);
        }
    }
    if !rule.domain_regex.is_empty() {
        has_cond = true;
        let ok = !domain.is_empty()
            && rule.domain_regex.iter().any(|pat| {
                Regex::new(pat.trim())
                    .map(|re| re.is_match(domain))
                    .unwrap_or(false)
            });
        if !ok {
            return (false, has_cond);
        }
    }
    if !rule.ip_cidr.is_empty() {
        has_cond = true;
        let ok = ip
            .map(|addr| {
                rule.ip_cidr.iter().any(|raw| {
                    raw.trim()
                        .parse::<IpNet>()
                        .map(|n| n.contains(&addr))
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false);
        if !ok {
            return (false, has_cond);
        }
    }
    if !rule.source_ip_cidr.is_empty() {
        has_cond = true;
        let ok = source_ip
            .map(|addr| {
                rule.source_ip_cidr.iter().any(|raw| {
                    raw.trim()
                        .parse::<IpNet>()
                        .map(|n| n.contains(&addr))
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false);
        if !ok {
            return (false, has_cond);
        }
    }
    if rule.ip_is_private {
        has_cond = true;
        if !ip.map(is_private_or_local_ip).unwrap_or(false) {
            return (false, has_cond);
        }
    }
    if !rule.network.is_empty() {
        has_cond = true;
        let ok = !input.network.is_empty()
            && rule
                .network
                .iter()
                .any(|n| n.trim().eq_ignore_ascii_case(input.network.trim()));
        if !ok {
            return (false, has_cond);
        }
    }
    if !rule.process_name.is_empty() {
        has_cond = true;
        let ok = !input.process_name.is_empty()
            && rule
                .process_name
                .iter()
                .any(|p| p.trim().eq_ignore_ascii_case(input.process_name.trim()));
        if !ok {
            return (false, has_cond);
        }
    }
    if !rule.process_path.is_empty() {
        has_cond = true;
        let ok = !input.process_path.is_empty()
            && rule
                .process_path
                .iter()
                .any(|p| p.trim().eq_ignore_ascii_case(input.process_path.trim()));
        if !ok {
            return (false, has_cond);
        }
    }
    if !rule.package_name.is_empty() {
        has_cond = true;
        let ok = !input.package_name.is_empty()
            && rule
                .package_name
                .iter()
                .any(|p| p.trim().eq_ignore_ascii_case(input.package_name.trim()));
        if !ok {
            return (false, has_cond);
        }
    }
    // sing-box groups exact destination ports and ranges together. The source
    // port is a separate condition, and an omitted input cannot satisfy it.
    if !rule.source_port.is_empty() {
        has_cond = true;
        if !input
            .source_port
            .is_some_and(|port| (1..=65535).contains(&port) && rule.source_port.contains(&port))
        {
            return (false, has_cond);
        }
    }
    if !rule.port.is_empty() || !rule.port_range.is_empty() {
        has_cond = true;
        let ok = (1..=65535).contains(&input.port)
            && (rule.port.contains(&input.port)
                || rule
                    .port_range
                    .iter()
                    .any(|range| matches_port_range(input.port, range)));
        if !ok {
            return (false, has_cond);
        }
    }
    if !rule.protocol.is_empty() {
        has_cond = true;
        let ok = !input.protocol.is_empty()
            && rule
                .protocol
                .iter()
                .any(|p| p.trim().eq_ignore_ascii_case(input.protocol.trim()));
        if !ok {
            return (false, has_cond);
        }
    }
    if !rule.rule_set.is_empty() {
        has_cond = true;
        let ok = rule.rule_set.iter().any(|raw_tag| {
            let tag = raw_tag.trim().to_ascii_lowercase();
            let suffix_match = |suffixes: &[&str]| {
                !domain.is_empty()
                    && suffixes
                        .iter()
                        .any(|s| domain == *s || domain.ends_with(&format!(".{s}")))
            };
            match tag.as_str() {
                "geosite-cn" => {
                    !domain.is_empty()
                        && !is_google_play_allowlist_domain(domain)
                        && (domain.ends_with(".cn")
                            || suffix_match(&[
                                "baidu.com",
                                "qq.com",
                                "taobao.com",
                                "jd.com",
                                "bilibili.com",
                                "163.com",
                                "zhihu.com",
                            ]))
                }
                "geosite-geolocation-!cn" | "geosite-gfw" => {
                    !domain.is_empty()
                        && !domain.ends_with(".cn")
                        && !suffix_match(&[
                            "baidu.com",
                            "qq.com",
                            "taobao.com",
                            "jd.com",
                            "bilibili.com",
                        ])
                }
                "geosite-category-ads-all" => {
                    !domain.is_empty()
                        && (domain.contains("doubleclick")
                            || domain.contains("googlesyndication")
                            || domain.starts_with("ad.")
                            || domain.starts_with("ads."))
                }
                "geosite-openai" => suffix_match(&[
                    "openai.com",
                    "chatgpt.com",
                    "oaistatic.com",
                    "oaiusercontent.com",
                ]),
                "geosite-anthropic" => suffix_match(&["anthropic.com", "claude.ai", "claude.com"]),
                "geosite-google" => suffix_match(&[
                    "google.com",
                    "googleapis.com",
                    "gstatic.com",
                    "googleusercontent.com",
                    "gmail.com",
                ]),
                "geosite-youtube" => {
                    suffix_match(&["youtube.com", "youtu.be", "googlevideo.com", "ytimg.com"])
                }
                "geosite-github" => suffix_match(&[
                    "github.com",
                    "githubusercontent.com",
                    "githubassets.com",
                    "github.io",
                    "ghcr.io",
                ]),
                "geosite-telegram" => {
                    suffix_match(&["t.me", "telegram.org", "telegram.me", "telegra.ph"])
                }
                "geoip-telegram" => ip.is_some_and(|addr| {
                    [
                        "91.108.4.0/22",
                        "91.108.8.0/22",
                        "91.108.12.0/22",
                        "91.108.16.0/22",
                        "91.108.20.0/22",
                        "91.108.56.0/22",
                        "149.154.160.0/20",
                    ]
                    .iter()
                    .any(|cidr| cidr.parse::<IpNet>().is_ok_and(|n| n.contains(&addr)))
                }),
                _ => false,
            }
        });
        if !ok {
            return (false, has_cond);
        }
    }
    if !rule.inbound.is_empty() {
        has_cond = true;
        let ok = !input.inbound.is_empty()
            && rule
                .inbound
                .iter()
                .any(|ib| ib.trim().eq_ignore_ascii_case(input.inbound.trim()));
        if !ok {
            return (false, has_cond);
        }
    }
    (has_cond, has_cond)
}

pub fn default_common_custom_rules() -> Vec<RoutingRule> {
    let s = |list: &[&str]| list.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();
    vec![
        RoutingRule {
            id: "preset-ai-services".into(),
            name: "AI 服务（OpenAI / Claude / Gemini / Cursor / Antigravity）".into(),
            enabled: true,
            domain_suffix: s(&[
                "openai.com",
                "chatgpt.com",
                "oaistatic.com",
                "oaiusercontent.com",
                "anthropic.com",
                "claude.ai",
                "claude.com",
                "gemini.google.com",
                "aistudio.google.com",
                "generativelanguage.googleapis.com",
                "deepmind.google",
                "notebooklm.google.com",
                "labs.google",
                "antigravity.google",
                "antigravity.google.com",
                "jetski-webchannel.googleapis.com",
                "aicode.googleapis.com",
                "cloudcode-pa.googleapis.com",
                "daily-cloudcode-pa.googleapis.com",
                "cursor.sh",
                "cursor.com",
                "perplexity.ai",
                "x.ai",
                "grok.com",
                "githubcopilot.com",
                "poe.com",
            ]),
            outbound: "proxy".into(),
            ..Default::default()
        },
        RoutingRule {
            id: "preset-google-play".into(),
            name: "Google Play 商店与下载（代理）".into(),
            enabled: true,
            domain_suffix: s(&[
                "play.google.com",
                "play.googleapis.com",
                "play-fe.googleapis.com",
                "playatoms-pa.googleapis.com",
                "play-lh.googleusercontent.com",
                "android.clients.google.com",
                "android.googleapis.com",
                "android.com",
                "gvt1.com",
                "gvt2.com",
                "gvt3.com",
                "gvt1-cn.com",
                "gvt2-cn.com",
                "xn--ngstr-lra8j.com",
                "dl.google.com",
                "services.googleapis.cn",
                "payments.google.com",
                "pay.google.com",
            ]),
            outbound: "proxy".into(),
            ..Default::default()
        },
        RoutingRule {
            id: "preset-google-youtube".into(),
            name: "YouTube 流媒体（代理）".into(),
            enabled: true,
            domain_suffix: s(&[
                "youtube.com",
                "youtu.be",
                "googlevideo.com",
                "ytimg.com",
                "ggpht.com",
            ]),
            outbound: "proxy".into(),
            ..Default::default()
        },
        RoutingRule {
            id: "preset-google-core".into(),
            name: "Google 核心与 Firebase（代理）".into(),
            enabled: true,
            domain_suffix: s(&[
                "google.com",
                "google.com.hk",
                "googleapis.com",
                "gstatic.com",
                "googleusercontent.com",
                "gmail.com",
                "googlemail.com",
                "firebaseio.com",
                "firebaseapp.com",
                "g.co",
                "goo.gl",
            ]),
            outbound: "proxy".into(),
            ..Default::default()
        },
        RoutingRule {
            id: "preset-github-dev".into(),
            name: "GitHub 与开发者生态（代理）".into(),
            enabled: true,
            domain_suffix: s(&[
                "github.com",
                "githubusercontent.com",
                "githubassets.com",
                "github.io",
                "ghcr.io",
                "docker.io",
                "docker.com",
                "huggingface.co",
                "hf.co",
                "npmjs.org",
                "npmjs.com",
                "pypi.org",
                "files.pythonhosted.org",
                "crates.io",
                "pkg.go.dev",
                "proxy.golang.org",
                "stackoverflow.com",
                "vercel.com",
            ]),
            outbound: "proxy".into(),
            ..Default::default()
        },
        RoutingRule {
            id: "preset-steam-download-direct".into(),
            name: "Steam 下载与本地 CDN（直连）".into(),
            enabled: true,
            domain_suffix: s(&[
                "steamserver.net",
                "steamcontent.com",
                "dl.steam.clngaa.com",
                "st.dl.eccdnx.com",
                "st.dl.bscstorage.net",
                "steampipe.akamaized.net",
            ]),
            outbound: "direct".into(),
            ..Default::default()
        },
        RoutingRule {
            id: "preset-steam-game-ports-direct".into(),
            name: "Steam 游戏联机端口（直连）".into(),
            enabled: true,
            port_range: s(&["27015:27050"]),
            outbound: "direct".into(),
            ..Default::default()
        },
        RoutingRule {
            id: "preset-steam-store-proxy".into(),
            name: "Steam 登录 / 商店 / 社区（代理）".into(),
            enabled: true,
            domain_suffix: s(&[
                "steampowered.com",
                "steamcommunity.com",
                "steamstatic.com",
                "steamcommunity-a.akamaihd.net",
                "steamgames.com",
                "steamusercontent.com",
                "s.team",
            ]),
            outbound: "proxy".into(),
            ..Default::default()
        },
        RoutingRule {
            id: "preset-social-streaming".into(),
            name: "通讯与海外流媒体（Telegram / Discord / Netflix / Spotify / X）".into(),
            enabled: true,
            domain_suffix: s(&[
                "t.me",
                "telegram.org",
                "telegram.me",
                "telegra.ph",
                "telesco.pe",
                "discord.com",
                "discord.gg",
                "discordapp.com",
                "discordapp.net",
                "discord.media",
                "netflix.com",
                "netflix.net",
                "nflxvideo.net",
                "nflximg.net",
                "nflxso.net",
                "spotify.com",
                "scdn.co",
                "spotifycdn.com",
                "x.com",
                "twitter.com",
                "twimg.com",
                "t.co",
            ]),
            outbound: "proxy".into(),
            ..Default::default()
        },
        RoutingRule {
            id: "preset-telegram-ip-proxy".into(),
            name: "Telegram 直连 IP 段（代理）".into(),
            enabled: true,
            ip_cidr: s(&[
                "91.108.4.0/22",
                "91.108.8.0/22",
                "91.108.12.0/22",
                "91.108.16.0/22",
                "91.108.20.0/22",
                "91.108.56.0/22",
                "149.154.160.0/20",
            ]),
            outbound: "proxy".into(),
            ..Default::default()
        },
        RoutingRule {
            id: "preset-apple-ms-cn-direct".into(),
            name: "Apple / Microsoft 下载与国内常用直连".into(),
            enabled: true,
            domain_suffix: s(&[
                "mzstatic.com",
                "apple-dns.net",
                "cdn-apple.com",
                "itunes.apple.com",
                "updates.cdn-apple.com",
                "swcdn.apple.com",
                "icloud-content.com",
                "push.apple.com",
                "windowsupdate.com",
                "update.microsoft.com",
                "download.microsoft.com",
                "msftconnecttest.com",
                "msftncsi.com",
                "dl.delivery.mp.microsoft.com",
                "alipay.com",
                "alicdn.com",
                "weixin.qq.com",
                "qq.com",
                "taobao.com",
                "jd.com",
                "bilibili.com",
                "hdslb.com",
                "12306.cn",
                "gov.cn",
            ]),
            outbound: "direct".into(),
            ..Default::default()
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulation_combines_destination_ports_and_ranges() {
        let profile = RoutingProfile {
            custom_rules: vec![RoutingRule {
                name: "ports".into(),
                enabled: true,
                port: vec![443],
                port_range: vec![":80".into(), "8000-9000".into(), "50000:".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        let matches = |port| {
            let input = SimulationInput {
                port,
                ..Default::default()
            };
            simulate(&profile, &input).matched_rule == "ports"
        };
        for port in [1, 80, 443, 8000, 8080, 9000, 50000, 65535] {
            assert!(matches(port), "expected a match for {port}");
        }
        for port in [0, 81, 7999, 9001, 49999, 65536] {
            assert!(!matches(port), "unexpected match for {port}");
        }
    }

    #[test]
    fn simulation_requires_source_port_only_when_filtered() {
        let mut profile = RoutingProfile {
            custom_rules: vec![RoutingRule {
                name: "ports".into(),
                enabled: true,
                port: vec![443],
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut input: SimulationInput = serde_json::from_str(r#"{"port":443}"#).unwrap();
        assert_eq!(simulate(&profile, &input).matched_rule, "ports");
        profile.custom_rules[0].source_port = vec![1234];
        assert_ne!(simulate(&profile, &input).matched_rule, "ports");
        input.source_port = Some(1234);
        assert_eq!(simulate(&profile, &input).matched_rule, "ports");
        input.port = 80;
        assert_ne!(simulate(&profile, &input).matched_rule, "ports");
        profile.custom_rules[0].port.clear();
        assert_eq!(simulate(&profile, &input).matched_rule, "ports");
        input.source_port = Some(4321);
        assert_ne!(simulate(&profile, &input).matched_rule, "ports");
    }
}
