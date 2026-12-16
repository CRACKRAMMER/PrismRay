// SPDX-License-Identifier: MPL-2.0

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::deserialize_null_default;
use crate::xray::compiler::bypass_rules;
use crate::xray::types::{LogConfig, RoutingConfig, RoutingRule, XrayConfig};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Preferences {
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub log_level: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub rules: Vec<RoutingRule>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub dns_servers: Vec<String>,
    #[serde(default)]
    pub domain_strategy: String,
}

impl Preferences {
    pub fn validate(&self) -> Result<(), String> {
        if !matches!(
            self.mode.as_str(),
            "rule" | "custom" | "global" | "bypass-lan" | "bypass-cn" | "direct"
        ) {
            return Err("invalid routing preset".into());
        }
        if !matches!(
            self.log_level.as_str(),
            "" | "error" | "warning" | "info" | "debug"
        ) {
            return Err("log level must be error, warning, info or debug".into());
        }
        if !matches!(
            self.domain_strategy.as_str(),
            "AsIs" | "IPIfNonMatch" | "IPOnDemand"
        ) {
            return Err("invalid domain strategy".into());
        }
        for r in &self.rules {
            if !matches!(r.outbound_tag.as_str(), "direct" | "block" | "proxy") {
                return Err("custom rule target must be proxy, direct or block".into());
            }
            if r.domain.is_empty() && r.ip.is_empty() {
                return Err("rule requires domain or IP".into());
            }
            if !r.balancer_tag.is_empty() || !r.inbound_tag.is_empty() {
                return Err("custom inbound/balancer rules are not supported".into());
            }
        }
        for d in &self.dns_servers {
            if d.is_empty() {
                return Err("empty DNS server".into());
            }
        }
        Ok(())
    }
}

impl XrayConfig {
    pub fn apply_preferences(&mut self, mut p: Preferences) -> Result<(), String> {
        p.validate()?;
        let routing = self.routing.get_or_insert_with(RoutingConfig::default);
        let mut rules = Vec::new();
        if let Some(first) = routing.rules.first() {
            rules.push(first.clone());
        }
        let tail = if routing.rules.len() > 1 {
            &routing.rules[1..]
        } else {
            &[]
        };

        if matches!(
            p.mode.as_str(),
            "rule" | "custom" | "bypass-lan" | "bypass-cn"
        ) {
            for mut r in p.rules {
                r.rule_type = "field".into();
                if r.outbound_tag == "proxy" {
                    for target in tail {
                        if !target.domain.is_empty() || !target.ip.is_empty() {
                            continue;
                        }
                        let mut custom = r.clone();
                        custom.inbound_tag = target.inbound_tag.clone();
                        custom.outbound_tag = target.outbound_tag.clone();
                        custom.balancer_tag = target.balancer_tag.clone();
                        rules.push(custom);
                    }
                } else {
                    rules.push(r);
                }
            }
            if p.mode == "rule" || p.mode == "bypass-cn" {
                rules.extend(bypass_rules());
            } else if p.mode == "bypass-lan" {
                rules.push(RoutingRule {
                    rule_type: "field".into(),
                    outbound_tag: "direct".into(),
                    ip: vec!["geoip:private".into()],
                    ..Default::default()
                });
            }
        }
        if p.mode == "direct" {
            rules.push(RoutingRule {
                rule_type: "field".into(),
                port: "0-65535".into(),
                outbound_tag: "direct".into(),
                ..Default::default()
            });
        } else {
            for r in tail {
                if r.domain.is_empty() && r.ip.is_empty() {
                    rules.push(r.clone());
                }
            }
        }
        routing.rules = rules;
        routing.domain_strategy = p.domain_strategy;
        if p.log_level.is_empty() {
            p.log_level = "warning".into();
        }
        self.log.get_or_insert_with(LogConfig::default).log_level = p.log_level;
        if !p.dns_servers.is_empty() {
            self.dns = Some(json!({
                "servers": p.dns_servers,
                "queryStrategy": "UseIP"
            }));
        }
        Ok(())
    }
}
