// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::config::{ListenConfig, Node, Protocol};
use crate::xray::types::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeSpec {
    #[serde(alias = "Node")]
    pub node: Node,
    #[serde(alias = "ListenPort")]
    pub listen_port: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auth_username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auth_password: String,
}

pub fn bypass_rules() -> Vec<RoutingRule> {
    vec![
        RoutingRule {
            rule_type: "field".into(),
            outbound_tag: "direct".into(),
            domain: vec!["geosite:cn".into()],
            ..Default::default()
        },
        RoutingRule {
            rule_type: "field".into(),
            outbound_tag: "direct".into(),
            ip: vec!["geoip:private".into(), "geoip:cn".into()],
            ..Default::default()
        },
    ]
}

fn base_config(stats_port: i32) -> XrayConfig {
    XrayConfig {
        dns: None,
        log: Some(LogConfig {
            log_level: "warning".into(),
            ..Default::default()
        }),
        stats: Some(StatsConfig {}),
        api: Some(APIConfig {
            tag: "api".into(),
            services: vec!["StatsService".into()],
        }),
        policy: Some(PolicyConfig {
            system: Some(SystemPolicy {
                stats_inbound_uplink: true,
                stats_inbound_downlink: true,
                stats_outbound_uplink: true,
                stats_outbound_downlink: true,
            }),
        }),
        inbounds: vec![InboundConfig {
            tag: "api".into(),
            port: stats_port,
            listen: "127.0.0.1".into(),
            protocol: "dokodemo-door".into(),
            settings: Some(json!({"address": "127.0.0.1"})),
            sniffing: None,
        }],
        outbounds: Vec::new(),
        routing: Some(RoutingConfig {
            domain_strategy: "AsIs".into(),
            rules: vec![RoutingRule {
                rule_type: "field".into(),
                inbound_tag: vec!["api".into()],
                outbound_tag: "api".into(),
                ..Default::default()
            }],
            balancers: Vec::new(),
        }),
    }
}

fn append_direct_block(cfg: &mut XrayConfig) {
    cfg.outbounds.push(OutboundConfig {
        tag: "direct".into(),
        protocol: "freedom".into(),
        ..Default::default()
    });
    cfg.outbounds.push(OutboundConfig {
        tag: "block".into(),
        protocol: "blackhole".into(),
        ..Default::default()
    });
}

fn build_proxy_outbound(node: &Node, tag: &str) -> Result<OutboundConfig, String> {
    let mut network = node.network.clone();
    if network.is_empty() {
        network = "tcp".into();
    }
    if network == "splithttp" {
        network = "xhttp".into();
    }
    let mut security = node.security.clone();
    if security.is_empty() {
        security = "none".into();
    }

    let mux_compatible = !node.flow.to_ascii_lowercase().contains("vision") && network != "xhttp";
    let mut outbound = OutboundConfig {
        tag: tag.to_string(),
        protocol: node.protocol.as_str().to_string(),
        settings: None,
        stream_settings: Some(StreamSettings {
            network: network.clone(),
            security: security.clone(),
            ..Default::default()
        }),
        mux: Some(MuxConfig {
            enabled: node.mux_enabled && mux_compatible,
            concurrency: 8,
        }),
    };

    match node.protocol {
        Protocol::VMess => {
            let cipher = if node.cipher.is_empty() {
                "auto"
            } else {
                node.cipher.as_str()
            };
            outbound.settings = Some(json!({
                "vnext": [{
                    "address": node.address,
                    "port": node.port,
                    "users": [{
                        "id": node.uuid,
                        "alterId": node.alter_id,
                        "security": cipher
                    }]
                }]
            }));
        }
        Protocol::VLESS => {
            let enc = if node.vless_encryption.is_empty() {
                "none"
            } else {
                node.vless_encryption.as_str()
            };
            outbound.settings = Some(json!({
                "vnext": [{
                    "address": node.address,
                    "port": node.port,
                    "users": [{
                        "id": node.uuid,
                        "encryption": enc,
                        "flow": node.flow
                    }]
                }]
            }));
        }
        Protocol::Shadowsocks => {
            let method = if node.method.is_empty() {
                node.security.as_str()
            } else {
                node.method.as_str()
            };
            outbound.settings = Some(json!({
                "servers": [{
                    "address": node.address,
                    "port": node.port,
                    "method": method,
                    "password": node.password
                }]
            }));
            if network == "tcp" && security == "none" {
                outbound.stream_settings = None;
            }
        }
        Protocol::Trojan => {
            outbound.settings = Some(json!({
                "servers": [{
                    "address": node.address,
                    "port": node.port,
                    "password": node.password
                }]
            }));
        }
        Protocol::Socks | Protocol::HTTP => {
            let mut srv = Map::new();
            srv.insert("address".into(), json!(node.address));
            srv.insert("port".into(), json!(node.port));
            if !node.username.is_empty() || !node.password.is_empty() {
                srv.insert(
                    "users".into(),
                    json!([{"user": node.username, "pass": node.password}]),
                );
            }
            outbound.settings = Some(json!({"servers": [Value::Object(srv)]}));
            if node.protocol == Protocol::Socks || security == "none" {
                outbound.stream_settings = None;
            }
        }
        _ => {
            return Err(format!(
                "unsupported protocol for xray: {}",
                node.protocol.as_str()
            ));
        }
    }

    if let Some(ss) = outbound.stream_settings.as_mut() {
        if security == "tls" {
            let sni = if !node.sni.trim().is_empty() {
                node.sni.clone()
            } else if !node.host.trim().is_empty() {
                node.host.clone()
            } else {
                node.address.clone()
            };
            let raw_fp = node.fingerprint.trim();
            let fp = if raw_fp.eq_ignore_ascii_case("none") || raw_fp.eq_ignore_ascii_case("off") {
                String::new()
            } else {
                raw_fp.to_string()
            };
            ss.tls_settings = Some(TLSConfig {
                server_name: sni,
                fingerprint: fp,
                allow_insecure: node.allow_insecure,
                alpn: node.alpn.clone(),
            });
        } else if security == "reality" {
            let raw_fp = node.fingerprint.trim();
            let fp = if raw_fp.is_empty()
                || raw_fp.eq_ignore_ascii_case("none")
                || raw_fp.eq_ignore_ascii_case("off")
            {
                "chrome".to_string()
            } else {
                raw_fp.to_string()
            };
            ss.reality_settings = Some(RealityConfig {
                fingerprint: fp,
                server_name: node.sni.clone(),
                public_key: node.public_key.clone(),
                short_id: node.short_id.clone(),
                spider_x: node.spider_x.clone(),
                mldsa65_verify: node.mldsa65_verify.clone(),
            });
        }

        match network.as_str() {
            "ws" => {
                let mut headers = BTreeMap::new();
                if let Some(ref h) = node.ws_headers {
                    if !h.is_empty() {
                        headers = h.clone();
                    } else if !node.host.is_empty() {
                        headers.insert("Host".into(), node.host.clone());
                    }
                } else if !node.host.is_empty() {
                    headers.insert("Host".into(), node.host.clone());
                }
                ss.ws_settings = Some(WebSocketConfig {
                    path: node.path.clone(),
                    headers,
                });
            }
            "grpc" => {
                ss.grpc_settings = Some(GRPCConfig {
                    service_name: node.service_name.clone(),
                    multi_mode: false,
                });
            }
            "xhttp" => {
                let mut xhttp = Map::new();
                if !node.xhttp_mode.is_empty() {
                    xhttp.insert("mode".into(), json!(node.xhttp_mode));
                }
                if !node.host.is_empty() {
                    xhttp.insert("host".into(), json!(node.host));
                }
                if !node.path.is_empty() {
                    xhttp.insert("path".into(), json!(node.path));
                }
                if let Some(ref extra) = node.xhttp_extra {
                    if !extra.is_empty() {
                        xhttp.insert("extra".into(), Value::Object(extra.clone()));
                    }
                }
                ss.xhttp_settings = Some(xhttp);
            }
            "httpupgrade" => {
                ss.httpupgrade_settings = Some(HTTPUpgradeConfig {
                    path: node.path.clone(),
                    host: node.host.clone(),
                });
            }
            _ => {}
        }
    }

    Ok(outbound)
}

pub fn generate_config(
    node: &Node,
    mut inbound_port: i32,
    mut stats_port: i32,
) -> Result<XrayConfig, String> {
    node.validate()?;
    if inbound_port == 0 {
        inbound_port = 10808;
    }
    if stats_port == 0 {
        stats_port = 10085;
    }
    if !(1..65535).contains(&inbound_port)
        || !(1..=65535).contains(&stats_port)
        || stats_port == inbound_port
        || stats_port == inbound_port + 1
    {
        return Err("invalid or conflicting inbound/stats ports".into());
    }

    let mut cfg = base_config(stats_port);
    cfg.inbounds.push(InboundConfig {
        tag: "socks-in".into(),
        port: inbound_port,
        listen: "127.0.0.1".into(),
        protocol: "socks".into(),
        sniffing: Some(SniffingConfig {
            enabled: true,
            dest_override: vec!["http".into(), "tls".into()],
            route_only: false,
        }),
        settings: Some(json!({"udp": true})),
    });
    cfg.inbounds.push(InboundConfig {
        tag: "http-in".into(),
        port: inbound_port + 1,
        listen: "127.0.0.1".into(),
        protocol: "http".into(),
        sniffing: None,
        settings: None,
    });

    let proxy_ob = build_proxy_outbound(node, "proxy")?;
    cfg.outbounds.push(proxy_ob);
    append_direct_block(&mut cfg);

    let routing = cfg.routing.as_mut().unwrap();
    routing.rules.extend(bypass_rules());
    routing.rules.push(RoutingRule {
        rule_type: "field".into(),
        outbound_tag: "proxy".into(),
        port: "0-65535".into(),
        ..Default::default()
    });
    Ok(cfg)
}

pub fn generate_multi_listener_config(
    listeners: &[ListenConfig],
    nodes: &[Node],
    mut stats_port: i32,
) -> Result<XrayConfig, String> {
    if stats_port == 0 {
        stats_port = 10085;
    }
    let mut cfg = base_config(stats_port);
    let mut used_ports: HashSet<i32> = HashSet::from([stats_port]);
    let mut active_listeners = 0usize;

    let node_map: HashMap<&str, &Node> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut created_outbounds: HashSet<String> = HashSet::new();

    for lis in listeners {
        if !lis.enabled || lis.node_ids.is_empty() {
            continue;
        }
        if !(1..=65535).contains(&lis.port) || used_ports.contains(&lis.port) {
            return Err(format!(
                "listener {:?} has an invalid or duplicate port",
                lis.name
            ));
        }
        if lis.address.is_empty() {
            return Err(format!("listener {:?} requires a listen address", lis.name));
        }
        if !matches!(lis.protocol.as_str(), "" | "socks" | "http") {
            return Err("unsupported listener protocol".into());
        }
        used_ports.insert(lis.port);
        active_listeners += 1;

        let inbound_tag = format!("in-{}", lis.id);
        let proto = if lis.protocol.is_empty() {
            "socks"
        } else {
            lis.protocol.as_str()
        };
        let mut inbound = InboundConfig {
            tag: inbound_tag.clone(),
            port: lis.port,
            listen: lis.address.clone(),
            protocol: proto.to_string(),
            settings: None,
            sniffing: None,
        };
        if proto == "socks" {
            inbound.settings = Some(json!({"udp": true}));
            inbound.sniffing = Some(SniffingConfig {
                enabled: true,
                dest_override: vec!["http".into(), "tls".into()],
                route_only: false,
            });
        }
        cfg.inbounds.push(inbound);

        let mut outbound_tags = Vec::new();
        for node_id in &lis.node_ids {
            let Some(node) = node_map.get(node_id.as_str()) else {
                return Err(format!(
                    "listener {:?} references missing node {:?}",
                    lis.name, node_id
                ));
            };
            node.validate()
                .map_err(|e| format!("listener {:?}: {e}", lis.name))?;
            let out_tag = format!("out-{node_id}");
            if created_outbounds.insert(node_id.clone()) {
                let ob = build_proxy_outbound(node, &out_tag)
                    .map_err(|e| format!("listener {:?} node {:?}: {e}", lis.name, node_id))?;
                cfg.outbounds.push(ob);
            }
            outbound_tags.push(out_tag);
        }
        if outbound_tags.is_empty() {
            continue;
        }
        let routing = cfg.routing.as_mut().unwrap();
        if outbound_tags.len() == 1 {
            routing.rules.push(RoutingRule {
                rule_type: "field".into(),
                inbound_tag: vec![inbound_tag],
                outbound_tag: outbound_tags[0].clone(),
                ..Default::default()
            });
        } else {
            let balancer_tag = format!("bal-{}", lis.id);
            routing.balancers.push(BalancerConfig {
                tag: balancer_tag.clone(),
                selector: outbound_tags,
                strategy: Some(StrategyConfig {
                    strategy_type: "roundRobin".into(),
                }),
            });
            routing.rules.push(RoutingRule {
                rule_type: "field".into(),
                inbound_tag: vec![inbound_tag],
                balancer_tag,
                ..Default::default()
            });
        }
    }

    if active_listeners == 0 {
        return Err("at least one enabled listener with nodes is required".into());
    }
    append_direct_block(&mut cfg);

    let routing = cfg.routing.as_mut().unwrap();
    let old_rules = std::mem::take(&mut routing.rules);
    if let Some((first, rest)) = old_rules.split_first() {
        routing.rules.push(first.clone());
        routing.rules.extend(bypass_rules());
        routing.rules.extend_from_slice(rest);
    }
    Ok(cfg)
}

pub fn generate_sidecar_config(
    specs: &[BridgeSpec],
    log_level: &str,
    mark: u32,
) -> Result<XrayConfig, String> {
    generate_sidecar_config_with_interface(specs, log_level, mark, "")
}

pub fn generate_sidecar_config_with_interface(
    specs: &[BridgeSpec],
    log_level: &str,
    mark: u32,
    default_interface: &str,
) -> Result<XrayConfig, String> {
    if specs.is_empty() {
        return Err("at least one Xray bridge node is required".into());
    }
    let level = if log_level.is_empty() {
        "warning"
    } else {
        log_level
    };
    let mut seen_ports = HashSet::new();
    let mut seen_ids = HashSet::new();
    let mut cfg = XrayConfig {
        dns: None,
        log: Some(LogConfig {
            log_level: level.to_string(),
            ..Default::default()
        }),
        stats: None,
        api: None,
        policy: None,
        inbounds: Vec::with_capacity(specs.len()),
        outbounds: Vec::with_capacity(specs.len() + 2),
        routing: Some(RoutingConfig {
            domain_strategy: "AsIs".into(),
            rules: Vec::with_capacity(specs.len()),
            balancers: Vec::new(),
        }),
    };

    for spec in specs {
        if spec.node.id.is_empty() || !(1..=65535).contains(&spec.listen_port) {
            return Err("invalid Xray bridge spec".into());
        }
        if !seen_ports.insert(spec.listen_port) || !seen_ids.insert(spec.node.id.clone()) {
            return Err("duplicate bridge port or node ID".into());
        }
        let in_tag = format!("bridge-in-{}", spec.node.id);
        let out_tag = format!("bridge-out-{}", spec.node.id);
        let socks_settings = if !spec.auth_username.is_empty() && !spec.auth_password.is_empty() {
            json!({
                "auth": "password",
                "accounts": [{
                    "user": spec.auth_username,
                    "pass": spec.auth_password,
                }],
                "udp": true,
            })
        } else {
            json!({"auth": "noauth", "udp": true})
        };
        cfg.inbounds.push(InboundConfig {
            tag: in_tag.clone(),
            port: spec.listen_port,
            listen: "127.0.0.1".into(),
            protocol: "socks".into(),
            settings: Some(socks_settings),
            sniffing: None,
        });
        let mut ob = build_proxy_outbound(&spec.node, &out_tag)?;
        if mark > 0 || !default_interface.is_empty() {
            let ss = ob.stream_settings.get_or_insert_with(|| StreamSettings {
                network: "tcp".into(),
                security: "none".into(),
                ..Default::default()
            });
            ss.sockopt = Some(SockoptConfig {
                mark,
                interface: default_interface.to_string(),
            });
        }
        cfg.outbounds.push(ob);
        cfg.routing.as_mut().unwrap().rules.push(RoutingRule {
            rule_type: "field".into(),
            inbound_tag: vec![in_tag],
            outbound_tag: out_tag,
            ..Default::default()
        });
    }
    append_direct_block(&mut cfg);
    Ok(cfg)
}

pub fn generate_probe_config(specs: &[BridgeSpec]) -> Result<XrayConfig, String> {
    generate_probe_config_with_opts(specs, 0, "")
}

pub fn generate_probe_config_with_opts(
    specs: &[BridgeSpec],
    mark: u32,
    default_interface: &str,
) -> Result<XrayConfig, String> {
    generate_sidecar_config_with_interface(specs, "error", mark, default_interface)
}
