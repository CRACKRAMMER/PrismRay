// SPDX-License-Identifier: MPL-2.0

use base64::{engine::general_purpose, Engine as _};
use serde_json::json;
use url::Url;

use super::models::{Node, Protocol};

fn join_host_port(addr: &str, port: i32) -> String {
    if addr.contains(':') && !addr.starts_with('[') {
        format!("[{addr}]:{port}")
    } else {
        format!("{addr}:{port}")
    }
}

fn build_url(
    scheme: &str,
    user: Option<&str>,
    pass: Option<&str>,
    addr: &str,
    port: i32,
    params: &[(&str, String)],
    fragment: &str,
) -> String {
    let base = format!("{scheme}://{}", join_host_port(addr, port));
    let Ok(mut u) = Url::parse(&base) else {
        return base;
    };
    if let Some(us) = user {
        let _ = u.set_username(us);
    }
    if let Some(ps) = pass {
        let _ = u.set_password(Some(ps));
    }
    {
        let mut pairs = u.query_pairs_mut();
        for (k, v) in params {
            if !v.is_empty() {
                pairs.append_pair(k, v);
            }
        }
    }
    if u.query() == Some("") {
        u.set_query(None);
    }
    if !fragment.is_empty() {
        u.set_fragment(Some(fragment));
    }
    u.to_string()
}

fn bool_q(b: bool) -> String {
    if b {
        "1".into()
    } else {
        String::new()
    }
}

impl Node {
    pub fn to_uri(&self) -> String {
        match self.protocol {
            Protocol::VMess => {
                let path = if self.network == "grpc" {
                    &self.service_name
                } else {
                    &self.path
                };
                let sec = if self.security == "none" {
                    ""
                } else {
                    &self.security
                };
                let obj = json!({
                    "v": "2",
                    "ps": self.name,
                    "add": self.address,
                    "port": self.port,
                    "id": self.uuid,
                    "aid": self.alter_id,
                    "scy": self.cipher,
                    "net": self.network,
                    "type": "none",
                    "tls": sec,
                    "sni": self.sni,
                    "fp": self.fingerprint,
                    "host": self.host,
                    "path": path,
                });
                let raw = serde_json::to_vec(&obj).unwrap_or_default();
                format!("vmess://{}", general_purpose::STANDARD.encode(raw))
            }
            Protocol::Shadowsocks => {
                let method = if self.method.is_empty() {
                    &self.security
                } else {
                    &self.method
                };
                let user =
                    general_purpose::URL_SAFE_NO_PAD.encode(format!("{method}:{}", self.password));
                let mut params = vec![];
                if self.uot {
                    params.push(("uot", "1".to_string()));
                }
                build_url(
                    "ss",
                    Some(&user),
                    None,
                    &self.address,
                    self.port,
                    &params,
                    &self.name,
                )
            }
            Protocol::Hysteria2 => {
                let mut params = vec![
                    ("alpn", self.alpn.join(",")),
                    ("hop-interval", self.hop_interval.clone()),
                    ("insecure", bool_q(self.allow_insecure)),
                    ("mport", self.hop_ports.clone()),
                    ("obfs", self.obfs_type.clone()),
                    ("obfs-password", self.obfs_password.clone()),
                    ("sni", self.sni.clone()),
                ];
                if self.up_mbps > 0 {
                    params.push(("upmbps", self.up_mbps.to_string()));
                }
                if self.down_mbps > 0 {
                    params.push(("downmbps", self.down_mbps.to_string()));
                }
                if let Some(ref extra) = self.xhttp_extra {
                    if !extra.is_empty() {
                        if let Ok(s) = serde_json::to_string(extra) {
                            params.push(("extra", s));
                        }
                    }
                }
                build_url(
                    "hysteria2",
                    Some(&self.password),
                    None,
                    &self.address,
                    self.port,
                    &params,
                    &self.name,
                )
            }
            Protocol::TUIC => {
                let mut params = vec![
                    ("allow_insecure", bool_q(self.allow_insecure)),
                    ("alpn", self.alpn.join(",")),
                    ("congestion_control", self.congestion_control.clone()),
                    ("sni", self.sni.clone()),
                    ("udp_relay_mode", self.udp_relay_mode.clone()),
                    ("zero_rtt", bool_q(self.zero_rtt_handshake)),
                ];
                if let Some(ref extra) = self.xhttp_extra {
                    if !extra.is_empty() {
                        if let Ok(s) = serde_json::to_string(extra) {
                            params.push(("extra", s));
                        }
                    }
                }
                build_url(
                    "tuic",
                    Some(&self.uuid),
                    Some(&self.password),
                    &self.address,
                    self.port,
                    &params,
                    &self.name,
                )
            }
            Protocol::AnyTLS => {
                let mut params = vec![
                    ("alpn", self.alpn.join(",")),
                    ("fp", self.fingerprint.clone()),
                    ("insecure", bool_q(self.allow_insecure)),
                    ("sni", self.sni.clone()),
                ];
                if let Some(ref extra) = self.xhttp_extra {
                    if !extra.is_empty() {
                        if let Ok(s) = serde_json::to_string(extra) {
                            params.push(("extra", s));
                        }
                    }
                }
                build_url(
                    "anytls",
                    Some(&self.password),
                    None,
                    &self.address,
                    self.port,
                    &params,
                    &self.name,
                )
            }
            Protocol::WireGuard => {
                let pk = if self.peer_public_key.is_empty() {
                    self.public_key.clone()
                } else {
                    self.peer_public_key.clone()
                };
                let mut params = vec![
                    ("address", self.local_addresses.join(",")),
                    ("presharedkey", self.pre_shared_key.clone()),
                    ("publickey", pk),
                ];
                if self.mtu > 0 {
                    params.push(("mtu", self.mtu.to_string()));
                }
                if !self.reserved.is_empty() {
                    let r = self
                        .reserved
                        .iter()
                        .map(|b| b.to_string())
                        .collect::<Vec<_>>()
                        .join(",");
                    params.push(("reserved", r));
                }
                build_url(
                    "wireguard",
                    Some(&self.private_key),
                    None,
                    &self.address,
                    self.port,
                    &params,
                    &self.name,
                )
            }
            Protocol::Naive => {
                let scheme = if self.naive_quic {
                    "naive+quic"
                } else {
                    "naive+https"
                };
                let params = vec![
                    ("insecure", bool_q(self.allow_insecure)),
                    ("sni", self.sni.clone()),
                ];
                let (u, p) = if self.username.is_empty() {
                    (None, None)
                } else {
                    (Some(self.username.as_str()), Some(self.password.as_str()))
                };
                build_url(scheme, u, p, &self.address, self.port, &params, &self.name)
            }
            Protocol::Socks => {
                let (u, p) = if self.username.is_empty() {
                    (None, None)
                } else {
                    (Some(self.username.as_str()), Some(self.password.as_str()))
                };
                build_url("socks5", u, p, &self.address, self.port, &[], &self.name)
            }
            Protocol::HTTP => {
                let scheme = if self.security == "tls" {
                    "https"
                } else {
                    "http"
                };
                let params = vec![
                    ("insecure", bool_q(self.allow_insecure)),
                    ("sni", self.sni.clone()),
                ];
                let (u, p) = if self.username.is_empty() {
                    (None, None)
                } else {
                    (Some(self.username.as_str()), Some(self.password.as_str()))
                };
                build_url(scheme, u, p, &self.address, self.port, &params, &self.name)
            }
            _ => {
                let cred = if self.protocol == Protocol::VLESS {
                    self.uuid.as_str()
                } else {
                    self.password.as_str()
                };
                let mut params = vec![
                    ("allowInsecure", bool_q(self.allow_insecure)),
                    ("alpn", self.alpn.join(",")),
                    ("encryption", self.vless_encryption.clone()),
                    ("flow", self.flow.clone()),
                    ("fp", self.fingerprint.clone()),
                    ("host", self.host.clone()),
                    ("mode", self.xhttp_mode.clone()),
                    ("path", self.path.clone()),
                    ("pbk", self.public_key.clone()),
                    ("pqv", self.mldsa65_verify.clone()),
                    ("security", self.security.clone()),
                    ("serviceName", self.service_name.clone()),
                    ("sid", self.short_id.clone()),
                    ("sni", self.sni.clone()),
                    ("spx", self.spider_x.clone()),
                    ("type", self.network.clone()),
                ];
                if let Some(ref extra) = self.xhttp_extra {
                    if !extra.is_empty() {
                        if let Ok(s) = serde_json::to_string(extra) {
                            params.push(("extra", s));
                        }
                    }
                }
                build_url(
                    self.protocol.as_str(),
                    Some(cred),
                    None,
                    &self.address,
                    self.port,
                    &params,
                    &self.name,
                )
            }
        }
    }
}
