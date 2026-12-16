// SPDX-License-Identifier: MPL-2.0

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tokio::net::UdpSocket;

const DEFAULT_SERVER_COOLDOWN: Duration = Duration::from_secs(30);
const DEFAULT_PER_SERVER_WAIT: Duration = Duration::from_millis(1200);

const DEFAULT_FALLBACK_SERVERS: &[&str] = &[
    "223.5.5.5:53",
    "119.29.29.29:53",
    "8.8.8.8:53",
    "1.1.1.1:53",
];

#[derive(Default)]
struct State {
    system_servers: Vec<String>,
    failed_until: HashMap<String, Instant>,
    installed: bool,
}

fn state() -> &'static RwLock<State> {
    static STATE: OnceLock<RwLock<State>> = OnceLock::new();
    STATE.get_or_init(|| RwLock::new(State::default()))
}

/// Normalizes comma/whitespace separated IP or host:port DNS addresses.
pub fn parse_server_list(raw: &str) -> Vec<String> {
    let fields: Vec<String> = raw
        .split([',', ';', ' ', '\t', '\n', '\r'])
        .map(String::from)
        .collect();
    normalize_servers(&fields)
}

/// Deduplicates and formats DNS addresses as `host:port` (skipping loopback & unspecified).
pub fn normalize_servers(input: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(input.len());
    let mut seen = HashSet::with_capacity(input.len());
    for raw in input {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        let (ip, port): (IpAddr, u16) = if let Ok(sa) = s.parse::<SocketAddr>() {
            (sa.ip(), sa.port())
        } else {
            let trimmed = s.trim_matches(|c| c == '[' || c == ']');
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                (ip, 53)
            } else {
                continue;
            }
        };
        if ip.is_loopback() || ip.is_unspecified() {
            continue;
        }
        let addr = SocketAddr::new(ip, port).to_string();
        if seen.insert(addr.clone()) {
            out.push(addr);
        }
    }
    out
}

/// Updates live Android network DNS servers reported by ConnectivityManager
/// and clears stale failure cooldowns so freshly switched Wi-Fi/cellular DNS is tried immediately.
pub fn set_system_servers(servers: &[String]) -> Vec<String> {
    let clean = normalize_servers(servers);
    let mut guard = state().write().unwrap();
    guard.system_servers = clean.clone();
    guard.failed_until.clear();
    clean
}

/// Returns ordered DNS upstream list (live Android DNS first, then public fallbacks).
pub fn active_servers() -> Vec<String> {
    let sys = state().read().unwrap().system_servers.clone();
    let mut combined = Vec::with_capacity(sys.len() + DEFAULT_FALLBACK_SERVERS.len());
    let mut seen = HashSet::with_capacity(sys.len() + DEFAULT_FALLBACK_SERVERS.len());
    for s in sys {
        if seen.insert(s.clone()) {
            combined.push(s);
        }
    }
    for &s in DEFAULT_FALLBACK_SERVERS {
        let owned = s.to_string();
        if seen.insert(owned.clone()) {
            combined.push(owned);
        }
    }
    combined
}

/// Loads `PRISMRAY_ANDROID_DNS` env var if set and marks the Android resolver active.
pub fn install_default_resolver() -> Vec<String> {
    if let Ok(env_dns) = std::env::var("PRISMRAY_ANDROID_DNS") {
        let trimmed = env_dns.trim();
        if !trimmed.is_empty() {
            set_system_servers(&parse_server_list(trimmed));
        }
    }
    let mut guard = state().write().unwrap();
    guard.installed = true;
    guard.system_servers.clone()
}

pub fn mark_server_failed(addr: &str) {
    if addr.is_empty() {
        return;
    }
    let mut guard = state().write().unwrap();
    guard
        .failed_until
        .insert(addr.to_string(), Instant::now() + DEFAULT_SERVER_COOLDOWN);
}

pub fn mark_server_healthy(addr: &str) {
    if addr.is_empty() {
        return;
    }
    let mut guard = state().write().unwrap();
    guard.failed_until.remove(addr);
}

fn prioritize_healthy_servers(servers: &[String]) -> Vec<String> {
    if servers.len() <= 1 {
        return servers.to_vec();
    }
    let now = Instant::now();
    let guard = state().read().unwrap();
    let mut healthy = Vec::with_capacity(servers.len());
    let mut degraded = Vec::with_capacity(servers.len());
    for addr in servers {
        if let Some(&until) = guard.failed_until.get(addr) {
            if now < until {
                degraded.push(addr.clone());
                continue;
            }
        }
        healthy.push(addr.clone());
    }
    healthy.extend(degraded);
    healthy
}

/// Pure-Rust UDP DNS failover resolver implementing `reqwest::dns::Resolve`,
/// avoiding `/etc/resolv.conf` (absent on Android) and transparently failing over
/// across Wi-Fi/5G/public DNS upstreams when UDP replies time out.
#[derive(Debug, Clone, Default)]
pub struct AndroidDnsResolver;

impl AndroidDnsResolver {
    pub async fn resolve_host(host: &str) -> Result<Vec<IpAddr>, String> {
        let trimmed = host.trim().trim_matches(|c| c == '[' || c == ']');
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        if trimmed.eq_ignore_ascii_case("localhost") {
            return Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        }

        let servers = prioritize_healthy_servers(&active_servers());
        let mut last_err = String::from("no DNS servers available");
        for srv in servers {
            let Ok(sa) = srv.parse::<SocketAddr>() else {
                continue;
            };
            match query_udp_a_and_aaaa(trimmed, sa, DEFAULT_PER_SERVER_WAIT).await {
                Ok(ips) if !ips.is_empty() => {
                    mark_server_healthy(&srv);
                    return Ok(ips);
                }
                Ok(_) => {
                    last_err = format!("no DNS records for {trimmed} from {srv}");
                }
                Err(e) => {
                    mark_server_failed(&srv);
                    last_err = e;
                }
            }
        }
        // Final fallback to OS resolver if available (useful on desktop tests)
        if let Ok(addrs) = tokio::net::lookup_host((trimmed, 0)).await {
            let ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
            if !ips.is_empty() {
                return Ok(ips);
            }
        }
        Err(last_err)
    }
}

impl Resolve for AndroidDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let ips = Self::resolve_host(&host)
                .await
                .map_err(std::io::Error::other)?;
            let addrs: Vec<SocketAddr> = ips.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect();
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Builds a minimal RFC 1035 DNS query packet for `host` with record type `qtype` (1=A, 28=AAAA).
fn encode_dns_query(id: u16, host: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid DNS label in {host:?}"));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Ok(pkt)
}

fn skip_dns_name(buf: &[u8], mut off: usize) -> Option<usize> {
    let mut jumps = 0;
    while off < buf.len() {
        let len = buf[off];
        if len == 0 {
            return Some(off + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if off + 1 >= buf.len() {
                return None;
            }
            return Some(off + 2);
        }
        off += 1 + (len as usize);
        jumps += 1;
        if jumps > 128 {
            return None;
        }
    }
    None
}

fn parse_dns_response(expected_id: u16, buf: &[u8]) -> Result<Vec<IpAddr>, String> {
    if buf.len() < 12 {
        return Err("truncated DNS response".into());
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    if id != expected_id {
        return Err("mismatched DNS transaction id".into());
    }
    let rcode = buf[3] & 0x0F;
    if rcode != 0 {
        return Ok(Vec::new());
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut off = 12;
    for _ in 0..qdcount {
        off = skip_dns_name(buf, off).ok_or("malformed DNS question")?;
        if off + 4 > buf.len() {
            return Err("truncated DNS question".into());
        }
        off += 4;
    }
    let mut out = Vec::new();
    for _ in 0..ancount {
        off = skip_dns_name(buf, off).ok_or("malformed DNS answer name")?;
        if off + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let rclass = u16::from_be_bytes([buf[off + 2], buf[off + 3]]);
        let rdlen = u16::from_be_bytes([buf[off + 8], buf[off + 9]]) as usize;
        off += 10;
        if off + rdlen > buf.len() {
            break;
        }
        if rclass == 1 {
            if rtype == 1 && rdlen == 4 {
                out.push(IpAddr::V4(Ipv4Addr::new(
                    buf[off],
                    buf[off + 1],
                    buf[off + 2],
                    buf[off + 3],
                )));
            } else if rtype == 28 && rdlen == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[off..off + 16]);
                out.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
        }
        off += rdlen;
    }
    Ok(out)
}

async fn query_udp_once(
    host: &str,
    qtype: u16,
    server: SocketAddr,
    budget: Duration,
) -> Result<Vec<IpAddr>, String> {
    let bind_addr: SocketAddr = if server.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let sock = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| format!("udp bind failed: {e}"))?;
    sock.connect(server)
        .await
        .map_err(|e| format!("udp connect failed: {e}"))?;
    let tx_id: u16 = rand::random();
    let query = encode_dns_query(tx_id, host, qtype)?;
    tokio::time::timeout(budget, sock.send(&query))
        .await
        .map_err(|_| format!("DNS send timeout to {server}"))?
        .map_err(|e| format!("DNS send failed: {e}"))?;
    let mut buf = [0u8; 1500];
    let n = tokio::time::timeout(budget, sock.recv(&mut buf))
        .await
        .map_err(|_| format!("DNS recv timeout from {server}"))?
        .map_err(|e| format!("DNS recv failed: {e}"))?;
    parse_dns_response(tx_id, &buf[..n])
}

async fn query_udp_a_and_aaaa(
    host: &str,
    server: SocketAddr,
    budget: Duration,
) -> Result<Vec<IpAddr>, String> {
    let v4 = query_udp_once(host, 1, server, budget).await?;
    if !v4.is_empty() {
        return Ok(v4);
    }
    query_udp_once(host, 28, server, budget).await
}
