// SPDX-License-Identifier: MPL-2.0

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ipnet::{Ipv4Net, Ipv6Net};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::Policy;
use serde::Deserialize;
use url::Url;

use crate::version::USER_AGENT;

static SAFE_HTTP_ALLOW_LOOPBACK_FOR_TEST: AtomicBool = AtomicBool::new(false);

pub fn set_allow_loopback_for_test(allow: bool) {
    SAFE_HTTP_ALLOW_LOOPBACK_FOR_TEST.store(allow, Ordering::SeqCst);
}

pub fn allow_loopback_for_test() -> bool {
    SAFE_HTTP_ALLOW_LOOPBACK_FOR_TEST.load(Ordering::SeqCst)
}

#[derive(Debug, Clone)]
pub struct SsrfError(pub String);

impl std::fmt::Display for SsrfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "blocked SSRF target: {}", self.0)
    }
}

impl std::error::Error for SsrfError {}

pub fn is_ssrf_error_msg(msg: &str) -> bool {
    msg.contains("blocked SSRF target")
}

fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

pub fn is_fake_ip_default(ip: IpAddr) -> bool {
    match unmap_ip(ip) {
        IpAddr::V4(v4) => {
            let pfx: Ipv4Net = "198.18.0.0/15".parse().unwrap();
            pfx.contains(&v4)
        }
        IpAddr::V6(v6) => {
            let pfx: Ipv6Net = "fc00::/18".parse().unwrap();
            pfx.contains(&v6)
        }
    }
}

fn is_cgnat_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 100 && (o[1] & 0xc0) == 64
}

fn is_this_net_v4(v4: Ipv4Addr) -> bool {
    v4.octets()[0] == 0
}

fn is_ula_v6(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

fn is_link_local_unicast_v6(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

fn is_link_local_multicast_v6(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xff0f) == 0xff02
}

pub fn is_blocked_ssrf_ip_with_policy(addr: IpAddr, allow_private_lan: bool) -> bool {
    let ip = unmap_ip(addr);
    if ip.is_loopback() {
        return !allow_loopback_for_test();
    }
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || is_this_net_v4(v4)
            {
                return true;
            }
            if !allow_private_lan && (v4.is_private() || is_cgnat_v4(v4)) {
                return true;
            }
            false
        }
        IpAddr::V6(v6) => {
            if is_link_local_unicast_v6(v6)
                || is_link_local_multicast_v6(v6)
                || v6.is_multicast()
                || v6.is_unspecified()
            {
                return true;
            }
            if !allow_private_lan && is_ula_v6(v6) {
                return true;
            }
            false
        }
    }
}

pub fn is_blocked_ssrf_ip(addr: IpAddr) -> bool {
    is_blocked_ssrf_ip_with_policy(addr, false)
}

pub fn is_blocked_ssrf_host(host: &str, allow_private_lan: bool) -> bool {
    let h = host.trim().trim_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return true;
    }
    if h == "localhost" || h.ends_with(".localhost") {
        return !allow_loopback_for_test();
    }
    if h == "metadata.google.internal"
        || h == "metadata.goog"
        || h == "instance-data"
        || h == "metadata"
    {
        return true;
    }
    if !allow_private_lan
        && (!h.contains('.')
            || h.ends_with(".local")
            || h.ends_with(".internal")
            || h.ends_with(".lan")
            || h.ends_with(".home.arpa")
            || h.ends_with(".ts.net"))
    {
        return true;
    }
    false
}

pub fn validate_fetch_target_url_sync(
    raw_url: &str,
    allow_private_lan: bool,
) -> Result<Url, SsrfError> {
    let u =
        Url::parse(raw_url.trim()).map_err(|_| SsrfError("invalid http(s) target url".into()))?;
    if u.scheme() != "http" && u.scheme() != "https" {
        return Err(SsrfError("invalid http(s) target url".into()));
    }
    let host = u
        .host_str()
        .map(|s| s.trim().trim_start_matches('[').trim_end_matches(']'))
        .unwrap_or("");
    if host.is_empty() {
        return Err(SsrfError("invalid http(s) target url".into()));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_blocked_ssrf_ip_with_policy(ip, allow_private_lan) {
            return Err(SsrfError(format!("address {}", unmap_ip(ip))));
        }
        return Ok(u);
    }
    if is_blocked_ssrf_host(host, allow_private_lan) {
        return Err(SsrfError(format!("forbidden host {host}")));
    }
    Ok(u)
}

pub async fn validate_fetch_target_url_with_options(
    raw_url: &str,
    allow_private_lan: bool,
    skip_local_dns: bool,
) -> Result<(), SsrfError> {
    let u = validate_fetch_target_url_sync(raw_url, allow_private_lan)?;
    let host = u
        .host_str()
        .map(|s| s.trim().trim_start_matches('[').trim_end_matches(']'))
        .unwrap_or("");
    if host.parse::<IpAddr>().is_ok() || skip_local_dns {
        return Ok(());
    }
    let lookup_host = format!("{host}:80");
    let resolved =
        tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host(lookup_host)).await;
    if let Ok(Ok(addrs)) = resolved {
        for sa in addrs {
            let ip = unmap_ip(sa.ip());
            if is_fake_ip_default(ip) {
                continue;
            }
            if is_blocked_ssrf_ip_with_policy(ip, allow_private_lan) {
                return Err(SsrfError(format!("resolved address {ip} for host {host}")));
            }
        }
    }
    Ok(())
}

/// Custom `reqwest` DNS resolver that enforces SSRF blocking on every direct connect.
struct SsrfDnsResolver {
    allow_private_lan: bool,
}

impl Resolve for SsrfDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let allow_private = self.allow_private_lan;
        Box::pin(async move {
            if let Ok(ip) = host.trim_matches(&['[', ']'][..]).parse::<IpAddr>() {
                if is_blocked_ssrf_ip_with_policy(ip, allow_private) {
                    return Err(Box::new(SsrfError(format!("address {}", unmap_ip(ip))))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                let list: Vec<SocketAddr> = vec![SocketAddr::new(ip, 0)];
                return Ok(Box::new(list.into_iter()) as Addrs);
            }
            if is_blocked_ssrf_host(&host, allow_private) {
                return Err(Box::new(SsrfError(format!("forbidden host {host}")))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let addrs = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            let mut allowed = Vec::new();
            for sa in addrs {
                let ip = unmap_ip(sa.ip());
                if is_fake_ip_default(ip) {
                    return Err(Box::new(std::io::Error::other(format!(
                        "direct dial skipped for TUN FakeIP {ip} ({host})"
                    )))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                if is_blocked_ssrf_ip_with_policy(ip, allow_private) {
                    return Err(
                        Box::new(SsrfError(format!("resolved address {ip} for host {host}")))
                            as Box<dyn std::error::Error + Send + Sync>,
                    );
                }
                allowed.push(SocketAddr::new(ip, sa.port()));
            }
            if allowed.is_empty() {
                return Err(Box::new(std::io::Error::other(format!(
                    "no IP addresses resolved for {host}"
                )))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(allowed.into_iter()) as Addrs)
        })
    }
}

pub fn safe_http_client_with_policy(
    timeout: Duration,
    allow_private_lan: bool,
) -> Result<reqwest::Client, String> {
    let resolver = Arc::new(SsrfDnsResolver { allow_private_lan });
    reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(10))
        .user_agent(USER_AGENT)
        .no_proxy()
        .dns_resolver(resolver)
        .redirect(Policy::custom(move |attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.error("too many redirects");
            }
            if let Err(e) =
                validate_fetch_target_url_sync(attempt.url().as_str(), allow_private_lan)
            {
                return attempt.error(e);
            }
            attempt.follow()
        }))
        .build()
        .map_err(|e| format!("build http client: {e}"))
}

pub fn safe_proxy_http_client_with_host_and_policy(
    timeout: Duration,
    proxy_host: &str,
    proxy_port: i32,
    allow_private_lan: bool,
) -> Result<reqwest::Client, String> {
    if proxy_port <= 0 {
        return safe_http_client_with_policy(timeout, allow_private_lan);
    }
    let mut host = proxy_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if host.is_empty() || host == "0.0.0.0" || host == "::" || host == "*" {
        host = "127.0.0.1";
    }
    let proxy_url = if host.contains(':') {
        format!("http://[{host}]:{proxy_port}")
    } else {
        format!("http://{host}:{proxy_port}")
    };
    let proxy = reqwest::Proxy::all(&proxy_url).map_err(|e| format!("invalid proxy url: {e}"))?;
    reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(10))
        .user_agent(USER_AGENT)
        .proxy(proxy)
        .redirect(Policy::custom(move |attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.error("too many redirects");
            }
            if let Err(e) =
                validate_fetch_target_url_sync(attempt.url().as_str(), allow_private_lan)
            {
                return attempt.error(e);
            }
            attempt.follow()
        }))
        .build()
        .map_err(|e| format!("build proxy http client: {e}"))
}

#[derive(Deserialize)]
struct DohJsonResp {
    #[serde(rename = "Answer", default)]
    answer: Vec<DohJsonAnswer>,
}

#[derive(Deserialize)]
struct DohJsonAnswer {
    #[serde(default)]
    data: String,
}

/// Verifies a proxied hostname resolves strictly to public IPs using DoH over the SAME proxy
/// (zero local OS DNS leak, immune to GFW local DNS poisoning).
pub async fn verify_proxied_hostname_public(
    client: &reqwest::Client,
    raw_url: &str,
    allow_private_lan: bool,
) -> Result<(), SsrfError> {
    let u = validate_fetch_target_url_sync(raw_url, allow_private_lan)?;
    if allow_private_lan || allow_loopback_for_test() {
        return Ok(());
    }
    let host = u
        .host_str()
        .map(|s| s.trim().trim_start_matches('[').trim_end_matches(']'))
        .unwrap_or("");
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let mut verified_count = 0usize;
    let mut last_err = String::new();
    for rr_type in ["A", "AAAA"] {
        let encoded_host =
            url::form_urlencoded::byte_serialize(host.as_bytes()).collect::<String>();
        let doh_url = format!("https://1.1.1.1/dns-query?name={encoded_host}&type={rr_type}");
        let res = tokio::time::timeout(
            Duration::from_millis(3500),
            client
                .get(&doh_url)
                .header("Accept", "application/dns-json")
                .send(),
        )
        .await;
        let resp = match res {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                last_err = e.to_string();
                continue;
            }
            Err(_) => {
                last_err = "DoH timeout".into();
                continue;
            }
        };
        if !resp.status().is_success() {
            last_err = format!("DoH HTTP {}", resp.status().as_u16());
            continue;
        }
        let body_bytes = match tokio::time::timeout(Duration::from_millis(2500), resp.bytes()).await
        {
            Ok(Ok(b)) if b.len() <= (256 << 10) => b,
            Ok(Ok(_)) => {
                last_err = "DoH response too large".into();
                continue;
            }
            Ok(Err(e)) => {
                last_err = e.to_string();
                continue;
            }
            Err(_) => {
                last_err = "DoH body timeout".into();
                continue;
            }
        };
        let parsed: DohJsonResp = match serde_json::from_slice(&body_bytes) {
            Ok(p) => p,
            Err(e) => {
                last_err = e.to_string();
                continue;
            }
        };
        verified_count += 1;
        for ans in parsed.answer {
            if let Ok(addr) = ans.data.trim().parse::<IpAddr>() {
                if is_blocked_ssrf_ip_with_policy(addr, false) {
                    return Err(SsrfError(format!(
                        "proxied DNS resolved private/internal address {} for host {host}",
                        unmap_ip(addr)
                    )));
                }
            }
        }
    }
    if verified_count == 0 {
        if last_err.is_empty() {
            last_err = "no DoH response".into();
        }
        return Err(SsrfError(format!(
            "proxied DNS verification failed for {host}: {last_err}"
        )));
    }
    Ok(())
}

/// Validates and executes an SSRF-safe GET request over either a proxied or direct client.
pub async fn ssrf_safe_get(
    client: &reqwest::Client,
    url: &str,
    via_proxy: bool,
    allow_private_lan: bool,
) -> Result<reqwest::Response, String> {
    validate_fetch_target_url_with_options(url, allow_private_lan, via_proxy)
        .await
        .map_err(|e| e.to_string())?;
    if via_proxy {
        verify_proxied_hostname_public(client, url, allow_private_lan)
            .await
            .map_err(|e| e.to_string())?;
    }
    client
        .get(url)
        .header("User-Agent", USER_AGENT)
        .send()
        .await
        .map_err(|e| e.to_string())
}
