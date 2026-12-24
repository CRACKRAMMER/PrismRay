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

fn is_reserved_or_special_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    // 192.0.0.0/24 (IETF protocol assignments)
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return true;
    }
    // 198.18.0.0/15 (benchmarking / sing-box default FakeIP)
    if o[0] == 198 && (o[1] & 0xfe) == 18 {
        return true;
    }
    // 240.0.0.0/4 (reserved / future use)
    if o[0] >= 240 {
        return true;
    }
    false
}

fn is_special_or_transition_v6(v6: Ipv6Addr) -> bool {
    let s = v6.segments();
    // NAT64 well-known prefix 64:ff9b::/96
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return true;
    }
    // NAT64 local-use prefix 64:ff9b:1::/48
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001 {
        return true;
    }
    // Deprecated IPv4-compatible IPv6 ::/96 (excluding :: and ::1 already checked)
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return true;
    }
    // 6to4 2002::/16 (embeds arbitrary IPv4 including loopback/private/metadata)
    if s[0] == 0x2002 {
        return true;
    }
    // Teredo 2001:0000::/32
    if s[0] == 0x2001 && s[1] == 0x0000 {
        return true;
    }
    false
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
                || is_reserved_or_special_v4(v4)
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
                || is_special_or_transition_v6(v6)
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
    if h == "localhost"
        || h.ends_with(".localhost")
        || h == "localhost.localdomain"
        || h.ends_with(".localhost.localdomain")
    {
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
            // Do not exempt fc00::/18 ULA addresses here; only tolerate IPv4 TUN FakeIP
            // during local pre-check (SsrfDnsResolver still blocks FakeIP on direct connect).
            if matches!(ip, IpAddr::V4(_)) && is_fake_ip_default(ip) {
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
        .no_proxy()
        .proxy(proxy)
        // Redirects over a proxy MUST be validated hop-by-hop (including DoH IP checks) by callers
        // such as `ssrf_safe_get`, never blindly followed by reqwest without DNS verification.
        .redirect(Policy::none())
        .build()
        .map_err(|e| format!("build proxy http client: {e}"))
}

/// Streams a `reqwest::Response` body up to `max_bytes`, aborting early if the limit is exceeded.
pub async fn read_response_limited(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(format!("response exceeds {} bytes", max_bytes));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("response exceeds {} bytes", max_bytes));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

#[derive(Deserialize)]
struct DohJsonResp {
    #[serde(rename = "Status", default)]
    status: u16,
    #[serde(rename = "Answer", default)]
    answer: Vec<DohJsonAnswer>,
}

#[derive(Deserialize)]
struct DohJsonAnswer {
    #[serde(rename = "type", default)]
    rr_type: u16,
    #[serde(default)]
    data: String,
}

/// Verifies a proxied hostname resolves strictly to allowed IPs using DoH over the SAME proxy
/// (zero local OS DNS leak, immune to GFW local DNS poisoning). Even when `allow_private_lan`
/// is true, loopback and link-local/metadata targets remain strictly blocked.
pub async fn verify_proxied_hostname_public(
    client: &reqwest::Client,
    raw_url: &str,
    allow_private_lan: bool,
) -> Result<(), SsrfError> {
    let u = validate_fetch_target_url_sync(raw_url, allow_private_lan)?;
    if allow_loopback_for_test() {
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
    let mut noerror_count = 0usize;
    let mut resolved_ip_count = 0usize;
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
        let body_bytes = match tokio::time::timeout(
            Duration::from_millis(2500),
            read_response_limited(resp, 256 << 10),
        )
        .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => {
                last_err = e;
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
        if parsed.status == 0 {
            noerror_count += 1;
        } else {
            last_err = format!("DoH status {}", parsed.status);
        }
        for ans in parsed.answer {
            let data = ans.data.trim();
            if ans.rr_type == 5 {
                let target = data.trim_end_matches('.');
                if is_blocked_ssrf_host(target, allow_private_lan) {
                    return Err(SsrfError(format!(
                        "proxied DNS CNAME target {target} is blocked for host {host}"
                    )));
                }
                continue;
            }
            if let Ok(addr) = data.parse::<IpAddr>() {
                if is_blocked_ssrf_ip_with_policy(addr, allow_private_lan) {
                    return Err(SsrfError(format!(
                        "proxied DNS resolved blocked address {} for host {host}",
                        unmap_ip(addr)
                    )));
                }
                resolved_ip_count += 1;
            }
        }
    }
    if verified_count < 2 || noerror_count == 0 || resolved_ip_count == 0 {
        if last_err.is_empty() {
            last_err = if resolved_ip_count == 0 {
                "DoH returned no routable public A/AAAA records".into()
            } else {
                "incomplete DoH A/AAAA verification".into()
            };
        }
        return Err(SsrfError(format!(
            "proxied DNS verification failed for {host}: {last_err}"
        )));
    }
    Ok(())
}

/// Validates and executes an SSRF-safe GET request over either a proxied or direct client,
/// enforcing full SSRF + proxied DoH checks on every redirect hop (up to 5 hops).
pub async fn ssrf_safe_get(
    client: &reqwest::Client,
    url: &str,
    via_proxy: bool,
    allow_private_lan: bool,
) -> Result<reqwest::Response, String> {
    let mut current = Url::parse(url.trim())
        .map_err(|_| SsrfError("invalid http(s) target url".into()).to_string())?;
    for hop in 0..=5usize {
        let cur_str = current.as_str().to_string();
        validate_fetch_target_url_with_options(&cur_str, allow_private_lan, via_proxy)
            .await
            .map_err(|e| e.to_string())?;
        if via_proxy {
            verify_proxied_hostname_public(client, &cur_str, allow_private_lan)
                .await
                .map_err(|e| e.to_string())?;
        }
        let resp = client
            .get(&cur_str)
            .header("User-Agent", USER_AGENT)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if resp.status().is_redirection() {
            if hop >= 5 {
                return Err("too many redirects".into());
            }
            let Some(loc) = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Ok(resp);
            };
            current = current
                .join(loc)
                .map_err(|_| SsrfError("invalid redirect location".into()).to_string())?;
            continue;
        }
        return Ok(resp);
    }
    Err("too many redirects".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_blocks_transition_and_special_ipv4_ipv6_ranges() {
        let blocked = [
            "127.0.0.1",
            "169.254.169.254",
            "192.0.0.1",
            "198.18.0.1",
            "240.0.0.1",
            "64:ff9b::1.1.1.1",
            "64:ff9b:1::10.0.0.1",
            "2002:0a00:0001::1",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            "::127.0.0.1",
            "::ffff:169.254.169.254",
        ];
        for s in blocked {
            let ip: IpAddr = s.parse().unwrap();
            assert!(
                is_blocked_ssrf_ip_with_policy(ip, false),
                "expected {s} to be blocked with allow_private_lan=false"
            );
            assert!(
                is_blocked_ssrf_ip_with_policy(ip, true),
                "expected {s} to remain blocked even with allow_private_lan=true"
            );
        }
        let lan: IpAddr = "192.168.1.10".parse().unwrap();
        assert!(is_blocked_ssrf_ip_with_policy(lan, false));
        assert!(!is_blocked_ssrf_ip_with_policy(lan, true));

        let public_v4: IpAddr = "1.1.1.1".parse().unwrap();
        let public_v6: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        assert!(!is_blocked_ssrf_ip_with_policy(public_v4, false));
        assert!(!is_blocked_ssrf_ip_with_policy(public_v6, false));
    }

    #[tokio::test]
    async fn allow_private_lan_never_permits_loopback_or_imds() {
        assert!(
            validate_fetch_target_url_with_options("http://127.0.0.1:8080/sub", true, false)
                .await
                .is_err()
        );
        assert!(validate_fetch_target_url_with_options(
            "http://169.254.169.254/latest/meta-data/",
            true,
            false
        )
        .await
        .is_err());
        assert!(
            validate_fetch_target_url_with_options("http://192.168.1.50/sub", true, false)
                .await
                .is_ok()
        );
    }
}
