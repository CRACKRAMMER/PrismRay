// SPDX-License-Identifier: MPL-2.0

use std::io::Write;
use std::net::IpAddr;
use std::path::Path;
use std::process::{Command, Stdio};

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const LINUX_ROUTE_TABLE_INDEX: i32 = 2178;
pub const LINUX_RULE_START_INDEX: i32 = 5256;
pub const LINUX_FALLBACK_INDEX: i32 = 32778;

const DARWIN_TUN_DNS_SERVICE_KEY: &str = "State:/Network/Service/com.prismray.tun/DNS";
const DARWIN_TUN_DNS_SERVER_IPV4: &str = "172.19.0.2";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PrivilegeInfo {
    pub os: String,
    #[serde(
        default,
        rename = "singbox_path",
        alias = "sing_box_path",
        skip_serializing_if = "String::is_empty"
    )]
    pub sing_box_path: String,
    pub has_cap_admin: bool,
    pub is_root: bool,
    pub ready_without_password: bool,
    pub can_pkexec: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// Resolves privileged system utilities strictly from trusted root-owned system directories
/// (`/usr/sbin`, `/usr/bin`, `/sbin`, `/bin`) — never searching user-writable `PATH`.
#[cfg_attr(target_os = "android", allow(dead_code))]
pub fn find_admin_tool(name: &str) -> Option<String> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
        return None;
    }
    for dir in ["/usr/sbin", "/usr/bin", "/sbin", "/bin"] {
        let p = Path::new(dir).join(name);
        if !p.is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let canon = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
            if let Ok(meta) = std::fs::metadata(&canon) {
                if !meta.is_file() || meta.uid() != 0 || (meta.permissions().mode() & 0o022) != 0 {
                    continue;
                }
            } else {
                continue;
            }
        }
        return Some(p.to_string_lossy().into_owned());
    }
    None
}

#[cfg(unix)]
#[cfg_attr(target_os = "android", allow(dead_code))]
fn is_euid_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[cfg(not(unix))]
#[cfg_attr(target_os = "android", allow(dead_code))]
fn is_euid_root() -> bool {
    false
}

#[cfg(target_os = "linux")]
fn read_file_caps_lower(binary_path: &str) -> String {
    if binary_path.is_empty() {
        return String::new();
    }
    let resolved = std::fs::canonicalize(binary_path)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| binary_path.to_string());
    let Some(getcap) = find_admin_tool("getcap") else {
        return String::new();
    };
    let Ok(out) = Command::new(getcap).arg(&resolved).output() else {
        return String::new();
    };
    if !out.status.success() {
        return String::new();
    }
    String::from_utf8_lossy(&out.stdout).to_ascii_lowercase()
}

pub fn output_has_effective_cap(lower_output: &str, cap_name: &str) -> bool {
    if lower_output.is_empty() || cap_name.is_empty() {
        return false;
    }
    for tok in lower_output.split_whitespace() {
        for sep in ["=ep", "+ep"] {
            if let Some(idx) = tok.find(sep) {
                if idx > 0 {
                    for c in tok[..idx].split(',') {
                        if c.trim() == cap_name {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

#[cfg(target_os = "macos")]
fn has_setuid_root(path: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    if path.trim().is_empty() {
        return false;
    }
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| Path::new(path).to_path_buf());
    let Ok(meta) = std::fs::metadata(&resolved) else {
        return false;
    };
    if meta.is_dir() {
        return false;
    }
    (meta.mode() & 0o4000) != 0 && meta.uid() == 0
}

#[cfg(target_os = "windows")]
fn is_windows_admin() -> bool {
    // Check via `net session` or Shell32 IsUserAnAdmin; using simple `net session` fallback avoids unsafe FFI link issues.
    Command::new("net")
        .arg("session")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

pub fn check_privilege(singbox_binary: &str) -> PrivilegeInfo {
    #[cfg(target_os = "linux")]
    {
        let is_root = is_euid_root();
        let can_pkexec = find_admin_tool("pkexec").is_some();
        let mut resolved = singbox_binary.to_string();
        let mut has_cap_admin = false;
        if !singbox_binary.is_empty() {
            if let Ok(r) = std::fs::canonicalize(singbox_binary) {
                resolved = r.to_string_lossy().into_owned();
            }
            let lower = read_file_caps_lower(&resolved);
            has_cap_admin = output_has_effective_cap(&lower, "cap_net_admin")
                && output_has_effective_cap(&lower, "cap_net_raw");
        }
        let ready = is_root || has_cap_admin;
        let detail = if is_root {
            "running as root"
        } else if has_cap_admin {
            "sing-box has CAP_NET_ADMIN and CAP_NET_RAW"
        } else if resolved.is_empty() {
            "sing-box binary not configured"
        } else {
            "CAP_NET_ADMIN / CAP_NET_RAW capability missing on sing-box"
        };
        PrivilegeInfo {
            os: "linux".into(),
            sing_box_path: resolved,
            has_cap_admin,
            is_root,
            ready_without_password: ready,
            can_pkexec,
            detail: detail.into(),
        }
    }
    #[cfg(target_os = "macos")]
    {
        let is_root = is_euid_root();
        if is_root {
            return PrivilegeInfo {
                os: "darwin".into(),
                sing_box_path: singbox_binary.into(),
                has_cap_admin: true,
                is_root: true,
                ready_without_password: true,
                can_pkexec: false,
                detail: "macOS kernel utun transparent proxy ready (running as root; intentionally does not register a System Settings VPN profile)".into(),
            };
        }
        if has_setuid_root(singbox_binary) {
            return PrivilegeInfo {
                os: "darwin".into(),
                sing_box_path: singbox_binary.into(),
                has_cap_admin: false,
                is_root: false,
                ready_without_password: false,
                can_pkexec: find_admin_tool("osascript").is_some(),
                detail: "Detected legacy setuid-root sing-box; click Authorize to safely revoke setuid and use sudo cache for macOS utun".into(),
            };
        }
        PrivilegeInfo {
            os: "darwin".into(),
            sing_box_path: singbox_binary.into(),
            has_cap_admin: false,
            is_root: false,
            ready_without_password: false,
            can_pkexec: false,
            detail: "macOS kernel utun transparent proxy requires caching your administrator sudo password in Security settings or running as root".into(),
        }
    }
    #[cfg(target_os = "windows")]
    {
        let admin = is_windows_admin();
        PrivilegeInfo {
            os: "windows".into(),
            sing_box_path: singbox_binary.into(),
            has_cap_admin: admin,
            is_root: admin,
            ready_without_password: admin,
            can_pkexec: false,
            detail: if admin {
                "running with Windows Administrator privileges (Wintun ready)".into()
            } else {
                "Windows TUN (Wintun) requires Administrator privileges; relaunch PrismRay as Administrator".into()
            },
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        PrivilegeInfo {
            os: std::env::consts::OS.into(),
            sing_box_path: singbox_binary.into(),
            detail: "TUN privilege elevation not supported on this platform".into(),
            ..Default::default()
        }
    }
}

pub fn has_mark_capability(binary_path: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        if is_euid_root() {
            return true;
        }
        output_has_effective_cap(&read_file_caps_lower(binary_path), "cap_net_admin")
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = binary_path;
        false
    }
}

pub fn authorize_with_pkexec(singbox_binary: &str) -> Result<(), String> {
    authorize_binaries_with_pkexec(singbox_binary, "")
}

pub fn authorize_binaries_with_pkexec(
    singbox_binary: &str,
    xray_binary: &str,
) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        if singbox_binary.trim().is_empty() {
            return Err("sing-box binary path is required".into());
        }
        let real_path = std::fs::canonicalize(singbox_binary)
            .unwrap_or_else(|_| Path::new(singbox_binary).to_path_buf());
        if !real_path.is_file() {
            return Err(format!(
                "sing-box binary not found at {}",
                real_path.display()
            ));
        }
        let base_name = real_path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if base_name != "sing-box" && !base_name.starts_with("sing-box-") {
            return Err(format!(
                "refusing to grant network capabilities to unexpected binary {base_name:?}"
            ));
        }
        if real_path.to_string_lossy().starts_with("/tmp/.mount_") {
            return Err(format!(
                "cannot set capabilities on read-only AppImage mount {}; stage sing-box into a persistent directory first",
                real_path.display()
            ));
        }
        let pkexec = find_admin_tool("pkexec")
            .ok_or_else(|| "pkexec is not available in this environment".to_string())?;
        let setcap = find_admin_tool("setcap")
            .ok_or_else(|| "setcap is not available in trusted system paths".to_string())?;
        let mut args: Vec<String> = vec![
            setcap,
            "cap_net_admin,cap_net_raw,cap_net_bind_service+ep".into(),
            real_path.to_string_lossy().into_owned(),
        ];
        // Also authorize managed xray binary in the same pkexec prompt so Xray outbound sockets
        // can set SO_MARK under Linux TUN auto_redirect / Desktop TPROXY without routing loops.
        // Never follow symlinks escaping sing-box's directory when auto-discovering a sibling binary.
        let mut xray_candidate: Option<std::path::PathBuf> = None;
        if !xray_binary.trim().is_empty() {
            if let Ok(xp) = std::fs::canonicalize(xray_binary.trim()) {
                xray_candidate = Some(xp);
            }
        } else if let Some(parent) = real_path.parent() {
            let sibling = parent.join("xray");
            if let Ok(meta) = std::fs::symlink_metadata(&sibling) {
                if !meta.file_type().is_symlink() && meta.is_file() {
                    if let Ok(xp) = std::fs::canonicalize(&sibling) {
                        if xp.parent() == Some(parent) {
                            xray_candidate = Some(xp);
                        }
                    }
                }
            }
        }
        if let Some(xp) = xray_candidate {
            let xname = xp.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if (xname == "xray" || xname.starts_with("xray-"))
                && !xp.to_string_lossy().starts_with("/tmp/.mount_")
                && xp.is_file()
            {
                args.push("cap_net_admin+ep".into());
                args.push(xp.to_string_lossy().into_owned());
            }
        }
        let out = Command::new(pkexec)
            .args(&args)
            .output()
            .map_err(|e| format!("pkexec authorization failed: {e}"))?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("pkexec authorization failed: {msg}"));
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let _ = xray_binary;
        if singbox_binary.trim().is_empty() {
            return Err("sing-box binary path is empty".into());
        }
        let real_path = std::fs::canonicalize(singbox_binary)
            .unwrap_or_else(|_| Path::new(singbox_binary).to_path_buf());
        if real_path.file_name().and_then(|s| s.to_str()) != Some("sing-box") {
            return Err("refusing privilege operation on non-sing-box binary".into());
        }
        if !real_path.is_file() {
            return Err("sing-box binary not found".into());
        }
        if has_setuid_root(real_path.to_string_lossy().as_ref()) {
            let quoted = quote_shell_token(real_path.to_string_lossy().as_ref());
            let shell_cmd = format!("chmod 0755 {quoted}");
            let apple = format!(
                "do shell script {:?} with administrator privileges",
                shell_cmd
            );
            let osascript = find_admin_tool("osascript")
                .ok_or_else(|| "osascript not found in trusted system directories".to_string())?;
            let out = Command::new(&osascript)
                .args(["-e", &apple])
                .output()
                .map_err(|e| format!("failed to revoke legacy setuid bit: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "failed to revoke legacy setuid bit: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            return Ok(());
        }
        Err("为防止本地提权，macOS 已禁用对 sing-box 设置 setuid root；请在设置中缓存 sudo 密码后开启 TUN".into())
    }
    #[cfg(target_os = "windows")]
    {
        let _ = (singbox_binary, xray_binary);
        if is_windows_admin() {
            Ok(())
        } else {
            Err("Windows TUN (Wintun) requires Administrator privileges; right-click PrismRay and select Run as administrator".into())
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (singbox_binary, xray_binary);
        Err("TUN authorization unsupported on this platform".into())
    }
}

pub fn quote_shell_token(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

#[cfg(unix)]
#[cfg_attr(target_os = "android", allow(dead_code))]
fn run_privileged_cmd(sudo_password: &[u8], argv: &[&str]) -> bool {
    if argv.is_empty() {
        return true;
    }
    if is_euid_root() || sudo_password.is_empty() {
        return Command::new(argv[0])
            .args(&argv[1..])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
    }
    let Some(sudo_bin) = find_admin_tool("sudo") else {
        return false;
    };
    let mut child = match Command::new(&sudo_bin)
        .args(["-S", "-k", "-p", "", "--"])
        .args(argv)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return false,
    };
    if let Some(mut stdin) = child.stdin.take() {
        let mut buf = Zeroizing::new(Vec::with_capacity(sudo_password.len() + 1));
        buf.extend_from_slice(sudo_password);
        buf.push(b'\n');
        let _ = stdin.write_all(&buf);
    }
    child.wait().is_ok_and(|s| s.success())
}

pub fn cleanup_stale_routes(sudo_password: &[u8]) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let ip_bin = find_admin_tool("ip");
        let nft_bin = find_admin_tool("nft");
        let resolvectl_bin = find_admin_tool("resolvectl");

        let link_exists = ip_bin.as_deref().is_some_and(|ip| {
            Command::new(ip)
                .args(["link", "show", "prismray0"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        });
        let read_out = |bin: &str, args: &[&str]| -> String {
            Command::new(bin)
                .args(args)
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                .unwrap_or_default()
        };
        let (rule4_out, rule6_out, route4_out, route6_out) = if let Some(ref ip) = ip_bin {
            (
                read_out(ip, &["-4", "rule", "show"]),
                read_out(ip, &["-6", "rule", "show"]),
                read_out(ip, &["-4", "route", "show", "table", "2178"]),
                read_out(ip, &["-6", "route", "show", "table", "2178"]),
            )
        } else {
            (String::new(), String::new(), String::new(), String::new())
        };
        let has_prismray_rule = |s: &str| {
            s.contains("2178")
                || s.contains("32778:")
                || s.contains("5256:")
                || s.contains("5257:")
                || s.contains("5258:")
        };
        let rule4_exists =
            ip_bin.is_some() && (has_prismray_rule(&rule4_out) || !route4_out.trim().is_empty());
        let rule6_exists =
            ip_bin.is_some() && (has_prismray_rule(&rule6_out) || !route6_out.trim().is_empty());

        let prismray_nft_stale = nft_bin.as_deref().is_some_and(|nft| {
            let out = read_out(nft, &["list", "table", "inet", "sing-box"]);
            out.contains("prismray0") || out.contains("0x21781") || out.contains("0x00021781")
        });

        if !link_exists && !rule4_exists && !rule6_exists && !prismray_nft_stale {
            return Ok(());
        }
        if prismray_nft_stale {
            if let Some(ref nft) = nft_bin {
                run_privileged_cmd(sudo_password, &[nft, "delete", "table", "inet", "sing-box"]);
            }
        }
        if link_exists {
            if let Some(ref ip) = ip_bin {
                run_privileged_cmd(sudo_password, &[ip, "link", "del", "prismray0"]);
            }
        }
        if link_exists || prismray_nft_stale {
            if let Some(ref rc) = resolvectl_bin {
                run_privileged_cmd(sudo_password, &[rc, "revert", "prismray0"]);
            }
        }
        if let Some(ref ip) = ip_bin {
            let clean_family = |flag: &str, rule_out: &str| {
                for _ in 0..16 {
                    if !run_privileged_cmd(
                        sudo_password,
                        &[ip, flag, "rule", "del", "table", "2178"],
                    ) {
                        break;
                    }
                }
                for _ in 0..4 {
                    if !run_privileged_cmd(
                        sudo_password,
                        &[ip, flag, "rule", "del", "fwmark", "0x21782"],
                    ) {
                        break;
                    }
                }
                for pref in [
                    "5256", "5257", "5258", "5260", "5261", "5262", "7002", "32778",
                ] {
                    run_privileged_cmd(sudo_password, &[ip, flag, "rule", "del", "pref", pref]);
                }
                run_privileged_cmd(
                    sudo_password,
                    &[ip, flag, "route", "flush", "table", "2178"],
                );

                if prismray_nft_stale || link_exists {
                    for line in rule_out.lines() {
                        let trimmed = line.trim();
                        if !trimmed.starts_with("1:") {
                            continue;
                        }
                        let fields: Vec<&str> = trimmed.split_whitespace().collect();
                        let table_name = fields
                            .windows(2)
                            .find(|w| w[0] == "lookup")
                            .map(|w| w[1])
                            .unwrap_or("");
                        if table_name.is_empty()
                            || matches!(table_name, "local" | "main" | "default" | "52")
                        {
                            continue;
                        }
                        let rt_str = read_out(ip, &[flag, "route", "show", "table", table_name]);
                        if rt_str.contains("local 127.0.0.1") || rt_str.contains("local ::1") {
                            run_privileged_cmd(
                                sudo_password,
                                &[ip, flag, "rule", "del", "pref", "1", "table", table_name],
                            );
                            run_privileged_cmd(
                                sudo_password,
                                &[ip, flag, "route", "flush", "table", table_name],
                            );
                        }
                    }
                }
            };
            if rule4_exists || prismray_nft_stale || link_exists {
                clean_family("-4", &rule4_out);
            }
            if rule6_exists || prismray_nft_stale || link_exists {
                clean_family("-6", &rule6_out);
            }
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let Some(scutil) = find_admin_tool("scutil") else {
            return Ok(());
        };
        let mut child = match Command::new(&scutil)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => return Ok(()),
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ =
                stdin.write_all(format!("show {DARWIN_TUN_DNS_SERVICE_KEY}\nquit\n").as_bytes());
        }
        let Ok(out) = child.wait_with_output() else {
            return Ok(());
        };
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if !scutil_output_has_prismray_tun_dns(&combined) {
            return Ok(());
        }
        let script = build_darwin_tun_dns_cleanup_script(
            &scutil,
            find_admin_tool("dscacheutil").as_deref().unwrap_or(""),
            find_admin_tool("killall").as_deref().unwrap_or(""),
        );
        run_privileged_cmd(sudo_password, &["/bin/sh", "-c", &script]);
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = sudo_password;
        Ok(())
    }
}

pub fn ensure_systemd_resolved_tun(sudo_password: &[u8]) -> String {
    #[cfg(target_os = "linux")]
    {
        let Ok(resolv) = std::fs::read_to_string("/etc/resolv.conf") else {
            return String::new();
        };
        if !resolv.contains("127.0.0.53") {
            return String::new();
        }
        let Some(rc) = find_admin_tool("resolvectl") else {
            return String::new();
        };
        let Ok(out) = Command::new(&rc).args(["status", "prismray0"]).output() else {
            return String::new();
        };
        if !out.status.success() {
            return String::new();
        }
        if String::from_utf8_lossy(&out.stdout).contains("172.19.0.2") {
            return String::new();
        }
        if is_euid_root() || !sudo_password.is_empty() {
            run_privileged_cmd(sudo_password, &[&rc, "domain", "prismray0", "~."]);
            run_privileged_cmd(sudo_password, &[&rc, "default-route", "prismray0", "true"]);
            run_privileged_cmd(
                sudo_password,
                &[&rc, "dns", "prismray0", "172.19.0.2", "fdfe:dcba:9876::2"],
            );
            return String::new();
        }
        "systemd-resolved 处于活动状态且非 root setcap 进程无法写入 resolvectl；若 DNS 解析失败，请在设置中缓存 sudo 密码或切换至 TPROXY 模式".into()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = sudo_password;
        String::new()
    }
}

pub fn ensure_darwin_tun_dns(sudo_password: &[u8]) -> String {
    #[cfg(target_os = "macos")]
    {
        let Some(scutil) = find_admin_tool("scutil") else {
            return "macOS TUN DNS: 未找到 scutil，无法自动配置系统 DNS 接管".into();
        };
        let script = build_darwin_tun_dns_apply_script(
            &scutil,
            find_admin_tool("dscacheutil").as_deref().unwrap_or(""),
            find_admin_tool("killall").as_deref().unwrap_or(""),
        );
        if !run_privileged_cmd(sudo_password, &["/bin/sh", "-c", &script]) {
            return "macOS TUN DNS 配置失败，域名解析可能无法走 TUN".into();
        }
        String::new()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = sudo_password;
        String::new()
    }
}

pub fn detect_darwin_upstream_dns() -> String {
    #[cfg(target_os = "macos")]
    {
        let Some(scutil) = find_admin_tool("scutil") else {
            return String::new();
        };
        let Ok(out) = Command::new(scutil).arg("--dns").output() else {
            return String::new();
        };
        if !out.status.success() {
            return String::new();
        }
        parse_darwin_upstream_dns_from_scutil(&String::from_utf8_lossy(&out.stdout))
    }
    #[cfg(not(target_os = "macos"))]
    {
        String::new()
    }
}

pub fn build_darwin_tun_dns_apply_script(
    scutil_bin: &str,
    dscacheutil_bin: &str,
    killall_bin: &str,
) -> String {
    let sc = if scutil_bin.trim().is_empty() {
        "/usr/sbin/scutil"
    } else {
        scutil_bin
    };
    let ds = if dscacheutil_bin.trim().is_empty() {
        "/usr/bin/dscacheutil"
    } else {
        dscacheutil_bin
    };
    let ka = if killall_bin.trim().is_empty() {
        "/usr/bin/killall"
    } else {
        killall_bin
    };
    format!(
        "{} <<'PRISMRAY_SCUTIL_EOF'\nd.init\nd.add ServerAddresses * {DARWIN_TUN_DNS_SERVER_IPV4}\nd.add SupplementalMatchDomains * \"\"\nd.add SupplementalMatchDomainsNoSearch # 1\nd.add SearchOrder # 1\nset {DARWIN_TUN_DNS_SERVICE_KEY}\nquit\nPRISMRAY_SCUTIL_EOF\nrc=$?\n{} -flushcache 2>/dev/null || true\n{} -HUP mDNSResponder 2>/dev/null || true\nexit $rc",
        quote_shell_token(sc),
        quote_shell_token(ds),
        quote_shell_token(ka),
    )
}

pub fn build_darwin_tun_dns_cleanup_script(
    scutil_bin: &str,
    dscacheutil_bin: &str,
    killall_bin: &str,
) -> String {
    let sc = if scutil_bin.trim().is_empty() {
        "/usr/sbin/scutil"
    } else {
        scutil_bin
    };
    let ds = if dscacheutil_bin.trim().is_empty() {
        "/usr/bin/dscacheutil"
    } else {
        dscacheutil_bin
    };
    let ka = if killall_bin.trim().is_empty() {
        "/usr/bin/killall"
    } else {
        killall_bin
    };
    format!(
        "{} <<'PRISMRAY_SCUTIL_EOF'\nremove {DARWIN_TUN_DNS_SERVICE_KEY}\nquit\nPRISMRAY_SCUTIL_EOF\nrc=$?\n{} -flushcache 2>/dev/null || true\n{} -HUP mDNSResponder 2>/dev/null || true\nexit $rc",
        quote_shell_token(sc),
        quote_shell_token(ds),
        quote_shell_token(ka),
    )
}

pub fn scutil_output_has_prismray_tun_dns(raw: &str) -> bool {
    !raw.contains("No such key") && raw.contains("ServerAddresses")
}

pub fn parse_darwin_upstream_dns_from_scutil(raw: &str) -> String {
    #[derive(Default)]
    struct Block {
        domain: String,
        reachable: bool,
        unreachable: bool,
        servers: Vec<String>,
    }
    let tun_v4: Ipv4Net = "172.19.0.0/30".parse().unwrap();
    let mut blocks: Vec<Block> = Vec::new();
    let mut cur: Option<Block> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("resolver #") {
            if let Some(b) = cur.take() {
                blocks.push(b);
            }
            cur = Some(Block::default());
            continue;
        }
        let Some(ref mut b) = cur else {
            continue;
        };
        if trimmed.starts_with("domain") {
            if let Some((_, val)) = trimmed.split_once(':') {
                b.domain = val.trim().to_string();
            }
        } else if trimmed.starts_with("reach") {
            if trimmed.contains("Not Reachable") {
                b.unreachable = true;
            } else if trimmed.contains("Reachable") {
                b.reachable = true;
            }
        } else if trimmed.starts_with("nameserver[") {
            if let Some((_, val)) = trimmed.split_once(':') {
                let raw_ip = val.trim().split('%').next().unwrap_or("");
                if let Ok(IpAddr::V4(v4)) = raw_ip.parse::<IpAddr>() {
                    if !v4.is_loopback()
                        && !v4.is_link_local()
                        && !v4.is_unspecified()
                        && !tun_v4.contains(&v4)
                        && v4.octets() != [100, 100, 100, 100]
                    {
                        b.servers.push(v4.to_string());
                    }
                }
            }
        }
    }
    if let Some(b) = cur {
        blocks.push(b);
    }

    for b in &blocks {
        if b.domain.is_empty() && b.reachable && !b.unreachable && !b.servers.is_empty() {
            return b.servers[0].clone();
        }
    }
    for b in &blocks {
        if b.domain.is_empty() && !b.unreachable && !b.servers.is_empty() {
            return b.servers[0].clone();
        }
    }
    for b in &blocks {
        if b.domain.is_empty() && !b.servers.is_empty() {
            return b.servers[0].clone();
        }
    }
    String::new()
}
