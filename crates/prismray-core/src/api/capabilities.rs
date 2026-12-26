// SPDX-License-Identifier: MPL-2.0

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

use crate::auth::{MODE_ANDROID, MODE_WEB};

use super::ApiServer;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FeatureCapability {
    pub supported: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RuntimeCapabilities {
    pub system_proxy: FeatureCapability,
    pub tun: FeatureCapability,
    pub tailscale: FeatureCapability,
    pub router_tproxy: FeatureCapability,
    pub single_core_mode: bool,
    pub openwrt: bool,
    #[serde(default)]
    pub native_load_balance: bool,
    #[serde(default)]
    pub native_load_balance_v2: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub singbox_tags: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct CoreMetaInfo {
    pub version: String,
    pub unified: bool,
    pub tags: Vec<String>,
    pub tags_known: bool,
    pub has_gvisor: bool,
    pub has_tailscale: bool,
    pub has_load_balance: bool,
    pub has_load_balance_v2: bool,
}

#[derive(Clone)]
struct CachedCoreMeta {
    mod_time_nanos: u128,
    size: u64,
    info: CoreMetaInfo,
}

static CORE_META_CACHE: OnceLock<Mutex<HashMap<String, CachedCoreMeta>>> = OnceLock::new();

static OPENWRT_HOST: OnceLock<bool> = OnceLock::new();

pub fn is_openwrt_host() -> bool {
    *OPENWRT_HOST.get_or_init(|| {
        if !cfg!(target_os = "linux") {
            return false;
        }
        Path::new("/etc/openwrt_release").exists() || Path::new("/etc/openwrt_version").exists()
    })
}

pub fn executable_file(path: &str) -> bool {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return false;
    }
    let meta = match std::fs::metadata(trimmed) {
        Ok(m) => m,
        Err(_) => return false,
    };
    if meta.is_dir() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub fn parse_core_version_output(text: &str) -> CoreMetaInfo {
    let mut info = CoreMetaInfo::default();
    if text.contains("(prismray-core)") {
        info.unified = true;
    }
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if info.version.is_empty() && line.starts_with("sing-box version ") && fields.len() >= 3 {
            info.version = fields[2].to_string();
        } else if info.version.is_empty() && line.starts_with("Xray ") && fields.len() >= 2 {
            info.version = fields[1].to_string();
        } else if let Some(rest) = line.strip_prefix("Tags:") {
            info.tags_known = true;
            let raw_tags = rest.trim();
            if !raw_tags.is_empty() {
                for part in raw_tags.split(|c: char| c == ',' || c.is_whitespace()) {
                    let t = part.trim();
                    if t.is_empty() {
                        continue;
                    }
                    info.tags.push(t.to_string());
                    match t {
                        "with_gvisor" => info.has_gvisor = true,
                        "with_tailscale" => info.has_tailscale = true,
                        _ => {}
                    }
                }
            }
        } else if let Some(rest) = line.strip_prefix("Features:") {
            for part in rest.trim().split(|c: char| c == ',' || c.is_whitespace()) {
                let feat = part.trim();
                if feat.eq_ignore_ascii_case("load-balance") {
                    info.has_load_balance = true;
                } else if feat.eq_ignore_ascii_case("load-balance-v2") {
                    info.has_load_balance = true;
                    info.has_load_balance_v2 = true;
                }
            }
        }
    }
    if !info.tags_known {
        info.has_gvisor = true;
        info.has_tailscale = true;
    }
    info
}

pub fn detect_core_meta(bin_path: &str) -> CoreMetaInfo {
    let trimmed = bin_path.trim();
    if trimmed.is_empty() {
        return CoreMetaInfo::default();
    }
    let meta = match std::fs::metadata(trimmed) {
        Ok(m) if !m.is_dir() => m,
        _ => return CoreMetaInfo::default(),
    };
    let mod_time_nanos = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let size = meta.len();

    let cache = CORE_META_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(cached) = guard.get(trimmed) {
            if cached.mod_time_nanos == mod_time_nanos && cached.size == size {
                return cached.info.clone();
            }
        }
    }

    let output = Command::new(trimmed)
        .arg("version")
        .output()
        .map(|o| {
            let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
            if !o.stderr.is_empty() {
                s.push('\n');
                s.push_str(&String::from_utf8_lossy(&o.stderr));
            }
            s
        })
        .unwrap_or_default();
    let info = parse_core_version_output(&output);
    if let Ok(mut guard) = cache.lock() {
        guard.insert(
            trimmed.to_string(),
            CachedCoreMeta {
                mod_time_nanos,
                size,
                info: info.clone(),
            },
        );
    }
    info
}

pub fn detect_core_version_info(bin_path: &str) -> (String, bool) {
    let info = detect_core_meta(bin_path);
    (info.version, info.unified)
}

impl ApiServer {
    pub fn is_single_core_web_mode(&self) -> bool {
        if self.mode() != MODE_WEB {
            return false;
        }
        let sb_path = self.singbox_binary();
        if !executable_file(sb_path.trim()) {
            return false;
        }
        let xray_path = self.xray_binary();
        if executable_file(xray_path.trim()) {
            return false;
        }
        !self.core_update_settings().xray
    }

    pub fn is_android_bundled_core_mode(&self) -> bool {
        self.mode() == MODE_ANDROID
            || cfg!(target_os = "android")
            || !std::env::var("PRISMRAY_NATIVE_LIB_DIR")
                .unwrap_or_default()
                .trim()
                .is_empty()
    }

    pub fn runtime_capabilities(&self) -> RuntimeCapabilities {
        let openwrt = is_openwrt_host();
        let single_core = self.is_single_core_web_mode();

        // 1. System Proxy capability
        let sys_proxy_cap = if self.mode() == MODE_ANDROID || cfg!(target_os = "android") {
            FeatureCapability {
                supported: false,
                reason: "Android 端使用 VpnService 全局代理，不支持桌面系统代理".into(),
            }
        } else {
            let sup = self.proxy_manager().check_support();
            FeatureCapability {
                supported: sup.supported,
                reason: sup.reason,
            }
        };

        // 2. sing-box core build tags inspection
        let sb_path = self.singbox_binary();
        let sb_avail = executable_file(sb_path.trim());
        let sb_meta = if sb_avail {
            detect_core_meta(sb_path.trim())
        } else {
            CoreMetaInfo::default()
        };

        // 3. TUN capability
        let mut tun_cap = FeatureCapability {
            supported: true,
            reason: String::new(),
        };
        if self.mode() != MODE_ANDROID && !cfg!(target_os = "android") {
            if openwrt && sb_avail && sb_meta.tags_known && !sb_meta.has_gvisor {
                tun_cap = FeatureCapability {
                    supported: false,
                    reason: "当前 OpenWrt 路由器运行超轻量无 gVisor 核心，不支持桌面 TUN；请使用局域网 Mixed 代理或阶段二 TPROXY 透明代理".into(),
                };
            } else if openwrt {
                tun_cap = FeatureCapability {
                    supported: false,
                    reason: "OpenWrt 路由器环境请使用局域网 Mixed 代理或 TPROXY 透明代理，不建议开启桌面 TUN".into(),
                };
            } else if self.mode() == MODE_WEB
                && sb_avail
                && sb_meta.tags_known
                && !sb_meta.has_gvisor
            {
                tun_cap = FeatureCapability {
                    supported: false,
                    reason:
                        "当前 sing-box 核心未编入 gVisor 协议栈，无法开启 mixed/gVisor TUN 模式"
                            .into(),
                };
            }
        }

        // 4. Tailscale capability
        let mut ts_cap = FeatureCapability {
            supported: true,
            reason: String::new(),
        };
        if sb_avail && sb_meta.tags_known && !sb_meta.has_tailscale {
            ts_cap = FeatureCapability {
                supported: false,
                reason: "当前 sing-box 核心为轻量版，未编入 Tailscale (with_tailscale) 模块".into(),
            };
        }

        RuntimeCapabilities {
            system_proxy: sys_proxy_cap,
            tun: tun_cap,
            tailscale: ts_cap,
            router_tproxy: self.router_tproxy_capability(),
            single_core_mode: single_core,
            openwrt,
            native_load_balance: sb_meta.has_load_balance,
            native_load_balance_v2: sb_meta.has_load_balance_v2,
            singbox_tags: sb_meta.tags,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_core_version_detects_load_balance_feature() {
        let meta = parse_core_version_output(
            "sing-box version 1.14.4 (prismray-core)\n\
             Environment: go1.25.5 linux/amd64\n\
             Tags: with_gvisor,with_tailscale\n\
             Features: load-balance\n",
        );
        assert!(meta.unified);
        assert!(meta.has_gvisor);
        assert!(meta.has_tailscale);
        assert!(meta.has_load_balance);

        let meta_v2 = parse_core_version_output(
            "sing-box version 1.14.4 (prismray-core)\n\
             Environment: go1.25.5 linux/amd64\n\
             Tags: with_gvisor,with_tailscale\n\
             Features: load-balance,load-balance-v2\n",
        );
        assert!(meta_v2.has_load_balance);
        assert!(meta_v2.has_load_balance_v2);

        let stock = parse_core_version_output("sing-box version 1.14.4\nTags: with_gvisor\n");
        assert!(!stock.unified);
        assert!(!stock.has_load_balance);
        assert!(!stock.has_load_balance_v2);
    }
}
