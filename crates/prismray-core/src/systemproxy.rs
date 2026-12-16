// SPDX-License-Identifier: MPL-2.0

use std::path::{Path, PathBuf};
use std::process::Command;

use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Serialize};

use crate::fileutil;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProxySetting {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restore_args: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub apply_args: Vec<String>,
    #[serde(default)]
    pub read: Vec<String>,
    #[serde(default)]
    pub write: Vec<String>,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub proxy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SupportInfo {
    pub supported: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub backend: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

pub struct SystemProxyManager {
    pub path: PathBuf,
    pub host: String,
    pub desktop: String,
    pub config_file: String,
}

impl SystemProxyManager {
    pub fn new(path: PathBuf, host: String) -> Self {
        Self {
            path,
            host,
            desktop: String::new(),
            config_file: String::new(),
        }
    }

    fn effective_host(&self) -> String {
        let h = self.host.trim().trim_matches(|c| c == '[' || c == ']');
        if h.is_empty() || h == "0.0.0.0" || h == "::" || h == "*" {
            "127.0.0.1".into()
        } else {
            h.to_string()
        }
    }

    fn effective_linux_desktop(&self) -> String {
        if !self.desktop.trim().is_empty() {
            return self.desktop.trim().to_ascii_lowercase();
        }
        let mut combined = format!(
            "{} {}",
            std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default(),
            std::env::var("DESKTOP_SESSION").unwrap_or_default()
        )
        .trim()
        .to_string();
        if std::env::var("KDE_FULL_SESSION").as_deref() == Ok("true") {
            combined.push_str(" kde");
        }
        combined.trim().to_ascii_lowercase()
    }

    fn has_linux_desktop_session(&self) -> bool {
        if !self.desktop.trim().is_empty() {
            return true;
        }
        !std::env::var("XDG_CURRENT_DESKTOP")
            .unwrap_or_default()
            .trim()
            .is_empty()
            || !std::env::var("DESKTOP_SESSION")
                .unwrap_or_default()
                .trim()
                .is_empty()
            || std::env::var("KDE_FULL_SESSION").as_deref() == Ok("true")
            || !std::env::var("DISPLAY")
                .unwrap_or_default()
                .trim()
                .is_empty()
            || !std::env::var("WAYLAND_DISPLAY")
                .unwrap_or_default()
                .trim()
                .is_empty()
    }

    pub fn active(&self) -> bool {
        self.path.exists()
    }

    pub fn check_support(&self) -> SupportInfo {
        if cfg!(target_os = "linux") {
            let desktop = self.effective_linux_desktop();
            if is_kde_desktop(&desktop) {
                match resolve_kde_tools() {
                    Ok(_) => SupportInfo {
                        supported: true,
                        backend: "kde".into(),
                        reason: String::new(),
                    },
                    Err(reason) => SupportInfo {
                        supported: false,
                        backend: String::new(),
                        reason,
                    },
                }
            } else if !desktop.is_empty() && is_gnome_desktop(&desktop) {
                if look_binary("gsettings") {
                    SupportInfo {
                        supported: true,
                        backend: "gnome".into(),
                        reason: String::new(),
                    }
                } else {
                    SupportInfo {
                        supported: false,
                        backend: String::new(),
                        reason: "未找到 gsettings，无法配置 GNOME 桌面系统代理".into(),
                    }
                }
            } else if desktop.is_empty() {
                if self.has_linux_desktop_session() && look_binary("gsettings") {
                    SupportInfo {
                        supported: true,
                        backend: "gnome".into(),
                        reason: String::new(),
                    }
                } else {
                    SupportInfo {
                        supported: false,
                        backend: String::new(),
                        reason: "当前为无桌面/路由器环境，不支持操作系统级代理；请使用局域网 Mixed 代理或透明代理".into(),
                    }
                }
            } else {
                SupportInfo {
                    supported: false,
                    backend: String::new(),
                    reason: format!(
                        "Linux 自动系统代理仅支持 KDE Plasma 与 GNOME 兼容桌面；当前桌面 ({desktop}) 请手动设置代理或使用 TUN"
                    ),
                }
            }
        } else if cfg!(target_os = "macos") {
            if !look_binary("networksetup") {
                SupportInfo {
                    supported: false,
                    backend: String::new(),
                    reason: "未找到 macOS networksetup 工具，无法配置系统代理".into(),
                }
            } else {
                SupportInfo {
                    supported: true,
                    backend: "macos".into(),
                    reason: String::new(),
                }
            }
        } else if cfg!(target_os = "windows") {
            SupportInfo {
                supported: true,
                backend: "windows".into(),
                reason: String::new(),
            }
        } else {
            SupportInfo {
                supported: false,
                backend: String::new(),
                reason: "当前平台不支持操作系统级代理".into(),
            }
        }
    }

    pub fn enable(&self, port: i32) -> Result<(), String> {
        if self.active() {
            return Err("system proxy already managed; restore it first".into());
        }
        if !(1..=65535).contains(&port) {
            return Err("invalid port".into());
        }
        let mut settings = if cfg!(target_os = "linux") {
            let sup = self.check_support();
            if !sup.supported {
                return Err(sup.reason);
            }
            let desktop = self.effective_linux_desktop();
            if is_kde_desktop(&desktop) {
                self.kde_settings(port)?
            } else if is_gnome_desktop(&desktop) {
                gnome_proxy_settings(&self.effective_host(), port)
            } else {
                return Err(format!(
                    "Linux 自动系统代理支持 KDE Plasma 与 GNOME 兼容桌面；当前桌面 ({desktop}) 请手动设置代理或使用 TUN"
                ));
            }
        } else if cfg!(target_os = "macos") {
            self.mac_settings(port)?
        } else if cfg!(target_os = "windows") {
            self.windows_settings(port)?
        } else {
            return Err("unsupported operating system".into());
        };

        for s in &mut settings {
            if !s.read.is_empty() {
                s.value = run_cmd(&s.read)?;
            }
        }
        sanitize_self_loop_snapshot(&mut settings, port);
        let raw = serde_json::to_vec(&settings).map_err(|e| e.to_string())?;
        fileutil::write_private(&self.path, &raw).map_err(|e| e.to_string())?;

        for s in &settings {
            let args = if !s.apply_args.is_empty() {
                s.apply_args.clone()
            } else {
                let mut a = s.write.clone();
                a.push(s.proxy.clone());
                a
            };
            if let Err(e) = run_cmd(&args) {
                let restore_res = self.restore();
                return Err(format!(
                    "apply system proxy: {e}; restore: {:?}",
                    restore_res
                ));
            }
        }
        Ok(())
    }

    pub fn restore(&self) -> Result<(), String> {
        let raw = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.to_string()),
        };
        let settings: Vec<ProxySetting> =
            serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
        for s in settings.iter().rev() {
            if s.write.is_empty() && s.restore_args.is_empty() {
                return Err("invalid proxy snapshot".into());
            }
            let args = if !s.restore_args.is_empty() {
                s.restore_args.clone()
            } else {
                let mut a = s.write.clone();
                a.push(s.value.clone());
                a
            };
            run_cmd(&args)?;
        }
        std::fs::remove_file(&self.path).map_err(|e| e.to_string())
    }

    fn kde_settings(&self, port: i32) -> Result<Vec<ProxySetting>, String> {
        let (read_cmd, write_cmd, reload_cmd) = resolve_kde_tools()?;
        let cfg_file = if self.config_file.trim().is_empty() {
            "kioslaverc".to_string()
        } else {
            self.config_file.trim().to_string()
        };
        let host = self.effective_host();
        let http_url = format!("http://{host}:{port}");
        let socks_url = format!("socks://{host}:{port}");
        let no_proxy = "localhost,127.0.0.0/8,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16";

        let entries = [
            ("httpProxy", http_url.as_str(), ""),
            ("httpsProxy", http_url.as_str(), ""),
            ("ftpProxy", http_url.as_str(), ""),
            ("socksProxy", socks_url.as_str(), ""),
            ("NoProxyFor", no_proxy, ""),
            ("ProxyType", "1", "0"),
        ];
        let mut settings = Vec::with_capacity(entries.len() + 8);
        for (key, proxy_val, def_read) in entries {
            let mut read_args = vec![
                read_cmd.to_string(),
                "--file".into(),
                cfg_file.clone(),
                "--group".into(),
                "Proxy Settings".into(),
                "--key".into(),
                key.into(),
            ];
            if !def_read.is_empty() {
                read_args.push("--default".into());
                read_args.push(def_read.into());
            }
            let write_args = vec![
                write_cmd.to_string(),
                "--file".into(),
                cfg_file.clone(),
                "--group".into(),
                "Proxy Settings".into(),
                "--key".into(),
                key.into(),
            ];
            settings.push(ProxySetting {
                read: read_args,
                write: write_args,
                proxy: proxy_val.into(),
                ..Default::default()
            });
        }
        if look_binary("gsettings")
            && run_cmd(&[
                "gsettings".into(),
                "get".into(),
                "org.gnome.system.proxy".into(),
                "mode".into(),
            ])
            .is_ok()
        {
            settings.extend(gnome_proxy_settings(&host, port));
        }
        match reload_cmd.as_str() {
            "dbus-send" => {
                let args: Vec<String> = [
                    "dbus-send",
                    "--session",
                    "--type=signal",
                    "/KIO/Scheduler",
                    "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                    "string:",
                ]
                .iter()
                .map(|s| s.to_string())
                .collect();
                settings.push(ProxySetting {
                    apply_args: args.clone(),
                    restore_args: args,
                    ..Default::default()
                });
            }
            "qdbus6" | "qdbus" => {
                let svc = if reload_cmd == "qdbus" {
                    "org.kde.klauncher5"
                } else {
                    "org.kde.klauncher6"
                };
                let args: Vec<String> = [
                    reload_cmd.as_str(),
                    svc,
                    "/KIO/Scheduler",
                    "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                    "",
                ]
                .iter()
                .map(|s| s.to_string())
                .collect();
                settings.push(ProxySetting {
                    apply_args: args.clone(),
                    restore_args: args,
                    ..Default::default()
                });
            }
            _ => {}
        }
        Ok(settings)
    }

    fn mac_settings(&self, port: i32) -> Result<Vec<ProxySetting>, String> {
        let services = run_cmd(&["networksetup".into(), "-listallnetworkservices".into()])?;
        let mut settings = Vec::new();
        for service in services.lines().skip(1) {
            if service.is_empty() || service.starts_with('*') {
                continue;
            }
            for kind in ["webproxy", "securewebproxy"] {
                let out = run_cmd(&["networksetup".into(), format!("-get{kind}"), service.into()])?;
                let mut values = std::collections::HashMap::new();
                for line in out.lines() {
                    if let Some((k, v)) = line.split_once(": ") {
                        values.insert(k.to_string(), v.to_string());
                    }
                }
                if values
                    .get("Authenticated Proxy Enabled")
                    .map(String::as_str)
                    == Some("1")
                {
                    return Err(format!("服务 {service} 使用认证代理，无法安全备份密码"));
                }
                let host = values.get("Server").cloned().unwrap_or_default();
                let old_port = values
                    .get("Port")
                    .filter(|s| !s.is_empty())
                    .cloned()
                    .unwrap_or_else(|| "0".into());
                let state = if values.get("Enabled").map(String::as_str) == Some("Yes") {
                    "on"
                } else {
                    "off"
                };
                settings.push(ProxySetting {
                    restore_args: vec![
                        "networksetup".into(),
                        format!("-set{kind}state"),
                        service.into(),
                        state.into(),
                    ],
                    apply_args: vec![
                        "networksetup".into(),
                        format!("-set{kind}"),
                        service.into(),
                        self.effective_host(),
                        port.to_string(),
                    ],
                    ..Default::default()
                });
                settings.push(ProxySetting {
                    restore_args: vec![
                        "networksetup".into(),
                        format!("-set{kind}"),
                        service.into(),
                        host,
                        old_port,
                    ],
                    apply_args: vec![
                        "networksetup".into(),
                        format!("-set{kind}state"),
                        service.into(),
                        "on".into(),
                    ],
                    ..Default::default()
                });
            }
        }
        if settings.is_empty() {
            return Err("no active network services".into());
        }
        Ok(settings)
    }

    fn windows_settings(&self, port: i32) -> Result<Vec<ProxySetting>, String> {
        const REG: &str = r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        const REFRESH: &str = r#";Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public class PrismRayWinInet { [DllImport("wininet.dll")] public static extern bool InternetSetOption(IntPtr h,int option,IntPtr buffer,int length); }';[PrismRayWinInet]::InternetSetOption([IntPtr]::Zero,39,[IntPtr]::Zero,0)|Out-Null;[PrismRayWinInet]::InternetSetOption([IntPtr]::Zero,37,[IntPtr]::Zero,0)|Out-Null"#;
        let read = format!(
            "$ErrorActionPreference='Stop';$p=Get-ItemProperty -LiteralPath {};@{{enable=$p.ProxyEnable;server=$p.ProxyServer;override=$p.ProxyOverride}}|ConvertTo-Json -Compress",
            ps_quote(REG)
        );
        let raw = run_cmd(&powershell_cmd(&read))?;
        let old: serde_json::Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        let mut restore = format!("$ErrorActionPreference='Stop';$p={};", ps_quote(REG));
        for (key, name) in [
            ("enable", "ProxyEnable"),
            ("server", "ProxyServer"),
            ("override", "ProxyOverride"),
        ] {
            match old.get(key) {
                None | Some(serde_json::Value::Null) => {
                    restore.push_str(&format!(
                        "Remove-ItemProperty -LiteralPath $p -Name {name} -ErrorAction SilentlyContinue;"
                    ));
                }
                Some(serde_json::Value::Number(n)) if key == "enable" => {
                    restore.push_str(&format!(
                        "Set-ItemProperty -LiteralPath $p -Name {name} -Value {};",
                        n.as_i64().unwrap_or(0)
                    ));
                }
                Some(serde_json::Value::String(s)) if key != "enable" => {
                    restore.push_str(&format!(
                        "Set-ItemProperty -LiteralPath $p -Name {name} -Value {};",
                        ps_quote(s)
                    ));
                }
                _ => return Err("invalid Windows proxy registry value".into()),
            }
        }
        let host = self.effective_host();
        let apply = format!(
            "$ErrorActionPreference='Stop';$p={};Set-ItemProperty -LiteralPath $p -Name ProxyServer -Value {};Set-ItemProperty -LiteralPath $p -Name ProxyOverride -Value '<local>';Set-ItemProperty -LiteralPath $p -Name ProxyEnable -Value 1",
            ps_quote(REG),
            ps_quote(&format!("http={host}:{port};https={host}:{port}"))
        );
        Ok(vec![ProxySetting {
            restore_args: powershell_cmd(&format!("{restore}{REFRESH}")),
            apply_args: powershell_cmd(&format!("{apply}{REFRESH}")),
            ..Default::default()
        }])
    }
}

fn is_kde_desktop(desktop: &str) -> bool {
    desktop.contains("kde") || desktop.contains("plasma")
}

fn is_gnome_desktop(desktop: &str) -> bool {
    desktop.is_empty()
        || desktop.contains("gnome")
        || desktop.contains("unity")
        || desktop.contains("cinnamon")
        || desktop.contains("budgie")
        || desktop.contains("pantheon")
        || desktop.contains("mate")
}

fn look_binary(name: &str) -> bool {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let p = dir.join(name);
            if p.is_file() {
                return true;
            }
            #[cfg(windows)]
            if dir.join(format!("{name}.exe")).is_file() {
                return true;
            }
        }
    }
    Path::new(name).is_file()
}

fn run_cmd(args: &[String]) -> Result<String, String> {
    if args.is_empty() {
        return Ok(String::new());
    }
    let out = Command::new(&args[0])
        .args(&args[1..])
        .output()
        .map_err(|e| format!("{} failed: {e}", args[0]))?;
    if !out.status.success() {
        return Err(format!(
            "{} failed: {}",
            args[0],
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn gnome_proxy_settings(host: &str, port: i32) -> Vec<ProxySetting> {
    let h = if host.trim().is_empty() {
        "127.0.0.1"
    } else {
        host.trim()
    };
    let mut settings = Vec::new();
    for proto in ["http", "https", "socks"] {
        let schema = format!("org.gnome.system.proxy.{proto}");
        settings.push(ProxySetting {
            read: vec![
                "gsettings".into(),
                "get".into(),
                schema.clone(),
                "host".into(),
            ],
            write: vec![
                "gsettings".into(),
                "set".into(),
                schema.clone(),
                "host".into(),
            ],
            proxy: format!("'{h}'"),
            ..Default::default()
        });
        settings.push(ProxySetting {
            read: vec![
                "gsettings".into(),
                "get".into(),
                schema.clone(),
                "port".into(),
            ],
            write: vec!["gsettings".into(), "set".into(), schema, "port".into()],
            proxy: port.to_string(),
            ..Default::default()
        });
    }
    settings.push(ProxySetting {
        read: vec![
            "gsettings".into(),
            "get".into(),
            "org.gnome.system.proxy".into(),
            "mode".into(),
        ],
        write: vec![
            "gsettings".into(),
            "set".into(),
            "org.gnome.system.proxy".into(),
            "mode".into(),
        ],
        proxy: "'manual'".into(),
        ..Default::default()
    });
    settings
}

fn resolve_kde_tools() -> Result<(&'static str, &'static str, String), String> {
    let has6 = look_binary("kreadconfig6") && look_binary("kwriteconfig6");
    let has5 = look_binary("kreadconfig5") && look_binary("kwriteconfig5");
    let has_dbus = !std::env::var("DBUS_SESSION_BUS_ADDRESS")
        .unwrap_or_default()
        .is_empty();
    let pick_reload = |allow_qdbus6: bool, allow_qdbus: bool| -> String {
        if !has_dbus {
            return String::new();
        }
        if look_binary("dbus-send") {
            "dbus-send".into()
        } else if allow_qdbus6 && look_binary("qdbus6") {
            "qdbus6".into()
        } else if allow_qdbus && look_binary("qdbus") {
            "qdbus".into()
        } else {
            String::new()
        }
    };
    if std::env::var("KDE_SESSION_VERSION").as_deref() == Ok("6") && has6 {
        return Ok(("kreadconfig6", "kwriteconfig6", pick_reload(true, true)));
    }
    if has6 {
        return Ok(("kreadconfig6", "kwriteconfig6", pick_reload(true, false)));
    }
    if has5 {
        return Ok(("kreadconfig5", "kwriteconfig5", pick_reload(false, true)));
    }
    Err(
        "未找到 kwriteconfig6 / kwriteconfig5，请先安装 KDE 配置工具或在系统设置中手动配置代理"
            .into(),
    )
}

fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn powershell_cmd(script: &str) -> Vec<String> {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for w in script.encode_utf16() {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    vec![
        "powershell.exe".into(),
        "-NoProfile".into(),
        "-NonInteractive".into(),
        "-EncodedCommand".into(),
        general_purpose::STANDARD.encode(bytes),
    ]
}

pub fn sanitize_self_loop_snapshot(settings: &mut [ProxySetting], port: i32) {
    let port_str = port.to_string();
    let self_http = format!("http://127.0.0.1:{port}");
    let mut gnome_host = String::new();
    let mut gnome_port = String::new();
    let mut gnome_mode_idx: Option<usize> = None;
    let mut kde_http = String::new();
    let mut kde_type_idx: Option<usize> = None;

    for (i, s) in settings.iter().enumerate() {
        if s.read.len() >= 4 && s.read[0] == "gsettings" && s.read[1] == "get" {
            let val = s
                .value
                .trim()
                .trim_matches(|c| c == '\'' || c == '"')
                .to_string();
            match (s.read[2].as_str(), s.read[3].as_str()) {
                ("org.gnome.system.proxy", "mode") => gnome_mode_idx = Some(i),
                ("org.gnome.system.proxy.http", "host") => gnome_host = val,
                ("org.gnome.system.proxy.http", "port") => gnome_port = val,
                _ => {}
            }
        }
        if s.read.first().is_some_and(|c| c.starts_with("kreadconfig")) {
            for w in s.read.windows(2) {
                if w[0] == "--key" {
                    match w[1].as_str() {
                        "ProxyType" => kde_type_idx = Some(i),
                        "httpProxy" => kde_http = s.value.trim().to_string(),
                        _ => {}
                    }
                }
            }
        }
    }

    if let Some(idx) = gnome_mode_idx {
        if settings[idx]
            .value
            .trim()
            .trim_matches(|c| c == '\'' || c == '"')
            == "manual"
            && gnome_host == "127.0.0.1"
            && gnome_port == port_str
        {
            settings[idx].value = "'none'".into();
        }
    }
    if let Some(idx) = kde_type_idx {
        if settings[idx].value.trim() == "1" && kde_http == self_http {
            settings[idx].value = "0".into();
        }
    }
}
